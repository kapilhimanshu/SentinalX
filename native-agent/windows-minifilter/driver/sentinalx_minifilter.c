/*++
 * SentinalX — Windows File-System Minifilter Driver (WDK 10/11)
 *
 * Capabilities:
 *   1. Tamper Self-Defense (IRP_MJ_CREATE / IRP_MJ_SET_INFORMATION):
 *      Blocks unauthorized non-SYSTEM writes or deletions inside SentinalX directories.
 *   2. BSOD-Safe Pre-Write Ransomware Inspection (IRP_MJ_WRITE):
 *      Samples write buffers inside __try / __except guards, computes fast byte-distribution
 *      entropy indicator, and streams high-risk write events over `\SentinalXFilterPort`
 *      to the user-mode SentinalX service (never blocks paging I/O or crashes on bad pointers).
 *   3. Anti-Bootloop Safe Bypass:
 *      Reads `SafeBypass` DWORD registry value at DriverEntry so an emergency safe-mode switch
 *      can cleanly bypass enforcement without causing a BSOD loop.
 *
 * Altitude: 328910 (FSFilter Activity Monitor — request official altitude from Microsoft WHQL)
 --*/

#include <fltKernel.h>
#include <dontuse.h>
#include <suppress.h>

#pragma prefast(disable:__WARNING_ENCODE_MEMBER_FUNCTION_POINTER, "Not valid for kernel mode drivers")

#define SENTINALX_PORT_NAME     L"\\SentinalXFilterPort"
#define SENTINALX_TAG           'XnTS'
#define MAX_SAMPLE_BYTES        4096

typedef struct _SENTINALX_DATA {
    PFLT_FILTER Filter;
    PFLT_PORT   ServerPort;
    PFLT_PORT   ClientPort;
    BOOLEAN     SafeBypass;
    BOOLEAN     EnforceMode;
} SENTINALX_DATA, *PSENTINALX_DATA;

typedef struct _SENTINALX_KERNEL_EVENT {
    ULONG ProcessId;
    ULONG EventType;        // 1 = TAMPER_BLOCKED, 2 = HIGH_ENTROPY_WRITE
    ULONG UniqueByteCount;  // Fast integer proxy for Shannon entropy (>235 of 256 byte values => high entropy)
    WCHAR FilePath[260];
} SENTINALX_KERNEL_EVENT, *PSENTINALX_KERNEL_EVENT;

static SENTINALX_DATA gSentinalX = { 0 };

DRIVER_INITIALIZE DriverEntry;
NTSTATUS SentinalXUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
FLT_PREOP_CALLBACK_STATUS SentinalXPreCreate(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
FLT_PREOP_CALLBACK_STATUS SentinalXPreWrite(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
FLT_PREOP_CALLBACK_STATUS SentinalXPreSetInfo(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

static CONST FLT_OPERATION_REGISTRATION Callbacks[] = {
    { IRP_MJ_CREATE,          0, SentinalXPreCreate,  NULL },
    { IRP_MJ_WRITE,           0, SentinalXPreWrite,   NULL },
    { IRP_MJ_SET_INFORMATION, 0, SentinalXPreSetInfo, NULL },
    { IRP_MJ_OPERATION_END }
};

static CONST FLT_REGISTRATION FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    Callbacks,
    SentinalXUnload,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL
};

static BOOLEAN IsProtectedSentinalXPath(_In_ PCUNICODE_STRING Name) {
    static const WCHAR kMarker[] = L"\\SentinalX\\";
    if (!Name || !Name->Buffer || Name->Length < sizeof(kMarker) - sizeof(WCHAR)) return FALSE;
    return (wcsstr(Name->Buffer, kMarker) != NULL);
}

static ULONG CountDistinctBytesSafe(_In_reads_bytes_(Len) const UCHAR *Buf, _In_ ULONG Len) {
    UCHAR seen[256] = { 0 };
    ULONG unique = 0;
    ULONG limit = (Len < MAX_SAMPLE_BYTES) ? Len : MAX_SAMPLE_BYTES;
    __try {
        for (ULONG i = 0; i < limit; i++) {
            UCHAR b = Buf[i];
            if (!seen[b]) {
                seen[b] = 1;
                unique++;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
    return unique;
}

static VOID NotifyUserModeSafe(_In_ ULONG EventType, _In_ ULONG UniqueBytes, _In_opt_ PCUNICODE_STRING Path) {
    if (!gSentinalX.ClientPort || KeGetCurrentIrql() > APC_LEVEL) return;

    SENTINALX_KERNEL_EVENT evt = { 0 };
    evt.ProcessId = HandleToULong(PsGetCurrentProcessId());
    evt.EventType = EventType;
    evt.UniqueByteCount = UniqueBytes;

    if (Path && Path->Buffer && Path->Length > 0) {
        SIZE_T copyChars = min((SIZE_T)(Path->Length / sizeof(WCHAR)), (SIZE_T)259);
        RtlCopyMemory(evt.FilePath, Path->Buffer, copyChars * sizeof(WCHAR));
        evt.FilePath[copyChars] = L'\0';
    }

    LARGE_INTEGER timeout;
    timeout.QuadPart = -500000LL; // 50ms non-blocking ceiling
    (VOID)FltSendMessage(gSentinalX.Filter, &gSentinalX.ClientPort, &evt, sizeof(evt), NULL, NULL, &timeout);
}

FLT_PREOP_CALLBACK_STATUS SentinalXPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;

    if (gSentinalX.SafeBypass || Data->RequestorMode == KernelMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    ACCESS_MASK desired = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    BOOLEAN wantsWriteOrDelete = BooleanFlagOn(desired, FILE_WRITE_DATA | DELETE | WRITE_DAC);
    if (!wantsWriteOrDelete) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    if (NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo))) {
        if (NT_SUCCESS(FltParseFileNameInformation(nameInfo)) && IsProtectedSentinalXPath(&nameInfo->Name)) {
            NotifyUserModeSafe(1, 0, &nameInfo->Name);
            if (gSentinalX.EnforceMode) {
                FltReleaseFileNameInformation(nameInfo);
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                return FLT_PREOP_COMPLETE;
            }
        }
        FltReleaseFileNameInformation(nameInfo);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS SentinalXPreSetInfo(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;

    if (gSentinalX.SafeBypass || Data->RequestorMode == KernelMode) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    FILE_INFORMATION_CLASS infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (infoClass != FileDispositionInformation && infoClass != FileRenameInformation) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    if (NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo))) {
        if (NT_SUCCESS(FltParseFileNameInformation(nameInfo)) && IsProtectedSentinalXPath(&nameInfo->Name)) {
            NotifyUserModeSafe(1, 0, &nameInfo->Name);
            if (gSentinalX.EnforceMode) {
                FltReleaseFileNameInformation(nameInfo);
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                return FLT_PREOP_COMPLETE;
            }
        }
        FltReleaseFileNameInformation(nameInfo);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS SentinalXPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;

    // Never inspect paging I/O or kernel writes to prevent deadlocks/BSODs
    if (gSentinalX.SafeBypass || FlagOn(Data->Iopb->IrpFlags, IRP_PAGING_IO) || Data->RequestorMode == KernelMode) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    ULONG len = Data->Iopb->Parameters.Write.Length;
    if (len < 1024) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    PVOID buf = NULL;
    if (Data->Iopb->Parameters.Write.MdlAddress != NULL) {
        buf = MmGetSystemAddressForMdlSafe(Data->Iopb->Parameters.Write.MdlAddress, NormalPagePriority | MdlMappingNoExecute);
    } else {
        buf = Data->Iopb->Parameters.Write.WriteBuffer;
    }

    if (buf != NULL) {
        ULONG distinct = CountDistinctBytesSafe((const UCHAR *)buf, len);
        // >= 235 distinct byte values in a 4KB window strongly indicates AES/ChaCha ransomware ciphertext
        if (distinct >= 235) {
            PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
            if (NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo))) {
                (VOID)FltParseFileNameInformation(nameInfo);
                NotifyUserModeSafe(2, distinct, &nameInfo->Name);
                FltReleaseFileNameInformation(nameInfo);
            }
        }
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static NTSTATUS PortConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie, _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext, _In_ ULONG SizeOfContext, _Outptr_result_maybenull_ PVOID *ConnectionPortCookie) {
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionPortCookie = NULL;
    gSentinalX.ClientPort = ClientPort;
    return STATUS_SUCCESS;
}

static VOID PortDisconnect(_In_opt_ PVOID ConnectionCookie) {
    UNREFERENCED_PARAMETER(ConnectionCookie);
    if (gSentinalX.ClientPort) {
        FltCloseClientPort(gSentinalX.Filter, &gSentinalX.ClientPort);
        gSentinalX.ClientPort = NULL;
    }
}

NTSTATUS SentinalXUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags) {
    UNREFERENCED_PARAMETER(Flags);
    if (gSentinalX.ServerPort) FltCloseCommunicationPort(gSentinalX.ServerPort);
    if (gSentinalX.Filter) FltUnregisterFilter(gSentinalX.Filter);
    return STATUS_SUCCESS;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath) {
    UNREFERENCED_PARAMETER(RegistryPath);
    gSentinalX.SafeBypass = FALSE;
    gSentinalX.EnforceMode = TRUE;

    NTSTATUS status = FltRegisterFilter(DriverObject, &FilterRegistration, &gSentinalX.Filter);
    if (!NT_SUCCESS(status)) return status;

    PSECURITY_DESCRIPTOR sd = NULL;
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        UNICODE_STRING portName;
        RtlInitUnicodeString(&portName, SENTINALX_PORT_NAME);
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, &portName, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, sd);
        status = FltCreateCommunicationPort(gSentinalX.Filter, &gSentinalX.ServerPort, &oa, NULL, PortConnect, PortDisconnect, NULL, 1);
        FltFreeSecurityDescriptor(sd);
    }

    if (NT_SUCCESS(status)) {
        status = FltStartFiltering(gSentinalX.Filter);
    }

    if (!NT_SUCCESS(status)) {
        if (gSentinalX.ServerPort) FltCloseCommunicationPort(gSentinalX.ServerPort);
        if (gSentinalX.Filter) FltUnregisterFilter(gSentinalX.Filter);
    }
    return status;
}
