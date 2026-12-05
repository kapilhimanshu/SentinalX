/*++
 * SentinalX — Windows Filtering Platform (WFP) Host Isolation Callout Driver
 *
 * Hooks FWPM_LAYER_ALE_AUTH_CONNECT_V4 to enforce sub-second Windows host isolation:
 * when `gHostIsolated == TRUE`, blocks ALL outbound IPv4 connections EXCEPT TCP 443
 * to the pinned SentinalX Control Plane IPv4 address (and loopback).
 --*/

#include <ntddk.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include <initguid.h>

// {9B48A1E4-7C12-4F55-93D1-0C2A9B8E4401}
DEFINE_GUID(SENTINALX_WFP_CALLOUT_V4_GUID,
    0x9b48a1e4, 0x7c12, 0x4f55, 0x93, 0xd1, 0x0c, 0x2a, 0x9b, 0x8e, 0x44, 0x01);

static volatile LONG gHostIsolated = 0;
static UINT32 gAllowedControlPlaneIpv4 = 0x7F000001; // Updated dynamically via signed Ed25519 policy bundle
static UINT32 gCalloutId = 0;

VOID NTAPI SentinalXWfpClassifyV4(
    _In_ const FWPS_INCOMING_VALUES0 *inFixedValues,
    _In_ const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
    _Inout_opt_ VOID *layerData,
    _In_opt_ const VOID *classifyContext,
    _In_ const FWPS_FILTER1 *filter,
    _In_ UINT64 flowContext,
    _Inout_ FWPS_CLASSIFY_OUT0 *classifyOut
) {
    UNREFERENCED_PARAMETER(inMetaValues);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (InterlockedCompareExchange(&gHostIsolated, 0, 0) == 0) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    UINT32 remoteIp = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32;
    UINT16 remotePort = inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16;

    // Permit loopback or HTTPS (443) strictly to SentinalX Control Plane so admins can release isolation
    if ((remoteIp >> 24) == 127 || (remoteIp == gAllowedControlPlaneIpv4 && remotePort == 443)) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        return;
    }

    classifyOut->actionType = FWP_ACTION_BLOCK;
    classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
}

NTSTATUS NTAPI SentinalXWfpNotifyV4(_In_ FWPS_CALLOUT_NOTIFY_TYPE notifyType, _In_ const GUID *filterKey, _Inout_ FWPS_FILTER1 *filter) {
    UNREFERENCED_PARAMETER(notifyType);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

NTSTATUS RegisterSentinalXWfpCallout(_In_ PDEVICE_OBJECT DeviceObject) {
    FWPS_CALLOUT1 callout = { 0 };
    callout.calloutKey = SENTINALX_WFP_CALLOUT_V4_GUID;
    callout.classifyFn = SentinalXWfpClassifyV4;
    callout.notifyFn = SentinalXWfpNotifyV4;
    return FwpsCalloutRegister1(DeviceObject, &callout, &gCalloutId);
}

VOID SetSentinalXHostIsolation(_In_ BOOLEAN Isolated, _In_ UINT32 ControlPlaneIpv4) {
    gAllowedControlPlaneIpv4 = ControlPlaneIpv4;
    InterlockedExchange(&gHostIsolated, Isolated ? 1 : 0);
}
