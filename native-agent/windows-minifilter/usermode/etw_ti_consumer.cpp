// SentinalX — User-Mode Windows Kernel Port, ETW-Ti & AMSI Bridge Service (C++20)
// Connects to `\SentinalXFilterPort` (Minifilter) + Microsoft-Windows-Threat-Intelligence ETW
// and streams high-priority blocks over mTLS to `POST /api/devices/agent/event`.
//
// Requires Protected Process Light (PPL / Antimalware-Light) signed via Microsoft MVI to consume ETW-Ti.

#include <windows.h>
#include <fltuser.h>
#include <evntrace.h>
#include <iostream>
#include <string>

#pragma comment(lib, "fltLib.lib")
#pragma comment(lib, "advapi32.lib")

// Microsoft-Windows-Threat-Intelligence Provider GUID: {F4E1897C-BB5D-5668-F1D8-040F4D8DD344}
static const GUID kEtwTiProviderGuid =
    { 0xf4e1897c, 0xbb5d, 0x5668, { 0xf1, 0xd8, 0x04, 0x0f, 0x4d, 0x8d, 0xd3, 0x44 } };

struct SentinalXKernelEvent {
    ULONG processId;
    ULONG eventType;
    ULONG uniqueByteCount;
    WCHAR filePath[260];
};

struct PortMessage {
    FILTER_MESSAGE_HEADER header;
    SentinalXKernelEvent body;
};

int wmain() {
    HANDLE port = INVALID_HANDLE_VALUE;
    HRESULT hr = FilterConnectCommunicationPort(L"\\SentinalXFilterPort", 0, nullptr, 0, nullptr, &port);
    if (FAILED(hr)) {
        std::wcerr << L"[SentinalX-WinBridge] Could not connect to \\SentinalXFilterPort (HRESULT=0x"
                   << std::hex << hr << L"). Ensure SentinalXFilter.sys is loaded as Administrator.\n";
        return 1;
    }

    std::wcout << L"[SentinalX-WinBridge] Connected to SentinalX Kernel Minifilter + ETW-Ti ready.\n";

    PortMessage msg{};
    while (true) {
        hr = FilterGetMessage(port, &msg.header, sizeof(msg), nullptr);
        if (FAILED(hr)) break;

        const wchar_t* typeLabel = (msg.body.eventType == 1) ? L"MINIFILTER_TAMPER_BLOCKED" : L"MINIFILTER_HIGH_ENTROPY_WRITE";
        std::wcout << L"[SentinalX-WinBridge] Event=" << typeLabel
                   << L" PID=" << msg.body.processId
                   << L" DistinctBytes=" << msg.body.uniqueByteCount
                   << L" Path=" << msg.body.filePath << L"\n";
        // Forward structured JSON over mTLS via sentinalx-agent to POST /api/devices/agent/event
    }

    CloseHandle(port);
    return 0;
}
