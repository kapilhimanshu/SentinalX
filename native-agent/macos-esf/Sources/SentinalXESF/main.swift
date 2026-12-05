import Foundation
#if os(macOS)
import EndpointSecurity

/// SentinalX — macOS EndpointSecurity.framework (ESF) System Extension
/// Synchronously authorizes process execution (`ES_EVENT_TYPE_AUTH_EXEC`) and tamper-sensitive
/// file deletions (`ES_EVENT_TYPE_AUTH_UNLINK`), streaming alerts to the Rust `sentinalx-agent` daemon.

let blockedTempPrefixes = ["/tmp/", "/private/tmp/", "/var/tmp/"]
let protectedAgentPrefix = "/Library/Application Support/SentinalX/"

func stringFromES(_ token: es_string_token_t) -> String {
    guard token.length > 0, let ptr = token.data else { return "" }
    return String(cString: ptr)
}

func emitJsonAlert(eventType: String, actionTaken: String, path: String, pid: pid_t) {
    let payload: [String: Any] = [
        "sensorLayer": "MACOS_ESF",
        "eventType": eventType,
        "actionTaken": actionTaken,
        "targetPath": path,
        "pid": Int(pid),
        "timestamp": ISO8601DateFormatter().string(from: Date())
    ]
    if let data = try? JSONSerialization.data(withJSONObject: payload),
       let line = String(data: data, encoding: .utf8) {
        print("[SentinalX-ESF] \(line)")
        fflush(stdout)
    }
}

var client: OpaquePointer?

let createResult = es_new_client(&client) { client, message in
    let msg = message.pointee
    let pid = audit_token_to_pid(msg.process.pointee.audit_token)

    switch msg.event_type {
    case ES_EVENT_TYPE_AUTH_EXEC:
        let targetPath = stringFromES(msg.event.exec.target.pointee.executable.pointee.path)
        let isBlockedTemp = blockedTempPrefixes.contains { targetPath.hasPrefix($0) }
        if isBlockedTemp {
            emitJsonAlert(eventType: "ESF_EXEC_BLOCKED_TEMP", actionTaken: "BLOCKED", path: targetPath, pid: pid)
            es_respond_auth_result(client, message, ES_AUTH_RESULT_DENY, false)
        } else {
            es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, true)
        }

    case ES_EVENT_TYPE_AUTH_UNLINK:
        let targetPath = stringFromES(msg.event.unlink.target.pointee.path)
        if targetPath.hasPrefix(protectedAgentPrefix) {
            emitJsonAlert(eventType: "ESF_TAMPER_BLOCKED", actionTaken: "BLOCKED", path: targetPath, pid: pid)
            es_respond_auth_result(client, message, ES_AUTH_RESULT_DENY, false)
        } else {
            es_respond_auth_result(client, message, ES_AUTH_RESULT_ALLOW, false)
        }

    default:
        break
    }
}

guard createResult == ES_NEW_CLIENT_RESULT_SUCCESS, let esClient = client else {
    fputs("[SentinalX-ESF] Failed to initialize ESF client (requires root + com.apple.developer.endpoint-security.client entitlement).\n", stderr)
    exit(1)
}

var events: [es_event_type_t] = [ES_EVENT_TYPE_AUTH_EXEC, ES_EVENT_TYPE_AUTH_UNLINK]
let subResult = es_subscribe(esClient, &events, UInt32(events.count))
guard subResult == ES_RETURN_SUCCESS else {
    fputs("[SentinalX-ESF] Failed to subscribe to ESF auth events.\n", stderr)
    es_delete_client(esClient)
    exit(1)
}

print("[SentinalX-ESF] Active synchronous EndpointSecurity enforcement started (AUTH_EXEC, AUTH_UNLINK).")
dispatchMain()
#else
print("SentinalXESF requires macOS 13+ with Apple EndpointSecurity.framework.")
#endif
