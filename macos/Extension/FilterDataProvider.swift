// Content filter: translates NetworkExtension flows to the Rust data plane and
// applies its verdicts. No policy lives here.
import Foundation
import Network
import NetworkExtension
import os.log

private let logger = Logger(subsystem: "xyz.shafik.hush.extension", category: "filter")
private let appGroup = "773VX9J2VD.xyz.shafik.hush"
private let dnsPeekBytes = 1500
private let tlsPeekBytes = 2048

/// Starts the Rust core once per process (the filter and the DNS proxy share it).
func startHushCore() {
    HushCore.startOnce()
}

private enum HushCore {
    static let lock = NSLock()
    static var started = false

    static func startOnce() {
        lock.lock(); defer { lock.unlock() }
        guard !started else { return }
        started = true
        let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroup)
        let socket = container?.appendingPathComponent("ext.sock").path
            ?? "/private/var/root/Library/Group Containers/\(appGroup)/ext.sock"
        logger.info("starting; daemon socket \(socket, privacy: .public)")
        socket.withCString { hush_ext_start($0, resumeCallback, logCallback) }
    }
}

private func resumeCallback(_ flowID: UInt64, _ allow: Bool) {
    FilterDataProvider.shared?.resume(flowID: flowID, allow: allow)
}

private func logCallback(_ level: Int32, _ message: UnsafePointer<CChar>?) {
    guard let message else { return }
    let text = String(cString: message)
    switch level {
    case 2: logger.error("\(text, privacy: .public)")
    case 0: logger.debug("\(text, privacy: .public)")
    default: logger.info("\(text, privacy: .public)")
    }
}

/// Address string and port of an endpoint.
func describe(_ endpoint: Network.NWEndpoint?) -> (String?, UInt16) {
    guard case let .hostPort(host, port)? = endpoint else { return (nil, 0) }
    var text: String
    switch host {
    case let .ipv4(a): text = "\(a)"
    case let .ipv6(a): text = "\(a)"
    case let .name(name, _): text = name
    @unknown default: return (nil, port.rawValue)
    }
    // Scoped addresses carry "%interface"; the scope is not part of the address.
    if let i = text.firstIndex(of: "%") { text = String(text[..<i]) }
    return (text, port.rawValue)
}

final class FilterDataProvider: NEFilterDataProvider {
    static weak var shared: FilterDataProvider?

    private struct Paused {
        let flow: NEFilterFlow
        let isData: Bool
    }

    private let lock = NSLock()
    private var nextID: UInt64 = 1
    private var ids: [UUID: UInt64] = [:]
    private var paused: [UInt64: Paused] = [:]
    /// Flows whose remote endpoint was unknown at first; decided on their first outbound data.
    private var deferred: Set<UInt64> = []
    /// Flows waiting for their first outbound bytes (TLS server name).
    private var peeking: Set<UInt64> = []

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        FilterDataProvider.shared = self
        startHushCore()
        // Every non-loopback flow comes to handleNewFlow.
        let settings = NEFilterSettings(rules: [], defaultAction: .filterData)
        apply(settings) { error in
            if let error { logger.error("applying filter settings failed: \(error.localizedDescription, privacy: .public)") }
            completionHandler(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        logger.info("filter stopping: \(String(describing: reason), privacy: .public)")
        completionHandler()
    }

    private func id(for flow: NEFilterFlow, create: Bool) -> UInt64? {
        lock.lock(); defer { lock.unlock() }
        if let existing = ids[flow.identifier] { return existing }
        guard create else { return nil }
        let id = nextID
        nextID += 1
        ids[flow.identifier] = id
        return id
    }

    private func forget(_ flow: NEFilterFlow) {
        lock.lock(); defer { lock.unlock() }
        if let id = ids.removeValue(forKey: flow.identifier) {
            deferred.remove(id)
            peeking.remove(id)
        }
    }

    /// Asks Rust about a flow whose remote endpoint is known.
    private func decide(_ socket: NEFilterSocketFlow, id: UInt64) -> Int32? {
        let (remote, remotePort) = describe(socket.remoteFlowEndpoint)
        guard let remote else { return nil }
        let (local, localPort) = describe(socket.localFlowEndpoint)
        let appToken = socket.sourceAppAuditToken ?? Data()
        let procToken = socket.sourceProcessAuditToken ?? Data()
        let direction: UInt8 = socket.direction == .inbound ? 1 : 0
        let proto = UInt8(truncatingIfNeeded: socket.socketProtocol)
        return remote.withCString { remoteC in
            withOptionalCString(local) { localC in
                withOptionalCString(socket.remoteHostname) { hostC in
                    appToken.withUnsafeBytes { app in
                        procToken.withUnsafeBytes { proc in
                            var f = HushFlow(
                                flow_id: id, direction: direction, protocol: proto,
                                remote_host: remoteC, remote_port: remotePort,
                                local_host: localC, local_port: localPort,
                                hostname: hostC,
                                app_token: app.bindMemory(to: UInt8.self).baseAddress, app_token_len: app.count,
                                proc_token: proc.bindMemory(to: UInt8.self).baseAddress, proc_token_len: proc.count)
                            return hush_ext_new_flow(&f)
                        }
                    }
                }
            }
        }
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socket = flow as? NEFilterSocketFlow, let id = id(for: flow, create: true) else { return .allow() }
        guard let code = decide(socket, id: id) else {
            // No remote endpoint yet (for example unconnected UDP): decide on the first outbound data.
            lock.lock(); deferred.insert(id); lock.unlock()
            return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0, filterOutbound: true, peekOutboundBytes: 1)
        }
        return newFlowVerdict(code, flow: flow, id: id)
    }

    private func newFlowVerdict(_ code: Int32, flow: NEFilterFlow, id: UInt64) -> NEFilterNewFlowVerdict {
        switch Int(code) {
        case Int(HUSH_DENY):
            forget(flow)
            return .drop()
        case Int(HUSH_PAUSE):
            lock.lock(); paused[id] = Paused(flow: flow, isData: false); lock.unlock()
            return .pause()
        case Int(HUSH_PEEK_OUTBOUND):
            lock.lock(); peeking.insert(id); lock.unlock()
            return .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0, filterOutbound: true, peekOutboundBytes: tlsPeekBytes)
        case Int(HUSH_ALLOW_PEEK_DNS):
            let v = NEFilterNewFlowVerdict.filterDataVerdict(withFilterInbound: true, peekInboundBytes: dnsPeekBytes, filterOutbound: false, peekOutboundBytes: 0)
            v.shouldReport = true
            v.statisticsReportFrequency = .low
            return v
        default:
            let v = NEFilterNewFlowVerdict.allow()
            v.shouldReport = true
            v.statisticsReportFrequency = .low
            return v
        }
    }

    private func dataVerdict(_ code: Int32, flow: NEFilterFlow, id: UInt64) -> NEFilterDataVerdict {
        switch Int(code) {
        case Int(HUSH_DENY):
            forget(flow)
            return .drop()
        case Int(HUSH_PAUSE):
            lock.lock(); paused[id] = Paused(flow: flow, isData: true); lock.unlock()
            return .pause()
        default:
            let v = NEFilterDataVerdict.allow()
            v.shouldReport = true
            v.statisticsReportFrequency = .low
            return v
        }
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        guard let id = id(for: flow, create: false) else { return .allow() }
        lock.lock()
        let wasDeferred = deferred.remove(id) != nil
        let wasPeeking = peeking.remove(id) != nil
        lock.unlock()
        if wasDeferred {
            guard let socket = flow as? NEFilterSocketFlow, var code = decide(socket, id: id) else { return .allow() }
            if code == HUSH_PEEK_OUTBOUND {
                code = readBytes.withUnsafeBytes { hush_ext_first_outbound(id, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
            }
            return dataVerdict(code, flow: flow, id: id)
        }
        if wasPeeking {
            let code = readBytes.withUnsafeBytes { hush_ext_first_outbound(id, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
            return dataVerdict(code, flow: flow, id: id)
        }
        return .allow()
    }

    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int, readBytes: Data) -> NEFilterDataVerdict {
        guard let id = id(for: flow, create: false) else { return .allow() }
        let tcp = (flow as? NEFilterSocketFlow)?.socketProtocol == IPPROTO_TCP
        readBytes.withUnsafeBytes { hush_ext_inbound_dns(id, $0.bindMemory(to: UInt8.self).baseAddress, $0.count, tcp) }
        // Keep reading answers on this DNS flow.
        return NEFilterDataVerdict(passBytes: readBytes.count, peekBytes: dnsPeekBytes)
    }

    override func handleInboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict { .allow() }
    override func handleOutboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict { .allow() }

    override func handle(_ report: NEFilterReport) {
        guard let flow = report.flow, let id = id(for: flow, create: false) else { return }
        let bytesIn = UInt64(report.bytesInboundCount)
        let bytesOut = UInt64(report.bytesOutboundCount)
        switch report.event {
        case .statistics:
            hush_ext_flow_stats(id, bytesIn, bytesOut)
        case .flowClosed:
            hush_ext_flow_closed(id, bytesIn, bytesOut)
            forget(flow)
        default:
            break
        }
    }

    /// Settles a paused flow (called from a Rust thread).
    func resume(flowID: UInt64, allow: Bool) {
        lock.lock()
        let p = paused.removeValue(forKey: flowID)
        lock.unlock()
        guard let p else { return }
        if p.isData {
            let v: NEFilterDataVerdict = allow ? .allow() : .drop()
            v.shouldReport = allow
            resumeFlow(p.flow, with: v)
        } else {
            let v: NEFilterNewFlowVerdict = allow ? .allow() : .drop()
            v.shouldReport = allow
            if allow { v.statisticsReportFrequency = .low }
            resumeFlow(p.flow, with: v)
        }
        if !allow { forget(p.flow) }
    }
}

/// Runs `body` with a C string for `s`, or NULL.
private func withOptionalCString<R>(_ s: String?, _ body: (UnsafePointer<CChar>?) -> R) -> R {
    guard let s else { return body(nil) }
    return s.withCString { body($0) }
}
