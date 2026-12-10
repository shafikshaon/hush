// DNS proxy: relays every DNS query of the Mac to the Rust resolver chain
// (encrypted upstream, fallback, local network for split and local names).
import Foundation
import Network
import NetworkExtension
import os.log

private let dnsLogger = Logger(subsystem: "xyz.shafik.hush.extension", category: "dns")

/// Holds the code that delivers one answer; passed to Rust as an opaque pointer.
private final class ReplyBox {
    let deliver: (Data) -> Void
    init(_ deliver: @escaping (Data) -> Void) { self.deliver = deliver }
}

/// Called by Rust exactly once per query, from any thread.
private func dnsReply(_ ctx: UnsafeMutableRawPointer?, _ bytes: UnsafePointer<UInt8>?, _ len: Int) {
    guard let ctx else { return }
    let box = Unmanaged<ReplyBox>.fromOpaque(ctx).takeRetainedValue()
    box.deliver(bytes.map { Data(bytes: $0, count: len) } ?? Data())
}

/// Hands one query to Rust.
private func resolve(_ query: Data, to endpoint: Network.NWEndpoint?, appToken: Data?, deliver: @escaping (Data) -> Void) {
    let (host, port) = describe(endpoint)
    let ctx = Unmanaged.passRetained(ReplyBox(deliver)).toOpaque()
    let token = appToken ?? Data()
    query.withUnsafeBytes { q in
        token.withUnsafeBytes { t in
            let run = { (h: UnsafePointer<CChar>?) in
                hush_ext_dns_query(q.bindMemory(to: UInt8.self).baseAddress, q.count, h, port,
                                   t.bindMemory(to: UInt8.self).baseAddress, t.count, ctx, dnsReply)
            }
            if let host { host.withCString { run($0) } } else { run(nil) }
        }
    }
}

final class DNSProxyProvider: NEDNSProxyProvider, NEAppProxyUDPFlowHandling {
    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        startHushCore()
        updateSplitDNS()
        dnsLogger.info("DNS proxy started")
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        dnsLogger.info("DNS proxy stopping: \(String(describing: reason), privacy: .public)")
        completionHandler()
    }

    /// Tells Rust which domains the system resolves with specific resolvers (VPNs, company networks).
    private func updateSplitDNS() {
        var lines: [String] = []
        for settings in systemDNSSettings ?? [] {
            guard let domains = settings.matchDomains, let server = settings.servers.first else { continue }
            for d in domains where !d.isEmpty { lines.append("\(d) \(server)") }
        }
        lines.joined(separator: "\n").withCString { hush_ext_dns_split($0) }
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        guard let tcp = flow as? NEAppProxyTCPFlow else { return false }
        tcp.open(withLocalFlowEndpoint: nil) { error in
            if let error {
                dnsLogger.error("TCP DNS flow failed to open: \(error.localizedDescription, privacy: .public)")
                return
            }
            self.readTCP(tcp, buffer: Data())
        }
        return true
    }

    func handleNewUDPFlow(_ flow: NEAppProxyUDPFlow, initialRemoteFlowEndpoint remoteEndpoint: Network.NWEndpoint) -> Bool {
        flow.open(withLocalFlowEndpoint: nil) { error in
            if let error {
                dnsLogger.error("UDP DNS flow failed to open: \(error.localizedDescription, privacy: .public)")
                return
            }
            self.readUDP(flow)
        }
        return true
    }

    private func readUDP(_ flow: NEAppProxyUDPFlow) {
        flow.readDatagrams { pairs, error in
            guard error == nil, let pairs, !pairs.isEmpty else {
                flow.closeReadWithError(nil)
                flow.closeWriteWithError(nil)
                return
            }
            let token = flow.metaData.sourceAppAuditToken
            for (datagram, endpoint) in pairs {
                resolve(datagram, to: endpoint, appToken: token) { answer in
                    flow.writeDatagrams([(answer, endpoint)]) { _ in }
                }
            }
            self.readUDP(flow)
        }
    }

    private func readTCP(_ flow: NEAppProxyTCPFlow, buffer: Data) {
        flow.readData { data, error in
            guard error == nil, let data, !data.isEmpty else {
                flow.closeReadWithError(nil)
                flow.closeWriteWithError(nil)
                return
            }
            var buf = buffer + data
            // DNS over TCP: each message has a 2-byte length prefix.
            while buf.count >= 2 {
                let len = Int(buf[buf.startIndex]) << 8 | Int(buf[buf.startIndex + 1])
                guard buf.count >= 2 + len else { break }
                let query = buf.subdata(in: (buf.startIndex + 2)..<(buf.startIndex + 2 + len))
                buf = buf.subdata(in: (buf.startIndex + 2 + len)..<buf.endIndex)
                resolve(query, to: flow.remoteFlowEndpoint, appToken: flow.metaData.sourceAppAuditToken) { answer in
                    var framed = Data([UInt8(answer.count >> 8 & 0xff), UInt8(answer.count & 0xff)])
                    framed.append(answer)
                    flow.write(framed) { _ in }
                }
            }
            self.readTCP(flow, buffer: buf)
        }
    }
}
