import Foundation

// Endpoint stays numeric-only; names are saved as user intent and resolved before a Receiver is created.
public enum SourceAddress: Hashable {
    case ipv4(Endpoint)
    case local(LocalAddress)

    public init?(_ text: String) {
        if let endpoint = Endpoint(text) { self = .ipv4(endpoint) }
        else if let local = LocalAddress(text) { self = .local(local) }
        else { return nil }
    }

    public var label: String {
        switch self {
        case .ipv4(let endpoint): return endpoint.label
        case .local(let local): return local.label
        }
    }

    public var endpoint: Endpoint? {
        if case .ipv4(let endpoint) = self { return endpoint }
        return nil
    }
}

public struct LocalAddress: Hashable {
    public let hostname: String
    public let port: UInt16
    public var label: String { port == Endpoint.defaultPort ? hostname : "\(hostname):\(port)" }

    public init?(_ text: String) {
        let parts = text.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ":", omittingEmptySubsequences: false)
        guard (1...2).contains(parts.count) else { return nil }
        var name = String(parts[0])
        if name.hasSuffix(".") { name.removeLast() }
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count == 2, labels[1].lowercased() == "local",
              let label = labels.first, (1...63).contains(label.utf8.count),
              label.first != "-", label.last != "-",
              label.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 45 }) else { return nil }
        hostname = name.lowercased()
        if parts.count == 2 {
            guard !parts[1].isEmpty, parts[1].utf8.allSatisfy({ (48...57).contains($0) }),
                  let p = UInt16(parts[1]), p > 0 else { return nil }
            port = p
        } else { port = Endpoint.defaultPort }
    }

    // Only the *new* DNS/mDNS paths accept RFC 1918 addresses. Never send a hostname to a Receiver.
    public func endpoint(forIPv4 ip: String) -> Endpoint? {
        guard !ip.contains(":"), let endpoint = Endpoint("\(ip):\(port)") else { return nil }
        let bytes = endpoint.host.split(separator: ".").compactMap { UInt8($0) }
        guard bytes.count == 4,
              bytes[0] == 10 || (bytes[0] == 172 && (16...31).contains(bytes[1])) ||
              (bytes[0] == 192 && bytes[1] == 168) else { return nil }
        return endpoint
    }
}

public struct DiscoveredSource: Hashable {
    public let hostname: String
    public let deviceID: String
    public let endpoint: Endpoint
    public var label: String { "\(hostname) · \(endpoint.label) · id \(deviceID)" }
}

// Network PR #6: the service is discovery-only; the advertised port never controls Screen Cast.
struct BonjourAdvertisement: Equatable {
    static let serviceType = "_tinkerglass._tcp"
    static let domain = "local."
    private let address: LocalAddress
    let deviceID: String
    var hostname: String { address.hostname }

    init?(host: String, srvPort: UInt16, txt: Data) {
        guard srvPort == 0, !host.contains(":"), let address = LocalAddress(host), txt.count <= 1024 else { return nil }
        let bytes = Array(txt)
        var fields: [String: String] = [:]
        var offset = 0
        while offset < bytes.count {
            let count = Int(bytes[offset])
            offset += 1
            guard count <= bytes.count - offset else { return nil }
            let field = bytes[offset..<(offset + count)]
            offset += count
            guard let equal = field.firstIndex(of: UInt8(ascii: "=")),
                  let key = String(bytes: field[..<equal], encoding: .ascii)?.lowercased(),
                  key == "txtvers" || key == "id" else { continue }
            guard fields[key] == nil, let value = String(bytes: field[field.index(after: equal)...], encoding: .ascii) else { return nil }
            fields[key] = value
        }
        guard fields["txtvers"] == "1", let id = fields["id"], id.utf8.count == 6,
              id.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else { return nil }
        self.address = address
        deviceID = id
    }

    func source(forIPv4 ip: String) -> DiscoveredSource? {
        address.endpoint(forIPv4: ip).map { DiscoveredSource(hostname: hostname, deviceID: deviceID, endpoint: $0) }
    }
}

// One DNS-SD resolution on one interface. Goodbye/renames invalidate old addresses.
struct BonjourAddresses {
    private(set) var advertisement: BonjourAdvertisement?
    private var entries: Set<DiscoveredSource> = []
    var sources: [DiscoveredSource] { entries.sorted { $0.label < $1.label } }

    mutating func update(_ next: BonjourAdvertisement?) {
        guard next != advertisement else { return }
        advertisement = next
        entries.removeAll()
    }

    mutating func address(_ ip: String, add: Bool) {
        guard let source = advertisement?.source(forIPv4: ip) else { return }
        if add {
            if entries.count < 64 { entries.insert(source) }
        } else { entries.remove(source) }
    }
}
