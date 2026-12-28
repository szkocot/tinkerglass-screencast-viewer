import Combine
import Darwin
import dnssd
import Foundation

// DNSServiceResolve can resolve the discovery-only SRV port 0 without connecting.
// All refs and callbacks run on the main queue, and deallocation stops further callbacks.
private func schedule(_ ref: inout DNSServiceRef?, result: DNSServiceErrorType) -> DNSServiceErrorType {
    guard result == 0 else { return result }
    guard let active = ref else { return DNSServiceErrorType(kDNSServiceErr_Unknown) }
    let error = DNSServiceSetDispatchQueue(active, DispatchQueue.main)
    if error != 0 { DNSServiceRefDeallocate(active); ref = nil }
    return error
}

private func stopRef(_ ref: inout DNSServiceRef?) {
    if let active = ref { DNSServiceRefDeallocate(active); ref = nil }
}

private func hasFlag(_ flags: DNSServiceFlags, _ flag: Int) -> Bool {
    flags & DNSServiceFlags(flag) != 0
}

private struct AddressEvent {
    let interface: UInt32
    let ip: String?
    let add: Bool
    let moreComing: Bool
    let error: DNSServiceErrorType
}

private final class AddressQuery {
    private var ref: DNSServiceRef?
    private let receive: (AddressEvent) -> Void

    init(receive: @escaping (AddressEvent) -> Void) { self.receive = receive }

    func start(host: String, interface: UInt32) -> DNSServiceErrorType {
        let result = DNSServiceGetAddrInfo(&ref, DNSServiceFlags(kDNSServiceFlagsForceMulticast),
            interface, DNSServiceProtocol(kDNSServiceProtocol_IPv4), host + ".", {
                _, flags, index, error, _, address, _, context in
                guard let context else { return }
                let query = Unmanaged<AddressQuery>.fromOpaque(context).takeUnretainedValue()
                var ip: String?
                if error == 0, let address, address.pointee.sa_family == sa_family_t(AF_INET) {
                    var v4 = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
                    // in_addr is in network byte order; its four bytes form the canonical numeric address.
                    ip = withUnsafeBytes(of: &v4) { $0.map(String.init).joined(separator: ".") }
                }
                query.receive(AddressEvent(interface: index, ip: ip,
                    add: hasFlag(flags, Int(kDNSServiceFlagsAdd)),
                    moreComing: hasFlag(flags, Int(kDNSServiceFlagsMoreComing)), error: error))
            }, Unmanaged.passUnretained(self).toOpaque())
        return schedule(&ref, result: result)
    }

    func cancel() { stopRef(&ref) }
    deinit { cancel() }
}

private struct ServiceKey: Hashable {
    let interface: UInt32
    let name: String
    let type: String
    let domain: String
}

private final class ServiceResolution {
    private let key: ServiceKey
    private let changed: () -> Void
    private var resolver: DNSServiceRef?
    private var query: AddressQuery?
    private var addresses = BonjourAddresses()
    var sources: [DiscoveredSource] { addresses.sources }

    init(key: ServiceKey, changed: @escaping () -> Void) { self.key = key; self.changed = changed }

    func start() {
        let result = DNSServiceResolve(&resolver, DNSServiceFlags(kDNSServiceFlagsForceMulticast),
            key.interface, key.name, key.type, key.domain, {
                _, _, _, error, _, host, port, length, txt, context in
                guard let context else { return }
                let service = Unmanaged<ServiceResolution>.fromOpaque(context).takeUnretainedValue()
                let next: BonjourAdvertisement?
                if error == 0, let host, let txt, length > 0, length <= 1024 {
                    next = BonjourAdvertisement(host: String(cString: host), srvPort: UInt16(bigEndian: port),
                                                txt: Data(bytes: txt, count: Int(length)))
                } else { next = nil }
                service.apply(next)
            }, Unmanaged.passUnretained(self).toOpaque())
        if schedule(&resolver, result: result) != 0 { apply(nil) }
    }

    private func apply(_ advertisement: BonjourAdvertisement?) {
        guard advertisement != addresses.advertisement || (advertisement != nil && query == nil) else { return }
        query?.cancel(); query = nil
        addresses.update(advertisement)
        changed()
        guard let advertisement else { return }
        let query = AddressQuery { [weak self] event in
            guard let self else { return }
            if event.error != 0 {
                self.apply(nil)
            } else if let ip = event.ip {
                self.addresses.address(ip, add: event.add)
                self.changed()
            }
        }
        self.query = query
        if query.start(host: advertisement.hostname, interface: key.interface) != 0 { apply(nil) }
    }

    func cancel() {
        query?.cancel(); query = nil
        stopRef(&resolver)
        addresses.update(nil)
    }
    deinit { cancel() }
}

// DNS-SD browsing is informational; only a user-selected private numeric endpoint connects.
public final class BonjourDiscovery: ObservableObject {
    @Published public private(set) var sources: [DiscoveredSource] = []
    @Published public private(set) var status = "Looking for goggles…"

    private var browser: DNSServiceRef?
    private var services: [ServiceKey: ServiceResolution] = [:]

    public init() {}

    public func start() {
        guard browser == nil else { return }
        status = "Looking for goggles…"
        let result = DNSServiceBrowse(&browser, 0, 0, BonjourAdvertisement.serviceType, BonjourAdvertisement.domain, {
            _, flags, index, error, name, type, domain, context in
            guard let context else { return }
            let owner = Unmanaged<BonjourDiscovery>.fromOpaque(context).takeUnretainedValue()
            guard error == 0 else { owner.unavailable(); return }
            guard let name, let type, let domain else { return }
            let serviceType = String(cString: type)
            let serviceDomain = String(cString: domain)
            guard serviceType.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: ".")) == BonjourAdvertisement.serviceType,
                  serviceDomain.lowercased() == BonjourAdvertisement.domain else { return }
            owner.browse(ServiceKey(interface: index, name: String(cString: name), type: serviceType, domain: serviceDomain),
                         add: hasFlag(flags, Int(kDNSServiceFlagsAdd)))
        }, Unmanaged.passUnretained(self).toOpaque())
        if schedule(&browser, result: result) != 0 { unavailable() }
    }

    private func browse(_ key: ServiceKey, add: Bool) {
        if add {
            guard services[key] == nil, services.count < 64 else { return }
            let service = ServiceResolution(key: key) { [weak self] in self?.refresh() }
            services[key] = service
            service.start()
        } else {
            services.removeValue(forKey: key)?.cancel()
        }
        refresh()
    }

    private func refresh() {
        let updated = Set(services.values.flatMap(\.sources)).sorted { $0.label < $1.label }
        if updated != sources { sources = updated }
        let message = updated.isEmpty ? "Looking for goggles…" : "\(updated.count) discovered address\(updated.count == 1 ? "" : "es")"
        if status != message { status = message }
    }

    private func unavailable() {
        stop()
        status = "Bonjour unavailable. Check Local Network permission or use a saved address."
    }

    public func restart() { stop(); start() }

    public func stop() {
        stopRef(&browser)
        services.values.forEach { $0.cancel() }
        services.removeAll()
        sources = []
        status = "Looking for goggles…"
    }
    deinit {
        stopRef(&browser)
        services.values.forEach { $0.cancel() }
    }
}

// A saved .local name is resolved afresh, with a bounded wait, each time the user selects it.
// Interface-specific add/remove records are coalesced by numeric endpoint; multiple answers are offered to the user.
public final class LocalAddressLookup {
    private let address: LocalAddress
    private var query: AddressQuery?
    private var deadline: DispatchWorkItem?
    private var settle: DispatchWorkItem?
    private var completion: (([Endpoint]) -> Void)?
    private var results: [UInt32: Set<Endpoint>] = [:]

    public init(address: LocalAddress) { self.address = address }

    public func start(_ completion: @escaping ([Endpoint]) -> Void) {
        cancel()
        self.completion = completion
        let query = AddressQuery { [weak self] event in self?.received(event) }
        self.query = query
        if query.start(host: address.hostname, interface: 0) != 0 { finish(); return }
        let deadline = DispatchWorkItem { [weak self] in self?.finish() }
        self.deadline = deadline
        DispatchQueue.main.asyncAfter(deadline: .now() + 4, execute: deadline)
    }

    private func received(_ event: AddressEvent) {
        guard completion != nil else { return }
        guard event.error == 0 else { finish(); return }
        if let ip = event.ip, let endpoint = address.endpoint(forIPv4: ip) {
            if event.add {
                if results.values.reduce(0, { $0 + $1.count }) < 64 {
                    results[event.interface, default: []].insert(endpoint)
                }
            } else {
                results[event.interface]?.remove(endpoint)
                if results[event.interface]?.isEmpty == true { results.removeValue(forKey: event.interface) }
            }
        }
        if !event.moreComing && !results.isEmpty {
            settle?.cancel()
            let settle = DispatchWorkItem { [weak self] in self?.finish() }
            self.settle = settle
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4, execute: settle)
        }
    }

    private func finish() {
        let endpoints = Set(results.values.flatMap { $0 }).sorted { $0.label < $1.label }
        let reply = completion
        cancel()
        reply?(endpoints)
    }

    public func cancel() {
        completion = nil
        deadline?.cancel(); deadline = nil
        settle?.cancel(); settle = nil
        query?.cancel(); query = nil
        results.removeAll()
    }
    deinit { cancel() }
}
