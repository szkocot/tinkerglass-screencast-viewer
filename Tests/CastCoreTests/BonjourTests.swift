import Foundation
import XCTest
@testable import CastCore

final class BonjourTests: XCTestCase {
    private func txt(_ fields: [String]) -> Data {
        fields.reduce(into: Data()) { data, field in
            data.append(UInt8(field.utf8.count))
            data.append(contentsOf: field.utf8)
        }
    }

    func testKnownLocalNameAndExplicitPortAreStrict() throws {
        let local = try XCTUnwrap(LocalAddress(" GOGGLES-ABC.local.:47809 "))
        XCTAssertEqual(local.hostname, "goggles-abc.local")
        XCTAssertEqual(local.port, 47809)
        XCTAssertEqual(local.label, "goggles-abc.local:47809")
        XCTAssertEqual(LocalAddress("goggles.local:47800")?.label, "goggles.local")
        for invalid in ["goggles", "goggles.local.example", "other.example", "goggles..local", "foo.local..",
                        "http://goggles.local", "goggles.local/path", "user@goggles.local", "foo bar.local",
                        "-foo.local", "foo-.local", "_foo.local", "føø.local", "goggles.local:0", "goggles.local:65536",
                        "goggles.local:+42", "goggles.local: 42", String(repeating: "a", count: 64) + ".local"] {
            XCTAssertNil(SourceAddress(invalid), invalid)
        }
        // Keep the historical numeric parser and numeric loopback test endpoints intact.
        XCTAssertEqual(SourceAddress("127.0.0.1:5000")?.endpoint, Endpoint("127.0.0.1:5000"))
        XCTAssertEqual(SourceAddress("8.8.8.8")?.endpoint, Endpoint("8.8.8.8"))
        XCTAssertNil(Endpoint("goggles.local"))
    }

    func testResolvedAddressesPinNumericRFC1918Only() throws {
        let local = try XCTUnwrap(LocalAddress("goggles.local:47809"))
        for ip in ["10.0.0.1", "172.16.0.1", "172.31.255.254", "192.168.4.1"] {
            let endpoint = try XCTUnwrap(local.endpoint(forIPv4: ip))
            XCTAssertEqual(endpoint.host, ip)
            XCTAssertEqual(endpoint.port, 47809)
        }
        for ip in ["0.0.0.0", "127.0.0.1", "169.254.1.1", "100.64.10.1", "172.15.0.1",
                   "172.32.0.1", "192.169.4.1", "8.8.8.8", "::ffff:192.168.4.1", "fe80::1",
                   "goggles.local", "192.168.4.1:1234", "192.168.4.999"] {
            XCTAssertNil(local.endpoint(forIPv4: ip), ip)
        }
    }

    func testVersionOneAdvertisementUsesScreenCastPortNotSRV() throws {
        let advertisement = try XCTUnwrap(BonjourAdvertisement(host: "My-Goggles.local.",
            srvPort: 0, txt: txt(["txtvers=1", "id=abc123", "extra=field"])))
        XCTAssertEqual(advertisement.hostname, "my-goggles.local")
        XCTAssertEqual(advertisement.deviceID, "abc123")
        let source = try XCTUnwrap(advertisement.source(forIPv4: "192.168.60.2"))
        XCTAssertEqual(source.endpoint, Endpoint("192.168.60.2:47800"))
        XCTAssertNil(advertisement.source(forIPv4: "127.0.0.1"))
        for srvPort: UInt16 in [1, 47800, 47803, 65535] {
            XCTAssertNil(BonjourAdvertisement(host: "my-goggles.local", srvPort: srvPort,
                                              txt: txt(["txtvers=1", "id=abc123"])))
        }
    }

    func testMalformedTXTAndNonLocalHostnameAreRejected() {
        for fields in [[], ["id=abc123"], ["txtvers=1"], ["txtvers=2", "id=abc123"],
                       ["txtvers=1", "id=abcdef012345"], ["txtvers=1", "id=zzz123"], ["txtvers=1", "id=ABC123"],
                       ["txtvers=1", "txtvers=2", "id=abc123"], ["txtvers=1", "id=abc123", "ID=def456"]] {
            XCTAssertNil(BonjourAdvertisement(host: "goggles.local.", srvPort: 0, txt: txt(fields)), fields.description)
        }
        var truncated = txt(["txtvers=1", "id=abc123"])
        truncated.append(9); truncated.append(65)
        XCTAssertNil(BonjourAdvertisement(host: "goggles.local", srvPort: 0, txt: truncated))
        XCTAssertNil(BonjourAdvertisement(host: "goggles.example", srvPort: 0, txt: txt(["txtvers=1", "id=abc123"])))
        XCTAssertNil(BonjourAdvertisement(host: "goggles.local:9999", srvPort: 0, txt: txt(["txtvers=1", "id=abc123"])))
    }

    func testAddressChangesAndGoodbyesDoNotLeaveStaleEndpoints() throws {
        let first = try XCTUnwrap(BonjourAdvertisement(host: "goggles.local.", srvPort: 0, txt: txt(["txtvers=1", "id=abc123"])))
        let renamed = try XCTUnwrap(BonjourAdvertisement(host: "new-name.local.", srvPort: 0, txt: txt(["txtvers=1", "id=abc123"])))
        var record = BonjourAddresses()
        record.update(first)
        record.address("192.168.4.1", add: true)
        record.address("192.168.4.1", add: true)
        record.address("8.8.8.8", add: true)
        record.address("192.168.60.2", add: true)
        XCTAssertEqual(Set(record.sources.map(\.endpoint)), Set([Endpoint("192.168.4.1")!, Endpoint("192.168.60.2")!]))
        record.update(first)
        XCTAssertEqual(record.sources.count, 2)
        record.address("192.168.4.1", add: false)
        XCTAssertEqual(record.sources.map(\.endpoint), [Endpoint("192.168.60.2")!])
        record.update(renamed)
        XCTAssertTrue(record.sources.isEmpty)
        record.address("10.1.1.1", add: true)
        XCTAssertEqual(record.sources.first?.hostname, "new-name.local")
        record.update(nil)
        record.address("192.168.4.1", add: true)
        XCTAssertTrue(record.sources.isEmpty)
    }
}
