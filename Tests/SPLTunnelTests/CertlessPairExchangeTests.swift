// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import Crypto
import Foundation
import Security
import Testing
@testable import SPLTunnel

@Suite(
    "CertlessPairExchange",
    .serialized,
    .enabled(if: IdentityAssemblyCapability.isAvailable, "\(IdentityAssemblyCapability.reason)")
)
struct CertlessPairExchangeTests {
    @Test func sendsPairPostOverCertlessTLSMux() async throws {
        // proto/pairing.md:105-115 governs the CSR/device-label post; current journal interop carries the nonce in this mux request query.
        let fixture = try TestCA.make()
        let body = Data(#"{"csr":"csr-pem","device_label":"test phone"}"#.utf8)
        let request = CertlessPairExchange.encodeRequest(
            host: "127.0.0.1",
            path: "/app/network/pair?token=0123456789abcdef0123456789abcdef",
            jsonBody: body
        )
        let server = PairingMuxServer(
            bundle: fixture,
            response: PairingHTTPServerResponse(status: 200, body: Data(#"{"ok":true}"#.utf8))
        )
        try await server.start()
        let port = await server.port

        let exchange = CertlessPairExchange()
        let attempt = try await exchange.prepare(
            host: "127.0.0.1",
            port: port,
            caFingerprintBytes: try Self.caCertificateFingerprintPrefix(bundle: fixture),
            unpinnedInterface: false
        )
        let response = try await attempt.send(requestBytes: request)
        await attempt.close()
        await server.waitForClosedConnectionCount(1)
        let observed = try #require(await server.lastRequest)
        await server.stop()

        #expect(response.status == 200)
        #expect(response.body == Data(#"{"ok":true}"#.utf8))
        #expect(observed.method == "POST")
        #expect(observed.path == "/app/network/pair?token=0123456789abcdef0123456789abcdef")
        let json = try #require(JSONSerialization.jsonObject(with: observed.body) as? [String: String])
        #expect(json["csr"] == "csr-pem")
        #expect(json["device_label"] == "test phone")
        #expect(json["nonce"] == nil)
    }

    // proto/session.md § 7: an alert read after the client confirmed the journal and sent its
    // Finished is the journal's own. A journal with no pairing window open demands a client
    // certificate, which a pairing device does not have yet. Falsified by a client that reports
    // that refusal as a connection that failed or dropped, on any run.
    @Test func aJournalDemandingAClientCertificateReadsAsNoPairingWindowEveryRun() async throws {
        var endings: [String: Int] = [:]
        for _ in 0..<25 {
            let fixture = try TestCA.make()
            let server = TLSEchoServer(bundle: fixture, mode: .mux)
            try await server.start()
            let ending = await Self.pairEnding(port: await server.port, bundle: fixture)
            endings[ending, default: 0] += 1
            await server.stop()
        }
        #expect(endings == ["\(CertlessPairError.pairingWindowClosed)": 25], "\(endings)")
    }

    // The negative twin. Falsified by reading a journal that completes the handshake and then
    // closes without an alert as a closed pairing window: it said nothing.
    @Test func aJournalThatClosesWithoutAnAlertIsNotAClosedPairingWindow() async throws {
        var endings: [String: Int] = [:]
        for _ in 0..<25 {
            let fixture = try TestCA.make()
            let server = TLSEchoServer(bundle: fixture, requiresClientCertificate: false, mode: .closeAfterHandshake)
            try await server.start()
            let ending = await Self.pairEnding(port: await server.port, bundle: fixture)
            endings[ending, default: 0] += 1
            await server.stop()
        }
        #expect(endings["\(CertlessPairError.pairingWindowClosed)"] == nil, "\(endings)")
        #expect(endings["paired"] == nil, "\(endings)")
    }

    // Only the status Network.framework gives certificate required (116) is the closed-window
    // refusal. Falsified by reading any other alert the journal sends, or a failure that is not
    // a received alert, as a closed pairing window.
    @Test func onlyTheCertificateRequiredAlertIsAClosedPairingWindow() {
        #expect(CertlessPairExchange.isCertificateRequiredAlert(TLSPeerAlert(status: errSSLPeerCertUnknown)))
        for status in [errSSLPeerAccessDenied, errSSLPeerInternalError, errSSLPeerHandshakeFail, errSSLFatalAlert] {
            #expect(!CertlessPairExchange.isCertificateRequiredAlert(TLSPeerAlert(status: status)), "status \(status)")
        }
        #expect(!CertlessPairExchange.isCertificateRequiredAlert(InnerTLSError.receiveFailed("closed")))
        #expect(!CertlessPairExchange.isCertificateRequiredAlert(CertlessPairError.closedBeforeStatus))
    }

    private static func pairEnding(port: Int, bundle: TestCA.Bundle) async -> String {
        do {
            let attempt = try await CertlessPairExchange().prepare(
                host: "127.0.0.1",
                port: port,
                caFingerprintBytes: try caCertificateFingerprintPrefix(bundle: bundle),
                unpinnedInterface: false
            )
            defer { Task { await attempt.close() } }
            _ = try await attempt.send(requestBytes: CertlessPairExchange.encodeRequest(
                host: "127.0.0.1",
                path: "/app/network/pair?token=0123456789abcdef0123456789abcdef",
                jsonBody: Data("{}".utf8)
            ))
            return "paired"
        } catch {
            return "\(error)"
        }
    }

    @Test func rejectsChunkedAndRequiresContentLength() throws {
        let chunked = Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".utf8)
        let missingLength = Data("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}".utf8)

        expectCertlessPairError(.malformedResponse) {
            _ = try CertlessPairExchange.parseResponse(chunked)
        }
        expectCertlessPairError(.malformedResponse) {
            _ = try CertlessPairExchange.parseResponse(missingLength)
        }
    }

    private static func caCertificateFingerprintPrefix(bundle: TestCA.Bundle) throws -> [UInt8] {
        let certificate = try #require(try CertChain.certificates(fromPEM: bundle.caCertificatePEM).first)
        let der = SecCertificateCopyData(certificate) as Data
        return Array(SHA256.hash(data: der).prefix(16))
    }

    private func expectCertlessPairError(_ expected: CertlessPairError, _ operation: () throws -> Void) {
        do {
            try operation()
            Issue.record("Expected \(expected)")
        } catch let error as CertlessPairError {
            #expect(error == expected)
        } catch {
            Issue.record("Expected \(expected), got \(error)")
        }
    }
}

@Suite("CertlessPairExchange Parser")
struct CertlessPairExchangeParserTests {
    @Test func parseResponseReturnsNilUntilCompleteBody() throws {
        let response = Data("HTTP/1.1 201 Created\r\nContent-Length: 5\r\n\r\nhello".utf8)

        #expect(try CertlessPairExchange.parseResponse(Data(response.prefix(32))) == nil)
        #expect(try CertlessPairExchange.parseResponse(Data(response.prefix(46))) == nil)
        let parsed = try #require(try CertlessPairExchange.parseResponse(response))
        #expect(parsed.status == 201)
        #expect(parsed.body == Data("hello".utf8))
    }

    @Test func parseResponseRejectsMalformedStatusLine() {
        let malformed = Data("SPL/1.0 200 OK\r\nContent-Length: 0\r\n\r\n".utf8)

        #expect(throws: CertlessPairError.malformedResponse) {
            _ = try CertlessPairExchange.parseResponse(malformed)
        }
    }
}
