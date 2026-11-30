// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import Crypto
import Foundation
import Testing
@testable import SPLTunnel

private let pairClientInfo = SPLClientInfo(userAgent: "spl-swift-tests/1")
private let pairClientRelayHost = "pairclient-relay.test"

@Suite("PairClient Direct", .serialized)
struct PairClientDirectTests {
    @Test func candidateExhaustionOrderRemembersCAFingerprintMismatch() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
            PairCandidate(address: "192.168.0.30", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .error(FakeLANPairError.unreachable),
            .error(InnerTLSError.caFingerprintMismatch),
            .error(FakeLANPairError.unreachable),
            .error(FakeLANPairError.unreachable),
            .error(FakeLANPairError.unreachable),
            .error(FakeLANPairError.unreachable),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        await expectPairError(.lanCandidatesExhausted(sawCAFingerprintMismatch: true)) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint,
                orderCandidates: { Array($0.reversed()) }
            )
        }

        let prepares = await transport.prepares
        // Every private address is dialled on the local interfaces first, then all of them again
        // on the system's own route.
        let order = ["192.168.0.30", "192.168.0.20", "192.168.0.10"]
        #expect(prepares.map(\.host) == order + order)
        #expect(prepares.map(\.unpinnedInterface) == [false, false, false, true, true, true])
        #expect(await transport.requests.isEmpty)
    }

    @Test func validPermutationControlsCandidateOrder() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
            PairCandidate(address: "192.168.0.30", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .response(status: 200, body: try Self.pairResponseData(bundle: fixture)),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        _ = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint,
            orderCandidates: { Array($0.reversed()) }
        )

        #expect(await transport.prepares.map(\.host) == ["192.168.0.30"])
        #expect(await transport.requestCount == 1)
        #expect(await transport.closeCount == 1)
    }

    @Test func invalidCandidateOrdersFallBackToCanonicalUniqueOrder() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let canonical = [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ]
        let cases: [[PairCandidate]] = [
            canonical + [PairCandidate(address: "192.168.0.30", port: 7657)],
            [canonical[1]],
            [canonical[1], canonical[1]],
            [canonical[1], PairCandidate(address: "192.168.0.30", port: 7657)],
        ]

        for requestedOrder in cases {
            let fixture = try TestCA.make()
            let transport = FakeLANPairTransport(outcomes: [
                .response(status: 200, body: try Self.pairResponseData(bundle: fixture)),
            ])
            let client = PairClient(
                session: Self.relayFailureSession(status: 503),
                lanTransport: transport,
                clientInfo: pairClientInfo
            )
            let pairURL = try Self.directPairURL(candidates: canonical)

            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint,
                orderCandidates: { _ in requestedOrder }
            )

            #expect(await transport.prepares.map(\.host) == ["192.168.0.10"])
            #expect(await transport.requestCount == 1)
            #expect(await transport.closeCount == 1)
        }
    }

    @Test func duplicateCandidatesCoalesceBeforeOrdering() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let first = PairCandidate(address: "192.168.0.10", port: 7657)
        let second = PairCandidate(address: "192.168.0.20", port: 7657)
        let pairURL = try Self.directPairURL(candidates: [first, first, second])
        let transport = FakeLANPairTransport(outcomes: [
            .response(status: 200, body: try Self.pairResponseData(bundle: fixture)),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        _ = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint,
            orderCandidates: { candidates in
                #expect(candidates == [first, second])
                return Array(candidates.reversed())
            }
        )

        #expect(await transport.prepares.map(\.host) == ["192.168.0.20"])
        #expect(await transport.requestCount == 1)
    }

    @Test func preRequestRetryReusesOneMaterialAndSerializedBody() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let material = PairingMaterialSpy()
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .error(FakeLANPairError.unreachable),
            .attempt(.response(status: 200, body: try Self.pairResponseData(bundle: fixture))),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo,
            materialGenerator: material.generate
        )

        _ = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint
        )

        #expect(material.generationCount == 1)
        #expect(material.generatedPrivateKeys == ["key-1"])
        #expect(await transport.prepares.map(\.host) == ["192.168.0.10", "192.168.0.20"])
        #expect(await transport.requestCount == 1)
        let request = try #require(await transport.requests.first)
        let parsed = try Self.parseRequest(request.requestBytes)
        let expectedBody = try PairClient.encodePairRequestBody(csrPEM: "csr-1", deviceLabel: "test phone")
        #expect(parsed.body == expectedBody)
        let json = try #require(JSONSerialization.jsonObject(with: parsed.body) as? [String: String])
        #expect(json["csr"] == "csr-1")
        #expect(json["platform"] == nil)
    }

    // proto/pairing.md §5: the optional `platform` hint rides the pair body
    // when the consuming app supplies one, and is absent when it does not.
    @Test func directPairSendsTheConsumersPlatformHint() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let material = PairingMaterialSpy()
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .attempt(.response(status: 200, body: try Self.pairResponseData(bundle: fixture))),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: SPLClientInfo(userAgent: "spl-swift-tests/1", platform: .ios),
            materialGenerator: material.generate
        )

        _ = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint
        )

        let request = try #require(await transport.requests.first)
        let parsed = try Self.parseRequest(request.requestBytes)
        let json = try #require(JSONSerialization.jsonObject(with: parsed.body) as? [String: String])
        #expect(json == ["csr": "csr-1", "device_label": "test phone", "platform": "ios"])
    }

    @Test func genericPreRequestFailurePreservesUnderlyingError() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .error(FakeLANPairError.unreachable),
            .error(FakeLANPairError.unreachable),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        do {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
            Issue.record("Expected lanRequestFailed")
        } catch let error as PairError {
            guard case .lanRequestFailed(let underlying) = error else {
                Issue.record("Expected lanRequestFailed, got \(error)")
                return
            }
            guard let underlying else {
                Issue.record("Expected underlying error")
                return
            }
            #expect((underlying as? FakeLANPairError) == .unreachable)
        } catch {
            Issue.record("Expected PairError, got \(error)")
        }

        #expect(await transport.prepares.map(\.host) == ["192.168.0.10", "192.168.0.10"])
        #expect(await transport.requests.isEmpty)
    }

    @Test func perCandidateDialTimeoutAdvancesToNextCandidate() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .hang,
            .attempt(.response(status: 200, body: try Self.pairResponseData(bundle: fixture))),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo,
            directDialTimeout: .milliseconds(50)
        )

        let start = ContinuousClock.now
        _ = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint
        )
        let elapsed = start.duration(to: .now)

        #expect(elapsed < .seconds(5), "a bounded candidate must not wait out the fake's 60s hang")
        #expect(await transport.prepares.map(\.host) == ["192.168.0.10", "192.168.0.20"])
        #expect(await transport.requestCount == 1)
    }

    @Test func silentAddressesFailInAboutOneDialTimeoutNotOnePerDial() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "10.203.77.241", port: 7657),
            PairCandidate(address: "10.203.77.242", port: 7657),
            PairCandidate(address: "10.203.77.243", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: Array(repeating: .hang, count: 6))
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo,
            directDialTimeout: .milliseconds(400),
            directDialStagger: .milliseconds(20)
        )

        let start = ContinuousClock.now
        await expectPairError(.lanCandidatesExhausted(sawCAFingerprintMismatch: false)) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }
        let elapsed = start.duration(to: .now)

        // One dial after another would take six timeouts (2.4 s); staggered, the last dial
        // starts 0.1 s in and times out 0.4 s later.
        #expect(elapsed < .milliseconds(1_200), "silent addresses waited \(elapsed)")
        let prepares = await transport.prepares
        let order = ["10.203.77.241", "10.203.77.242", "10.203.77.243"]
        #expect(prepares.map(\.host) == order + order)
        #expect(prepares.map(\.unpinnedInterface) == [false, false, false, true, true, true])
        #expect(await transport.requests.isEmpty)
    }

    @Test func aLaterAddressThatAnswersWinsWhileAnEarlierOneIsSilent() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .hang,
            .attempt(.response(status: 200, body: try Self.pairResponseData(bundle: fixture))),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo,
            directDialStagger: .milliseconds(20)
        )

        let start = ContinuousClock.now
        let pairing = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint
        )
        let elapsed = start.duration(to: .now)

        #expect(elapsed < .seconds(2), "the answering address waited behind a silent one for \(elapsed)")
        #expect(pairing.localEndpoints.first?.host == "192.168.0.20")
        #expect(await transport.requests.map(\.host) == ["192.168.0.20"])
    }

    @Test func aSecondConnectionThatComesUpIsClosedWithoutARequest() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let body = try Self.pairResponseData(bundle: fixture)
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .delayed(.milliseconds(300), .response(status: 200, body: body)),
            .attempt(.response(status: 200, body: body)),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo,
            directDialStagger: .milliseconds(20)
        )

        _ = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint
        )

        // At most one pair request across the link (proto/pairing.md, multi-candidate form),
        // and the connection that came up second is closed, not left open on the journal.
        #expect(await transport.requests.map(\.host) == ["192.168.0.20"])
        #expect(await transport.prepares.count == 2)
        #expect(await transport.closeCount == 2)
    }

    @Test func aJournalThatAnswersWithinTheStaggerIsTheOnlyConnection() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .delayed(.milliseconds(50), .response(status: 200, body: try Self.pairResponseData(bundle: fixture))),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        _ = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint
        )

        #expect(await transport.prepares.map(\.host) == ["192.168.0.10"])
        #expect(await transport.requestCount == 1)
        #expect(await transport.closeCount == 1)
    }

    @Test func aOneAddressLinkReportsItsLastDialsErrorWhicheverFinishesLast() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        // The local-interface dial is silent and finishes last; the system-route dial fails first.
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .hang,
            .error(CertlessPairError.closedBeforeStatus),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo,
            directDialTimeout: .milliseconds(300),
            directDialStagger: .milliseconds(20)
        )

        await expectPairError(.lanClosedBeforeResponse) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }
    }

    @Test func cancellingPairingStopsTheRaceWithoutDiallingTheRest() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
            PairCandidate(address: "192.168.0.30", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: Array(repeating: .hang, count: 6))
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo,
            directDialStagger: .seconds(2)
        )

        let task = Task {
            try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }
        try await Task.sleep(for: .milliseconds(100))
        task.cancel()
        do {
            _ = try await task.value
            Issue.record("Expected CancellationError")
        } catch is CancellationError {
        } catch {
            Issue.record("Expected CancellationError, got \(error)")
        }

        #expect(await transport.prepares.map(\.host) == ["192.168.0.10"])
        #expect(await transport.requests.isEmpty)
    }

    @Test func localNetworkDeniedNamesTheCauseOnAOneAddressLink() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.4.61", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .error(InnerTLSError.localNetworkDenied),
            .error(InnerTLSError.localNetworkDenied),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        await expectPairError(.localNetworkDenied) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }
    }

    @Test func localNetworkDeniedOutranksSilentAddressesButNotAnotherJournal() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.4.61", port: 7657),
            PairCandidate(address: "10.0.0.5", port: 7657),
        ])
        let denied = FakeLANPairTransport(prepareOutcomes: [
            .error(InnerTLSError.localNetworkDenied),
            .error(FakeLANPairError.unreachable),
            .error(InnerTLSError.localNetworkDenied),
            .error(FakeLANPairError.unreachable),
        ])
        let deniedClient = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: denied,
            clientInfo: pairClientInfo
        )
        await expectPairError(.localNetworkDenied) {
            _ = try await deniedClient.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }

        let mismatched = FakeLANPairTransport(prepareOutcomes: [
            .error(InnerTLSError.localNetworkDenied),
            .error(InnerTLSError.caFingerprintMismatch),
            .error(InnerTLSError.localNetworkDenied),
            .error(FakeLANPairError.unreachable),
        ])
        let mismatchedClient = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: mismatched,
            clientInfo: pairClientInfo
        )
        await expectPairError(.lanCandidatesExhausted(sawCAFingerprintMismatch: true)) {
            _ = try await mismatchedClient.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }
    }

    @Test func perCandidateDialTimeoutFailsFastWhenNoCandidatesRemain() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .hang,
            .hang,
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo,
            directDialTimeout: .milliseconds(50)
        )

        let start = ContinuousClock.now
        do {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
            Issue.record("Expected lanRequestFailed")
        } catch let error as PairError {
            guard case .lanRequestFailed = error else {
                Issue.record("Expected lanRequestFailed, got \(error)")
                return
            }
        } catch {
            Issue.record("Expected PairError, got \(error)")
        }
        let elapsed = start.duration(to: .now)

        #expect(elapsed < .seconds(5), "a bounded candidate must not wait out the fake's 60s hang")
        #expect(await transport.prepares.map(\.host) == ["192.168.0.10", "192.168.0.10"])
        #expect(await transport.requests.isEmpty)
    }

    @Test func immediateWriteThrowAfterRequestCommitIsTerminal() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .error(FakeLANPairError.unreachable),
            .response(status: 200, body: Data()),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        await expectPairError(.lanRequestFailed(underlying: nil)) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }

        #expect(await transport.prepares.map(\.host) == ["192.168.0.10"])
        #expect(await transport.requestCount == 1)
        #expect(await transport.closeCount == 1)
    }

    @Test func genericCommittedSendFailurePreservesUnderlyingError() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .error(FakeLANPairError.unreachable),
            .response(status: 200, body: Data()),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        do {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
            Issue.record("Expected lanRequestFailed")
        } catch let error as PairError {
            guard case .lanRequestFailed(let underlying) = error else {
                Issue.record("Expected lanRequestFailed, got \(error)")
                return
            }
            guard let underlying else {
                Issue.record("Expected underlying error")
                return
            }
            #expect((underlying as? FakeLANPairError) == .unreachable)
        } catch {
            Issue.record("Expected PairError, got \(error)")
        }

        #expect(await transport.prepares.map(\.host) == ["192.168.0.10"])
        #expect(await transport.requestCount == 1)
        #expect(await transport.closeCount == 1)
    }

    @Test func caFingerprintMismatchAfterRequestCommitIsTerminalWithMappedError() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .error(InnerTLSError.caFingerprintMismatch),
            .response(status: 200, body: Data()),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        await expectPairError(.lanCAFingerprintMismatch) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }

        #expect(await transport.prepares.map(\.host) == ["192.168.0.10"])
        #expect(await transport.requestCount == 1)
        #expect(await transport.closeCount == 1)
    }

    @Test func cancellationAfterRequestCommitPropagatesAndIsTerminal() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .error(CancellationError()),
            .response(status: 200, body: Data()),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        do {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
            Issue.record("expected cancellation")
        } catch is CancellationError {
            // Cancellation must remain observable to the caller after the request commit.
        } catch {
            Issue.record("expected CancellationError, got \(error)")
        }

        #expect(await transport.prepares.map(\.host) == ["192.168.0.10"])
        #expect(await transport.requestCount == 1)
        #expect(await transport.closeCount == 1)
    }

    @Test func singleCandidateExhaustionRethrowsRawError() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        // A different journal answering on the local network outranks the same address not
        // answering on the system's own route.
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .error(InnerTLSError.caFingerprintMismatch),
            .error(FakeLANPairError.unreachable),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        await expectPairError(.lanCAFingerprintMismatch) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }
    }

    // A journal reached only through a VPN: the dial bound to the local network's interfaces has
    // no path, and the same address pairs on the system's own route. Falsified by a pairing
    // dial that never leaves the local interfaces.
    @Test func aPrivateAddressWithNoLocalPathPairsOnTheSystemRoute() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .error(SessionError.unreachable),
            .attempt(.response(status: 200, body: try Self.pairResponseData(bundle: fixture))),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        _ = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint
        )

        let prepares = await transport.prepares
        #expect(prepares.map(\.host) == ["192.168.0.10", "192.168.0.10"])
        #expect(prepares.map(\.unpinnedInterface) == [false, true])
        #expect(await transport.requestCount == 1)
    }

    // Only a private address can differ by route, so any other address is dialled once.
    @Test func anAddressThatIsNotPrivateIsDialledOnce() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "203.0.113.10", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .error(FakeLANPairError.unreachable),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        do {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
            Issue.record("Expected lanRequestFailed")
        } catch let error as PairError {
            #expect(error == .lanRequestFailed(underlying: nil))
        }

        #expect(await transport.prepares == [
            FakeLANPrepare(host: "203.0.113.10", port: 7657, caFingerprintBytes: pairURL.caFingerprintBytes),
        ])
    }

    // The journal's own answer that no pairing window is open ends the link: no other address
    // of the same journal is dialled, and the owner is not told the journal is unreachable.
    @Test func aJournalWithNoPairingWindowEndsTheLinkBeforeAnyRequest() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(prepareOutcomes: [
            .error(CertlessPairError.pairingWindowClosed),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        await expectPairError(.pairingWindowClosed) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }

        #expect(await transport.prepares.map(\.host) == ["192.168.0.10"])
        #expect(await transport.requests.isEmpty)
    }

    // The refusal usually lands after the request was written. It still reads as a closed
    // window, not as a connection that dropped.
    @Test func aJournalWithNoPairingWindowReadsAsClosedAfterTheRequestToo() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .error(CertlessPairError.pairingWindowClosed),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        await expectPairError(.pairingWindowClosed) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }

        #expect(await transport.prepares.map(\.host) == ["192.168.0.10"])
        #expect(await transport.requestCount == 1)
    }

    @Test func nonceExpiredShortCircuitsCandidateLoop() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .response(status: 410, body: Data()),
            .error(FakeLANPairError.unreachable),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        await expectPairError(.nonceExpired) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }

        #expect(await transport.requestCount == 1)
    }

    @Test func closedBeforeStatusAfterRequestIsTerminal() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let responseBody = try Self.pairResponseData(bundle: fixture)
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .error(CertlessPairError.closedBeforeStatus),
            .response(status: 200, body: responseBody),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        await expectPairError(.lanClosedBeforeResponse) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }

        #expect(await transport.prepares.map(\.host) == ["192.168.0.10"])
        #expect(await transport.requestCount == 1)
        #expect(await transport.closeCount == 1)
    }

    @Test func singleCandidateClosedBeforeStatusRethrowsLANClosedBeforeResponse() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .error(CertlessPairError.closedBeforeStatus),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        do {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
            Issue.record("Expected lanClosedBeforeResponse")
        } catch let error as PairError {
            #expect(error == .lanClosedBeforeResponse)
            #expect(error != .pairingWindowClosed)
        } catch {
            Issue.record("Expected lanClosedBeforeResponse, got \(error)")
        }

        #expect(await transport.requestCount == 1)
    }

    @Test func allCandidatesClosedBeforeStatusStopsAfterFirstCommittedRequest() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .error(CertlessPairError.closedBeforeStatus),
            .error(CertlessPairError.closedBeforeStatus),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        await expectPairError(.lanClosedBeforeResponse) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }

        #expect(await transport.prepares.map(\.host) == ["192.168.0.10"])
        #expect(await transport.requestCount == 1)
        #expect(await transport.closeCount == 1)
    }

    @Test func malformedCertlessPairResponseAfterRequestCommitIsTerminalWithMappedError() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
            PairCandidate(address: "192.168.0.20", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .error(CertlessPairError.malformedResponse),
            .response(status: 200, body: Data()),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        await expectPairError(.lanResponseInvalid(status: nil)) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }

        #expect(await transport.prepares.map(\.host) == ["192.168.0.10"])
        #expect(await transport.requestCount == 1)
        #expect(await transport.closeCount == 1)
    }

    @Test func responseErrorAfterRequestCommitIsTerminalWithMappedError() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let cases: [(status: Int, body: Data, expected: PairError)] = [
            (200, Data(), .lanResponseInvalid(status: 200)),
            (400, Data(), .lanResponseInvalid(status: 400)),
            (500, Data(), .lanRequestFailed(underlying: nil)),
        ]

        for testCase in cases {
            let pairURL = try Self.directPairURL(candidates: [
                PairCandidate(address: "192.168.0.10", port: 7657),
                PairCandidate(address: "192.168.0.20", port: 7657),
            ])
            let transport = FakeLANPairTransport(outcomes: [
                .response(status: testCase.status, body: testCase.body),
                .response(status: 200, body: Data()),
            ])
            let client = PairClient(
                session: Self.relayFailureSession(status: 503),
                lanTransport: transport,
                clientInfo: pairClientInfo
            )

            await expectPairError(testCase.expected) {
                _ = try await client.pair(
                    pairURL: pairURL,
                    deviceLabel: "test phone",
                    relayEndpoint: Self.relayEndpoint
                )
            }

            #expect(await transport.prepares.map(\.host) == ["192.168.0.10"])
            #expect(await transport.requestCount == 1)
            #expect(await transport.closeCount == 1)
        }
    }

    @Test func pairingWindowClosed403BodyMapsPairingWindowClosed() async throws {
        // solpbc/spl wsgi.py write_simple_response emits this text/plain cert-less gate body;
        // no repo-local proto clause pins the exact text.
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .response(status: 403, body: Data("pairing window closed\n".utf8)),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        await expectPairError(.pairingWindowClosed) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }
    }

    @Test func pairingTunnelWrongPath403BodyMapsLANResponseInvalid() async throws {
        // solpbc/spl wsgi.py write_simple_response emits this text/plain cert-less gate body;
        // no repo-local proto clause pins the exact text.
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .response(status: 403, body: Data("pairing tunnel may only use /app/network/pair\n".utf8)),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        await expectPairError(.lanResponseInvalid(status: 403)) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: Self.relayEndpoint
            )
        }
    }

    @Test func lanClosedBeforeResponseEqualityAndStatusCode() {
        #expect(PairError.lanClosedBeforeResponse == .lanClosedBeforeResponse)
        #expect(PairError.lanClosedBeforeResponse != .pairingWindowClosed)
        #expect(PairError.lanClosedBeforeResponse.statusCode == nil)
    }

    @Test func directRequestLineUsesQueryTokenAndBodyOmitsNonce() async throws {
        // proto/pairing.md:105-115 documents the CSR post; journal interop accepts the nonce in the mux request query.
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let responseBody = try Self.pairResponseData(bundle: fixture)
        let nonce = Array(UInt8(0x00)...UInt8(0x0f))
        let pairURL = try Self.directPairURL(
            candidates: [PairCandidate(address: "192.168.0.10", port: 7657)],
            nonce: nonce
        )
        let transport = FakeLANPairTransport(outcomes: [
            .response(status: 200, body: responseBody),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        _ = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint
        )

        let request = try #require(await transport.requests.first)
        #expect(await transport.requestCount == 1)
        let parsed = try Self.parseRequest(request.requestBytes)
        let json = try #require(JSONSerialization.jsonObject(with: parsed.body) as? [String: String])
        #expect(parsed.requestLine == "POST /app/network/pair?token=000102030405060708090a0b0c0d0e0f HTTP/1.1")
        #expect(json["csr"] != nil)
        #expect(json["device_label"] == "test phone")
        #expect(json["nonce"] == nil)
    }

    @Test func dialedEndpointPromotionPreservesScopeAndDedupes() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let dialed = LocalEndpoint(host: "192.168.0.10", port: 7657, scope: "wifi")
        let other = LocalEndpoint(host: "192.168.0.20", port: 7657, scope: "ethernet")
        let responseBody = try Self.pairResponseData(bundle: fixture, localEndpoints: [other, dialed])
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .response(status: 200, body: responseBody),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        let pairing = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint
        )

        #expect(pairing.localEndpoints == [dialed, other])
    }

    @Test func directPairOmittingRelayAccessDoesNotCallRelayAndStoresUnavailable() async throws {
        // Direct pairing never calls /enroll/device. Missing relay_access stores .unavailable.
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let responseBody = try Self.pairResponseData(bundle: fixture)
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .response(status: 200, body: responseBody),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        let pairing = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint
        )

        #expect(await transport.requestCount == 1)
        #expect(pairing.relayEnrollment == .unavailable)
        #expect(HTTPStubProtocol.state.requests(forHost: pairClientRelayHost).isEmpty)
    }

    @Test func directPairWithNullRelayAccessStoresUnavailableAndSucceedsLANPair() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let responseBody = try Self.pairResponseData(
            bundle: fixture,
            relayAccess: nil
        )
        // Explicitly inject "relay_access": null in JSON
        var json = try #require(JSONSerialization.jsonObject(with: responseBody) as? [String: Any])
        json["relay_access"] = NSNull()
        let nullResponseBody = try JSONSerialization.data(withJSONObject: json)

        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .response(status: 200, body: nullResponseBody),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        let pairing = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint
        )

        #expect(await transport.requestCount == 1)
        #expect(pairing.relayEnrollment == .unavailable)
        #expect(HTTPStubProtocol.state.requests(forHost: pairClientRelayHost).isEmpty)
    }

    @Test func directPairWithValidRelayAccessStoresEnrolledWithoutRelayCall() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let instanceID = try TestCA.journalID(of: fixture)
        let jwt = Self.v2JWT(instanceID: instanceID, exp: 1_800_003_600)
        let responseBody = try Self.pairResponseData(
            bundle: fixture,
            relayAccess: [
                "protocol_version": 2,
                "status": "ready",
                "relay_origin": "https://\(pairClientRelayHost)",
                "instance_id": instanceID,
                "device_token": jwt,
                "expires_at": "2027-01-15T09:00:00Z",
            ]
        )
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .response(status: 200, body: responseBody),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        let pairing = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint,
            now: now
        )

        #expect(await transport.requestCount == 1)
        #expect(pairing.relayEnrollment == .enrolled(deviceToken: jwt, expiresAt: "2027-01-15T09:00:00Z"))
        #expect(HTTPStubProtocol.state.requests(forHost: pairClientRelayHost).isEmpty)
    }

    @Test func directPairWithInvalidRelayAccessStoresUnavailableAndSucceedsLANPair() async throws {
        defer { HTTPStubProtocol.state.reset(host: pairClientRelayHost) }
        let fixture = try TestCA.make()
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let responseBody = try Self.pairResponseData(
            bundle: fixture,
            relayAccess: [
                "protocol_version": 2,
                "device_token": "not-a-valid-jwt",
            ]
        )
        let pairURL = try Self.directPairURL(candidates: [
            PairCandidate(address: "192.168.0.10", port: 7657),
        ])
        let transport = FakeLANPairTransport(outcomes: [
            .response(status: 200, body: responseBody),
        ])
        let client = PairClient(
            session: Self.relayFailureSession(status: 503),
            lanTransport: transport,
            clientInfo: pairClientInfo
        )

        let pairing = try await client.pair(
            pairURL: pairURL,
            deviceLabel: "test phone",
            relayEndpoint: Self.relayEndpoint,
            now: now
        )

        #expect(await transport.requestCount == 1)
        #expect(pairing.relayEnrollment == .unavailable)
        #expect(HTTPStubProtocol.state.requests(forHost: pairClientRelayHost).isEmpty)
    }

    @Test func buildHTTPRequestCarriesClientInfoUserAgent() {
        let requestData = PairClient.buildHTTPRequest(
            method: "POST",
            path: "/pair",
            body: Data("body".utf8),
            clientInfo: SPLClientInfo(userAgent: "custom-client-app/1.2.3")
        )
        let requestString = String(decoding: requestData, as: UTF8.self)
        #expect(requestString.contains("User-Agent: custom-client-app/1.2.3\r\n"))
    }

    @Test func controlURLRejectsPlaintextRelaySchemes() throws {
        for endpoint in [
            URL(string: "http://relay.example")!,
            URL(string: "ws://relay.example")!,
        ] {
            #expect(throws: PairError.relayResponseInvalid(status: nil)) {
                _ = try PairClient.controlURL(endpoint, path: "enroll/device")
            }
        }

        let https = try PairClient.controlURL(URL(string: "https://relay.example/base")!, path: "enroll/device")
        let wss = try PairClient.controlURL(URL(string: "wss://relay.example/base")!, path: "enroll/device")

        #expect(https.absoluteString == "https://relay.example/base/enroll/device")
        #expect(wss.absoluteString == "https://relay.example/base/enroll/device")
    }

    fileprivate static func directPairURL(
        candidates: [PairCandidate],
        nonce: [UInt8] = Array(UInt8(0x10)...UInt8(0x1f)),
        caFingerprintBytes: [UInt8] = Array(UInt8(0xa0)...UInt8(0xaf))
    ) throws -> PairURL {
        let first = try #require(candidates.first)
        var bytes: [UInt8] = [
            0x05,
            0x01,
            UInt8(candidates.count),
            UInt8(first.port >> 8),
            UInt8(first.port & 0xff),
        ]
        for candidate in candidates {
            bytes.append(contentsOf: candidate.address.split(separator: ".").map { UInt8($0)! })
        }
        bytes.append(contentsOf: nonce)
        bytes.append(contentsOf: caFingerprintBytes)
        return try PairURL.parse(URL(string: "https://go.solstone.app/p#\(Crockford32TestEncoding.encode(bytes))")!)
    }

    fileprivate static func relayFailureSession(status: Int) -> URLSession {
        makeHTTPStubSession(host: pairClientRelayHost) { _ in
            .http(status: status, data: Data())
        }
    }

    private static var relayEndpoint: URL {
        URL(string: "https://\(pairClientRelayHost)")!
    }

    fileprivate static func pairResponseData(
        bundle: TestCA.Bundle,
        instanceID: String? = nil,
        caChain: [String]? = nil,
        localEndpoints: [LocalEndpoint] = [],
        relayAccess: [String: Any]? = nil
    ) throws -> Data {
        let instanceID = try instanceID ?? TestCA.journalID(of: bundle)
        let endpoints = localEndpoints.map {
            [
                "ip": $0.host,
                "port": $0.port,
                "scope": $0.scope,
            ] as [String: Any]
        }
        var dict: [String: Any] = [
            "instance_id": instanceID,
            "home_label": "test home",
            "client_cert": bundle.clientCertificatePEM,
            "ca_chain": caChain ?? [bundle.caCertificatePEM],
            "home_attestation": "attestation",
            "local_endpoints": endpoints,
        ]
        if let relayAccess {
            dict["relay_access"] = relayAccess
        }
        return try JSONSerialization.data(withJSONObject: dict)
    }

    fileprivate static func v2JWT(instanceID: String, exp: Int) -> String {
        let payload: [String: Any] = [
            "iss": "solstone-relay",
            "sub": "instance:\(instanceID)",
            "aud": "spl-relay",
            "scope": "session.dial",
            "ver": 2,
            "instance_id": instanceID,
            "iat": exp - 3600,
            "exp": exp,
            "jti": "jti-direct-pair",
        ]
        let data = try! JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
        let b64 = data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        return "e30.\(b64).sig"
    }

    private static func parseRequest(_ data: Data) throws -> (requestLine: String, body: Data) {
        let marker = Data("\r\n\r\n".utf8)
        let range = try #require(data.range(of: marker))
        let head = try #require(String(data: data[..<range.lowerBound], encoding: .utf8))
        let requestLine = try #require(head.components(separatedBy: "\r\n").first)
        return (requestLine, Data(data[range.upperBound...]))
    }
}

@Suite("PairClient Relay Dial Failures", .serialized)
struct PairClientRelayDialFailureTests {
    @Test func pairRelay401MapsPairingWindowClosedThroughPairClient() async throws {
        let pairURL = try Self.relayPairURL()
        let server = WebSocketFailingServer(statusCode: 401)
        try await server.start()
        let port = await server.port
        let client = PairClient(clientInfo: pairClientInfo)

        await expectPairError(.pairingWindowClosed) {
            _ = try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: RelayEndpoint.unchecked(try #require(URL(string: "ws://127.0.0.1:\(port)")))
            )
        }
        await server.stop()
    }

    private static func relayPairURL() throws -> PairURL {
        let sBytes: [UInt8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        let caPrefix = Array(UInt8(0xa0)...UInt8(0xaf))
        let bytes: [UInt8] = [0x06] + sBytes + [0x01] + caPrefix + [0x00]
        return try PairURL.parse(URL(string: "https://go.solstone.app/p#\(Crockford32TestEncoding.encode(bytes))")!)
    }
}

@Suite(
    "PairClient Relay",
    .serialized,
    .enabled(if: IdentityAssemblyCapability.isAvailable, "\(IdentityAssemblyCapability.reason)")
)
struct PairClientRelayTests {
    @Test func liveAnchorSPKIMismatchThrowsBeforeEnrollment() async throws {
        // proto/pair-window.md:98-104 binds the relay inner channel to the pinned CA; this fixture would pass if only the chain equality check were removed.
        defer { HTTPStubProtocol.state.reset(host: "127.0.0.1") }
        let live = try TestCA.make()
        let response = try TestCA.make()
        let pairURL = try Self.relayPairURL(bundle: live)
        let responseBody = try PairClientDirectTests.pairResponseData(
            bundle: live,
            instanceID: Self.caJID(bundle: live),
            caChain: [response.caCertificatePEM]
        )
        let client = PairClient(
            session: makeHTTPStubSession(host: "127.0.0.1") { _ in
                Issue.record("enrollment must not be attempted")
                return .http(status: 200, data: Data(#"{"device_token":"token"}"#.utf8))
            },
            clientInfo: pairClientInfo
        )

        try await Self.withRelayPairingServer(bundle: live, responseBody: responseBody) { relayEndpoint in
            await expectPairError(.relayInstanceMismatch) {
                _ = try await client.pair(
                    pairURL: pairURL,
                    deviceLabel: "test phone",
                    relayEndpoint: RelayEndpoint.unchecked(relayEndpoint)
                )
            }
        }

        #expect(HTTPStubProtocol.state.requests(forHost: "127.0.0.1").isEmpty)
    }

    @Test func aPeerPresentingACopyOfThePinnedKeyIsRefused() async throws {
        let owner = try TestCA.make()
        let copy = try TestCA.copyingPublicKey(of: owner)
        let pairURL = try Self.relayPairURL(bundle: owner)
        let responseBody = try PairClientDirectTests.pairResponseData(
            bundle: copy,
            instanceID: Self.caJID(bundle: owner),
            caChain: [copy.caCertificatePEM]
        )
        let client = PairClient(
            session: makeHTTPStubSession(host: "127.0.0.1") { _ in
                Issue.record("enrollment must not be attempted")
                return .http(status: 200, data: Data(#"{"device_token":"token"}"#.utf8))
            },
            clientInfo: pairClientInfo
        )

        try await Self.withRelayPairingServer(bundle: copy, responseBody: responseBody) { relayEndpoint in
            await expectPairError(.lanCAFingerprintMismatch) {
                _ = try await client.pair(
                    pairURL: pairURL,
                    deviceLabel: "test phone",
                    relayEndpoint: RelayEndpoint.unchecked(relayEndpoint)
                )
            }
        }
    }

    @Test func liveAnchorJIDMismatchThrowsBeforeEnrollment() async throws {
        // proto/pair-window.md:98-104 requires instance_id == jid(pinned CA); this fixture would pass if only the jid check were removed.
        defer { HTTPStubProtocol.state.reset(host: "127.0.0.1") }
        let live = try TestCA.make()
        let other = try TestCA.make()
        let pairURL = try Self.relayPairURL(bundle: live)
        let responseBody = try PairClientDirectTests.pairResponseData(
            bundle: live,
            instanceID: Self.caJID(bundle: other),
            caChain: [live.caCertificatePEM]
        )
        let client = PairClient(
            session: makeHTTPStubSession(host: "127.0.0.1") { _ in
                Issue.record("enrollment must not be attempted")
                return .http(status: 200, data: Data(#"{"device_token":"token"}"#.utf8))
            },
            clientInfo: pairClientInfo
        )

        try await Self.withRelayPairingServer(bundle: live, responseBody: responseBody) { relayEndpoint in
            await expectPairError(.relayInstanceMismatch) {
                _ = try await client.pair(
                    pairURL: pairURL,
                    deviceLabel: "test phone",
                    relayEndpoint: RelayEndpoint.unchecked(relayEndpoint)
                )
            }
        }

        #expect(HTTPStubProtocol.state.requests(forHost: "127.0.0.1").isEmpty)
    }

    @Test func relayPairWithValidBootstrapStoresEnrolledWithoutEnrollRequest() async throws {
        defer { HTTPStubProtocol.state.reset(host: "127.0.0.1") }
        let live = try TestCA.make()
        let pairURL = try Self.relayPairURL(bundle: live)
        let jid = try Self.caJID(bundle: live)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let jwt = PairClientDirectTests.v2JWT(instanceID: jid, exp: 1_800_003_600)
        let client = PairClient(
            session: makeHTTPStubSession(host: "127.0.0.1") { _ in
                Issue.record("enrollment must not be attempted when bootstrap is present")
                return .http(status: 500, data: Data())
            },
            clientInfo: pairClientInfo
        )

        let pairing: StoredPairing = try await Self.withRelayPairingServer(
            bundle: live,
            responseProvider: { relayEndpoint in
                try PairClientDirectTests.pairResponseData(
                    bundle: live,
                    instanceID: jid,
                    caChain: [live.caCertificatePEM],
                    relayAccess: [
                        "protocol_version": 2,
                        "status": "ready",
                        "relay_origin": relayEndpoint.absoluteString,
                        "instance_id": jid,
                        "device_token": jwt,
                        "expires_at": "2027-01-15T09:00:00Z",
                    ]
                )
            }
        ) { relayEndpoint in
            try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: RelayEndpoint.unchecked(relayEndpoint),
                now: now
            )
        }

        #expect(pairing.relayEnrollment == .enrolled(deviceToken: jwt, expiresAt: "2027-01-15T09:00:00Z"))
        #expect(HTTPStubProtocol.state.requests(forHost: "127.0.0.1").isEmpty)
    }

    @Test func relayPairWithOmittedBootstrapFallsBackToTransitionalEnrollment() async throws {
        defer { HTTPStubProtocol.state.reset(host: "127.0.0.1") }
        let live = try TestCA.make()
        let pairURL = try Self.relayPairURL(bundle: live)
        let jid = try Self.caJID(bundle: live)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let jwt = PairClientDirectTests.v2JWT(instanceID: jid, exp: 1_800_003_600)
        let responseBody = try PairClientDirectTests.pairResponseData(
            bundle: live,
            instanceID: jid,
            caChain: [live.caCertificatePEM]
        )
        let client = PairClient(
            session: makeHTTPStubSession(host: "127.0.0.1") { request in
                let body = try #require(request.httpBody)
                let json = try #require(JSONSerialization.jsonObject(with: body) as? [String: Any])
                #expect(request.value(forHTTPHeaderField: "User-Agent") == "spl")
                #expect(json["instance_id"] as? String == jid)
                #expect(json["protocol_version"] as? Int == 2)
                return .http(status: 200, data: Data("""
                {"protocol_version":2,"device_token":"\(jwt)","expires_at":"2027-01-15T09:00:00Z"}
                """.utf8))
            },
            clientInfo: pairClientInfo
        )

        let pairing: StoredPairing = try await Self.withRelayPairingServer(bundle: live, responseBody: responseBody) { relayEndpoint in
            try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: RelayEndpoint.unchecked(relayEndpoint),
                now: now
            )
        }

        #expect(pairing.relayEnrollment == .enrolled(deviceToken: jwt, expiresAt: "2027-01-15T09:00:00Z"))
        #expect(HTTPStubProtocol.state.requests(forHost: "127.0.0.1").count == 1)
    }

    @Test func relayPairWithOmittedBootstrapEnroll503StoresUnavailable() async throws {
        defer { HTTPStubProtocol.state.reset(host: "127.0.0.1") }
        let live = try TestCA.make()
        let pairURL = try Self.relayPairURL(bundle: live)
        let jid = try Self.caJID(bundle: live)
        let responseBody = try PairClientDirectTests.pairResponseData(
            bundle: live,
            instanceID: jid,
            caChain: [live.caCertificatePEM]
        )
        let client = PairClient(
            session: makeHTTPStubSession(host: "127.0.0.1") { _ in
                .http(status: 503, data: Data())
            },
            clientInfo: pairClientInfo
        )

        let pairing: StoredPairing = try await Self.withRelayPairingServer(bundle: live, responseBody: responseBody) { relayEndpoint in
            try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: RelayEndpoint.unchecked(relayEndpoint)
            )
        }

        #expect(pairing.relayEnrollment == .unavailable)
        #expect(HTTPStubProtocol.state.requests(forHost: "127.0.0.1").count == 1)
    }

    @Test func relayPairWithOmittedBootstrapEnrollNetworkFailureStoresUnavailable() async throws {
        defer { HTTPStubProtocol.state.reset(host: "127.0.0.1") }
        let live = try TestCA.make()
        let pairURL = try Self.relayPairURL(bundle: live)
        let jid = try Self.caJID(bundle: live)
        let responseBody = try PairClientDirectTests.pairResponseData(
            bundle: live,
            instanceID: jid,
            caChain: [live.caCertificatePEM]
        )
        let client = PairClient(
            session: makeHTTPStubSession(host: "127.0.0.1") { _ in
                .failure(URLError(.notConnectedToInternet))
            },
            clientInfo: pairClientInfo
        )

        let pairing: StoredPairing = try await Self.withRelayPairingServer(bundle: live, responseBody: responseBody) { relayEndpoint in
            try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: RelayEndpoint.unchecked(relayEndpoint)
            )
        }

        #expect(pairing.relayEnrollment == .unavailable)
        #expect(HTTPStubProtocol.state.requests(forHost: "127.0.0.1").count == 1)
    }

    @Test func relayPairWithOmittedBootstrapEnrollInvalidBodyStoresUnavailable() async throws {
        defer { HTTPStubProtocol.state.reset(host: "127.0.0.1") }
        let live = try TestCA.make()
        let pairURL = try Self.relayPairURL(bundle: live)
        let jid = try Self.caJID(bundle: live)
        let responseBody = try PairClientDirectTests.pairResponseData(
            bundle: live,
            instanceID: jid,
            caChain: [live.caCertificatePEM]
        )
        let client = PairClient(
            session: makeHTTPStubSession(host: "127.0.0.1") { _ in
                .http(status: 200, data: Data(#"{"invalid":"response"}"#.utf8))
            },
            clientInfo: pairClientInfo
        )

        let pairing: StoredPairing = try await Self.withRelayPairingServer(bundle: live, responseBody: responseBody) { relayEndpoint in
            try await client.pair(
                pairURL: pairURL,
                deviceLabel: "test phone",
                relayEndpoint: RelayEndpoint.unchecked(relayEndpoint)
            )
        }

        #expect(pairing.relayEnrollment == .unavailable)
        #expect(HTTPStubProtocol.state.requests(forHost: "127.0.0.1").count == 1)
    }

    @Test func relayPairWithInvalidBootstrapFailsClosedWithoutEnrollRequest() async throws {
        defer { HTTPStubProtocol.state.reset(host: "127.0.0.1") }
        let live = try TestCA.make()
        let pairURL = try Self.relayPairURL(bundle: live)
        let jid = try Self.caJID(bundle: live)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let responseBody = try PairClientDirectTests.pairResponseData(
            bundle: live,
            instanceID: jid,
            caChain: [live.caCertificatePEM],
            relayAccess: [
                "protocol_version": 2,
                "device_token": "malformed-jwt",
            ]
        )
        let client = PairClient(
            session: makeHTTPStubSession(host: "127.0.0.1") { _ in
                Issue.record("enrollment must not be attempted when bootstrap is invalid")
                return .http(status: 500, data: Data())
            },
            clientInfo: pairClientInfo
        )

        try await Self.withRelayPairingServer(bundle: live, responseBody: responseBody) { relayEndpoint in
            await expectPairError(.relayAccessInvalid) {
                _ = try await client.pair(
                    pairURL: pairURL,
                    deviceLabel: "test phone",
                    relayEndpoint: RelayEndpoint.unchecked(relayEndpoint),
                    now: now
                )
            }
        }

        #expect(HTTPStubProtocol.state.requests(forHost: "127.0.0.1").isEmpty)
    }

    private static func withRelayPairingServer<T>(
        bundle: TestCA.Bundle,
        responseBody: Data,
        operation: (URL) async throws -> T
    ) async throws -> T {
        try await withRelayPairingServer(
            bundle: bundle,
            responseProvider: { _ in responseBody },
            operation: operation
        )
    }

    private static func withRelayPairingServer<T>(
        bundle: TestCA.Bundle,
        responseProvider: @escaping @Sendable (URL) throws -> Data,
        operation: (URL) async throws -> T
    ) async throws -> T {
        let relayPortBox = RelayPortBox()
        let pairingServer = PairingMuxServer(bundle: bundle) { _ in
            guard let port = await relayPortBox.port,
                  let endpoint = URL(string: "ws://127.0.0.1:\(port)"),
                  let body = try? responseProvider(endpoint) else {
                return PairingHTTPServerResponse(status: 500, body: Data())
            }
            return PairingHTTPServerResponse(status: 200, body: body)
        }
        try await pairingServer.start()
        let relay = RelayBridgeServer(tlsPort: await pairingServer.port)
        try await relay.start()
        let port = await relay.port
        await relayPortBox.setPort(port)
        let relayEndpoint = try #require(URL(string: "ws://127.0.0.1:\(port)"))

        do {
            let result = try await operation(relayEndpoint)
            await relay.stop()
            await pairingServer.stop()
            return result
        } catch {
            await relay.stop()
            await pairingServer.stop()
            throw error
        }
    }

    private static func relayPairURL(bundle: TestCA.Bundle) throws -> PairURL {
        let sBytes: [UInt8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]
        let caSPKI = try caSPKI(bundle: bundle)
        let caPrefix = Array(SHA256.hash(data: Data(caSPKI)).prefix(16))
        let bytes: [UInt8] = [0x06] + sBytes + [0x01] + caPrefix + [0x00]
        return try PairURL.parse(URL(string: "https://go.solstone.app/p#\(Crockford32TestEncoding.encode(bytes))")!)
    }

    private static func caJID(bundle: TestCA.Bundle) throws -> String {
        try CertChain.jidFromSPKI(caSPKI(bundle: bundle))
    }

    private static func caSPKI(bundle: TestCA.Bundle) throws -> [UInt8] {
        let certificate = try #require(try CertChain.certificates(fromPEM: bundle.caCertificatePEM).first)
        return try CertChain.canonicalP256SubjectPublicKeyInfoDER(certificate: certificate)
    }
}

private func expectPairError(
    _ expected: PairError,
    _ operation: @escaping @Sendable () async throws -> Void
) async {
    do {
        try await operation()
        Issue.record("Expected \(expected)")
    } catch let error as PairError {
        #expect(error == expected)
    } catch {
        Issue.record("Expected \(expected), got \(error)")
    }
}

private actor RelayPortBox {
    var port: Int?

    func setPort(_ port: Int) {
        self.port = port
    }
}
