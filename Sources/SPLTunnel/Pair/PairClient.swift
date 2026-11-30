// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import Foundation
import os
import Security

private let pairLog = SPLLogging.logger(for: .pair)

private enum PairDialTimeoutError: Error, Sendable {
    case exceeded
}

/// Runs one dial's `prepare` under `timeout`. A connection that comes up after the dial gave
/// up on it, by timing out or by being cancelled, is closed here rather than left open on the
/// journal.
private func preparePairDial(
    timeout: Duration,
    prepare: @escaping @Sendable () async throws -> any LANPairAttempt
) async throws -> any LANPairAttempt {
    try await withThrowingTaskGroup(of: (any LANPairAttempt)?.self) { group in
        group.addTask {
            try await prepare()
        }
        group.addTask {
            try await Task.sleep(for: timeout)
            return nil
        }
        do {
            guard case .some(.some(let attempt)) = try await group.next() else {
                throw PairDialTimeoutError.exceeded
            }
            group.cancelAll()
            return attempt
        } catch {
            group.cancelAll()
            while !group.isEmpty {
                if case .some(.some(let late)) = try? await group.next() {
                    await late.close()
                }
            }
            throw error
        }
    }
}

public struct PairClient: Sendable {
    private let session: URLSession
    private let lanTransport: any LANPairTransport
    private let clientInfo: SPLClientInfo
    private let materialGenerator: @Sendable (String) throws -> PairingMaterial
    private let directDialTimeout: Duration
    private let directDialStagger: Duration

    public init(clientInfo: SPLClientInfo) {
        self.init(session: .shared, lanTransport: CertlessPairExchange(), clientInfo: clientInfo)
    }

    init(
        session: URLSession,
        lanTransport: any LANPairTransport = CertlessPairExchange(),
        clientInfo: SPLClientInfo,
        materialGenerator: @escaping @Sendable (String) throws -> PairingMaterial = Self.generatePairingMaterial,
        // why: bounds one candidate's prepare() (TCP connect + TLS handshake + mux
        // open) on a silent-drop peer. Matches RacePolicy.directConnectTimeout's
        // default — the only in-library precedent for a LAN direct-dial wait, and
        // already generous next to the <1s observed happy-path prepare+send.
        directDialTimeout: Duration = .seconds(5),
        // why: how long one dial runs alone before the next one starts beside it. A journal
        // that answers sooner is the only connection this pairing opens (a LAN pairing took
        // 40-72 ms and a VPN handshake about 0.1 s, measured 2026-11-29), and a link whose
        // addresses are all silent fails in about one dial timeout plus this for each further
        // dial, rather than one full timeout per dial.
        directDialStagger: Duration = .milliseconds(500)
    ) {
        self.session = session
        self.lanTransport = lanTransport
        self.clientInfo = clientInfo
        self.materialGenerator = materialGenerator
        self.directDialTimeout = directDialTimeout
        self.directDialStagger = directDialStagger
    }

    public func pair(
        pairURL: PairURL,
        deviceLabel: String,
        relayEndpoint: URL,
        now: Date = Date(),
        orderCandidates: @Sendable ([PairCandidate]) -> [PairCandidate] = { $0 }
    ) async throws -> StoredPairing {
        switch pairURL.kind {
        case .direct:
            return try await pairDirect(
                pairURL: pairURL,
                deviceLabel: deviceLabel,
                relayEndpoint: relayEndpoint,
                now: now,
                orderCandidates: orderCandidates
            )
        case .relay:
            // why: every ceremony in this file ages the caller's `now` by the
            // wall-clock time the ceremony took, so a capability issued during
            // it is checked against the moment it arrived. Wall clock is correct
            // here and a monotonic clock is not needed: the expiries that bound
            // pairing are enforced by the far side on its own clock (the home
            // refuses an expired pairing nonce, the relay an expired attestation
            // or device token), and this check only decides whether a received
            // capability is worth caching. Do not switch back to the boot-time
            // clock APIs: Apple lists them as required-reason APIs (system boot
            // time), and `make hygiene` names and forbids them.
            let preparationStart = Date()
            let generated = try materialGenerator(deviceLabel)
            let validatedRelayEndpoint = try Self.validatedRelayEndpoint(relayEndpoint)
            return try await pairViaRelay(
                pairURL: pairURL,
                generated: generated,
                deviceLabel: deviceLabel,
                defaultRelayEndpoint: validatedRelayEndpoint,
                now: now.addingTimeInterval(Date().timeIntervalSince(preparationStart))
            )
        }
    }

    func pair(
        pairURL: PairURL,
        deviceLabel: String,
        relayEndpoint: RelayEndpoint,
        now: Date = Date(),
        orderCandidates: @Sendable ([PairCandidate]) -> [PairCandidate] = { $0 }
    ) async throws -> StoredPairing {
        switch pairURL.kind {
        case .direct:
            return try await pairDirect(
                pairURL: pairURL,
                deviceLabel: deviceLabel,
                relayEndpoint: relayEndpoint.url,
                enrollmentEndpoint: relayEndpoint,
                now: now,
                orderCandidates: orderCandidates
            )
        case .relay:
            let preparationStart = Date()
            let generated = try materialGenerator(deviceLabel)
            return try await pairViaRelay(
                pairURL: pairURL,
                generated: generated,
                deviceLabel: deviceLabel,
                defaultRelayEndpoint: relayEndpoint,
                now: now.addingTimeInterval(Date().timeIntervalSince(preparationStart))
            )
        }
    }

    private func pairDirect(
        pairURL: PairURL,
        deviceLabel: String,
        relayEndpoint: URL,
        now: Date,
        orderCandidates: @Sendable ([PairCandidate]) -> [PairCandidate]
    ) async throws -> StoredPairing {
        let enrollmentEndpoint = try? RelayEndpoint(relayEndpoint)
        return try await pairDirect(
            pairURL: pairURL,
            deviceLabel: deviceLabel,
            relayEndpoint: relayEndpoint,
            enrollmentEndpoint: enrollmentEndpoint,
            now: now,
            orderCandidates: orderCandidates
        )
    }

    private func pairDirect(
        pairURL: PairURL,
        deviceLabel: String,
        relayEndpoint: URL,
        enrollmentEndpoint: RelayEndpoint?,
        now: Date,
        orderCandidates: @Sendable ([PairCandidate]) -> [PairCandidate]
    ) async throws -> StoredPairing {
        let acceptanceStart = Date()
        // The private/LAN-only address restriction was removed 2026-09-18
        // (proto/pairing.md:117): the trust anchor is the CA-fingerprint pin,
        // not network locality, so a public IPv4 is as valid a direct pairing
        // candidate as a private one. `.directAddressNotLocal` is kept as the
        // error case (cross-repo consumer in solstone-swift's
        // PairFailureReason) but now only fires for a genuinely invalid
        // literal (unspecified network, multicast/reserved, malformed).
        do {
            try pairURL.admitDirectCandidates()
        } catch {
            pairLog.notice("direct pair candidates rejected reason=\("invalid_candidate", privacy: .public) count=\(pairURL.candidates.count, privacy: .public)")
            throw PairError.directAddressNotLocal
        }
        let canonical = Self.coalesceCandidates(pairURL.candidates)
        let ordered = Self.validatedOrderedCandidates(
            requested: orderCandidates(canonical),
            canonical: canonical
        )
        let generated = try materialGenerator(deviceLabel)
        let jsonBody = try Self.encodePairRequestBody(
            csrPEM: generated.csrPEM,
            deviceLabel: deviceLabel,
            platform: clientInfo.platform
        )
        // why: a private address is dialled on the local network's own interfaces first, so an
        // address that also exists behind a VPN reaches the journal on this network. Each is
        // then dialled once more on whatever route the system has, so a journal reached only
        // through a VPN pairs too. The link's CA pin decides who answered, on either route.
        let dials = ordered.map { PairDial(candidate: $0, unpinnedInterface: false) }
            + ordered
                .filter { TunnelAddressClassifier.isRFC1918IPv4Literal($0.address) }
                .map { PairDial(candidate: $0, unpinnedInterface: true) }

        let dial: PairDial
        let prepared: any LANPairAttempt
        switch try await raceDirectDials(dials, caFingerprintBytes: pairURL.caFingerprintBytes) {
        case .connected(let connectedDial, let attempt):
            dial = connectedDial
            prepared = attempt
        case .exhausted(let failures):
            pairLog.notice("pair candidates exhausted count=\(ordered.count, privacy: .public)")
            throw Self.exhaustedError(failures, candidateCount: ordered.count)
        }

        let candidate = dial.candidate
        let candidatePort = Int(candidate.port)
        var attempt: (any LANPairAttempt)? = prepared
        do {
            // proto/pairing.md's multi-candidate section commits the ceremony at this write:
            // whatever happens from here on is terminal and never moves to another address.
            let requestBytes = CertlessPairExchange.encodeRequest(
                host: candidate.address,
                path: "/app/network/pair?token=\(CertChain.hex(pairURL.nonceBytes))",
                jsonBody: jsonBody
            )
            let response = try await prepared.send(requestBytes: requestBytes)
            let lanResponse = try Self.decodePairResponse(status: response.status, body: response.body)
            try Self.verifyDirectPairResponse(lanResponse, pinnedCACertificateDER: prepared.pinnedCACertificateDER)
            await attempt?.close()
            attempt = nil
            pairLog.notice("paired direct host=\(candidate.address, privacy: .public) port=\(candidatePort, privacy: .public)")
            let relayEnrollment: RelayEnrollment
            switch lanResponse.relayAccessState {
            case .omitted:
                relayEnrollment = .unavailable
            case .invalid:
                pairLog.notice("relay access invalid on direct pair")
                relayEnrollment = .unavailable
            case .present(let envelope):
                if let enrollmentEndpoint,
                   let capability = try? InstanceCapability.validateBootstrap(
                       envelope,
                       expectedInstanceID: lanResponse.instanceID,
                       expectedOrigin: enrollmentEndpoint,
                       now: now.addingTimeInterval(Date().timeIntervalSince(acceptanceStart))
                   ) {
                    relayEnrollment = .enrolled(deviceToken: capability.deviceToken, expiresAt: capability.expiresAt)
                } else {
                    pairLog.notice("relay access validation failed on direct pair")
                    relayEnrollment = .unavailable
                }
            }
            return try Self.makeStoredPairing(
                lanResponse: lanResponse,
                generated: generated,
                relayEndpoint: relayEndpoint,
                relayEnrollment: relayEnrollment,
                dialedEndpoint: LocalEndpoint(host: candidate.address, port: candidatePort, scope: "")
            )
        } catch {
            await attempt?.close()
            if error is CancellationError {
                throw error
            }
            throw Self.mapDirectPairError(error)
        }
    }

    /// Opens a certless connection to one of `dials`, without sending anything on it.
    ///
    /// proto/pairing.md lets a client race or stagger connection establishment across the
    /// candidate set, provided it begins at most one pair request. Dials start in order: the
    /// next one starts `directDialStagger` after the newest, or at once when a dial fails.
    /// Each keeps its own `directDialTimeout`. The first connection to come up is returned;
    /// every other dial is cancelled, and one that came up anyway is closed before any
    /// request byte is written on it.
    private func raceDirectDials(
        _ dials: [PairDial],
        caFingerprintBytes: [UInt8]
    ) async throws -> DirectDialRace {
        let lanTransport = self.lanTransport
        let timeout = directDialTimeout
        let stagger = directDialStagger
        var failures: [(index: Int, error: PairError)] = []
        var settled: DirectDialSettlement?

        await withTaskGroup(of: DirectDialEvent.self) { group in
            var nextIndex = 0
            var inFlight = 0
            var staggerGeneration = 0

            func startNextDial() {
                let index = nextIndex
                let dial = dials[index]
                nextIndex += 1
                inFlight += 1
                pairLog.notice("dialing pair candidate index=\(index + 1, privacy: .public) count=\(dials.count, privacy: .public) host=\(dial.candidate.address, privacy: .public) port=\(Int(dial.candidate.port), privacy: .public) unpinned=\(dial.unpinnedInterface, privacy: .public)")
                group.addTask {
                    do {
                        let attempt = try await preparePairDial(timeout: timeout) {
                            try await lanTransport.prepare(
                                host: dial.candidate.address,
                                port: Int(dial.candidate.port),
                                caFingerprintBytes: caFingerprintBytes,
                                unpinnedInterface: dial.unpinnedInterface
                            )
                        }
                        return .connected(index: index, attempt: attempt)
                    } catch {
                        return .failed(index: index, error: error)
                    }
                }
                staggerGeneration += 1
                if nextIndex < dials.count {
                    let generation = staggerGeneration
                    group.addTask {
                        try? await Task.sleep(for: stagger)
                        return .staggerElapsed(generation: generation)
                    }
                }
            }

            func settle(_ settlement: DirectDialSettlement) {
                settled = settlement
                group.cancelAll()
            }

            startNextDial()
            while let event = await group.next() {
                guard settled == nil else {
                    // Everything still running was cancelled; close any connection that came up.
                    if case .connected(_, let attempt) = event {
                        await attempt.close()
                    }
                    continue
                }
                switch event {
                case .connected(let index, let attempt):
                    if Task.isCancelled {
                        // The caller gave up: the request must not go out on this connection.
                        await attempt.close()
                        settle(.cancelled)
                        continue
                    }
                    settle(.connected(dials[index], attempt))
                case .failed(let index, let error):
                    inFlight -= 1
                    if error is CancellationError || Task.isCancelled {
                        settle(.cancelled)
                        continue
                    }
                    let pairError = Self.mapDirectPairError(error)
                    let host = dials[index].candidate.address
                    let port = Int(dials[index].candidate.port)
                    switch pairError {
                    case .pairingWindowClosed:
                        // why: the journal itself answered that no pairing window is open, so no
                        // other address of the same journal can say otherwise.
                        pairLog.notice("pair candidate window_closed host=\(host, privacy: .public) port=\(port, privacy: .public)")
                        settle(.refused(pairError))
                        continue
                    case .lanCAFingerprintMismatch:
                        pairLog.notice("pair candidate ca_mismatch host=\(host, privacy: .public) port=\(port, privacy: .public)")
                    case .localNetworkDenied:
                        pairLog.notice("pair candidate local_network_denied host=\(host, privacy: .public) port=\(port, privacy: .public)")
                    default:
                        break
                    }
                    failures.append((index, pairError))
                    if nextIndex < dials.count {
                        startNextDial()
                    } else if inFlight == 0 {
                        settle(.exhausted)
                    }
                case .staggerElapsed(let generation):
                    // A cancelled timer returns early; it must not start the remaining dials.
                    if Task.isCancelled {
                        settle(.cancelled)
                        continue
                    }
                    if generation == staggerGeneration, nextIndex < dials.count {
                        startNextDial()
                    }
                }
            }
        }

        switch settled {
        case .connected(let dial, let attempt):
            return .connected(dial, attempt)
        case .refused(let error):
            throw error
        case .cancelled:
            throw CancellationError()
        case .exhausted, nil:
            try Task.checkCancellation()
            // In dial order, not the order the dials happened to finish in.
            return .exhausted(failures.sorted { $0.index < $1.index }.map(\.error))
        }
    }

    /// The error for a link none of whose dials reached its journal. A journal that answered
    /// with another CA outranks everything, because the link itself is the problem. Then the
    /// system's own refusal to reach the local network, which the owner can fix. Otherwise a
    /// one-address link keeps its dial's own failure, and a longer one says every address
    /// failed. `failures` is in dial order.
    private static func exhaustedError(_ failures: [PairError], candidateCount: Int) -> PairError {
        let sawCAFingerprintMismatch = failures.contains(.lanCAFingerprintMismatch)
        if !sawCAFingerprintMismatch, failures.contains(.localNetworkDenied) {
            return .localNetworkDenied
        }
        if candidateCount == 1, let lastError = failures.last {
            return sawCAFingerprintMismatch ? .lanCAFingerprintMismatch : lastError
        }
        return .lanCandidatesExhausted(sawCAFingerprintMismatch: sawCAFingerprintMismatch)
    }

    private func pairViaRelay(
        pairURL: PairURL,
        generated: PairingMaterial,
        deviceLabel: String,
        defaultRelayEndpoint: RelayEndpoint,
        now: Date
    ) async throws -> StoredPairing {
        let acceptanceStart = Date()
        let pairKey: PairWindowRelayKey
        do {
            pairKey = try PairWindowRelayKey(sBytes: pairURL.sBytes)
        } catch {
            throw PairError.relayResponseInvalid(status: nil)
        }

        let relayEndpoint = try Self.relayEndpoint(pairURL.relayOrigin, default: defaultRelayEndpoint)
        let lanResponse: LANPairResponse
        do {
            let transport = try await DialClient.dialPairRelay(
                endpoint: relayEndpoint,
                pairKey: pairKey,
                clientInfo: clientInfo
            )
            lanResponse = try await Self.postPairThroughTunnel(
                transport: transport,
                caPin: pairURL.caPin,
                path: Self.pairWindowInnerPath(sBytes: pairURL.sBytes),
                csrPEM: generated.csrPEM,
                deviceLabel: deviceLabel,
                clientInfo: clientInfo
            )
        } catch let error as DialError {
            switch error {
            case .pairingWindowClosed, .relayUnauthorized:
                throw PairError.pairingWindowClosed
            default:
                throw PairError.relayRequestFailed(underlying: error)
            }
        }
        let relayEnrollment: RelayEnrollment
        switch lanResponse.relayAccessState {
        case .present(let envelope):
            do {
                let capability = try InstanceCapability.validateBootstrap(
                    envelope,
                    expectedInstanceID: lanResponse.instanceID,
                    expectedOrigin: relayEndpoint,
                    now: now.addingTimeInterval(Date().timeIntervalSince(acceptanceStart))
                )
                relayEnrollment = .enrolled(deviceToken: capability.deviceToken, expiresAt: capability.expiresAt)
            } catch {
                pairLog.notice("relay access invalid on off-LAN pair")
                throw PairError.relayAccessInvalid
            }
        case .invalid:
            pairLog.notice("relay access malformed on off-LAN pair")
            throw PairError.relayAccessInvalid
        case .omitted:
            relayEnrollment = await optionalRelayEnrollment(relayEndpoint: relayEndpoint, lanResponse: lanResponse, now: now.addingTimeInterval(Date().timeIntervalSince(acceptanceStart)))
        }
        return try Self.makeStoredPairing(
            lanResponse: lanResponse,
            generated: generated,
            relayEndpoint: relayEndpoint.url,
            relayEnrollment: relayEnrollment
        )
    }

    static func coalesceCandidates(_ candidates: [PairCandidate]) -> [PairCandidate] {
        var seen: Set<PairCandidate> = []
        var result: [PairCandidate] = []
        result.reserveCapacity(candidates.count)
        for candidate in candidates where !seen.contains(candidate) {
            seen.insert(candidate)
            result.append(candidate)
        }
        return result
    }

    private static func validatedOrderedCandidates(requested: [PairCandidate], canonical: [PairCandidate]) -> [PairCandidate] {
        let canonicalCounts = candidateCounts(canonical)
        let requestedCounts = candidateCounts(requested)
        guard requestedCounts == canonicalCounts else {
            let missingCount = canonicalCounts.reduce(0) { total, entry in
                total + max(0, entry.value - (requestedCounts[entry.key] ?? 0))
            }
            let unknownCount = requestedCounts.reduce(0) { total, entry in
                total + (canonicalCounts[entry.key] == nil ? entry.value : 0)
            }
            let duplicateCount = requestedCounts.reduce(0) { total, entry in
                total + max(0, entry.value - 1)
            }
            pairLog.notice(
                "direct pair candidate order rejected reason=\("invalid_permutation", privacy: .public) input_count=\(canonical.count, privacy: .public) output_count=\(requested.count, privacy: .public) missing_count=\(missingCount, privacy: .public) unknown_count=\(unknownCount, privacy: .public) duplicate_count=\(duplicateCount, privacy: .public) using=\("candidate_link_order", privacy: .public)"
            )
            return canonical
        }
        return requested
    }

    private static func candidateCounts(_ candidates: [PairCandidate]) -> [PairCandidate: Int] {
        var counts: [PairCandidate: Int] = [:]
        for candidate in candidates {
            counts[candidate, default: 0] += 1
        }
        return counts
    }

    private static func mapDirectPairError(_ error: any Error) -> PairError {
        if let pairError = error as? PairError {
            return pairError
        }
        if let tlsError = error as? InnerTLSError {
            switch tlsError {
            case .caFingerprintMismatch, .peerNotPinned:
                return .lanCAFingerprintMismatch
            case .localNetworkDenied:
                return .localNetworkDenied
            default:
                return .lanRequestFailed(underlying: tlsError)
            }
        }
        if let certlessError = error as? CertlessPairError {
            switch certlessError {
            case .closedBeforeStatus:
                return .lanClosedBeforeResponse
            case .malformedResponse:
                return .lanResponseInvalid(status: nil)
            case .pairingWindowClosed:
                return .pairingWindowClosed
            }
        }
        return .lanRequestFailed(underlying: error)
    }

    private func postRelay(relayEndpoint: RelayEndpoint, lanResponse: LANPairResponse, now: Date) async throws -> ValidatedCapability {
        let acceptanceStart = Date()
        let request = try Self.makeRelayRequest(
            relayEndpoint: relayEndpoint,
            response: lanResponse
        )

        let status: Int
        let data: Data
        do {
            (status, data, _) = try await BoundedHTTPClient.send(request: request, session: session)
        } catch {
            throw PairError.relayRequestFailed(underlying: error)
        }

        switch status {
        case 200:
            do {
                return try InstanceCapability.validateHTTPResponse(
                    data: data,
                    expectedInstanceID: lanResponse.instanceID,
                    expectedOrigin: relayEndpoint,
                    currentIsV2: false,
                    now: now.addingTimeInterval(Date().timeIntervalSince(acceptanceStart))
                )
            } catch {
                throw PairError.relayResponseInvalid(status: status)
            }
        case 401, 403, 409:
            throw PairError.attestationRejected(status: status)
        case 400, 404:
            throw PairError.relayResponseInvalid(status: status)
        case 500...599:
            throw PairError.relayRequestFailed(underlying: nil)
        default:
            throw PairError.relayResponseInvalid(status: status)
        }
    }

    private func optionalRelayEnrollment(relayEndpoint: RelayEndpoint, lanResponse: LANPairResponse, now: Date) async -> RelayEnrollment {
        do {
            let capability = try await postRelay(relayEndpoint: relayEndpoint, lanResponse: lanResponse, now: now)
            return .enrolled(deviceToken: capability.deviceToken, expiresAt: capability.expiresAt)
        } catch let error as PairError {
            if let status = error.statusCode {
                pairLog.notice("relay enrollment failed status=\(status, privacy: .public)")
            } else {
                pairLog.notice("relay enrollment failed")
            }
            return .unavailable
        } catch {
            pairLog.notice("relay enrollment failed")
            return .unavailable
        }
    }

    static func postPairThroughTunnel(
        transport: any ByteTransport,
        caPin: PairingCAPin,
        path: String,
        csrPEM: String,
        deviceLabel: String,
        clientInfo: SPLClientInfo
    ) async throws -> LANPairResponse {
        let tls: InnerTLS
        let caCertificateDER: Data
        do {
            let pairingTLS = try await InnerTLS.connectPairingViaTransport(transport: transport, caPin: caPin)
            tls = pairingTLS.tls
            caCertificateDER = pairingTLS.caCertificateDER
        } catch InnerTLSError.peerNotPinned {
            throw PairError.lanCAFingerprintMismatch
        } catch InnerTLSError.caFingerprintMismatch {
            throw PairError.lanCAFingerprintMismatch
        }
        let mux = Multiplexer(sink: { data in
            try await tls.send(data)
        }, role: .dialer)
        let pump = Task {
            do {
                for try await chunk in tls.inbound {
                    try await mux.feedInbound(chunk)
                }
                await mux.tearDown(reason: .transportFailure)
            } catch {
                await mux.tearDown(reason: .transportFailure)
            }
        }

        do {
            let requestBody = try Self.encodePairRequestBody(
                csrPEM: csrPEM,
                deviceLabel: deviceLabel,
                platform: clientInfo.platform
            )
            let stream = try await mux.openStream()
            try await stream.write(Self.buildHTTPRequest(
                method: "POST",
                path: path,
                body: requestBody,
                clientInfo: clientInfo
            ))
            try await stream.close()

            var responseData = Data()
            for try await chunk in stream.inbound {
                responseData.append(chunk)
            }
            let response = try Self.parseHTTPResponse(responseData)
            let lanResponse = try Self.decodePairResponse(status: response.status, body: response.body)
            try Self.verifyRelayPairResponse(lanResponse, pinnedCACertificateDER: caCertificateDER)
            await cleanupPairingTunnel(tls: tls, mux: mux, pump: pump)
            return lanResponse
        } catch {
            await cleanupPairingTunnel(tls: tls, mux: mux, pump: pump)
            throw error
        }
    }

    static func encodePairRequestBody(
        csrPEM: String,
        deviceLabel: String,
        platform: SPLPlatform? = nil
    ) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(LANPairRequest(csr: csrPEM, deviceLabel: deviceLabel, platform: platform?.rawValue))
    }

    static func pairWindowInnerPath(sBytes: [UInt8]) -> String {
        "/app/network/pair?token=\(CertChain.hex(sBytes))"
    }

    static func verifyRelayPairResponse(_ response: LANPairResponse, pinnedCACertificateDER: Data) throws {
        guard pairResponseIsBound(response, pinnedCACertificateDER: pinnedCACertificateDER) else {
            pairLog.notice("relay pair refused reason=\("instance_not_pinned_ca", privacy: .public)")
            throw PairError.relayInstanceMismatch
        }
    }

    static func verifyDirectPairResponse(_ response: LANPairResponse, pinnedCACertificateDER: Data) throws {
        guard pairResponseIsBound(response, pinnedCACertificateDER: pinnedCACertificateDER) else {
            pairLog.notice("direct pair refused reason=\("instance_not_pinned_ca", privacy: .public)")
            throw PairError.directInstanceMismatch
        }
    }

    /// Whether the answer is tied to the certificate the pin accepted: that certificate heads the
    /// chain being stored, it signed itself, and the id answered is its journal id. Checked before
    /// anything from the response is kept, on every pairing path.
    private static func pairResponseIsBound(_ response: LANPairResponse, pinnedCACertificateDER: Data) -> Bool {
        guard let chainCA = (try? CertChain.certificates(fromPEM: joinPEMChain(response.caChain)))?.first,
              SecCertificateCopyData(chainCA) as Data == pinnedCACertificateDER,
              CertChain.isSelfSigned(chainCA),
              let caSPKIDER = try? CertChain.canonicalP256SubjectPublicKeyInfoDER(certificate: chainCA),
              let expected = try? CertChain.jidFromSPKI(caSPKIDER) else {
            return false
        }
        return response.instanceID == expected
    }

    static func makeRelayRequest(relayEndpoint: RelayEndpoint, response: LANPairResponse) throws -> URLRequest {
        var request = URLRequest(url: try controlURL(relayEndpoint, path: "enroll/device"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(RelayWire.userAgent, forHTTPHeaderField: "User-Agent")
        request.httpBody = try JSONEncoder().encode(RelayEnrollRequest(
            instanceID: response.instanceID,
            homeAttestation: response.homeAttestation,
            protocolVersion: 2
        ))
        return request
    }

    static func buildHTTPRequest(method: String, path: String, body: Data, clientInfo: SPLClientInfo) -> Data {
        var request = Data()
        let head = [
            "\(method) \(path) HTTP/1.1",
            "Host: spl.local",
            "User-Agent: \(clientInfo.userAgent)",
            "Content-Type: application/json",
            "Content-Length: \(body.count)",
            "Connection: close",
            "",
            "",
        ].joined(separator: "\r\n")
        request.append(Data(head.utf8))
        request.append(body)
        return request
    }

    static func decodeLANResponse(data: Data) throws -> LANPairResponse {
        try JSONDecoder().decode(LANPairResponse.self, from: data)
    }

    static func controlURL(_ base: URL, path: String, queryItems: [URLQueryItem] = []) throws -> URL {
        try controlURL(validatedRelayEndpoint(base), path: path, queryItems: queryItems)
    }

    static func controlURL(_ base: RelayEndpoint, path: String, queryItems: [URLQueryItem] = []) throws -> URL {
        guard var components = URLComponents(url: base.url, resolvingAgainstBaseURL: false),
              let scheme = base.controlScheme else {
            throw PairError.relayResponseInvalid(status: nil)
        }

        components.scheme = scheme

        let basePath = components.percentEncodedPath.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let suffix = path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        components.percentEncodedPath = "/" + [basePath, suffix].filter { !$0.isEmpty }.joined(separator: "/")
        var mergedItems = components.queryItems ?? []
        mergedItems.append(contentsOf: queryItems)
        components.queryItems = mergedItems.isEmpty ? nil : mergedItems

        guard let url = components.url else {
            throw PairError.relayResponseInvalid(status: nil)
        }
        return url
    }

    private static func validatedRelayEndpoint(_ url: URL) throws -> RelayEndpoint {
        do {
            return try RelayEndpoint(url)
        } catch {
            throw PairError.relayResponseInvalid(status: nil)
        }
    }

    private static func relayEndpoint(_ origin: RelayOrigin?, default defaultEndpoint: RelayEndpoint) throws -> RelayEndpoint {
        guard let origin else {
            return defaultEndpoint
        }
        switch origin {
        case .wellKnown:
            return defaultEndpoint
        case .custom(let url):
            return try validatedRelayEndpoint(url)
        }
    }

    static func parseHTTPResponse(_ data: Data) throws -> PairHTTPResponse {
        let marker = Data("\r\n\r\n".utf8)
        guard let range = data.range(of: marker),
              let headerText = String(data: data[data.startIndex..<range.lowerBound], encoding: .utf8) else {
            throw PairError.lanResponseInvalid(status: nil)
        }

        let lines = headerText.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else {
            throw PairError.lanResponseInvalid(status: nil)
        }
        let statusParts = statusLine.split(separator: " ")
        guard statusParts.count >= 2,
              let status = Int(statusParts[1]) else {
            throw PairError.lanResponseInvalid(status: nil)
        }

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else {
                continue
            }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            headers[name] = value
        }

        var body = Data(data[range.upperBound...])
        if headers["transfer-encoding"]?.lowercased().contains("chunked") == true {
            body = try decodeChunkedBody(body)
        } else if let rawLength = headers["content-length"],
                  let length = Int(rawLength),
                  body.count > length {
            body = Data(body.prefix(length))
        }
        return PairHTTPResponse(status: status, headers: headers, body: body)
    }

    private static func generatePairingMaterial(deviceLabel: String) throws -> PairingMaterial {
        do {
            let generated = try CryptoCSR.generate(deviceLabel: deviceLabel)
            return PairingMaterial(csrPEM: generated.csrPEM, privateKeyPEM: generated.privateKeyPEM)
        } catch {
            throw PairError.csrBuildFailed
        }
    }

    private static func decodePairResponse(status: Int, body: Data) throws -> LANPairResponse {
        switch status {
        case 200:
            do {
                return try decodeLANResponse(data: body)
            } catch {
                throw PairError.lanResponseInvalid(status: status)
            }
        case 400, 401, 404:
            throw PairError.lanResponseInvalid(status: status)
        case 403:
            // The cert-less gate also emits "pairing tunnel may only use /app/network/pair";
            // only "pairing window closed" is a window-closed signal.
            let message = String(data: body, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            if message == "pairing window closed" {
                throw PairError.pairingWindowClosed
            }
            throw PairError.lanResponseInvalid(status: status)
        case 410:
            throw PairError.nonceExpired
        case 500...599:
            throw PairError.lanRequestFailed(underlying: nil)
        default:
            throw PairError.lanResponseInvalid(status: status)
        }
    }

    private static func makeStoredPairing(
        lanResponse: LANPairResponse,
        generated: PairingMaterial,
        relayEndpoint: URL,
        relayEnrollment: RelayEnrollment,
        dialedEndpoint: LocalEndpoint? = nil
    ) throws -> StoredPairing {
        let certificates = try? CertChain.certificates(fromPEM: lanResponse.clientCert)
        guard let clientCertificate = certificates?.first else {
            throw PairError.lanResponseInvalid(status: nil)
        }

        var localEndpoints = lanResponse.localEndpoints
        if let dialedEndpoint {
            let existingScope = localEndpoints.first {
                $0.host == dialedEndpoint.host && $0.port == dialedEndpoint.port
            }?.scope
            localEndpoints.removeAll {
                $0.host == dialedEndpoint.host && $0.port == dialedEndpoint.port
            }
            localEndpoints.insert(
                LocalEndpoint(
                    host: dialedEndpoint.host,
                    port: dialedEndpoint.port,
                    scope: existingScope ?? dialedEndpoint.scope
                ),
                at: 0
            )
        }

        return StoredPairing(
            instanceID: lanResponse.instanceID,
            homeLabel: lanResponse.homeLabel,
            relayEndpoint: relayEndpoint.absoluteString,
            fingerprint: "sha256:\(CertChain.sha256Fingerprint(of: clientCertificate))",
            clientCertPEM: lanResponse.clientCert,
            clientKeyPEM: generated.privateKeyPEM,
            caChainPEM: joinPEMChain(lanResponse.caChain),
            relayEnrollment: relayEnrollment,
            localEndpoints: localEndpoints,
            pairedAt: Date()
        )
    }

    private static func cleanupPairingTunnel(tls: InnerTLS, mux: Multiplexer, pump: Task<Void, Never>) async {
        pump.cancel()
        await mux.tearDown(reason: .normalShutdown)
        await tls.close()
    }

    private static func decodeChunkedBody(_ body: Data) throws -> Data {
        let crlf = Data("\r\n".utf8)
        var cursor = body.startIndex
        var decoded = Data()

        while cursor < body.endIndex {
            guard let lineRange = body[cursor...].range(of: crlf),
                  let line = String(data: body[cursor..<lineRange.lowerBound], encoding: .utf8) else {
                throw PairError.lanResponseInvalid(status: nil)
            }
            let sizeToken = line.split(separator: ";", maxSplits: 1).first.map(String.init) ?? line
            guard let size = Int(sizeToken.trimmingCharacters(in: .whitespaces), radix: 16) else {
                throw PairError.lanResponseInvalid(status: nil)
            }
            cursor = lineRange.upperBound
            if size == 0 {
                return decoded
            }
            guard cursor + size <= body.endIndex else {
                throw PairError.lanResponseInvalid(status: nil)
            }
            decoded.append(body[cursor..<(cursor + size)])
            cursor += size
            guard cursor + crlf.count <= body.endIndex,
                  Data(body[cursor..<(cursor + crlf.count)]) == crlf else {
                throw PairError.lanResponseInvalid(status: nil)
            }
            cursor += crlf.count
        }

        throw PairError.lanResponseInvalid(status: nil)
    }

    private static func joinPEMChain(_ chain: [String]) -> String {
        chain.map { pem in
            pem.hasSuffix("\n") ? pem : "\(pem)\n"
        }.joined()
    }
}

/// One dial of a direct pairing: a candidate address, on the local interfaces or the system route.
struct PairDial: Sendable {
    let candidate: PairCandidate
    let unpinnedInterface: Bool
}

private enum DirectDialEvent: Sendable {
    case connected(index: Int, attempt: any LANPairAttempt)
    case failed(index: Int, error: any Error)
    case staggerElapsed(generation: Int)
}

private enum DirectDialSettlement {
    case connected(PairDial, any LANPairAttempt)
    case refused(PairError)
    case cancelled
    case exhausted
}

private enum DirectDialRace {
    case connected(PairDial, any LANPairAttempt)
    case exhausted([PairError])
}

struct PairingMaterial: Sendable {
    let csrPEM: String
    let privateKeyPEM: String
}

struct PairHTTPResponse: Equatable, Sendable {
    let status: Int
    let headers: [String: String]
    let body: Data
}

struct LANPairRequest: Encodable {
    let csr: String
    let deviceLabel: String
    /// Optional identity hint (proto/pairing.md §5); omitted from the body when nil.
    let platform: String?

    enum CodingKeys: String, CodingKey {
        case csr
        case deviceLabel = "device_label"
        case platform
    }
}

enum RelayAccessBootstrapState: Sendable, Equatable {
    case omitted
    case invalid
    case present(RelayAccessBootstrapEnvelope)
}

struct LANPairResponse: Decodable {
    let instanceID: String
    let homeLabel: String
    let clientCert: String
    let caChain: [String]
    let homeAttestation: String
    let localEndpoints: [LocalEndpoint]
    let relayAccessState: RelayAccessBootstrapState

    enum CodingKeys: String, CodingKey {
        case instanceID = "instance_id"
        case homeLabel = "home_label"
        case clientCert = "client_cert"
        case caChain = "ca_chain"
        case homeAttestation = "home_attestation"
        case localEndpoints = "local_endpoints"
        case relayAccess = "relay_access"
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        instanceID = try container.decode(String.self, forKey: .instanceID)
        homeLabel = try container.decode(String.self, forKey: .homeLabel)
        clientCert = try container.decode(String.self, forKey: .clientCert)
        caChain = try container.decode([String].self, forKey: .caChain)
        homeAttestation = try container.decode(String.self, forKey: .homeAttestation)
        localEndpoints = try container.decodeIfPresent([LocalEndpoint].self, forKey: .localEndpoints) ?? []
        if container.contains(.relayAccess) {
            if (try? container.decodeNil(forKey: .relayAccess)) == true {
                relayAccessState = .invalid
            } else if let envelope = try? container.decode(RelayAccessBootstrapEnvelope.self, forKey: .relayAccess) {
                relayAccessState = .present(envelope)
            } else {
                relayAccessState = .invalid
            }
        } else {
            relayAccessState = .omitted
        }
    }
}

struct RelayEnrollRequest: Encodable {
    let instanceID: String
    let homeAttestation: String
    let protocolVersion: Int

    enum CodingKeys: String, CodingKey {
        case instanceID = "instance_id"
        case homeAttestation = "home_attestation"
        case protocolVersion = "protocol_version"
    }
}

public enum PairError: Error, Equatable, Sendable {
    case csrBuildFailed
    case lanRequestFailed(underlying: (any Error & Sendable)?)
    case lanCAFingerprintMismatch
    case lanResponseInvalid(status: Int?)
    case lanClosedBeforeResponse
    case nonceExpired
    case pairingWindowClosed
    case lanCandidatesExhausted(sawCAFingerprintMismatch: Bool)
    case relayRequestFailed(underlying: (any Error & Sendable)?)
    case relayResponseInvalid(status: Int?)
    case relayInstanceMismatch
    case relayAccessInvalid
    case attestationRejected(status: Int)
    case directAddressNotLocal
    case directInstanceMismatch
    /// The system would not let this app reach the local network, so a journal on it could
    /// not be dialled: the owner has turned Local Network access off for the app.
    case localNetworkDenied

    var statusCode: Int? {
        switch self {
        case .lanResponseInvalid(let status),
             .relayResponseInvalid(let status):
            return status
        case .attestationRejected(let status):
            return status
        default:
            return nil
        }
    }

    public static func == (lhs: PairError, rhs: PairError) -> Bool {
        switch (lhs, rhs) {
        case (.csrBuildFailed, .csrBuildFailed),
             (.lanRequestFailed, .lanRequestFailed),
             (.lanCAFingerprintMismatch, .lanCAFingerprintMismatch),
             (.lanClosedBeforeResponse, .lanClosedBeforeResponse),
             (.nonceExpired, .nonceExpired),
             (.pairingWindowClosed, .pairingWindowClosed),
             (.relayRequestFailed, .relayRequestFailed),
             (.relayInstanceMismatch, .relayInstanceMismatch),
             (.relayAccessInvalid, .relayAccessInvalid),
             (.directAddressNotLocal, .directAddressNotLocal),
             (.directInstanceMismatch, .directInstanceMismatch),
             (.localNetworkDenied, .localNetworkDenied):
            return true
        case (.lanCandidatesExhausted(let lhsSawCA), .lanCandidatesExhausted(let rhsSawCA)):
            return lhsSawCA == rhsSawCA
        case (.lanResponseInvalid(let lhsStatus), .lanResponseInvalid(let rhsStatus)):
            return lhsStatus == rhsStatus
        case (.relayResponseInvalid(let lhsStatus), .relayResponseInvalid(let rhsStatus)):
            return lhsStatus == rhsStatus
        case (.attestationRejected(let lhsStatus), .attestationRejected(let rhsStatus)):
            return lhsStatus == rhsStatus
        default:
            return false
        }
    }
}
