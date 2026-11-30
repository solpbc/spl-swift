// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import Crypto
import Foundation
import Network
import os
import Security

private let logger = SPLLogging.logger(for: .tls)
private let tlsQueue = DispatchQueue(label: "SPLTunnel.tls")

public struct PairingTLSConnection: Sendable {
    public let tls: InnerTLS
    public let caSPKIDER: [UInt8]
    /// The certificate the pin accepted.
    public let caCertificateDER: Data
}

public enum InnerTLSError: Error, Equatable, Sendable {
    case invalidPort(Int)
    case identityAssemblyFailed
    case invalidCertificate
    case invalidPrivateKey
    case peerNotPinned
    case caFingerprintMismatch
    /// The peer presented a certificate that does not chain to the paired journal's CA.
    /// `claimedJournalID` is what the peer claims, never a proven identity; see
    /// ``UnknownJournalSighting/claimedJournalID``.
    case unknownJournal(claimedJournalID: String?)
    case handshakeFailed(String)
    case sendFailed(String)
    case receiveFailed(String)
    case closed
    /// The system did not let this app reach the local network: the owner has turned Local
    /// Network access off for it. Only a direct pairing dial reports this.
    case localNetworkDenied
}

public actor InnerTLS {
    public nonisolated var inbound: AsyncThrowingStream<Data, Error> {
        inboundStream
    }

    private let connection: NWConnection
    private let inboundStream: AsyncThrowingStream<Data, Error>
    private let inboundContinuation: AsyncThrowingStream<Data, Error>.Continuation
    private let relayTransport: (any ByteTransport)?
    private var listener: NWListener?
    private var peerConnection: NWConnection?
    private var receiveTask: Task<Void, Never>?
    private var pumpTasks: [Task<Void, Never>] = []
    private var isClosed = false

    private init(
        connection: NWConnection,
        relayTransport: (any ByteTransport)? = nil,
        listener: NWListener? = nil,
        peerConnection: NWConnection? = nil,
        pumpTasks: [Task<Void, Never>] = []
    ) {
        self.connection = connection
        self.relayTransport = relayTransport
        self.listener = listener
        self.peerConnection = peerConnection
        self.pumpTasks = pumpTasks

        var continuation: AsyncThrowingStream<Data, Error>.Continuation!
        self.inboundStream = AsyncThrowingStream { continuation = $0 }
        self.inboundContinuation = continuation
    }

    /// Bind bridge listeners to loopback only to close needless LAN attack surface.
    static func makeBridgeListenerParameters() -> NWParameters {
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        return parameters
    }

    public static func connectLAN(
        host: String,
        port: Int,
        pairing: StoredPairing,
        unpinnedInterface: Bool = false
    ) async throws -> InnerTLS {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)), 1...65535 ~= port else {
            throw InnerTLSError.invalidPort(port)
        }

        let verifyFailure = TLSVerifyFailure()
        let options = try makeTLSOptions(pairing: pairing, verifyFailure: verifyFailure)
        let parameters = makeLANParameters(tls: options, host: host, unpinnedInterface: unpinnedInterface)
        let dialHost = await NAT64Synthesis.dialHost(host, port: nwPort.rawValue)
        let connection = NWConnection(host: dialHost, port: nwPort, using: parameters)
        let startedAt = ContinuousClock.now
        do {
            try await startAndWaitReady(connection)
        } catch let error as InnerTLSError {
            connection.cancel()
            if let reason = verifyFailure.reason {
                throw reason
            }
            throw error
        } catch {
            connection.cancel()
            if let reason = verifyFailure.reason {
                throw reason
            }
            throw innerTLSError(for: error)
        }

        let elapsed = startedAt.duration(to: .now).milliseconds
        logger.notice("handshake transport=\("lan", privacy: .public) duration_ms=\(elapsed, privacy: .public)")

        let tls = InnerTLS(connection: connection)
        await tls.startReceiveLoop()
        return tls
    }

    public static func connectLANCertless(
        host: String,
        port: Int,
        caFingerprintBytes: [UInt8],
        unpinnedInterface: Bool = false
    ) async throws -> InnerTLS {
        try await connectLANPairing(
            host: host,
            port: port,
            caFingerprintBytes: caFingerprintBytes,
            unpinnedInterface: unpinnedInterface
        ).tls
    }

    /// The certless direct pairing channel, with the certificate its CA pin accepted, so the
    /// ceremony can bind what the peer answers to that certificate.
    static func connectLANPairing(
        host: String,
        port: Int,
        caFingerprintBytes: [UInt8],
        unpinnedInterface: Bool = false
    ) async throws -> (tls: InnerTLS, caCertificateDER: Data) {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(clamping: port)), 1...65535 ~= port else {
            throw InnerTLSError.invalidPort(port)
        }

        let verifyFailure = TLSVerifyFailure()
        let trustCapture = PairingTrustCapture()
        let options = makeCertlessTLSOptions(
            caFingerprintBytes: caFingerprintBytes,
            verifyFailure: verifyFailure,
            trustCapture: trustCapture
        )
        let parameters = makeLANParameters(tls: options, host: host, unpinnedInterface: unpinnedInterface)
        let dialHost = await NAT64Synthesis.dialHost(host, port: nwPort.rawValue)
        let connection = NWConnection(host: dialHost, port: nwPort, using: parameters)
        // why: when the owner has turned Local Network access off for this app, the system
        // holds the connection unsatisfied and names that reason on its path. Nothing else
        // says so, and it is the one cause of a failed pairing the owner can fix in Settings.
        let localNetworkDenial = LocalNetworkDenial()
        connection.pathUpdateHandler = { path in
            if path.status == .unsatisfied, path.unsatisfiedReason == .localNetworkDenied {
                localNetworkDenial.mark()
            }
        }
        let startedAt = ContinuousClock.now
        do {
            try await startAndWaitReady(connection)
        } catch {
            let deniedLocalNetwork = localNetworkDenial.marked
                || connection.currentPath?.unsatisfiedReason == .localNetworkDenied
            connection.cancel()
            if let reason = verifyFailure.reason {
                throw reason
            }
            if deniedLocalNetwork {
                logger.notice("pairing dial unsatisfied reason=\("local_network_denied", privacy: .public)")
                throw InnerTLSError.localNetworkDenied
            }
            if let error = error as? InnerTLSError {
                throw error
            }
            throw innerTLSError(for: error)
        }

        let elapsed = startedAt.duration(to: .now).milliseconds
        logger.notice("handshake transport=\("lan-certless", privacy: .public) duration_ms=\(elapsed, privacy: .public)")

        guard let caCertificateDER = trustCapture.caCertificateDER else {
            connection.cancel()
            throw InnerTLSError.peerNotPinned
        }

        let tls = InnerTLS(connection: connection)
        await tls.startReceiveLoop()
        return (tls, caCertificateDER)
    }

    public static func connectViaTransport(transport: any ByteTransport, pairing: StoredPairing) async throws -> InnerTLS {
        let verifyFailure = TLSVerifyFailure()
        let options = try makeTLSOptions(pairing: pairing, verifyFailure: verifyFailure)
        let listener = try NWListener(using: makeBridgeListenerParameters())
        let acceptor = OneShotConnectionAcceptor()
        listener.newConnectionHandler = { connection in
            acceptor.complete(connection)
        }
        try await startAndWaitReady(listener)
        guard let port = listener.port else {
            listener.cancel()
            await transport.close()
            throw InnerTLSError.handshakeFailed("loopback listener did not bind")
        }

        let parameters = NWParameters(tls: options, tcp: NWProtocolTCP.Options())
        let connection = NWConnection(host: "127.0.0.1", port: port, using: parameters)
        let connectionWaiter = startAndReturnReadyWaiter(connection)
        var peer: NWConnection?
        var pumps: [Task<Void, Never>] = []

        do {
            let acceptedPeer = try await withTaskCancellationHandler {
                try await acceptor.wait()
            } onCancel: {
                acceptor.cancel()
            }
            peer = acceptedPeer
            try await startAndWaitReady(acceptedPeer)

            pumps = makePumpTasks(transport: transport, peer: acceptedPeer)
            let startedAt = ContinuousClock.now
            try await withTaskCancellationHandler {
                try await connectionWaiter.wait()
            } onCancel: {
                connection.cancel()
            }

            let elapsed = startedAt.duration(to: .now).milliseconds
            logger.notice("handshake transport=\(transport.transportKind, privacy: .public) duration_ms=\(elapsed, privacy: .public)")

            let tls = InnerTLS(
                connection: connection,
                relayTransport: transport,
                listener: listener,
                peerConnection: acceptedPeer,
                pumpTasks: pumps
            )
            await tls.startReceiveLoop()
            return tls
        } catch let error as InnerTLSError {
            pumps.forEach { $0.cancel() }
            peer?.cancel()
            connection.cancel()
            listener.cancel()
            await transport.close()
            if let reason = verifyFailure.reason {
                throw reason
            }
            throw error
        } catch {
            pumps.forEach { $0.cancel() }
            peer?.cancel()
            connection.cancel()
            listener.cancel()
            await transport.close()
            if let reason = verifyFailure.reason {
                throw reason
            }
            throw innerTLSError(for: error)
        }
    }

    public static func connectPairingViaTransport(transport: any ByteTransport, caPin: PairingCAPin) async throws -> PairingTLSConnection {
        let verifyFailure = TLSVerifyFailure()
        let trustCapture = PairingTrustCapture()
        let options = makePairingTLSOptions(caPin: caPin, verifyFailure: verifyFailure, trustCapture: trustCapture)
        let listener = try NWListener(using: makeBridgeListenerParameters())
        let acceptor = OneShotConnectionAcceptor()
        listener.newConnectionHandler = { connection in
            acceptor.complete(connection)
        }
        try await startAndWaitReady(listener)
        guard let port = listener.port else {
            listener.cancel()
            await transport.close()
            throw InnerTLSError.handshakeFailed("loopback listener did not bind")
        }

        let parameters = NWParameters(tls: options, tcp: NWProtocolTCP.Options())
        let connection = NWConnection(host: "127.0.0.1", port: port, using: parameters)
        let connectionWaiter = startAndReturnReadyWaiter(connection)
        var peer: NWConnection?
        var pumps: [Task<Void, Never>] = []

        do {
            let acceptedPeer = try await withTaskCancellationHandler {
                try await acceptor.wait()
            } onCancel: {
                acceptor.cancel()
            }
            peer = acceptedPeer
            try await startAndWaitReady(acceptedPeer)

            pumps = makePumpTasks(transport: transport, peer: acceptedPeer)
            let startedAt = ContinuousClock.now
            try await withTaskCancellationHandler {
                try await connectionWaiter.wait()
            } onCancel: {
                connection.cancel()
            }

            let elapsed = startedAt.duration(to: .now).milliseconds
            logger.notice("pairing handshake transport=\(transport.transportKind, privacy: .public) duration_ms=\(elapsed, privacy: .public)")

            guard let caSPKIDER = trustCapture.caSPKIDER,
                  let caCertificateDER = trustCapture.caCertificateDER else {
                pumps.forEach { $0.cancel() }
                acceptedPeer.cancel()
                connection.cancel()
                listener.cancel()
                await transport.close()
                throw InnerTLSError.peerNotPinned
            }

            let tls = InnerTLS(
                connection: connection,
                relayTransport: transport,
                listener: listener,
                peerConnection: acceptedPeer,
                pumpTasks: pumps
            )
            await tls.startReceiveLoop()
            return PairingTLSConnection(tls: tls, caSPKIDER: caSPKIDER, caCertificateDER: caCertificateDER)
        } catch let error as InnerTLSError {
            pumps.forEach { $0.cancel() }
            peer?.cancel()
            connection.cancel()
            listener.cancel()
            await transport.close()
            if let reason = verifyFailure.reason {
                throw reason
            }
            throw error
        } catch {
            pumps.forEach { $0.cancel() }
            peer?.cancel()
            connection.cancel()
            listener.cancel()
            await transport.close()
            if let reason = verifyFailure.reason {
                throw reason
            }
            throw innerTLSError(for: error)
        }
    }

    public func send(_ plaintext: Data) async throws {
        guard !isClosed else {
            throw InnerTLSError.closed
        }

        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                connection.send(content: plaintext, completion: .contentProcessed { error in
                    if let error {
                        continuation.resume(throwing: establishedTLSError(error, otherwise: InnerTLSError.sendFailed))
                    } else {
                        continuation.resume()
                    }
                })
            }
        } onCancel: {
            connection.cancel()
        }
    }

    public func close() async {
        guard !isClosed else {
            return
        }
        isClosed = true
        receiveTask?.cancel()
        for task in pumpTasks {
            task.cancel()
        }
        peerConnection?.cancel()
        listener?.cancel()
        connection.cancel()
        await relayTransport?.close()
        inboundContinuation.finish()
        logger.debug("closed reason=\("normalShutdown", privacy: .public)")
    }

    private func startReceiveLoop() {
        receiveTask = Task { [connection, inboundContinuation] in
            do {
                while !Task.isCancelled {
                    guard let data = try await receivePlaintext(from: connection) else {
                        inboundContinuation.finish()
                        return
                    }
                    inboundContinuation.yield(data)
                }
                inboundContinuation.finish()
            } catch {
                inboundContinuation.finish(throwing: establishedTLSError(error, otherwise: InnerTLSError.receiveFailed))
            }
        }
    }

    private static func makeTLSOptions(pairing: StoredPairing, verifyFailure: TLSVerifyFailure) throws -> NWProtocolTLS.Options {
        let caCertificates: [SecCertificate]
        do {
            caCertificates = try CertChain.certificates(fromPEM: pairing.caChainPEM)
        } catch {
            throw InnerTLSError.invalidCertificate
        }

        let identity = try makeIdentity(pairing: pairing)
        let options = NWProtocolTLS.Options()
        let secOptions = options.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(secOptions, .TLSv13)
        sec_protocol_options_set_max_tls_protocol_version(secOptions, .TLSv13)
        sec_protocol_options_set_local_identity(secOptions, identity)
        // why: SPLTunnel pins its private CA; the verify block replaces default hostname validation.
        sec_protocol_options_set_verify_block(secOptions, { metadata, trust, complete in
            let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
            let presented = presentedCertificates(metadata: metadata, trust: secTrust)
            SecTrustSetPolicies(secTrust, SecPolicyCreateBasicX509())
            SecTrustSetAnchorCertificates(secTrust, caCertificates as CFArray)
            SecTrustSetAnchorCertificatesOnly(secTrust, true)
            var error: CFError?
            let trusted = SecTrustEvaluateWithError(secTrust, &error)
            if !trusted {
                verifyFailure.set(untrustedPeerFailure(presented: presented, pinned: caCertificates))
            }
            complete(trusted)
        }, tlsQueue)
        return options
    }

    /// Why a peer whose chain did not verify against the pinned CA was refused.
    ///
    /// A leaf the pinned CA signed is the paired journal's own certificate failing another
    /// check, such as its dates against a wrong clock: an ordinary handshake failure. Any
    /// other peer is not the paired journal, and what it presented decides what it claims.
    static func untrustedPeerFailure(presented: [SecCertificate], pinned: [SecCertificate]) -> InnerTLSError {
        let pinnedDER = Set(pinned.map { SecCertificateCopyData($0) as Data })
        if let leaf = presented.first,
           !pinnedDER.contains(SecCertificateCopyData(leaf) as Data),
           pinned.contains(where: { CertChain.isSigned(leaf, by: $0) }) {
            return .handshakeFailed("paired journal certificate rejected")
        }
        if presented.contains(where: { pinnedDER.contains(SecCertificateCopyData($0) as Data) }) {
            // The paired journal's CA, presented without a certificate it signed.
            return .unknownJournal(claimedJournalID: nil)
        }
        return .unknownJournal(claimedJournalID: CertChain.claimedJournalID(presented: presented))
    }

    static func lanParametersForTesting(host: String, unpinnedInterface: Bool) -> NWParameters {
        makeLANParameters(tls: NWProtocolTLS.Options(), host: host, unpinnedInterface: unpinnedInterface)
    }

    private static func makeLANParameters(
        tls options: NWProtocolTLS.Options,
        host: String,
        unpinnedInterface: Bool
    ) -> NWParameters {
        let parameters = NWParameters(tls: options, tcp: NWProtocolTCP.Options())
        if TunnelAddressClassifier.isRFC1918IPv4Literal(host), !unpinnedInterface {
            parameters.prohibitedInterfaceTypes = [.other]
        }
        return parameters
    }

    private static func makeCertlessTLSOptions(
        caFingerprintBytes: [UInt8],
        verifyFailure: TLSVerifyFailure,
        trustCapture: PairingTrustCapture
    ) -> NWProtocolTLS.Options {
        makePairingTLSOptions(
            caPin: PairingCAPin(kind: .certificateSHA256, prefixBytes: caFingerprintBytes),
            verifyFailure: verifyFailure,
            mismatchReason: .caFingerprintMismatch,
            trustCapture: trustCapture
        )
    }

    private static func makePairingTLSOptions(
        caPin: PairingCAPin,
        verifyFailure: TLSVerifyFailure,
        mismatchReason: InnerTLSError = .peerNotPinned,
        trustCapture: PairingTrustCapture? = nil
    ) -> NWProtocolTLS.Options {
        let options = NWProtocolTLS.Options()
        let secOptions = options.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(secOptions, .TLSv13)
        sec_protocol_options_set_max_tls_protocol_version(secOptions, .TLSv13)
        // why: pairing obtains its client identity after this cert-less, CA-pinned channel is established.
        sec_protocol_options_set_verify_block(secOptions, { _, trust, complete in
            let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
            let chain = (SecTrustCopyCertificateChain(secTrust) as? [SecCertificate]) ?? []
            if let anchor = pairingTrustAnchorCertificate(chain: chain, caPin: caPin),
               let caSPKIDER = try? CertChain.canonicalP256SubjectPublicKeyInfoDER(certificate: anchor) {
                trustCapture?.set(caSPKIDER: caSPKIDER, certificateDER: SecCertificateCopyData(anchor) as Data)
                complete(true)
            } else {
                verifyFailure.set(mismatchReason)
                complete(false)
            }
        }, tlsQueue)
        return options
    }

    static func certlessTrustAccepts(chain: [SecCertificate], caFingerprintBytes: [UInt8]) -> Bool {
        guard caFingerprintBytes.count == 16 else {
            return false
        }
        return pairingTrustAccepts(
            chain: chain,
            caPin: PairingCAPin(kind: .certificateSHA256, prefixBytes: caFingerprintBytes)
        )
    }

    static func pairingTrustAccepts(chain: [SecCertificate], caPin: PairingCAPin) -> Bool {
        pairingTrustAnchorCertificate(chain: chain, caPin: caPin) != nil
    }

    private static func pairingTrustAnchorCertificate(chain: [SecCertificate], caPin: PairingCAPin) -> SecCertificate? {
        guard let anchorIndex = chain.firstIndex(where: { CertChain.pinMatches(certificate: $0, pin: caPin) }) else {
            return nil
        }
        let anchor = chain[anchorIndex]

        // Trust evaluation takes an anchor as given, and a pin matches on a hash. So prove what the
        // pinned certificate is: it signed itself, and it signed its way down to the leaf.
        guard CertChain.isSelfSigned(anchor),
              (0..<anchorIndex).allSatisfy({ CertChain.isSigned(chain[$0], by: chain[$0 + 1]) }) else {
            return nil
        }

        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(chain as CFArray, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
              let trust else {
            return nil
        }
        guard SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess else {
            return nil
        }
        guard SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess else {
            return nil
        }
        var error: CFError?
        guard SecTrustEvaluateWithError(trust, &error) else {
            return nil
        }
        return anchor
    }

    static func makeIdentity(pairing: StoredPairing) throws -> sec_identity_t {
        let certificates: [SecCertificate]
        do {
            certificates = try CertChain.certificates(fromPEM: pairing.clientCertPEM)
        } catch {
            throw InnerTLSError.invalidCertificate
        }
        guard let leaf = certificates.first else {
            throw InnerTLSError.invalidCertificate
        }

        let privateKey: P256.Signing.PrivateKey
        do {
            privateKey = try CryptoCSR.pkcs8PEMToPrivateKey(pairing.clientKeyPEM)
        } catch {
            throw InnerTLSError.invalidPrivateKey
        }

        let keyData = Data(privateKey.publicKey.x963Representation + privateKey.rawRepresentation)
        let attributes: [CFString: Any] = [
            kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass: kSecAttrKeyClassPrivate,
            kSecAttrKeySizeInBits: 256,
        ]
        var keyError: Unmanaged<CFError>?
        guard let secKey = SecKeyCreateWithData(keyData as CFData, attributes as CFDictionary, &keyError) else {
            throw InnerTLSError.invalidPrivateKey
        }
        #if os(macOS)
        guard let identity = SecIdentityCreate(nil, leaf, secKey) else {
            throw InnerTLSError.identityAssemblyFailed
        }
        #else
        let label = Self.makeIdentityKeychainLabel()
        let identity = try Self.assembleIdentityViaKeychain(leaf: leaf, key: secKey, label: label)
        defer { Self.cleanupKeychainIdentity(label: label) }
        #endif

        let intermediates = Array(certificates.dropFirst())
        if !intermediates.isEmpty, let wrapped = sec_identity_create_with_certificates(identity, intermediates as CFArray) {
            return wrapped
        }
        guard let wrapped = sec_identity_create(identity) else {
            throw InnerTLSError.identityAssemblyFailed
        }
        return wrapped
    }
}

private final class TLSVerifyFailure: @unchecked Sendable {
    // why: Security verify callbacks run on a dispatch queue while factories await NWConnection state.
    private let lock = NSLock()
    private var value: InnerTLSError?

    var reason: InnerTLSError? {
        lock.withLock { value }
    }

    func set(_ reason: InnerTLSError) {
        lock.withLock {
            if value == nil {
                value = reason
            }
        }
    }
}

private final class LocalNetworkDenial: @unchecked Sendable {
    // why: NWConnection path callbacks run on a dispatch queue while the dial awaits its state.
    private let lock = NSLock()
    private var value = false

    var marked: Bool {
        lock.withLock { value }
    }

    func mark() {
        lock.withLock { value = true }
    }
}

private final class PairingTrustCapture: @unchecked Sendable {
    // why: Security verify callbacks run on a dispatch queue while factories await NWConnection state.
    private let lock = NSLock()
    private var value: (caSPKIDER: [UInt8], certificateDER: Data)?

    var caSPKIDER: [UInt8]? {
        lock.withLock { value?.caSPKIDER }
    }

    var caCertificateDER: Data? {
        lock.withLock { value?.certificateDER }
    }

    func set(caSPKIDER: [UInt8], certificateDER: Data) {
        lock.withLock {
            if value == nil {
                value = (caSPKIDER, certificateDER)
            }
        }
    }
}

final class InnerTLSConnectionReadyWaiter: @unchecked Sendable {
    // why: NWConnection/NWListener state callbacks race cancellation; NSLock gives one-shot resume.
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Void, Error>?
    private var result: Result<Void, Error>?

    func wait() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let result: Result<Void, Error>? = lock.withLock {
                if let result = self.result {
                    return result
                }
                self.continuation = continuation
                return nil
            }

            if let result {
                continuation.resume(with: result)
            }
        }
    }

    func complete(_ result: Result<Void, Error>) {
        let continuation = lock.withLock {
            guard self.result == nil else {
                return nil as CheckedContinuation<Void, Error>?
            }
            self.result = result
            let continuation = self.continuation
            self.continuation = nil
            return continuation
        }
        continuation?.resume(with: result)
    }
}

final class OneShotConnectionAcceptor: @unchecked Sendable {
    // why: NWListener accepts on a queue while the factory awaits; NSLock guards one accepted connection.
    private let lock = NSLock()
    private var continuation: CheckedContinuation<NWConnection, Error>?
    private var connection: NWConnection?
    private var isCancelled = false
    private var didComplete = false

    func wait() async throws -> NWConnection {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<NWConnection, Error>) in
            let result: Result<NWConnection, Error>? = lock.withLock {
                if isCancelled {
                    return .failure(InnerTLSError.closed)
                }
                if let connection = self.connection {
                    self.connection = nil
                    return .success(connection)
                }
                if didComplete {
                    return .failure(InnerTLSError.closed)
                }
                self.continuation = continuation
                return nil
            }
            if let result {
                continuation.resume(with: result)
            }
        }
    }

    func complete(_ connection: NWConnection) {
        let (continuation, shouldCancelConnection) = lock.withLock {
            guard !isCancelled, !didComplete else {
                return (nil as CheckedContinuation<NWConnection, Error>?, true)
            }
            didComplete = true
            let continuation = self.continuation
            self.continuation = nil
            if continuation == nil {
                self.connection = connection
            }
            return (continuation, false)
        }
        if shouldCancelConnection {
            connection.cancel()
            return
        }
        continuation?.resume(returning: connection)
    }

    func cancel() {
        let (continuation, connection) = lock.withLock {
            guard !isCancelled else {
                return (nil as CheckedContinuation<NWConnection, Error>?, nil as NWConnection?)
            }
            isCancelled = true
            let continuation = self.continuation
            self.continuation = nil
            let connection = self.connection
            self.connection = nil
            return (continuation, connection)
        }
        connection?.cancel()
        continuation?.resume(throwing: InnerTLSError.closed)
    }
}

private func startAndWaitReady(_ connection: NWConnection) async throws {
    let waiter = startAndReturnReadyWaiter(connection)
    try await withTaskCancellationHandler {
        try await waiter.wait()
    } onCancel: {
        connection.cancel()
    }
}

func startAndReturnReadyWaiter(_ connection: NWConnection) -> InnerTLSConnectionReadyWaiter {
    let waiter = InnerTLSConnectionReadyWaiter()
    connection.stateUpdateHandler = { state in
        switch state {
        case .ready:
            waiter.complete(.success(()))
        case .failed(let error), .waiting(let error):
            waiter.complete(.failure(innerTLSError(for: error)))
        case .cancelled:
            waiter.complete(.failure(InnerTLSError.closed))
        case .setup, .preparing:
            break
        @unknown default:
            break
        }
    }
    connection.start(queue: tlsQueue)
    return waiter
}

func innerTLSError(for error: any Error) -> any Error {
    // why: an alert during the handshake comes from a peer this client has not yet confirmed,
    // so it is never the journal's verdict (proto/session.md § 7); it is an ordinary failure.
    if let sessionError = error as? SessionError {
        return sessionError
    }
    // why: a connection that never reached TLS says nothing about the peer's identity, so
    // only a TLS-layer failure may read as one; a refusal is a connect failure, and no route,
    // a timeout or a DNS miss is an address that did not answer.
    if let networkError = error as? NWError {
        switch networkError {
        case .tls:
            break
        case .posix(.ECONNREFUSED), .posix(.ECONNRESET), .posix(.ECONNABORTED):
            return SessionError.transportFailed("connect refused")
        default:
            return SessionError.unreachable
        }
    }
    return InnerTLSError.handshakeFailed(error.localizedDescription)
}

/// Maps a failed read or write on an established inner TLS connection, keeping a
/// received alert's status so the journal's verdict can be classified.
func establishedTLSError(_ error: any Error, otherwise: (String) -> InnerTLSError) -> any Error {
    if let networkError = error as? NWError,
       case .tls(let status) = networkError,
       HandshakeFailure.isReceivedAlert(status) {
        return TLSPeerAlert(status: status)
    }
    return otherwise(error.localizedDescription)
}

/// The certificates the peer presented, leaf first.
private func presentedCertificates(metadata: sec_protocol_metadata_t, trust: SecTrust) -> [SecCertificate] {
    let collector = PresentedCertificateCollector()
    let accessed = sec_protocol_metadata_access_peer_certificate_chain(metadata) { certificate in
        collector.append(sec_certificate_copy_ref(certificate).takeRetainedValue())
    }
    if accessed, !collector.certificates.isEmpty {
        return collector.certificates
    }
    return (SecTrustCopyCertificateChain(trust) as? [SecCertificate]) ?? []
}

private final class PresentedCertificateCollector: @unchecked Sendable {
    // why: Security calls the chain accessor synchronously on the verify queue; the lock keeps it safe if not.
    private let lock = NSLock()
    private var collected: [SecCertificate] = []

    var certificates: [SecCertificate] {
        lock.withLock { collected }
    }

    func append(_ certificate: SecCertificate) {
        lock.withLock { collected.append(certificate) }
    }
}

private func startAndWaitReady(_ listener: NWListener) async throws {
    let waiter = InnerTLSConnectionReadyWaiter()
    listener.stateUpdateHandler = { state in
        switch state {
        case .ready:
            waiter.complete(.success(()))
        case .failed(let error):
            waiter.complete(.failure(InnerTLSError.handshakeFailed(error.localizedDescription)))
        case .cancelled:
            waiter.complete(.failure(InnerTLSError.closed))
        case .setup, .waiting:
            break
        @unknown default:
            break
        }
    }
    listener.start(queue: tlsQueue)
    try await withTaskCancellationHandler {
        try await waiter.wait()
    } onCancel: {
        listener.cancel()
    }
}

/// How long the relay bridge keeps delivering what the relay returns after the relay leg
/// stopped taking this client's writes.
let relayBridgeVerdictGrace: Duration = .seconds(1)

// why: a journal that refuses this device sends its alert and closes, and the relay leg can
// end, or stop taking writes, in that same moment. Every byte the relay returns reaches the
// TLS client before teardown, and the loopback then ends with a FIN after those bytes, never
// a reset, so the attempt is classified by the journal's alert instead of as unreachable.
private func makePumpTasks(transport: any ByteTransport, peer: NWConnection) -> [Task<Void, Never>] {
    let inbound = Task {
        while !Task.isCancelled {
            let data: Data?
            do {
                data = try await transport.receive()
            } catch {
                break
            }
            guard let data else {
                break
            }
            do {
                try await sendRaw(data, to: peer)
            } catch {
                peer.cancel()
                await transport.close()
                return
            }
        }
        peer.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
        await transport.close()
    }

    let outbound = Task {
        while !Task.isCancelled {
            let data: Data?
            do {
                data = try await receiveRaw(from: peer)
            } catch {
                peer.cancel()
                await transport.close()
                return
            }
            guard let data else {
                await transport.close()
                return
            }
            do {
                try await transport.send(data)
            } catch {
                await waitForCompletion(of: inbound, upTo: relayBridgeVerdictGrace)
                await transport.close()
                return
            }
        }
    }

    return [inbound, outbound]
}

/// Returns when `task` finishes or `limit` passes, whichever is first. Awaiting a task's value
/// cannot be cancelled, so the two race to open a one-shot gate instead.
func waitForCompletion(of task: Task<Void, Never>, upTo limit: Duration) async {
    let gate = OneShotGate()
    let watcher = Task {
        await task.value
        gate.open()
    }
    let timer = Task {
        try? await Task.sleep(for: limit)
        gate.open()
    }
    await gate.wait()
    watcher.cancel()
    timer.cancel()
}

private final class OneShotGate: @unchecked Sendable {
    // why: the watcher and timer tasks race to open the gate; NSLock gives one resume.
    private let lock = NSLock()
    private var isOpen = false
    private var waiter: CheckedContinuation<Void, Never>?

    func wait() async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let resumeNow = lock.withLock {
                if isOpen {
                    return true
                }
                waiter = continuation
                return false
            }
            if resumeNow {
                continuation.resume()
            }
        }
    }

    func open() {
        let continuation = lock.withLock {
            guard !isOpen else {
                return nil as CheckedContinuation<Void, Never>?
            }
            isOpen = true
            let continuation = waiter
            waiter = nil
            return continuation
        }
        continuation?.resume()
    }
}

private func sendRaw(_ data: Data, to connection: NWConnection) async throws {
    try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
        connection.send(content: data, completion: .contentProcessed { error in
            if let error {
                continuation.resume(throwing: error)
            } else {
                continuation.resume()
            }
        })
    }
}

private func receiveRaw(from connection: NWConnection) async throws -> Data? {
    try await withCheckedThrowingContinuation { continuation in
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { data, _, isComplete, error in
            if let error {
                continuation.resume(throwing: error)
                return
            }
            if let data, !data.isEmpty {
                continuation.resume(returning: data)
                return
            }
            if isComplete {
                continuation.resume(returning: nil)
                return
            }
            continuation.resume(returning: nil)
        }
    }
}

private func receivePlaintext(from connection: NWConnection) async throws -> Data? {
    try await withCheckedThrowingContinuation { continuation in
        connection.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { data, _, isComplete, error in
            if let error {
                continuation.resume(throwing: error)
                return
            }
            if let data, !data.isEmpty {
                continuation.resume(returning: data)
                return
            }
            if isComplete {
                continuation.resume(returning: nil)
                return
            }
            continuation.resume(returning: nil)
        }
    }
}

private extension Duration {
    var milliseconds: Int {
        let components = components
        return Int(components.seconds * 1_000 + components.attoseconds / 1_000_000_000_000_000)
    }
}
