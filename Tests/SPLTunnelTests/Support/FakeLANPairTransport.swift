// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import Foundation
import Security
@testable import SPLTunnel

enum FakeLANPairError: Error, Equatable, Sendable {
    case unreachable
    case missingOutcome
}

enum FakeLANOutcome: Sendable {
    case response(status: Int, body: Data)
    case error(any Error & Sendable)
}

enum FakeLANPrepareOutcome: Sendable {
    case attempt(FakeLANOutcome)
    case error(any Error & Sendable)
    /// Never resolves on its own — simulates a silent-drop candidate. Only
    /// returns if the caller's own timeout cancels the sleep.
    case hang
    /// Comes up after `delay` even if cancelled meanwhile, as a connection that completes
    /// just as its dialler gives up on it would.
    case delayed(Duration, FakeLANOutcome)
}

struct FakeLANPrepare: Sendable, Equatable {
    let host: String
    let port: Int
    let caFingerprintBytes: [UInt8]
    var unpinnedInterface = false
}

struct FakeLANRequest: Sendable, Equatable {
    let host: String
    let port: Int
    let caFingerprintBytes: [UInt8]
    let requestBytes: Data
}

actor FakeLANPairTransport: LANPairTransport {
    private var prepareOutcomes: [FakeLANPrepareOutcome]
    private let recorder = FakeLANRecorder()

    init(outcomes: [FakeLANOutcome]) {
        self.prepareOutcomes = outcomes.map { .attempt($0) }
    }

    init(prepareOutcomes: [FakeLANPrepareOutcome]) {
        self.prepareOutcomes = prepareOutcomes
    }

    var prepares: [FakeLANPrepare] {
        get async {
            await recorder.prepares
        }
    }

    var requests: [FakeLANRequest] {
        get async {
            await recorder.requests
        }
    }

    var requestCount: Int {
        get async {
            await recorder.requestCount
        }
    }

    var closeCount: Int {
        get async {
            await recorder.closeCount
        }
    }

    func prepare(
        host: String,
        port: Int,
        caFingerprintBytes: [UInt8],
        unpinnedInterface: Bool
    ) async throws -> any LANPairAttempt {
        let prepare = FakeLANPrepare(
            host: host,
            port: port,
            caFingerprintBytes: caFingerprintBytes,
            unpinnedInterface: unpinnedInterface
        )
        await recorder.recordPrepare(prepare)
        guard !prepareOutcomes.isEmpty else {
            throw FakeLANPairError.missingOutcome
        }
        let outcome = prepareOutcomes.removeFirst()
        switch outcome {
        case .error(let error):
            throw error
        case .attempt(let sendOutcome):
            return FakeLANPairAttempt(prepare: prepare, outcome: sendOutcome, recorder: recorder)
        case .hang:
            try await Task.sleep(for: .seconds(60))
            throw FakeLANPairError.missingOutcome
        case .delayed(let delay, let sendOutcome):
            await Task.detached { try? await Task.sleep(for: delay) }.value
            return FakeLANPairAttempt(prepare: prepare, outcome: sendOutcome, recorder: recorder)
        }
    }
}

private actor FakeLANPairAttempt: LANPairAttempt {
    /// An honest fake: the certificate its pin accepted is the one its response names.
    nonisolated let pinnedCACertificateDER: Data
    private let prepare: FakeLANPrepare
    private let outcome: FakeLANOutcome
    private let recorder: FakeLANRecorder
    private var closed = false

    init(prepare: FakeLANPrepare, outcome: FakeLANOutcome, recorder: FakeLANRecorder) {
        self.prepare = prepare
        self.outcome = outcome
        self.recorder = recorder
        self.pinnedCACertificateDER = Self.certificateNamed(by: outcome)
    }

    func send(requestBytes: Data) async throws -> (status: Int, body: Data) {
        await recorder.recordRequest(FakeLANRequest(
            host: prepare.host,
            port: prepare.port,
            caFingerprintBytes: prepare.caFingerprintBytes,
            requestBytes: requestBytes
        ))
        switch outcome {
        case .response(let status, let body):
            return (status, body)
        case .error(let error):
            throw error
        }
    }

    func close() async {
        guard !closed else {
            return
        }
        closed = true
        await recorder.recordClose()
    }

    private static func certificateNamed(by outcome: FakeLANOutcome) -> Data {
        guard case .response(_, let body) = outcome,
              let json = try? JSONSerialization.jsonObject(with: body) as? [String: Any],
              let pem = (json["ca_chain"] as? [String])?.first,
              let certificate = (try? CertChain.certificates(fromPEM: pem))?.first else {
            return Data()
        }
        return SecCertificateCopyData(certificate) as Data
    }
}

private actor FakeLANRecorder {
    private(set) var prepares: [FakeLANPrepare] = []
    private(set) var requests: [FakeLANRequest] = []
    private var recordedCloseCount = 0

    var requestCount: Int {
        requests.count
    }

    var closeCount: Int {
        recordedCloseCount
    }

    func recordPrepare(_ prepare: FakeLANPrepare) {
        prepares.append(prepare)
    }

    func recordRequest(_ request: FakeLANRequest) {
        requests.append(request)
    }

    func recordClose() {
        recordedCloseCount += 1
    }
}
