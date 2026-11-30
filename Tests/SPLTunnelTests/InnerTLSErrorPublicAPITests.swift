// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import SPLTunnel
import Testing

@Suite("InnerTLSError Public API")
struct InnerTLSErrorPublicAPITests {
    @Test func publicCasesRemainPreAccessDeniedSurface() {
        let errors: [InnerTLSError] = [
            .invalidPort(443),
            .identityAssemblyFailed,
            .invalidCertificate,
            .invalidPrivateKey,
            .peerNotPinned,
            .caFingerprintMismatch,
            .unknownJournal(claimedJournalID: "claimed"),
            .handshakeFailed("test"),
            .sendFailed("test"),
            .receiveFailed("test"),
            .closed,
            .localNetworkDenied,
        ]

        #expect(errors.map(publicCaseName) == [
            "invalidPort",
            "identityAssemblyFailed",
            "invalidCertificate",
            "invalidPrivateKey",
            "peerNotPinned",
            "caFingerprintMismatch",
            "unknownJournal",
            "handshakeFailed",
            "sendFailed",
            "receiveFailed",
            "closed",
            "localNetworkDenied",
        ])
    }

    private func publicCaseName(_ error: InnerTLSError) -> String {
        switch error {
        case .invalidPort:
            "invalidPort"
        case .identityAssemblyFailed:
            "identityAssemblyFailed"
        case .invalidCertificate:
            "invalidCertificate"
        case .invalidPrivateKey:
            "invalidPrivateKey"
        case .peerNotPinned:
            "peerNotPinned"
        case .caFingerprintMismatch:
            "caFingerprintMismatch"
        case .unknownJournal:
            "unknownJournal"
        case .handshakeFailed:
            "handshakeFailed"
        case .sendFailed:
            "sendFailed"
        case .receiveFailed:
            "receiveFailed"
        case .closed:
            "closed"
        case .localNetworkDenied:
            "localNetworkDenied"
        }
    }
}
