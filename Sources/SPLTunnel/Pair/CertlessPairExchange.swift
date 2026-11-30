// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import Foundation
import Security

protocol LANPairTransport: Sendable {
    /// `unpinnedInterface` dials a private address on whatever route the system has, a VPN's
    /// included, instead of only on the local network's own interfaces.
    func prepare(
        host: String,
        port: Int,
        caFingerprintBytes: [UInt8],
        unpinnedInterface: Bool
    ) async throws -> any LANPairAttempt
}

protocol LANPairAttempt: Sendable {
    /// The DER of the certificate the link's CA pin accepted on this attempt.
    var pinnedCACertificateDER: Data { get }
    func send(requestBytes: Data) async throws -> (status: Int, body: Data)
    func close() async
}

enum CertlessPairError: Error, Equatable, Sendable {
    case closedBeforeStatus
    case malformedResponse
    /// The journal the link's CA pin confirmed refused this certless connection: it has no
    /// pairing window open.
    case pairingWindowClosed
}

/// Whether the journal refused a certless pairing connection after the handshake.
private actor CertlessRefusal {
    private(set) var refused = false

    func mark() {
        refused = true
    }
}

struct CertlessPairExchange: LANPairTransport {
    init() {}

    func prepare(
        host: String,
        port: Int,
        caFingerprintBytes: [UInt8],
        unpinnedInterface: Bool
    ) async throws -> any LANPairAttempt {
        let (tls, pinnedCACertificateDER) = try await InnerTLS.connectLANPairing(
            host: host,
            port: port,
            caFingerprintBytes: caFingerprintBytes,
            unpinnedInterface: unpinnedInterface
        )
        let mux = Multiplexer(sink: { data in
            try await tls.send(data)
        }, role: .dialer)
        let refusal = CertlessRefusal()
        let pump = Task {
            do {
                for try await chunk in tls.inbound {
                    try await mux.feedInbound(chunk)
                }
                await mux.tearDown(reason: .transportFailure)
            } catch {
                if Self.isCertificateRequiredAlert(error) {
                    await refusal.mark()
                }
                await mux.tearDown(reason: .transportFailure)
            }
        }

        do {
            let stream = try await mux.openStream()
            return CertlessPairAttempt(
                pinnedCACertificateDER: pinnedCACertificateDER,
                tls: tls,
                mux: mux,
                pump: pump,
                refusal: refusal,
                stream: stream
            )
        } catch {
            let resolved = await Self.resolveFailure(error, pump: pump, refusal: refusal)
            await CertlessPairAttempt.cleanup(tls: tls, mux: mux, pump: pump, reason: .transportFailure)
            throw resolved
        }
    }

    /// Whether `error` is the alert a journal sends a certless connection it will not admit.
    ///
    /// This connection is ready only after the link's CA pin confirmed the journal and the
    /// client sent its Finished, so an alert read on it is the journal's own (proto/session.md
    /// § 7). A journal demands a client certificate on this door exactly when no pairing window
    /// is open, and refuses a connection without one with certificate required (116), which
    /// Network.framework reports as `errSSLPeerCertUnknown`. That status also covers certificate
    /// unknown (46), which a journal sends only about a client certificate, and this connection
    /// presents none. Any other alert stays an ordinary failure.
    static func isCertificateRequiredAlert(_ error: any Error) -> Bool {
        (error as? TLSPeerAlert)?.status == errSSLPeerCertUnknown
    }

    /// The error to report for a failure on a ready certless connection. The journal's refusal
    /// reaches the reader while a write may fail first, so a failure waits briefly for it.
    fileprivate static func resolveFailure(
        _ error: any Error,
        pump: Task<Void, Never>,
        refusal: CertlessRefusal
    ) async -> any Error {
        if Task.isCancelled || error is CancellationError || error as? CertlessPairError == .malformedResponse {
            return error
        }
        if isCertificateRequiredAlert(error) {
            return CertlessPairError.pairingWindowClosed
        }
        await waitForCompletion(of: pump, upTo: verdictReadGrace)
        return await refusal.refused ? CertlessPairError.pairingWindowClosed : error
    }

    static func encodeRequest(host: String, path: String, jsonBody: Data) -> Data {
        var request = Data()
        request.append(Data("POST \(path) HTTP/1.1\r\n".utf8))
        request.append(Data("Host: \(host)\r\n".utf8))
        request.append(Data("Content-Type: application/json\r\n".utf8))
        request.append(Data("Content-Length: \(jsonBody.count)\r\n".utf8))
        request.append(Data("\r\n".utf8))
        request.append(jsonBody)
        return request
    }

    static func parseResponse(_ data: Data) throws -> (status: Int, body: Data)? {
        let lineBreak = Data("\r\n".utf8)
        guard let statusLineRange = data.range(of: lineBreak) else {
            return nil
        }

        let statusLine = data[..<statusLineRange.lowerBound]
        let status = try parseStatusLine(statusLine)
        let headerTerminator = Data("\r\n\r\n".utf8)
        guard let headerRange = data.range(of: headerTerminator) else {
            return nil
        }

        let headerData: Data.SubSequence
        if headerRange.lowerBound == statusLineRange.lowerBound {
            headerData = data[statusLineRange.upperBound..<statusLineRange.upperBound]
        } else {
            guard headerRange.lowerBound >= statusLineRange.upperBound else {
                throw CertlessPairError.malformedResponse
            }
            headerData = data[statusLineRange.upperBound..<headerRange.lowerBound]
        }
        let contentLength = try parseContentLength(headerData)
        let bodyStart = headerRange.upperBound
        let bodyEnd = bodyStart + contentLength
        guard data.endIndex >= bodyEnd else {
            return nil
        }

        return (status: status, body: Data(data[bodyStart..<bodyEnd]))
    }

    fileprivate static func readResponse(from stream: MuxStream) async throws -> (status: Int, body: Data) {
        var buffer = Data()
        do {
            for try await chunk in stream.inbound {
                buffer.append(chunk)
                if let response = try parseResponse(buffer) {
                    return response
                }
            }
        } catch {
            throw incompleteResponseError(buffer: buffer)
        }
        throw incompleteResponseError(buffer: buffer)
    }

    private static func incompleteResponseError(buffer: Data) -> CertlessPairError {
        buffer.isEmpty ? .closedBeforeStatus : .malformedResponse
    }

    private static func parseStatusLine(_ data: Data.SubSequence) throws -> Int {
        guard let line = String(data: data, encoding: .utf8) else {
            throw CertlessPairError.malformedResponse
        }
        let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count >= 2,
              parts[0].hasPrefix("HTTP/"),
              let status = Int(parts[1]),
              100...999 ~= status else {
            throw CertlessPairError.malformedResponse
        }
        return status
    }

    private static func parseContentLength(_ data: Data.SubSequence) throws -> Int {
        guard let headers = String(data: data, encoding: .utf8) else {
            throw CertlessPairError.malformedResponse
        }
        var contentLength: Int?
        for line in headers.components(separatedBy: "\r\n") where !line.isEmpty {
            let parts = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count == 2 else {
                throw CertlessPairError.malformedResponse
            }
            let name = parts[0].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let value = parts[1].trimmingCharacters(in: .whitespacesAndNewlines)
            if name == "transfer-encoding", value.lowercased().contains("chunked") {
                throw CertlessPairError.malformedResponse
            }
            if name == "content-length" {
                guard contentLength == nil,
                      let length = Int(value),
                      length >= 0 else {
                    throw CertlessPairError.malformedResponse
                }
                contentLength = length
            }
        }
        guard let contentLength else {
            throw CertlessPairError.malformedResponse
        }
        return contentLength
    }
}

private actor CertlessPairAttempt: LANPairAttempt {
    nonisolated let pinnedCACertificateDER: Data
    private let tls: InnerTLS
    private let mux: Multiplexer
    private let pump: Task<Void, Never>
    private let refusal: CertlessRefusal
    private let stream: MuxStream
    private var closed = false

    init(
        pinnedCACertificateDER: Data,
        tls: InnerTLS,
        mux: Multiplexer,
        pump: Task<Void, Never>,
        refusal: CertlessRefusal,
        stream: MuxStream
    ) {
        self.pinnedCACertificateDER = pinnedCACertificateDER
        self.tls = tls
        self.mux = mux
        self.pump = pump
        self.refusal = refusal
        self.stream = stream
    }

    func send(requestBytes: Data) async throws -> (status: Int, body: Data) {
        guard !closed else {
            throw InnerTLSError.closed
        }
        do {
            try await stream.write(requestBytes)
            return try await CertlessPairExchange.readResponse(from: stream)
        } catch {
            throw await CertlessPairExchange.resolveFailure(error, pump: pump, refusal: refusal)
        }
    }

    func close() async {
        guard !closed else {
            return
        }
        closed = true
        await Self.cleanup(tls: tls, mux: mux, pump: pump, reason: .normalShutdown)
    }

    static func cleanup(tls: InnerTLS, mux: Multiplexer, pump: Task<Void, Never>, reason: TearDownReason) async {
        pump.cancel()
        await mux.tearDown(reason: reason)
        await tls.close()
        await pump.value
    }
}
