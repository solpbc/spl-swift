// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import Foundation

/// Proof that a loopback client is this app rather than another process on
/// the same machine.
///
/// The proxy listens on `127.0.0.1`, which every process on the host can reach:
/// another app, or a web page in any browser. Whatever it forwards reaches the
/// journal as the paired device, and a paired device is the owner. So the proxy
/// admits a connection only when its first HTTP/1.x request head carries an
/// exact `Host: 127.0.0.1:<port>` for the bound listener port and this 256-bit
/// capability as a `SameSite=Strict`, `HttpOnly` cookie. A cookie is the one
/// carrier WebKit attaches to every request a page makes without changing its
/// URL; URLSession callers attach the same cookie explicitly.
///
/// The token is 256 random bits (64 lowercase ASCII hex characters), held in
/// memory for the life of the process, and never persisted or logged.
public struct LoopbackCapability: Sendable, Equatable, CustomStringConvertible {
    /// The cookie name the proxy looks for.
    public static let cookieName = "spl_loopback"

    /// This process's capability, generated on first use.
    public static let process = LoopbackCapability(token: randomToken())

    /// The largest request head the proxy reads while validating admission.
    static let maxRequestHeadBytes = 16 * 1024

    let token: String

    init(token: String) {
        self.token = token
    }

    /// The `Cookie` header value a URLSession request to the proxy carries.
    public var cookieHeaderValue: String {
        "\(Self.cookieName)=\(token)"
    }

    /// The cookie a web view's cookie store holds so its pages carry the
    /// capability on every request to `host`.
    public func httpCookie(host: String = "127.0.0.1") -> HTTPCookie? {
        HTTPCookie(properties: [
            .name: Self.cookieName,
            .value: token,
            .domain: host,
            .path: "/",
            .sameSitePolicy: HTTPCookieStringPolicy.sameSiteStrict.rawValue,
            HTTPCookiePropertyKey("HttpOnly"): "TRUE",
        ])
    }

    // Never the token: a capability that reaches a log line is a capability
    // anyone who can read the log holds.
    public var description: String {
        "LoopbackCapability(redacted)"
    }

    private static func randomToken() -> String {
        let hex: [UInt8] = Array("0123456789abcdef".utf8)
        var generator = SystemRandomNumberGenerator()
        var output: [UInt8] = []
        output.reserveCapacity(64)
        for _ in 0..<32 {
            let byte = UInt8.random(in: .min ... .max, using: &generator)
            output.append(hex[Int(byte >> 4)])
            output.append(hex[Int(byte & 0x0f)])
        }
        return String(decoding: output, as: UTF8.self)
    }
}

enum LoopbackRefusal: String, Sendable, Equatable {
    /// Missing, duplicate, malformed, or non-matching loopback `Host` header,
    /// or an invalid HTTP/1.x first request head.
    case badHost = "bad_host"
    /// No `spl_loopback` cookie in the request head.
    case missing
    /// An `spl_loopback` cookie with the wrong value.
    case mismatch
    /// No complete request head within `maxRequestHeadBytes`.
    case oversize
}

enum LoopbackAdmission: Sendable, Equatable {
    /// More bytes are needed before the head is complete.
    case incomplete
    case admitted
    case refused(LoopbackRefusal)
}

extension LoopbackCapability {
    /// Judges the bytes a connection has sent so far against the bound port
    /// and this capability.
    ///
    /// Only the first request's head is examined: nothing but the process that
    /// opened a TCP connection can write into it, so a connection admitted once
    /// stays admitted and is forwarded as a raw byte stream for its keep-alive
    /// requests and any upgrade.
    func admission(of buffered: Data, expectedPort: UInt16) -> LoopbackAdmission {
        let terminator = Data("\r\n\r\n".utf8)
        guard let end = buffered.range(of: terminator) else {
            return buffered.count > Self.maxRequestHeadBytes ? .refused(.oversize) : .incomplete
        }
        let headLength = end.lowerBound - buffered.startIndex
        guard headLength <= Self.maxRequestHeadBytes else {
            return .refused(.oversize)
        }
        guard expectedPort != 0 else {
            return .refused(.badHost)
        }

        let headBytes = Array(buffered[buffered.startIndex..<end.lowerBound])
        guard String(bytes: headBytes, encoding: .utf8) != nil else {
            return .refused(.badHost)
        }

        let lines = Self.splitCRLF(headBytes)
        guard let requestLine = lines.first else {
            return .refused(.badHost)
        }
        for line in lines where line.contains(0x0d) || line.contains(0x0a) {
            return .refused(.badHost)
        }

        guard Self.isValidRequestLine(requestLine) else {
            return .refused(.badHost)
        }

        let expectedHost = Array("127.0.0.1:\(expectedPort)".utf8)
        let cookieNameBytes = Array(Self.cookieName.utf8)
        let tokenBytes = Array(token.utf8)

        var hostCount = 0
        var hostMatches = false
        var sawCookie = false
        var cookieMatches = false

        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: 0x3a) else {
                return .refused(.badHost)
            }
            let name = line[..<colon]
            guard !name.isEmpty, name.allSatisfy(Self.isTchar) else {
                return .refused(.badHost)
            }
            let value = Self.trimOWS(line[line.index(after: colon)...])

            if Self.asciiCaseInsensitiveEqual(name, "host") {
                hostCount += 1
                if hostCount == 1 {
                    hostMatches = Self.constantTimeEqual(value, expectedHost)
                }
            } else if Self.asciiCaseInsensitiveEqual(name, "cookie") {
                for pair in value.split(separator: 0x3b, omittingEmptySubsequences: false) {
                    let trimmed = Self.trimOWS(pair)
                    guard let equals = trimmed.firstIndex(of: 0x3d),
                          trimmed[..<equals].elementsEqual(cookieNameBytes) else {
                        continue
                    }
                    sawCookie = true
                    if Self.constantTimeEqual(trimmed[trimmed.index(after: equals)...], tokenBytes) {
                        cookieMatches = true
                    }
                }
            }
        }

        guard hostCount == 1 && hostMatches else {
            return .refused(.badHost)
        }
        guard cookieMatches else {
            return .refused(sawCookie ? .mismatch : .missing)
        }
        return .admitted
    }

    private static func splitCRLF(_ bytes: [UInt8]) -> [ArraySlice<UInt8>] {
        var lines: [ArraySlice<UInt8>] = []
        var lineStart = bytes.startIndex
        var index = bytes.startIndex
        let end = bytes.endIndex
        while index < end {
            if bytes[index] == 0x0d, index + 1 < end, bytes[index + 1] == 0x0a {
                lines.append(bytes[lineStart..<index])
                index += 2
                lineStart = index
            } else {
                index += 1
            }
        }
        lines.append(bytes[lineStart..<end])
        return lines
    }

    private static func isValidRequestLine(_ line: ArraySlice<UInt8>) -> Bool {
        let parts = line.split(separator: 0x20, omittingEmptySubsequences: false)
        guard parts.count == 3 else {
            return false
        }
        let method = parts[0]
        let target = parts[1]
        let version = parts[2]
        guard !method.isEmpty, method.allSatisfy(Self.isTchar),
              target.first == 0x2f, target.allSatisfy(Self.isVchar),
              version.elementsEqual("HTTP/1.1".utf8) || version.elementsEqual("HTTP/1.0".utf8) else {
            return false
        }
        return true
    }

    private static func isTchar(_ byte: UInt8) -> Bool {
        switch byte {
        case 0x30...0x39, 0x41...0x5a, 0x61...0x7a,
             0x21, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2a,
             0x2b, 0x2d, 0x2e, 0x5e, 0x5f, 0x60, 0x7c, 0x7e:
            return true
        default:
            return false
        }
    }

    private static func isVchar(_ byte: UInt8) -> Bool {
        byte >= 0x21 && byte <= 0x7e
    }

    private static func trimOWS(_ bytes: ArraySlice<UInt8>) -> ArraySlice<UInt8> {
        var start = bytes.startIndex
        var end = bytes.endIndex
        while start < end && (bytes[start] == 0x20 || bytes[start] == 0x09) {
            start = bytes.index(after: start)
        }
        while end > start {
            let previous = bytes.index(before: end)
            if bytes[previous] == 0x20 || bytes[previous] == 0x09 {
                end = previous
            } else {
                break
            }
        }
        return bytes[start..<end]
    }

    private static func asciiCaseInsensitiveEqual(_ bytes: ArraySlice<UInt8>, _ lowercaseASCII: String) -> Bool {
        let expected = lowercaseASCII.utf8
        guard bytes.count == expected.count else {
            return false
        }
        for (lhs, rhs) in zip(bytes, expected) {
            let lower = (lhs >= 0x41 && lhs <= 0x5a) ? (lhs + 0x20) : lhs
            if lower != rhs {
                return false
            }
        }
        return true
    }

    private static func constantTimeEqual(_ candidate: ArraySlice<UInt8>, _ expected: [UInt8]) -> Bool {
        guard candidate.count == expected.count else {
            return false
        }
        var difference: UInt8 = 0
        for (lhs, rhs) in zip(candidate, expected) {
            difference |= lhs ^ rhs
        }
        return difference == 0
    }
}
