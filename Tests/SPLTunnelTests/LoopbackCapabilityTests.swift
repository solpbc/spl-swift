// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import Foundation
import Testing
@testable import SPLTunnel

@Suite("LoopbackCapability")
struct LoopbackCapabilityTests {
    private static let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    private static let expectedPort: UInt16 = 50_000
    private let capability = LoopbackCapability(token: Self.token)

    private func head(
        requestLine: String = "GET /app/home HTTP/1.1",
        hostHeader: String? = "Host: 127.0.0.1:50000",
        _ headers: [String] = []
    ) -> Data {
        var lines = [requestLine]
        if let hostHeader {
            lines.append(hostHeader)
        }
        lines.append(contentsOf: headers)
        lines.append(contentsOf: ["", ""])
        return Data(lines.joined(separator: "\r\n").utf8)
    }

    @Test func theProcessCapabilityIsStableRandomAndRedacted() {
        let process = LoopbackCapability.process
        #expect(process == LoopbackCapability.process)
        #expect(process.token.count == 64)
        #expect(process.token.utf8.allSatisfy { ($0 >= 0x30 && $0 <= 0x39) || ($0 >= 0x61 && $0 <= 0x66) })
        #expect(process.token != String(repeating: "0", count: 64))
        #expect(!String(describing: process).contains(process.token))
        #expect(process.cookieHeaderValue == "spl_loopback=\(process.token)")
    }

    @Test func theWebViewCookieIsHostOnlySessionHTTPOnlyAndSameSiteStrict() throws {
        for subject in [LoopbackCapability.process, capability] {
            let cookie = try #require(subject.httpCookie())
            #expect(cookie.name == "spl_loopback")
            #expect(cookie.value == subject.token)
            #expect(cookie.value.count == 64)
            #expect(cookie.domain == "127.0.0.1")
            #expect(cookie.path == "/")
            #expect(cookie.isSessionOnly)
            #expect(cookie.isHTTPOnly)
            #expect(cookie.sameSitePolicy == .sameSiteStrict)
        }
    }

    @Test(arguments: [
        ["Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["cookie: theme=dark; spl_loopback=\(LoopbackCapabilityTests.token); other=1"],
        ["COOKIE:spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Cookie: theme=dark;\tspl_loopback=\(LoopbackCapabilityTests.token)\t ; other=1"],
        ["Cookie: theme=dark", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Cookie: spl_loopback=wrong", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
    ])
    func theRightCookieAndExactHostAreAdmitted(headers: [String]) {
        #expect(capability.admission(of: head(headers), expectedPort: Self.expectedPort) == .admitted)
    }

    @Test(arguments: [
        ("GET /app/home HTTP/1.1", "Host: 127.0.0.1:50000"),
        ("GET /app/home HTTP/1.0", "host: 127.0.0.1:50000"),
        ("POST /api/items?a=1 HTTP/1.1", "HOST:127.0.0.1:50000"),
        ("OPTIONS /api/items HTTP/1.1", "Host:\t 127.0.0.1:50000 \t"),
    ])
    func validHostCasingOWSAndHTTP1VersionsAreAdmitted(requestLine: String, hostHeader: String) {
        let request = head(
            requestLine: requestLine,
            hostHeader: hostHeader,
            ["Cookie: \(capability.cookieHeaderValue)"]
        )
        #expect(capability.admission(of: request, expectedPort: Self.expectedPort) == .admitted)
    }

    @Test(arguments: [
        [String](),
        ["Cookie: theme=dark"],
        ["Cookie: xspl_loopback=\(LoopbackCapabilityTests.token)"],
        ["X-Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["X-SPL-Loopback: \(LoopbackCapabilityTests.token)"],
    ])
    func aHeadWithoutTheCookieIsRefusedAsMissing(headers: [String]) {
        #expect(capability.admission(of: head(headers), expectedPort: Self.expectedPort) == .refused(.missing))
    }

    @Test(arguments: [
        "Cookie: spl_loopback=",
        "Cookie: spl_loopback=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdee",
        "Cookie: spl_loopback=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0",
        "Cookie: spl_loopback=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
        "Cookie: spl_loopback=x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "Cookie: spl_loopback=0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
        "Cookie: spl_loopback=\u{00A0}\(LoopbackCapabilityTests.token)",
        "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)\u{00A0}",
    ])
    func aWrongValueIsRefusedAsMismatch(header: String) {
        #expect(capability.admission(of: head([header]), expectedPort: Self.expectedPort) == .refused(.mismatch))
    }

    @Test(arguments: [
        // Missing, bare, wrong-port, wrong-host, userinfo, non-canonical port, trailing path, non-OWS Unicode whitespace
        ["Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: 127.0.0.1", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: 127.0.0.1:50001", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: localhost:50000", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: [::1]:50000", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: evil.example", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: user@127.0.0.1:50000", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: 127.0.0.1:050000", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: 127.0.0.1:50000/path", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: \u{00A0}127.0.0.1:50000", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: 127.0.0.1:50000\u{00A0}", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        // Duplicate Host headers (in every order, including after a valid Cookie)
        ["Host: 127.0.0.1:50000", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)", "Host: evil.example"],
        ["Host: evil.example", "Host: 127.0.0.1:50000", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: 127.0.0.1:50000", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)", "Host: 127.0.0.1:50000"],
        // Malformed header framing: whitespace before colon, obs-fold, colonless, empty header name
        ["Host : 127.0.0.1:50000", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: 127.0.0.1:50000", "Cookie : spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: 127.0.0.1:50000", "X-Bad : value", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        [" Host: 127.0.0.1:50000", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: 127.0.0.1:50000", " continued", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: 127.0.0.1:50000", "NotAHeaderLine", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
        ["Host: 127.0.0.1:50000", ": value", "Cookie: spl_loopback=\(LoopbackCapabilityTests.token)"],
    ])
    func invalidHostOrHeaderFramingIsRefusedAsBadHostEvenWithValidCookie(headers: [String]) {
        let request = head(hostHeader: nil, headers)
        #expect(capability.admission(of: request, expectedPort: Self.expectedPort) == .refused(.badHost))
    }

    @Test(arguments: [
        "GET /",
        "GET / HTTP/2.0",
        "GET /a b HTTP/1.1",
        "GET  / HTTP/1.1",
        " GET / HTTP/1.1",
        "GET / HTTP/1.1 ",
        " / HTTP/1.1",
        "G@T / HTTP/1.1",
        "GET http://user@127.0.0.1:50000/ HTTP/1.1",
        "GET http://evil.example/ HTTP/1.1",
        "CONNECT 127.0.0.1:50000 HTTP/1.1",
        "OPTIONS * HTTP/1.1",
        "GET /a\t HTTP/1.1",
        "GET /a\u{0001} HTTP/1.1",
        "",
    ])
    func invalidRequestLinesAreRefusedAsBadHostEvenWithValidHostAndCookie(requestLine: String) {
        let request = head(
            requestLine: requestLine,
            hostHeader: "Host: 127.0.0.1:50000",
            ["Cookie: \(capability.cookieHeaderValue)"]
        )
        #expect(capability.admission(of: request, expectedPort: Self.expectedPort) == .refused(.badHost))
    }

    @Test func bareCRAndLFInRequestLineOrHeadersAreRefusedAsBadHost() {
        let bareLFInRequestLine = Data(
            "GET / HTTP/1.1\nHost: evil.example\r\nHost: 127.0.0.1:50000\r\nCookie: \(capability.cookieHeaderValue)\r\n\r\n".utf8
        )
        let bareCRInRequestLine = Data(
            "GET / HTTP/1.1\r\r\nHost: 127.0.0.1:50000\r\nCookie: \(capability.cookieHeaderValue)\r\n\r\n".utf8
        )
        let bareLFInHeader = Data(
            "GET / HTTP/1.1\r\nX-Smuggle: a\nb\r\nHost: 127.0.0.1:50000\r\nCookie: \(capability.cookieHeaderValue)\r\n\r\n".utf8
        )
        let bareCRInHeader = Data(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:50000\r\r\nCookie: \(capability.cookieHeaderValue)\r\n\r\n".utf8
        )
        for request in [bareLFInRequestLine, bareCRInRequestLine, bareLFInHeader, bareCRInHeader] {
            #expect(capability.admission(of: request, expectedPort: Self.expectedPort) == .refused(.badHost))
        }
    }

    @Test func invalidUTF8InHeadIsRefusedAsBadHostAndExpectedPortZeroFailsClosed() {
        var invalidUTF8 = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:50000\r\nX-Raw: ".utf8)
        invalidUTF8.append(contentsOf: [0xff, 0xfe])
        invalidUTF8.append(Data("\r\nCookie: \(capability.cookieHeaderValue)\r\n\r\n".utf8))
        #expect(capability.admission(of: invalidUTF8, expectedPort: Self.expectedPort) == .refused(.badHost))

        let portZeroRequest = head(
            hostHeader: "Host: 127.0.0.1:0",
            ["Cookie: \(capability.cookieHeaderValue)"]
        )
        #expect(capability.admission(of: portZeroRequest, expectedPort: 0) == .refused(.badHost))
    }

    @Test func refusalPrecedenceAndIncompleteOrdering() {
        // Oversize check runs before UTF-8 decoding.
        let oversizeInvalidUTF8 = Data(repeating: 0xff, count: LoopbackCapability.maxRequestHeadBytes + 1)
        #expect(capability.admission(of: oversizeInvalidUTF8, expectedPort: Self.expectedPort) == .refused(.oversize))

        // Partial unterminated head with bad Host waits for completion.
        let partialBadHost = Data("GET / HTTP/1.1\r\nHost: evil.example\r\n".utf8)
        #expect(capability.admission(of: partialBadHost, expectedPort: Self.expectedPort) == .incomplete)

        // Bad Host precedes missing and mismatched cookie.
        let badHostMissingCookie = head(hostHeader: "Host: evil.example", [])
        #expect(capability.admission(of: badHostMissingCookie, expectedPort: Self.expectedPort) == .refused(.badHost))

        let badHostWrongCookie = head(hostHeader: "Host: evil.example", ["Cookie: spl_loopback=wrong"])
        #expect(capability.admission(of: badHostWrongCookie, expectedPort: Self.expectedPort) == .refused(.badHost))

        // Oversize precedes bad Host.
        let padding = "X-Pad: " + String(repeating: "a", count: LoopbackCapability.maxRequestHeadBytes)
        let oversizeBadHost = head(hostHeader: "Host: evil.example", [padding])
        #expect(capability.admission(of: oversizeBadHost, expectedPort: Self.expectedPort) == .refused(.oversize))
    }

    @Test func theCookieInTheRequestBodyDoesNotAdmit() {
        var request = head(["Content-Length: 84"])
        request.append(Data("Cookie: spl_loopback=\(Self.token)".utf8))
        #expect(capability.admission(of: request, expectedPort: Self.expectedPort) == .refused(.missing))
    }

    @Test func aPartialHeadWaitsForMoreBytes() {
        let full = head(["Cookie: spl_loopback=\(Self.token)"])
        for cut in [0, 1, 20, full.count - 1] {
            #expect(capability.admission(of: full.prefix(cut), expectedPort: Self.expectedPort) == .incomplete)
        }
    }

    @Test func everyPrefixOfAValidHeadWaitsAndOnlyTheWholeHeadIsAdmitted() {
        // Covers every split point, including each inside `\r\n\r\n`,
        // independent of how the socket happens to deliver the bytes.
        let full = head(["Cookie: spl_loopback=\(Self.token)"])
        for cut in 0..<full.count {
            #expect(capability.admission(of: full.prefix(cut), expectedPort: Self.expectedPort) == .incomplete, "prefix \(cut)")
        }
        #expect(capability.admission(of: full, expectedPort: Self.expectedPort) == .admitted)
    }

    @Test func theBoundIsOnTheHeadNotOnTheBytesRead() {
        // A head and a large body often arrive in one read. Bounding the bytes
        // read instead of the head would refuse every large upload.
        var request = head(["Cookie: spl_loopback=\(Self.token)", "Content-Length: 49152"])
        request.append(Data(repeating: 0x5A, count: 48 * 1024))
        #expect(capability.admission(of: request, expectedPort: Self.expectedPort) == .admitted)

        let unterminated = Data(repeating: 0x41, count: LoopbackCapability.maxRequestHeadBytes + 1)
        #expect(capability.admission(of: unterminated, expectedPort: Self.expectedPort) == .refused(.oversize))
    }

    @Test func aHeadPastTheBoundIsRefusedWithOrWithoutATerminator() {
        let padding = "X-Pad: " + String(repeating: "a", count: LoopbackCapability.maxRequestHeadBytes)
        let unterminated = Data(("GET / HTTP/1.1\r\n" + padding).utf8)
        #expect(capability.admission(of: unterminated, expectedPort: Self.expectedPort) == .refused(.oversize))
        let terminated = head([padding, "Cookie: spl_loopback=\(Self.token)"])
        #expect(capability.admission(of: terminated, expectedPort: Self.expectedPort) == .refused(.oversize))
    }
}
