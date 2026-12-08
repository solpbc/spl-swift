// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

import Foundation
import Network
import os
import Testing
@testable import SPLTunnel

@Suite("LoopbackProxy", .serialized)
struct LoopbackProxyTests {
    @Test func listenerReadyWaiterResolvesWhenListenerIsCancelled() async throws {
        // Listener cancellation must resolve a suspended start waiter.
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: parameters)
        let waiter = LoopbackListenerReadyWaiter()
        let cancelled = AsyncResultBox<Bool>()
        let cancelRequested = OSAllocatedUnfairLock(initialState: false)

        listener.stateUpdateHandler = { state in
            switch state {
            case .ready:
                guard !cancelRequested.withLock({ $0 }) else {
                    return
                }
                if let port = listener.port?.rawValue {
                    waiter.complete(.success(port))
                } else {
                    waiter.complete(.failure(LoopbackProxyError.listenerMissingPort))
                }
            case .failed(let error):
                waiter.complete(.failure(LoopbackProxyError.listenerFailed(error.localizedDescription)))
            case .cancelled:
                Task {
                    await cancelled.store(true)
                }
                waiter.complete(.failure(LoopbackProxyError.listenerCancelled))
            case .setup, .waiting:
                break
            @unknown default:
                break
            }
        }
        listener.newConnectionHandler = { connection in
            connection.cancel()
        }

        let listenerQueue = DispatchQueue(label: "test.spl.loopback.listener-cancel")
        listenerQueue.suspend()
        var listenerQueueIsSuspended = true
        defer {
            listener.cancel()
            if listenerQueueIsSuspended {
                listenerQueue.resume()
            }
        }

        listener.start(queue: listenerQueue)

        let outcome = AsyncResultBox<WaitOutcome>()
        let started = AsyncResultBox<Bool>()
        let task = Task {
            await started.store(true)
            do {
                _ = try await withTaskCancellationHandler {
                    try await waiter.wait()
                } onCancel: {
                    cancelRequested.withLock { $0 = true }
                    listener.cancel()
                }
                await outcome.store(.returned)
            } catch LoopbackProxyError.listenerCancelled {
                await outcome.store(.listenerCancelled)
            } catch {
                await outcome.store(.other)
            }
        }

        #expect(await waitUntil("loopback listener waiter started") {
            await started.snapshot() == true
        })
        task.cancel()
        listenerQueue.resume()
        listenerQueueIsSuspended = false

        #expect(await waitUntil("loopback listener cancelled") {
            await cancelled.snapshot() == true
        })
        let didFinish = await waitUntil("loopback listener waiter finished") {
            await outcome.snapshot() != nil
        }
        #expect(didFinish)
        #expect(await outcome.snapshot() == .listenerCancelled)
        if didFinish {
            await task.value
        }

        let doubleCompleteWaiter = LoopbackListenerReadyWaiter()
        doubleCompleteWaiter.complete(.success(1_234))
        doubleCompleteWaiter.complete(.failure(LoopbackProxyError.listenerCancelled))
        #expect(try await doubleCompleteWaiter.wait() == 1_234)

        let completeBeforeWaiter = LoopbackListenerReadyWaiter()
        completeBeforeWaiter.complete(.success(5_678))
        #expect(try await completeBeforeWaiter.wait() == 5_678)
    }

    @Test func receiveCancelCancelsConnectionAndResolves() async throws {
        // Receive cancellation must close the NWConnection.
        let pair = try await makeConnectionPair()
        defer {
            pair.client.cancel()
            pair.server.cancel()
            pair.listener.cancel()
        }

        let cancelled = AsyncResultBox<Bool>()
        pair.server.stateUpdateHandler = { state in
            if case .cancelled = state {
                Task {
                    await cancelled.store(true)
                }
            }
        }
        let outcome = AsyncResultBox<WaitOutcome>()
        let started = AsyncResultBox<Bool>()
        let task = Task {
            await started.store(true)
            do {
                _ = try await LoopbackProxy.receive(from: pair.server)
                await outcome.store(.returned)
            } catch {
                await outcome.store(.other)
            }
        }

        #expect(await waitUntil("loopback receive task started") {
            await started.snapshot() == true
        })
        task.cancel()

        let didFinish = await waitUntil("loopback receive task finished") {
            await outcome.snapshot() != nil
        }
        #expect(didFinish)
        #expect(await waitUntil("loopback receive connection cancelled") {
            await cancelled.snapshot() == true
        })
        if didFinish {
            await task.value
        }
    }

    @Test func sendCancelResolvesPendingSend() async throws {
        // Send cancellation must close the NWConnection.
        let pair = try await makeConnectionPair()
        defer {
            pair.client.cancel()
            pair.server.cancel()
            pair.listener.cancel()
        }

        let cancelled = AsyncResultBox<Bool>()
        pair.client.stateUpdateHandler = { state in
            if case .cancelled = state {
                Task {
                    await cancelled.store(true)
                }
            }
        }
        let outcome = AsyncResultBox<Bool>()
        let started = AsyncResultBox<Bool>()
        let payload = Data(repeating: 0x41, count: 64 * 1024 * 1024)
        let task = Task {
            await started.store(true)
            do {
                try await LoopbackProxy.send(payload, to: pair.client)
                await outcome.store(false)
            } catch {
                await outcome.store(true)
            }
        }

        #expect(await waitUntil("loopback send task started") {
            await started.snapshot() == true
        })
        task.cancel()

        let didFinish = await waitUntil("loopback send task finished") {
            await outcome.snapshot() != nil
        }
        #expect(didFinish)
        #expect(await outcome.snapshot() == true)
        #expect(await waitUntil("loopback send connection cancelled") {
            await cancelled.snapshot() == true
        })
        if didFinish {
            await task.value
        }
    }

    @Test func bidirectionalRoundTripThroughInMemoryOpener() async throws {
        // Loopback proxy must pump bidirectionally between TCP and MuxStream.
        let response = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".utf8)
        let opener = InMemoryLoopbackOpener(response: response)

        try await Self.withLoopbackProxy(opener: opener) { _, port in
            let request = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)\r\n".utf8)
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer {
                client.cancel()
            }

            let ready = startAndReturnReadyWaiter(client)
            try await ready.wait()
            let responseBox = AsyncResultBox<Data>()
            let receiver = Task {
                do {
                    let data = try await Self.collectResponse(from: client)
                    await responseBox.store(data)
                } catch {
                    await responseBox.store(Data())
                }
            }

            try await Self.sendFinal(request, to: client)
            let didCaptureRequest = await waitUntil("loopback opener captured request") {
                await opener.capturedRequest() == request
            }
            #expect(didCaptureRequest)
            let didReceiveResponse = await waitUntil("loopback client received response") {
                await responseBox.snapshot() != nil
            }
            #expect(didReceiveResponse)
            #expect(await responseBox.snapshot() == response)
            if didReceiveResponse {
                await receiver.value
            } else {
                receiver.cancel()
            }
        }
    }

    @Test func idlePreconnectionsDoNotConsumeRemoteStreamCapacity() async throws {
        // This capped opener is an eight-slot test fixture, not the current
        // Journal policy. Real TCP preconnections must not consume its slots.
        let response = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".utf8)
        let opener = CappedLoopbackOpener(limit: 8, response: response)
        try await Self.withLoopbackProxy(opener: opener) { proxy, port in
            let request = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)\r\n".utf8)
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            var clients: [NWConnection] = []
            defer { for client in clients { client.cancel() } }
            for _ in 0..<8 {
                let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
                clients.append(client)
                try await startAndReturnReadyWaiter(client).wait()
            }
            #expect(await waitUntil("eight idle TCP connections accepted") {
                await proxy.connectionTaskCount() == 8
            })
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            clients.append(client)
            try await startAndReturnReadyWaiter(client).wait()
            let responseBox = AsyncResultBox<Data>()
            let receiver = Task {
                await responseBox.store((try? await Self.collectResponse(from: client)) ?? Data())
            }
            defer { receiver.cancel() }
            try await Self.sendFinal(request, to: client)
            #expect(await waitUntil("request completes despite idle preconnections", timeout: .seconds(2)) {
                await responseBox.snapshot() != nil
            })
            #expect(await responseBox.snapshot() == response)
            #expect(await opener.openCount() == 1)
            #expect(await opener.capturedRequest() == request)
        }
    }

    @Test func emptyTCPHalfCloseDoesNotOpenRemoteStream() async throws {
        let opener = CappedLoopbackOpener(limit: 8, response: Data())
        try await Self.withLoopbackProxy(opener: opener) { proxy, port in
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            #expect(await waitUntil("idle connection accepted before EOF") {
                await proxy.connectionTaskCount() == 1
            })
            try await Self.sendFinal(Data(), to: client)
            #expect(await waitUntil("empty half-close handler completes") {
                await proxy.connectionTaskCount() == 0
            })
            #expect(await opener.openCount() == 0)
        }
    }

    @Test func stopCancelsIdlePreconnectionWithoutOpeningRemoteStream() async throws {
        let opener = CappedLoopbackOpener(limit: 8, response: Data())
        try await Self.withLoopbackProxy(opener: opener) { proxy, port in
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            #expect(await waitUntil("idle connection accepted before stop") {
                await proxy.connectionTaskCount() == 1
            })
            let closed = AsyncResultBox<Bool>()
            let receiver = Task {
                _ = try? await Self.collectResponse(from: client)
                await closed.store(true)
            }
            defer { receiver.cancel() }
            await proxy.stop()
            #expect(await waitUntil("stop closes idle TCP socket") {
                await closed.snapshot() == true
            })
            #expect(await opener.openCount() == 0)
        }
    }

    @Test func firstChunkAndLaterChunkPreserveOrderBeforeHalfClose() async throws {
        // session.md: TCP EOF maps to stream CLOSE; response remains readable after it.
        let second = Data("second request chunk".utf8)
        let response = Data("response after request EOF".utf8)
        let opener = InMemoryLoopbackOpener(response: response)
        try await Self.withLoopbackProxy(opener: opener) { _, port in
            let first = Data("POST / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)\r\nfirst body chunk".utf8)
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            try await LoopbackProxy.send(first, to: client)
            #expect(await waitUntil("first chunk forwarded before TCP EOF") {
                await opener.capturedRequest() == first
            })
            let responseBox = AsyncResultBox<Data>()
            let receiver = Task {
                await responseBox.store((try? await Self.collectResponse(from: client)) ?? Data())
            }
            defer { receiver.cancel() }
            try await Self.sendFinal(second, to: client)
            #expect(await waitUntil("response after two chunks and half-close") {
                await responseBox.snapshot() != nil
            })
            #expect(await opener.capturedRequest() == first + second)
            #expect(await responseBox.snapshot() == response)
        }
    }

    @Test func idleKeepAliveConnectionsReleaseTheirRemoteStreamSlot() async throws {
        // A keep-alive TCP connection holds its remote stream for the whole life
        // of that connection, and the door frees a stream slot only when both
        // halves close. In this eight-slot fixture, eight idle persistent
        // connections therefore pin the full cap until reclamation; this
        // fixture does not declare the current Journal policy.
        let response = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".utf8)
        let opener = KeepAliveLoopbackOpener(limit: 8, response: response)
        try await Self.withLoopbackProxy(opener: opener, idleReclaimAfter: .milliseconds(1500)) { proxy, port in
            let request = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)\r\n".utf8)
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            var clients: [NWConnection] = []
            defer { for client in clients { client.cancel() } }

            for _ in 0..<8 {
                let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
                clients.append(client)
                try await startAndReturnReadyWaiter(client).wait()
                try await LoopbackProxy.send(request, to: client)
                let served = try await Self.collectBytes(from: client, atLeast: response.count)
                #expect(served == response)
            }
            #expect(await opener.openCount() == 8)

            #expect(await waitUntil("idle keep-alive streams reclaimed", timeout: .seconds(15)) {
                await opener.liveStreamCount() == 0
            })
            #expect(await proxy.stats().idleReclaims == 8)

            // The slot the ninth request needed is now free.
            let ninth = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            clients.append(ninth)
            try await startAndReturnReadyWaiter(ninth).wait()
            try await LoopbackProxy.send(request, to: ninth)
            #expect(try await Self.collectBytes(from: ninth, atLeast: response.count) == response)
            #expect(await opener.refusalCount() == 0)
        }
    }

    @Test func aSlowResponseIsNotMistakenForAnIdleConnection() async throws {
        // The reclaim must never fire while the journal is still working: a
        // large ingest is silent on both halves for far longer than the
        // deadline, and killing it would be a worse bug than the one this fixes.
        let response = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".utf8)
        let opener = KeepAliveLoopbackOpener(limit: 8, response: response, responseDelay: .milliseconds(900))
        try await Self.withLoopbackProxy(opener: opener, idleReclaimAfter: .milliseconds(200)) { proxy, port in
            let request = Data("POST /ingest HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)\r\n".utf8)
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            try await LoopbackProxy.send(request, to: client)
            #expect(try await Self.collectBytes(from: client, atLeast: response.count) == response)
            #expect(await proxy.stats().idleReclaims == 0)
        }
    }

    @Test func aPeerStreamResetIsCountedRatherThanSwallowed() async throws {
        // A door that refuses stream nine resets it; the proxy used to cancel
        // the TCP connection and discard the reason, leaving the owner with an
        // unexplained -1005 and us with no record at all.
        let opener = ResettingLoopbackOpener(reason: .streamLimitExceeded, rawByte: 0x03)
        try await Self.withLoopbackProxy(opener: opener) { proxy, port in
            let request = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)\r\n".utf8)
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            try await LoopbackProxy.send(request, to: client)
            #expect(await waitUntil("peer stream reset counted", timeout: .seconds(5)) {
                await proxy.stats().streamResets == 1
            })
        }
    }

    @Test(arguments: [
        (ResetReason.streamLimitExceeded, UInt8(0x03), 1),
        (ResetReason.internalError, UInt8(0x04), 0),
        (ResetReason.cancel, UInt8(0x05), 0)
    ])
    func onlyAStreamLimitResetIsCountedAsARefusal(
        reason: ResetReason,
        rawByte: UInt8,
        expectedRefusals: Int
    ) async throws {
        // The whole point of the field failure: a stream-limit refusal and any
        // other way a stream dies both reach the local client as -1005. Same
        // harness, same request, only the wire reason differs -- so a consumer
        // reading streamLimitRefusals can tell them apart, and one reading the
        // deliberately reason-blind streamResets cannot.
        let opener = ResettingLoopbackOpener(reason: reason, rawByte: rawByte)
        try await Self.withLoopbackProxy(opener: opener) { proxy, port in
            let request = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)\r\n".utf8)
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            try await LoopbackProxy.send(request, to: client)
            #expect(await waitUntil("peer stream reset counted", timeout: .seconds(5)) {
                await proxy.stats().streamResets == 1
            })
            #expect(await proxy.stats().streamLimitRefusals == expectedRefusals)
        }
    }

    @Test func theRefusalObserverReceivesTheWireReason() async throws {
        // A counter cannot carry when: the proxy is rebuilt on every tunnel
        // reconnect, so its tally starts over while the owner's problem does
        // not. The observer is how a consumer writes a durable record at the
        // moment the refusal arrives.
        let opener = ResettingLoopbackOpener(reason: .streamLimitExceeded, rawByte: 0x03)
        let observed = OSAllocatedUnfairLock(initialState: [ResetReason]())
        try await Self.withLoopbackProxy(
            opener: opener,
            onPeerStreamReset: { reason in observed.withLock { $0.append(reason) } }
        ) { _, port in
            let request = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)\r\n".utf8)
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            try await LoopbackProxy.send(request, to: client)
            #expect(await waitUntil("refusal observer fired", timeout: .seconds(5)) {
                observed.withLock { $0 == [.streamLimitExceeded] }
            })
        }
    }

    @Test func aHealthyRoundTripReportsNoRefusalAtAll() async throws {
        // The negative control the contrast needs: a request that succeeds must
        // leave every refusal instrument at zero, or a nonzero reading proves
        // nothing.
        let response = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".utf8)
        let opener = InMemoryLoopbackOpener(response: response)
        let observed = OSAllocatedUnfairLock(initialState: [ResetReason]())
        try await Self.withLoopbackProxy(
            opener: opener,
            onPeerStreamReset: { reason in observed.withLock { $0.append(reason) } }
        ) { proxy, port in
            let request = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)\r\n".utf8)
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            let responseBox = AsyncResultBox<Data>()
            let receiver = Task {
                let data = try? await Self.collectResponse(from: client)
                await responseBox.store(data ?? Data())
            }
            try await Self.sendFinal(request, to: client)
            let didReceiveResponse = await waitUntil("loopback client received response") {
                await responseBox.snapshot() != nil
            }
            #expect(didReceiveResponse)
            #expect(await responseBox.snapshot() == response)
            receiver.cancel()
            let stats = await proxy.stats()
            #expect(stats.streamLimitRefusals == 0)
            #expect(stats.streamResets == 0)
            #expect(stats.streamOpenFailures == 0)
            #expect(observed.withLock { $0.isEmpty })
        }
    }

    @Test func shortLivedConnectionChurnDoesNotRetainCompletedTasks() async throws {
        // Actor-owned task bookkeeping must stay bounded under short-lived connection churn.
        let churnCount = 200
        let opener = FailingLoopbackOpener()

        try await Self.withLoopbackProxy(opener: opener) { proxy, port in
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let request = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)\r\n".utf8)
            var clients: [NWConnection] = []
            clients.reserveCapacity(churnCount)
            defer {
                for client in clients {
                    client.cancel()
                }
            }

            for _ in 0..<churnCount {
                let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
                clients.append(client)
                try await startAndReturnReadyWaiter(client).wait()
                try await LoopbackProxy.send(request, to: client)
            }

            // 200 real loopback connections need more than the 500 ms default: the
            // bound is a safety net on a completion signal, not a timing assertion.
            #expect(await waitUntil("loopback churn accepted", timeout: .seconds(10)) {
                await opener.attemptCount() >= churnCount
            })
            #expect(await waitUntil("completed churn handlers removed", timeout: .seconds(10)) {
                await proxy.connectionTaskCount() == 0
            })
        }
    }

    @Test(.enabled(if: IdentityAssemblyCapability.isAvailable, "\(IdentityAssemblyCapability.reason)"))
    func supervisorLoopbackPortStaysStableAcrossReconnectGenerations() async throws {
        let fixture = try TestCA.make()
        let tunnelPort = FixedPortReclaimTestPorts.loopbackProxyRebindPort
        var server = TLSEchoServer(bundle: fixture, mode: .mux)
        try await server.start(port: tunnelPort)
        let endpoint = TransportEndpoint.lan(host: "127.0.0.1", port: tunnelPort, scope: "local")
        let supervisor = TunnelSupervisor(
            pairing: loopbackPairing(from: fixture, localEndpoints: [
                LocalEndpoint(host: "127.0.0.1", port: tunnelPort, scope: "local"),
            ]),
            clientInfo: SPLClientInfo(userAgent: "spl-swift-loopback-tests/1"),
            policy: fastKeepalivePolicy(runsOnRelayPath: false),
            sleeper: { _ in }
        )
        let proxy = LoopbackProxy(opener: supervisor)
        let states = await stateProbe(for: supervisor)

        do {
            let loopbackPort = try await proxy.start()
            _ = try await supervisor.connect(endpoints: [endpoint])
            var connectedCount = await states.count(.connected(via: endpoint.connectedVia))

            for _ in 0..<3 {
                await server.stop()
                server = TLSEchoServer(bundle: fixture, mode: .mux)
                try await server.start(port: tunnelPort)
                connectedCount += 1
                let expectedConnectedCount = connectedCount
                #expect(await waitUntil("stable loopback supervisor reconnect", timeout: .seconds(3)) {
                    await states.count(.connected(via: endpoint.connectedVia)) >= expectedConnectedCount
                })
                #expect(try await proxy.start() == loopbackPort)
            }

            await proxy.stop()
            await supervisor.disconnect()
            await states.stop()
            await server.stop()
        } catch {
            await proxy.stop()
            await supervisor.disconnect()
            await states.stop()
            await server.stop()
            throw error
        }
    }

    @Test(arguments: [
        ("missing", "refused: this connection is missing the solstone app's local secret\n"),
        ("mismatch", "refused: this connection is missing the solstone app's local secret\n"),
        ("bad_host", "refused: invalid loopback request host\n"),
    ])
    func aConnectionWithoutTheCapabilityIsRefusedBeforeAnyStreamOpens(
        expectedReason: String,
        expectedBody: String
    ) async throws {
        // Another app or a web page on the same machine can reach this port.
        // Without a valid Host and the capability it must get a refusal and
        // never a tunnel stream: what a stream carries reaches the journal as
        // the owner.
        let opener = CappedLoopbackOpener(limit: 8, response: Data("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8))
        try await Self.withLoopbackProxy(opener: opener) { proxy, port in
            let request: String
            switch expectedReason {
            case "missing":
                request = "GET /api/system/status HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\r\n"
            case "mismatch":
                let wrongToken = String(repeating: "f", count: 64)
                request = "GET /api/system/status HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nCookie: spl_loopback=\(wrongToken)\r\n\r\n"
            default:
                request = "POST /api/push/register HTTP/1.1\r\nHost: evil.example\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\n\r\n{}"
            }
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            try await LoopbackProxy.send(Data(request.utf8), to: client)
            let response = String(decoding: await Self.boundedResponse(from: client), as: UTF8.self)
            #expect(response.hasPrefix("HTTP/1.1 403 Forbidden\r\n"))
            #expect(response.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n"))
            #expect(response.contains("\r\nX-SPL-Loopback-Refused: \(expectedReason)\r\n"))
            #expect(response.hasSuffix("\r\n\r\n\(expectedBody)"))
            #expect(!response.contains(loopbackTestCapability.token))
            #expect(!response.contains("evil.example"))
            // The proxy drains a refused client until it closes; close it.
            client.cancel()
            #expect(await waitUntil("refused handler completes") {
                await proxy.connectionTaskCount() == 0
            })
            #expect(await proxy.stats().capabilityRefusals == 1)
            #expect(await opener.openCount() == 0)
            #expect(await opener.capturedRequest().isEmpty)
        }
    }

    @Test(arguments: [
        "bare_ip",
        "wrong_port",
        "localhost",
        "userinfo",
        "evil_example",
        "duplicate_host",
        "absolute_form_userinfo",
    ])
    func wrongHostRequestsAreRefusedWithBadHostEvenWithValidCapability(kind: String) async throws {
        let opener = CappedLoopbackOpener(limit: 8, response: Data("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8))
        try await Self.withLoopbackProxy(opener: opener) { proxy, port in
            let wrongPort: UInt16 = port == UInt16.max ? port - 1 : port + 1
            let request: String
            switch kind {
            case "bare_ip":
                request = "GET /api/system/status HTTP/1.1\r\nHost: 127.0.0.1\r\n\(admittingCookieLine)\r\n"
            case "wrong_port":
                request = "GET /api/system/status HTTP/1.1\r\nHost: 127.0.0.1:\(wrongPort)\r\n\(admittingCookieLine)\r\n"
            case "localhost":
                request = "GET /api/system/status HTTP/1.1\r\nHost: localhost:\(port)\r\n\(admittingCookieLine)\r\n"
            case "userinfo":
                request = "GET /api/system/status HTTP/1.1\r\nHost: user@127.0.0.1:\(port)\r\n\(admittingCookieLine)\r\n"
            case "evil_example":
                request = "GET /api/system/status HTTP/1.1\r\nHost: evil.example\r\n\(admittingCookieLine)\r\n"
            case "duplicate_host":
                request = "GET /api/system/status HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)Host: evil.example\r\n\r\n"
            default:
                request = "GET http://user@127.0.0.1:\(port)/ HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)\r\n"
            }
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            try await LoopbackProxy.send(Data(request.utf8), to: client)
            let response = String(decoding: await Self.boundedResponse(from: client), as: UTF8.self)
            #expect(response.hasPrefix("HTTP/1.1 403 Forbidden\r\n"))
            #expect(response.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n"))
            #expect(response.contains("\r\nX-SPL-Loopback-Refused: bad_host\r\n"))
            #expect(response.hasSuffix("\r\n\r\nrefused: invalid loopback request host\n"))
            #expect(!response.contains("missing the solstone app's local secret"))
            #expect(!response.contains(loopbackTestCapability.token))
            #expect(!response.contains("evil.example"))
            #expect(!response.contains("user@"))
            #expect(!response.contains("localhost"))
            client.cancel()
            #expect(await waitUntil("refused bad_host handler completes") {
                await proxy.connectionTaskCount() == 0
            })
            #expect(await proxy.stats().capabilityRefusals == 1)
            #expect(await opener.openCount() == 0)
            #expect(await opener.capturedRequest().isEmpty)
        }
    }

    @Test func crossBridgeDistinctCapabilitiesCannotReplayAcrossSimultaneousProxies() async throws {
        let capA = LoopbackCapability(token: String(repeating: "a", count: 64))
        let capB = LoopbackCapability(token: String(repeating: "b", count: 64))
        let response = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".utf8)
        let openerA = CappedLoopbackOpener(limit: 8, response: response)
        let openerB = CappedLoopbackOpener(limit: 8, response: response)

        try await Self.withLoopbackProxy(opener: openerA, capability: capA) { proxyA, portA in
            try await Self.withLoopbackProxy(opener: openerB, capability: capB) { proxyB, portB in
                // Replaying capB against proxyA is refused as mismatch with 0 mux opens.
                let replayToA = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(portA)\r\nCookie: \(capB.cookieHeaderValue)\r\n\r\n".utf8)
                let refusedA = String(decoding: try await Self.roundTrip(replayToA, port: portA), as: UTF8.self)
                #expect(refusedA.hasPrefix("HTTP/1.1 403 Forbidden\r\n"))
                #expect(refusedA.contains("\r\nX-SPL-Loopback-Refused: mismatch\r\n"))
                #expect(await openerA.openCount() == 0)
                #expect(await proxyA.stats().capabilityRefusals == 1)

                // Replaying capA against proxyB is refused as mismatch with 0 mux opens.
                let replayToB = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(portB)\r\nCookie: \(capA.cookieHeaderValue)\r\n\r\n".utf8)
                let refusedB = String(decoding: try await Self.roundTrip(replayToB, port: portB), as: UTF8.self)
                #expect(refusedB.hasPrefix("HTTP/1.1 403 Forbidden\r\n"))
                #expect(refusedB.contains("\r\nX-SPL-Loopback-Refused: mismatch\r\n"))
                #expect(await openerB.openCount() == 0)
                #expect(await proxyB.stats().capabilityRefusals == 1)

                // Each proxy still admits its own exact Host + own capability.
                let ownA = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(portA)\r\nCookie: \(capA.cookieHeaderValue)\r\n\r\n".utf8)
                #expect(try await Self.roundTrip(ownA, port: portA) == response)
                #expect(await openerA.openCount() == 1)

                let ownB = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(portB)\r\nCookie: \(capB.cookieHeaderValue)\r\n\r\n".utf8)
                #expect(try await Self.roundTrip(ownB, port: portB) == response)
                #expect(await openerB.openCount() == 1)
            }
        }
    }

    @Test func sharedCapabilityCannotReplayHostAcrossSimultaneousProxies() async throws {
        let response = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".utf8)
        let openerA = CappedLoopbackOpener(limit: 8, response: response)
        let openerB = CappedLoopbackOpener(limit: 8, response: response)

        try await Self.withLoopbackProxy(opener: openerA, capability: loopbackTestCapability) { _, portA in
            try await Self.withLoopbackProxy(opener: openerB, capability: loopbackTestCapability) { proxyB, portB in
                #expect(portA != portB)
                let crossPort = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(portA)\r\n\(admittingCookieLine)\r\n".utf8)
                let refused = String(decoding: try await Self.roundTrip(crossPort, port: portB), as: UTF8.self)
                #expect(refused.hasPrefix("HTTP/1.1 403 Forbidden\r\n"))
                #expect(refused.contains("\r\nX-SPL-Loopback-Refused: bad_host\r\n"))
                #expect(await openerB.openCount() == 0)
                #expect(await proxyB.stats().capabilityRefusals == 1)

                let matchingPort = Data("GET / HTTP/1.1\r\nHost: 127.0.0.1:\(portB)\r\n\(admittingCookieLine)\r\n".utf8)
                #expect(try await Self.roundTrip(matchingPort, port: portB) == response)
                #expect(await openerB.openCount() == 1)
            }
        }
    }

    @Test func aRefusedUploadReadsTheRefusalRatherThanAReset() async throws {
        // A client still writing a body when the proxy refuses must read the
        // 403. A body larger than the socket buffers stalls the client's write
        // unless the proxy keeps reading; without the drain a client that reads
        // only after writing never finishes sending and never sees the refusal.
        let body = Data(repeating: 0x42, count: 8 * 1024 * 1024)
        let opener = CappedLoopbackOpener(limit: 8, response: Data())
        try await Self.withLoopbackProxy(opener: opener) { _, port in
            var request = Data("POST /app/observer/ingest HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nContent-Length: \(body.count)\r\n\r\n".utf8)
            request.append(body)
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            // Send the whole body before reading, the way a client that only
            // reads once its request is written behaves.
            let upload = request
            let sent = AsyncResultBox<Bool>()
            let sender = Task {
                await sent.store((try? await LoopbackProxy.send(upload, to: client)) != nil)
            }
            defer { sender.cancel() }
            #expect(await waitUntil("refused body fully written", timeout: .seconds(3)) {
                await sent.snapshot() == true
            })
            let response = String(decoding: await Self.boundedResponse(from: client), as: UTF8.self)
            #expect(response.hasPrefix("HTTP/1.1 403 Forbidden\r\n"))
            #expect(response.contains("\r\nX-SPL-Loopback-Refused: missing\r\n"))
            #expect(await opener.openCount() == 0)
        }
    }

    @Test func anOversizedHeadIsRefusedWithoutOpeningAStream() async throws {
        let opener = CappedLoopbackOpener(limit: 8, response: Data())
        try await Self.withLoopbackProxy(opener: opener) { _, port in
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            let flood = "GET / HTTP/1.1\r\nX-Pad: " + String(repeating: "a", count: LoopbackCapability.maxRequestHeadBytes + 1)
            try await LoopbackProxy.send(Data(flood.utf8), to: client)
            let response = String(decoding: await Self.boundedResponse(from: client), as: UTF8.self)
            #expect(response.hasPrefix("HTTP/1.1 403 Forbidden\r\n"))
            #expect(response.contains("\r\nX-SPL-Loopback-Refused: oversize\r\n"))
            #expect(response.hasSuffix("\r\n\r\nrefused: request head exceeds limit\n"))
            #expect(!response.contains("missing the solstone app's local secret"))
            #expect(await opener.openCount() == 0)
        }
    }

    @Test func aSmallHeadAndALargeBodyInOneWriteAreAdmittedWhole() async throws {
        // The 16 KiB bound is the head's length. URLSession often writes a head
        // and its body together, and bounding the bytes read instead of the head
        // would refuse every large upload.
        let body = Data(repeating: 0x5A, count: 48 * 1024)
        let response = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".utf8)
        let opener = InMemoryLoopbackOpener(response: response)
        try await Self.withLoopbackProxy(opener: opener) { proxy, port in
            var request = Data("POST /app/observer/ingest HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)Content-Length: \(body.count)\r\n\r\n".utf8)
            request.append(body)
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            let responseBox = AsyncResultBox<Data>()
            let receiver = Task {
                await responseBox.store((try? await Self.collectResponse(from: client)) ?? Data())
            }
            defer { receiver.cancel() }
            try await Self.sendFinal(request, to: client)
            #expect(await waitUntil("large admitted request answered", timeout: .seconds(5)) {
                await responseBox.snapshot() != nil
            })
            #expect(await opener.capturedRequest() == request)
            #expect(await responseBox.snapshot() == response)
            #expect(await proxy.stats().capabilityRefusals == 0)
        }
    }

    @Test func laterRequestsOnAnAdmittedConnectionAreForwardedUnchecked() async throws {
        // One check per connection, by design: only the process that opened a
        // TCP connection can write into it. A later request is forwarded
        // byte-for-byte, never re-parsed.
        let second = Data("GET /two HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".utf8)
        let response = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".utf8)
        let opener = InMemoryLoopbackOpener(response: response)
        try await Self.withLoopbackProxy(opener: opener) { proxy, port in
            let first = Data("GET /one HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\n\(admittingCookieLine)\r\n".utf8)
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            try await LoopbackProxy.send(first, to: client)
            #expect(await waitUntil("first request forwarded") {
                await opener.capturedRequest() == first
            })
            try await LoopbackProxy.send(second, to: client)
            #expect(await waitUntil("second request forwarded unchanged") {
                await opener.capturedRequest() == first + second
            })
            #expect(await opener.openCount() == 1)
            #expect(await proxy.stats().capabilityRefusals == 0)
        }
    }

    @Test func aHeadSplitAcrossWritesIsAdmittedAndForwardedByteForByte() async throws {
        let response = Data("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK".utf8)
        let opener = InMemoryLoopbackOpener(response: response)
        try await Self.withLoopbackProxy(opener: opener) { _, port in
            let parts = [
                "POST /app/observer/ingest HTTP/1.1\r\nHost: 127.0.0.1:\(port)\r\nCoo",
                "kie: other=1; spl_loopback=\(loopbackTestCapability.token)",
                "\r\nContent-Length: 4\r\n\r",
                "\nbody",
            ]
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            let responseBox = AsyncResultBox<Data>()
            let receiver = Task {
                await responseBox.store((try? await Self.collectResponse(from: client)) ?? Data())
            }
            defer { receiver.cancel() }
            for part in parts.dropLast() {
                try await LoopbackProxy.send(Data(part.utf8), to: client)
                try await Task.sleep(for: .milliseconds(20))
            }
            try await Self.sendFinal(Data(parts.last!.utf8), to: client)
            #expect(await waitUntil("admitted response arrives") {
                await responseBox.snapshot() != nil
            })
            #expect(await opener.capturedRequest() == Data(parts.joined().utf8))
            #expect(await responseBox.snapshot() == response)
        }
    }

    @Test func aClientThatClosesBeforeFinishingItsHeadGetsNoStreamAndNoResponse() async throws {
        let opener = CappedLoopbackOpener(limit: 8, response: Data())
        try await Self.withLoopbackProxy(opener: opener) { proxy, port in
            let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
            let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
            defer { client.cancel() }
            try await startAndReturnReadyWaiter(client).wait()
            let responseBox = AsyncResultBox<Data>()
            let receiver = Task {
                await responseBox.store((try? await Self.collectResponse(from: client)) ?? Data())
            }
            defer { receiver.cancel() }
            try await Self.sendFinal(Data("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n".utf8), to: client)
            #expect(await waitUntil("half-open head handler completes") {
                await proxy.connectionTaskCount() == 0
            })
            #expect(await waitUntil("client sees the close") {
                await responseBox.snapshot() != nil
            })
            #expect(await responseBox.snapshot() == Data())
            #expect(await opener.openCount() == 0)
        }
    }

    private static func withLoopbackProxy<T: Sendable>(
        opener: any MuxStreamOpening,
        idleReclaimAfter: Duration = LoopbackProxy.defaultIdleReclaim,
        onPeerStreamReset: PeerStreamResetObserver? = nil,
        capability: LoopbackCapability = loopbackTestCapability,
        operation: (LoopbackProxy, UInt16) async throws -> T
    ) async throws -> T {
        let proxy = LoopbackProxy(
            opener: opener,
            idleReclaimAfter: idleReclaimAfter,
            onPeerStreamReset: onPeerStreamReset,
            capability: capability
        )
        do {
            let port = try await proxy.start()
            let result = try await operation(proxy, port)
            await proxy.stop()
            return result
        } catch {
            await proxy.stop()
            throw error
        }
    }

    private static func roundTrip(_ request: Data, port: UInt16) async throws -> Data {
        let endpointPort = try #require(NWEndpoint.Port(rawValue: port))
        let client = NWConnection(host: "127.0.0.1", port: endpointPort, using: .tcp)
        defer { client.cancel() }
        try await startAndReturnReadyWaiter(client).wait()
        try await sendFinal(request, to: client)
        return await boundedResponse(from: client)
    }

    private static func sendFinal(_ data: Data, to connection: NWConnection) async throws {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                connection.send(
                    content: data,
                    contentContext: .finalMessage,
                    isComplete: true,
                    completion: .contentProcessed { error in
                        if let error {
                            continuation.resume(throwing: error)
                        } else {
                            continuation.resume()
                        }
                    }
                )
            }
        } onCancel: {
            connection.cancel()
        }
    }

    /// Reads until `atLeast` bytes have arrived. `collectResponse` waits for
    /// EOF, which a keep-alive connection never sends.
    private static func collectBytes(from connection: NWConnection, atLeast count: Int) async throws -> Data {
        var collected = Data()
        while collected.count < count {
            let (chunk, isComplete) = try await LoopbackProxy.receive(from: connection)
            if let chunk {
                collected.append(chunk)
            }
            if isComplete || chunk == nil {
                return collected
            }
        }
        return collected
    }

    /// Collects a response that must arrive promptly. A regression that opens a
    /// stream instead of refusing leaves the connection open, and this returns
    /// what it has rather than hanging the suite.
    private static func boundedResponse(from connection: NWConnection) async -> Data {
        let box = AsyncResultBox<Data>()
        let receiver = Task {
            await box.store((try? await collectResponse(from: connection)) ?? Data())
        }
        defer { receiver.cancel() }
        _ = await waitUntil("bounded response", timeout: .seconds(3)) {
            await box.snapshot() != nil
        }
        return await box.snapshot() ?? Data()
    }

    private static func collectResponse(from connection: NWConnection) async throws -> Data {
        var response = Data()
        while true {
            let (chunk, isComplete) = try await LoopbackProxy.receive(from: connection)
            if let chunk {
                response.append(chunk)
            }
            if isComplete || chunk == nil {
                return response
            }
        }
    }
}

private struct LoopbackTestError: Error, Sendable {}

let loopbackTestCapability = LoopbackCapability(
    token: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)
private let admittingCookieLine = "Cookie: \(loopbackTestCapability.cookieHeaderValue)\r\n"

private func loopbackPairing(
    from fixture: TestCA.Bundle,
    localEndpoints: [LocalEndpoint] = []
) -> StoredPairing {
    StoredPairing(
        instanceID: fixture.pairing.instanceID,
        homeLabel: fixture.pairing.homeLabel,
        relayEndpoint: fixture.pairing.relayEndpoint,
        fingerprint: fixture.pairing.fingerprint,
        clientCertPEM: fixture.pairing.clientCertPEM,
        clientKeyPEM: fixture.pairing.clientKeyPEM,
        caChainPEM: fixture.pairing.caChainPEM,
        relayEnrollment: fixture.pairing.relayEnrollment,
        localEndpoints: localEndpoints,
        pairedAt: fixture.pairing.pairedAt
    )
}

private actor FailingLoopbackOpener: MuxStreamOpening {
    private var attempts = 0

    func openStream() async throws -> MuxStream {
        attempts += 1
        throw LoopbackTestError()
    }

    func attemptCount() -> Int {
        attempts
    }
}

private actor InMemoryLoopbackOpener: MuxStreamOpening {
    private let response: Data
    private var request = Data()
    private var decoder = FrameDecoder()
    private var stream: MuxStream?
    private var nextStreamID: UInt32 = 1
    private var opens = 0

    init(response: Data) {
        self.response = response
    }

    func openStream() async throws -> MuxStream {
        opens += 1
        let streamID = nextStreamID
        nextStreamID &+= 2
        let stream = MuxStream(
            id: streamID,
            sink: { bytes in
                try await self.acceptOutbound(bytes)
            },
            onTerminal: { _ in }
        )
        self.stream = stream
        return stream
    }

    func capturedRequest() -> Data {
        request
    }

    func openCount() -> Int {
        opens
    }

    private func acceptOutbound(_ bytes: Data) async throws {
        decoder.feed(bytes)
        while let frame = try decoder.next() {
            switch frame.flags {
            case FrameFlags.open.rawValue:
                break
            case FrameFlags.data.rawValue:
                request.append(frame.payload)
            case FrameFlags.close.rawValue:
                guard let stream else {
                    return
                }
                _ = await stream.deliverInboundData(response)
                await stream.deliverInboundClose()
            default:
                break
            }
        }
    }
}

private actor CappedLoopbackOpener: MuxStreamOpening {
    private let limit: Int
    private let response: Data
    private var attempts = 0
    private var streams: [UInt32: MuxStream] = [:]
    private var decoder = FrameDecoder()
    private var request = Data()

    init(limit: Int, response: Data) {
        self.limit = limit
        self.response = response
    }

    func openStream() async throws -> MuxStream {
        attempts += 1
        guard streams.count < limit else { throw LoopbackTestError() }
        let id = UInt32(attempts * 2 - 1)
        let stream = MuxStream(
            id: id,
            sink: { bytes in try await self.acceptOutbound(bytes) },
            onTerminal: { id in await self.removeStream(id) }
        )
        streams[id] = stream
        return stream
    }

    func openCount() -> Int { attempts }
    func capturedRequest() -> Data { request }
    private func removeStream(_ id: UInt32) { streams[id] = nil }

    private func acceptOutbound(_ bytes: Data) async throws {
        decoder.feed(bytes)
        while let frame = try decoder.next() {
            if frame.flags == FrameFlags.data.rawValue {
                request.append(frame.payload)
            } else if frame.flags == FrameFlags.close.rawValue, let stream = streams[frame.streamID] {
                _ = await stream.deliverInboundData(response)
                await stream.deliverInboundClose()
            }
        }
    }
}

/// A peer that answers each request and leaves the stream open, the way an
/// HTTP keep-alive connection behind the journal door does.
private actor KeepAliveLoopbackOpener: MuxStreamOpening {
    private let limit: Int
    private let response: Data
    private let responseDelay: Duration
    private var attempts = 0
    private var refusals = 0
    private var streams: [UInt32: MuxStream] = [:]
    private var decoder = FrameDecoder()

    init(limit: Int, response: Data, responseDelay: Duration = .zero) {
        self.limit = limit
        self.response = response
        self.responseDelay = responseDelay
    }

    func openStream() async throws -> MuxStream {
        attempts += 1
        guard streams.count < limit else {
            refusals += 1
            throw LoopbackTestError()
        }
        let id = UInt32(attempts * 2 - 1)
        let stream = MuxStream(
            id: id,
            sink: { bytes in try await self.acceptOutbound(bytes) },
            onTerminal: { id in await self.removeStream(id) }
        )
        streams[id] = stream
        return stream
    }

    func openCount() -> Int { attempts }
    func refusalCount() -> Int { refusals }
    func liveStreamCount() -> Int { streams.count }
    private func removeStream(_ id: UInt32) { streams[id] = nil }

    private func acceptOutbound(_ bytes: Data) async throws {
        decoder.feed(bytes)
        while let frame = try decoder.next() {
            guard frame.flags == FrameFlags.data.rawValue, let stream = streams[frame.streamID] else {
                continue
            }
            let payload = response
            let delay = responseDelay
            Task {
                if delay > .zero {
                    try? await Task.sleep(for: delay)
                }
                _ = await stream.deliverInboundData(payload)
            }
        }
    }
}

/// A peer that refuses the request by resetting its stream, the way the door
/// refuses stream nine with `StreamLimit`.
private actor ResettingLoopbackOpener: MuxStreamOpening {
    private let reason: ResetReason
    private let rawByte: UInt8
    private var streams: [UInt32: MuxStream] = [:]
    private var decoder = FrameDecoder()
    private var attempts = 0

    init(reason: ResetReason, rawByte: UInt8) {
        self.reason = reason
        self.rawByte = rawByte
    }

    func openStream() async throws -> MuxStream {
        attempts += 1
        let id = UInt32(attempts * 2 - 1)
        let stream = MuxStream(
            id: id,
            sink: { bytes in try await self.acceptOutbound(bytes) },
            onTerminal: { id in await self.removeStream(id) }
        )
        streams[id] = stream
        return stream
    }

    private func removeStream(_ id: UInt32) { streams[id] = nil }

    private func acceptOutbound(_ bytes: Data) async throws {
        decoder.feed(bytes)
        while let frame = try decoder.next() {
            guard frame.flags == FrameFlags.data.rawValue, let stream = streams[frame.streamID] else {
                continue
            }
            let reason = self.reason
            let rawByte = self.rawByte
            Task { await stream.deliverInboundReset(reason: reason, rawByte: rawByte) }
        }
    }
}
