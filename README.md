# spl-swift

The SPL (**solstone private link**) client library for Apple platforms, as a Swift package. Module name: **`SPLTunnel`**.

SPL is the encrypted connection between a [solstone](https://solstone.app) app and the owner's journal: mutual TLS with a pairing-minted client certificate, carried over a direct LAN connection or a WebSocket relay when no direct path exists. This package implements the client side end to end: pair-link parsing and the pairing ceremony, candidate racing, inner mTLS, stream multiplexing with flow control, device-token refresh, keychain-stored pairing state, and the local loopback proxy that carries application HTTP over the tunnel.

The wire protocol is specified in the [`proto/` directory of solpbc/spl](https://github.com/solpbc/spl/tree/main/proto). Those documents are the source of truth for all wire behavior here. Conformance tests cite the exact proto line ranges they pin, including direct pair-link reserved-address refusal, and the remaining client-side gap is documented explicitly: RESET receiver payload-length tolerance where the framing doc is silent.

## Status

Alpha. This package is the shared successor to the tunnel implementations previously vendored inside [solstone-macos](https://github.com/solpbc/solstone-macos) and [solstone-swift](https://github.com/solpbc/solstone-swift); app migration is operator-driven and version-tagged.

## Requirements

- Swift 6.2 toolchain
- macOS 15+ / iOS 26+
- Only dependency: [swift-crypto](https://github.com/apple/swift-crypto)

## Journal marks

`SPLMark` is a separate product, so an app that doesn't draw a mark doesn't take it. `markFromJournalID(_:)` is byte-identical to `spl_core::mark::mark_from_jid`, proved on vectors `spl-core` generates (`scripts/mark-vectors`). It runs Argon2id with the locked 64 MiB, three-pass parameters, using the reference C implementation vendored in `Sources/CArgon2`, so call `markFromJournalID(_:)` off the main thread (or `await deriveMark(fromJournalID:)`, which detaches for you), once, and keep the result. `CertChain.journalID(ofCAChainPEM:)` gives the id of a stored pairing's pinned CA, which is what a mark should come from: a direct pairing whose answer doesn't match the certificate its pin accepted throws `PairError.directInstanceMismatch` before anything is stored.

## Build and test

```sh
make install   # resolve dependencies
make test      # unit tests (macOS destination)
make ci        # hygiene gates + build + tests on macOS and iOS Simulator
```

Tests use Swift Testing. Local integration suites are disabled unless `SPL_INTEGRATION=1` is set. Live interop is disabled unless `SPL_LIVE=1` is set and both `SPL_PAIR_URL` and `SPL_RELAY_ENDPOINT` are supplied explicitly; there is no baked relay default.

## Policy configuration

Platform differences are configuration, not conditionals. Consuming apps supply:

- `KeychainPolicy` through `SPLKeychainStore(policy:)`, including `service`, `account`, optional `accessGroup`, `useDataProtectionKeychain`, and `accessibility`.
- `SessionPolicy`, composed from `RacePolicy` and `KeepalivePolicy`, when `TunnelSession` or `TunnelSupervisor` needs non-default timing.
- Apps that own their own reconnect loop drive `ReconnectBackoff` and `ProbeWatchdog` directly; protocol timing remains in the proto docs and conformance tests.
- `SPLClientInfo`, whose `userAgent` provides the client app identifier for inner direct communication with the journal.

## Adapter guidance

The library reports connection progress through `TunnelState` and `stateUpdates` on `TunnelSession` and `TunnelSupervisor`; it does not ship app-window state. A connect-window terminal signal is an adapter-layer pattern: the app observes those state transitions, decides which failures are terminal for its UI, and keeps that policy outside `SPLTunnel`. For supervisors that manage reconnect across generations, `attemptState` and `attemptStateUpdates()` provide the current high-level attempt state (`idle`, `attempting`, `unavailable`, `connected`, `terminal`); apps should not combine `stateUpdates` with `reconnectUpdates` to reconstruct this.

`LoopbackProxy(opener:)` accepts any `MuxStreamOpening` implementation, so apps can hand it a `TunnelSession` for a single connection lifecycle or a `TunnelSupervisor` when reconnect behavior should preserve the loopback port.

The proxy speaks HTTP/1.1 and admits a local connection only when its first request head carries an exact `Host: 127.0.0.1:<port>` for the bound listener port and the process's 256-bit `LoopbackCapability` cookie; once admitted, the proxy forwards the connection as a raw byte stream without re-parsing later HTTP requests. Any process on the machine can reach `127.0.0.1`, and what the proxy forwards reaches the journal as the paired device. Add `LoopbackCapability.process.cookieHeaderValue` to the `Cookie` header of URLSession requests to the proxy, with `httpShouldHandleCookies` off so the cookie store cannot replace it, and set `LoopbackCapability.process.httpCookie()` (which sets `SameSite=Strict` and `HttpOnly`) in a web view's cookie store before loading the journal. A connection that fails admission gets a `403` carrying an `X-SPL-Loopback-Refused` header (`bad_host`, `missing`, `mismatch`, or `oversize`) and never opens a tunnel stream.

A web view's origin is `http://127.0.0.1:<port>`, so a new port means an empty HTTP cache and empty storage. An app that rebuilds its proxy on every reconnect can keep the origin with `start(preferredPort:)`: pass the port the last proxy had, and the proxy binds it if it can, retrying briefly while a just-stopped listener releases it, or else binds any free port. `stop()` returns once the listener has released its port, or after a short wait at most. The returned `LoopbackBinding` carries the port actually bound and, when it is not the preferred one, `fallback` says why. The caller's side of that contract:

- Build the URL from the returned `port`, never from the port you asked for.
- On a fallback, discard every page from the old origin. Cookies are scoped by host, not by port, so a page still open on the old port would keep sending the capability cookie to whatever process holds that port now.
- Keep one web data store per pairing, so another pairing never inherits a cached page through a reused port, and clear it when the pairing is removed.

## Privacy

This library contains no telemetry, analytics, or crash reporting, and never will. It talks only to the owner's own journal and the relay endpoint the owner's pairing names.

## License

AGPL-3.0-only - see [LICENSE](LICENSE).
