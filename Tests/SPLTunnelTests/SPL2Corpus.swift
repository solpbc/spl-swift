// SPDX-License-Identifier: AGPL-3.0-only
import CryptoKit
import Darwin
import Foundation
import SPLMark
import Security

@testable import SPLTunnel

struct SPL2Failure: Error, CustomStringConvertible {
  let description: String
  init(_ detail: String) { description = detail }
}
func requireSPL2(_ value: @autoclosure () throws -> Bool, _ message: String) throws {
  if try !value() { throw SPL2Failure(message) }
}
private typealias Row = [String: Any]
private typealias Keys = [String: Data]
private func unhex(_ text: String) -> Data {
  var result = Data()
  for i in stride(from: 0, to: text.count, by: 2) {
    let pos = text.index(text.startIndex, offsetBy: i)
    result.append(UInt8(text[pos...text.index(after: pos)], radix: 16)!)
  }
  return result
}
extension Data {
  fileprivate var hex: String { map { String(format: "%02x", $0) }.joined() }
}
private func ascii(_ s: String) -> Data { Data(s.utf8) }
private func b(_ row: Row, _ key: String) -> Data { unhex(row[key] as! String) }
private func fields(_ parts: Data...) -> Data { pack(parts) }
private func pack(_ parts: [Data]) -> Data {
  var out = Data()
  for part in parts {
    let n = UInt16(part.count)
    out.append(contentsOf: [UInt8(n >> 8), UInt8(truncatingIfNeeded: n)])
    out.append(part)
  }
  return out
}
private func digest256(_ value: Data) -> Data { Data(SHA256.hash(data: value)) }
private func mac(_ key: Data, _ input: Data) -> Data {
  Data(HMAC<SHA256>.authenticationCode(for: input, using: SymmetricKey(data: key)))
}
private func expand(_ root: Data, _ info: Data) -> Data {
  HKDF<SHA256>.expand(pseudoRandomKey: SymmetricKey(data: root), info: info, outputByteCount: 32)
    .withUnsafeBytes { Data($0) }
}
private func generation(_ root: Data, _ j: Data, _ id: Data, _ cid: Data) -> Keys {
  var k = Keys()
  for key in ["kdev", "kmig"] {
    k[key] = expand(root, fields(ascii("solstone/spl/" + key + "/v2"), j, id, cid))
  }
  for (key, parent, path) in [
    ("d2h", "kdev", "d2h"), ("h2d", "kdev", "h2d"),
    ("md2h", "kmig", "move/d2h"), ("mh2d", "kmig", "move/h2d"),
    ("rt", "kdev", "revoked/traffic"), ("rm", "kmig", "revoked/move"),
  ] {
    k[key] = expand(k[parent]!, fields(ascii("solstone/spl/" + path + "/v2")))
  }
  return k
}
private func verification(_ key: Data, _ msg: Data, _ sig: Data) throws -> Bool {
  let pk = try P256.Signing.PublicKey(derRepresentation: key)
  return pk.isValidSignature(try P256.Signing.ECDSASignature(derRepresentation: sig), for: msg)
}
private func jid(_ spki: Data) throws -> Data {
  unhex(try CertChain.jidFromSPKI(Array(spki)).replacingOccurrences(of: "-", with: ""))
}
private func pair(_ f: Row, _ version: Int, _ bundle: Data) throws -> (Keys, Keys) {
  let cb = b(f, "cb")
  let w = b(f, "w")
  let id = b(f, "handle")
  let ca = b(f, "ca")
  let sig = b(f, "signature")
  guard let cert = SecCertificateCreateWithData(nil, ca as CFData) else {
    throw SPL2Failure("invalid fixture CA")
  }
  guard let spki = originalSPKI(ca), sameIssuer(cert, cert), CertChain.isSelfSigned(cert) else {
    throw SPL2Failure("invalid journal identity")
  }
  try requireSPL2(spki == b(f, "spki"), "CA key")
  try requireSPL2(
    verification(spki, fields(ascii("solstone/spl/pair/ident/v2"), cb, w), sig),
    "identity signature")
  let j = try jid(spki)
  let cid = digest256(b(f, "leaf"))
  let psec = b(f, "psec")
  let pairPRK = mac(ascii("solstone/spl/pair/v2"), psec)
  let kc = expand(pairPRK, fields(ascii("device")))
  let kh = expand(pairPRK, fields(ascii("home")))
  let tc = mac(kc, fields(ascii("solstone/spl/pair/device/v2"), Data([UInt8(version)]), cb))
  let body = id + fields(ca, sig, bundle)
  let th = mac(kh, fields(ascii("solstone/spl/pair/home/v2"), cb, tc, digest256(body)))
  let ctx = digest256(fields(tc, digest256(body), b(f, "csr")))
  let prk = mac(b(f, "ekdf"), psec)
  let keys = generation(prk, j, id, cid)
  var out: Keys = [
    "pair_prk": pairPRK, "kc": kc, "kh": kh, "tag_c": tc, "body": body, "tag_h": th, "ctx": ctx,
    "prk": prk, "jid": j, "cid": cid, "hello": Data([17]) + w + tc,
    "home": Data([18]) + fields(body) + th,
    "commit": Data([19]) + mac(keys["d2h"]!, fields(ascii("solstone/spl/commit/v2"), cb)),
  ]
  out.merge(keys) { _, v in v }
  return (out, keys)
}
private func td(_ keys: Keys, _ cb: Data, _ id: Data, _ mode: UInt8) -> Data {
  mac(
    keys[mode == 0 ? "d2h" : "md2h"]!, fields(ascii("solstone/spl/device/v2"), cb, id, Data([mode]))
  )
}
private func verdict(_ keys: Keys, _ cb: Data, _ id: Data, _ auth: Data, _ status: UInt8) -> Data {
  let mode = auth[2]
  let name = status == 1 ? (mode == 0 ? "rt" : "rm") : (mode == 0 ? "h2d" : "mh2d")
  return Data([2, status])
    + mac(
      keys[name]!,
      fields(
        ascii("solstone/spl/home/v2"), cb, id,
        Data([mode]), Data([status]), Data(auth.suffix(32))))
}
private func authError(_ keys: Keys, _ cb: Data, _ id: Data, _ auth: Data) -> String? {
  guard auth.count == 51, auth.prefix(2) == Data([1, 2]), auth[2] <= 1 else { return "close" }
  guard auth[3..<19] == id, auth.suffix(32) == td(keys, cb, id, auth[2]) else { return "unknown" }
  return nil
}
private func decision(_ keys: Keys, _ cb: Data, _ id: Data, _ a: Data, _ v: Data) -> String {
  if let e = authError(keys, cb, id, a) { return e }
  guard v.count == 34, v[0] == 2, v[1] <= 1, v == verdict(keys, cb, id, a, v[1]) else {
    return "retry"
  }
  return v[1] == 1 ? "discard" : (a[2] == 0 ? "admit" : "move-only")
}
private func parse(_ w: Data) -> Row {
  let bad = ["route": "reject"]
  if w.count >= 5, w[0] == 7, w[1] == 1, (1...4).contains(w[2]) {
    let end = 5 + 4 * Int(w[2])
    let port = Int(w[3]) * 256 + Int(w[4])
    guard w.count == end + 48, port > 0 else { return bad }
    var ips = [String]()
    for p in stride(from: 5, to: end, by: 4) {
      guard (1..<224).contains(w[p]) else { return bad }
      ips.append(w[p..<p + 4].map(String.init).joined(separator: "."))
    }
    return [
      "route": "direct", "port": port, "candidates": ips, "w": w[end..<end + 16].hex,
      "psec": w.suffix(32).hex,
    ]
  }
  if w.count >= 50, w[0] == 8, w.count == 50 + Int(w[49]) {
    guard
      let origin = w[49] == 0
        ? "https://link.solstone.app" : String(data: w.dropFirst(50), encoding: .utf8),
      canonicalHost(origin) != nil
    else { return bad }
    return ["route": "relay", "origin": origin, "w": w[1..<17].hex, "psec": w[17..<49].hex]
  }
  return bad
}
@MainActor
func runSPL2Corpus(url: URL) async throws {
  let bytes = try Data(contentsOf: url)
  print("CORPUS " + digest256(bytes).hex)
  let corpus = try JSONSerialization.jsonObject(with: bytes) as! Row
  let f = corpus["fixture"] as! Row
  let id = b(f, "handle")
  let (_, keys) = try pair(f, 7, Data())
  var seen = Set<String>()
  for v in corpus["vectors"] as! [Row] {
    let name = v["id"] as! String
    let i = v["inputs"] as! Row
    try requireSPL2(seen.insert(name).inserted, "duplicate " + name)
    let result: Row
    switch v["operation"] as! String {
    case "field": result = ["wire": pack((i["parts"] as! [String]).map(unhex)).hex]
    case "parse_link": result = parse(b(i, "wire"))
    case "pair": result = try pair(f, i["version"] as! Int, b(i, "relay_bundle")).0.mapValues(\.hex)
    case "migration", "move":
      let nd = b(f, "nd")
      let nh = b(f, "nh")
      let j = try jid(b(f, "spki"))
      var out = Keys()
      let base: Data
      let cid: Data
      let handle: Data
      if v["operation"] as! String == "migration" {
        cid = digest256(b(f, "leaf"))
        handle = id
        let prk = mac(b(f, "ekdf_mig"), nh + nd)
        base = expand(prk, fields(ascii("solstone/spl/migrate/v2"), j, id, cid))
        out = [
          "context": digest256(fields(j, id, cid, nh, nd)), "prk": prk,
          "request": Data([33]) + nd, "response": Data([34]) + j + id + cid + nh + nd,
        ]
      } else {
        let op = b(f, "op")
        let leaf = b(f, "new_leaf")
        cid = digest256(leaf)
        handle = b(f, "new_handle")
        let prk = mac(nd + nh, b(i, "parent_mig"))
        base = expand(prk, fields(ascii("solstone/spl/rekey/v2"), op, handle))
        out = [
          "prk": prk, "new_cid": cid, "request": Data([49]) + op + nd + fields(b(f, "new_csr")),
          "response": Data([50]) + op + handle + nh + fields(leaf),
        ]
      }
      out["base"] = base
      out.merge(generation(base, j, handle, cid)) { _, v in v }
      result = out.mapValues(\.hex)
    case "identity":
      let s = b(i, "spki")
      if let j = try? jid(s),
        (try? verification(
          s, fields(ascii("solstone/spl/pair/ident/v2"), b(i, "cb"), b(f, "w")), b(f, "signature")))
          == true
      {
        result = ["result": "verified", "jid": j.hex]
      } else {
        result = ["result": "reject"]
      }
    case "mark":
      let j = try CertChain.jidFromSPKI(Array(b(f, "spki")))
      try requireSPL2(j.replacingOccurrences(of: "-", with: "") == i["jid"] as? String, "mark jid")
      let m = try await deriveMark(fromJournalID: j)
      result = [
        "words": m.words, "colors": [m.icon1.color.name, m.icon2.color.name],
        "glyphs": [m.icon1.name, m.icon2.name], "rotations": [m.icon1.rot, m.icon2.rot],
      ]
    case "proof":
      let cb = b(i, "cb")
      let mode = UInt8(i["kind"] as! Int)
      let status = UInt8(i["status"] as! Int)
      let a = Data([1, 2, mode]) + id + td(keys, cb, id, mode)
      let r = verdict(keys, cb, id, a, status)
      result = ["auth": a.hex, "verdict": r.hex, "action": decision(keys, cb, id, a, r)]
    case "check_proof":
      let a = decision(keys, b(i, "cb"), id, b(i, "auth"), b(i, "verdict"))
      result = ["action": a, "keep": a != "discard"]
    case "home_state":
      let k = (i["keys"] as! [String: String]).mapValues(unhex)
      let cb = b(i, "cb")
      let a = b(i, "auth")
      let row = i["row"] as! String
      let age = i["age"] as! Int
      let pending = ["provisional", "pending_move", "pending_migration"].contains(row)
      let expired = ["provisional", "pending_move"].contains(row) && age >= 900
      if row == "absent" || authError(k, cb, id, a) != nil || expired
        || (pending && a[2] != 0) || (row == "revoked" && age >= 7_776_000)
      {
        result = ["action": "unknown"]
      } else {
        let action =
          row == "revoked" ? "revoke" : (pending ? "promote" : (a[2] == 1 ? "move-only" : "admit"))
        result = ["action": action, "verdict": verdict(k, cb, id, a, row == "revoked" ? 1 : 0).hex]
      }
    case "move_identity":
      result = [
        "send_move": validMoveIdentity(b(i, "wire"), b(i, "cb"), b(i, "handle"), b(i, "spki"))
      ]
    case "move_eligibility":
      result = ["open_move": i["kdev"] as? String == "absent" && i["kmig"] as? Bool == true]
    case "approval":
      result = [
        "approved": i["verified_peer"] as? Bool == true && b(i, "ipc_jid") == b(i, "local_jid")
      ]
    case "backup_projection":
      let local = i["successor_verified"] as! Bool ? [] : (i["stored"] as! [String]).sorted()
      let migratable = Set(["mig", "handle", "jid", "ca", "dial"])
      result = ["local": local, "backup": local.filter(migratable.contains)]
    case "window_retry":
      let canRetry =
        i["closed"] as! Bool && !(i["committed"] as! Bool) && (i["age_seconds"] as! Int) < 300
      result = ["next_hello": canRetry, "reregister": canRetry && i["broker_consumed"] as! Bool]
    case "legacy_enforce":
      let enforce = i["source"] as! String != "migration" || i["event"] as! String == "promote"
      let target = i["target"] as! String
      result = Dictionary(
        uniqueKeysWithValues: ["legacy_cids", "carriers", "issuances"].map { field in
          (field, (i[field] as! [String]).filter { !enforce || $0 != target })
        })
    case "transport_leaf":
      result = ["accept": spl2TransportKey((i["chain"] as! [String]).map(unhex)) != nil]
    case "lifecycle": result = try lifecycle(i)
    case "restore_floor":
      let match = i["match"] as! String
      let floor = i["enforced"] as! Bool && i["legacy_only"] as! Bool && match != "none"
      let reason = i["reason"] as! String
      let blocked =
        ((match == "exact" || match == "cid") && ["revoked", "replaced"].contains(reason))
        || (match == "ancestor" && reason == "revoked")
      result = ["admit": !blocked && !floor]
    case "relay_access":
      result = [
        "usable": validRelay(
          b(i, "bundle"), i["origin"] as! String, b(i, "jid"), i["now"] as! UInt64)
      ]
    case "pair_body":
      let body = b(i, "body")
      let tag = mac(
        b(i, "kh"),
        fields(ascii("solstone/spl/pair/home/v2"), b(i, "cb"), b(i, "tag_c"), digest256(body)))
      result = ["valid": tag == b(i, "tag_h") && decodeHomeBody(body) != nil]
    case "migration_echo":
      let wire = b(i, "response")
      result = [
        "valid": wire.count == 129 && wire.first == 0x22 && wire[1..<17] == b(i, "jid")
          && wire[33..<65] == b(i, "cid") && wire.suffix(32) == b(i, "nd")
      ]
    case "moved_check":
      result = [
        "valid": checkedMoved(b(i, "response"), b(i, "operation_id"), b(i, "csr"), b(i, "ca"))
          != nil
      ]
    case "move_retry":
      let original = b(i, "original")
      let retry = b(i, "retry")
      let pending = [Data(original[1..<17]): (original, b(i, "cached"))]
      if let (request, cached) = pending[Data(retry[1..<17])], request == retry {
        result = ["result": "replay", "response": cached.hex]
      } else {
        result = ["result": "reject", "response": ""]
      }
    default: throw SPL2Failure("unknown operation " + name)
    }
    try requireSPL2(
      NSDictionary(dictionary: result).isEqual(to: v["expected"] as! Row),
      name + " " + String(describing: result))
    print("EXERCISED " + name)
  }
}

/// SPL/2 links carry the exact serialized origin.
private func canonicalHost(_ origin: String) -> String? {
  guard origin.hasPrefix("https://"), origin.utf8.allSatisfy({ (33...126).contains($0) }) else {
    return nil
  }
  let authority = String(origin.dropFirst(8))
  guard !authority.isEmpty else { return nil }
  let host: String
  let rest: Substring
  if authority.first == "[" {
    guard let end = authority.firstIndex(of: "]") else { return nil }
    host = String(authority[authority.index(after: authority.startIndex)..<end])
    guard !host.contains("%") else { return nil }
    var ipv6 = in6_addr()
    var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
    guard inet_pton(AF_INET6, host, &ipv6) == 1,
      inet_ntop(AF_INET6, &ipv6, &buffer, socklen_t(buffer.count)) != nil,
      String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        == host
    else { return nil }
    rest = authority[authority.index(after: end)...]
  } else {
    let end = authority.firstIndex(of: ":") ?? authority.endIndex
    host = String(authority[..<end])
    rest = authority[end...]
    let labels = host.split(separator: ".", omittingEmptySubsequences: false)
    guard host.utf8.count <= 253, !labels.isEmpty,
      labels.allSatisfy({ part in
        (1...63).contains(part.utf8.count) && part.first != "-" && part.last != "-"
          && part.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
      })
    else { return nil }
    if labels.allSatisfy({ $0.utf8.allSatisfy { (48...57).contains($0) } }) {
      guard labels.count == 4, labels.allSatisfy({ n in UInt8(n).map { String($0) == n } ?? false })
      else { return nil }
    }
  }
  if !rest.isEmpty {
    let digits = rest.dropFirst()
    guard rest.first == ":", let port = UInt16(digits), port > 0, port != 443,
      String(port) == digits
    else { return nil }
  }
  return host
}

private struct WireReader {
  let bytes: Data
  var offset = 0
  mutating func read(_ count: Int) -> Data? {
    guard count >= 0, count <= bytes.count - offset else { return nil }
    defer { offset += count }
    return Data(bytes[offset..<(offset + count)])
  }
  mutating func field() -> Data? {
    guard let size = read(2) else { return nil }
    return read(Int(size[0]) * 256 + Int(size[1]))
  }
  var complete: Bool { offset == bytes.count }
}

private func decodeHomeBody(_ bytes: Data) -> (Data, Data, Data, Data)? {
  var r = WireReader(bytes: bytes)
  guard let handle = r.read(16), let ca = r.field(), !ca.isEmpty, let sig = r.field(), !sig.isEmpty,
    let bundle = r.field(), r.complete
  else { return nil }
  return (handle, ca, sig, bundle)
}

private func validMoveIdentity(_ bytes: Data, _ cb: Data, _ handle: Data, _ spki: Data) -> Bool {
  var r = WireReader(bytes: bytes)
  guard cb.count == 32, handle.count == 16, r.read(1) == Data([0x33]), let sig = r.field(),
    r.complete,
    (try? jid(spki)) != nil,
    let decoded = try? P256.Signing.ECDSASignature(derRepresentation: sig),
    decoded.derRepresentation == sig
  else { return false }
  return (try? verification(spki, fields(ascii("solstone/spl/move/ident/v2"), cb, handle), sig))
    == true
}

private func integerClaim(_ value: Any?) -> UInt64? {
  guard let n = value as? NSNumber, CFGetTypeID(n) != CFBooleanGetTypeID(),
    !["f", "d"].contains(String(cString: n.objCType))
  else { return nil }
  return UInt64(n.stringValue)
}

private func validRelay(_ bundle: Data, _ origin: String, _ jidBytes: Data, _ now: UInt64) -> Bool {
  var r = WireReader(bytes: bundle)
  guard r.read(1) == Data([2]), r.field() == ascii(origin), let host = canonicalHost(origin),
    let token = r.field(), let text = String(data: token, encoding: .ascii), let expiry = r.read(8),
    r.complete, jidBytes.count == 16
  else { return false }
  let parts = text.split(separator: ".", omittingEmptySubsequences: false)
  guard parts.count == 3, let header = InstanceCapability.base64URLDecode(String(parts[0])),
    let payload = try? InstanceCapability.payload(text),
    InstanceCapability.base64URLDecode(String(parts[2]))?.count == 64,
    let hdr = (try? JSONSerialization.jsonObject(with: header)) as? Row,
    let c = (try? JSONSerialization.jsonObject(with: payload)) as? Row
  else { return false }
  let j = jidBytes.withUnsafeBytes {
    UUID(uuid: $0.loadUnaligned(as: uuid_t.self)).uuidString.lowercased()
  }
  let exp = expiry.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
  guard hdr["alg"] as? String == "EdDSA", hdr["typ"] as? String == "JWT",
    let kid = hdr["kid"] as? String, UUID(uuidString: kid) != nil,
    c["iss"] as? String == host, integerClaim(c["exp"]) == exp,
    let jti = c["jti"] as? String, UUID(uuidString: jti) != nil,
    (try? InstanceCapability.validateV2JWT(
      text, expectedInstanceID: j, expectedExpiresAtRFC3339: nil,
      now: Date(timeIntervalSince1970: Double(now)))) != nil
  else { return false }
  return true
}

private func originalSPKI(_ data: Data, csr: Bool = false) -> Data? {
  guard let outer = DER.element(at: Array(data)[...]), outer.tag == 0x30,
    outer.encoded.count == data.count,
    let parts = DER.elements(in: outer.contents), parts.count == 3, parts[0].tag == 0x30,
    let tbs = DER.elements(in: parts[0].contents)
  else { return nil }
  let index = csr ? 2 : (tbs.first?.tag == 0xa0 ? 6 : 5)
  guard tbs.indices.contains(index), (try? jid(Data(tbs[index].encoded))) != nil,
    let keyFields = DER.elements(in: tbs[index].contents), keyFields.count == 2
  else { return nil }
  let point = keyFields[1].contents.dropFirst()
  let key =
    point.count == 33
    ? try? P256.Signing.PublicKey(compressedRepresentation: point)
    : try? P256.Signing.PublicKey(x963Representation: point)
  return key?.derRepresentation
}

private func sameIssuer(_ leaf: SecCertificate, _ ca: SecCertificate) -> Bool {
  guard let issuer = SecCertificateCopyNormalizedIssuerSequence(leaf) as Data?,
    let subject = SecCertificateCopyNormalizedSubjectSequence(ca) as Data?
  else { return false }
  return issuer == subject
}

private func checkedMoved(_ response: Data, _ op: Data, _ csr: Data, _ ca: Data) -> (
  Data, Data, Data
)? {
  var r = WireReader(bytes: response)
  guard r.read(1) == Data([0x32]), r.read(16) == op, let handle = r.read(16),
    let nonce = r.read(32),
    let leaf = r.field(), r.complete, let wanted = originalSPKI(csr, csr: true),
    let issued = originalSPKI(leaf),
    wanted == issued,
    let cert = SecCertificateCreateWithData(nil, leaf as CFData),
    let anchor = SecCertificateCreateWithData(nil, ca as CFData),
    sameIssuer(cert, anchor), CertChain.isSigned(cert, by: anchor)
  else { return nil }
  return (handle, nonce, leaf)
}

private func lifecycle(_ i: Row) throws -> Row {
  let kind = i["start"] as! String
  var predecessor = kind == "move"
  var legacy = kind == "migration"
  var pending = ""
  var active = ""
  var revoked = Set<String>()
  var lineage = false
  for event in i["events"] as! [String] {
    switch event {
    case "issue-a", "issue-b": pending = String(event.suffix(1))
    case "expire": pending = ""
    case "promote":
      if !pending.isEmpty {
        active = pending
        pending = ""
        if predecessor { lineage = true }
        predecessor = false
        legacy = false
      }
    case "revoke":
      revoked.formUnion([pending, active].filter { !$0.isEmpty })
      pending = ""
      active = ""
      predecessor = false
      legacy = false
      lineage = true
    case "age91": revoked.removeAll()
    default: throw SPL2Failure("unknown lifecycle transition " + event)
    }
  }
  return [
    "pending": pending, "predecessor": predecessor, "cache": kind == "move" && !pending.isEmpty,
    "legacy": legacy,
    "old_auth": revoked.contains("a") ? "revoked" : (active == "a" ? "ok" : "unknown"),
    "lineage": lineage,
  ]
}

// The journal's TLS leaf is checked locally, without applying the device clock.
func spl2TransportKey(_ chain: [Data]) -> Data? {
  guard chain.count == 1, let raw = chain.first,
    let cert = SecCertificateCreateWithData(nil, raw as CFData), sameIssuer(cert, cert),
    let root = DER.element(at: Array(raw)[...]), root.tag == 0x30, root.encoded.count == raw.count,
    let parts = DER.elements(in: root.contents), parts.count == 3, parts[0].tag == 0x30,
    let tbs = DER.elements(in: parts[0].contents), let first = tbs.first,
    parts[1].tag == 0x30, let alg = DER.elements(in: parts[1].contents), alg.count == 1,
    alg[0].tag == 6,
    parts[2].tag == 3, parts[2].contents.first == 0,
    let signature = try? P384.Signing.ECDSASignature(
      derRepresentation: parts[2].contents.dropFirst())
  else { return nil }
  let offset = first.tag == 0xa0 ? 1 : 0
  guard tbs.count > offset + 5, tbs[offset + 1].encoded == parts[1].encoded,
    tbs[offset + 5].tag == 0x30, let fields = DER.elements(in: tbs[offset + 5].contents),
    fields.count == 2,
    let ids = DER.elements(in: fields[0].contents), ids.count == 2,
    Array(ids[0].encoded) == DER.objectIdentifier([1, 2, 840, 10045, 2, 1]),
    Array(ids[1].encoded) == DER.objectIdentifier([1, 3, 132, 0, 34]),
    fields[1].tag == 3, fields[1].contents.first == 0
  else { return nil }
  let point = fields[1].contents.dropFirst()
  let key =
    point.count == 49
    ? try? P384.Signing.PublicKey(compressedRepresentation: point)
    : try? P384.Signing.PublicKey(x963Representation: point)
  guard let key else { return nil }
  let signed = Data(parts[0].encoded)
  let valid: Bool
  switch Array(alg[0].contents) {
  case [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]:
    valid = key.isValidSignature(signature, for: SHA256.hash(data: signed))
  case [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]:
    valid = key.isValidSignature(signature, for: SHA384.hash(data: signed))
  case [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04]:
    valid = key.isValidSignature(signature, for: SHA512.hash(data: signed))
  default: return nil
  }
  return valid ? key.derRepresentation : nil
}
