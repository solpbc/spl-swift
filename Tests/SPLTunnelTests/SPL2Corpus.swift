// SPDX-License-Identifier: AGPL-3.0-only
import CryptoKit
import Foundation
import SPLMark
import SPLTunnel
import Security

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
  let spki = Data(try CertChain.canonicalP256SubjectPublicKeyInfoDER(certificate: cert))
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
      let u = URLComponents(string: origin), u.scheme == "https", let host = u.host, !host.isEmpty,
      u.user == nil, u.password == nil, ["", "/"].contains(u.path), u.query == nil,
      u.fragment == nil
    else { return bad }
    return ["route": "relay", "origin": origin, "w": w[1..<17].hex, "psec": w[17..<49].hex]
  }
  return bad
}
@MainActor
func runSPL2Corpus(url: URL) async throws {
  let corpus = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! Row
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
      if authError(k, cb, id, a) != nil || (row == "provisional" && (age >= 900 || a[2] != 0))
        || (row == "revoked" && age >= 7_776_000)
      {
        result = ["action": "unknown"]
      } else {
        let action =
          row == "revoked"
          ? "revoke" : (row == "provisional" ? "promote" : (a[2] == 1 ? "move-only" : "admit"))
        result = ["action": action, "verdict": verdict(k, cb, id, a, row == "revoked" ? 1 : 0).hex]
      }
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
