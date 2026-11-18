// The face of an account held with Viso (HV-129 step 5): the persona's own
// record on the network, read and checked here. A persona's contract (Viso's
// identity contract, its params CBOR {version: 1, pubkey}) keeps named slots,
// each signed by the persona's key: `profile` ({name, bio}), `avatar` (PNG or
// WebP), and the badges: `ante` (a level: work done for this key),
// `poh:github` / `poh:google` (an account proof: a blind RSA signature by an
// issuer Viso pins) and `ghostkey` (Freenet's donor certificate, signed for
// this key). The contract checks the slots' signatures only, and the node that
// serves a record isn't trusted: every slot's signature is checked again
// here, and each badge by its own rules, as Viso's own readers do
// (toolkit/viso-client, common/src/poh.rs, common/src/ghostkey.rs,
// common-ante; read at Viso's commit 54f0a12). What doesn't check isn't shown.
// The cryptography is the browser's (WebCrypto: Ed25519, RSA-PSS); functions
// that need it take `subtle`. CBOR is read by a small reader of the forms
// these records use.
// Defines one global, HivePersona. Needs freenet.js (BLAKE3, base58), hive.js
// (HiveRecords: hex), profile.js (names cleaned as the page cleans them) and
// viso.js (the identity contract's code).
"use strict";

const HivePersona = (() => {
  const H = HiveRecords;
  const enc = new TextEncoder();
  const u = () => FreenetClient.util;

  // ---- CBOR (RFC 8949), the forms Viso's records use ----
  // Definite lengths only (ciborium writes no others), no tags, no floats.
  // Integers past 2^53 come back as BigInt. Maps with text keys come back as
  // objects without a prototype; others as a Map. `spans` gives the bytes an
  // array or map was read from (a signature over a part is over those bytes).

  const MAX_DEPTH = 24;

  function decode(bytes) {
    if (!(bytes instanceof Uint8Array)) throw new Error("CBOR: not bytes");
    const spans = new WeakMap();
    const text = new TextDecoder("utf-8", { fatal: true });
    let at = 0;
    const need = (n) => { if (n > bytes.length - at) throw new Error("CBOR: cut short"); };
    function uint(info) {
      if (info < 24) return info;
      if (info === 24) { need(1); return bytes[at++]; }
      if (info === 25) { need(2); const v = bytes[at] * 0x100 + bytes[at + 1]; at += 2; return v; }
      if (info === 26) { need(4); const v = ((bytes[at] << 24) >>> 0) + (bytes[at + 1] << 16) + (bytes[at + 2] << 8) + bytes[at + 3]; at += 4; return v; }
      if (info === 27) {
        need(8);
        let v = 0n;
        for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(bytes[at++]);
        return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
      }
      throw new Error("CBOR: an indefinite or reserved length");
    }
    const count = (n) => { if (typeof n !== "number") throw new Error("CBOR: too long"); return n; };
    function item(depth) {
      if (depth > MAX_DEPTH) throw new Error("CBOR: nested too deep");
      need(1);
      const start = at, ib = bytes[at++], major = ib >> 5, info = ib & 31;
      switch (major) {
        case 0: return uint(info);
        case 1: { const n = uint(info); return typeof n === "bigint" ? -1n - n : n >= Number.MAX_SAFE_INTEGER ? -1n - BigInt(n) : -1 - n; }
        case 2: { const n = count(uint(info)); need(n); const v = bytes.slice(at, at + n); at += n; return v; }
        case 3: {
          const n = count(uint(info));
          need(n);
          const raw = bytes.subarray(at, at + n), v = text.decode(raw);
          if (!same(enc.encode(v), raw)) throw new Error("CBOR: text that isn't UTF-8"); // also where TextDecoder isn't strict
          at += n;
          return v;
        }
        case 4: {
          const n = count(uint(info));
          need(n); // every item takes a byte at least
          const out = [];
          for (let i = 0; i < n; i++) out.push(item(depth + 1));
          spans.set(out, [start, at]);
          return out;
        }
        case 5: {
          const n = count(uint(info));
          need(n * 2);
          const entries = [];
          for (let i = 0; i < n; i++) entries.push([item(depth + 1), item(depth + 1)]);
          let out;
          if (entries.every(([k]) => typeof k === "string")) {
            out = Object.create(null);
            for (const [k, v] of entries) {
              if (Object.prototype.hasOwnProperty.call(out, k)) throw new Error("CBOR: a key twice");
              out[k] = v;
            }
          } else out = new Map(entries);
          spans.set(out, [start, at]);
          return out;
        }
        case 7:
          if (info === 20) return false;
          if (info === 21) return true;
          if (info === 22) return null;
          if (info === 23) return undefined;
          throw new Error("CBOR: a float or simple value");
        default: throw new Error("CBOR: a tag");
      }
    }
    const value = item(0);
    if (at !== bytes.length) throw new Error("CBOR: bytes after the value");
    return { value, span: (v) => { const s = spans.get(v); return s ? bytes.subarray(s[0], s[1]) : null; } };
  }

  const isMap = (v) => !!v && typeof v === "object" && !Array.isArray(v) && !(v instanceof Uint8Array) && !(v instanceof Map);

  /** Bytes as serde writes them: a CBOR byte string, or (without serde_bytes) an array of 0–255; `n` the length, if fixed. */
  function bytesOf(v, n) {
    let b = null;
    if (v instanceof Uint8Array) b = v;
    else if (Array.isArray(v) && v.every((x) => Number.isInteger(x) && x >= 0 && x <= 255)) b = Uint8Array.from(v);
    if (!b || (n !== undefined && b.length !== n)) throw new Error("not the bytes expected");
    return b;
  }

  /** An unsigned integer up to 2^64 - 1 (a number, or a BigInt past 2^53). */
  function uintOf(v) {
    if ((typeof v === "number" && Number.isSafeInteger(v) && v >= 0) || (typeof v === "bigint" && v >= 0n && v < 1n << 64n)) return v;
    throw new Error("not an unsigned integer");
  }
  function u32le(n) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b; }
  function u64le(n) { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b; }
  const cat = (...parts) => u().concatBytes(...parts);
  const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

  // ---- the persona's contract ----

  /** Its params: CBOR {version: 1, pubkey: <32 bytes>} (Viso's common/src/state.rs, golden vector there). */
  const params = (pkHex) => cat(H.fromHex("a26776657273696f6e01667075626b65795820"), H.fromHex(pkHex));

  /** Its id: BLAKE3(code hash ‖ params), as Freenet makes ids. */
  const contractId = (pkHex) => u().blake3(cat(H.fromHex(HiveViso.IDENTITY_CODE), params(pkHex)));

  const MAX_SLOT = 128 * 1024;

  /**
   * The record's state, as structure only (no signature checked):
   * { slots: [{ name, time, bytes, sig }], destroyed: { time, sig } | null }.
   * Throws if it isn't one.
   */
  function readState(bytes) {
    const root = decode(bytes).value;
    if (!isMap(root) || !isMap(root.slots)) throw new Error("not a persona's record");
    const slots = [];
    for (const name of Object.keys(root.slots)) {
      const s = root.slots[name];
      if (!isMap(s)) throw new Error("not a persona's record");
      slots.push({ name, time: uintOf(s.time_ms), bytes: bytesOf(s.bytes), sig: bytesOf(s.sig, 64) });
    }
    let destroyed = null;
    if (root.destroyed !== null && root.destroyed !== undefined) {
      if (!isMap(root.destroyed)) throw new Error("not a persona's record");
      destroyed = { time: uintOf(root.destroyed.time_ms), sig: bytesOf(root.destroyed.sig, 64) };
    }
    return { slots, destroyed };
  }

  /** What a slot's signature is over: "whoiam-slot-v1" ‖ pk ‖ u32le len ‖ name ‖ u64le time ‖ BLAKE3(bytes). */
  function slotMessage(pk, name, time, bytes) {
    const n = enc.encode(name);
    return cat(enc.encode("whoiam-slot-v1"), pk, u32le(n.length), n, u64le(time), u().blake3(bytes));
  }
  /** What the destruction marker's is over: "whoiam-destroy-v1" ‖ pk ‖ u64le time. */
  const destroyMessage = (pk, time) => cat(enc.encode("whoiam-destroy-v1"), pk, u64le(time));

  // ---- the level (`ante`): work done for this key (Viso's common-ante, ante-core v0.2.0) ----

  const ANTE_PURPOSE = "viso:persona-level:v1";
  /** Viso's tiers, from the bits of work (tier_for_bits): below 16 there is none. */
  const TIERS = [[24, "Veteran", "gold"], [20, "Forged", "silver"], [16, "Seeded", "bronze"]];
  const tierOf = (bits) => { const t = TIERS.find(([min]) => bits >= min); return t ? { label: t[1], id: t[2] } : null; };

  function challengeBytes(purpose, vk) {
    const p = enc.encode(purpose);
    return cat(enc.encode("ante:pow-challenge:v1"), u32le(p.length), p, vk);
  }
  function leadingZeroBits(d) {
    let bits = 0;
    for (const b of d) {
      if (b === 0) { bits += 8; continue; }
      bits += Math.clz32(b) - 24;
      break;
    }
    return bits;
  }
  /** The bits of work `nonce` shows for (purpose, key): leading zero bits of BLAKE3(challenge ‖ u64le nonce). */
  const anteBits = (purpose, vk, nonce) => leadingZeroBits(u().blake3(cat(challengeBytes(purpose, vk), u64le(nonce))));
  function anteMessage(vk, purpose, nonce, ts) {
    const p = enc.encode(purpose);
    return cat(enc.encode("ante:proof-signature:v1"), vk, u32le(p.length), p, u64le(nonce), u64le(ts));
  }
  /** An ante proof's CBOR -> { vk, purpose, nonce, ts, signature }; throws if it isn't one. */
  function readAnte(bytes) {
    const p = decode(bytes).value;
    if (!isMap(p) || typeof p.purpose !== "string") throw new Error("not an ante proof");
    const purpose = enc.encode(p.purpose);
    if (!purpose.length || purpose.length > 256) throw new Error("not an ante proof");
    return { vk: bytesOf(p.identity_vk, 32), purpose: p.purpose, nonce: uintOf(p.nonce), ts: uintOf(p.ts), signature: bytesOf(p.signature, 64) };
  }

  // ---- account proofs (`poh:<provider>`): RSABSSA-SHA384-PSS-Randomized (RFC 9474) ----
  // The finished signature is plain RSASSA-PSS (SHA-384, MGF1-SHA-384, 48-byte
  // salt) over the randomizer ‖ the message, so WebCrypto checks it.

  /** The issuers Viso pins (common/src/poh.rs POH_ISSUERS): a proof by any other key isn't shown. */
  const POH_ISSUERS = [{
    keyId: "github:age1y:2026", provider: "github", tier: "age1y", epoch: "2026",
    spki: "30820122300d06092a864886f70d01010105000382010f003082010a0282010100d0670e59f5de85661c4d5b0ceff1e61ec25fa5710a41dd53a070c1caf817cf47b1e10a3f950802c32cb126481bfaa5f093fd80919e18f40f89a2375c198a70871b320b9faed46a0c1cf98c629d379c73e806f8b31742f10350b875a92909465b9b98fdf2c651bd609080d3eec4d6bbaa87bd5ed2c51164a4c77b1b38e5b70644906fa4eee9d55f7a791b048e9f50cad376ec5bb3919a764055f5c938c795a5d18dbf8523f773c8ed3e30bbbd850e6b16708a25ed75f4942d84f8973396eac8f820ea0f07c0a48a5912bbcd10f4e82fcbf96d565260c4329d4765f4420bc7a67ff7a1144fccdbfd11efb34b348332245171feae11ab9170e9c9cc237a0c7c2cff0203010001",
  }];
  /** What the issuer signed: "viso-poh-v1" ‖ u32le len ‖ key id ‖ the persona's key. */
  function pohMessage(keyId, pk) {
    const k = enc.encode(keyId);
    return cat(enc.encode("viso-poh-v1"), u32le(k.length), k, pk);
  }
  function readPoh(bytes) {
    const a = decode(bytes).value;
    if (!isMap(a) || a.version !== 1 || typeof a.key_id !== "string") throw new Error("not an account proof");
    return { keyId: a.key_id, randomizer: bytesOf(a.msg_randomizer, 32), sig: bytesOf(a.sig) };
  }
  /** Words for an account proof, for people. */
  function proofLabel(provider, tier) {
    if (provider === "github" && tier === "age1y") return "GitHub account, a year old or more";
    if (provider === "google" && tier === "verified") return "Google account";
    const name = provider === "github" ? "GitHub" : provider === "google" ? "Google" : provider;
    return `${name} account (${tier})`;
  }

  // ---- Freenet's ghostkey (`ghostkey`): ghostkey_lib 0.2.0 certificates ----
  // Freenet's master key signs a notary (an RSA key and a line of info, such as
  // the donation); the notary signs the ghost key (RSA-PSS, SHA-384, 48-byte
  // salt, no randomizer); the ghost key signs "viso-ghostkey-v1:" ‖ the
  // persona's key, inside the ghostkeys delegate's scoped payload.

  /** ghostkey_lib's FREENET_MASTER_VERIFYING_KEY_BASE64 (a CBOR byte string), as hex. */
  const GHOSTKEY_MASTER = "629d97a2dd8922f5ecf128f34ba026abfe6e85dd0f279d2ad60da452c4b2fa73";

  /** The base64 inside a PEM-like block `-----BEGIN <label>-----`, for the first label that has one; null if none. */
  function armored(text, labels) {
    for (const label of labels) {
      const begin = `-----BEGIN ${label}-----`, end = `-----END ${label}-----`;
      const i = text.indexOf(begin);
      if (i < 0) continue;
      const j = text.indexOf(end, i + begin.length);
      if (j < 0) continue;
      const b64 = text.slice(i + begin.length, j).replace(/\s+/g, "");
      try { return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)); } catch { continue; }
    }
    return null;
  }

  /** A big integer serde wrote as u32 digits, little-endian (num-bigint-dig) -> its big-endian bytes, no leading zeros. */
  function digitsBytes(v) {
    if (!Array.isArray(v) || !v.length || v.length > 512 || !v.every((x) => Number.isInteger(x) && x >= 0 && x <= 0xffffffff)) throw new Error("not a number");
    const out = [];
    for (let i = v.length - 1; i >= 0; i--) out.push(v[i] >>> 24, (v[i] >>> 16) & 255, (v[i] >>> 8) & 255, v[i] & 255);
    while (out.length > 1 && out[0] === 0) out.shift();
    return Uint8Array.from(out);
  }
  const b64url = (b) => { let s = ""; for (const x of b) s += String.fromCharCode(x); return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""); };

  // ---- WebCrypto ----

  async function edVerify(subtle, pk, sig, message) {
    try {
      const key = await subtle.importKey("raw", pk, { name: "Ed25519" }, false, ["verify"]);
      return await subtle.verify("Ed25519", key, sig, message);
    } catch { return false; } // not a key
  }
  async function pssVerify(subtle, key, sig, message) {
    try { return await subtle.verify({ name: "RSA-PSS", saltLength: 48 }, key, sig, message); } catch { return false; }
  }
  const rsaSpki = (subtle, der) => subtle.importKey("spki", der, { name: "RSA-PSS", hash: "SHA-384" }, false, ["verify"]);
  const rsaJwk = (subtle, n, e) => subtle.importKey("jwk", { kty: "RSA", n: b64url(n), e: b64url(e), ext: true }, { name: "RSA-PSS", hash: "SHA-384" }, false, ["verify"]);

  /** A `poh:*` slot's proof, checked for `pk` against `issuers` -> { provider, tier, epoch, keyId, label }; throws if it doesn't check. */
  async function checkPoh(subtle, bytes, pk, issuers) {
    const a = readPoh(bytes);
    const issuer = issuers.find((i) => i.keyId === a.keyId);
    if (!issuer) throw new Error("an issuer Viso doesn't pin");
    const key = await rsaSpki(subtle, H.fromHex(issuer.spki));
    if (!(await pssVerify(subtle, key, a.sig, cat(a.randomizer, pohMessage(a.keyId, pk))))) throw new Error("its signature doesn't check");
    return { provider: issuer.provider, tier: issuer.tier, epoch: issuer.epoch, keyId: issuer.keyId, label: proofLabel(issuer.provider, issuer.tier) };
  }

  /** A `ghostkey` slot's bundle, checked for `pk` back to Freenet's master key `masterHex` -> { fingerprint, info }; throws if it doesn't check. */
  async function checkGhostkey(subtle, bytes, pk, masterHex) {
    const b = decode(bytes).value;
    if (!isMap(b) || typeof b.certificate_pem !== "string") throw new Error("not a ghostkey bundle");
    const scoped = bytesOf(b.scoped_payload), sig = bytesOf(b.signature, 64);
    const raw = armored(b.certificate_pem, ["GHOSTKEY_CERTIFICATE_V1", "GHOSTKEY_CERTIFICATE"]);
    if (!raw) throw new Error("no certificate");
    const c = decode(raw);
    const cert = c.value;
    if (!isMap(cert) || !isMap(cert.delegate) || !isMap(cert.delegate.payload)) throw new Error("not a certificate");
    const notary = cert.delegate, payload = notary.payload;
    if (typeof payload.info !== "string" || !isMap(payload.delegate_verifying_key)) throw new Error("not a certificate");
    // the master signed the notary's payload as it is written (ciborium's bytes, as read here)
    if (!(await edVerify(subtle, H.fromHex(masterHex), bytesOf(notary.signature, 64), c.span(payload)))) throw new Error("its notary isn't Freenet's");
    const vk = bytesOf(cert.verifying_key, 32);
    const rsa = await rsaJwk(subtle, digitsBytes(payload.delegate_verifying_key.n), digitsBytes(payload.delegate_verifying_key.e));
    // the notary signed the ghost key as CBOR: a 32-byte byte string
    if (!(await pssVerify(subtle, rsa, bytesOf(cert.signature), cat(Uint8Array.of(0x58, 0x20), vk)))) throw new Error("its ghost key isn't the notary's");
    if (!(await edVerify(subtle, vk, sig, scoped))) throw new Error("its signature doesn't check");
    const s = decode(scoped).value;
    const want = cat(enc.encode("viso-ghostkey-v1:"), pk);
    if (!isMap(s) || !same(bytesOf(s.payload), want)) throw new Error("it vouches for another persona");
    return { fingerprint: u().base58Encode(u().blake3(vk).subarray(0, 8)), info: HiveProfile.cleanName(payload.info).slice(0, 80) };
  }

  /** An avatar's type, from its first bytes: "image/png", "image/webp", or "" (neither). */
  function imageType(b) {
    if (b.length >= 8 && same(b.subarray(0, 8), Uint8Array.of(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a))) return "image/png";
    if (b.length >= 12 && same(b.subarray(0, 4), enc.encode("RIFF")) && same(b.subarray(8, 12), enc.encode("WEBP"))) return "image/webp";
    return "";
  }

  /**
   * What the page shows of the persona `pkHex`, from its record `state` (the
   * contract's bytes as a node sent them): { destroyed, name, bio, avatar
   * ({ type, bytes } or null), level ({ bits, label, id } or null), proofs
   * ([{ provider, tier, epoch, keyId, label }]), ghostkey ({ fingerprint,
   * info } or null), unchecked: the slots this page couldn't check (their
   * names), left out }. Every slot's signature is checked, and each badge by
   * its rules. `issuers` and `master` are the pinned ones unless given (tests).
   * Throws if the state isn't a persona's record.
   */
  async function face(subtle, pkHex, state, { issuers = POH_ISSUERS, master = GHOSTKEY_MASTER } = {}) {
    const pk = H.fromHex(pkHex);
    const st = readState(state);
    const out = { pk: pkHex, destroyed: false, name: "", bio: "", avatar: null, level: null, proofs: [], ghostkey: null, unchecked: [] };
    if (st.destroyed) {
      if (!(await edVerify(subtle, pk, st.destroyed.sig, destroyMessage(pk, st.destroyed.time)))) throw new Error("its destruction marker doesn't check");
      out.destroyed = true;
      return out;
    }
    for (const slot of st.slots) {
      if (!slot.bytes.length) continue; // deleted
      const known = ["profile", "avatar", "ante", "ghostkey"].includes(slot.name) || slot.name.startsWith("poh:");
      if (!known) continue; // a slot of something else: not Hive's to show
      try {
        if (slot.bytes.length > MAX_SLOT) throw new Error("too big");
        if (!(await edVerify(subtle, pk, slot.sig, slotMessage(pk, slot.name, slot.time, slot.bytes)))) throw new Error("its signature doesn't check");
        if (slot.name === "profile") {
          const p = decode(slot.bytes).value;
          if (!isMap(p) || typeof p.name !== "string" || typeof p.bio !== "string" || [...p.name].length > 64 || [...p.bio].length > 280) throw new Error("not a profile");
          out.name = [...HiveProfile.cleanName(p.name)].slice(0, 64).join("");
          out.bio = HiveProfile.cleanBio(p.bio);
        } else if (slot.name === "avatar") {
          const type = imageType(slot.bytes);
          if (!type) throw new Error("not a PNG or WebP picture");
          out.avatar = { type, bytes: slot.bytes };
        } else if (slot.name === "ante") {
          const a = readAnte(slot.bytes);
          if (!same(a.vk, pk) || a.purpose !== ANTE_PURPOSE) throw new Error("work for another key or purpose");
          if (!(await edVerify(subtle, pk, a.signature, anteMessage(a.vk, a.purpose, a.nonce, a.ts)))) throw new Error("its signature doesn't check");
          const bits = anteBits(a.purpose, a.vk, a.nonce), tier = tierOf(bits);
          out.level = { bits, label: tier ? tier.label : "", id: tier ? tier.id : "" };
        } else if (slot.name === "ghostkey") {
          out.ghostkey = await checkGhostkey(subtle, slot.bytes, pk, master);
        } else {
          const proof = await checkPoh(subtle, slot.bytes, pk, issuers);
          if (!out.proofs.some((x) => x.keyId === proof.keyId)) out.proofs.push(proof);
        }
      } catch {
        out.unchecked.push(slot.name);
      }
    }
    return out;
  }

  return {
    decode, bytesOf, params, contractId, readState, slotMessage, destroyMessage,
    ANTE_PURPOSE, tierOf, challengeBytes, leadingZeroBits, anteBits, anteMessage, readAnte,
    POH_ISSUERS, pohMessage, readPoh, proofLabel, GHOSTKEY_MASTER, armored, digitsBytes, imageType,
    checkPoh, checkGhostkey, face,
  };
})();
