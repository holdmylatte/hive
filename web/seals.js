// Seals and approvals (HV-191 step 3a): the `seal` contract's records,
// src/shared/seals.zig's twin, and a seal's evidence and checking it,
// src/shared/sealcheck.zig's. Both run the vectors in
// src/shared/testdata/seal_vectors.json (tests/seal_test.js).
//
//   params   the hive's params (owner key ‖ name) ‖ a keeper's key: one contract per repository and keeper
//   every line: <kind> <ref> <seq> <field>… <sig>, at most 1024 bytes; kind [a-z][a-z0-9-]* (32 at
//   most), fields printable ASCII without spaces; seq the signer's clock, Unix ms (HV-199)
//   approve <ref> <seq> <commit> yes|no <sig>                       per (ref, commit) the newest line stands; 32 commits per ref
//   seal <ref> <seq> <commit> <base|-> <config> <evidence|-> <sig>  the step base → commit met the policy; 64 per ref
//   override <ref> <seq> <commit> <reason|-> <sig>                  the owner's contract only; 16 per ref; all zeros: deleted
//   any other kind: kept as it is, 16 per (kind, ref), for readers that know it
//
// A line ranks by seq (higher first), then the smaller line; an approval with
// a line of the same (ref, commit) ranked above it goes; per (kind, ref) its
// kind's number stay, then of those the 1024 ranked first. Signed by the
// params' key over "hive-v1 seal <params hex>\n" ‖ the unsigned part.
//
// The evidence (the bytes in a chunk, printable ASCII and "\n" only): "hive-v1
// evidence", "step <ref> <commit> <base|-> <config>", then items sorted, each
// once: "run <runner hex> <ci line>", "approve <keeper hex> <a yes approve
// line>", "profile <key hex> <profile line>"; items of kinds this page doesn't
// know are skipped. `check` verifies a seal, that the chunk it's given is the
// one the seal names, and its evidence, and runs HivePolicy.verdict on it.
//
// Needs HiveRecords (hive.js: validRefName), HiveCI (ci.js: runs), HivePolicy
// (policy.js: verdict), HiveChunks (chunks.js: chunkBytes) and FreenetClient
// (util.blake3) when called; signatures with the browser's crypto (`subtle`:
// Ed25519), or null where it has none.
"use strict";

const HiveSeals = (() => {
  const KIND = "seal"; // the Freenet module, and the signature domain's type
  const HEADER = "hive-seal-v1";
  const EMPTY = HEADER + "\n";
  const MAX_LINES = 1024, KEEP_SEALS = 64, KEEP_OVERRIDES = 16, KEEP_APPROVALS = 32, KEEP_OTHER = 16, MAX_REASON = 384, SIG_HEX = 128;
  const MAX_LINE = 1024, MAX_KIND = 32;
  const KEEP = { approve: KEEP_APPROVALS, seal: KEEP_SEALS, override: KEEP_OVERRIDES };
  const KNOWN = ["approve", "seal", "override"];
  const keepOf = (r) => (KNOWN.includes(r.kind) ? KEEP[r.kind] : KEEP_OTHER);
  const validWord = (s) => typeof s === "string" && s.length >= 1 && s.length <= MAX_KIND && /^[a-z][a-z0-9-]*$/.test(s);
  const validField = (s) => /^[\x21-\x7e]+$/.test(s);
  const MAX_INT = Number.MAX_SAFE_INTEGER;
  const enc = new TextEncoder();
  const isHex = (s, n) => typeof s === "string" && s.length === n && /^[0-9a-f]*$/.test(s);
  const lowerHex = (s) => /^[0-9a-f]*$/.test(s);
  const validCommit = (s) => isHex(s, 40) || isHex(s, 64);
  const isZeros = (s) => /^0*$/.test(s);
  const toHex = (bytes) => Array.from(bytes, (x) => x.toString(16).padStart(2, "0")).join("");
  const fromHex = (s) => Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
  const bytesOf = (params) => (typeof params === "string" ? fromHex(params) : Uint8Array.from(params));
  /** A number field: decimal, no leading zeros, at most 2^53 − 1; null if not. */
  const int = (s) => (/^(0|[1-9][0-9]{0,15})$/.test(s) && Number(s) <= MAX_INT ? Number(s) : null);
  const validRef = (s) => HiveRecords.validRefName(s);

  /** Whether bytes are UTF-8 as Zig's std.unicode.utf8ValidateSlice has it: no overlong forms, no surrogates, at most U+10FFFF. */
  function validUtf8(b) {
    for (let i = 0; i < b.length;) {
      const x = b[i];
      const n = x < 0x80 ? 1 : x >= 0xc2 && x <= 0xdf ? 2 : x >= 0xe0 && x <= 0xef ? 3 : x >= 0xf0 && x <= 0xf4 ? 4 : 0;
      if (!n || i + n > b.length) return false;
      for (let k = 1; k < n; k++) if ((b[i + k] & 0xc0) !== 0x80) return false;
      if (n === 3 && ((x === 0xe0 && b[i + 1] < 0xa0) || (x === 0xed && b[i + 1] > 0x9f))) return false; // overlong, surrogate
      if (n === 4 && ((x === 0xf0 && b[i + 1] < 0x90) || (x === 0xf4 && b[i + 1] > 0x8f))) return false; // overlong, past U+10FFFF
      i += n;
    }
    return true;
  }

  /** Standard base64 with padding, at most MAX_REASON, of UTF-8, spelled the one way it encodes back to. */
  function validReason(s) {
    if (!s || s.length > MAX_REASON || s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return false;
    try {
      const bin = atob(s);
      return btoa(bin) === s && validUtf8(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
    } catch { return false; }
  }

  /** The unsigned part of a record (seals.zig formatBody). A kind this page doesn't know: its `fields` as they are. */
  function formatBody(e) {
    if (e.kind === "approve") return `approve ${e.ref} ${e.seq} ${e.commit} ${e.withdrawn ? "no" : "yes"}`;
    if (!KNOWN.includes(e.kind)) return `${e.kind} ${e.ref} ${e.seq}${e.fields ? " " + e.fields : ""}`;
    if (e.kind === "seal") return `seal ${e.ref} ${e.seq} ${e.commit} ${e.base || "-"} ${e.config} ${e.evidence || "-"}`;
    return `override ${e.ref} ${e.seq} ${e.commit} ${e.reason || "-"}`;
  }

  /** The fields' rules (seals.zig check); throws if they're broken. */
  function check(e) {
    const bad = () => { throw new Error("malformed seal record"); };
    if (!validRef(e.ref) || !Number.isSafeInteger(e.seq) || e.seq < 1) bad();
    if (!KNOWN.includes(e.kind)) {
      if (!validWord(e.kind) || e.commit || e.base || e.config || e.evidence || e.reason || e.withdrawn) bad();
      if (e.fields && !e.fields.split(" ").every(validField)) bad();
      return;
    }
    if (!validCommit(e.commit) || e.fields) bad();
    if (e.kind !== "approve" && e.withdrawn) bad();
    if (e.kind === "seal") {
      if (isZeros(e.commit) || e.reason) bad();
      if (!e.config || e.config.length !== e.commit.length || !lowerHex(e.config) || isZeros(e.config)) bad();
      if (e.base && (e.base.length !== e.commit.length || !lowerHex(e.base) || isZeros(e.base))) bad();
      if (e.evidence && !isHex(e.evidence, 64)) bad();
    } else if (e.kind === "approve") {
      if (isZeros(e.commit) || e.base || e.config || e.evidence || e.reason) bad();
    } else if (e.kind === "override") {
      if (e.base || e.config || e.evidence) bad();
      if (e.reason && !validReason(e.reason)) bad();
    } else bad();
  }

  /**
   * One line -> { kind, ref, seq, commit, withdrawn, base, config, evidence, reason, fields, other, sig, line, group };
   * throws if it isn't a canonical record. A kind this page doesn't know: `other`, its fields as they are.
   */
  function parseLine(line) {
    const bad = () => { throw new Error("malformed seal record"); };
    if (typeof line !== "string" || line.length < SIG_HEX + 2 || line.length > MAX_LINE || line[line.length - SIG_HEX - 1] !== " ") bad();
    const sig = line.slice(line.length - SIG_HEX);
    if (!isHex(sig, SIG_HEX)) bad();
    const text = line.slice(0, line.length - SIG_HEX - 1);
    const f = text.split(" ");
    const kind = f[0];
    // the common shape: a kind's word, a ref, a seq, then fields of printable ASCII
    if (!validWord(kind) || f.length < 3 || !f.slice(3).every(validField)) bad();
    const seq = int(f[2]);
    if (seq === null) bad();
    const e = { kind, ref: f[1], seq, commit: "", withdrawn: false, base: "", config: "", evidence: "", reason: "", fields: "", other: !KNOWN.includes(kind) };
    if (e.other) e.fields = f.slice(3).join(" ");
    else {
      const want = { approve: 5, seal: 7, override: 5 }[kind];
      if (f.length !== want) bad();
      e.commit = f[3];
    }
    if (kind === "approve") {
      if (f[4] !== "yes" && f[4] !== "no") bad();
      e.withdrawn = f[4] === "no";
    } else if (kind === "seal") {
      e.base = f[4] === "-" ? "" : f[4];
      e.config = f[5];
      e.evidence = f[6] === "-" ? "" : f[6];
      if (f[6] !== "-" && !isHex(f[6], 64)) bad();
    } else if (kind === "override") e.reason = f[4] === "-" ? "" : f[4];
    check(e);
    if (formatBody(e) !== text) bad(); // canonical: no leading zeros, one spelling
    return { ...e, sig, line, group: `${kind} ${e.ref}` };
  }

  /** A state's records; an empty or missing state has none. A line this page can't read is skipped, unless `strict`. */
  function parseState(text, strict = false) {
    if (!text) return [];
    if (!text.startsWith(EMPTY)) throw new Error("not a seal state");
    const out = [];
    for (const l of text.slice(EMPTY.length).split("\n")) {
      if (l === "") continue;
      try { out.push(parseLine(l)); } catch (e) { if (strict) throw e; }
    }
    return out;
  }

  /** Which ranks first: the higher seq, then the smaller line (bytewise; lines are ASCII). */
  const before = (a, b) => (a.seq !== b.seq ? a.seq > b.seq : a.line < b.line);

  /** The contract's merge (seals.zig normalize), without signatures. */
  function normalize(records, cap = MAX_LINES) {
    const ranked = [...records].sort((a, b) => (before(a, b) ? -1 : before(b, a) ? 1 : 0));
    const lines = new Set(), groups = new Map(), approved = new Set(), out = [];
    for (const r of ranked) {
      if (out.length === cap) break;
      if (lines.has(r.line)) continue;
      lines.add(r.line);
      const key = r.kind === "approve" ? `${r.ref} ${r.commit}` : null;
      if (key && approved.has(key)) continue; // a newer line names its commit
      const n = groups.get(r.group) || 0;
      if (n === keepOf(r)) continue;
      groups.set(r.group, n + 1);
      if (key) approved.add(key);
      out.push(r);
    }
    return out.sort((a, b) => (a.line < b.line ? -1 : a.line > b.line ? 1 : 0));
  }

  /** A state with `add` (lines) merged in, as the contract would: for fakes and tests. */
  function merge(text, add) {
    return EMPTY + normalize([...parseState(text, true), ...parseState(EMPTY + add, true)]).map((r) => r.line + "\n").join("");
  }

  /** A keeper's contract for a hive: its params (bytes), from the hive's params (bytes) and the keeper's key (hex). */
  function params(hiveParams, keeper) {
    if (!isHex(keeper, 64)) throw new Error("not a keeper's key");
    const h = bytesOf(hiveParams), out = new Uint8Array(h.length + 32);
    out.set(h, 0);
    out.set(fromHex(keeper), h.length);
    return out;
  }

  /** The params' parts: { hive (bytes), owner (hex), keeper (hex) }, or null. */
  function splitParams(p) {
    const b = bytesOf(p);
    if (b.length < 33 + 32) return null;
    return { hive: b.subarray(0, b.length - 32), owner: toHex(b.subarray(0, 32)), keeper: toHex(b.subarray(b.length - 32)) };
  }

  /** What a key signs for a line of a contract: "hive-v1 <type> <params hex>\n" ‖ the unsigned part. */
  const signedMessage = (type, p, unsigned) => `hive-v1 ${type} ${toHex(bytesOf(p))}\n${unsigned}`;
  const unsignedOf = (line) => line.slice(0, line.length - SIG_HEX - 1);

  /**
   * HV-199: what Zig's verifyStrict (src/shared/ed25519/verify.zig) refuses before its equation, so
   * the page answers as the helper does whatever the browser's Ed25519 accepts: a key or R that isn't
   * a canonical encoding of a point on the curve (y < p; x = 0 with the sign bit set isn't one), S at
   * or past the group's order L, a key or R with x = 0 (the identity and the point of order 2), and a
   * key of small order (4 times it has x = 0). Integer arithmetic mod p (RFC 8032 5.1.3 decoding).
   */
  const strictEd25519 = (() => {
    const P = (1n << 255n) - 19n;
    const L = (1n << 252n) + 27742317777372353535851937790883648493n;
    const D = 37095705934669439343138083508754565189542113879843219016388785533085940283555n;
    const SQRTM1 = 19681161376707505956807079304988542015446066515923890162744021073123829784752n;
    const mod = (x) => { const r = x % P; return r < 0n ? r + P : r; };
    const pow = (b, e) => { let r = 1n; b = mod(b); while (e > 0n) { if (e & 1n) r = mod(r * b); b = mod(b * b); e >>= 1n; } return r; };
    const le = (bytes) => { let x = 0n; for (let i = bytes.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(bytes[i]); return x; };
    /** A point's affine (x, y) from its 32 bytes, or null where Zig's fromBytes (after rejectNonCanonical) refuses it. */
    function decode(bytes) {
      const y = le(bytes) & ((1n << 255n) - 1n);
      if (y >= P) return null;
      const sign = bytes[31] >> 7;
      const yy = mod(y * y), u = mod(yy - 1n), v = mod(D * yy + 1n);
      const v3 = mod(v * v * v);
      let x = mod(u * v3 * pow(u * v3 * v3 * v, (P - 5n) / 8n));
      const vxx = mod(v * x * x);
      if (vxx !== u) { if (vxx !== mod(-u)) return null; x = mod(x * SQRTM1); }
      if (x === 0n && sign) return null;
      if (Number(x & 1n) !== sign) x = mod(-x);
      return { x, y };
    }
    /** Whether 4·p has x = 0 (p's order divides 8): two doublings in extended coordinates (RFC 8032 5.1.4). */
    function lowOrder({ x, y }) {
      let X = x, Y = y, Z = 1n;
      for (let i = 0; i < 2; i++) {
        const A = mod(X * X), B = mod(Y * Y), C = mod(2n * Z * Z), H = mod(A + B), E = mod(H - mod((X + Y) * (X + Y))), G = mod(A - B), F = mod(C + G);
        X = mod(E * F); Y = mod(G * H); Z = mod(F * G);
      }
      return X === 0n;
    }
    const keys = new Map(); // key hex -> whether it passes (a few runners and keepers sign everything)
    return (key, sig) => {
      if (!isHex(key, 64) || !isHex(sig, SIG_HEX)) return false;
      if (!keys.has(key)) { const a = decode(fromHex(key)); keys.set(key, !!a && a.x !== 0n && !lowOrder(a)); }
      if (!keys.get(key)) return false;
      const sb = fromHex(sig);
      if (le(sb.subarray(32)) >= L) return false;
      const r = decode(sb.subarray(0, 32));
      return !!r && r.x !== 0n;
    };
  })();

  /** Whether `key` (hex) signed `message` with `sig` (hex): true, false, or null when this browser can't check Ed25519. */
  async function ed25519(subtle, key, sig, message) {
    if (!strictEd25519(key, sig)) return false; // HV-199: what the helper refuses, whatever this browser would say
    if (!subtle) return null;
    let k;
    try { k = await subtle.importKey("raw", fromHex(key), { name: "Ed25519" }, false, ["verify"]); } catch { return null; }
    try { return await subtle.verify({ name: "Ed25519" }, k, fromHex(sig), enc.encode(message)); } catch { return false; }
  }

  /** Whether a record is signed by the keeper its contract's params name (an override: only in the owner's). */
  async function verify(p, rec, subtle = globalThis.crypto && globalThis.crypto.subtle) {
    const ps = splitParams(p);
    if (!ps) return false;
    if (rec.kind === "override" && ps.owner !== ps.keeper) return false;
    return ed25519(subtle, ps.keeper, rec.sig, signedMessage(KIND, p, unsignedOf(rec.line)));
  }

  /**
   * The approvals standing in one keeper's records (seals.zig standing): per (ref, commit) the line
   * ranked first, when it says yes; lines with a seq above `maxSeq` (a reader's clock, plus a day) left out.
   */
  function standing(records, maxSeq = MAX_INT) {
    const top = new Map();
    for (const r of records) {
      if (r.kind !== "approve" || r.seq > maxSeq) continue;
      const key = `${r.ref} ${r.commit}`, had = top.get(key);
      if (!had || before(r, had)) top.set(key, r);
    }
    return [...top.values()].filter((r) => !r.withdrawn).sort((a, b) => (a.line < b.line ? -1 : 1));
  }

  /** Whether `commit`'s approval for `ref` stands in one keeper's records. */
  const approves = (records, ref, commit) => standing(records).some((r) => r.ref === ref && r.commit === commit);

  // ---- the evidence (sealcheck.zig) ----

  const evidence = (() => {
    const HEAD = "hive-v1 evidence";
    const MAX_BYTES = 256 * 1024, MAX_ITEMS = 1024;
    const MAX_STATE = MAX_BYTES + 64 * 1024; // the longest chunk state that can hold evidence (sealcheck.zig max_state)
    const KINDS = ["run", "approve", "profile"];
    const stepLine = (s) => `step ${s.ref} ${s.commit} ${s.base || "-"} ${s.config}`;

    /** Every character printable ASCII or "\n" (a byte past ASCII decodes to a character past it). */
    const isText = (text) => /^[\x20-\x7e\n]*$/.test(text);

    /** The text: the step, then the items ({ kind, key (hex), line }) sorted, each once. Throws when it's too big. */
    function write(step, items) {
      const lines = [...new Set(items.map((it) => `${it.kind} ${it.key} ${it.line}`))].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
      const text = `${HEAD}\n${stepLine(step)}\n` + lines.map((l) => l + "\n").join("");
      if (lines.length > MAX_ITEMS || enc.encode(text).length > MAX_BYTES || !isText(text)) throw new Error("the evidence is too big");
      return text;
    }

    /**
     * The evidence inside the chunk state (bytes) a seal names by `id` (hex): { text } or { why }.
     * The state's BLAKE3 must be the id, and it must be a chunk (HiveChunks.chunkBytes).
     */
    function inChunk(id, state) {
      if (state.length > MAX_STATE) return { why: "its evidence is too big" }; // HV-199: not hashed or unpacked
      if (toHex(FreenetClient.util.blake3(state)) !== id) return { why: "its evidence isn't the chunk it names" };
      let bytes;
      try { bytes = HiveChunks.chunkBytes(state); } catch { return { why: "its evidence isn't a chunk" }; }
      if (bytes.length > MAX_BYTES) return { why: "its evidence is too big" };
      return { text: new TextDecoder().decode(bytes) };
    }

    /** A text -> { step, runs: [{ runner, rec }], approvals: [{ keeper, rec }], profiles: [{ key, line, version, about }], skipped }; throws if it isn't evidence. Signatures aren't checked here. */
    function parse(text) {
      const bad = () => { throw new Error("not a seal's evidence"); };
      if (typeof text !== "string" || !text || enc.encode(text).length > MAX_BYTES || !text.endsWith("\n") || !isText(text)) bad();
      const lines = text.slice(0, -1).split("\n");
      if (lines[0] !== HEAD || lines.length < 2) bad();
      const sf = lines[1].split(" ");
      if (sf.length !== 5 || sf[0] !== "step") bad();
      const step = { ref: sf[1], commit: sf[2], base: sf[3] === "-" ? "" : sf[3], config: sf[4] };
      try { check({ kind: "seal", ref: step.ref, seq: 1, commit: step.commit, base: step.base, config: step.config }); } catch { bad(); }
      if (stepLine(step) !== lines[1]) bad();
      const out = { step, runs: [], approvals: [], profiles: [], skipped: 0 };
      const items = lines.slice(2);
      if (items.length > MAX_ITEMS) bad();
      for (let i = 0; i < items.length; i++) {
        const line = items[i];
        if (i > 0 && !(items[i - 1] < line)) bad(); // sorted, each once
        const sp = line.indexOf(" ");
        if (sp < 0 || !/^[a-z][a-z0-9-]*$/.test(line.slice(0, sp))) bad();
        const kind = line.slice(0, sp);
        if (!KINDS.includes(kind)) { out.skipped++; continue; }
        const rest = line.slice(sp + 1);
        if (rest.length < 66 || rest[64] !== " " || !isHex(rest.slice(0, 64), 64)) bad();
        const key = rest.slice(0, 64), l = rest.slice(65);
        try {
          if (kind === "run") out.runs.push({ runner: key, rec: HiveCI.runs.parseLine(l) });
          else if (kind === "approve") {
            const rec = parseLine(l);
            if (rec.kind !== "approve" || rec.withdrawn) bad();
            out.approvals.push({ keeper: key, rec });
          } else out.profiles.push({ key, ...parseProfile(l) });
        } catch { bad(); }
      }
      return out;
    }

    return { HEAD, MAX_BYTES, MAX_ITEMS, MAX_STATE, write, parse, inChunk, isText };
  })();

  /** A profile line (profile.zig parseLine) -> { version, about, line, sig }; throws if it isn't one. */
  function parseProfile(line) {
    const f = line.split(" ");
    if (f.length !== 4 || f[0] !== "profile" || !isHex(f[3], SIG_HEX)) throw new Error("malformed profile");
    const version = int(f[1]);
    const about = f[2] === "-" ? "" : f[2];
    if (!version || about.length > 2048 || (about && (about.length % 4 !== 0 || !/^[A-Za-z0-9+/=]*$/.test(about)))) throw new Error("malformed profile");
    if (about) atob(about); // base64 that decodes, as profile.zig checks
    if (`profile ${version} ${about || "-"} ${f[3]}` !== line) throw new Error("malformed profile");
    return { version, about, line, sig: f[3] };
  }

  /**
   * Whether a JSON text's \u escapes are whole characters (no lone surrogate), as Zig's std.json
   * requires of every string, the ones JSON.parse would drop (a key given twice) too.
   */
  function wholeEscapes(text) {
    const hex = (i) => (/^[0-9a-fA-F]{4}$/.test(text.slice(i, i + 4)) ? parseInt(text.slice(i, i + 4), 16) : -1);
    for (let i = 0; i < text.length; i++) {
      if (text[i] !== "\\") continue;
      i++;
      if (text[i] !== "u") continue;
      const c = hex(i + 1);
      i += 4;
      if (c >= 0xdc00 && c <= 0xdfff) return false;
      if (c >= 0xd800 && c <= 0xdbff) {
        const lo = text[i + 1] === "\\" && text[i + 2] === "u" ? hex(i + 3) : -1;
        if (!(lo >= 0xdc00 && lo <= 0xdfff)) return false;
        i += 6;
      }
    }
    return true;
  }

  /**
   * A profile's about as an object, or null. Read as sealcheck.zig aboutOf reads it (HV-199): bytes that
   * aren't UTF-8 (a byte-order mark too) or an escape that isn't a whole character make it none; a key
   * given twice takes the last (JSON.parse's way, and Zig's `use_last`).
   */
  function aboutOf(p) {
    if (!p || !p.about) return null;
    try {
      const bytes = Uint8Array.from(atob(p.about), (c) => c.charCodeAt(0));
      if (!validUtf8(bytes) || (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf)) return null;
      const text = new TextDecoder().decode(bytes);
      if (!wholeEscapes(text)) return null;
      const o = JSON.parse(text);
      return o && typeof o === "object" && !Array.isArray(o) ? o : null;
    } catch { return null; }
  }

  /** The runner's owner (hex) when both profiles say so (profile.js ownerOfRunner): its card names them, their profile lists it among its first eight. */
  function ownerOf(profiles, runner) {
    const card = aboutOf(profiles.get(runner));
    const owner = card && card.runner && typeof card.runner === "object" && !Array.isArray(card.runner) ? card.runner.owner : null;
    if (!isHex(owner, 64)) return null;
    const theirs = aboutOf(profiles.get(owner));
    if (!theirs || !Array.isArray(theirs.runners)) return null;
    const seen = [];
    for (const x of theirs.runners) {
      if (seen.length === 8) break;
      if (!isHex(x, 64) || seen.includes(x)) continue;
      seen.push(x);
      if (x === runner) return owner;
    }
    return null;
  }

  /**
   * Whether a seal holds (sealcheck.zig check). Input: { hive (params, bytes or hex), keeper (hex), seal (its line),
   * chunk (the evidence chunk's state, bytes, as the node gave it, when the seal names one), policy (HivePolicy.parse of `.hive/policy` at the seal's
   * config), ciJobs, listed (runner keys, hex: `.hive/ci` at the config), paths, rewrite (the step's change),
   * maintainers (hex: whose approvals count), live (optional, HV-199: { runs: [{ runner, rec }] the listed runners'
   * lines as the network has them now, approvals: [{ keeper, rec }] the maintainers' approve lines now }: they only
   * take away) }. Returns { ok: true|false|null (null: this browser can't check Ed25519), why, verdict, seal }.
   */
  async function checkSeal(input, subtle = globalThis.crypto && globalThis.crypto.subtle) {
    const bad = (why, seal = null, ok = false) => ({ ok, why, verdict: null, seal });
    let rec;
    try { rec = parseLine(input.seal); } catch { return bad("not a seal's line"); }
    if (rec.kind !== "seal") return bad("not a seal's line");
    const hive = bytesOf(input.hive);
    const p = params(hive, input.keeper);
    const sealOk = await verify(p, rec, subtle);
    if (sealOk === null) return bad("this browser can't check Ed25519 signatures", rec, null);
    if (!sealOk) return bad("its signature doesn't check", rec);
    const listed = input.listed || [], maintainers = input.maintainers || [];
    // one Ed25519 answer: false wins, then null
    const signed = async (type, keyedParams, key, line) => ed25519(subtle, key, line.slice(line.length - SIG_HEX), signedMessage(type, keyedParams, unsignedOf(line)));
    const keyed = (key) => { const out = new Uint8Array(hive.length + 32); out.set(hive, 0); out.set(fromHex(key), hive.length); return out; };
    const ranks = (a, b) => (a.seq !== b.seq ? a.seq > b.seq : a.line < b.line); // runs and seal lines rank alike
    // what the evidence counts: per run (runner, job, platform) the newest line; the approvals
    const newest = new Map(), approvals = [], profiles = new Map();
    if (!rec.evidence) {
      if (input.chunk != null) return bad("it names no evidence, but some was given", rec);
    } else {
      if (input.chunk == null) return bad("its evidence wasn't given", rec);
      const got = evidence.inChunk(rec.evidence, input.chunk);
      if (got.why) return bad(got.why, rec);
      let e;
      try { e = evidence.parse(got.text); } catch { return bad("its evidence isn't evidence", rec); }
      if (e.step.ref !== rec.ref || e.step.commit !== rec.commit || e.step.base !== rec.base || e.step.config !== rec.config) return bad("its evidence is another step's", rec);
      for (const x of e.profiles) {
        const ok = await signed("profile", fromHex(x.key), x.key, x.line);
        if (ok === null) return bad("this browser can't check Ed25519 signatures", rec, null);
        if (!ok) return bad("a profile in its evidence isn't signed by its key", rec);
        if (profiles.has(x.key)) return bad("its evidence has two profiles of one key", rec);
        profiles.set(x.key, x);
      }
      for (const x of e.runs) {
        const ok = await signed("ci", keyed(x.runner), x.runner, x.rec.line);
        if (ok === null) return bad("this browser can't check Ed25519 signatures", rec, null);
        if (!ok) return bad("a run in its evidence isn't signed by its runner", rec);
        if (x.rec.commit !== rec.commit) return bad("a run in its evidence is of another commit", rec);
        if (!listed.includes(x.runner)) continue; // a runner `.hive/ci` doesn't list counts for nothing
        const id = `${x.runner} ${x.rec.run}`, had = newest.get(id);
        if (!had || ranks(x.rec, had.rec)) newest.set(id, x);
      }
      for (const x of e.approvals) {
        const ok = await signed(KIND, keyed(x.keeper), x.keeper, x.rec.line);
        if (ok === null) return bad("this browser can't check Ed25519 signatures", rec, null);
        if (!ok) return bad("an approval in its evidence isn't signed by its keeper", rec);
        if (x.rec.ref !== rec.ref || x.rec.commit !== rec.commit) return bad("an approval in its evidence is of another commit or branch", rec);
        if (maintainers.includes(x.keeper)) approvals.push(x);
      }
    }
    /** The verdict's evidence from what's counted (sealcheck.zig fill). */
    const evidenceOf = (counted, endorsed) => {
      const ev = { ciJobs: input.ciJobs || [], runners: [], runs: [], maintainers: [...maintainers], endorsers: endorsed.map((x) => x.keeper), override: false };
      for (const x of counted) {
        ev.runs.push({ runner: x.runner, job: x.rec.job, platform: x.rec.platform, status: x.rec.status });
        if (!ev.runners.some((r) => r.key === x.runner)) ev.runners.push({ key: x.runner, owner: ownerOf(profiles, x.runner) });
      }
      return ev;
    };
    const v = HivePolicy.verdict(input.policy, input.paths || [], !!input.rewrite, evidenceOf([...newest.values()], approvals));
    if (!v.met) return { ok: false, why: "its evidence doesn't meet the policy", verdict: v, seal: rec };
    const live = input.live || {}, liveRuns = live.runs || [], liveApprovals = live.approvals || [];
    if (!liveRuns.length && !liveApprovals.length) return { ok: true, why: "", verdict: v, seal: rec };
    // HV-199: what's live can only take away: a newer final result of a run, a copied approval withdrawn since
    const now = new Map(newest);
    for (const x of liveRuns) {
      if (x.rec.status !== "passed" && x.rec.status !== "failed") continue; // a re-run under way takes nothing away
      if (x.rec.commit !== rec.commit || !listed.includes(x.runner)) continue;
      const id = `${x.runner} ${x.rec.run}`, had = now.get(id);
      if (!had || ranks(x.rec, had.rec)) now.set(id, x);
    }
    const standing = approvals.filter((x) => {
      let top = x.rec;
      for (const l of liveApprovals) if (l.keeper === x.keeper && l.rec.kind === "approve" && l.rec.ref === rec.ref && l.rec.commit === rec.commit && ranks(l.rec, top)) top = l.rec;
      return !top.withdrawn;
    });
    const vNow = HivePolicy.verdict(input.policy, input.paths || [], !!input.rewrite, evidenceOf([...now.values()], standing));
    if (!vNow.met) return { ok: false, why: "newer results or a withdrawn approval don't meet the policy", verdict: vNow, seal: rec };
    return { ok: true, why: "", verdict: vNow, seal: rec };
  }

  return {
    KIND, HEADER, EMPTY, MAX_LINES, MAX_LINE, KEEP_SEALS, KEEP_OVERRIDES, KEEP_APPROVALS, KEEP_OTHER, MAX_REASON,
    formatBody, parseLine, parseState, normalize, merge, params, splitParams, signedMessage, verify, standing, approves, evidence, check: checkSeal, strictEd25519, aboutOf,
  };
})();
