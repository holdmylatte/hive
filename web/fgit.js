// freenet-git repositories (github.com/freenet/freenet-git), read-only:
// their URLs, contract ids and repo state. Hive shows them next to hives
// (HV-27); people push to them with freenet-git's own `git push`.
//
// Read from freenet-git's source at 668d069 (workspace 0.1.27). A repo is a
// repo contract (refs, signed fields, a list of packs) and one pack contract
// per pack (the raw packfile, not thin, no index). Everything is signed by the
// owner and checked by their contract, so the page doesn't check signatures.
// A pack over 1 MiB is pushed in chunks (HV-74): a pack contract per chunk and
// one for the manifest listing them (crates/types/src/chunked.rs).
//
// Defines one global, HiveFgit.
"use strict";

const HiveFgit = (() => {
  /**
   * Code hashes (BLAKE3 of the deployed Wasm, hex), current first, then
   * earlier ones newest first: crates/freenet-git/contracts/wasm-hashes.txt
   * and legacy_contracts.toml. A new repo contract moves every repo.
   */
  const CODE = {
    repo: ["a397cc99e79f99e2d320a24b0d4db5f6ab36d1f35e8454c87bf996e249ad9c13"],
    pack: ["4140e677d7715f74805d958a47c52ec13b174dcda77ccfb6fa30204f257a0a87"],
  };

  // the first 4 to 32 base58 characters of the owner's key (types::limits)
  const PREFIX = "[1-9A-HJ-NP-Za-km-z]{4,32}";

  const validPrefix = (s) => typeof s === "string" && new RegExp(`^${PREFIX}$`).test(s);

  /**
   * A label the page will show and put into a clone command (HV-46).
   * freenet-git takes any text after the slash (url.rs `parse`) and never
   * sends it to the network: it's only `git clone`'s default directory. The
   * page keeps to letters, digits, `.`, `_` and `-`, starting with a letter or
   * digit (so not `.`, `..` or an option), at most 64: nothing a shell reads.
   */
  const validLabel = (s) => typeof s === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(s);

  /**
   * `freenet:<prefix>/<label>` or `freenet::<prefix>/<label>` (as given to
   * git) → { prefix, label }, or null. The label is cosmetic: it isn't part of
   * the address, so one the page won't use (validLabel) comes back as "".
   */
  function parseUrl(text) {
    const m = new RegExp(`^\\s*freenet::?(${PREFIX})(?:/([^\\s/?#]{1,256}))?/?\\s*$`).exec(text);
    return m ? { prefix: m[1], label: validLabel(m[2]) ? m[2] : "" } : null;
  }

  const enc = new TextEncoder();
  const util = () => FreenetClient.util;

  function u64le(n) {
    const b = new Uint8Array(8);
    new DataView(b.buffer).setBigUint64(0, BigInt(n), true);
    return b;
  }

  /** The repo contract's parameters: bincode `RepoParams { prefix }`. */
  function repoParams(prefix) {
    const p = enc.encode(prefix);
    return util().concatBytes(u64le(p.length), p);
  }

  /** A contract id: BLAKE3(code hash ‖ parameters), as freenet-git's ids.rs. */
  function contractId(codeHashHex, params) {
    const u = util();
    return u.blake3(u.concatBytes(u.hexToBytes(codeHashHex), params));
  }

  const repoId = (prefix, codeHashHex = CODE.repo[0]) => contractId(codeHashHex, repoParams(prefix));
  const packId = (packHash, codeHashHex = CODE.pack[0]) => contractId(codeHashHex, packHash);

  // ---- bincode 1.x (little-endian, u64 lengths, u8 Option tags, u32 enum tags) ----

  class Reader {
    constructor(b, what = "the repo state") { this.b = b; this.what = what; this.dv = new DataView(b.buffer, b.byteOffset, b.byteLength); this.pos = 0; }
    need(n) { if (this.pos + n > this.b.length) throw new Error(`${this.what} is cut short`); }
    raw(n) { this.need(n); const v = this.b.slice(this.pos, this.pos + n); this.pos += n; return v; }
    u8() { this.need(1); return this.b[this.pos++]; }
    u32() { this.need(4); const v = this.dv.getUint32(this.pos, true); this.pos += 4; return v; }
    u64() {
      this.need(8);
      const v = this.dv.getBigUint64(this.pos, true);
      this.pos += 8;
      if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`a number in ${this.what} is too large`);
      return Number(v);
    }
    len() { const n = this.u64(); if (n > this.b.length - this.pos) throw new Error(`${this.what} is cut short`); return n; }
    bytes() { return this.raw(this.len()); }
    str() { return new TextDecoder().decode(this.bytes()); }
    option(read) {
      const tag = this.u8();
      if (tag > 1) throw new Error("bad option tag in the repo state");
      return tag ? read() : null;
    }
    vec(read) { const n = this.len(); const out = []; for (let i = 0; i < n; i++) out.push(read()); return out; }
    sig() { const s = this.bytes(); if (s.length !== 64) throw new Error("a signature in the repo state isn't 64 bytes"); return s; }
    signed(read) { return { value: read(), seq: this.u64(), sig: this.sig() }; }
  }

  const hex = (b) => util().bytesToHex(b);

  /**
   * The repo contract's state (`RepoState`, crates/types/src/lib.rs) as
   * { owner, name, description, defaultBranch, forcePushAllowed, refs,
   * bundles, extensions, mirrorMode }; hashes and keys in hex. Empty bytes
   * are the empty state, as for their contract.
   */
  function decodeState(bytes) {
    const r = new Reader(bytes);
    const empty = bytes.length === 0;
    const owner = empty ? "0".repeat(64) : hex(r.raw(32));
    const field = (read) => (empty ? null : r.option(() => r.signed(read)));
    const name = field(() => r.str());
    const description = field(() => r.str());
    const defaultBranch = field(() => r.str());
    const forcePushAllowed = field(() => r.vec(() => r.str()));
    const acl = field(() => ({
      epoch: r.u64(),
      grants: r.vec(() => ({ key: hex(r.raw(32)), grantedAt: r.u64(), revokedAt: r.option(() => r.u64()) })),
    }));
    const upgrade = field(() => r.option(() => hex(r.raw(32))));
    const refs = empty ? [] : r.vec(() => ({
      name: r.str(), target: hex(r.raw(20)), seq: r.u64(), updater: hex(r.raw(32)), epoch: r.u64(), sig: r.sig(),
    }));
    const bundles = empty ? [] : r.vec(() => {
      const id = hex(r.raw(32));
      const kind = r.u32();
      let bundle;
      if (kind === 0) bundle = { kind: "single", packHash: hex(r.raw(32)), size: r.u64() };
      else if (kind === 1) bundle = { kind: "chunked", manifestHash: hex(r.raw(32)), size: r.u64(), chunks: r.u32() };
      else throw new Error(`a pack of a kind this page doesn't know (${kind})`);
      return { id, ...bundle, addedBy: hex(r.raw(32)), epoch: r.u64(), sig: r.sig() };
    });
    const extensions = new Map(empty ? [] : r.vec(() => [r.str(), { value: r.bytes(), seq: r.u64(), sig: r.sig() }]));
    if (r.pos !== bytes.length) throw new Error("the repo state has bytes after its end");
    // `bundle-tip:<bundle id hex>` = the 20-byte commit a push brought
    for (const b of bundles) {
      const tip = extensions.get(`bundle-tip:${b.id}`);
      b.tip = tip && tip.value.length === 20 ? hex(tip.value) : null;
    }
    const mode = extensions.get("mirror-mode");
    return {
      owner,
      name: name && name.value, description: description && description.value,
      defaultBranch: defaultBranch && defaultBranch.value,
      forcePushAllowed: forcePushAllowed ? forcePushAllowed.value : [],
      acl: acl && acl.value, upgrade: upgrade && upgrade.value,
      refs, bundles, extensions,
      mirrorMode: mode ? new TextDecoder().decode(mode.value) : null,
    };
  }

  // ---- chunked packs (HV-74, crates/types/src/chunked.rs) ---------------------------

  /**
   * The largest chunked pack the page reads: a Hive push's own limit
   * (src/contracts/comb.zig max_bundle, 20 MiB; web/model.js MAX_COMB), so it holds no
   * more than it already does for a hive's push. freenet-git splits at 1 MiB,
   * so that's 20 chunks; MAX_CHUNKS bounds the gets a smaller chunk size
   * could ask for.
   */
  const MAX_CHUNKED = 20 * 1024 * 1024;
  const MAX_CHUNKS = 1024;

  /**
   * A chunked pack's manifest, `ChunkedPackManifestV1` in bincode 1.x:
   * version u8 (1), chunk_size u32, total_size u64, chunk_count u32, then the
   * chunk hashes as a u64 count of u64-length-prefixed 32-byte strings
   * (serde_bytes) → { chunkSize, totalSize, chunkCount, chunkHashes (hex) }.
   * Checked as their `validate`: counts agree and aren't 0, and the last chunk
   * is in (0, chunk_size]. Anything else, or more than the page reads, throws.
   */
  function decodeManifest(bytes) {
    const r = new Reader(bytes, "the pack's chunk list");
    const version = r.u8();
    if (version !== 1) throw new Error(`the pack's chunk list is version ${version}, which this page doesn't know`);
    const chunkSize = r.u32(), totalSize = r.u64(), chunkCount = r.u32();
    const n = r.u64();
    if (chunkCount === 0 || n !== chunkCount) throw new Error("the pack's chunk list doesn't agree with itself");
    if (chunkCount > MAX_CHUNKS) throw new Error(`the pack is in ${chunkCount} chunks; this page reads at most ${MAX_CHUNKS}`);
    const chunkHashes = [];
    for (let i = 0; i < n; i++) {
      if (r.len() !== 32) throw new Error("a chunk's hash in the pack's chunk list isn't 32 bytes");
      chunkHashes.push(hex(r.raw(32)));
    }
    if (r.pos !== bytes.length) throw new Error("the pack's chunk list has bytes after its end");
    const size = BigInt(chunkSize), total = BigInt(totalSize), count = BigInt(chunkCount);
    if (chunkSize === 0 || totalSize === 0 || total > size * count || total <= size * (count - 1n))
      throw new Error("the pack's chunk sizes don't add up");
    return { chunkSize, totalSize, chunkCount, chunkHashes };
  }

  /** Bytes in chunk `i`: every chunk but the last is `chunkSize`. */
  const chunkLen = (m, i) => (i < m.chunkCount - 1 ? m.chunkSize : m.totalSize - m.chunkSize * (m.chunkCount - 1));

  /**
   * A chunked bundle's pack: its manifest, then its chunks, each checked
   * against the manifest's hash and length, put together in order.
   * `get(hashHex)` → a pack contract's bytes or null; `progress(done, of)`.
   * Throws with what went wrong, after the size check, before any chunk.
   * Chunks come `parallel` at a time (each its own contract: HV-70 shares
   * gets of one contract, never of different ones).
   */
  async function readChunked(bundle, get, { parallel = 4, progress = () => {} } = {}) {
    if (bundle.size > MAX_CHUNKED) throw new Error(`it's ${(bundle.size / 1048576).toFixed(1)} MiB, over the ${MAX_CHUNKED >> 20} MiB this page reads in one push`);
    if (bundle.chunks > MAX_CHUNKS) throw new Error(`it's in ${bundle.chunks} chunks; this page reads at most ${MAX_CHUNKS}`);
    const raw = await get(bundle.manifestHash);
    if (raw === null) throw new Error("its chunk list isn't on the network");
    if (hex(util().blake3(raw)) !== bundle.manifestHash) throw new Error("its chunk list doesn't match its hash");
    const m = decodeManifest(raw);
    if (m.totalSize !== bundle.size || m.chunkCount !== bundle.chunks) throw new Error("its chunk list doesn't agree with the repository");
    const out = new Uint8Array(m.totalSize);
    let next = 0, done = 0, failed = null;
    const worker = async () => {
      while (!failed && next < m.chunkCount) {
        const i = next++;
        const at = `chunk ${i + 1} of ${m.chunkCount}`;
        let chunk;
        try { chunk = await get(m.chunkHashes[i]); } catch (e) { failed ??= new Error(`${at}: ${e.message}`); return; }
        if (failed) return;
        if (chunk === null) { failed = new Error(`${at} isn't on the network`); return; }
        if (chunk.length !== chunkLen(m, i) || hex(util().blake3(chunk)) !== m.chunkHashes[i]) { failed = new Error(`${at} doesn't match its hash`); return; }
        out.set(chunk, i * m.chunkSize);
        progress(++done, m.chunkCount);
      }
    };
    await Promise.all(Array.from({ length: Math.min(parallel, m.chunkCount) }, worker));
    if (failed) throw failed;
    return out;
  }

  /**
   * The `git clone` command for a repo (needs freenet-git's helper). The URL
   * is single-quoted (sh, Git Bash and PowerShell alike) on top of the checks:
   * base58 and validLabel have no quote, so nothing ends the quotes (HV-46).
   */
  function cloneCommand(prefix, label) {
    if (!validPrefix(prefix)) throw new Error("that isn't a freenet-git address");
    return `git clone 'freenet::${prefix}${validLabel(label) ? "/" + label : ""}'`;
  }

  return { CODE, parseUrl, validPrefix, validLabel, repoParams, repoId, packId, decodeState, decodeManifest, readChunked, cloneCommand, PREFIX, MAX_CHUNKED, MAX_CHUNKS };
})();
