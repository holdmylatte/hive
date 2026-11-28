// Hive git: bundles, packfiles, objects, combs and diffs, in plain JS with
// no dependencies. Defines one global, HiveGit.
//
// Formats: https://git-scm.com/docs/gitformat-bundle and gitformat-pack.
// The comb layout matches src/contracts/comb.zig (tar + stored xz adapted from Pixie).
"use strict";

const HiveGit = (() => {
  const utf8 = new TextEncoder();
  const text = (bytes) => new TextDecoder().decode(bytes);
  const latin1 = (bytes) => { let s = ""; for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000)); return s; };
  const hex = (bytes) => { let s = ""; for (const b of bytes) s += b.toString(16).padStart(2, "0"); return s; };
  const concat = (parts) => {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.length; }
    return out;
  };

  class Bytes {
    constructor() { this.parts = []; this.length = 0; }
    raw(b) { this.parts.push(b); this.length += b.length; return this; }
    byte(v) { return this.raw(Uint8Array.of(v)); }
    u32(v) { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); return this.raw(b); }
    varint(v) {
      while (v >= 0x80) { this.byte((v % 0x80) | 0x80); v = Math.floor(v / 0x80); }
      return this.byte(v);
    }
    finish() { return concat(this.parts); }
  }

  // ---- hashes (synchronous: also used where crypto.subtle may be missing) --

  const CRC_TABLE = (() => {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      t[n] = c >>> 0;
    }
    return t;
  })();

  function crc32(bytes) {
    let c = 0xffffffff;
    for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  }

  /** Message padded to 64-byte blocks with its bit length (big-endian), as SHA-1 and SHA-256 do. */
  function mdPad(msg) {
    const len = msg.length;
    const total = Math.ceil((len + 9) / 64) * 64;
    const out = new Uint8Array(total);
    out.set(msg);
    out[len] = 0x80;
    const dv = new DataView(out.buffer);
    dv.setUint32(total - 8, Math.floor(len / 0x20000000));
    dv.setUint32(total - 4, (len * 8) >>> 0);
    return dv;
  }

  function sha1(msg) {
    const dv = mdPad(msg);
    let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476, h4 = 0xc3d2e1f0;
    const w = new Int32Array(80);
    for (let off = 0; off < dv.byteLength; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getInt32(off + i * 4);
      for (let i = 16; i < 80; i++) { const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = (x << 1) | (x >>> 31); }
      let a = h0, b = h1, c = h2, d = h3, e = h4;
      for (let i = 0; i < 80; i++) {
        const f = i < 20 ? ((b & c) | (~b & d)) + 0x5a827999
          : i < 40 ? (b ^ c ^ d) + 0x6ed9eba1
          : i < 60 ? ((b & c) | (b & d) | (c & d)) + 0x8f1bbcdc
          : (b ^ c ^ d) + 0xca62c1d6;
        const t = (((a << 5) | (a >>> 27)) + f + e + w[i]) | 0;
        e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
    }
    return [h0, h1, h2, h3, h4].map((x) => (x >>> 0).toString(16).padStart(8, "0")).join("");
  }

  const K256 = Uint32Array.from([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  function sha256(msg) {
    const dv = mdPad(msg);
    const h = Uint32Array.from([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const w = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let off = 0; off < dv.byteLength; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
        const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let i = 0; i < 64; i++) {
        const t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) | 0;
        const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        hh = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    return Array.from(h, (x) => x.toString(16).padStart(8, "0")).join("");
  }

  const hashers = { sha1, sha256 };
  const hexLen = { sha1: 40, sha256: 64 };
  const LOG_PARENTS = 128; // parents the log reads per commit (HV-50): the largest real octopus merges have ~66

  // ---- inflate (RFC 1950/1951), after zlib's puff.c -------------------------
  // DecompressionStream can't say where a stream ends, and pack objects are
  // packed back to back with no lengths, so we need our own.

  const LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
  const LEN_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
  const DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
  const DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
  const CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

  function huffman(lengths) {
    const count = new Uint16Array(16), offs = new Uint16Array(16), symbol = new Uint16Array(lengths.length);
    for (const l of lengths) count[l]++;
    count[0] = 0;
    for (let i = 1; i < 16; i++) offs[i] = offs[i - 1] + count[i - 1];
    lengths.forEach((l, s) => { if (l) symbol[offs[l]++] = s; });
    return { count, symbol };
  }

  const FIXED = (() => {
    const lit = new Array(288).fill(8, 0, 144).fill(9, 144, 256).fill(7, 256, 280).fill(8, 280, 288);
    return { lit: huffman(lit), dist: huffman(new Array(30).fill(5)) };
  })();

  /** Inflates the zlib stream at `src[pos]`; returns { data, end }. `size` is the expected output length. */
  function inflateZlib(src, pos, size) {
    const cmf = src[pos], flg = src[pos + 1];
    if ((cmf & 0x0f) !== 8 || ((cmf << 8) | flg) % 31 !== 0 || flg & 0x20) throw new Error("not a zlib stream");
    const { data, end } = inflateRaw(src, pos + 2, size);
    return { data, end: end + 4 }; // adler32: git checks object hashes instead
  }

  function inflateRaw(src, pos, size) {
    const out = new Uint8Array(size);
    let o = 0, bitbuf = 0, bitcnt = 0;
    const need = (n) => {
      while (bitcnt < n) {
        if (pos >= src.length) throw new Error("inflate: input ended");
        bitbuf |= src[pos++] << bitcnt;
        bitcnt += 8;
      }
    };
    const bits = (n) => { need(n); const v = bitbuf & ((1 << n) - 1); bitbuf >>>= n; bitcnt -= n; return v; };
    const decode = (h) => {
      let code = 0, first = 0, index = 0;
      for (let len = 1; len < 16; len++) {
        code |= bits(1);
        const count = h.count[len];
        if (code - count < first) return h.symbol[index + (code - first)];
        index += count; first += count; first <<= 1; code <<= 1;
      }
      throw new Error("inflate: bad code");
    };
    const put = (b) => { if (o >= size) throw new Error("inflate: more data than expected"); out[o++] = b; };

    let last;
    do {
      last = bits(1);
      const type = bits(2);
      if (type === 0) {
        bitbuf = 0; bitcnt = 0; // to a byte boundary
        if (pos + 4 > src.length) throw new Error("inflate: input ended");
        const len = src[pos] | (src[pos + 1] << 8), nlen = src[pos + 2] | (src[pos + 3] << 8);
        if (len !== (~nlen & 0xffff)) throw new Error("inflate: bad stored block");
        pos += 4;
        if (pos + len > src.length || o + len > size) throw new Error("inflate: bad stored length");
        out.set(src.subarray(pos, pos + len), o);
        o += len; pos += len;
      } else if (type === 1 || type === 2) {
        let lit = FIXED.lit, dist = FIXED.dist;
        if (type === 2) {
          const nlen = bits(5) + 257, ndist = bits(5) + 1, ncode = bits(4) + 4;
          const cl = new Array(19).fill(0);
          for (let i = 0; i < ncode; i++) cl[CL_ORDER[i]] = bits(3);
          const clh = huffman(cl);
          const lengths = [];
          while (lengths.length < nlen + ndist) {
            const sym = decode(clh);
            if (sym < 16) lengths.push(sym);
            else {
              let rep, val = 0;
              if (sym === 16) {
                if (!lengths.length) throw new Error("inflate: repeat with no length");
                val = lengths[lengths.length - 1]; rep = 3 + bits(2);
              } else rep = sym === 17 ? 3 + bits(3) : 11 + bits(7);
              if (lengths.length + rep > nlen + ndist) throw new Error("inflate: too many lengths");
              for (let i = 0; i < rep; i++) lengths.push(val);
            }
          }
          lit = huffman(lengths.slice(0, nlen));
          dist = huffman(lengths.slice(nlen));
        }
        for (;;) {
          let sym = decode(lit);
          if (sym < 256) put(sym);
          else if (sym === 256) break;
          else {
            sym -= 257;
            if (sym >= 29) throw new Error("inflate: bad length");
            const len = LEN_BASE[sym] + bits(LEN_EXTRA[sym]);
            const ds = decode(dist);
            if (ds >= 30) throw new Error("inflate: bad distance");
            const d = DIST_BASE[ds] + bits(DIST_EXTRA[ds]);
            if (d > o) throw new Error("inflate: distance too far back");
            for (let i = 0; i < len; i++) put(out[o - d]);
          }
        }
      } else throw new Error("inflate: bad block type");
    } while (!last);
    if (o !== size) throw new Error("inflate: size mismatch");
    // unused bits belong to the last byte read
    return { data: out, end: pos };
  }

  /** zlib with stored (uncompressed) blocks only: for packs we write ourselves. */
  function deflateStored(data) {
    const w = new Bytes();
    w.raw(Uint8Array.of(0x78, 0x01));
    let off = 0;
    do {
      const n = Math.min(0xffff, data.length - off);
      const last = off + n >= data.length ? 1 : 0;
      w.raw(Uint8Array.of(last, n & 0xff, n >> 8, ~n & 0xff, (~n >> 8) & 0xff)).raw(data.subarray(off, off + n));
      off += n;
    } while (off < data.length);
    let a = 1, b = 0;
    for (const x of data) { a = (a + x) % 65521; b = (b + a) % 65521; }
    const adler = new Uint8Array(4);
    new DataView(adler.buffer).setUint32(0, ((b << 16) | a) >>> 0);
    return w.raw(adler).finish();
  }

  // ---- bundles ----------------------------------------------------------------

  /**
   * Header of a git bundle (v2/v3): { version, format, prerequisites, refs, packStart, objects }.
   * Throws on anything else. `headerOnly` (HV-113): `bytes` may end with the
   * header (a chunked push's manifest carries it alone): no pack is looked for,
   * and `objects` is null.
   */
  function parseBundle(bytes, headerOnly = false) {
    // the header's end, found in the bytes: only the header becomes a string (a bundle is up to 20 MiB)
    let end = -1;
    for (let i = 0, n = Math.min(bytes.length, 1 << 20) - 1; i < n; i++) if (bytes[i] === 10 && bytes[i + 1] === 10) { end = i; break; }
    if (end < 0) throw new Error("not a git bundle (no header end)");
    const head = latin1(bytes.subarray(0, end));
    const lines = head.slice(0, end).split("\n");
    const version = { "# v2 git bundle": 2, "# v3 git bundle": 3 }[lines[0]];
    if (!version) throw new Error("not a git bundle (expected “# v2 git bundle”)");
    let format = "sha1", capability = false;
    const prerequisites = [], refs = [];
    for (const line of lines.slice(1)) {
      if (line.startsWith("@")) {
        const m = /^@object-format=(sha1|sha256)$/.exec(line);
        // once, before anything else (comb.zig's parseBundle; HV-141)
        if (version !== 3 || !m || capability || prerequisites.length || refs.length) throw new Error(`unsupported bundle capability: ${line.slice(0, 80)}`);
        format = m[1];
        capability = true;
      } else if (line.startsWith("-")) {
        const id = line.slice(1, 1 + hexLen[format]);
        // HV-141: as comb.zig's parseBundle: prerequisites before refs, the id then a space or the end
        if (!/^[0-9a-f]+$/.test(id) || id.length !== hexLen[format] || refs.length || (line.length > 1 + id.length && line[1 + id.length] !== " ")) throw new Error(`bad prerequisite: ${line.slice(0, 80)}`);
        prerequisites.push({ id, note: line.slice(2 + id.length) });
      } else {
        const id = line.slice(0, hexLen[format]);
        const name = line.slice(id.length + 1);
        // HV-141: a ref name without spaces or control characters (comb.zig, chunks.zig validHeader)
        if (!/^[0-9a-f]+$/.test(id) || id.length !== hexLen[format] || line[id.length] !== " " || !name || /[\x00-\x20\x7f]/.test(name)) throw new Error(`bad ref line: ${line.slice(0, 80)}`);
        refs.push({ name, target: id });
      }
    }
    if (!refs.length) throw new Error("the bundle has no refs");
    const packStart = end + 2;
    if (headerOnly) return { version, format, prerequisites, refs, packStart, objects: null };
    if (latin1(bytes.subarray(packStart, packStart + 4)) !== "PACK") throw new Error("no packfile after the bundle header");
    const objects = new DataView(bytes.buffer, bytes.byteOffset + packStart).getUint32(8);
    return { version, format, prerequisites, refs, packStart, objects };
  }

  // ---- objects -------------------------------------------------------------------

  const TYPES = { 1: "commit", 2: "tree", 3: "blob", 4: "tag" };
  const TYPE_NUMS = { commit: 1, tree: 2, blob: 3, tag: 4 };

  const fromHex = (s) => Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
  const objectId = (format, type, data) => hashers[format](concat([utf8.encode(`${type} ${data.length}\0`), data]));

  /** Runs a step generator (ObjectStore.packSteps) to the end, without pausing. */
  function runSteps(it) {
    for (let r = it.next(); ; r = it.next()) if (r.done) return r.value;
  }

  /** Runs a step generator, giving the browser a turn at each pause and calling `ensure` for needed ids. */
  async function runStepsAsync(it, ensure) {
    for (let r = it.next(); ; ) {
      if (r.done) return r.value;
      if (r.value.need) await ensure(r.value.need);
      else await new Promise((done) => setTimeout(done, 0));
      r = it.next();
    }
  }

  /**
   * One pack entry's header at `start`: { type (1-7), size, baseOffset, baseId, dataStart }.
   * `abs` (HV-113): where `start` is in the whole pack, when `pack` is only a
   * stretch of it (a chunked push): a delta's base offset counts from there.
   */
  function entryHeader(pack, start, hl, abs = start) {
    let pos = start;
    let c = pack[pos++];
    const type = (c >> 4) & 7;
    let size = c & 15, mul = 16;
    while (c & 0x80) { c = pack[pos++]; size += (c & 0x7f) * mul; mul *= 128; }
    let baseOffset = null, baseId = null;
    if (type === 6) {
      c = pack[pos++];
      let off = c & 0x7f;
      while (c & 0x80) { c = pack[pos++]; off = (off + 1) * 128 + (c & 0x7f); }
      baseOffset = abs - off;
      if (baseOffset < 12) throw new Error("bad delta base offset");
    } else if (type === 7) {
      baseId = hex(pack.subarray(pos, pos + hl));
      pos += hl;
    } else if (!TYPES[type]) throw new Error(`bad object type ${type}`);
    return { type, size, baseOffset, baseId, dataStart: pos };
  }

  // ---- pack index (.idx version 2, https://git-scm.com/docs/gitformat-pack) ---
  // magic, version, fanout[256], sorted ids, CRC32s, 31-bit offsets, (64-bit
  // offsets: only read, for a chunked push's pack past 2 GiB, HV-113; combs
  // are far smaller), pack checksum, idx checksum. Every number big-endian;
  // ids and checksums are the repository's hash.

  const IDX_MAGIC = [0xff, 0x74, 0x4f, 0x63];

  /** git's .idx for a pack whose entries are [{ id, offset, crc }]; `trailer` is the pack's checksum. */
  function writeIdx(format, entries, trailer) {
    const hl = hexLen[format] / 2, n = entries.length;
    const sorted = entries.map((e) => ({ ...e, bytes: fromHex(e.id) })).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    const out = new Uint8Array(8 + 1024 + n * (hl + 8) + 2 * hl);
    const dv = new DataView(out.buffer);
    out.set(IDX_MAGIC); dv.setUint32(4, 2);
    let k = 0;
    for (let b = 0; b < 256; b++) {
      while (k < n && sorted[k].bytes[0] === b) k++;
      dv.setUint32(8 + 4 * b, k);
    }
    const names = 8 + 1024, crcs = names + n * hl, offs = crcs + n * 4, tail = offs + n * 4;
    sorted.forEach((e, i) => {
      out.set(e.bytes, names + i * hl);
      dv.setUint32(crcs + 4 * i, e.crc);
      if (e.offset >= 0x80000000) throw new Error("pack too big for 31-bit offsets");
      dv.setUint32(offs + 4 * i, e.offset);
    });
    out.set(trailer, tail);
    out.set(fromHex(hashers[format](out.subarray(0, tail + hl))), tail + hl);
    return out;
  }

  /** Reads an .idx (checked as the comb contract does, minus the checksums). */
  function parseIdx(idx, format) {
    const hl = hexLen[format] / 2;
    const dv = new DataView(idx.buffer, idx.byteOffset, idx.byteLength);
    if (idx.length < 8 + 1024 + 2 * hl || IDX_MAGIC.some((b, i) => idx[i] !== b) || dv.getUint32(4) !== 2) throw new Error("not a version 2 pack index");
    const n = dv.getUint32(8 + 4 * 255);
    // after the 31-bit offsets, 8 bytes for each offset past 2 GiB (git index-pack writes them; HV-113)
    const big = (idx.length - (8 + 1024 + n * (hl + 8) + 2 * hl)) / 8;
    if (big < 0 || big > n || !Number.isInteger(big)) throw new Error("pack index has the wrong size");
    const names = 8 + 1024, offs = names + n * hl + n * 4, wide = offs + n * 4;
    return {
      n, hl,
      fanout: (b) => (b < 0 ? 0 : dv.getUint32(8 + 4 * b)),
      name: (i) => idx.subarray(names + i * hl, names + (i + 1) * hl),
      offset: (i) => {
        const o = dv.getUint32(offs + 4 * i);
        if (o < 0x80000000) return o;
        const k = o - 0x80000000;
        if (k >= big) throw new Error("pack index names an offset it doesn't hold");
        return dv.getUint32(wide + 8 * k) * 2 ** 32 + dv.getUint32(wide + 8 * k + 4);
      },
      trailer: idx.subarray(idx.length - 2 * hl, idx.length - hl),
    };
  }

  function compareBytes(a, b) {
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
    return 0;
  }

  /** The size of the object a delta makes: its second number (base size, then result size: little-endian base-128). */
  function deltaResultSize(data) {
    let pos = 0, n = 0;
    for (let k = 0; k < 2; k++) {
      n = 0;
      let shift = 0, c;
      do { c = data[pos++]; n += (c & 0x7f) * 2 ** shift; shift += 7; } while (c & 0x80);
    }
    return n;
  }

  /**
   * HV-113: an entry of a chunked push was asked for while the chunks it lies
   * in aren't in memory (`lost`: and can't be had). `p` is the store's pack,
   * `offset` the entry (a delta's base, when that's what is missing).
   */
  class LazyMiss extends Error {
    constructor(p, offset, lost = false) {
      super(lost ? "a chunk of a push stored in chunks isn't on the network" : "a chunk of a push stored in chunks isn't read yet");
      Object.assign(this, { lazyMiss: true, p, offset, lost });
    }
  }
  const HEAD_SPAN = 64; // a pack entry's header at most: its kind and size, then a base's offset or id

  /**
   * Git objects by id: added directly (a push being checked, the demo) or read
   * lazily from indexed packs (a hive's combs), inflating only what is asked
   * for and checking each object's hash.
   *
   * `base` (HV-91): another store read for what this one doesn't have: a pull
   * request pushed with refs/for brings only the pushes it stored, against its
   * target hive's objects, so its store reads the hive's under its own. A miss
   * there is noted in the base too (`hive.need` then fetches the hive's next
   * push).
   *
   * A chunked push (HV-113, `addLazyPack`) is a pack whose bytes are in memory
   * only for the chunks read so far. Reading stays synchronous: an object
   * whose chunks aren't here is a miss like any other, and is noted in
   * `wants`; `fetchWanted` (which `hive.need` calls before it fetches another
   * push) reads the chunks those objects lie in, a few at a time, and keeps
   * the objects, so the view's next run finds them.
   */
  class ObjectStore {
    constructor(format = "sha1", { base = null } = {}) {
      this.format = format;
      this.base = base;
      this.objects = new Map(); // id -> { type, data }: added and already-read objects
      this.packs = [];
      this.inflated = 0; // pack entries inflated so far (tests count them)
      this.misses = null; // while tracking: ids asked for and not found
      this.commits = new Map(); // id -> parsed commit (HV-50): the log reads each one once
      this.wants = new Map(); // HV-113: entries of chunked pushes asked for, their chunks not in memory
      this.driving = 0; // while fetchWanted reads them (two views may at once)
    }

    /**
     * Runs `fn` and notes every object it asked for that this store doesn't
     * have (a hive whose pushes aren't all loaded, HV-09): { result, misses },
     * or { error, misses } if it threw with something missing.
     */
    track(fn) {
      const outer = this.misses;
      const misses = this.misses = [];
      try { return { result: fn(), misses }; }
      catch (error) { if (misses.length) return { error, misses }; throw error; }
      finally { this.misses = outer; }
    }

    /** Runs `fn` without noting misses: for what may stay incomplete (last changes). */
    quiet(fn) {
      const outer = this.misses;
      this.misses = null;
      try { return fn(); } finally { this.misses = outer; }
    }

    isEmpty() { return this.objects.size === 0 && this.packs.length === 0; }

    has(id) { return this.objects.has(id) || this.packs.some((p) => this.findIn(p, id) >= 0) || (!!this.fromBase() && this.base.has(id)); }

    /** The base, when its objects are this store's kind (an empty store takes the base's format). */
    fromBase() {
      const b = this.base;
      if (!b) return null;
      if (this.isEmpty() && !b.isEmpty() && b.format !== this.format) this.format = b.format;
      return b.format === this.format ? b : null;
    }

    /** `note` (HV-113): an object of a chunked push whose chunks aren't in memory is noted in `wants`: while tracking. */
    get(id, note = this.misses !== null || this.driving > 0) {
      if (typeof id !== "string") return undefined; // a commit without a (valid) tree, a tag without an object
      const cached = this.objects.get(id);
      if (cached) return cached;
      let lazy = null, thin = null;
      for (const p of this.packs) {
        const i = this.findIn(p, id);
        if (i < 0) continue;
        const offset = p.idx.offset(i);
        let obj;
        try { obj = this.readAt(p, offset); } catch (e) {
          // HV-168: a push's delta on an object in an older push not read yet: a snapshot (or
          // another push) may hold it whole; said only when none does
          if (e.baseMissing) { thin ??= e; continue; }
          if (!e.lazyMiss) throw e;
          if (!e.lost) lazy ??= { p, offset };
          continue; // another push, or a snapshot, may hold it whole
        }
        if (objectId(this.format, obj.type, obj.data) !== id) throw new Error(`object ${id.slice(0, 7)}: its content doesn't match its id`);
        this.keepRead(p, offset, id, obj);
        return obj;
      }
      const base = this.fromBase();
      if (base) { const obj = base.get(id, note); if (obj) return obj; }
      if (thin) throw thin;
      if (lazy && note) this.want(lazy.p, lazy.offset, id, false);
      if (this.misses) this.misses.push(id);
      return undefined;
    }

    /** An object read from pack `p` is kept by its id (a chunked push's files only until `trimLazy`). */
    keepRead(p, offset, id, obj) {
      this.objects.set(id, obj);
      const b = p.lazy && p.blobs.get(offset);
      if (b) b.id = id;
    }

    // ---- chunked pushes (HV-113) ----

    /**
     * Registers a chunked push without reading any object: `idxBytes` is its
     * pack's index (the manifest's `ichunk`s together), `lazy` gives the pack's
     * bytes for the chunks in memory (HiveChunks.ChunkedPack; offsets are the
     * pack's): `packLength`, `span(start, end)` → bytes or null,
     * `lostIn(start, end)`, `load(start, end, progress)`.
     */
    addLazyPack(lazy, idxBytes, format) {
      this.setFormat(format);
      const idx = parseIdx(idxBytes, this.format);
      const p = { pack: null, lazy, idx, byOffset: new Map(), n: this.packs.length, ends: null, sizes: new Map(), bad: new Map(), blobs: new Map(), blobBytes: 0 };
      this.packs.push(p);
      return p;
    }

    /** Where the entry at `offset` of chunked pack `p` ends: the next entry, or the pack's checksum. */
    entryEnd(p, offset) {
      if (!p.ends) {
        p.ends = new Float64Array(p.idx.n);
        for (let i = 0; i < p.idx.n; i++) p.ends[i] = p.idx.offset(i);
        p.ends.sort();
      }
      const a = p.ends;
      let lo = 0, hi = a.length;
      while (lo < hi) {
        const mid = (lo + hi) >>> 1;
        if (a[mid] <= offset) lo = mid + 1; else hi = mid;
      }
      return lo < a.length ? a[lo] : p.lazy.packLength - p.idx.hl;
    }

    want(p, offset, id, sizeOnly) {
      const key = `${p.n} ${offset}`;
      const w = this.wants.get(key);
      if (!w) this.wants.set(key, { key, p, offset, id, sizeOnly });
      else if (!sizeOnly) w.sizeOnly = false;
    }

    /** Whether objects of chunked pushes were asked for (while tracking) and their chunks aren't in memory. */
    wanted() {
      const base = this.fromBase();
      return this.wants.size > 0 || (!!base && base.wanted());
    }

    /**
     * Reads the chunks the wanted objects lie in (the pack's `load`: a few in
     * memory at a time) and keeps those objects, so the view that asked finds
     * them on its next run. An object whose chunk can't be had stays a miss
     * (the pack says which chunk); one that doesn't read is kept as its error.
     */
    async fetchWanted(progress = () => {}) {
      const base = this.fromBase();
      if (base && base.wanted()) await base.fetchWanted(progress);
      this.driving++;
      try {
        for (let round = 0; this.wants.size && round < 100; round++) {
          const list = [...this.wants.values()].sort((a, b) => a.p.n - b.p.n || a.offset - b.offset);
          this.wants.clear();
          for (const w of list) {
            const before = this.wants.size;
            try {
              if (w.sizeOnly) { await this.sizeLazy(w.p, w.offset, progress); continue; }
              const obj = await this.readLazy(w.p, w.offset, progress);
              if (objectId(this.format, obj.type, obj.data) !== w.id) throw new Error(`object ${w.id.slice(0, 7)}: its content doesn't match its id`);
              this.keepRead(w.p, w.offset, w.id, obj);
            } catch (e) {
              if (e.autoStop) throw e; // HV-178: a read the page makes on its own reached its budget: it stops
              if (e.lazyMiss) continue; // a chunk that can't be had: the rest still shows
              // a delta on an object of another push: once that's read (it was noted just now), this one reads
              if (e.baseMissing) { if (this.wants.size > before) this.wants.set(w.key, w); continue; }
              w.p.bad.set(w.offset, e);
            }
          }
        }
      } finally {
        if (--this.driving === 0) this.wants.clear();
      }
    }

    /** An entry of a chunked pack, its chunks (and its delta bases') read as needed. */
    async readLazy(p, offset, progress) {
      for (;;) {
        try { return this.readAt(p, offset); } catch (e) {
          if (!e.lazyMiss || e.p !== p || e.lost) throw e;
          if (e.offset !== offset) await this.readLazy(p, e.offset, progress); // a delta's base first: kept by its offset
          else await p.lazy.load(offset, this.entryEnd(p, offset), progress); // throws a lost LazyMiss when a chunk can't be had
        }
      }
    }

    /** The size of the object at `offset` of chunked pack `p`, from memory: undefined when its chunks aren't here. */
    lazySize(p, offset) {
      const known = p.sizes.get(offset);
      if (known !== undefined) return known;
      const seen = p.byOffset.get(offset);
      if (seen) return seen.data.length;
      const end = this.entryEnd(p, offset);
      const head = p.lazy.span(offset, Math.min(end, offset + HEAD_SPAN));
      if (!head) return undefined;
      const h = entryHeader(head, 0, p.idx.hl, offset);
      let size = h.size;
      if (h.type >= 6) { // a delta: the size it makes is in its own first bytes
        const whole = p.lazy.span(offset, end);
        if (!whole) return undefined;
        size = deltaResultSize(inflateZlib(whole, h.dataStart, h.size).data);
        this.inflated++;
      }
      p.sizes.set(offset, size);
      return size;
    }

    async sizeLazy(p, offset, progress) {
      const end = this.entryEnd(p, offset);
      await p.lazy.load(offset, Math.min(end, offset + HEAD_SPAN), progress);
      if (this.lazySize(p, offset) === undefined) { // a delta
        await p.lazy.load(offset, end, progress);
        this.lazySize(p, offset);
      }
    }

    /**
     * Files read from chunked pushes are forgotten, oldest first, past
     * `budget` bytes of them: they can be read again from their chunks.
     * Commits and trees stay. Called between views' runs, never during one.
     */
    trimLazy(budget) {
      let total = 0;
      for (const p of this.packs) if (p.lazy) total += p.blobBytes;
      for (const p of this.packs) {
        if (!p.lazy || total <= budget) continue;
        for (const [offset, b] of p.blobs) {
          if (total <= budget) break;
          p.blobs.delete(offset);
          p.byOffset.delete(offset);
          if (b.id) this.objects.delete(b.id);
          p.blobBytes -= b.size;
          total -= b.size;
        }
      }
    }

    add(type, data) {
      const id = objectId(this.format, type, data);
      if (!this.objects.has(id)) this.objects.set(id, { type, data });
      return id;
    }

    setFormat(format) {
      if (this.isEmpty()) this.format = format;
      else if (format !== this.format) throw new Error(`this hive uses ${this.format}; the bundle is ${format}`);
    }

    /**
     * Adds every object of a bundle's pack (checking all of them) and returns
     * the bundle's header with `idx`, the pack index for it. Ref deltas may
     * name objects from earlier bundles.
     */
    addBundle(bytes) {
      return runSteps(this.bundleSteps(bytes));
    }

    /**
     * addBundle without freezing the page (HV-09): it gives the browser a turn
     * every ~30 ms, and calls `ensure(ids)` (which may fetch pushes) for delta
     * bases that are in none of the objects it has.
     */
    addBundleAsync(bytes, ensure = async () => {}) {
      return runStepsAsync(this.bundleSteps(bytes), ensure);
    }

    *bundleSteps(bytes) {
      const b = parseBundle(bytes);
      this.setFormat(b.format);
      const pack = bytes.subarray(b.packStart);
      const entries = yield* this.packSteps(pack);
      const hl = hexLen[this.format] / 2;
      return { ...b, idx: writeIdx(this.format, entries, pack.subarray(pack.length - hl)), thin: entries.thin };
    }

    /** Registers a bundle and its pack index without reading any object. */
    addIndexedBundle(bytes, idxBytes) {
      const b = parseBundle(bytes);
      this.setFormat(b.format);
      const pack = bytes.subarray(b.packStart);
      const idx = parseIdx(idxBytes, this.format);
      if (compareBytes(idx.trailer, pack.subarray(pack.length - idx.hl)) !== 0) throw new Error("the pack index is for another pack");
      this.packs.push({ pack, idx, byOffset: new Map() });
      return b;
    }

    /** Index of `id` in pack `p`'s idx, or -1. */
    findIn(p, id) {
      const want = fromHex(id);
      if (want.length !== p.idx.hl) return -1;
      let lo = p.idx.fanout(want[0] - 1), hi = p.idx.fanout(want[0]);
      while (lo < hi) {
        const mid = (lo + hi) >> 1;
        const c = compareBytes(p.idx.name(mid), want);
        if (c === 0) return mid;
        if (c < 0) lo = mid + 1; else hi = mid;
      }
      return -1;
    }

    /** The object at `offset` in pack `p`, following delta bases. */
    readAt(p, offset) {
      const seen = p.byOffset.get(offset);
      if (seen) return seen;
      let pack = p.pack, start = offset;
      if (p.lazy) { // HV-113: the entry's own bytes, when the chunks they lie in are in memory
        const bad = p.bad.get(offset);
        if (bad) throw bad;
        const end = this.entryEnd(p, offset);
        pack = p.lazy.span(offset, end);
        if (!pack) throw new LazyMiss(p, offset, p.lazy.lostIn(offset, end));
        start = 0;
      }
      const h = entryHeader(pack, start, p.idx.hl, offset);
      const { data } = inflateZlib(pack, h.dataStart, h.size);
      this.inflated++;
      let obj;
      if (h.type === 6) {
        const base = this.readAt(p, h.baseOffset);
        obj = { type: base.type, data: applyDelta(base.data, data) };
      } else if (h.type === 7) {
        const base = this.get(h.baseId); // notes the miss
        if (!base) throw Object.assign(new Error(`object ${h.baseId.slice(0, 7)} is in no push of this hive`), { baseMissing: true });
        obj = { type: base.type, data: applyDelta(base.data, data) };
      } else obj = { type: TYPES[h.type], data };
      p.byOffset.set(offset, obj);
      if (p.lazy && obj.type === "blob") { p.blobs.set(offset, { id: null, size: obj.data.length }); p.blobBytes += obj.data.length; }
      return obj;
    }

    /**
     * An object's size without reading it whole: from its pack entry's header
     * (or a delta's own header). null if the store doesn't have it. undefined
     * (HV-113) when it's in a chunked push and the chunk with its header isn't
     * in memory: noted as wanted (while tracking), so the next run knows it;
     * a caller mustn't read the object just to learn its size then.
     */
    sizeOf(id, note = this.misses !== null || this.driving > 0) {
      const cached = this.objects.get(id);
      if (cached) return cached.data.length;
      let lazy = null;
      for (const p of this.packs) {
        const i = this.findIn(p, id);
        if (i < 0) continue;
        const offset = p.idx.offset(i);
        if (p.lazy) {
          const size = this.lazySize(p, offset);
          if (size !== undefined) return size;
          if (!p.lazy.lostIn(offset, Math.min(this.entryEnd(p, offset), offset + HEAD_SPAN))) lazy ??= { p, offset };
          continue;
        }
        const h = entryHeader(p.pack, offset, p.idx.hl);
        if (h.type < 6) return h.size;
        const { data } = inflateZlib(p.pack, h.dataStart, h.size); // the delta, usually small
        this.inflated++;
        return deltaResultSize(data);
      }
      const base = this.fromBase();
      const below = base ? base.sizeOf(id, note) : null;
      if (below !== null && below !== undefined) return below;
      if (!lazy) return below;
      if (note) this.want(lazy.p, lazy.offset, id, true);
      if (this.misses) this.misses.push(id);
      return undefined;
    }

    addPack(pack) {
      return runSteps(this.packSteps(pack));
    }

    /**
     * Reads every object of a pack, checking it; returns [{ id, offset, crc }]
     * for its index. A generator: it yields `{ pause: true }` now and then, and
     * `{ need: ids }` once, for delta bases it can't find, before giving up.
     */
    *packSteps(pack) {
      const hl = hexLen[this.format] / 2;
      const dv = new DataView(pack.buffer, pack.byteOffset, pack.byteLength);
      const count = dv.getUint32(8);
      const byOffset = new Map();
      const pending = [];
      const entries = [];
      const refBases = []; // the ids deltas named as their bases
      let pos = 12, last = Date.now();
      const breather = () => { if (Date.now() - last < 30) return false; last = Date.now(); return true; };
      for (let i = 0; i < count; i++) {
        const start = pos;
        const h = entryHeader(pack, start, hl);
        const { data, end } = inflateZlib(pack, h.dataStart, h.size);
        this.inflated++;
        pos = end;
        const crc = crc32(pack.subarray(start, end));
        if (h.type === 6 || h.type === 7) pending.push({ start, crc, baseOffset: h.baseOffset, baseId: h.baseId, data });
        else {
          const obj = { type: TYPES[h.type], data };
          entries.push({ id: this.add(obj.type, data), offset: start, crc });
          byOffset.set(start, obj);
        }
        if (breather()) yield { pause: true };
      }
      if (pos !== pack.length - hl) throw new Error("the pack has bytes after its last object");
      // deltas, until nothing more resolves; then once more with the bases fetched from elsewhere
      const resolve = function* (store) {
        let progress = true;
        while (pending.length && progress) {
          progress = false;
          for (let i = 0; i < pending.length; i++) {
            const p = pending[i];
            const base = p.baseOffset !== null ? byOffset.get(p.baseOffset) : store.quiet(() => store.get(p.baseId));
            if (!base) continue;
            if (p.baseId) refBases.push(p.baseId);
            const obj = { type: base.type, data: applyDelta(base.data, p.data) };
            entries.push({ id: store.add(obj.type, obj.data), offset: p.start, crc: p.crc });
            byOffset.set(p.start, obj);
            pending.splice(i--, 1);
            progress = true;
            if (breather()) yield { pause: true };
          }
        }
      };
      yield* resolve(this);
      if (pending.length) {
        yield { need: [...new Set(pending.filter((p) => p.baseId).map((p) => p.baseId))] };
        yield* resolve(this);
      }
      if (pending.length) {
        if (this.misses) for (const p of pending) if (p.baseId) this.misses.push(p.baseId);
        throw new Error(`${pending.length} objects depend on objects this hive doesn't have`);
      }
      // HV-113: a thin pack's deltas lean on objects of earlier pushes: how many do
      const own = new Set(entries.map((e) => e.id));
      entries.thin = refBases.filter((id) => !own.has(id)).length;
      return entries;
    }

    /** A parsed commit, or null; parsed once and kept (the same object each time: don't change it). */
    commit(id) {
      const kept = this.commits.get(id);
      if (kept) return kept;
      const o = this.get(id);
      if (!o || o.type !== "commit") return null;
      const c = parseCommit(id, o.data, hexLen[this.format]);
      // HV-166: an SSH signature and the bytes it signs, for the page to check (model.signedBy)
      const sig = commitSignature(o.data, this.format === "sha256");
      if (sig) c.sig = sig;
      this.commits.set(id, c);
      return c;
    }

    /** An annotated tag object (HV-17): { id, object, type, tag, tagger, message, title }, or null. */
    tag(id) {
      const o = this.get(id);
      if (!o || o.type !== "tag") return null;
      const t = parseTag(id, o.data, hexLen[this.format]);
      const sig = tagSignature(o.data); // HV-166
      if (sig) t.sig = sig;
      return t;
    }

    /**
     * What a ref points at, through annotated tags (a tag of a tag too):
     * { id, type, tags } with the tag objects passed on the way, outermost
     * first. `type` is null when an object on the way isn't here.
     */
    peel(id) {
      const tags = [];
      for (let i = 0; i < 16; i++) {
        const o = this.get(id);
        if (!o) return { id, type: null, tags };
        if (o.type !== "tag") return { id, type: o.type, tags };
        const t = parseTag(id, o.data, hexLen[this.format]);
        const sig = tagSignature(o.data); // HV-166
        if (sig) t.sig = sig;
        tags.push(t);
        id = t.object;
      }
      return { id, type: null, tags };
    }

    /** Writes an annotated tag; `time` in Unix seconds. Returns its id. */
    writeTag({ object, type = "commit", tag, name, email, time, message }) {
      const body = [`object ${object}`, `type ${type}`, `tag ${tag}`, `tagger ${name} <${email}> ${time} +0000`, "", message.endsWith("\n") ? message : message + "\n"].join("\n");
      return this.add("tag", utf8.encode(body));
    }

    tree(id) {
      const o = this.get(id);
      if (!o || o.type !== "tree") return null;
      return parseTree(o.data, hexLen[this.format] / 2);
    }

    blob(id) {
      const o = this.get(id);
      return o && o.type === "blob" ? o.data : null;
    }

    /** The entry at `path` ("" for the root tree) under the tree `treeId`. */
    lookup(treeId, path) {
      let entry = { mode: "40000", id: treeId, type: "tree", name: "" };
      for (const part of path.split("/").filter(Boolean)) {
        if (entry.type !== "tree") return null;
        const t = this.tree(entry.id);
        entry = t && t.find((e) => e.name === part);
        if (!entry) return null;
      }
      return entry;
    }

    /** Writes the tree for `files` (Map of path -> bytes) and its subtrees; returns the root tree id. */
    writeTree(files) {
      const dirs = new Map(), blobs = [];
      for (const [path, data] of files) {
        const slash = path.indexOf("/");
        if (slash < 0) blobs.push({ name: path, mode: "100644", id: this.add("blob", data) });
        else {
          const dir = path.slice(0, slash);
          if (!dirs.has(dir)) dirs.set(dir, new Map());
          dirs.get(dir).set(path.slice(slash + 1), data);
        }
      }
      const entries = [...blobs, ...[...dirs].map(([name, sub]) => ({ name, mode: "40000", id: this.writeTree(sub) }))];
      // git's order: by name, with directories compared as "name/"
      const key = (e) => e.name + (e.mode === "40000" ? "/" : "");
      entries.sort((x, y) => (key(x) < key(y) ? -1 : key(x) > key(y) ? 1 : 0));
      const idBytes = hexLen[this.format] / 2;
      const parts = [];
      for (const e of entries) {
        parts.push(utf8.encode(`${e.mode} ${e.name}\0`));
        parts.push(Uint8Array.from(e.id.match(/../g), (h) => parseInt(h, 16)).subarray(0, idBytes));
      }
      return this.add("tree", concat(parts));
    }

    /** Writes a commit; `time` in Unix seconds. Returns its id. */
    writeCommit({ tree, parents = [], name, email, time, message }) {
      const who = `${name} <${email}> ${time} +0000`;
      const body = [`tree ${tree}`, ...parents.map((p) => `parent ${p}`), `author ${who}`, `committer ${who}`, "", message.endsWith("\n") ? message : message + "\n"].join("\n");
      return this.add("commit", utf8.encode(body));
    }

    /**
     * Commits reachable from `tip`, newest first (by committer time; a tie
     * goes to the one queued first), at most `max`; with `after`, those that
     * come after that commit (a page cursor).
     *
     * Bounded for a hostile push (HV-50): a heap instead of sorting the queue
     * each step, at most LOG_PARENTS parents read per commit, and the walk
     * stops after 10 × (max + commits walked) steps that find nothing new (a
     * commit seen already, or not here). A commit's parents are queued (and
     * looked up, which notes misses) only when the walk goes on, so `need`
     * fetches no more than it did.
     */
    log(tip, max = 200, after = null) {
      const out = [], seen = new Set(), heap = [];
      let pending = [tip], seq = 0, walked = 0, wasted = 0;
      let skipping = after !== null;
      // newest first; the same time: queued first
      const before = (x, y) => x.time > y.time || (x.time === y.time && x.seq < y.seq);
      const push = (id) => {
        const e = { id, time: this.commit(id)?.committer.time ?? 0, seq: seq++ };
        let i = heap.push(e) - 1;
        while (i > 0) {
          const up = (i - 1) >> 1;
          if (!before(e, heap[up])) break;
          heap[i] = heap[up]; i = up;
        }
        heap[i] = e;
      };
      const pop = () => {
        const top = heap[0], last = heap.pop();
        if (heap.length) {
          let i = 0;
          for (;;) {
            const l = 2 * i + 1, r = l + 1;
            let m = l < heap.length && before(heap[l], last) ? l : -1;
            if (r < heap.length && before(heap[r], m < 0 ? last : heap[l])) m = r;
            if (m < 0) break;
            heap[i] = heap[m]; i = m;
          }
          heap[i] = last;
        }
        return top;
      };
      while ((heap.length || pending.length) && out.length < max) {
        if (pending.length === 1 && !heap.length) heap.push({ id: pending[0], time: 0, seq: seq++ }); // alone: no need to look it up first
        else for (const id of pending) push(id);
        pending = [];
        const { id } = pop();
        if (seen.has(id)) { if (++wasted > 10 * (max + walked)) break; continue; }
        seen.add(id);
        const c = this.commit(id);
        if (!c) { if (++wasted > 10 * (max + walked)) break; continue; } // a shallow edge: history before the hive's first comb
        walked++;
        if (!skipping) out.push(c);
        else if (id === after) skipping = false;
        pending = c.parents.length > LOG_PARENTS ? c.parents.slice(0, LOG_PARENTS) : c.parents;
      }
      return out;
    }

    /**
     * Path -> { commit } of the newest commit (first-parent walk) that changed
     * it, for one directory, walking at most `max` commits.
     */
    lastChanges(tip, dir, max = Infinity, opts = {}) {
      const walk = this.lastChangesWalk(tip, dir, opts);
      walk.step(max);
      return walk.result;
    }

    /**
     * The walk behind `lastChanges`, resumable (HV-17): `step(n)` walks up to
     * n more commits and says whether it's done (every entry resolved, the
     * first commit reached, or history that isn't loaded); `finish()` walks
     * the rest in slices, letting the page breathe between them. A commit
     * that leaves the directory's tree as it was costs a lookup, not a
     * listing. Misses aren't noted: it uses what's loaded. With `noted`
     * (HV-113) they are: for a caller that fetches what was missed and walks
     * again (a chunked push's history, which is in memory only once read).
     * `end` once done (HV-168): "resolved" (every entry has its change),
     * "root" (the first commit reached) or "missing" (history that isn't
     * loaded: another push may hold it).
     */
    lastChangesWalk(tip, dir, { noted = false } = {}) {
      const store = this, result = new Map();
      const quiet = (fn) => (noted ? fn() : store.quiet(fn));
      // the directory's tree in `commit`: null when it has none there, undefined when a tree on the
      // way isn't read (a snapshot holds recent commits without their trees; HV-113: a chunked
      // push's are in its chunks)
      const dirOf = (commit) => {
        if (!commit) return null;
        let id = commit.tree;
        for (const part of dir.split("/").filter(Boolean)) {
          const t = store.tree(id);
          if (!t) return undefined;
          const e = t.find((x) => x.name === part);
          if (!e || e.type !== "tree") return null;
          id = e.id;
        }
        return id;
      };
      const entries = (id) => new Map(((id && store.tree(id)) || []).map((x) => [x.name, x.id]));
      let c = null, curId = null, cur = new Map();
      try {
        c = quiet(() => this.commit(tip));
        curId = quiet(() => dirOf(c));
        cur = quiet(() => entries(curId));
      } catch (e) {
        if (!e.baseMissing || noted) throw e; // HV-168: as in step
        c = null;
      }
      const wanted = new Set(cur.keys());
      const walk = {
        result, walked: 0, done: !c || !wanted.size, end: !c ? "missing" : !wanted.size ? "resolved" : null,
        step(n) {
          return quiet(() => {
            for (let i = 0; !walk.done && i < n; i++) try {
              const parent = c.parents.length ? store.commit(c.parents[0]) : null;
              if (c.parents.length && !parent) { walk.done = true; walk.end = "missing"; break; } // history not loaded (or shallow): unknown from here
              const prevId = dirOf(parent);
              // the parent's folder isn't read: what changed since is unknown from here, not "everything"
              if (prevId === undefined || (prevId && prevId !== curId && !store.tree(prevId))) { walk.done = true; walk.end = "missing"; break; }
              if (!parent || prevId !== curId) {
                const prev = entries(prevId);
                for (const name of [...wanted]) if (prev.get(name) !== cur.get(name)) { result.set(name, c); wanted.delete(name); }
                cur = prev; curId = prevId;
              }
              c = parent;
              walk.walked++;
              if (!wanted.size) { walk.done = true; walk.end = "resolved"; } else if (!c) { walk.done = true; walk.end = "root"; }
            } catch (e) {
              // HV-168: an object kept as a delta on one in a push not read yet: history that isn't
              // loaded, as a missing commit is (with `noted`, the miss is noted: the caller fetches)
              if (!e.baseMissing || noted) throw e;
              walk.done = true; walk.end = "missing";
            }
            return walk.done;
          });
        },
        async finish({ sliceMs = 25 } = {}) {
          while (!walk.done) {
            const t = Date.now();
            while (!walk.done && Date.now() - t < sliceMs) walk.step(25);
            if (!walk.done) await new Promise((r) => setTimeout(r, 0));
          }
          return result;
        },
      };
      return walk;
    }

    /**
     * HV-95: the commits that changed `path` (a file or a folder), newest
     * first, walking first parents from `start` (`git log --first-parent --
     * <path>`): a commit counts when the id at `path` differs from its first
     * parent's (ids compared along the path, no content read). A merge counts
     * for what it brought, as one change. Renames aren't followed.
     *
     * Resumable, like a blame: `step()` says "more", "need" (an object this
     * store doesn't have: fetch a push, then step again; nothing moved) or
     * "done". It stops after `max` changes or `maxWalk` commits; `next` is
     * the commit to go on from then (an Older page), null at the end.
     * `end`: "page", "limit", "root" (the first commit), "missing" (history
     * that isn't here, said by `stop`). `changes`: [{ commit, kind: "added" |
     * "deleted" | "changed" }].
     */
    historyWalk(start, path, { max = 200, maxWalk = 20_000 } = {}) {
      const at = pathAt(this, path);
      let c = null, chain = null;
      const walk = {
        changes: [], walked: 0, done: false, end: null, next: null,
        stop(why) { walk.done = true; walk.end = why; walk.next = null; return "done"; },
        step: () => {
          if (walk.done) return "done";
          const { result, misses } = this.track(() => {
            if (!c) {
              const tip = this.commit(start);
              return tip && { tip, chain: at.chain(tip.tree) };
            }
            if (!c.parents.length) return { root: true };
            const p = this.commit(c.parents[0]);
            return p && { p, chain: at.chain(p.tree, chain) };
          });
          if (misses.length) return "need";
          if (!result) return walk.stop("missing");
          if (result.tip) { c = result.tip; chain = result.chain; return "more"; }
          const cur = at.entry(chain);
          if (result.root) {
            if (cur) walk.changes.push({ commit: c, kind: "added" });
            return walk.stop("root");
          }
          const prev = at.entry(result.chain);
          if ((cur && cur.id) !== (prev && prev.id)) walk.changes.push({ commit: c, kind: !prev ? "added" : !cur ? "deleted" : "changed" });
          c = result.p; chain = result.chain;
          walk.walked++;
          if (walk.changes.length >= max || walk.walked >= maxWalk) {
            walk.done = true; walk.end = walk.changes.length >= max ? "page" : "limit"; walk.next = c.id;
            return "done";
          }
          return "more";
        },
      };
      return walk;
    }

    /**
     * HV-95: blame, first parents only (`git blame --first-parent`): for each
     * line of the file at `path` in `start`, the commit that last changed it.
     * Walking back, each commit whose blob differs from its first parent's is
     * diffed (`diffLines`) and the lines it added are its; the rest are mapped
     * to the parent's line numbers and go on. Ends when every line has its
     * commit, at the first commit, where the file was added, or at a bound:
     * `maxChanges` diffs, `maxWalk` commits, or a diff past `diffLines`'
     * limits. Then the lines left are `{ older: commit }`: they were in that
     * commit, from it or from before.
     *
     * Resumable: `step()` says "more", "need" (fetch a push, then step again)
     * or "done", as `historyWalk`. `error`: "absent" (no file there),
     * "binary", "big" (more than `maxLines` lines). `owners[i]`: line i+1's
     * commit (parsed) or { older }. `end`: "assigned", "root", "added",
     * "changes", "limit", "diff" (too large to compare), "missing".
     */
    blameWalk(start, path, { maxChanges = 500, maxWalk = 20_000, maxLines = 20_000 } = {}) {
      const at = pathAt(this, path);
      let c = null, chain = null, curId = null, curText = "", pos = null, open = [];
      const walk = {
        owners: [], lines: 0, walked: 0, changes: 0, done: false, end: null, error: null, oldest: null,
        /** Every line still open goes to `owner`; the walk ends. */
        finish(why, owner) {
          for (const i of open) walk.owners[i] = owner;
          open = [];
          walk.done = true; walk.end = why;
          return "done";
        },
        /** History that isn't here (the driver found no push to fetch): the lines left are { older }. */
        stop(why) {
          if (c) return walk.finish(why, { older: c });
          walk.done = true; walk.end = why; walk.error = "missing";
          return "done";
        },
        step: () => {
          if (walk.done) return "done";
          const { result, misses } = this.track(() => {
            if (!c) {
              const tip = this.commit(start);
              if (!tip) return null;
              const ch = at.chain(tip.tree), e = at.entry(ch);
              return { tip, chain: ch, entry: e, data: e && e.type === "blob" ? this.blob(e.id) : null };
            }
            if (!c.parents.length) return { root: true };
            const p = this.commit(c.parents[0]);
            if (!p) return null;
            const ch = at.chain(p.tree, chain), e = at.entry(ch);
            return { p, chain: ch, entry: e, data: e && e.type === "blob" && e.id !== curId ? this.blob(e.id) : null };
          });
          if (misses.length) return "need";
          if (!result) return walk.stop("missing");
          if (result.tip) {
            const { entry, data } = result;
            if (!entry || entry.type !== "blob" || !data) { walk.done = true; walk.end = "absent"; walk.error = "absent"; return "done"; }
            if (isBinaryData(data)) { walk.done = true; walk.end = "binary"; walk.error = "binary"; return "done"; }
            c = result.tip; chain = result.chain; curId = entry.id; curText = text(data);
            const n = splitLines(curText).length;
            if (n > maxLines) { walk.done = true; walk.end = "big"; walk.error = "big"; walk.lines = n; return "done"; }
            walk.lines = n;
            walk.owners = new Array(n).fill(null);
            pos = Int32Array.from({ length: n }, (_, i) => i);
            open = Array.from({ length: n }, (_, i) => i);
            return open.length ? "more" : walk.finish("assigned", null);
          }
          if (result.root) return walk.finish("root", c);
          const e = result.entry;
          if (!e || e.type !== "blob") return walk.finish("added", c); // the file was added here (or was a folder before)
          if (e.id !== curId) {
            const prevText = text(result.data);
            const ops = diffLines(prevText, curText);
            if (!ops) return walk.finish("diff", { older: c });
            // c's line j -> the parent's line, or -1 for a line c added
            const toParent = new Int32Array(splitLines(curText).length).fill(-1);
            let pi = 0, ci = 0;
            for (const [kind] of ops) {
              if (kind === "") toParent[ci++] = pi++;
              else if (kind === "del") pi++;
              else ci++;
            }
            const still = [];
            for (const i of open) {
              const k = toParent[pos[i]];
              if (k < 0) walk.owners[i] = c;
              else { pos[i] = k; still.push(i); }
            }
            open = still;
            curId = e.id; curText = prevText;
            walk.changes++;
          }
          c = result.p; chain = result.chain;
          walk.walked++;
          if (!open.length) { walk.done = true; walk.end = "assigned"; return "done"; }
          if (walk.changes >= maxChanges) return walk.finish("changes", { older: c });
          if (walk.walked >= maxWalk) return walk.finish("limit", { older: c });
          return "more";
        },
      };
      return walk;
    }
  }

  /** A file's lines as `diffLines` splits them: none for an empty file, no last empty line. */
  const splitLines = (s) => (s === "" ? [] : s.replace(/\n$/, "").split("\n"));
  /** As the page's isBinary: a NUL in the first 8000 bytes. */
  const isBinaryData = (data) => data.subarray(0, 8000).includes(0);

  /**
   * HV-95: the trees along `path` in a commit, for history and blame walks:
   * `chain(root, like)` is [root entry, its child on the path, …], shorter
   * when the path ends early (absent, or a file where a folder was asked).
   * `like` is the chain of a commit next to it: from the first level whose id
   * is the same, the rest is taken as is, with no tree read.
   */
  function pathAt(store, path) {
    const parts = path.split("/").filter(Boolean);
    const parsed = new Map(); // tree id -> Map(name -> entry), shared by the walk's commits
    const entries = (id) => {
      let m = parsed.get(id);
      if (m) return m;
      const t = store.tree(id);
      if (!t) return null;
      if (parsed.size >= 4096) parsed.clear();
      m = new Map(t.map((e) => [e.name, e]));
      parsed.set(id, m);
      return m;
    };
    return {
      chain(rootId, like = null) {
        const out = [{ mode: "40000", id: rootId, type: "tree", name: "" }];
        for (let i = 0; i < parts.length; i++) {
          const e = out[i];
          if (like && like[i] && like[i].id === e.id && like[i].type === e.type) return out.concat(like.slice(i + 1));
          if (e.type !== "tree") return out;
          const m = entries(e.id);
          const next = m && m.get(parts[i]);
          if (!next) return out;
          out.push(next);
        }
        return out;
      },
      /** The entry at the path, or null. */
      entry: (chain) => (chain.length === parts.length + 1 ? chain[parts.length] : null),
    };
  }

  function applyDelta(base, delta) {
    let i = 0;
    const varint = () => { let v = 0, mul = 1, c; do { c = delta[i++]; v += (c & 0x7f) * mul; mul *= 128; } while (c & 0x80); return v; };
    if (varint() !== base.length) throw new Error("delta: base size mismatch");
    const out = new Uint8Array(varint());
    let o = 0;
    while (i < delta.length) {
      const op = delta[i++];
      if (op & 0x80) {
        let off = 0, n = 0;
        for (let k = 0; k < 4; k++) if (op & (1 << k)) off += delta[i++] * 2 ** (8 * k);
        for (let k = 0; k < 3; k++) if (op & (0x10 << k)) n += delta[i++] * 2 ** (8 * k);
        if (n === 0) n = 0x10000;
        if (off + n > base.length || o + n > out.length) throw new Error("delta: copy out of range");
        out.set(base.subarray(off, off + n), o); o += n;
      } else if (op) {
        if (i + op > delta.length || o + op > out.length) throw new Error("delta: insert out of range");
        out.set(delta.subarray(i, i + op), o); o += op; i += op;
      } else throw new Error("delta: reserved opcode");
    }
    if (o !== out.length) throw new Error("delta: size mismatch");
    return out;
  }

  function parsePerson(s) {
    const m = /^(.*) <(.*)> (\d+) ([+-]\d{4})$/.exec(s);
    return m ? { name: m[1], email: m[2], time: Number(m[3]), tz: m[4] } : { name: s, email: "", time: 0, tz: "+0000" };
  }

  /** A git object id: `len` lowercase hex digits (40 or 64 when the format isn't known). */
  const validId = (v, len) => (len ? v.length === len : v.length === 40 || v.length === 64) && /^[0-9a-f]+$/.test(v);

  /**
   * A commit object's fields. `tree` and `parent` values that aren't object
   * ids of this store's length are dropped (HV-51): they reach the page as
   * links and lookups.
   */
  function parseCommit(id, data, idLen = null) {
    const s = text(data);
    const split = s.indexOf("\n\n");
    const head = split < 0 ? s : s.slice(0, split);
    const message = split < 0 ? "" : s.slice(split + 2);
    const c = { id, tree: null, parents: [], author: null, committer: null, message, title: message.split("\n")[0] };
    for (const line of head.split("\n")) {
      const sp = line.indexOf(" ");
      const k = line.slice(0, sp), v = line.slice(sp + 1);
      if (k === "tree") { if (c.tree === null && validId(v, idLen)) c.tree = v; }
      else if (k === "parent") { if (validId(v, idLen)) c.parents.push(v); }
      else if (k === "author") c.author = parsePerson(v);
      else if (k === "committer") c.committer = parsePerson(v);
    }
    c.author ??= parsePerson(""); c.committer ??= c.author;
    return c;
  }

  /** An annotated tag object's fields; an `object` that isn't an object id is dropped (HV-51). */
  function parseTag(id, data, idLen = null) {
    const s = text(data);
    const split = s.indexOf("\n\n");
    const head = split < 0 ? s : s.slice(0, split);
    let message = split < 0 ? "" : s.slice(split + 2);
    const sig = message.search(/^-----BEGIN (PGP|SSH) SIGNATURE-----/m); // a signed tag: the signature isn't the message
    const signed = sig >= 0;
    if (signed) message = message.slice(0, sig);
    const t = { id, object: null, type: null, tag: "", tagger: null, message, title: message.split("\n")[0], signed };
    for (const line of head.split("\n")) {
      const sp = line.indexOf(" ");
      const k = line.slice(0, sp), v = line.slice(sp + 1);
      if (k === "object") { if (t.object === null && validId(v, idLen)) t.object = v; }
      else if (k === "type") t.type = v;
      else if (k === "tag") t.tag = v;
      else if (k === "tagger") t.tagger = parsePerson(v);
    }
    return t;
  }

  // ---- HV-166: SSH signatures (OpenSSH's PROTOCOL.sshsig; src/shared/sshsig.zig is the twin) ----

  const SSH_BEGIN = "-----BEGIN SSH SIGNATURE-----", SSH_END = "-----END SSH SIGNATURE-----";
  const bytesOf = (s) => Uint8Array.from(s, (ch) => ch.charCodeAt(0) & 0xff);
  const startsAt = (data, at, str) => { for (let k = 0; k < str.length; k++) if (data[at + k] !== str.charCodeAt(k)) return false; return true; };

  /**
   * A commit's SSH signature (its `gpgsig` header, `gpgsig-sha256` in a
   * SHA-256 repository) and the bytes it signs: the commit without any header
   * starting with "gpgsig" and their continuation lines, as git checks it. Null when it has
   * none, or another kind (PGP, X.509). On the raw bytes, so a message in
   * any encoding is what was signed.
   */
  function commitSignature(data, sha256 = false) {
    let headEnd = data.length;
    for (let i = 0; i + 1 < data.length; i++) if (data[i] === 10 && data[i + 1] === 10) { headEnd = i; break; }
    const want = sha256 ? "gpgsig-sha256 " : "gpgsig ";
    const keep = [];
    let sig = "", found = false, inSig = 0, pos = 0; // inSig: 0 no, 1 ours, 2 the other one
    while (pos < headEnd) {
      let nl = pos;
      while (nl < headEnd && data[nl] !== 10) nl++;
      const next = Math.min(nl + 1, data.length);
      if (data[pos] === 32 && inSig) {
        if (inSig === 1) sig += latin1(data.subarray(pos + 1, nl)) + "\n";
      } else if (startsAt(data, pos, want)) {
        inSig = 1; found = true;
        sig += latin1(data.subarray(pos + want.length, nl)) + "\n";
      } else if (startsAt(data, pos, "gpgsig")) {
        inSig = 2; // HV-177: git leaves out every header starting with "gpgsig", as commit.c does
      } else {
        inSig = 0;
        keep.push(data.subarray(pos, next));
      }
      pos = next;
    }
    if (!found || !sig.includes(SSH_BEGIN)) return null;
    keep.push(data.subarray(Math.min(pos, data.length)));
    return { payload: concat(keep), armored: sig };
  }

  /** A signed tag's SSH signature (after its message) and the tag up to it, or null. */
  function tagSignature(data) {
    const s = latin1(data);
    const at = s.lastIndexOf(SSH_BEGIN);
    if (at < 0 || (at > 0 && s[at - 1] !== "\n")) return null;
    return { payload: data.subarray(0, at), armored: s.slice(at) };
  }

  /** An armored SSH signature's parts: { key (hex), namespace, hashAlg, sig (64 bytes) }, or null (malformed, or not an ed25519 one). */
  function parseSshSignature(armored) {
    const t = String(armored || "").trim();
    if (!t.startsWith(SSH_BEGIN) || !t.endsWith(SSH_END)) return null;
    let blob;
    try { blob = bytesOf(atob(t.slice(SSH_BEGIN.length, t.length - SSH_END.length).replace(/\s+/g, ""))); } catch { return null; }
    if (blob.length < 10 || !startsAt(blob, 0, "SSHSIG")) return null;
    if (((blob[6] << 24) | (blob[7] << 16) | (blob[8] << 8) | blob[9]) !== 1) return null;
    let at = 10;
    const str = (b, from) => {
      if (from + 4 > b.length) return null;
      const n = ((b[from] << 24) >>> 0) + (b[from + 1] << 16) + (b[from + 2] << 8) + b[from + 3];
      if (from + 4 + n > b.length) return null;
      return { v: b.subarray(from + 4, from + 4 + n), end: from + 4 + n };
    };
    const parts = [];
    for (let k = 0; k < 5; k++) { const x = str(blob, at); if (!x) return null; parts.push(x.v); at = x.end; }
    if (at !== blob.length) return null;
    const [kb, ns, , alg, sb] = parts;
    const pair = (b) => { const a = str(b, 0); if (!a) return null; const c = str(b, a.end); if (!c || c.end !== b.length) return null; return [latin1(a.v), c.v]; };
    const k = pair(kb), sg = pair(sb);
    if (!k || !sg || k[0] !== "ssh-ed25519" || sg[0] !== "ssh-ed25519" || k[1].length !== 32 || sg[1].length !== 64) return null;
    return { key: hex(k[1]), namespace: latin1(ns), hashAlg: latin1(alg), sig: sg[1] };
  }

  /** What an SSH signature signs: "SSHSIG", then namespace, reserved, hash algorithm and the hash, each a length-prefixed string. */
  function sshSignedData(namespace, hashAlg, hash) {
    const s = (b) => concat([Uint8Array.of(b.length >>> 24, (b.length >>> 16) & 255, (b.length >>> 8) & 255, b.length & 255), b]);
    return concat([utf8.encode("SSHSIG"), s(utf8.encode(namespace)), s(new Uint8Array(0)), s(utf8.encode(hashAlg)), s(hash)]);
  }

  /**
   * Checks an SSH signature over `payload` with the browser's WebCrypto
   * (`subtle`: SHA-512 and Ed25519): the signing key's hex when it's a good
   * signature in git's namespace, false when it isn't, null when this
   * browser can't check one (no WebCrypto, or no Ed25519 in it).
   */
  async function verifySsh(subtle, armored, payload) {
    const p = parseSshSignature(armored);
    if (!p) return false;
    if (p.namespace !== "git") return false;
    const alg = p.hashAlg === "sha512" ? "SHA-512" : p.hashAlg === "sha256" ? "SHA-256" : null;
    if (!alg) return false;
    if (!subtle) return null;
    let key;
    try { key = await subtle.importKey("raw", fromHex(p.key), { name: "Ed25519" }, false, ["verify"]); } catch { return null; }
    const hash = new Uint8Array(await subtle.digest(alg, payload));
    try { return (await subtle.verify({ name: "Ed25519" }, key, p.sig, sshSignedData(p.namespace, p.hashAlg, hash))) ? p.key : false; } catch { return null; }
  }

  function parseTree(data, idBytes) {
    const out = [];
    let i = 0;
    while (i < data.length) {
      const sp = data.indexOf(0x20, i), nul = data.indexOf(0, sp);
      if (sp < 0 || nul < 0) throw new Error("bad tree");
      const mode = latin1(data.subarray(i, sp));
      const name = text(data.subarray(sp + 1, nul));
      const id = hex(data.subarray(nul + 1, nul + 1 + idBytes));
      const type = mode === "40000" ? "tree" : mode === "160000" ? "commit" : "blob";
      out.push({ mode, name, id, type });
      i = nul + 1 + idBytes;
    }
    return out.sort((a, b) => (a.type === "tree") === (b.type === "tree") ? a.name.localeCompare(b.name) : a.type === "tree" ? -1 : 1);
  }

  /**
   * Files that differ between two trees: [{ path, status: "added"|"deleted"|"modified", a, b }].
   * Throws (`missingTree`: its id) when one of their folders isn't in the store.
   */
  function diffTrees(store, aTree, bTree, prefix = "") {
    const read = (id) => {
      const t = id ? store.tree(id) : [];
      if (!t) throw Object.assign(new Error(`a folder of it (${id.slice(0, 7)}) can't be read`), { missingTree: id });
      return t;
    };
    const a = new Map(read(aTree).map((e) => [e.name, e]));
    const b = new Map(read(bTree).map((e) => [e.name, e]));
    const out = [];
    for (const name of [...new Set([...a.keys(), ...b.keys()])].sort()) {
      const x = a.get(name), y = b.get(name);
      if (x && y && x.id === y.id) continue;
      const path = prefix + name;
      if ((x && x.type === "tree") || (y && y.type === "tree")) {
        out.push(...diffTrees(store, x && x.type === "tree" ? x.id : null, y && y.type === "tree" ? y.id : null, path + "/"));
        if (x && x.type !== "tree") out.push({ path, status: "deleted", a: x.id, b: null });
        if (y && y.type !== "tree") out.push({ path, status: "added", a: null, b: y.id });
      } else out.push({ path, status: !x ? "added" : !y ? "deleted" : "modified", a: x ? x.id : null, b: y ? y.id : null });
    }
    return out;
  }

  // ---- line diff (Myers) ---------------------------------------------------------

  /**
   * [["", line] | ["add", line] | ["del", line]] or null if the files differ
   * too much to show: more than `maxLines` lines in all, more than `maxEdits`
   * edits, or more than `maxWork` steps (HV-48: memory O(maxEdits²), time
   * bounded by `maxWork`).
   */
  function diffLines(aText, bText, maxEdits = 4000, maxLines = 50_000, maxWork = 20_000_000) {
    const a = aText === "" ? [] : aText.replace(/\n$/, "").split("\n");
    const b = bText === "" ? [] : bText.replace(/\n$/, "").split("\n");
    const n = a.length, m = b.length, max = n + m, offset = max + 1;
    if (max > maxLines) return null;
    const v = new Int32Array(2 * max + 3);
    // trace[d]: v before step d, only the band step d reads (k in -d-1 … d+1, at k + d + 1)
    const trace = [];
    let found = false, work = 0;
    for (let d = 0; d <= Math.min(max, maxEdits) && !found; d++) {
      trace.push(v.slice(offset - d - 1, offset + d + 2));
      for (let k = -d; k <= d; k += 2) {
        let x = k === -d || (k !== d && v[offset + k - 1] < v[offset + k + 1]) ? v[offset + k + 1] : v[offset + k - 1] + 1;
        let y = x - k;
        const x0 = x;
        while (x < n && y < m && a[x] === b[y]) { x++; y++; }
        v[offset + k] = x;
        if ((work += 1 + x - x0) > maxWork) return null;
        if (x >= n && y >= m) { found = true; break; }
      }
    }
    if (!found) return null;
    const out = [];
    let x = n, y = m;
    for (let d = trace.length - 1; d >= 0; d--) {
      const vd = trace[d], k = x - y, at = (k) => vd[k + d + 1];
      const prevK = k === -d || (k !== d && at(k - 1) < at(k + 1)) ? k + 1 : k - 1;
      const px = at(prevK), py = px - prevK;
      while (x > px && y > py) out.push(["", a[--x]]), y--;
      if (d > 0) { if (x === px) out.push(["add", b[--y]]); else out.push(["del", a[--x]]); }
    }
    out.reverse();
    return compactDiff(a, b, out, maxWork - work) || out;
  }

  // ---- git's change compaction and indent heuristic (HV-111) -------------------------------------
  //
  // Where a group of added or deleted lines could sit in more than one place (the lines just
  // past one end equal those at the other), Myers picks one arbitrarily; git slides each group
  // as far down as it goes, lines it up with a group on the other side if it can, and otherwise
  // picks the place whose two ends read best by blank lines and indentation (xdiff/xdiffi.c,
  // xdl_change_compact with XDF_INDENT_HEURISTIC, git's default since 2.14). Ported here so the
  // page's diffs and blame put a function's "}" and the blank line around it where git does.

  const MAX_INDENT = 200, MAX_BLANKS = 20, INDENT_HEURISTIC_MAX_SLIDING = 100, INDENT_WEIGHT = 60;
  const START_OF_FILE_PENALTY = 1, END_OF_FILE_PENALTY = 21, TOTAL_BLANK_WEIGHT = -30, POST_BLANK_WEIGHT = 6;
  const RELATIVE_INDENT_PENALTY = -4, RELATIVE_INDENT_WITH_BLANK_PENALTY = 10;
  const RELATIVE_OUTDENT_PENALTY = 24, RELATIVE_OUTDENT_WITH_BLANK_PENALTY = 17;
  const RELATIVE_DEDENT_PENALTY = 23, RELATIVE_DEDENT_WITH_BLANK_PENALTY = 17;

  /** A line's indent (a tab to the next multiple of 8, capped at 200), or -1 for a blank line: get_indent. */
  function indentOf(line) {
    let ret = 0;
    for (let i = 0; i < line.length; i++) {
      const c = line.charCodeAt(i);
      if (c !== 32 && (c < 9 || c > 13)) return ret;
      if (c === 32) ret += 1;
      else if (c === 9) ret += 8 - (ret % 8);
      if (ret >= MAX_INDENT) return MAX_INDENT;
    }
    return -1;
  }

  /**
   * `ops` (diffLines' own) with its groups placed as git places them, deletions before additions
   * in each change; null if it took more than `budget` steps or the two sides fell out of step
   * (then diffLines keeps Myers' placement, which is as short and as correct).
   */
  function compactDiff(a, b, ops, budget) {
    if (!ops.some(([k]) => k)) return ops;
    // rchg as xdiff has it: changed[i + 1] for line i, a 0 on either side as the ends
    const ra = new Uint8Array(a.length + 2), rb = new Uint8Array(b.length + 2);
    let ai = 0, bi = 0;
    for (const [k] of ops) {
      if (k === "del") ra[++ai] = 1;
      else if (k === "add") rb[++bi] = 1;
      else { ai++; bi++; }
    }
    const steps = { left: budget };
    try {
      compactSide(a, ra, rb, b.length, steps);
      compactSide(b, rb, ra, a.length, steps);
    } catch (e) {
      if (e === OUT_OF_STEP) return null;
      throw e;
    }
    const out = [];
    ai = 0; bi = 0;
    while (ai < a.length || bi < b.length) {
      if (ai < a.length && ra[ai + 1]) out.push(["del", a[ai++]]);
      else if (bi < b.length && rb[bi + 1]) out.push(["add", b[bi++]]);
      else if (ai < a.length && bi < b.length && a[ai] === b[bi]) { out.push(["", a[ai]]); ai++; bi++; }
      else return null;
    }
    return out;
  }

  const OUT_OF_STEP = new Error("diff groups out of step");

  /** xdl_change_compact for one side: `x` its lines, `r` its changed marks, `ro`/`no` the other side's. */
  function compactSide(x, r, ro, no, steps) {
    const n = x.length;
    const indents = new Int16Array(n).fill(-2);
    const indent = (i) => (indents[i] === -2 ? (indents[i] = indentOf(x[i])) : indents[i]);
    const step = () => { if (--steps.left < 0) throw OUT_OF_STEP; };
    const fail = () => { throw OUT_OF_STEP; };
    // a group: lines start … end - 1 changed (empty when start === end), in x (g) and the other side (go)
    const g = { start: 0, end: 0 }, go = { start: 0, end: 0 };
    while (r[g.end + 1]) g.end++;
    while (ro[go.end + 1]) go.end++;
    const next = (rr, nr, gg) => {
      if (gg.end === nr) return false;
      gg.start = gg.end = gg.end + 1;
      while (rr[gg.end + 1]) gg.end++;
      return true;
    };
    const previous = (rr, gg) => {
      if (gg.start === 0) return false;
      gg.start = gg.end = gg.start - 1;
      while (rr[gg.start]) gg.start--;
      return true;
    };
    const slideDown = () => {
      step();
      if (g.end < n && x[g.start] === x[g.end]) {
        r[++g.start] = 0;
        r[++g.end] = 1;
        while (r[g.end + 1]) g.end++;
        return true;
      }
      return false;
    };
    const slideUp = () => {
      step();
      if (g.start > 0 && x[g.start - 1] === x[g.end - 1]) {
        r[g.start--] = 1;
        r[g.end--] = 0;
        while (r[g.start]) g.start--;
        return true;
      }
      return false;
    };
    // the badness of splitting before line `split`: measure_split and score_add_split
    const scoreSplit = (split, s) => {
      step();
      const eof = split >= n, ind = eof ? -1 : indent(split);
      let preBlank = 0, preIndent = -1;
      for (let i = split - 1; i >= 0; i--) {
        preIndent = indent(i);
        if (preIndent !== -1) break;
        if (++preBlank === MAX_BLANKS) { preIndent = 0; break; }
      }
      let postBlank = 0, postIndent = -1;
      for (let i = split + 1; i < n; i++) {
        postIndent = indent(i);
        if (postIndent !== -1) break;
        if (++postBlank === MAX_BLANKS) { postIndent = 0; break; }
      }
      if (preIndent === -1 && preBlank === 0) s.penalty += START_OF_FILE_PENALTY;
      if (eof) s.penalty += END_OF_FILE_PENALTY;
      const post = ind === -1 ? 1 + postBlank : 0, total = preBlank + post, anyBlanks = total !== 0;
      s.penalty += TOTAL_BLANK_WEIGHT * total + POST_BLANK_WEIGHT * post;
      const at = ind !== -1 ? ind : postIndent;
      s.indent += at;
      if (at === -1 || preIndent === -1 || at === preIndent) return;
      if (at > preIndent) s.penalty += anyBlanks ? RELATIVE_INDENT_WITH_BLANK_PENALTY : RELATIVE_INDENT_PENALTY;
      else if (postIndent !== -1 && postIndent > at) s.penalty += anyBlanks ? RELATIVE_OUTDENT_WITH_BLANK_PENALTY : RELATIVE_OUTDENT_PENALTY;
      else s.penalty += anyBlanks ? RELATIVE_DEDENT_WITH_BLANK_PENALTY : RELATIVE_DEDENT_PENALTY;
    };
    const cmp = (s1, s2) => INDENT_WEIGHT * Math.sign(s1.indent - s2.indent) + (s1.penalty - s2.penalty);

    for (;;) {
      if (g.end !== g.start) {
        let groupSize, earliestEnd, endMatchingOther;
        // slide up, then down as far as it goes, merging with the groups it meets, until it stops growing
        do {
          groupSize = g.end - g.start;
          endMatchingOther = -1;
          while (slideUp()) if (!previous(ro, go)) fail();
          earliestEnd = g.end;
          if (go.end > go.start) endMatchingOther = g.end;
          while (slideDown()) {
            if (!next(ro, no, go)) fail();
            if (go.end > go.start) endMatchingOther = g.end;
          }
        } while (groupSize !== g.end - g.start);
        if (g.end === earliestEnd) {
          // it can't move
        } else if (endMatchingOther !== -1) {
          // back up to the last place it lines up with a change on the other side
          while (go.end === go.start) {
            if (!slideUp()) fail();
            if (!previous(ro, go)) fail();
          }
        } else {
          // the indent heuristic: of the places it can be (the last 100 at most), the one whose two ends score best
          let shift = Math.max(earliestEnd, g.end - groupSize - 1, g.end - INDENT_HEURISTIC_MAX_SLIDING);
          let best = -1, bestScore = null;
          for (; shift <= g.end; shift++) {
            const score = { indent: 0, penalty: 0 };
            scoreSplit(shift, score);
            scoreSplit(shift - groupSize, score);
            if (best === -1 || cmp(score, bestScore) <= 0) { bestScore = score; best = shift; }
          }
          while (g.end > best) {
            if (!slideUp()) fail();
            if (!previous(ro, go)) fail();
          }
        }
      }
      if (!next(r, n, g)) break;
      if (!next(ro, no, go)) fail();
    }
  }

  /** Diff lines grouped into hunks with `context` lines around changes: [["hunk", "@@ …"], …]. */
  function hunks(lines, context = 3) {
    const keep = new Uint8Array(lines.length);
    lines.forEach(([k], i) => { if (k) for (let j = Math.max(0, i - context); j <= Math.min(lines.length - 1, i + context); j++) keep[j] = 1; });
    const out = [];
    let aLine = 1, bLine = 1, inHunk = false;
    lines.forEach(([k, s], i) => {
      if (keep[i]) {
        if (!inHunk) { out.push(["hunk", `@@ -${aLine} +${bLine} @@`]); inHunk = true; }
        out.push([k, s]);
      } else inHunk = false;
      if (k !== "add") aLine++;
      if (k !== "del") bLine++;
    });
    return out;
  }

  // ---- combs (src/contracts/comb.zig) ---------------------------------------------------------

  function tar(files) {
    const w = new Bytes();
    for (const { name, data } of files) {
      const h = new Uint8Array(512);
      const put = (off, s) => { for (let i = 0; i < s.length; i++) h[off + i] = s.charCodeAt(i); };
      const octal = (v, width) => v.toString(8).padStart(width - 1, "0") + "\0";
      put(0, name);
      put(100, octal(0o644, 8)); put(108, octal(0, 8)); put(116, octal(0, 8));
      put(124, octal(data.length, 12)); put(136, octal(0, 12));
      put(148, "        "); put(156, "0"); put(257, "ustar\0"); put(263, "00");
      let sum = 0;
      for (const b of h) sum += b;
      put(148, sum.toString(8).padStart(6, "0") + "\0 ");
      w.raw(h).raw(data);
      if (data.length % 512) w.raw(new Uint8Array(512 - (data.length % 512)));
    }
    return w.raw(new Uint8Array(1024)).finish();
  }

  /** A valid .xz stream storing `data` uncompressed, as freenet-zig's xzStore. */
  function xzStore(data) {
    const w = new Bytes();
    const flags = Uint8Array.of(0x00, 0x01);
    w.raw(Uint8Array.of(0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00)).raw(flags).u32(crc32(flags));
    const blockStart = w.length;
    const header = Uint8Array.of(12 / 4 - 1, 0x00, 0x21, 0x01, 0x00, 0, 0, 0);
    w.raw(header).u32(crc32(header));
    const headerSize = w.length - blockStart;
    for (let off = 0; off < data.length; off += 0x10000) {
      const n = Math.min(0x10000, data.length - off);
      w.raw(Uint8Array.of(off === 0 ? 0x01 : 0x02, (n - 1) >> 8, (n - 1) & 0xff)).raw(data.subarray(off, off + n));
    }
    w.byte(0x00);
    const compressedSize = w.length - blockStart - headerSize;
    while ((w.length - blockStart) % 4) w.byte(0);
    w.u32(crc32(data));
    const index = new Bytes();
    index.byte(0x00).varint(1).varint(headerSize + compressedSize + 4).varint(data.length);
    while (index.length % 4) index.byte(0);
    const indexBytes = index.finish();
    w.raw(indexBytes).u32(crc32(indexBytes));
    const tail = new Uint8Array(6);
    new DataView(tail.buffer).setUint32(0, (indexBytes.length + 4) / 4 - 1, true);
    tail.set(flags, 4);
    return w.u32(crc32(tail)).raw(tail).raw(Uint8Array.of(0x59, 0x5a)).finish();
  }

  /** The comb state for a bundle and its pack index; its comb id is BLAKE3 of this. `page` is src/contracts/comb.html. */
  function combState(bundle, idx, page) {
    const archive = xzStore(tar([{ name: "index.html", data: utf8.encode(page) }, { name: "push.bundle", data: bundle }, { name: "push.idx", data: idx }]));
    const out = new Uint8Array(16 + archive.length);
    const dv = new DataView(out.buffer);
    dv.setUint32(12, archive.length >>> 0); // [u64 0][u64 len]: lengths stay under 4 GiB
    dv.setUint32(8, Math.floor(archive.length / 2 ** 32));
    out.set(archive, 16);
    return out;
  }

  // ---- source archives (HV-104; src/shared/source.zig, byte for byte) ----------------------------

  const SOURCE_MAX = 32 * 1024 * 1024; // the inner .tar.xz at most (source.zig max_archive)
  const SOURCE_MAX_BASE = 100 - ".tar.xz".length;

  /** `<name>-<tag>` as bytes: other than A-Z a-z 0-9 . _ - become "-", a leading "." too, cut to 93 bytes. */
  function sourceBase(name, tag) {
    const b = utf8.encode(`${name}-${tag}`).slice(0, SOURCE_MAX_BASE);
    for (let i = 0; i < b.length; i++) {
      const c = b[i];
      const ok = (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39) || c === 0x2e || c === 0x5f || c === 0x2d;
      if (!ok) b[i] = 0x2d;
    }
    if (b[0] === 0x2e) b[0] = 0x2d;
    return latin1(b); // plain ASCII now
  }

  function compareBytes(a, b) {
    const n = Math.min(a.length, b.length);
    for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  }

  /** A ustar header (source.zig appendHeader): name, prefix and link are bytes. */
  function sourceHeader(w, { name, prefix = new Uint8Array(0), mode, size, kind, link = new Uint8Array(0) }) {
    const h = new Uint8Array(512);
    const put = (off, s) => { for (let i = 0; i < s.length; i++) h[off + i] = s.charCodeAt(i); };
    const octal = (v, width) => v.toString(8).padStart(width - 1, "0") + "\0";
    h.set(name, 0);
    put(100, octal(mode, 8)); put(108, octal(0, 8)); put(116, octal(0, 8));
    put(124, octal(size, 12)); put(136, octal(0, 12));
    put(148, "        "); put(156, kind); h.set(link, 157);
    put(257, "ustar\0"); put(263, "00"); h.set(prefix, 345);
    let sum = 0;
    for (const b of h) sum += b;
    put(148, sum.toString(8).padStart(6, "0") + "\0");
    w.raw(h);
  }

  function sourceData(w, data) {
    w.raw(data);
    if (data.length % 512) w.raw(new Uint8Array(512 - (data.length % 512)));
  }

  /** "<length> <key>=<value>\n", the length counting itself (source.zig paxRecord). */
  function paxRecord(key, value) {
    const body = utf8.encode(` ${key}=`).length + value.length + 1;
    let digits = 1;
    for (;;) { const d = String(body + digits).length; if (d === digits) break; digits = d; }
    return concat([utf8.encode(`${body + digits} ${key}=`), value, Uint8Array.of(0x0a)]);
  }

  /** [name, prefix] for ustar, or null: whole when it fits, else split at the first "/" whose rest fits. */
  function ustarSplit(path) {
    if (path.length <= 100) return [path, new Uint8Array(0)];
    for (let i = 0; i < path.length; i++) {
      if (path[i] !== 0x2f) continue;
      if (i > 155) return null;
      const rest = path.length - i - 1;
      if (rest === 0) return null;
      if (rest <= 100) return [path.subarray(i + 1), path.subarray(0, i)];
    }
    return null;
  }

  /**
   * The inner tar (source.zig innerTar): `entries` [{ path (string), kind:
   * "file"|"executable"|"symlink", data (bytes; a link's target) }] under
   * `<base>/`, sorted by their paths' bytes.
   */
  function sourceTar(base, entries) {
    const sorted = entries.map((e) => ({ ...e, bytes: utf8.encode(`${base}/${e.path}`) })).sort((a, b) => compareBytes(a.bytes, b.bytes));
    const w = new Bytes();
    for (const e of sorted) {
      const path = e.bytes;
      const split = ustarSplit(path);
      const longLink = e.kind === "symlink" && e.data.length > 100;
      if (!split || longLink) {
        const recs = [];
        if (!split) recs.push(paxRecord("path", path));
        if (longLink) recs.push(paxRecord("linkpath", e.data));
        const pax = concat(recs);
        sourceHeader(w, { name: utf8.encode("PaxHeader"), mode: 0o644, size: pax.length, kind: "x" });
        sourceData(w, pax);
      }
      const [name, prefix] = split || [path.subarray(0, 100), new Uint8Array(0)];
      const link = e.kind === "symlink" ? (longLink ? e.data.subarray(0, 100) : e.data) : new Uint8Array(0);
      sourceHeader(w, {
        name, prefix, link,
        mode: e.kind === "executable" ? 0o755 : e.kind === "symlink" ? 0o777 : 0o644,
        size: e.kind === "symlink" ? 0 : e.data.length,
        kind: e.kind === "symlink" ? "2" : "0",
      });
      if (e.kind !== "symlink") sourceData(w, e.data);
    }
    return w.raw(new Uint8Array(1024)).finish();
  }

  /**
   * A tag's source archive (source.zig build): { state, file, size }, its
   * source id BLAKE3(state). `page` is src/shared/source.html (HIVE_SOURCE_PAGE).
   * Throws when the tree is over 32 MiB.
   */
  function sourceState(name, tag, entries, page) {
    const base = sourceBase(name, tag);
    const file = `${base}.tar.xz`;
    let total = 0;
    for (const e of entries) total += 1024 + e.data.length + utf8.encode(e.path).length;
    const tooBig = () => new Error(`The tag's files are over ${SOURCE_MAX >> 20} MiB: a source archive holds ${SOURCE_MAX >> 20} MiB at most.`);
    if (total > SOURCE_MAX) throw tooBig();
    const inner = xzStore(sourceTar(base, entries));
    if (inner.length > SOURCE_MAX) throw tooBig();
    const archive = xzStore(tar([{ name: "index.html", data: utf8.encode(page.split("{file}").join(file)) }, { name: file, data: inner }]));
    const out = new Uint8Array(16 + archive.length);
    const dv = new DataView(out.buffer);
    dv.setUint32(12, archive.length >>> 0);
    dv.setUint32(8, Math.floor(archive.length / 2 ** 32));
    out.set(archive, 16);
    return { state: out, file, size: inner.length };
  }

  /** { bundle, idx } inside a comb state (written by combState, checked by the node). */
  function combFiles(state) {
    const files = unpackStored(state);
    if (!files["push.bundle"] || !files["push.idx"]) throw new Error("comb: no push.bundle and push.idx inside");
    return { bundle: files["push.bundle"], idx: files["push.idx"] };
  }

  /** The files of a web-app state whose archive is a stored .xz around a tar (a comb, a chunk): { name: bytes }. */
  function unpackStored(state) {
    const dv = new DataView(state.buffer, state.byteOffset, state.byteLength);
    const metaLen = Number(dv.getBigUint64(0));
    const archiveLen = Number(dv.getBigUint64(8 + metaLen));
    const xz = state.subarray(16 + metaLen, 16 + metaLen + archiveLen);
    // stored xz: 12-byte stream header, 12-byte block header, then chunks
    const parts = [];
    let p = 24;
    for (;;) {
      const control = xz[p++];
      if (control === 0) break;
      if (control !== 1 && control !== 2) throw new Error("comb: compressed xz chunk");
      const n = ((xz[p] << 8) | xz[p + 1]) + 1;
      parts.push(xz.subarray(p + 2, p + 2 + n));
      p += 2 + n;
    }
    const tarBytes = concat(parts);
    const files = {};
    for (let pos = 0; pos + 512 <= tarBytes.length;) {
      const h = tarBytes.subarray(pos, pos + 512);
      if (h.every((b) => b === 0)) break;
      const name = latin1(h.subarray(0, h.indexOf(0)));
      const size = parseInt(latin1(h.subarray(124, 136)).replace(/\0.*$/, ""), 8);
      files[name] = tarBytes.subarray(pos + 512, pos + 512 + size);
      pos += 512 + Math.ceil(size / 512) * 512;
    }
    return files;
  }

  /** A pack entry's header: type and size, as git writes them. */
  function entryHead(type, size) {
    let c = (type << 4) | (size & 15);
    size = Math.floor(size / 16);
    const head = [];
    while (size > 0) { head.push(c | 0x80); c = size & 0x7f; size = Math.floor(size / 128); }
    head.push(c);
    return Uint8Array.from(head);
  }

  /**
   * One bundle with every object of `packs` ([{ pack, idx }]: pack bytes with
   * their trailer, and the .idx for them), for compaction (HV-07). Entries are
   * copied as they are, never recompressed; an OFS_DELTA becomes a REF_DELTA
   * (offsets change in the new pack; the compressed delta stays). An object in
   * several packs is kept once. A delta whose base is in none of `packs` is
   * written whole, from `resolve(id)` → { type, data } (uncompressed). No
   * prerequisites: the bundle stands alone. `refs` ([{ name, target }]) must
   * name objects in it. Returns { bundle, idx, ids, written }.
   * `prerequisites` (HV-113, [{ id, note }]): header lines kept from a thin
   * bundle made whole this way, for the order pushes are fetched in.
   */
  function compactPacks(format, packs, refs, resolve, only = null, prerequisites = []) {
    const hl = hexLen[format] / 2;
    const chosen = new Map(); // id -> { p, start, end }
    const parsed = packs.map(({ pack, idx }) => {
      const x = parseIdx(idx, format);
      const byOffset = new Map();
      for (let i = 0; i < x.n; i++) byOffset.set(x.offset(i), hex(x.name(i)));
      const offsets = [...byOffset.keys()].sort((a, b) => a - b);
      return { pack, byOffset, offsets };
    });
    for (const p of parsed) {
      p.offsets.forEach((start, i) => {
        const id = p.byOffset.get(start);
        if (only && !only.has(id)) return;
        if (!chosen.has(id)) chosen.set(id, { p, start, end: i + 1 < p.offsets.length ? p.offsets[i + 1] : p.pack.length - hl });
      });
    }
    if (only) for (const id of only) if (!chosen.has(id)) chosen.set(id, null); // in no pack here: written whole
    for (const r of refs) if (!chosen.has(r.target)) throw new Error(`${r.name} points to an object in none of the pushes`);

    const w = new Bytes();
    const ph = new Uint8Array(12);
    ph.set([0x50, 0x41, 0x43, 0x4b]);
    new DataView(ph.buffer).setUint32(4, 2);
    new DataView(ph.buffer).setUint32(8, chosen.size);
    w.raw(ph);
    let offset = 12, written = 0;
    const entries = [];
    for (const [id, at] of chosen) {
      const { p, start, end } = at || {};
      const h = at ? entryHeader(p.pack, start, hl) : null;
      const baseId = !h ? null : h.type === 6 ? p.byOffset.get(h.baseOffset) : h.baseId;
      if (h && (h.type === 6 || h.type === 7) && baseId === undefined) throw new Error("a delta's base isn't an object of its pack");
      let bytes;
      if (h && h.type < 6) bytes = p.pack.subarray(start, end);
      else if (h && chosen.get(baseId)) bytes = concat([entryHead(7, h.size), fromHex(baseId), p.pack.subarray(h.dataStart, end)]);
      else {
        const obj = resolve(id);
        if (!obj) throw new Error(`object ${id.slice(0, 7)} can't be read`);
        bytes = concat([entryHead(TYPE_NUMS[obj.type], obj.data.length), deflateStored(obj.data)]);
        written++;
      }
      entries.push({ id, offset, crc: crc32(bytes) });
      w.raw(bytes);
      offset += bytes.length;
    }
    const pack = w.finish();
    const trailer = fromHex(hashers[format](pack));
    return { bundle: concat([bundleHeader(format, prerequisites, refs), pack, trailer]), idx: writeIdx(format, entries, trailer), ids: [...chosen.keys()], written };
  }

  /**
   * A bundle's header (git's v2, or v3 for SHA-256): prerequisites
   * ([{ id, note }]) and refs ([{ name, target }]). HV-136: the page's small
   * push puts it on a pack made before its prerequisites were known (a pack
   * and its .idx don't depend on the header).
   */
  function bundleHeader(format, prerequisites, refs) {
    return utf8.encode([format === "sha1" ? "# v2 git bundle" : "# v3 git bundle", ...(format === "sha1" ? [] : [`@object-format=${format}`]),
      ...prerequisites.map((p) => `-${p.id} ${(p.note || "").replace(/[^\x20-\x7e]/g, "?")}`),
      ...refs.map((r) => `${r.target} ${r.name}`), "", ""].join("\n"));
  }

  /**
   * What a quick-browse snapshot of `commitId` holds (HV-09): the commit, its
   * trees (root first, then breadth-first) and, within `budget` bytes, the
   * root's README and then files up to `maxFile` bytes, breadth-first, from
   * those the store has read. Returns a Set of ids. Trees are read through
   * `store` (a lazy hive notes the misses and fetches them); files aren't.
   * It also holds up to `maxCommits` recent commits (`commitBudget` bytes),
   * newest first as `log` walks them, so the Commits view needs no push
   * (HV-28): commit objects only, from those the store has read.
   */
  function snapshotIds(store, commitId, { maxFile = 64 * 1024, budget = 4 * 1024 * 1024, maxCommits = 500, commitBudget = 256 * 1024, tags = [], tagBudget = 64 * 1024 } = {}) {
    const c = store.commit(commitId);
    if (!c) return null;
    const ids = new Set([commitId]);
    let used = store.get(commitId).data.length;
    const blobs = [];
    let level = [{ id: c.tree, depth: 0 }];
    while (level.length) {
      const next = [];
      for (const t of level) {
        const obj = store.get(t.id);
        if (!obj || used + obj.data.length > budget) continue;
        ids.add(t.id);
        used += obj.data.length;
        for (const e of store.tree(t.id)) {
          if (e.type === "tree") next.push({ id: e.id });
          else if (e.type === "blob") blobs.push({ id: e.id, readme: t.id === c.tree && /^readme(\.|$)/i.test(e.name) });
        }
      }
      level = next;
    }
    // recent commits, only those read already: walking into pushes not read
    // would fetch the whole history to store a snapshot
    const history = store.quiet(() => store.log(commitId, maxCommits));
    let commitBytes = 0;
    for (const h of history) {
      if (ids.has(h.id)) continue;
      const size = store.get(h.id).data.length;
      if (commitBytes + size > commitBudget || used + size > budget) break;
      ids.add(h.id);
      commitBytes += size;
      used += size;
    }
    // the hive's tags (HV-17), only those read already: each tag object on the
    // way and the commit it names, so the Tags view needs no push either
    let tagBytes = 0;
    const take = (id) => {
      if (ids.has(id)) return true;
      const o = store.get(id);
      if (!o || tagBytes + o.data.length > tagBudget || used + o.data.length > budget) return false;
      ids.add(id);
      tagBytes += o.data.length;
      used += o.data.length;
      return true;
    };
    store.quiet(() => {
      for (const target of tags) {
        const p = store.peel(target);
        if (![...p.tags.map((t) => t.id), ...(p.type === "commit" ? [p.id] : [])].every(take)) break;
      }
    });
    // files only from what's read already: one that isn't is big, or in the last snapshot
    // (which is read), so it isn't worth fetching a push to look at it
    for (const b of [...blobs.filter((x) => x.readme), ...blobs.filter((x) => !x.readme)]) {
      if (ids.has(b.id)) continue;
      // from the pack entry's header: big files aren't inflated to be skipped (HV-113: nor a chunk fetched for one)
      const size = store.quiet(() => store.sizeOf(b.id));
      if (size === null || size === undefined || size > maxFile || used + size > budget) continue;
      ids.add(b.id);
      used += size;
    }
    return ids;
  }

  /** A bundle holding `objects` ([{ type, data }]) and `refs` ([{ name, target }]), objects stored uncompressed. */
  function writeBundle(format, refs, objects, prerequisites = []) {
    const header = [format === "sha1" ? "# v2 git bundle" : "# v3 git bundle", ...(format === "sha1" ? [] : [`@object-format=${format}`]),
      ...prerequisites.map((id) => `-${id}`), ...refs.map((r) => `${r.target} ${r.name}`), "", ""].join("\n");
    const w = new Bytes();
    const ph = new Uint8Array(12);
    const dv = new DataView(ph.buffer);
    ph.set([0x50, 0x41, 0x43, 0x4b]); dv.setUint32(4, 2); dv.setUint32(8, objects.length);
    w.raw(ph);
    for (const { type, data } of objects) w.raw(entryHead(TYPE_NUMS[type], data.length)).raw(deflateStored(data));
    const pack = w.finish();
    const trailer = hashers[format](pack).match(/../g).map((h) => parseInt(h, 16));
    return concat([utf8.encode(header), pack, Uint8Array.from(trailer)]);
  }

  /**
   * A pull request's base and commits (HV-60): git's merge-base and
   * `into..tip`, over two stores (the target hive's and the branch's, often the
   * same). One walk, newest first by committer time (a heap, as `log`), paints
   * each commit with the side(s) that reach it: INTO from the target's tip,
   * TIP from the branch's. The first commit both reach is the base; it and its
   * ancestors are STALE, and the walk ends once only stale commits are left.
   * Every commit only the branch reaches, through any parent (a merge's second
   * one too), is the branch's own: `commits`, newest first, at most
   * `maxCommits` (`more` counts the rest seen).
   *
   * `commitOf(id, side)` reads a commit (null if not here: a miss, which the
   * caller's `need` fetches for). Bounded: at most LOG_PARENTS parents per
   * commit and `maxSteps` commits read; a walk cut short says so (`cut`), so
   * the page never shows a diff against nothing when the start is only far;
   * `missing` counts commits the walk wanted and didn't have.
   * No `intoTip` (a new target branch): every commit is the branch's, no base.
   * With `maxInto` (HV-61), the target's own commits too (those the branch
   * doesn't have, newest first, at most `maxInto`): `into`, `intoMore`.
   */
  function compareBranches(commitOf, intoTip, tip, { maxCommits = 250, maxSteps = 20000, maxInto = 0 } = {}) {
    const INTO = 1, TIP = 2, STALE = 4;
    const flags = new Map(), heap = [];
    let seq = 0, live = 0, steps = 0, base = null, more = 0, cut = false, missing = 0;
    const commits = [], into = [];
    let intoMore = 0;
    const before = (x, y) => x.time > y.time || (x.time === y.time && x.seq < y.seq);
    const push = (id, f, time) => {
      const e = { id, f, time, seq: seq++ };
      if (!(f & STALE)) live++;
      let i = heap.push(e) - 1;
      while (i > 0) { const up = (i - 1) >> 1; if (!before(e, heap[up])) break; heap[i] = heap[up]; i = up; }
      heap[i] = e;
    };
    const pop = () => {
      const top = heap[0], last = heap.pop();
      if (heap.length) {
        let i = 0;
        for (;;) {
          const l = 2 * i + 1, r = l + 1;
          let m = l < heap.length && before(heap[l], last) ? l : -1;
          if (r < heap.length && before(heap[r], m < 0 ? last : heap[l])) m = r;
          if (m < 0) break;
          heap[i] = heap[m]; i = m;
        }
        heap[i] = last;
      }
      if (!(top.f & STALE)) live--;
      return top;
    };
    const timeOf = (id, f) => { const c = commitOf(id, f & TIP ? "tip" : "into"); return c ? c.committer.time : 0; };
    const paint = (id, f) => {
      const had = flags.get(id) || 0, now = had | f;
      if (now === had) return;
      flags.set(id, now);
      push(id, now, timeOf(id, now));
    };
    if (intoTip === tip) return { base: tip, commits: [], more: 0, cut: false, missing: 0, into: [], intoMore: 0 };
    paint(tip, TIP);
    if (intoTip) paint(intoTip, INTO);
    while (live > 0) {
      const e = pop();
      const f = flags.get(e.id);
      if (e.f !== f) continue; // painted again since: a newer entry carries its flags
      if (++steps > maxSteps) { cut = true; break; }
      let pass = f;
      if ((f & (INTO | TIP)) === (INTO | TIP) && !(f & STALE)) {
        if (!base) base = e.id;
        pass = f | STALE;
        flags.set(e.id, pass);
      } else if (f === TIP) {
        if (commits.length < maxCommits) { const c = commitOf(e.id, "tip"); if (c) commits.push(c); }
        else more++;
      } else if (f === INTO && maxInto) {
        if (into.length < maxInto) { const c = commitOf(e.id, "into"); if (c) into.push(c); }
        else intoMore++;
      }
      const c = commitOf(e.id, f & TIP ? "tip" : "into");
      if (!c) { missing++; continue; } // not here (yet): the caller fetches and walks again
      const parents = c.parents.length > LOG_PARENTS ? c.parents.slice(0, LOG_PARENTS) : c.parents;
      for (const p of parents) paint(p, pass);
    }
    // a commit painted TIP early and reached from INTO later isn't the branch's own
    const own = commits.filter((c) => flags.get(c.id) === TIP);
    return { base, commits: own, more, cut, missing, into: into.filter((c) => flags.get(c.id) === INTO), intoMore };
  }

  // ---- copies of a branch's commits (HV-61: git cherry) ------------------------------

  /**
   * Which of a branch's commits the target already has as a copy (cherry-picked
   * or rebased: another id, the same change), as `git cherry` finds them: by
   * patch id, a hash of the commit's diff against its first parent with hunk
   * line numbers left out and all whitespace taken out of every line (`git
   * patch-id --stable`'s rules; not its bytes). Merges have none, as in git.
   *
   * `branch` and `into` are commits (compareBranches' `commits` and `into`);
   * `readBranch` and `readInto` read their commits, trees and blobs ({ commit,
   * tree, blob, sizeOf }). The changed paths come first, from the trees alone
   * (git's header-only id): only commits whose paths match one on the other
   * side read their files. Bounded: at most `maxBranch` and `maxInto` commits,
   * `commitBytes` of files per commit (HV-48), `fileBytes` per file and
   * `maxBytes` in all; a commit that couldn't be compared is `unchecked`,
   * never "not a copy".
   *
   * Returns { copies: Map(branch id -> the target's commit id), unchecked:
   * [branch ids], intoCut: the target had more commits than were checked,
   * intoLost: the target's commits whose trees weren't here }.
   */
  function findCopies(readBranch, readInto, branch, into, { maxBranch = 250, maxInto = 1000, commitBytes = 8_000_000, fileBytes = 2_000_000, maxBytes = 32_000_000 } = {}) {
    let left = maxBytes;
    const copies = new Map(), unchecked = [];
    const own = (list, max) => list.slice(0, max).filter((c) => c.parents.length <= 1);
    // the files a commit changes, from its trees: [{ path, status, a, b }], or null if part of it isn't here
    const changes = (read, c) => {
      let lost = false;
      const store = { tree: (id) => { const t = read.tree(id); if (!t) lost = true; return t || []; } };
      const parent = c.parents.length ? read.commit(c.parents[0]) : null;
      if (c.parents.length && !parent) return null;
      const files = diffTrees(store, parent ? parent.tree : null, c.tree);
      return lost ? null : files;
    };
    const keyOf = (files) => files.map((f) => f.path).join("\0");
    // the patch id of a commit's changes, "" for none, null when it couldn't be read or diffed
    const idOf = (read, files) => {
      let budget = Math.min(commitBytes, left);
      const parts = [];
      for (const f of files) {
        const sa = f.a ? read.sizeOf(f.a) : 0, sb = f.b ? read.sizeOf(f.b) : 0;
        if (sa === undefined || sb === undefined) return null; // HV-113: a size not read yet (noted): not the file to learn it
        if ((sa !== null && sb !== null) && (sa + sb >= fileBytes || sa + sb > budget)) return null;
        const a = f.a ? read.blob(f.a) : new Uint8Array(0), b = f.b ? read.blob(f.b) : new Uint8Array(0);
        if (!a || !b) return null;
        budget -= a.length + b.length;
        left -= a.length + b.length;
        if (budget < 0 || a.length + b.length >= fileBytes) return null;
        parts.push(`${f.status} ${f.path}`);
        const binary = a.subarray(0, 8000).includes(0) || b.subarray(0, 8000).includes(0); // as the page tells it
        if (binary) { parts.push(`binary ${f.a || "-"} ${f.b || "-"}`); continue; }
        const lines = diffLines(text(a), text(b));
        if (!lines) return null;
        for (const [k, line] of hunks(lines)) if (k !== "hunk") parts.push((k === "add" ? "+" : k === "del" ? "-" : " ") + line.replace(/\s+/g, ""));
      }
      return parts.length ? sha1(utf8.encode(parts.join("\n"))) : "";
    };
    // the target's commits by changed paths; their patch ids only when a branch commit shares the paths
    const byKey = new Map();
    let intoLost = 0;
    for (const c of own(into, maxInto)) {
      const files = changes(readInto, c);
      if (!files) { intoLost++; continue; } // not here: the page says copies may be missed
      if (!files.length) continue;
      const k = keyOf(files);
      if (!byKey.has(k)) byKey.set(k, []);
      byKey.get(k).push({ c, files, id: undefined });
    }
    for (const c of own(branch, maxBranch)) {
      const files = changes(readBranch, c);
      if (!files) { unchecked.push(c.id); continue; }
      const alike = files.length ? byKey.get(keyOf(files)) : null;
      if (!alike) continue; // no target commit changes the same files: not a copy
      const id = left > 0 ? idOf(readBranch, files) : null;
      if (id === null) { unchecked.push(c.id); continue; }
      if (id === "") continue;
      let found = null, unsure = false;
      for (const x of alike) {
        if (x.id === undefined) x.id = left > 0 ? idOf(readInto, x.files) : null;
        if (x.id === id) { found = x.c.id; break; }
        if (x.id === null) unsure = true;
      }
      if (found) copies.set(c.id, found);
      else if (unsure) unchecked.push(c.id);
    }
    return { copies, unchecked, intoCut: into.length > maxInto, intoLost };
  }

  return {
    compareBranches, findCopies,
    parseBundle, ObjectStore, combState, combFiles, writeBundle, writeIdx, parseIdx, compactPacks, bundleHeader, snapshotIds,
    sourceState, sourceBase, SOURCE_MAX,
    diffTrees, diffLines, hunks, inflateZlib, applyDelta, parseTag,
    commitSignature, tagSignature, parseSshSignature, sshSignedData, verifySsh,
    sha1, sha256, crc32, hex, concat, utf8, text, latin1, fromHex, tar, xzStore, deflateStored, entryHead, unpackStored,
  };
})();
