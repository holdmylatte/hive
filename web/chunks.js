// Chunked pushes (HV-112, HV-113): the page's twin of src/shared/chunks.zig.
// A push over a comb's 20 MiB is one git bundle cut by bytes into chunks, each
// in its own immutable `chunk` contract, and listed in the hive by a manifest
// that is an ordinary comb: a bundle whose only ref, `refs/hive/chunks`, names
// one blob, the manifest's text:
//
//     hive-chunks-v1
//     bundle <bytes> <BLAKE3 hex of the whole bundle>
//     index <bytes> <BLAKE3 hex of the pack index>
//     chunk <chunk id hex> <bytes>      the bundle's bytes, in order
//     ichunk <chunk id hex> <bytes>     the pack index's bytes, in order
//     parity <chunk id hex> <bytes>     parity chunks (HV-115): none, or 2 per group
//     (an empty line)
//     <the big bundle's own header, verbatim, through its "\n\n">
//
// The rules (what a reader refuses, the line kinds it skips, the groups parity
// is made over) are at the top of chunks.zig; this file follows them line for
// line, and tests/chunks_test.js pins the same texts and bytes as its tests.
//
// Also here: `ChunkedPack`, a chunked push's pack as the page reads it, a few
// chunks in memory at a time (git.js ObjectStore.addLazyPack).
//
// Defines one global, HiveChunks. Needs HiveGit and HiveParity.
"use strict";

const HiveChunks = (() => {
  const G = HiveGit, P = HiveParity;
  const MAGIC = "hive-chunks-v1\n";
  const MANIFEST_REF = "refs/hive/chunks";
  const MAX_CHUNK = 20 * 1024 * 1024; // a chunk's bytes at most (the contract's)
  const DEFAULT_CHUNK = 4 * 1024 * 1024; // a chunk's bytes at most as a push is cut (`cut`)
  const MAX_CHUNKS = 4096; // `chunk` and `ichunk` lines together
  const MAX_HEADER = 1024 * 1024;
  const MAX_PARITY = P.GROUP_PARITY * Math.ceil(MAX_CHUNKS / P.GROUP_DATA);
  const MAX_MANIFEST = 2 * 1024 * 1024;
  const BUNDLE_V2 = "# v2 git bundle\n";
  const MANIFEST_HEADER_LEN = BUNDLE_V2.length + 40 + 1 + MANIFEST_REF.length + 2;

  const invalid = (why) => Object.assign(new Error(`not a list of a push's chunks: ${why}`), { invalidManifest: true });
  const bytesOf = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0)); // a string of bytes (latin1)

  // ---- the manifest ---------------------------------------------------------

  /**
   * A git bundle's header, through its "\n\n", read line by line as git.js
   * `parseBundle` reads one (HV-141; chunks.zig validHeader): every id hex
   * of the format's length, at least one ref, no name in place of an id.
   */
  function validHeader(h) {
    if (h.length > MAX_HEADER || h.length < BUNDLE_V2.length + 1) return false;
    const s = G.latin1(h);
    if (!s.startsWith(BUNDLE_V2) && !s.startsWith("# v3 git bundle\n")) return false;
    if (s.indexOf("\n\n") !== s.length - 2) return false;
    try { G.parseBundle(h, true); } catch { return false; }
    return true;
  }

  /** The longest chunk of group `g`: its parity chunks' length. */
  function groupLen(m, g) {
    const data = [...m.chunks, ...m.ichunks], gr = P.group(data.length, g);
    let longest = 0;
    for (let i = gr.first; i < gr.first + gr.len; i++) longest = Math.max(longest, data[i].len);
    return longest;
  }

  /** Whether `m` is one `parse` gives (chunks.zig `valid`). */
  function valid(m) {
    if (!validHeader(m.header)) return false;
    if (!m.chunks.length || !m.ichunks.length || m.chunks.length + m.ichunks.length > MAX_CHUNKS) return false;
    const sum = (list) => list.reduce((n, p) => (n < 0 || !(p.len >= 1 && p.len <= MAX_CHUNK) ? -1 : n + p.len), 0);
    if (sum(m.chunks) !== m.bundleLen || m.header.length >= m.bundleLen) return false;
    if (sum(m.ichunks) !== m.indexLen) return false;
    const parity = m.parity || [];
    if (!parity.length) return true;
    if (parity.length !== P.GROUP_PARITY * P.groupCount(m.chunks.length + m.ichunks.length)) return false;
    return parity.every((p, i) => p.len === groupLen(m, Math.floor(i / P.GROUP_PARITY)));
  }

  /**
   * The manifest's text (bytes) for { bundleLen, bundleHash, indexLen,
   * indexHash, chunks, ichunks, parity ([{ id, len }], ids and hashes 64
   * lowercase hex), header (bytes) }.
   */
  function write(m) {
    if (!valid(m)) throw invalid("it doesn't follow the rules");
    const lines = [MAGIC, `bundle ${m.bundleLen} ${m.bundleHash}\n`, `index ${m.indexLen} ${m.indexHash}\n`,
      ...m.chunks.map((p) => `chunk ${p.id} ${p.len}\n`), ...m.ichunks.map((p) => `ichunk ${p.id} ${p.len}\n`),
      ...(m.parity || []).map((p) => `parity ${p.id} ${p.len}\n`), "\n"];
    return G.concat([bytesOf(lines.join("")), m.header]);
  }

  /** Decimal, no sign, no leading zero, at most what MAX_CHUNKS chunks hold. */
  function number(digits) {
    if (!/^[1-9][0-9]{0,11}$/.test(digits)) throw invalid("a number");
    const n = Number(digits);
    if (n > MAX_CHUNKS * MAX_CHUNK) throw invalid("a number");
    return n;
  }
  const hash = (hex) => { if (!/^[0-9a-f]{64}$/.test(hex)) throw invalid("an id"); return hex; };
  /** " <id hex> <bytes>": a line after its kind. */
  function pieceOf(rest) {
    if (rest.length < 67 || rest[0] !== " " || rest[65] !== " ") throw invalid("a chunk's line");
    return { id: hash(rest.slice(1, 65)), len: number(rest.slice(66)) };
  }

  /** Reads a manifest's text (bytes), with every check of chunks.zig `parse`. Throws (`invalidManifest`). */
  function parse(text) {
    if (text.length > MAX_MANIFEST) throw invalid("too long");
    const s = G.latin1(text);
    if (!s.startsWith(MAGIC)) {
      // a later format (chunks.zig `newer`): the answer is a newer page, not that the push is broken
      if (s.startsWith(MAGIC.slice(0, -2))) throw Object.assign(new Error("it's stored in a way this page doesn't read yet: a newer Hive made it (reload the page for the newest)"), { invalidManifest: true, newer: true });
      throw invalid("its first line");
    }
    let pos = MAGIC.length;
    const line = () => {
      const end = s.indexOf("\n", pos);
      if (end < 0) throw invalid("a line without its end");
      const l = s.slice(pos, end);
      pos = end + 1;
      return l;
    };
    const total = (prefix) => {
      const l = line();
      if (!l.startsWith(prefix)) throw invalid(`no ${prefix.trim()} line`);
      const rest = l.slice(prefix.length), sp = rest.indexOf(" ");
      if (sp < 0) throw invalid(`the ${prefix.trim()} line`);
      return { len: number(rest.slice(0, sp)), id: hash(rest.slice(sp + 1)) };
    };
    const bundle = total("bundle "), index = total("index ");
    const chunks = [], ichunks = [], parity = [];
    for (;;) {
      const l = line();
      if (l === "") break;
      const sp = l.indexOf(" "), kind = sp < 0 ? l : l.slice(0, sp);
      if (!/^[a-z][a-z0-9-]*$/.test(kind)) throw invalid("a line that doesn't start with a kind");
      if (kind === "chunk") {
        if (ichunks.length + parity.length > 0 || chunks.length === MAX_CHUNKS) throw invalid("its chunk lines");
        chunks.push(pieceOf(l.slice(kind.length)));
      } else if (kind === "ichunk") {
        if (parity.length > 0 || chunks.length + ichunks.length === MAX_CHUNKS) throw invalid("its ichunk lines");
        ichunks.push(pieceOf(l.slice(kind.length)));
      } else if (kind === "parity") {
        if (parity.length === MAX_PARITY) throw invalid("its parity lines");
        parity.push(pieceOf(l.slice(kind.length)));
      } else if (kind === "bundle" || kind === "index") throw invalid("the totals stand once, at the top");
      // else a kind this reader doesn't know (HV-115): skipped
    }
    const m = { bundleLen: bundle.len, bundleHash: bundle.id, indexLen: index.len, indexHash: index.id, chunks, ichunks, parity, header: text.subarray(pos) };
    if (!valid(m)) throw invalid("it doesn't follow the rules");
    return m;
  }

  // ---- the manifest's bundle ----------------------------------------------

  /**
   * The git bundle a manifest comb holds for the manifest `text` (bytes): one
   * ref, `refs/hive/chunks`, naming a blob with the text, the pack's only
   * object, deflated as stored blocks. The same bytes as chunks.zig makes.
   */
  function manifestBundle(text) {
    const id = G.sha1(G.concat([G.utf8.encode(`blob ${text.length}\0`), text]));
    const head = new Uint8Array(12);
    head.set([0x50, 0x41, 0x43, 0x4b]);
    new DataView(head.buffer).setUint32(4, 2);
    new DataView(head.buffer).setUint32(8, 1);
    const pack = G.concat([head, G.entryHead(3, text.length), G.deflateStored(text)]);
    return G.concat([bytesOf(`${BUNDLE_V2}${id} ${MANIFEST_REF}\n\n`), pack, G.fromHex(G.sha1(pack))]);
  }

  /**
   * The manifest's text (bytes) when `bundle` (a comb's push.bundle) is a
   * manifest's; null when it's any other bundle. Throws (`invalidManifest`)
   * when it names `refs/hive/chunks` alone but isn't one blob with that id.
   */
  function manifestOf(bundle) {
    if (bundle.length <= MANIFEST_HEADER_LEN) return null;
    const head = G.latin1(bundle.subarray(0, MANIFEST_HEADER_LEN));
    if (!head.startsWith(BUNDLE_V2) || head.slice(BUNDLE_V2.length + 40) !== ` ${MANIFEST_REF}\n\n`) return null;
    const id = head.slice(BUNDLE_V2.length, BUNDLE_V2.length + 40);
    if (!/^[0-9a-f]{40}$/.test(id)) throw invalid("its bundle's ref");
    const pack = bundle.subarray(MANIFEST_HEADER_LEN);
    if (pack.length > MAX_MANIFEST + 64 * 1024 || pack.length < 12 + 20) throw invalid("its bundle's size");
    if (G.latin1(pack.subarray(0, 4)) !== "PACK") throw invalid("its bundle holds no pack"); // (as packindex.zig; a comb on a node always has one)
    if (new DataView(pack.buffer, pack.byteOffset, pack.byteLength).getUint32(8) !== 1) throw invalid("its bundle holds more than the list");
    const store = new G.ObjectStore("sha1");
    try { store.addPack(pack); } catch (e) { throw invalid(e.message); }
    const obj = store.objects.get(id);
    if (!obj || obj.type !== "blob" || obj.data.length > MAX_MANIFEST) throw invalid("its bundle's ref names something else");
    return obj.data;
  }

  // ---- a chunk's state (the chunk contract) ----------------------------------

  /** The state for a chunk's `bytes`; its id is BLAKE3 of the result. `page` is src/shared/chunk.html (HIVE_CHUNK_PAGE). */
  function chunkState(bytes, page) {
    const archive = G.xzStore(G.tar([{ name: "index.html", data: G.utf8.encode(page) }, { name: "chunk", data: bytes }]));
    const out = new Uint8Array(16 + archive.length);
    new DataView(out.buffer).setUint32(12, archive.length);
    out.set(archive, 16);
    return out;
  }

  /** The bytes inside a chunk state (as the contract lays it out); throws on anything else. */
  function chunkBytes(state) {
    let files;
    try { files = G.unpackStored(state); } catch (e) { throw new Error(`not a chunk: ${e.message}`); }
    const bytes = files.chunk;
    if (!bytes || !bytes.length || bytes.length > MAX_CHUNK) throw new Error("not a chunk: no bytes inside, or too many");
    return bytes;
  }

  // ---- a chunked push's pack, as the page reads it (HV-113) -------------------------

  /**
   * The pack of a chunked push, a few chunks in memory at a time. The
   * manifest `m` says where each of the bundle's chunks starts; `fetch(i)`
   * (the model's) resolves to bundle chunk `i`'s bytes, already checked
   * against its id and length (asked again, or rebuilt from parity, HV-115),
   * and rejects when it can't be had. Offsets here are the pack's: the
   * bundle's header comes before it in the first chunk(s).
   *
   * At most `maxBytes` of chunks are kept, the longest unused dropped first;
   * the chunks one read needs together always stay (a file bigger than the
   * budget is read whole all the same). A chunk that couldn't be had isn't
   * asked for again for `LOST_MS` (a view shows the rest meanwhile), then is.
   */
  const LOST_MS = 60_000;
  class ChunkedPack {
    constructor(m, fetch, { maxBytes = 12 * DEFAULT_CHUNK } = {}) {
      this.m = m;
      this.fetch = fetch;
      this.maxBytes = maxBytes;
      this.headerLength = m.header.length;
      this.packLength = m.bundleLen - m.header.length;
      this.starts = []; // each chunk's first byte in the bundle
      let at = 0;
      for (const p of m.chunks) { this.starts.push(at); at += p.len; }
      this.cache = new Map(); // chunk -> bytes, the least recently used first
      this.cacheBytes = 0;
      this.lost = new Map(); // chunk -> { message, at }: why it couldn't be had, and when
      this.loads = new Map(); // chunk -> the fetch under way
      this.fetched = 0; // chunks fetched so far (tests, and the page's notes)
    }

    /** The chunks the pack's bytes [start, end) lie in: [first, last]. */
    range(start, end) {
      const a = this.starts, at = (x) => {
        let lo = 0, hi = a.length;
        while (lo < hi) { const mid = (lo + hi) >>> 1; if (a[mid] <= x) lo = mid + 1; else hi = mid; }
        return lo - 1;
      };
      return [at(start + this.headerLength), at(Math.max(start, end - 1) + this.headerLength)];
    }

    /** The pack's bytes [start, end) when their chunks are in memory (a copy when they span two), else null. */
    span(start, end) {
      const [first, last] = this.range(start, end);
      for (let i = first; i <= last; i++) if (!this.cache.has(i)) return null;
      const from = start + this.headerLength, to = end + this.headerLength;
      for (let i = first; i <= last; i++) { const b = this.cache.get(i); this.cache.delete(i); this.cache.set(i, b); } // used now
      if (first === last) return this.cache.get(first).subarray(from - this.starts[first], to - this.starts[first]);
      const out = new Uint8Array(to - from);
      for (let i = first; i <= last; i++) {
        const b = this.cache.get(i), s = this.starts[i];
        const lo = Math.max(from, s), hi = Math.min(to, s + b.length);
        out.set(b.subarray(lo - s, hi - s), lo - from);
      }
      return out;
    }

    /** Why chunk `i` couldn't be had a moment ago, or null (never asked for, found, or long enough ago to ask again). */
    lostWhy(i) {
      const l = this.lost.get(i);
      if (!l) return null;
      if (Date.now() - l.at < LOST_MS) return l.message;
      this.lost.delete(i);
      return null;
    }

    /** Whether a chunk the bytes [start, end) lie in can't be had. */
    lostIn(start, end) {
      if (!this.lost.size) return false;
      const [first, last] = this.range(start, end);
      for (let i = first; i <= last; i++) if (this.lostWhy(i) !== null) return true;
      return false;
    }

    /** Brings the chunks of [start, end) into memory. Rejects (a lost miss, as git.js's) when one can't be had. */
    async load(start, end, progress = () => {}) {
      const [first, last] = this.range(start, end);
      for (let i = first; i <= last; i++) {
        const why = this.lostWhy(i);
        if (why !== null) throw Object.assign(new Error(why), { lazyMiss: true, lost: true });
        if (this.cache.has(i)) continue;
        let p = this.loads.get(i);
        if (!p) {
          p = this.fetch(i, progress);
          this.loads.set(i, p);
          const done = () => { if (this.loads.get(i) === p) this.loads.delete(i); };
          p.then(done, done);
        }
        let bytes;
        try { bytes = await p; } catch (e) {
          // HV-178: a read the page makes on its own, refused at its budget: not lost. Another
          // caller's read that joined it asks for the chunk itself.
          if (e.autoStop) { if (progress && progress.meter) throw e; i--; continue; }
          this.lost.set(i, { message: e.message, at: Date.now() });
          throw Object.assign(new Error(e.message), { lazyMiss: true, lost: true });
        }
        if (!this.cache.has(i)) { this.cache.set(i, bytes); this.cacheBytes += bytes.length; this.fetched++; }
      }
      // room again: the longest unused go, never the ones this read needs
      for (const [i, b] of this.cache) {
        if (this.cacheBytes <= this.maxBytes) break;
        if (i >= first && i <= last) continue;
        this.cache.delete(i);
        this.cacheBytes -= b.length;
      }
    }

    /** A chunk the page has anyway (one it just pushed, or rebuilt): no fetch for it later. */
    keep(i, bytes) {
      if (this.cache.has(i) || this.cacheBytes + bytes.length > this.maxBytes) return;
      this.cache.set(i, bytes);
      this.cacheBytes += bytes.length;
    }
  }

  /** How many chunks of `size` bytes at most hold `total` bytes. */
  const chunksFor = (total, size) => (total - (total % size)) / size + (total % size ? 1 : 0);

  /**
   * `total` bytes in `count` chunks as even as possible, the first
   * total mod count a byte longer (chunks.zig `Pieces`): [{ start, len }].
   */
  function pieces(total, count) {
    const base = (total - (total % count)) / count, extra = total % count, out = [];
    for (let i = 0, at = 0; i < count; i++) {
      const len = base + (i < extra ? 1 : 0);
      out.push({ start: at, len });
      at += len;
    }
    return out;
  }

  /**
   * How a push is cut into chunks (chunks.zig `cut`, "The cut" at its top: a
   * writer's rule, not the format's, and the git helper's too, so the same
   * bundle makes the same manifest from both): a bundle of `bundleLen` bytes
   * and its index of `indexLen`, in chunks of `size` bytes at most (bigger
   * only when the push wouldn't fit MAX_CHUNKS otherwise). Full groups of
   * chunks as equal as can be, so parity weighs a quarter and little more:
   * n chunks, the fewest at `size` raised to a multiple of 8; the least
   * chunk size at which both fit n; each cut evenly.
   * → { chunks, ichunks } ([{ start, len }] each), or null when the push is
   * too big for MAX_CHUNKS chunks of MAX_CHUNK.
   */
  function cut(bundleLen, indexLen, size = DEFAULT_CHUNK) {
    if (!(bundleLen > 0 && indexLen > 0 && size > 0 && size <= MAX_CHUNK)) throw new Error("not a push to cut");
    const fits = (s) => chunksFor(bundleLen, s) + chunksFor(indexLen, s);
    const n = Math.min(MAX_CHUNKS, P.GROUP_DATA * Math.ceil(fits(size) / P.GROUP_DATA));
    if (fits(MAX_CHUNK) > n) return null;
    let lo = 1, hi = MAX_CHUNK; // the least size at which both fit n chunks
    while (lo < hi) {
      const mid = lo + Math.floor((hi - lo) / 2);
      if (fits(mid) <= n) hi = mid; else lo = mid + 1;
    }
    const ni = chunksFor(indexLen, lo);
    return { chunks: pieces(bundleLen, Math.min(n - ni, bundleLen)), ichunks: pieces(indexLen, ni) };
  }

  return {
    MAGIC, MANIFEST_REF, MAX_CHUNK, DEFAULT_CHUNK, MAX_CHUNKS, MAX_HEADER, MAX_PARITY, MAX_MANIFEST,
    parse, write, valid, groupLen, manifestBundle, manifestOf, chunkState, chunkBytes, ChunkedPack, cut, pieces,
  };
})();
