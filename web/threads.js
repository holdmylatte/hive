// Issues and pull requests past the buzz's limit (HV-73): the buzz-thread
// and buzz-index contracts in the browser, the same text records as
// src/contracts/thread.zig and src/contracts/index.zig. The node checks signatures, work and the
// caps; the page formats records for the keeper to sign, stamps them with
// proof of work when the hive asks for it, reads the states, and knows when
// a part is full. `normalizeThread` and `normalizeIndex` are the contracts'
// merge rules without signatures or work, for the fake node and the tests
// (the page itself reads what the node normalized). Defines one global,
// HiveThreads. Needs hive.js, buzz.js, and freenet.js for BLAKE3.
"use strict";

const HiveThreads = (() => {
  const H = HiveRecords, B = HiveBuzz;
  const enc = new TextEncoder();
  const SIG_HEX = 128;
  const THREAD_TYPE = "buzz-thread", INDEX_TYPE = "buzz-index";
  // HV-160: 1.1.0–1.3.2's buzz-index, embedded in the site under this name (build.zig, index_v1.zig)
  const INDEX_V1_TYPE = "buzz-index-v1";
  const THREAD_HEADER = "hive-buzz-thread-v1", INDEX_HEADER = "hive-buzz-index-v1";
  const emptyThread = THREAD_HEADER + "\n", emptyIndex = INDEX_HEADER + "\n";

  // src/contracts/thread.zig
  const MAX_POSTS = 768, MAX_HIDES = 64, MAX_AUTHOR_POSTS = 256, MAX_AUTHOR_BYTES = 512 * 1024, MAX_STATE = 2 * 1024 * 1024;
  // src/contracts/index.zig
  const MAX_OPENS = 448, MAX_AUTHOR_OPENS = 32, MAX_ORPHANS = 64, MAX_INDEX_HIDES = 32, MAX_TAGS = 24, MAX_TAG_ID = 9999, MAX_TITLE = 256;
  // HV-160: other kinds kept (the owner's and mods'), and the longest one's unsigned part
  const MAX_OTHERS = 16, MAX_OTHER_LINE = 1024;
  // HV-174: edited titles kept in a part, the owner's and mods' first, then by line
  const MAX_TITLES = 96;
  // HV-167: links kept, from one signer (the owner and mods: no limit), and a relation word's length
  const MAX_LINKS = 128, MAX_SIGNER_LINKS = 32, MAX_REL = 16;
  // HV-175: the links one post writes (not a contract rule: the page's and the MCP's, views.zig
  // the same): at most POST_LINKS (one key's room in a part, so more could never all be kept), into
  // at most POST_LINK_REPOS repositories (this one counted), and into another repository only while
  // its proof of work is at most OTHER_LINK_BITS (about 9 s a link in the page, 2^20 tries of
  // about 9 µs; its owner may pick up to 32: about 10 hours)
  const POST_LINKS = 32, POST_LINK_REPOS = 8, OTHER_LINK_BITS = 20;
  // the kinds index.zig reads; any other is an "other" record, kept as written for a later release
  const INDEX_KINDS = ["open", "head", "title", "link", "hide", "mods"];
  // HV-160: what 1.1.0–1.3.2's buzz-index (buzz-index-v1) reads: it refuses a state with any other kind
  const V1_KINDS = ["open", "head", "hide", "mods"];
  // the old buzz (src/contracts/buzz.zig): full when a post no longer fits
  const BUZZ_MAX_POSTS = 768, BUZZ_MAX_STATE = 2 * 1024 * 1024;
  const MAX_LINE = 16 * 1024; // a record line's limit in every buzz contract: what "no room for one more" leaves
  const KINDS = ["issue", "pollen"];
  const STATUSES = ["open", "closed", "merged"];

  // ---- params ---------------------------------------------------------------------------

  /** A thread's part: buzz params ‖ thread id (32 bytes: its opening post's id) ‖ part (1 byte). */
  function threadParams(buzzParams, thread, part = 0) {
    if (!H.isHex(thread, 64) || !(Number.isInteger(part) && part >= 0 && part <= 255)) throw new Error("bad thread part");
    const out = new Uint8Array(buzzParams.length + 33);
    out.set(buzzParams);
    out.set(H.fromHex(thread), buzzParams.length);
    out[buzzParams.length + 32] = part;
    return out;
  }

  /** A part of the index: buzz params ‖ part (2 bytes, big-endian). */
  function indexParams(buzzParams, part = 0) {
    if (!(Number.isInteger(part) && part >= 0 && part <= 0xffff)) throw new Error("bad index part");
    const out = new Uint8Array(buzzParams.length + 2);
    out.set(buzzParams);
    out[buzzParams.length] = part >> 8;
    out[buzzParams.length + 1] = part & 0xff;
    return out;
  }

  /** The instance's difficulty: the byte before the series in the buzz params. */
  const difficultyOf = (buzzParams) => buzzParams[buzzParams.length - 2];

  /** What a record's work is counted on (src/contracts/buzzlines.zig workId): BLAKE3 of the message it's signed as. */
  const workId = (type, params, unsigned) => H.toHex(FreenetClient.util.blake3(enc.encode(`hive-v1 ${type} ${H.toHex(params)}\n${unsigned}`)));

  // ---- records -------------------------------------------------------------------------

  const tagList = (tags) => (tags && tags.length ? tags.join(",") : "-");

  /** The unsigned part of a record; byte-identical to index.zig's (open, head) and buzz.zig's (post, hide, mods). */
  function formatBody(b) {
    switch (b.kind) {
      case "open": return `open ${b.author} ${b.time} ${b.type} ${b.thread} ${b.nonce || 0} ${tagList(b.tags)} ${b.title}`;
      case "head": return `head ${b.signer} ${b.thread} ${b.seq} ${b.status} ${tagList(b.tags)}`;
      case "title": return `title ${b.signer} ${b.thread} ${b.seq} ${b.title}`;
      // HV-167: thread `thread` of repository `from` (null: this one) mentions this one's thread `to`
      case "link": return `link ${b.signer} ${b.time} ${b.from ? `${b.from.owner}/${b.from.name}` : "-"} ${b.thread} ${b.to} ${b.rel || "-"} ${b.nonce || 0}`;
      case "other": return `${b.type} ${b.signer}${b.rest ? ` ${b.rest}` : ""}`;
      default: return B.formatBody(b);
    }
  }

  /** Tag ids as the index keeps them: 1 to 9999, ascending, at most 24. */
  function validTags(tags) {
    if (tags.length > MAX_TAGS) return false;
    for (let i = 0; i < tags.length; i++) if (!(tags[i] >= 1 && tags[i] <= MAX_TAG_ID) || (i && tags[i - 1] >= tags[i])) return false;
    return true;
  }
  /** "-" or the ids; null when not canonical. */
  function parseTags(s) {
    if (s === "-") return [];
    if (typeof s !== "string" || !/^[1-9][0-9]{0,3}(,[1-9][0-9]{0,3})*$/.test(s)) return null;
    const tags = s.split(",").map(Number);
    return validTags(tags) ? tags : null;
  }
  /** Ids for an open or a head: the known ones, ascending. */
  const tagsFor = (ids) => [...new Set((ids || []).filter((x) => Number.isInteger(x) && x >= 1 && x <= MAX_TAG_ID))].sort((a, b) => a - b).slice(0, MAX_TAGS);

  /** A title's base64 (standard) of UTF-8, 1 to 256 bytes: cut at a character, never mid-way. */
  function encodeTitle(title) {
    let s = String(title || "").trim() || "(untitled)";
    while (enc.encode(s).length > MAX_TITLE) s = Array.from(s).slice(0, -1).join("");
    let bin = "";
    for (const b of enc.encode(s)) bin += String.fromCharCode(b);
    return btoa(bin);
  }

  /** Never throws: a title is whatever its author signed; bytes that aren't UTF-8 show as U+FFFD (step 3b). */
  function decodeTitle(b64) {
    try {
      return new TextDecoder("utf-8", { fatal: false }).decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))).slice(0, 256);
    } catch {
      return "";
    }
  }

  /** The decoded length of canonical base64 (padding only at the end), or -1. */
  function base64Len(s) {
    if (!s || s.length % 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return -1;
    try { atob(s); } catch { return -1; }
    const pad = s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0;
    return (s.length / 4) * 3 - pad;
  }

  const recordId = (unsigned) => B.postId(unsigned);

  /** A buzz-index line -> record (with `id`: BLAKE3 of its unsigned part, what hides name). Throws if not canonical. */
  function parseIndexLine(line) {
    const sig = line.slice(-SIG_HEX);
    const unsigned = line.slice(0, -SIG_HEX - 1);
    const f = unsigned.split(" ");
    let r;
    if (f[0] === "open" && f.length === 8) {
      r = { kind: "open", author: f[1], time: H.int(f[2]), type: f[3], thread: f[4], nonce: H.int(f[5]), tags: parseTags(f[6]), title: f[7] };
      const n = base64Len(r.title);
      if (!H.isHex(r.author, 64) || !H.isHex(r.thread, 64) || !KINDS.includes(r.type) || Number.isNaN(r.time) || Number.isNaN(r.nonce) || !r.tags || n < 1 || n > MAX_TITLE) throw new Error(`malformed index open: ${line.slice(0, 60)}`);
    } else if (f[0] === "head" && f.length === 6) {
      r = { kind: "head", signer: f[1], thread: f[2], seq: H.int(f[3]), status: f[4], tags: parseTags(f[5]) };
      if (!H.isHex(r.signer, 64) || !H.isHex(r.thread, 64) || !(r.seq >= 1) || !STATUSES.includes(r.status) || !r.tags) throw new Error(`malformed index head: ${line.slice(0, 60)}`);
    } else if (f[0] === "title" && f.length === 5) {
      // HV-160: a thread's edited title
      r = { kind: "title", signer: f[1], thread: f[2], seq: H.int(f[3]), title: f[4] };
      const n = base64Len(r.title);
      if (!H.isHex(r.signer, 64) || !H.isHex(r.thread, 64) || !(r.seq >= 1) || n < 1 || n > MAX_TITLE) throw new Error(`malformed index title: ${line.slice(0, 60)}`);
    } else if (f[0] === "link" && f.length === 8) {
      // HV-167: a mention of one of this repository's threads, from one of its own or another's
      const from = f[3] === "-" ? null : /^[0-9a-f]{64}\/.+$/.test(f[3]) ? { owner: f[3].slice(0, 64), name: f[3].slice(65) } : undefined;
      r = { kind: "link", signer: f[1], time: H.int(f[2]), from, thread: f[4], to: f[5], rel: f[6] === "-" ? "" : f[6], nonce: H.int(f[7]) };
      if (!H.isHex(r.signer, 64) || Number.isNaN(r.time) || from === undefined || (from && !H.validName(from.name)) || !H.isHex(r.thread, 64) || !H.isHex(r.to, 64)
        || (!from && r.thread === r.to) || !/^[a-z]{0,16}$/.test(r.rel) || Number.isNaN(r.nonce)) throw new Error(`malformed index link: ${line.slice(0, 60)}`);
    } else if (f[0] === "hide" || f[0] === "mods") {
      r = B.parseLine(line);
    } else if (/^[a-z]{1,16}$/.test(f[0]) && !INDEX_KINDS.includes(f[0]) && f.length >= 2 && unsigned.length <= MAX_OTHER_LINE) {
      // HV-160: a kind for a later release: its signer, then its fields as written
      r = { kind: "other", type: f[0], signer: f[1], rest: f.slice(2).join(" ") };
      if (!H.isHex(r.signer, 64) || f.slice(2).some((x) => !/^[\x21-\x7e]+$/.test(x))) throw new Error(`malformed index record: ${line.slice(0, 60)}`);
    } else throw new Error(`unknown index record: ${line.slice(0, 40)}`);
    if (formatBody(r) !== unsigned || !H.isHex(sig, SIG_HEX)) throw new Error(`malformed index record: ${line.slice(0, 60)}`);
    return Object.assign(r, { line, sig, id: recordId(unsigned) });
  }

  /** A buzz-thread line: the buzz's own records (post, hide, mods). */
  function parseThreadLine(line) {
    const r = B.parseLine(line);
    if (r.kind === "post" && r.thread && !H.isHex(r.thread, 64)) throw new Error("malformed thread post");
    return r;
  }

  function parseThreadState(text, strict = false) {
    if (!text.startsWith(emptyThread)) throw new Error("not a buzz-thread");
    return H.readLines(text.slice(emptyThread.length).split("\n").filter(Boolean), parseThreadLine, "buzz-thread", strict);
  }

  function parseIndexState(text, strict = false) {
    if (!text.startsWith(emptyIndex)) throw new Error("not a buzz-index");
    return H.readLines(text.slice(emptyIndex.length).split("\n").filter(Boolean), parseIndexLine, "buzz-index", strict);
  }

  // ---- proof of work ----------------------------------------------------------------

  const SLICE = 2000;
  const tick = () => new Promise((r) => setTimeout(r, 0));

  /**
   * An opening post stamped for its own thread: the params name the thread by
   * the post's id, which changes with the nonce, so each try hashes its own
   * params. Returns { post, id }.
   */
  async function stampOpening(buzzParams, post, progress = () => {}) {
    const difficulty = difficultyOf(buzzParams);
    for (let nonce = 0; ; nonce++) {
      const p = { ...post, kind: "post", thread: null, target: null, nonce };
      const unsigned = B.formatBody(p);
      const id = B.postId(unsigned);
      if (!difficulty || B.work(workId(THREAD_TYPE, threadParams(buzzParams, id, 0), unsigned)) >= difficulty) return { post: p, id };
      if (nonce % SLICE === SLICE - 1) { progress(nonce + 1); await tick(); }
    }
  }

  /** A post or an open with the first nonce whose work hash in `params` (of `type`) has the instance's difficulty. */
  async function stamp(type, params, buzzParams, body, progress = () => {}) {
    const difficulty = difficultyOf(buzzParams);
    for (let nonce = 0; ; nonce++) {
      const b = { ...body, nonce };
      if (!difficulty || B.work(workId(type, params, formatBody(b))) >= difficulty) return b;
      if (nonce % SLICE === SLICE - 1) { progress(nonce + 1); await tick(); }
    }
  }

  // ---- the contracts' rules (normalize), for fakes and tests -----------------------

  const byLine = (a, b) => (a.line < b.line ? -1 : a.line > b.line ? 1 : 0);
  const unsignedOf = (r) => r.line.slice(0, -SIG_HEX - 1);
  const sameUnsigned = (a, b) => !!a && a.kind === b.kind && unsignedOf(a) === unsignedOf(b);
  const earlier = (a, b) => a.time - b.time || byLine(a, b);

  /** The owner's mods record with the highest version (ties: the smaller line); none naming the owner. */
  function pickMods(sorted, owner) {
    let mods = null;
    for (const r of sorted) {
      if (r.kind !== "mods" || r.mods.includes(owner) || r.banned.includes(owner)) continue;
      if (!mods || r.version > mods.version) mods = r;
    }
    return mods;
  }

  /** Hides by the owner or a mod, one per distinct unsigned part, `max` of them: the owner's first, then by line. */
  function pickHides(sorted, owner, isMod, max) {
    const hides = sorted.filter((r, j) => r.kind === "hide" && isMod(r.signer) && !sameUnsigned(sorted[j - 1], r));
    hides.sort((a, b) => ((a.signer === owner) !== (b.signer === owner) ? (a.signer === owner ? -1 : 1) : byLine(a, b)));
    return hides.slice(0, max);
  }

  /** src/contracts/thread.zig normalize: checked records (any order, duplicates allowed) -> the canonical list, by line. */
  function normalizeThread(owner, recs) {
    const sorted = [...recs].sort(byLine);
    const mods = pickMods(sorted, owner);
    const modKeys = mods ? mods.mods : [], banned = mods ? mods.banned : [];
    const isMod = (k) => k === owner || modKeys.includes(k);
    const out = mods ? [mods] : [];
    const hides = pickHides(sorted, owner, isMod, MAX_HIDES);
    const hidden = new Set(hides.flatMap((r) => r.ids));
    out.push(...hides);
    const posts = [];
    sorted.forEach((r, j) => {
      if (r.kind !== "post" || banned.includes(r.author) || hidden.has(r.id)) return;
      if ((r.thread && hidden.has(r.thread)) || (r.target && hidden.has(r.target)) || sameUnsigned(sorted[j - 1], r)) return;
      posts.push({ r, rank: KINDS.includes(r.type) ? 0 : isMod(r.author) ? 1 : 2 });
    });
    // per author: the earliest by (time, line), 256 posts and 512 KiB (the opening post and keepers' always)
    posts.sort((a, b) => (a.r.author < b.r.author ? -1 : a.r.author > b.r.author ? 1 : earlier(a.r, b.r)));
    const perAuthor = [];
    let prev = null, count = 0, bytes = 0;
    for (const k of posts) {
      if (k.r.author !== prev) { count = 0; bytes = 0; }
      prev = k.r.author;
      count++;
      bytes += k.r.line.length + 1;
      if (k.rank === 2 && (count > MAX_AUTHOR_POSTS || bytes > MAX_AUTHOR_BYTES)) continue;
      perAuthor.push(k);
    }
    // 768 posts and 2 MiB by rank, each by (time, line); the first that doesn't fit ends the part
    let size = emptyThread.length + out.reduce((n, r) => n + r.line.length + 1, 0);
    perAuthor.sort((a, b) => a.rank - b.rank || earlier(a.r, b.r));
    for (const k of perAuthor.slice(0, MAX_POSTS)) {
      if (size + k.r.line.length + 1 > MAX_STATE) break;
      size += k.r.line.length + 1;
      out.push(k.r);
    }
    return out.sort(byLine);
  }

  /** src/contracts/index.zig normalize. */
  function normalizeIndex(owner, recs) {
    const sorted = [...recs].sort(byLine);
    const mods = pickMods(sorted, owner);
    const modKeys = mods ? mods.mods : [], banned = mods ? mods.banned : [];
    const isMod = (k) => k === owner || modKeys.includes(k);
    const out = mods ? [mods] : [];
    const hides = pickHides(sorted, owner, isMod, MAX_INDEX_HIDES);
    const hidden = new Set(hides.flatMap((r) => r.ids));
    out.push(...hides);
    // opens: per author the earliest 32 (owner and mods: all), then 448, keepers' first
    const opens = sorted.filter((r, j) => r.kind === "open" && !banned.includes(r.author) && !hidden.has(r.id) && !sameUnsigned(sorted[j - 1], r));
    opens.sort((a, b) => (a.author < b.author ? -1 : a.author > b.author ? 1 : earlier(a, b)));
    const perAuthor = [];
    let prev = null, count = 0;
    for (const r of opens) {
      if (r.author !== prev) count = 0;
      prev = r.author;
      if (++count > MAX_AUTHOR_OPENS && !isMod(r.author)) continue;
      perAuthor.push(r);
    }
    perAuthor.sort((a, b) => (isMod(a.author) !== isMod(b.author) ? (isMod(a.author) ? -1 : 1) : earlier(a, b)));
    const kept = perAuthor.slice(0, MAX_OPENS);
    const authors = new Map(); // thread -> who may write its author head (the owner when two authors claim it)
    for (const r of kept) {
      if (!authors.has(r.thread)) authors.set(r.thread, r.author);
      else if (authors.get(r.thread) !== r.author) authors.set(r.thread, owner);
      out.push(r);
    }
    // heads: the owner's and mods' beat the author's whatever the seq; within each the highest seq (ties: smaller line)
    const byMods = new Map(), byAuthor = new Map();
    for (const r of sorted) {
      if (r.kind !== "head" || banned.includes(r.signer) || hidden.has(r.id)) continue;
      const map = isMod(r.signer) ? byMods : authors.get(r.thread) === r.signer ? byAuthor : null;
      if (!map) continue;
      const old = map.get(r.thread);
      if (!old || r.seq > old.seq) map.set(r.thread, r);
    }
    const orphans = [];
    for (const r of byMods.values()) (authors.has(r.thread) ? out : orphans).push(r);
    for (const r of byAuthor.values()) if (!byMods.has(r.thread)) out.push(r);
    out.push(...orphans.sort(byLine).slice(0, MAX_ORPHANS));
    // HV-160: titles as heads, for threads with an open here only
    const titleMods = new Map(), titleAuthor = new Map();
    for (const r of sorted) {
      if (r.kind !== "title" || banned.includes(r.signer) || hidden.has(r.id) || !authors.has(r.thread)) continue;
      const map = isMod(r.signer) ? titleMods : authors.get(r.thread) === r.signer ? titleAuthor : null;
      if (!map) continue;
      const old = map.get(r.thread);
      if (!old || r.seq > old.seq) map.set(r.thread, r);
    }
    // HV-174: at most 96, the owner's and mods' first, then by line
    const titles = [...titleMods.values()];
    for (const r of titleAuthor.values()) if (!titleMods.has(r.thread)) titles.push(r);
    titles.sort((a, b) => (isMod(a.signer) !== isMod(b.signer) ? (isMod(a.signer) ? -1 : 1) : byLine(a, b)));
    out.push(...titles.slice(0, MAX_TITLES));
    // HV-160: other kinds: the owner's and mods', not hidden, one per unsigned part over every line
    // (HV-174), at most 16, the owner's first
    const seenOther = new Set();
    const others = sorted.filter((r) => {
      if (r.kind !== "other" || !isMod(r.signer) || banned.includes(r.signer) || hidden.has(r.id)) return false;
      const u = unsignedOf(r);
      if (seenOther.has(u)) return false;
      seenOther.add(u);
      return true;
    });
    others.sort((a, b) => ((a.signer === owner) !== (b.signer === owner) ? (a.signer === owner ? -1 : 1) : byLine(a, b)));
    out.push(...others.slice(0, MAX_OTHERS));
    // HV-167, HV-174: links not hidden (by id, or a hide naming the signer's key), not by a banned
    // key; one per (signer, from, thread, to, rel), the earliest; per signer the earliest 32 (owner
    // and mods: all); then 128 by rank (keepers', a thread's author's from it, everyone's), each by
    // (time, line)
    const linkKey = (r) => `${r.signer} ${r.from ? `${r.from.owner}/${r.from.name}` : "-"} ${r.thread} ${r.to} ${r.rel}`;
    const best = new Map();
    for (const r of sorted) {
      if (r.kind !== "link" || banned.includes(r.signer) || hidden.has(r.id) || hidden.has(r.signer)) continue;
      const k = linkKey(r), old = best.get(k);
      if (!old || earlier(r, old) < 0) best.set(k, r);
    }
    const links = [...best.values()].sort((a, b) => (a.signer < b.signer ? -1 : a.signer > b.signer ? 1 : earlier(a, b)));
    const perSigner = [];
    prev = null; count = 0;
    for (const r of links) {
      if (r.signer !== prev) count = 0;
      prev = r.signer;
      if (++count > MAX_SIGNER_LINKS && !isMod(r.signer)) continue;
      perSigner.push(r);
    }
    const rank = (r) => (isMod(r.signer) ? 0 : !r.from && authors.get(r.thread) === r.signer ? 1 : 2);
    perSigner.sort((a, b) => rank(a) - rank(b) || earlier(a, b));
    out.push(...perSigner.slice(0, MAX_LINKS));
    return out.sort(byLine);
  }

  /**
   * HV-160: a buzz-index state as 1.1.0–1.3.2's contract (buzz-index-v1) takes it: only the kinds
   * it reads. Its normalize is this one without titles and other kinds, so the result is canonical
   * there too.
   */
  function forV1(text) {
    if (!text || !text.startsWith(emptyIndex)) return text;
    return emptyIndex + text.slice(emptyIndex.length).split("\n").filter((l) => l && V1_KINDS.includes(l.slice(0, l.indexOf(" ")))).map((l) => l + "\n").join("");
  }

  /**
   * HV-160: one index part from every instance that answered (today's code's and 1.1.0–1.3.2's),
   * as one state: each line once, in the contract's order. Not normalized: a reader's rules
   * (headsOf, titlesOf) pick the winners, as across parts.
   */
  function mergeIndexTexts(texts) {
    const lines = new Set();
    for (const t of texts) if (typeof t === "string" && t.startsWith(emptyIndex)) for (const l of t.slice(emptyIndex.length).split("\n")) if (l) lines.add(l);
    return emptyIndex + [...lines].sort().map((l) => l + "\n").join("");
  }

  /** The owner's key: the params' first 32 bytes (the hive params start with it). */
  const ownerOf = (params) => H.toHex(params.subarray(0, 32));

  /** A merge as the contract does it, without signatures or work: for the fake node and the tests. */
  function merge(kind, params, oldText, add) {
    const lines = String(add).split("\n");
    if (kind === INDEX_TYPE) {
      // HV-174: the contract refuses a link naming its own repository by name (it's written "-")
      const self = `${ownerOf(params)}/${new TextDecoder().decode(params.subarray(32, params.length - 4))}`;
      if (lines.some((l) => l.startsWith("link ") && l.split(" ")[3] === self)) throw new Error("a link naming this repository by name (it's written \"-\")");
    }
    return canonical(kind, ownerOf(params), [...(oldText || "").split("\n").slice(1), ...lines]);
  }

  /**
   * `lines` (any order, duplicates allowed) as the contract's canonical state
   * of a repository whose owner is `owner`: what a put of a part the node
   * doesn't have yet must be, since the node checks such a put as it is.
   */
  function canonical(kind, owner, lines) {
    const [header, parse, normalize] = kind === THREAD_TYPE ? [emptyThread, parseThreadLine, normalizeThread] : [emptyIndex, parseIndexLine, normalizeIndex];
    const recs = new Map();
    for (const l of lines) if (l && l !== header.trim()) recs.set(l, parse(l));
    return header + normalize(owner, [...recs.values()]).map((r) => r.line + "\n").join("");
  }

  // ---- reading: what a part holds, and when it's full --------------------------------

  /** A thread part is full when a post may no longer fit: the page reads and writes the next one. */
  const threadFull = (records, text) => records.filter((r) => r.kind === "post").length >= MAX_POSTS || text.length + MAX_LINE > MAX_STATE;
  /** An index part holds no more opens at 448: new ones go to the next part. */
  const opensFull = (records) => records.filter((r) => r.kind === "open").length >= MAX_OPENS;
  /** HV-174: an index part holds no more links at 128: new ones go to the next part. */
  const linksFull = (records) => records.filter((r) => r.kind === "link").length >= MAX_LINKS;
  /** A part full of opens or of links: the page reads the next one too. */
  const indexFull = (records) => opensFull(records) || linksFull(records);
  /**
   * HV-174: the part a new open goes into: the first part read with room for one, else the one
   * after the last read. Opens fill parts in order, as 1.1.0–1.3.2 read them (only while full of
   * opens), whatever links have done since.
   */
  function openPart(parts) {
    for (const p of parts) if (!opensFull(p.records)) return p.part;
    return parts.length ? parts[parts.length - 1].part + 1 : 0;
  }
  /**
   * HV-174: the part a new link goes into: the newest part read, or the next one when it's full
   * of links (readers stop at the first part full of neither, so that's the one after the last).
   * The newest part, where a recent thread's open is, so its author's link ranks there.
   */
  function linkPart(parts) {
    const last = parts[parts.length - 1];
    return !last ? 0 : linksFull(last.records) ? last.part + 1 : last.part;
  }
  /** The old buzz is full when a post may no longer fit: its threads continue in buzz-threads. */
  const buzzFull = (records, text) => records.filter((r) => r.kind === "post").length >= BUZZ_MAX_POSTS || (text || "").length + MAX_LINE > BUZZ_MAX_STATE;

  /** How much of a thread part `author` uses: { posts, bytes } (the part keeps 256 and 512 KiB from one key, keepers aside). */
  function usedBy(records, author) {
    let posts = 0, bytes = 0;
    for (const r of records) if (r.kind === "post" && r.author === author) { posts++; bytes += r.line.length + 1; }
    return { posts, bytes };
  }

  /**
   * One head per thread over every part read, by the contract's rule: the
   * owner's and mods' beat the author's (whatever the seq), then the highest
   * seq, then the smaller line. `authorOf(thread)` names who opened it.
   */
  function headsOf(parts, isMod, authorOf) {
    const out = new Map();
    const rank = (r) => (isMod(r.signer) ? 0 : r.signer === authorOf(r.thread) ? 1 : 2);
    for (const p of parts) for (const r of p.records) {
      if (r.kind !== "head" || rank(r) === 2) continue;
      const old = out.get(r.thread);
      if (!old || rank(r) < rank(old) || (rank(r) === rank(old) && (r.seq > old.seq || (r.seq === old.seq && r.line < old.line)))) out.set(r.thread, r);
    }
    return out;
  }

  /**
   * HV-178: the parts as a reader takes them: the hides of every part by the owner or a mod
   * (`isMod`, by the newest mods record) and the bans of `banned` applied across them all. A part
   * read from both of its instances (mergeIndexTexts) isn't normalized, so a hide or ban that
   * reached only one of them, or a part last written before the newest mods, still holds what it
   * takes out. Hides and mods records stay.
   */
  function shownParts(parts, isMod, banned = () => false) {
    const hidden = new Set();
    for (const p of parts) for (const r of p.records) if (r.kind === "hide" && isMod(r.signer)) for (const id of r.ids) hidden.add(id);
    const keep = (r) => {
      if (r.kind === "hide" || r.kind === "mods") return true;
      if (hidden.has(r.id) || banned(r.kind === "open" ? r.author : r.signer)) return false;
      return r.kind !== "link" || !hidden.has(r.signer); // HV-174: a hide may name a link signer's key
    };
    return parts.map((p) => ({ ...p, records: p.records.filter(keep) }));
  }

  /** HV-160: one edited title per thread over every part read, by the rule heads have; none by a `banned` key (HV-178). */
  function titlesOf(parts, isMod, authorOf, banned = () => false) {
    const out = new Map();
    const rank = (r) => (isMod(r.signer) ? 0 : r.signer === authorOf(r.thread) ? 1 : 2);
    for (const p of parts) for (const r of p.records) {
      if (r.kind !== "title" || banned(r.signer) || rank(r) === 2) continue;
      const old = out.get(r.thread);
      if (!old || rank(r) < rank(old) || (rank(r) === rank(old) && (r.seq > old.seq || (r.seq === old.seq && r.line < old.line)))) out.set(r.thread, r);
    }
    return out;
  }

  /**
   * HV-167: what the index's links say of thread `id` over every part read: `from`, the threads
   * that mention it ({ from: null | { owner, name }, thread, rel, signer }, each once, the
   * earliest), and `to`, the threads of this repository it mentions ({ to, rel }). None signed
   * by a `banned` key (HV-178).
   */
  function linksOf(parts, id, banned = () => false) {
    const from = new Map(), to = new Map();
    for (const p of parts) for (const r of p.records) {
      if (r.kind !== "link" || banned(r.signer)) continue;
      if (r.to === id) {
        const k = `${r.from ? `${r.from.owner}/${r.from.name}` : "-"} ${r.thread} ${r.rel}`;
        const old = from.get(k);
        if (!old || earlier(r, old) < 0) from.set(k, r);
      }
      if (!r.from && r.thread === id && !to.has(`${r.to} ${r.rel}`)) to.set(`${r.to} ${r.rel}`, r);
    }
    return { from: [...from.values()].sort(earlier), to: [...to.values()].sort(earlier) };
  }

  /** HV-160: the newest seq any title of `thread` has (a new title goes one above). */
  function topTitleSeq(parts, thread) {
    let n = 0;
    for (const p of parts) for (const r of p.records) if (r.kind === "title" && r.thread === thread && r.seq > n) n = r.seq;
    return n;
  }

  /** The newest seq any head of `thread` has, in every part read (a new head goes one above). */
  function topSeq(parts, thread) {
    let n = 0;
    for (const p of parts) for (const r of p.records) if (r.kind === "head" && r.thread === thread && r.seq > n) n = r.seq;
    return n;
  }

  return {
    THREAD_TYPE, INDEX_TYPE, INDEX_V1_TYPE, emptyThread, emptyIndex,
    MAX_POSTS, MAX_HIDES, MAX_AUTHOR_POSTS, MAX_AUTHOR_BYTES, MAX_STATE, MAX_OPENS, MAX_AUTHOR_OPENS, MAX_ORPHANS, MAX_INDEX_HIDES, MAX_TAGS, MAX_TITLE,
    threadParams, indexParams, difficultyOf, workId, formatBody, tagsFor, validTags, encodeTitle, decodeTitle,
    parseIndexLine, parseThreadLine, parseThreadState, parseIndexState, recordId,
    stampOpening, stamp, normalizeThread, normalizeIndex, merge, canonical,
    threadFull, indexFull, buzzFull, usedBy, headsOf, topSeq, titlesOf, topTitleSeq, forV1, mergeIndexTexts, MAX_OTHERS, MAX_OTHER_LINE, V1_KINDS,
    MAX_LINKS, MAX_SIGNER_LINKS, MAX_REL, linksOf, shownParts, MAX_TITLES, opensFull, linksFull, openPart, linkPart,
    POST_LINKS, POST_LINK_REPOS, OTHER_LINK_BITS,
  };
})();
