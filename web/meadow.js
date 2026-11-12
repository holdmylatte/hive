// The meadow (HV-16, HV-63): where hives can be found, the meadow contract's
// records (src/contracts/meadow.zig). Two kinds of meadow:
//
//   moderated  params 0x02 ‖ owner key ‖ series: owners list their own hives,
//              each listing stamped with proof of work (DIFFICULTY zero bits
//              of BLAKE3 of params ‖ the unsigned part, so work for one meadow
//              or series doesn't count in another: HV-45). The meadow's owner
//              names moderators (`mods`); the owner or a mod hides hives and
//              bans keys. The public meadow is one, its owner PUBLIC_OWNER.
//   curated    params 0x01 ‖ curator key: only the curator includes or excludes.
//
// State: "hive-meadow-v1\n", then the mods record, the moderation records
// sorted by line, and the listings sorted by hive params:
//   list <hive> <seq> <nonce> <about> <sig>     unlist <hive> <seq> <nonce> <sig>
//   mods <version> <mods> <kept> <sig>
//   hide|unhide <signer> <hive> <seq> <sig>     ban|unban <signer> <key> <seq> <sig>
//   include <hive> <seq> <about> <sig>          exclude <hive> <seq> <sig>
// Per target the highest seq wins; at the same seq the one taking out; then
// the smaller line. Hidden hives and banned keys' listings are dropped. Caps
// keep the hives with the lowest rank (BLAKE3 of the hive's params): MAX in
// all, MAX_PER_OWNER per owner in a moderated meadow. `about` is base64 of a
// short JSON listing (encodeListing). Needs hive.js, and freenet.js for
// BLAKE3; versions.js (generated) names the public meadow's owner.
"use strict";

const HiveMeadow = (() => {
  const H = HiveRecords;
  const HEADER = "hive-meadow-v1";
  const DIFFICULTY = 20; // src/contracts/meadow.zig open_difficulty
  const MAX = 1000; // max_hives
  const MAX_PER_OWNER = 16; // max_per_owner
  const MAX_MODERATION = 256; // max_moderation
  const MAX_MODS = 32; // max_mods
  const MAX_ABOUT = 512; // max_about (base64 characters)
  /** The public meadow's owner in test builds (src/build/release.zig test_meadow_owner: the key of the seed 0x4d × 32). */
  const TEST_OWNER = "62a611b472d89b0e5fc93c069b9f700b4c552d55bc0e87b56008ef17b6b2bebe";
  /** The public meadow's owner: build.zig -Dmeadow-owner, through versions.js. */
  const PUBLIC_OWNER = typeof HIVE_MEADOW_OWNER === "string" && /^[0-9a-f]{64}$/.test(HIVE_MEADOW_OWNER) ? HIVE_MEADOW_OWNER : TEST_OWNER;
  const emptyState = HEADER + "\n";
  const enc = new TextEncoder();
  const blake3 = (bytes) => H.toHex(FreenetClient.util.blake3(bytes));

  /** A moderated meadow: its owner's key (hex) and series. The public one by default. */
  function moderatedParams(owner = PUBLIC_OWNER, series = 0) {
    if (!H.isHex(owner, 64)) throw new Error("a meadow's owner is a key");
    const out = new Uint8Array(34);
    out[0] = 2;
    out.set(H.fromHex(owner), 1);
    out[33] = series;
    return out;
  }
  /** The public meadow. */
  const publicParams = () => moderatedParams(PUBLIC_OWNER, 0);
  /** A curated meadow: the curator's key (hex). */
  function curatedParams(curator) {
    if (!H.isHex(curator, 64)) throw new Error("a curator is a key");
    const out = new Uint8Array(33);
    out[0] = 1;
    out.set(H.fromHex(curator), 1);
    return out;
  }
  /** What a meadow's params say: { kind: "curated", curator } or { kind: "moderated", owner, series }. */
  function readParams(params) {
    const p = Uint8Array.from(params);
    if (p.length === 33 && p[0] === 1) return { kind: "curated", curator: H.toHex(p.subarray(1)) };
    if (p.length === 34 && p[0] === 2) return { kind: "moderated", owner: H.toHex(p.subarray(1, 33)), series: p[33] };
    throw new Error("not a meadow's params");
  }

  const list = (xs) => (xs && xs.length ? xs.join(",") : "-");

  /** The unsigned part of a record. */
  function formatBody({ kind, hive, seq, nonce = 0, about = "", signer, key, mods = [], kept = [] }) {
    switch (kind) {
      case "list": return `list ${hive} ${seq} ${nonce} ${about}`;
      case "unlist": return `unlist ${hive} ${seq} ${nonce}`;
      case "include": return `include ${hive} ${seq} ${about}`;
      case "exclude": return `exclude ${hive} ${seq}`;
      case "hide": case "unhide": return `${kind} ${signer} ${hive} ${seq}`;
      case "ban": case "unban": return `${kind} ${signer} ${key} ${seq}`;
      case "mods": return `mods ${seq} ${list(mods)} ${list(kept)}`;
      default: throw new Error("not a meadow record kind");
    }
  }

  /** What a listing's work is counted on: BLAKE3 of the meadow's params ‖ its unsigned part (src/contracts/meadow.zig workId, HV-45). */
  const workId = (params, unsigned) => blake3(FreenetClient.util.concatBytes(params, enc.encode(unsigned)));
  /** A hive's rank for the caps: BLAKE3 of its params (the lowest are kept). */
  const rankOf = (hiveHex) => blake3(H.fromHex(hiveHex));
  /** A record's id in a mods record's `kept`: the first 8 bytes of BLAKE3 of its line, in hex. */
  const lineId = (line) => blake3(enc.encode(line)).slice(0, 16);

  /** Leading zero bits of a hex id. */
  function work(idHex) {
    let n = 0;
    for (let i = 0; i < idHex.length; i += 2) {
      const b = parseInt(idHex.slice(i, i + 2), 16);
      if (b !== 0) return n + Math.clz32(b) - 24;
      n += 8;
    }
    return n;
  }

  /**
   * `body` with the first nonce whose work hash in the meadow `params` has
   * `bits` zero bits: about 2^bits hashes, in slices that yield to the page.
   * `progress(tries)` after each.
   */
  async function stamp(params, body, bits = DIFFICULTY, progress = () => {}) {
    for (let from = 0; ; from += SLICE) {
      const found = stampSlice(params, body, bits, from);
      if (found) return found;
      progress(from + SLICE);
      await new Promise((r) => setTimeout(r, 0));
    }
  }

  const SLICE = 4000; // about 15 ms of hashing

  /** `body` with the first nonce in [from, from + SLICE) that has `bits` zero bits in the meadow `params`, or null. */
  function stampSlice(params, body, bits, from) {
    const b = { ...body };
    const p = Uint8Array.from(params);
    for (b.nonce = from; b.nonce < from + SLICE; b.nonce++) if (work(workId(p, formatBody(b))) >= bits) return b;
    return null;
  }

  const ON = { list: true, include: true };
  const OUT = { unlist: true, exclude: true, hide: true, ban: true };
  const LISTING = { list: true, unlist: true, include: true, exclude: true };
  const MODERATION = { hide: true, unhide: true, ban: true, unban: true };
  const SHAPE = { list: 6, unlist: 5, include: 5, exclude: 4, hide: 5, unhide: 5, ban: 5, unban: 5, mods: 5 };
  const bad = () => { throw new Error("malformed meadow record"); };
  const keyField = (s) => (/^[0-9a-f]{64}$/.test(s) ? s : bad());
  function hiveField(s) {
    const p = /^([0-9a-f]{2})+$/.test(s) && s.length <= 2 * (32 + 64) ? H.parseParams(H.fromHex(s)) : null;
    return p || bad();
  }
  /** "-" or sorted, comma-separated items matching `re`, at most `max`. */
  function sortedList(s, re, max) {
    if (s === "-") return [];
    const xs = s.split(",");
    if (xs.length > max || xs.some((x, i) => !re.test(x) || (i > 0 && !(xs[i - 1] < x)))) bad();
    return xs;
  }

  /**
   * One line -> { kind, on, out, hive, owner, name, seq, nonce, about, signer,
   * key, mods, kept, line }; throws if it isn't canonical.
   */
  function parseLine(line) {
    const f = line.split(" ");
    const kind = f[0];
    if (!SHAPE[kind] || f.length !== SHAPE[kind] || !/^[0-9a-f]{128}$/.test(f[f.length - 1])) bad();
    const num = H.int; // at most 2^53 − 1, as the contract
    const r = { kind, on: !!ON[kind], out: !!OUT[kind], hive: "", owner: "", name: "", seq: 0, nonce: 0, about: "", signer: "", key: "", mods: [], kept: [], line };
    if (LISTING[kind]) {
      const p = hiveField(f[1]);
      Object.assign(r, { hive: f[1], owner: p.owner, name: p.name, seq: num(f[2]) });
      if (kind === "list" || kind === "unlist") r.nonce = num(f[3]);
      if (kind === "list" || kind === "include") r.about = kind === "list" ? f[4] : f[3];
      if (r.on && !/^[A-Za-z0-9+/]+={0,2}$/.test(r.about)) bad();
    } else if (kind === "hide" || kind === "unhide") {
      const p = hiveField(f[2]);
      Object.assign(r, { signer: keyField(f[1]), hive: f[2], owner: p.owner, name: p.name, seq: num(f[3]) });
    } else if (kind === "ban" || kind === "unban") {
      Object.assign(r, { signer: keyField(f[1]), key: keyField(f[2]), seq: num(f[3]) });
    } else {
      Object.assign(r, { seq: num(f[1]), mods: sortedList(f[2], /^[0-9a-f]{64}$/, MAX_MODS), kept: sortedList(f[3], /^[0-9a-f]{16}$/, MAX_MODERATION) });
    }
    if (!(r.seq >= 1) || Number.isNaN(r.nonce) || formatBody(r) !== f.slice(0, -1).join(" ")) bad();
    return r;
  }

  /** A state's records; an empty or missing state has none. A line this page can't read is skipped (H.readLines). */
  function parseState(text, strict = false) {
    if (!text) return [];
    if (!text.startsWith(emptyState)) throw new Error("not a meadow state");
    return H.readLines(text.slice(emptyState.length).split("\n").filter((l) => l !== ""), parseLine, "meadow", strict);
  }

  /** The short JSON a listing carries, as base64 within MAX_ABOUT: the description shortened until it fits. */
  function encodeListing({ description = "", topics = [], default_branch = "", archived = false, moved_to = null }) {
    const obj = { description: description.slice(0, 200), topics: topics.slice(0, 5).map((t) => t.slice(0, 24)) };
    if (default_branch) obj.default_branch = default_branch.slice(0, 40);
    if (archived) obj.archived = true;
    if (moved_to) obj.moved_to = moved_to;
    for (;;) {
      const b64 = btoa(String.fromCharCode(...enc.encode(JSON.stringify(obj))));
      if (b64.length <= MAX_ABOUT) return b64;
      if (obj.description) obj.description = obj.description.slice(0, Math.max(0, obj.description.length - 20));
      else if (obj.topics.length) obj.topics.pop();
      else delete obj.moved_to;
    }
  }

  /** Never throws: a listing is whatever its signer wrote. */
  function decodeListing(b64) {
    const a = H.decodeAbout(b64);
    return { description: a.description.slice(0, 200), topics: a.topics.slice(0, 5), default_branch: a.default_branch, archived: a.archived, moved_to: a.moved_to };
  }

  /** The hives a meadow shows (records that list or include), with their listings. */
  function listings(records) {
    return records.filter((r) => r.on).map((r) => ({ ...r, ...decodeListing(r.about) }));
  }

  /**
   * A moderated meadow's moderation, from its (normalized) records: { version,
   * mods (keys), kept (ids), hides and bans (the winning hide and ban
   * records), records (every moderation record kept, unhides and unbans too),
   * full (no room for a new target) }.
   */
  function moderation(records) {
    const m = records.find((r) => r.kind === "mods");
    const mod = records.filter((r) => MODERATION[r.kind]);
    return {
      version: m ? m.seq : 0, mods: m ? m.mods : [], kept: m ? m.kept : [],
      hides: mod.filter((r) => r.kind === "hide"), bans: mod.filter((r) => r.kind === "ban"),
      records: mod, full: mod.length >= MAX_MODERATION,
    };
  }

  /** May `key` moderate the moderated meadow `owner`, by its records? */
  const mayModerate = (records, owner, key) => !!key && (key === owner || moderation(records).mods.includes(key));

  /**
   * The `kept` of a new mods record naming `mods`: the ids of the moderation
   * records whose signer isn't the owner or a mod any more (HV-63: what a
   * removed mod did stays). Every record in the state counts already, so
   * that's the ids of those signed by neither.
   */
  function keptFor(records, owner, mods) {
    const ids = moderation(records).records.filter((r) => r.signer !== owner && !mods.includes(r.signer)).map((r) => lineId(r.line));
    return [...new Set(ids)].sort();
  }

  const wins = (a, b) => (a.seq !== b.seq ? a.seq > b.seq : a.out !== b.out ? a.out : a.line < b.line);
  const target = (r) => (r.kind === "hide" || r.kind === "unhide" ? "h" + r.hive : "k" + r.key);

  /**
   * The contract's merge (src/contracts/meadow.zig normalize), without signatures or
   * work: for fakes and tests. `params` picks the meadow's rules (the public
   * meadow by default). Throws when moderation is over its cap, as the
   * contract refuses the update.
   */
  function merge(text, add, params = publicParams()) {
    const p = readParams(params);
    const all = [...parseState(text, true), ...parseState(emptyState + add, true)];
    const out = [];
    const hidden = new Set(), banned = new Set();
    if (p.kind === "moderated") {
      let mods = null;
      for (const r of all) if (r.kind === "mods" && (!mods || r.seq > mods.seq || (r.seq === mods.seq && r.line < mods.line))) mods = r;
      const keys = mods ? mods.mods : [], kept = new Set(mods ? mods.kept : []);
      if (mods) out.push(mods);
      const best = new Map();
      for (const r of all) {
        if (!MODERATION[r.kind] || !(r.signer === p.owner || keys.includes(r.signer) || kept.has(lineId(r.line)))) continue;
        const old = best.get(target(r));
        if (!old || wins(r, old)) best.set(target(r), r);
      }
      if (best.size > MAX_MODERATION) throw new Error("the meadow's moderation is full");
      for (const r of best.values()) {
        if (r.kind === "hide") hidden.add(r.hive);
        if (r.kind === "ban") banned.add(r.key);
      }
      out.push(...[...best.values()].sort((a, b) => (a.line < b.line ? -1 : 1)));
    }
    const best = new Map();
    for (const r of all) {
      if (!LISTING[r.kind]) continue;
      const old = best.get(r.hive);
      if (!old || wins(r, old)) best.set(r.hive, r);
    }
    let keep = [...best.values()].filter((r) => !hidden.has(r.hive) && !banned.has(r.owner)).map((r) => ({ r, rank: rankOf(r.hive) }));
    const byRank = (a, b) => (a.rank < b.rank ? -1 : a.rank > b.rank ? 1 : 0);
    if (p.kind === "moderated") {
      const perOwner = new Map();
      keep.sort(byRank);
      keep = keep.filter(({ r }) => {
        const n = perOwner.get(r.owner) || 0;
        perOwner.set(r.owner, n + 1);
        return n < MAX_PER_OWNER;
      });
    }
    keep = keep.sort(byRank).slice(0, MAX).map((x) => x.r).sort((a, b) => (a.hive < b.hive ? -1 : 1));
    return emptyState + [...out, ...keep].map((r) => r.line + "\n").join("");
  }

  /** Client-side search: every word in the name, owner name, description or topics. */
  function search(items, query) {
    const words = query.toLowerCase().split(/\s+/).filter(Boolean);
    if (!words.length) return items;
    return items.filter((x) => {
      const hay = [x.name, x.ownerName || "", x.description, ...x.topics].join(" ").toLowerCase();
      return words.every((w) => hay.includes(w));
    });
  }

  return {
    HEADER, DIFFICULTY, MAX, MAX_PER_OWNER, MAX_MODERATION, MAX_MODS, MAX_ABOUT, TEST_OWNER, PUBLIC_OWNER, emptyState,
    moderatedParams, publicParams, curatedParams, readParams, formatBody, workId, rankOf, lineId, work, stamp, stampSlice,
    parseLine, parseState, encodeListing, decodeListing, listings, moderation, mayModerate, keptFor, merge, search,
  };
})();
