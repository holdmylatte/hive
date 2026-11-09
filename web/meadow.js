// The meadow (HV-16): where hives can be found, the meadow contract's records
// (src/meadow.zig). Two kinds of meadow:
//
//   open      params 0x00 ‖ series: owners list their own hives, each record
//             stamped with proof of work (DIFFICULTY zero bits of BLAKE3 of
//             params ‖ the unsigned part, so work for one series doesn't
//             count in another: HV-45).
//   curated   params 0x01 ‖ curator key: only the curator includes or excludes.
//
// State: "hive-meadow-v1\n", then one line per hive, sorted by hive params:
//   list <hive> <seq> <nonce> <about> <sig>     unlist <hive> <seq> <nonce> <sig>
//   include <hive> <seq> <about> <sig>          exclude <hive> <seq> <sig>
// Per hive the highest seq wins; at the same seq the one taking it out; then
// the smaller line. Caps keep the hives with the lowest rank (BLAKE3 of the
// hive's params): MAX in all, MAX_PER_OWNER per owner in the open meadow.
// `about` is base64 of a short JSON listing (encodeListing). Needs hive.js,
// and freenet.js for BLAKE3.
"use strict";

const HiveMeadow = (() => {
  const H = HiveRecords;
  const HEADER = "hive-meadow-v1";
  const DIFFICULTY = 20; // src/meadow.zig open_difficulty
  const MAX = 1000; // max_hives
  const MAX_PER_OWNER = 16; // max_per_owner
  const MAX_ABOUT = 512; // max_about (base64 characters)
  const emptyState = HEADER + "\n";
  const enc = new TextEncoder();
  const blake3 = (bytes) => H.toHex(FreenetClient.util.blake3(bytes));

  /** The open meadow (series 0 unless it had to move on). */
  const openParams = (series = 0) => Uint8Array.of(0, series);
  /** A curated meadow: the curator's key (hex). */
  function curatedParams(curator) {
    if (!H.isHex(curator, 64)) throw new Error("a curator is a key");
    const out = new Uint8Array(33);
    out[0] = 1;
    out.set(H.fromHex(curator), 1);
    return out;
  }

  /** The unsigned part of a record. */
  function formatBody({ kind, hive, seq, nonce = 0, about = "" }) {
    switch (kind) {
      case "list": return `list ${hive} ${seq} ${nonce} ${about}`;
      case "unlist": return `unlist ${hive} ${seq} ${nonce}`;
      case "include": return `include ${hive} ${seq} ${about}`;
      case "exclude": return `exclude ${hive} ${seq}`;
      default: throw new Error("not a meadow record kind");
    }
  }

  /** What a record's work is counted on: BLAKE3 of the meadow's params ‖ its unsigned part (src/meadow.zig workId, HV-45). */
  const workId = (params, unsigned) => blake3(FreenetClient.util.concatBytes(params, enc.encode(unsigned)));
  /** A hive's rank for the caps: BLAKE3 of its params (the lowest are kept). */
  const rankOf = (hiveHex) => blake3(H.fromHex(hiveHex));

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

  const ON = { list: true, include: true, unlist: false, exclude: false };

  /** One line -> { kind, on, hive, owner, name, seq, nonce, about, line }; throws if it isn't canonical. */
  function parseLine(line) {
    const f = line.split(" ");
    const kind = f[0];
    const shape = { list: 6, unlist: 5, include: 5, exclude: 4 }[kind];
    if (!shape || f.length !== shape || !/^[0-9a-f]{128}$/.test(f[f.length - 1])) throw new Error("malformed meadow record");
    const hive = f[1];
    const p = /^([0-9a-f]{2})+$/.test(hive) ? H.parseParams(H.fromHex(hive)) : null;
    const num = H.int; // at most 2^53 − 1, as the contract
    const seq = num(f[2]);
    const nonce = kind === "list" || kind === "unlist" ? num(f[3]) : 0;
    const about = kind === "list" ? f[4] : kind === "include" ? f[3] : "";
    if (!p || !(seq >= 1) || Number.isNaN(nonce) || (ON[kind] && !/^[A-Za-z0-9+/]+={0,2}$/.test(about))) throw new Error("malformed meadow record");
    return { kind, on: ON[kind], hive, owner: p.owner, name: p.name, seq, nonce, about, line };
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

  const wins = (a, b) => (a.seq !== b.seq ? a.seq > b.seq : a.on !== b.on ? !a.on : a.line < b.line);

  /** The contract's merge (src/meadow.zig normalize), without signatures or work: for fakes and tests. */
  function merge(text, add, { curated = false } = {}) {
    const best = new Map();
    for (const r of [...parseState(text, true), ...parseState(emptyState + add, true)]) {
      const old = best.get(r.hive);
      if (!old || wins(r, old)) best.set(r.hive, r);
    }
    let keep = [...best.values()].map((r) => ({ r, rank: rankOf(r.hive) }));
    const byRank = (a, b) => (a.rank < b.rank ? -1 : a.rank > b.rank ? 1 : 0);
    if (!curated) {
      const perOwner = new Map();
      keep.sort(byRank);
      keep = keep.filter(({ r }) => {
        const n = perOwner.get(r.owner) || 0;
        perOwner.set(r.owner, n + 1);
        return n < MAX_PER_OWNER;
      });
    }
    keep = keep.sort(byRank).slice(0, MAX).map((x) => x.r).sort((a, b) => (a.hive < b.hive ? -1 : 1));
    return emptyState + keep.map((r) => r.line + "\n").join("");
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

  return { HEADER, DIFFICULTY, MAX, MAX_PER_OWNER, MAX_ABOUT, emptyState, openParams, curatedParams, formatBody, workId, rankOf, work, stamp, stampSlice, parseLine, parseState, encodeListing, decodeListing, listings, merge, search };
})();
