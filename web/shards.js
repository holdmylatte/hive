// The public meadow in shards (HV-77): the meadow-shard contract's records
// (src/contracts/meadow_shard.zig), its merge, and what Explore does with them (paging
// order, search). The single public meadow (web/meadow.js, src/contracts/meadow.zig) is
// retired from the page; curated meadows stay there.
//
//   params      0x03 ‖ owner key ‖ series ‖ count (u16 BE) ‖ index (u16 BE)
//   shard       of an owner key: the first 4 bytes of BLAKE3(key), big-endian,
//               mod count: a hive, its owner's ban and its hides live there
//   generation  `count` shards (GENERATIONS: 16 first, then 32, 64…): the
//               same contract with other params; a release adds one to the
//               list once the meadow's owner has opened it (owner tools)
//   series      per shard: a flooded shard moves alone (`moved <series>`)
//
// Records are the moderated meadow's (list, unlist, hide, unhide, ban,
// unban, mods) plus `moved <series>`, signed as contract type `meadow`
// (HV-77 3a: the keeper asks its meadow questions): over the shard's params,
// a mods record over the generation's (0x03 ‖ owner ‖ count), so one line
// serves every shard and series of a generation.
//
// A listing's about carries `owner_name` (HV-77 6): search finds owners
// without a profile per repository. Needs hive.js, meadow.js (the listing's
// JSON), and freenet.js for BLAKE3.
"use strict";

const HiveShards = (() => {
  const H = HiveRecords, M = HiveMeadow;
  const KIND = "meadow-shard"; // the Freenet module
  const SIGN_TYPE = "meadow"; // the signature domain's type (the keeper's questions)
  const HEADER = "hive-meadow-shard-v1";
  const DIFFICULTY = 20; // open_difficulty
  const BUDGET = 1280; // budget
  const MAX_MODERATION = 768; // max_moderation
  const MIN_LISTINGS = BUDGET - MAX_MODERATION;
  const MAX_PER_OWNER = 16; // max_per_owner
  const MAX_MODS = 32; // max_mods
  const MAX_KEPT = 512; // max_kept
  const MAX_ABOUT = 512; // max_about
  const MAX_LINE = 16 * 1024; // max_line
  const MAX_NAME = 64; // records.max_name
  /** The generations pages read, oldest first; new listings go to the last. A release adds one the owner opened. */
  const GENERATIONS = typeof HIVE_MEADOW_GENERATIONS !== "undefined" && Array.isArray(HIVE_MEADOW_GENERATIONS) ? HIVE_MEADOW_GENERATIONS : [16];
  const emptyState = HEADER + "\n";
  const enc = new TextEncoder();
  const blake3 = (bytes) => FreenetClient.util.blake3(bytes);
  const hex = (bytes) => H.toHex(bytes);

  // ---- params ----------------------------------------------------------------------

  /** A shard's params: the meadow's owner (hex), series, count and index. */
  function shardParams(owner, series, count, index) {
    if (!H.isHex(owner, 64)) throw new Error("a meadow's owner is a key");
    if (!(series >= 0 && series <= 255) || !(count >= 1 && count <= 0xffff) || !(index >= 0 && index < count)) throw new Error("not a shard");
    const out = new Uint8Array(38);
    out[0] = 3;
    out.set(H.fromHex(owner), 1);
    out[33] = series;
    out[34] = count >> 8; out[35] = count & 0xff;
    out[36] = index >> 8; out[37] = index & 0xff;
    return out;
  }

  /** What a mods record signs: the generation, without series or index. */
  function generationParams(owner, count) {
    const out = new Uint8Array(35);
    out[0] = 3;
    out.set(H.fromHex(owner), 1);
    out[33] = count >> 8; out[34] = count & 0xff;
    return out;
  }

  /** { owner, series, count, index } of a shard's params; throws if they aren't one. */
  function readParams(params) {
    const p = Uint8Array.from(params);
    if (p.length !== 38 || p[0] !== 3) throw new Error("not a shard's params");
    const count = (p[34] << 8) | p[35], index = (p[36] << 8) | p[37];
    if (count === 0 || index >= count) throw new Error("not a shard's params");
    return { owner: hex(p.subarray(1, 33)), series: p[33], count, index };
  }

  /** The shard of an owner key (hex) in a generation of `count`: src/contracts/meadow_shard.zig shardOf. */
  function shardOf(key, count) {
    const h = blake3(H.fromHex(key));
    return (((h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]) >>> 0) % count;
  }

  // ---- records -----------------------------------------------------------------------

  const list = (xs) => (xs && xs.length ? xs.join(",") : "-");

  /** The unsigned part of a record. */
  function formatBody({ kind, hive, seq, nonce = 0, about = "", signer, key, mods = [], kept = [] }) {
    switch (kind) {
      case "list": return `list ${hive} ${seq} ${nonce} ${about}`;
      case "unlist": return `unlist ${hive} ${seq} ${nonce}`;
      case "hide": case "unhide": return `${kind} ${signer} ${hive} ${seq}`;
      case "ban": case "unban": return `${kind} ${signer} ${key} ${seq}`;
      case "mods": return `mods ${seq} ${list(mods)} ${list(kept)}`;
      case "moved": return `moved ${seq}`;
      default: throw new Error("not a meadow-shard record kind");
    }
  }

  /** A listing's work hash: BLAKE3 of the shard's params ‖ its unsigned part (as the meadow's). */
  const workId = (params, unsigned) => hex(blake3(FreenetClient.util.concatBytes(params, enc.encode(unsigned))));
  const rankOf = M.rankOf;
  const lineId = M.lineId;
  const work = M.work;

  /** `body` stamped with the shard's proof of work (a few seconds, in slices). */
  async function stamp(params, body, bits = DIFFICULTY, progress = () => {}) {
    const SLICE = 4000;
    const p = Uint8Array.from(params);
    for (let from = 0; ; from += SLICE) {
      const b = { ...body };
      for (b.nonce = from; b.nonce < from + SLICE; b.nonce++) if (work(workId(p, formatBody(b))) >= bits) return b;
      progress(from + SLICE);
      await new Promise((r) => setTimeout(r, 0));
    }
  }

  const ON = { list: true };
  const OUT = { unlist: true, hide: true, ban: true };
  const LISTING = { list: true, unlist: true };
  const MODERATION = { hide: true, unhide: true, ban: true, unban: true };
  const SHAPE = { list: 6, unlist: 5, hide: 5, unhide: 5, ban: 5, unban: 5, mods: 5, moved: 3 };
  const bad = () => { throw new Error("malformed meadow-shard record"); };
  const keyField = (s) => (/^[0-9a-f]{64}$/.test(s) ? s : bad());
  function hiveField(s) {
    const p = /^([0-9a-f]{2})+$/.test(s) && s.length <= 2 * (32 + MAX_NAME) ? H.parseParams(H.fromHex(s)) : null;
    return p || bad();
  }
  /** "-" or sorted, comma-separated items matching `re`, at most `max`. */
  function sortedList(s, re, max) {
    if (s === "-") return [];
    const xs = s.split(",");
    if (xs.length > max || xs.some((x, i) => !re.test(x) || (i > 0 && !(xs[i - 1] < x)))) bad();
    return xs;
  }
  /** The contract's base64 check: 4n characters up to 512, '=' only in the last two. */
  const isBase64 = (s) => s.length > 0 && s.length <= MAX_ABOUT && s.length % 4 === 0 && [...s].every((c, i) => /[A-Za-z0-9+/]/.test(c) || (c === "=" && i + 2 >= s.length));

  /** One line -> { kind, on, out, hive, owner, name, seq, nonce, about, signer, key, mods, kept, line }; throws if it isn't canonical. */
  function parseLine(line) {
    if (line.length < 130 || line.length > MAX_LINE) bad();
    const f = line.split(" ");
    const kind = f[0];
    if (!Object.prototype.hasOwnProperty.call(SHAPE, kind) || f.length !== SHAPE[kind] || !/^[0-9a-f]{128}$/.test(f[f.length - 1])) bad();
    const num = H.int;
    const r = { kind, on: !!ON[kind], out: !!OUT[kind], hive: "", owner: "", name: "", seq: 0, nonce: 0, about: "", signer: "", key: "", mods: [], kept: [], line };
    if (LISTING[kind]) {
      const p = hiveField(f[1]);
      Object.assign(r, { hive: f[1], owner: p.owner, name: p.name, seq: num(f[2]), nonce: num(f[3]) });
      if (kind === "list") { r.about = f[4]; if (!isBase64(r.about)) bad(); }
    } else if (kind === "hide" || kind === "unhide") {
      const p = hiveField(f[2]);
      Object.assign(r, { signer: keyField(f[1]), hive: f[2], owner: p.owner, name: p.name, seq: num(f[3]) });
    } else if (kind === "ban" || kind === "unban") {
      Object.assign(r, { signer: keyField(f[1]), key: keyField(f[2]), seq: num(f[3]) });
    } else if (kind === "mods") {
      Object.assign(r, { seq: num(f[1]), mods: sortedList(f[2], /^[0-9a-f]{64}$/, MAX_MODS), kept: sortedList(f[3], /^[0-9a-f]{16}$/, MAX_KEPT) });
    } else {
      r.seq = num(f[1]);
      if (r.seq > 255) bad(); // a series is a byte
    }
    if (!(r.seq >= 1) || Number.isNaN(r.nonce) || formatBody(r) !== f.slice(0, -1).join(" ")) bad();
    return r;
  }

  /** A shard state's records; an empty or missing state has none. A line this page can't read is skipped. */
  function parseState(text, strict = false) {
    if (!text) return [];
    if (!text.startsWith(emptyState)) throw new Error("not a meadow-shard state");
    return H.readLines(text.slice(emptyState.length).split("\n").filter((l) => l !== ""), parseLine, "meadow-shard", strict);
  }

  // ---- the contract's merge (src/contracts/meadow_shard.zig normalize), without signatures or work ----

  const takesOut = (r) => !!OUT[r.kind];
  const wins = (a, b) => (a.seq !== b.seq ? a.seq > b.seq : takesOut(a) !== takesOut(b) ? takesOut(a) : a.line < b.line);
  const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  const isHideKind = (r) => r.kind === "hide" || r.kind === "unhide";
  function targetOrder(a, b) {
    if (isHideKind(a) !== isHideKind(b)) return isHideKind(a) ? -1 : 1;
    return isHideKind(a) ? cmp(a.hive, b.hive) : cmp(a.key, b.key);
  }

  /**
   * What the contract refuses outright (verify, without signatures and work):
   * a record of another shard, a move to an earlier series, a ban of the
   * owner, a mods record naming the owner.
   */
  function check(p, r) {
    if (LISTING[r.kind] || isHideKind(r)) { if (shardOf(r.owner, p.count) !== p.index) throw new Error("a record of another shard"); }
    else if (r.kind === "ban" || r.kind === "unban") {
      if (shardOf(r.key, p.count) !== p.index) throw new Error("a record of another shard");
      if (r.key === p.owner) throw new Error("a meadow's owner can't be banned from it");
    } else if (r.kind === "mods") { if (r.mods.includes(p.owner)) throw new Error("a meadow's owner moderates it already"); }
    else if (r.kind === "moved" && r.seq <= p.series) throw new Error("a shard moves only to a later series");
  }

  /** The state's records (checked), in the contract's order, as a pure function of them. */
  function normalize(p, all) {
    const out = [];
    const owner = p.owner;
    let mods = null, moved = null;
    for (const r of all) {
      if (r.kind === "mods" && (!mods || r.seq > mods.seq || (r.seq === mods.seq && r.line < mods.line))) mods = r;
      if (r.kind === "moved" && (!moved || r.seq > moved.seq || (r.seq === moved.seq && r.line < moved.line))) moved = r;
    }
    const modKeys = mods ? mods.mods : [];
    const kept = new Set(mods ? mods.kept : []);
    if (mods) out.push(mods);
    if (moved) out.push(moved);

    // moderation: signed by the owner, a mod, or kept; per target the winner; at most MAX_MODERATION
    const moderation = all.filter((r) => MODERATION[r.kind] && (r.signer === owner || modKeys.includes(r.signer) || kept.has(lineId(r.line))));
    moderation.sort((a, b) => targetOrder(a, b) || (wins(a, b) ? -1 : wins(b, a) ? 1 : 0));
    let winners = [];
    for (const r of moderation) if (!winners.length || targetOrder(winners[winners.length - 1], r) !== 0) winners.push(r);
    if (winners.length > MAX_MODERATION) {
      winners.sort((a, b) => {
        const ao = a.signer === owner, bo = b.signer === owner;
        if (ao !== bo) return ao ? -1 : 1;
        if (takesOut(a) !== takesOut(b)) return takesOut(a) ? -1 : 1;
        return cmp(a.line, b.line);
      });
      winners = winners.slice(0, MAX_MODERATION);
    }
    const hidden = new Set(), banned = new Set();
    for (const r of winners) {
      if (r.kind === "hide") hidden.add(r.hive);
      if (r.kind === "ban") banned.add(r.key);
    }
    winners.sort((a, b) => cmp(a.line, b.line));
    out.push(...winners);

    // listings: per hive the winner, not hidden or banned; 16 per owner (lowest ranks); the shared budget
    const listings = all.filter((r) => LISTING[r.kind]).sort((a, b) => cmp(a.hive, b.hive) || (wins(a, b) ? -1 : wins(b, a) ? 1 : 0));
    const one = [];
    for (const r of listings) {
      if (one.length && one[one.length - 1].hive === r.hive) continue;
      if (hidden.has(r.hive) || banned.has(r.owner)) continue;
      one.push(r);
    }
    const rank = new Map(one.map((r) => [r, rankOf(r.hive)]));
    one.sort((a, b) => cmp(a.owner, b.owner) || cmp(rank.get(a), rank.get(b)));
    const capped = [];
    let run = 0;
    one.forEach((r, i) => {
      run = i > 0 && one[i - 1].owner === r.owner ? run + 1 : 0;
      if (run < MAX_PER_OWNER) capped.push(r);
    });
    const privileged = (r) => r.owner === owner || modKeys.includes(r.owner);
    capped.sort((a, b) => (privileged(a) !== privileged(b) ? (privileged(a) ? -1 : 1) : cmp(rank.get(a), rank.get(b))));
    const shown = capped.slice(0, Math.max(0, BUDGET - winners.length)).sort((a, b) => cmp(a.hive, b.hive));
    out.push(...shown);
    return out;
  }

  /**
   * `lines` (any order, duplicates allowed) as the shard's canonical state:
   * what a put must be where the node doesn't have the shard yet (it checks
   * the put as it is). Throws on a record the contract refuses outright.
   */
  function canonical(params, lines) {
    const p = readParams(params);
    const recs = new Map();
    for (const l of lines) {
      if (!l || l === HEADER) continue;
      if (recs.has(l)) continue;
      const r = parseLine(l);
      check(p, r);
      recs.set(l, r);
    }
    return emptyState + normalize(p, [...recs.values()]).map((r) => r.line + "\n").join("");
  }

  /** The contract's merge of a state and an update (a state or lines): for fakes and tests. */
  const merge = (params, oldText, add) => canonical(params, [...(oldText || "").split("\n"), ...String(add || "").split("\n")]);

  // ---- reading a shard ---------------------------------------------------------------

  /** The listing a shard holds for a hive: its fields with `owner_name`. Never throws. */
  function decodeListing(b64) {
    const a = H.decodeAbout(b64);
    const name = a.extra && typeof a.extra.owner_name === "string" ? a.extra.owner_name.slice(0, 64) : "";
    return { ...M.decodeListing(b64), owner_name: name };
  }

  /** A listing's about: the meadow's short JSON with the owner's name (kept, the description cut first). */
  function encodeListing({ description = "", topics = [], default_branch = "", archived = false, moved_to = null, owner_name = "" }) {
    const obj = { description: description.slice(0, 200), topics: topics.slice(0, 5).map((t) => t.slice(0, 24)) };
    if (default_branch) obj.default_branch = default_branch.slice(0, 40);
    if (archived) obj.archived = true;
    if (moved_to) obj.moved_to = moved_to;
    if (owner_name) obj.owner_name = String(owner_name).slice(0, 64);
    for (;;) {
      const b64 = btoa(String.fromCharCode(...enc.encode(JSON.stringify(obj))));
      if (b64.length <= MAX_ABOUT) return b64;
      if (obj.description) obj.description = obj.description.slice(0, Math.max(0, obj.description.length - 20));
      else if (obj.topics.length) obj.topics.pop();
      else if (obj.moved_to) delete obj.moved_to;
      else obj.owner_name = obj.owner_name.slice(0, obj.owner_name.length - 8);
    }
  }

  /**
   * A shard's moderation, from its (normalized) records: { version, mods,
   * kept, hides, bans, records (every moderation record kept), targets,
   * listings, full (no room for a new target: the page keeps under the cap),
   * moved (the series it continues in, or 0) }.
   */
  function moderation(records) {
    const m = records.find((r) => r.kind === "mods");
    const mv = records.find((r) => r.kind === "moved");
    const mod = records.filter((r) => MODERATION[r.kind]);
    return {
      version: m ? m.seq : 0, mods: m ? m.mods : [], kept: m ? m.kept : [], modsLine: m ? m.line : null,
      hides: mod.filter((r) => r.kind === "hide"), bans: mod.filter((r) => r.kind === "ban"),
      records: mod, targets: mod.length, listings: records.filter((r) => LISTING[r.kind]).length,
      full: mod.length >= MAX_MODERATION, moved: mv ? mv.seq : 0,
    };
  }

  /**
   * The `kept` of a new mods record naming `mods`, over every shard of a
   * generation (`records`, all their moderation records): the ids of those
   * signed by neither the owner nor a mod. At most MAX_KEPT: { kept, lapsed }
   * (the records past it, which stop counting; the page offers signing them
   * again as the owner).
   */
  function keptFor(records, owner, mods) {
    const byId = new Map();
    for (const r of records) if (MODERATION[r.kind] && r.signer !== owner && !mods.includes(r.signer)) byId.set(lineId(r.line), r);
    const ids = [...byId.keys()].sort();
    return { kept: ids.slice(0, MAX_KEPT), lapsed: ids.slice(MAX_KEPT).map((id) => byId.get(id)) };
  }

  // ---- Explore: the visit's order, search ------------------------------------------------

  /** A small stable hash (FNV-1a, 32 bits) for the visit's shuffle. */
  function fnv(s) {
    let h = 0x811c9dc5;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0; }
    return h >>> 0;
  }

  /**
   * The shards a visit walks, every generation's (oldest first): from a
   * random one (`start`, 0 to 1), then on in order, wrapping. A fixed start
   * would be worth grinding a key into.
   */
  function visitOrder(generations = GENERATIONS, start = Math.random()) {
    const slots = [];
    for (const count of generations) for (let index = 0; index < count; index++) slots.push({ count, index });
    const from = Math.floor(start * slots.length) % Math.max(1, slots.length);
    return [...slots.slice(from), ...slots.slice(0, from)];
  }

  /** Items of one shard shuffled for the visit (`seed`): stable while it lasts. */
  const shuffle = (items, seed) => [...items].sort((a, b) => fnv(seed + a.hive) - fnv(seed + b.hive) || cmp(a.hive, b.hive));

  /** A search's words and filters: { words, topics, owners } (lowercase). */
  function parseQuery(query) {
    const out = { words: [], topics: [], owners: [] };
    for (const w of String(query || "").toLowerCase().split(/\s+/).filter(Boolean)) {
      if (w.startsWith("topic:") && w.length > 6) out.topics.push(w.slice(6));
      else if (w.startsWith("owner:") && w.length > 6) out.owners.push(w.slice(6));
      else out.words.push(w);
    }
    return out;
  }

  /**
   * Explore's search over items { name, ownerName, owner_name, owner (id),
   * ownerKey, description, topics }: every word somewhere, every filter met;
   * ranked exact name, name prefix, name contains, topic, owner name,
   * description; ties keep `items`' order (the visit's).
   */
  function search(items, query) {
    const q = parseQuery(query);
    if (!q.words.length && !q.topics.length && !q.owners.length) return items;
    const phrase = q.words.join(" ");
    const scored = [];
    items.forEach((x, i) => {
      const name = x.name.toLowerCase(), topics = x.topics.map((t) => t.toLowerCase());
      const owners = [x.ownerName || "", x.owner_name || ""].map((s) => s.toLowerCase());
      const ids = [String(x.owner || "").toLowerCase(), String(x.ownerKey || "")];
      const desc = (x.description || "").toLowerCase();
      if (q.topics.some((t) => !topics.includes(t))) return;
      if (q.owners.some((o) => !owners.some((s) => s.includes(o)) && !ids.some((s) => s.startsWith(o)))) return;
      const hay = [name, ...owners, desc, ...topics].join(" ");
      if (!q.words.every((w) => hay.includes(w))) return;
      const tier = !phrase ? 0 : name === phrase ? 0 : name.startsWith(phrase) ? 1 : q.words.every((w) => name.includes(w)) ? 2
        : q.words.some((w) => topics.some((t) => t.includes(w))) ? 3 : q.words.some((w) => owners.some((s) => s.includes(w))) ? 4 : 5;
      scored.push({ x, tier, i });
    });
    return scored.sort((a, b) => a.tier - b.tier || a.i - b.i).map((s) => s.x);
  }

  return {
    KIND, SIGN_TYPE, HEADER, DIFFICULTY, BUDGET, MAX_MODERATION, MIN_LISTINGS, MAX_PER_OWNER, MAX_MODS, MAX_KEPT, MAX_ABOUT, GENERATIONS, emptyState,
    shardParams, generationParams, readParams, shardOf, formatBody, workId, rankOf, lineId, work, stamp,
    parseLine, parseState, normalize, canonical, merge, decodeListing, encodeListing, moderation, keptFor,
    fnv, visitOrder, shuffle, parseQuery, search,
  };
})();
