// The "CI wanted" board (HV-130 step 3): the `ci-wanted` contract's records,
// src/shared/ciwanted.zig's twin. Both run the vectors in
// src/shared/testdata/ci_wanted_vectors.json (tests/ciwanted_test.js).
//
//   params      0x05 ‖ the public meadow's owner key ‖ period (u16 BE) ‖ count (u16 BE) ‖ index (u16 BE)
//   period      Unix seconds ÷ 30 days: a fresh set of shards each period; readers read this and the last
//   shard       of a repository's owner key: the first 4 bytes of BLAKE3(key), big-endian, mod count
//
//   want <hive> <signer> <seq> <platforms> <need> <nonce> <about> <sig>
//   unwant <hive> <signer> <seq> <nonce> <sig>
//   mods <version> <extra> <mods> <kept> <sig>  by the meadow's owner (extra: HV-139's dial, 0 to 12 more bits of work)
//   hide|unhide <signer> <hive> <seq> <sig>      by the owner or a mod
//   ban|unban <signer> <key> <seq> <sig>         by the owner or a mod
//
// Posts are signed as type `ci-wanted` over the shard's params (the keeper
// signs them unasked; the page asks first); moderation as type `meadow` (the
// keeper's meadow questions), `mods` over the generation (0x05 ‖ owner ‖
// count), so one line serves every shard of every period. A post's work hash,
// BLAKE3 of the shard's params ‖ its unsigned part, needs 20 zero bits.
//
// The merge (normalize): mods; moderation by the owner, a mod or kept, per
// target the winner, at most 512 targets; posts per (hive, signer) the winner,
// unless hidden or banned (signer or the hive's owner), or short of 20 + extra
// bits of work when the mods record's extra is above 0; per hive 4 signers
// (the hive owner's own first, then by work hash); per owner key 16 hives
// (those with the owner's own post first); then 512 posts (the meadow owner's
// and mods' own first, then by work hash); unwants in the room left. Readers
// check what the contract can't: a maintainer's post (the hive's keepers), and
// the public meadow's own bans and hides. Needs freenet.js for BLAKE3.
"use strict";

const HiveCIWanted = (() => {
  const KIND = "ci-wanted"; // the Freenet module, and posts' signature type
  const MODERATION_TYPE = "meadow"; // moderation's signature type (the keeper's questions)
  const HEADER = "hive-ci-wanted-v1";
  const EMPTY = HEADER + "\n";
  const PERIOD_SECONDS = 30 * 24 * 60 * 60;
  const SHARDS = 16;
  const DIFFICULTY = 20;
  const MAX_POSTS = 512, MAX_MODERATION = MAX_POSTS, MAX_SIGNERS = 4, MAX_PER_OWNER = 16;
  /** The most a mods record raises posts' work (HV-139). */
  const MAX_EXTRA_WORK = 12;
  const MAX_MODS = 32, MAX_KEPT = 512, MAX_ABOUT = 256, MAX_NEED = 10000;
  const MAX_PLATFORMS = 8, MAX_NAME = 64, MAX_LINE = 16 * 1024;
  const MAX_INT = Number.MAX_SAFE_INTEGER;
  const enc = new TextEncoder();
  const blake3 = (bytes) => FreenetClient.util.blake3(bytes);
  const toHex = (bytes) => Array.from(bytes, (x) => x.toString(16).padStart(2, "0")).join("");
  const fromHex = (s) => Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
  const bytesOf = (params) => (typeof params === "string" ? fromHex(params) : Uint8Array.from(params));
  const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  const validPlatform = (s) => /^[a-z][a-z0-9_-]{0,31}$/.test(s);
  /** A hive name (records.zig validName). */
  const validName = (s) => /^[a-z0-9][a-z0-9._-]{0,63}$/.test(s);
  /** A number field: decimal, no leading zeros, at most 2^53 − 1; null if not. */
  const int = (s) => (/^(0|[1-9][0-9]{0,15})$/.test(s) && Number(s) <= MAX_INT ? Number(s) : null);

  // ---- params ----------------------------------------------------------------------

  /** A shard's params: the meadow's owner (hex), period, count and index. */
  function shardParams(owner, period, count = SHARDS, index = 0) {
    if (!/^[0-9a-f]{64}$/.test(owner)) throw new Error("the board's owner is a key");
    if (!(period >= 0 && period <= 0xffff) || !(count >= 1 && count <= 0xffff) || !(index >= 0 && index < count)) throw new Error("not a ci-wanted shard");
    const out = new Uint8Array(39);
    out[0] = 5;
    out.set(fromHex(owner), 1);
    out[33] = period >> 8; out[34] = period & 0xff;
    out[35] = count >> 8; out[36] = count & 0xff;
    out[37] = index >> 8; out[38] = index & 0xff;
    return out;
  }

  /** What a mods record signs: the generation, without period or index. */
  function generationParams(owner, count = SHARDS) {
    const out = new Uint8Array(35);
    out[0] = 5;
    out.set(fromHex(owner), 1);
    out[33] = count >> 8; out[34] = count & 0xff;
    return out;
  }

  /** { owner, period, count, index } of a shard's params (bytes or hex); throws if they aren't one. */
  function readParams(params) {
    const p = bytesOf(params);
    if (p.length !== 39 || p[0] !== 5) throw new Error("not a ci-wanted shard's params");
    const count = (p[35] << 8) | p[36], index = (p[37] << 8) | p[38];
    if (count === 0 || index >= count) throw new Error("not a ci-wanted shard's params");
    return { owner: toHex(p.subarray(1, 33)), period: (p[33] << 8) | p[34], count, index };
  }

  /** The period of a time (milliseconds, as Date.now()). */
  const periodOf = (ms = Date.now()) => Math.min(Math.floor(ms / 1000 / PERIOD_SECONDS), 0xffff);

  /** The shard of an owner key (hex) among `count`: ciwanted.zig shardOf (the meadow shards'). */
  function shardOf(key, count = SHARDS) {
    const h = blake3(fromHex(key));
    return (((h[0] << 24) | (h[1] << 16) | (h[2] << 8) | h[3]) >>> 0) % count;
  }

  // ---- records -----------------------------------------------------------------------

  const list = (xs) => (xs && xs.length ? xs.join(",") : "-");

  /** The unsigned part of a record. */
  function formatBody({ kind, hive = "", signer = "", seq, platforms = [], need = 0, nonce = 0, about = "-", key = "", extra = 0, mods = [], kept = [] }) {
    switch (kind) {
      case "want": return `want ${hive} ${signer} ${seq} ${platforms.join(",")} ${need} ${nonce} ${about}`;
      case "unwant": return `unwant ${hive} ${signer} ${seq} ${nonce}`;
      case "hide": case "unhide": return `${kind} ${signer} ${hive} ${seq}`;
      case "ban": case "unban": return `${kind} ${signer} ${key} ${seq}`;
      case "mods": return `mods ${seq} ${extra} ${list(mods)} ${list(kept)}`;
      default: throw new Error("not a ci-wanted record kind");
    }
  }

  /** The contract type a record is signed as. */
  const signType = (kind) => (kind === "want" || kind === "unwant" ? KIND : MODERATION_TYPE);

  /** What a record signs: "hive-v1 <type> <params hex>\n" ‖ the unsigned part; a mods record over the generation. */
  function signedMessage(params, body) {
    const p = readParams(params);
    const over = body.kind === "mods" ? generationParams(p.owner, p.count) : bytesOf(params);
    return `hive-v1 ${signType(body.kind)} ${toHex(over)}\n${formatBody(body)}`;
  }

  /** What the page asks the keeper to sign: { type, params (hex), line (the unsigned part) }. */
  function signRequest(params, body) {
    const p = readParams(params);
    const over = body.kind === "mods" ? generationParams(p.owner, p.count) : bytesOf(params);
    return { type: signType(body.kind), params: toHex(over), line: formatBody(body) };
  }

  /** The work hash (hex) of an unsigned part in shard `params`. */
  const workId = (params, unsigned) => toHex(blake3(FreenetClient.util.concatBytes(bytesOf(params), enc.encode(unsigned))));
  const lineId = (line) => toHex(blake3(enc.encode(line)).subarray(0, 8));

  /** Leading zero bits of a hash (hex). */
  function work(idHex) {
    let n = 0;
    for (let i = 0; i < idHex.length; i += 2) {
      const x = parseInt(idHex.slice(i, i + 2), 16);
      if (x !== 0) return n + Math.clz32(x) - 24;
      n += 8;
    }
    return n;
  }

  /** `body` stamped with the shard's proof of work (a few seconds, in slices). */
  async function stamp(params, body, bits = DIFFICULTY, progress = () => {}) {
    const SLICE = 4000;
    const p = bytesOf(params);
    for (let from = body.nonce || 0; ; from += SLICE) {
      const b = { ...body };
      for (b.nonce = from; b.nonce < from + SLICE; b.nonce++) if (work(workId(p, formatBody(b))) >= bits) return b;
      progress(from + SLICE);
      await new Promise((r) => setTimeout(r, 0));
    }
  }

  const POST = { want: true, unwant: true };
  const OUT = { unwant: true, hide: true, ban: true };
  const MODERATION = { hide: true, unhide: true, ban: true, unban: true };
  const SHAPE = { want: 9, unwant: 6, hide: 5, unhide: 5, ban: 5, unban: 5, mods: 6 };
  const bad = () => { throw new Error("malformed ci-wanted record"); };
  const keyField = (s) => (/^[0-9a-f]{64}$/.test(s) ? s : bad());
  function hiveField(s) {
    if (!/^([0-9a-f]{2})+$/.test(s) || s.length <= 64 || s.length > 2 * (32 + MAX_NAME)) bad();
    const name = String.fromCharCode(...fromHex(s.slice(64)));
    if (!validName(name)) bad();
    return { owner: s.slice(0, 64), name };
  }
  /** "-" or sorted, comma-separated items matching `re`, at most `max`. */
  function sortedList(s, re, max) {
    if (s === "-") return [];
    const xs = s.split(",");
    if (xs.length > max || xs.some((x, i) => !re.test(x) || (i > 0 && !(xs[i - 1] < x)))) bad();
    return xs;
  }
  /** "-", or base64 of 4n characters up to 256, '=' only in the last two. */
  const validAbout = (s) => s === "-" || (s.length > 0 && s.length <= MAX_ABOUT && s.length % 4 === 0 && [...s].every((c, i) => /[A-Za-z0-9+/]/.test(c) || (c === "=" && i + 2 >= s.length)));

  /** One line of shard `params` -> { kind, hive, owner, name, signer, seq, platforms, need, nonce, about, key, extra, mods, kept, sig, line, rank }; throws if it isn't canonical. */
  function parseLine(params, line) {
    if (line.length < 130 || line.length > MAX_LINE) bad();
    const f = line.split(" ");
    const kind = f[0];
    if (!Object.prototype.hasOwnProperty.call(SHAPE, kind) || f.length !== SHAPE[kind] || !/^[0-9a-f]{128}$/.test(f[f.length - 1])) bad();
    const r = { kind, hive: "", owner: "", name: "", signer: "", seq: 0, platforms: [], need: 0, nonce: 0, about: "-", key: "", extra: 0, mods: [], kept: [], sig: f[f.length - 1], line, rank: "" };
    if (POST[kind]) {
      Object.assign(r, { hive: f[1], ...hiveField(f[1]), signer: keyField(f[2]), seq: int(f[3]) });
      if (kind === "want") {
        r.platforms = f[4].split(",");
        if (r.platforms.length > MAX_PLATFORMS || !r.platforms.every(validPlatform)) bad();
        for (let i = 1; i < r.platforms.length; i++) if (!(r.platforms[i - 1] < r.platforms[i])) bad();
        r.need = int(f[5]);
        r.nonce = int(f[6]);
        r.about = f[7];
        if (r.need === null || r.need > MAX_NEED || !validAbout(r.about)) bad();
      } else r.nonce = int(f[4]);
      if (r.nonce === null) bad();
    } else if (kind === "hide" || kind === "unhide") {
      Object.assign(r, { signer: keyField(f[1]), hive: f[2], ...hiveField(f[2]), seq: int(f[3]) });
    } else if (kind === "ban" || kind === "unban") {
      Object.assign(r, { signer: keyField(f[1]), key: keyField(f[2]), seq: int(f[3]) });
    } else {
      Object.assign(r, { seq: int(f[1]), extra: int(f[2]), mods: sortedList(f[3], /^[0-9a-f]{64}$/, MAX_MODS), kept: sortedList(f[4], /^[0-9a-f]{16}$/, MAX_KEPT) });
      if (r.extra === null || r.extra > MAX_EXTRA_WORK) bad();
    }
    if (!(r.seq >= 1)) bad();
    const unsigned = formatBody(r);
    if (unsigned + " " + r.sig !== line) bad();
    if (POST[kind]) r.rank = workId(params, unsigned);
    return r;
  }

  /** A shard state's records; an empty or missing state has none. A line this page can't read is skipped, unless `strict`. */
  function parseState(params, text, strict = false) {
    if (!text) return [];
    if (!text.startsWith(EMPTY)) throw new Error("not a ci-wanted state");
    const out = [];
    for (const l of text.slice(EMPTY.length).split("\n")) {
      if (l === "") continue;
      try { out.push(parseLine(params, l)); } catch (e) { if (strict) throw e; }
    }
    return out;
  }

  /** The post has the shard's proof of work. */
  const hasWork = (rec, bits = DIFFICULTY) => !!rec.rank && work(rec.rank) >= bits;

  // ---- the contract's merge (ciwanted.zig normalize), without signatures or work ----

  const takesOut = (r) => !!OUT[r.kind];
  const wins = (a, b) => (a.seq !== b.seq ? a.seq > b.seq : takesOut(a) !== takesOut(b) ? takesOut(a) : a.line < b.line);
  const byWinner = (a, b) => (wins(a, b) ? -1 : wins(b, a) ? 1 : 0);
  const byRank = (a, b) => cmp(a.rank, b.rank) || cmp(a.line, b.line);
  const isHideKind = (r) => r.kind === "hide" || r.kind === "unhide";
  function targetOrder(a, b) {
    if (isHideKind(a) !== isHideKind(b)) return isHideKind(a) ? -1 : 1;
    return isHideKind(a) ? cmp(a.hive, b.hive) : cmp(a.key, b.key);
  }
  const ownPost = (r) => r.signer === r.owner;

  /**
   * What the contract refuses outright (verify, without signatures and work):
   * a post or hide of another shard, a ban of the owner, a mods record naming
   * the owner.
   */
  function check(p, r) {
    if (POST[r.kind] || isHideKind(r)) { if (shardOf(r.owner, p.count) !== p.index) throw new Error("a record of another shard"); }
    else if (r.kind === "ban" || r.kind === "unban") { if (r.key === p.owner) throw new Error("the board's owner can't be banned from it"); }
    else if (r.kind === "mods" && r.mods.includes(p.owner)) throw new Error("the board's owner moderates it already");
  }

  /** The state's records, in the contract's order, as a pure function of them. `caps` for tests. */
  function normalize(p, all, caps = {}) {
    const C = { posts: MAX_POSTS, moderation: MAX_MODERATION, signers: MAX_SIGNERS, per_owner: MAX_PER_OWNER, ...caps };
    const out = [];
    const owner = p.owner;
    let mods = null;
    for (const r of all) if (r.kind === "mods" && (!mods || r.seq > mods.seq || (r.seq === mods.seq && r.line < mods.line))) mods = r;
    const modKeys = mods ? mods.mods : [];
    const kept = new Set(mods ? mods.kept : []);
    const extra = mods ? mods.extra : 0;
    if (mods) out.push(mods);

    // moderation: signed by the owner, a mod, or kept; per target the winner; at most C.moderation
    const moderation = all.filter((r) => MODERATION[r.kind] && (r.signer === owner || modKeys.includes(r.signer) || kept.has(lineId(r.line))));
    moderation.sort((a, b) => targetOrder(a, b) || byWinner(a, b));
    let winners = [];
    for (const r of moderation) if (!winners.length || targetOrder(winners[winners.length - 1], r) !== 0) winners.push(r);
    if (winners.length > C.moderation) {
      winners.sort((a, b) => {
        const ao = a.signer === owner, bo = b.signer === owner;
        if (ao !== bo) return ao ? -1 : 1;
        if (takesOut(a) !== takesOut(b)) return takesOut(a) ? -1 : 1;
        return cmp(a.line, b.line);
      });
      winners = winners.slice(0, C.moderation);
    }
    const hidden = new Set(), banned = new Set();
    for (const r of winners) {
      if (r.kind === "hide") hidden.add(r.hive);
      if (r.kind === "ban") banned.add(r.key);
    }
    winners.sort((a, b) => cmp(a.line, b.line));
    out.push(...winners);

    // posts: per (hive, signer) the winner, not hidden or banned
    const posts = all.filter((r) => POST[r.kind]).sort((a, b) => cmp(a.hive, b.hive) || cmp(a.signer, b.signer) || byWinner(a, b));
    const live = [], gone = [];
    posts.forEach((r, i) => {
      if (i > 0 && posts[i - 1].hive === r.hive && posts[i - 1].signer === r.signer) return;
      if (hidden.has(r.hive) || banned.has(r.signer) || banned.has(r.owner)) return;
      if (extra > 0 && work(r.rank) < DIFFICULTY + extra) return; // HV-139: the owner's dial
      (r.kind === "want" ? live : gone).push(r);
    });
    // per hive at most C.signers: the hive owner's own first, then by rank
    live.sort((a, b) => cmp(a.hive, b.hive) || (ownPost(a) !== ownPost(b) ? (ownPost(a) ? -1 : 1) : byRank(a, b)));
    const hives = [];
    for (let i = 0; i < live.length;) {
      let j = i + 1;
      while (j < live.length && live[j].hive === live[i].hive) j++;
      hives.push({ lead: live[i], own: ownPost(live[i]), posts: live.slice(i, Math.min(j, i + C.signers)) });
      i = j;
    }
    // per owner key at most C.per_owner hives: those with the owner's own post first, then by rank
    hives.sort((a, b) => cmp(a.lead.owner, b.lead.owner) || (a.own !== b.own ? (a.own ? -1 : 1) : cmp(a.lead.rank, b.lead.rank) || cmp(a.lead.hive, b.lead.hive)));
    const capped = [];
    let run = 0;
    hives.forEach((h, i) => {
      run = i > 0 && hives[i - 1].lead.owner === h.lead.owner ? run + 1 : 0;
      if (run < C.per_owner) capped.push(...h.posts);
    });
    // the budget: the meadow owner's and mods' own first, then by rank; unwants in the room left
    const privileged = (r) => r.signer === owner || modKeys.includes(r.signer);
    capped.sort((a, b) => (privileged(a) !== privileged(b) ? (privileged(a) ? -1 : 1) : byRank(a, b)));
    const shown = capped.slice(0, C.posts);
    const back = gone.sort(byRank).slice(0, C.posts - shown.length);
    out.push(...[...shown, ...back].sort((a, b) => cmp(a.line, b.line)));
    return out;
  }

  /**
   * `lines` (any order, duplicates allowed) as the shard's canonical state:
   * what a put must be where the node doesn't have the shard yet. Throws on a
   * record the contract refuses outright.
   */
  function canonical(params, lines, caps) {
    const p = readParams(params);
    const recs = new Map();
    for (const l of lines) {
      if (!l || l === HEADER || recs.has(l)) continue;
      const r = parseLine(params, l);
      check(p, r);
      recs.set(l, r);
    }
    return EMPTY + normalize(p, [...recs.values()], caps).map((r) => r.line + "\n").join("");
  }

  /** The contract's merge of a state and an update (a state or lines): for fakes and tests. */
  const merge = (params, oldText, add) => canonical(params, [...(oldText || "").split("\n"), ...String(add || "").split("\n")]);

  // ---- reading ------------------------------------------------------------------------

  /** A post's about: { image, note } (strings, cut), or {} if there's none or it isn't JSON. Never throws. */
  function decodeAbout(b64) {
    if (!b64 || b64 === "-") return {};
    try {
      const o = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))));
      const out = {};
      if (o && typeof o.image === "string") out.image = o.image.slice(0, 80);
      if (o && typeof o.note === "string") out.note = o.note.slice(0, 160);
      return out;
    } catch { return {}; }
  }

  /** An about for { image, note }: "-" when both are empty; the note cut first, then the image, to fit 256 characters. */
  function encodeAbout({ image = "", note = "" } = {}) {
    const o = {};
    if (image) o.image = String(image).slice(0, 80);
    if (note) o.note = String(note).slice(0, 160);
    for (;;) {
      if (!o.image && !o.note) return "-";
      const b64 = btoa(String.fromCharCode(...enc.encode(JSON.stringify(o))));
      if (b64.length <= MAX_ABOUT) return b64;
      if (o.note) o.note = o.note.slice(0, Math.max(0, o.note.length - 8)) || undefined;
      else o.image = o.image.slice(0, Math.max(0, o.image.length - 8)) || undefined;
      if (o.note === undefined) delete o.note;
      if (o.image === undefined) delete o.image;
    }
  }

  /** The live posts of a shard's records: { hive, owner, name, signer, platforms, need, about, seq, own } for each `want` (unwants aren't posts). */
  const posts = (records) => records.filter((r) => r.kind === "want").map((r) => ({ hive: r.hive, owner: r.owner, name: r.name, signer: r.signer, platforms: r.platforms, need: r.need, about: decodeAbout(r.about), seq: r.seq, own: ownPost(r) }));

  /** A shard's moderation: { version, extra, mods, kept, modsLine, hides, bans, targets, full }. */
  function moderation(records) {
    const m = records.find((r) => r.kind === "mods");
    const mod = records.filter((r) => MODERATION[r.kind]);
    return {
      version: m ? m.seq : 0, extra: m ? m.extra : 0, mods: m ? m.mods : [], kept: m ? m.kept : [], modsLine: m ? m.line : null,
      hides: mod.filter((r) => r.kind === "hide"), bans: mod.filter((r) => r.kind === "ban"),
      targets: mod.length, full: mod.length >= MAX_MODERATION,
    };
  }

  return {
    KIND, MODERATION_TYPE, HEADER, EMPTY, PERIOD_SECONDS, SHARDS, DIFFICULTY, MAX_EXTRA_WORK, MAX_POSTS, MAX_MODERATION, MAX_SIGNERS, MAX_PER_OWNER, MAX_MODS, MAX_KEPT, MAX_ABOUT, MAX_NEED,
    shardParams, generationParams, readParams, periodOf, shardOf, formatBody, signType, signedMessage, signRequest, workId, lineId, work, stamp,
    parseLine, parseState, hasWork, check, normalize, canonical, merge, decodeAbout, encodeAbout, posts, moderation,
  };
})();
