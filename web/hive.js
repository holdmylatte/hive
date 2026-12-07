// Hive repository records (hives) in the browser: the same text format as
// src/shared/records.zig and src/contracts/hive.zig. The node checks signatures and merges;
// the page parses states, formats unsigned records for the keeper to sign,
// and computes what a hive's refs point to. Defines one global, HiveRecords.
"use strict";

const HiveRecords = (() => {
  const HEADER = "hive-repo-v1";
  const SIG_HEX = 128;
  const MAX_NAME = 64;
  const MAX_ABOUT = 4096;
  const isHex = (s, n) => typeof s === "string" && s.length === n && /^[0-9a-f]+$/.test(s);
  const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  const fromHex = (s) => Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
  /** The largest number a record carries (records.zig max_int): 2^53 − 1, the largest integer a Number holds exactly. */
  const MAX_INT = Number.MAX_SAFE_INTEGER;
  /** A number field (decimal, no leading zeros, at most MAX_INT) as a Number; NaN otherwise, which fails a record's round trip. */
  const int = (s) => (/^(0|[1-9][0-9]{0,15})$/.test(s) && Number(s) <= MAX_INT ? Number(s) : NaN);

  /**
   * A state's lines -> records. A line `parse` can't read is skipped (and
   * logged), so one bad record can't hide the others (HV-42); `strict`
   * throws instead (the fake node in the tests checks states this way).
   */
  function readLines(lines, parse, what, strict = false) {
    const out = [];
    for (const line of lines) {
      try {
        out.push(parse(line));
      } catch (e) {
        if (strict) throw e;
        console.warn(`${what}: skipped a record the page can't read: ${e.message}`);
      }
    }
    return out;
  }

  // ---- params ------------------------------------------------------------------

  /** A hive name starts with a letter or digit, so it never reads as an
   *  option ("-x") or a hidden or parent directory (".x", "..") in the
   *  commands and scripts the page builds from it (HV-55). */
  const validName = (name) => typeof name === "string" && /^[a-z0-9][a-z0-9._-]{0,63}$/.test(name);
  const NAME_RULE = "Use 1 to 64 of a-z, 0-9, . _ -, starting with a letter or digit";

  /** owner public key (hex) + hive name -> params bytes */
  function params(ownerHex, name) {
    if (!isHex(ownerHex, 64) || !validName(name)) throw new Error("bad hive owner or name");
    const out = new Uint8Array(32 + name.length);
    out.set(fromHex(ownerHex));
    for (let i = 0; i < name.length; i++) out[32 + i] = name.charCodeAt(i);
    return out;
  }

  function parseParams(bytes) {
    if (bytes.length < 33 || bytes.length > 32 + MAX_NAME) return null;
    const name = String.fromCharCode(...bytes.subarray(32));
    return validName(name) ? { owner: toHex(bytes.subarray(0, 32)), name } : null;
  }

  /** refs/heads/... or refs/tags/... in git's safe subset (records.zig validRefName). */
  function validRefName(name) {
    if (name.length > 200) return false;
    const m = /^refs\/(heads|tags)\/(.+)$/.exec(name);
    if (!m) return false;
    const rest = m[2];
    if (rest.includes("..") || rest.endsWith(".lock")) return false;
    // no dot-led or dash-led part: "-x" reads as an option in the git commands the page shows (HV-54)
    return rest.split("/").every((p) => p.length > 0 && p[0] !== "." && p[0] !== "-" && !p.endsWith(".") && /^[A-Za-z0-9._-]+$/.test(p));
  }

  // ---- records -------------------------------------------------------------------

  /** The unsigned line of a record; byte-identical to records.formatBody. */
  function formatBody(body) {
    const list = (items, f) => (items && items.length ? items.map(f).join(",") : "-");
    switch (body.kind) {
      case "meta":
        return `meta ${body.version} ${list(body.keepers, (k) => k)} ${list(body.retired, (r) => `${r.key}:${r.cap}`)} ${body.about || "-"}`;
      case "ref":
        return `ref ${body.name} ${body.signer} ${body.seq} ${body.target}`;
      case "comb":
        return `comb ${body.signer} ${body.n} ${body.id} ${list(body.covers, (c) => `${c.key}:${c.n}`)}`;
      case "snap":
        return `snap ${body.signer} ${body.target} ${body.id}`;
      case "refs": // HV-185: a batch, entries sorted by name
        return `refs ${body.signer} ${body.gen} ${body.entries.map((e) => `${e.name}:${e.seq}:${e.target}`).join(",")}`;
      default:
        throw new Error(`unknown record kind ${body.kind}`);
    }
  }

  const pairs = (s) => (s === "-" ? [] : s.split(",").map((p) => { const [key, n] = p.split(":"); return { key, n: int(n) }; }));

  function parseLine(line) {
    const sig = line.slice(-SIG_HEX);
    const unsigned = line.slice(0, -SIG_HEX - 1);
    const f = unsigned.split(" ");
    let r;
    switch (f[0]) {
      case "meta":
        r = { kind: "meta", version: int(f[1]), keepers: f[2] === "-" ? [] : f[2].split(","),
          retired: pairs(f[3]).map((p) => ({ key: p.key, cap: p.n })), about: f[4] === "-" ? "" : f[4] };
        break;
      case "ref": r = { kind: "ref", name: f[1], signer: f[2], seq: int(f[3]), target: f[4] }; break;
      case "comb": r = { kind: "comb", signer: f[1], n: int(f[2]), id: f[3], covers: pairs(f[4]) }; break;
      case "snap": r = { kind: "snap", signer: f[1], target: f[2], id: f[3] }; break;
      case "refs":
        r = { kind: "refs", signer: f[1], gen: int(f[2]), entries: (f[3] || "").split(",").map((x) => { const [name, seq, target, ...more] = x.split(":"); return { name, seq: int(seq), target: more.length ? "" : target }; }) };
        break;
      default: throw new Error(`unknown record: ${line.slice(0, 40)}`);
    }
    if (formatBody(r) !== unsigned || !isHex(sig, SIG_HEX)) throw new Error(`malformed record: ${line.slice(0, 60)}`);
    // the contract refuses these too (records.zig parseLine); a ref's name goes into the commands the page shows
    if (r.kind === "ref" && !validRefName(r.name)) throw new Error(`malformed record: ${line.slice(0, 60)}`);
    if (r.kind === "refs" && !validBatch(r)) throw new Error(`malformed record: ${line.slice(0, 60)}`);
    return Object.assign(r, { line, sig });
  }

  /** HV-185: a batch as records.zig checks one: gen 1 or more, 1 to MAX_BATCH entries strictly sorted by name, each a ref name, seq and commit id. */
  const MAX_BATCH = 8192;
  const isTarget = (t) => typeof t === "string" && (t.length === 40 || t.length === 64) && /^[0-9a-f]+$/.test(t);
  function validBatch(r) {
    if (!(r.gen >= 1) || !isHex(r.signer, 64) || r.entries.length < 1 || r.entries.length > MAX_BATCH) return false;
    return r.entries.every((e, i) => e.seq >= 1 && validRefName(e.name) && isTarget(e.target) && (i === 0 || r.entries[i - 1].name < e.name));
  }

  /** A hive state (text) -> records. The node only stores checked, normalized states; a line this page can't read is skipped (`readLines`). */
  function parseState(text, strict = false) {
    if (!text.startsWith(HEADER + "\n")) throw new Error("not a hive");
    return readLines(text.slice(HEADER.length + 1).split("\n").filter(Boolean), parseLine, "hive", strict);
  }

  const emptyState = HEADER + "\n";

  function meta(records) {
    return records.find((r) => r.kind === "meta") || null; // normalized: at most one
  }

  /** The owner and the meta's keepers. */
  function keepers(records, owner) {
    const m = meta(records);
    return [owner, ...(m ? m.keepers : [])];
  }

  // ---- refs (src/contracts/hive.zig rule 3; HV-185) ---------------------------------------------
  //
  // A `ref` line moves one (name, signer) slot; a `refs` batch moves many under one signature,
  // and a `ref` line reads as a batch of one with gen 0. Per slot the winning entry is the highest
  // seq, then the higher gen, then the smaller line; a ref record stays while it holds a winner.
  // The effective ref is the highest seq among the slots' winners, ties to the smaller key.

  /** Every entry of the ref records: { signer, name, seq, gen, target, line, rec }. */
  function refEntries(records) {
    const out = [];
    for (const r of records) {
      if (r.kind === "ref") out.push({ signer: r.signer, name: r.name, seq: r.seq, gen: 0, target: r.target, line: r.line, rec: r });
      else if (r.kind === "refs") for (const e of r.entries) out.push({ signer: r.signer, name: e.name, seq: e.seq, gen: r.gen, target: e.target, line: r.line, rec: r });
    }
    return out;
  }
  /** Within a slot, `a` beats `b`. */
  const winsSlot = (a, b) => (a.seq !== b.seq ? a.seq > b.seq : a.gen !== b.gen ? a.gen > b.gen : a.line < b.line);
  /** As a ref's effective entry, `a` comes before `b` (the first of a name is the slots' winners' effective one). */
  const aheadOf = (a, b) => (a.seq !== b.seq ? a.seq > b.seq : a.signer !== b.signer ? a.signer < b.signer : winsSlot(a, b));

  /** Each slot's winner: "<signer> <name>" -> entry. */
  function slotWinners(records) {
    const best = new Map();
    for (const e of refEntries(records)) {
      const k = `${e.signer} ${e.name}`;
      const b = best.get(k);
      if (!b || winsSlot(e, b)) best.set(k, e);
    }
    return best;
  }

  /** The ref records among `records` the contract keeps (each line once): those holding a slot's winner. */
  function keptRefRecords(records) {
    const seen = new Set(), refs = [];
    for (const r of records) if ((r.kind === "ref" || r.kind === "refs") && !seen.has(r.line)) { seen.add(r.line); refs.push(r); }
    const winners = new Set([...slotWinners(refs).values()].map((e) => e.rec));
    return refs.filter((r) => winners.has(r));
  }

  /** What each ref points to: highest seq across slots, ties to the smaller key; deleted refs left out. */
  function effectiveRefs(records) {
    const best = new Map();
    for (const e of refEntries(records)) {
      const b = best.get(e.name);
      if (!b || aheadOf(e, b)) best.set(e.name, e);
    }
    return [...best.values()].filter((e) => !/^0+$/.test(e.target)).sort((a, b) => (a.name < b.name ? -1 : 1))
      .map((e) => ({ kind: "ref", name: e.name, signer: e.signer, seq: e.seq, target: e.target }));
  }

  /** The winning entry of `signer`'s slot for `name` ({ name, seq, target }), or null. */
  function myWinner(records, signer, name) {
    let best = null;
    for (const e of refEntries(records)) if (e.signer === signer && e.name === name && (!best || winsSlot(e, best))) best = e;
    return best && { name: best.name, seq: best.seq, target: best.target };
  }

  /** The quick-browse snapshot of commit `target` (HV-09): its comb id (hex), or null. The contract keeps one per tip. */
  function snapOf(records, target) {
    const s = records.find((r) => r.kind === "snap" && r.target === target);
    return s ? s.id : null;
  }

  /** The seq a new record for `name` needs to win: one above any slot's, in lines and batches. */
  function nextSeq(records, name) {
    return 1 + refEntries(records).filter((e) => e.name === name).reduce((m, e) => Math.max(m, e.seq), 0);
  }

  /** The next comb number for `signer`: above their own combs and anything covering them. */
  function nextN(records, signer) {
    let n = 0;
    for (const r of records) {
      if (r.kind !== "comb") continue;
      if (r.signer === signer) n = Math.max(n, r.n);
      for (const c of r.covers) if (c.key === signer) n = Math.max(n, c.n);
    }
    return n + 1;
  }

  // ---- limits (src/contracts/hive.zig max_ref_records, max_ref_entries, max_ref_bytes, max_comb_lines; HV-185)

  /**
   * A hive keeps at most MAX_REFS ref records (`ref` lines and `refs` batches: one signature
   * each), MAX_REF_ENTRIES branches and tags in them (a deleted one and an older move in a kept
   * batch count too) in MAX_REF_BYTES of lines, and lists MAX_COMBS pushes.
   */
  const MAX_REFS = 512, MAX_REF_ENTRIES = 8192, MAX_REF_BYTES = 768 * 1024, MAX_COMBS = 512;
  /** From this many ref records a write folds its signer's into one, when that frees at least REFS_FOLD_MIN (remote.zig refs_compact_at). */
  const REFS_COMPACT_AT = 448, REFS_FOLD_MIN = 16;

  /** HV-185: what the ref records among `records` take once kept: { records, entries, bytes } (hive.zig refRoom). */
  function refRoom(records) {
    const room = { records: 0, entries: 0, bytes: 0 };
    for (const r of keptRefRecords(records)) {
      room.records++;
      room.entries += r.kind === "refs" ? r.entries.length : 1;
      room.bytes += r.line.length + 1;
    }
    return room;
  }

  /** Which limit `room` is over ("records", "entries", "bytes"), or null. */
  const overOf = (room) => (room.records > MAX_REFS ? "records" : room.entries > MAX_REF_ENTRIES ? "entries" : room.bytes > MAX_REF_BYTES ? "bytes" : null);

  /** `records` and the record `body` would be (signature zeros: the limits count bytes, not who signed). */
  const withBody = (records, body) => [...records, Object.assign({}, body, { line: `${formatBody(body)} ${"0".repeat(SIG_HEX)}` })];

  /** `signer`'s highest batch number (a `ref` line's is 0) and their ref records. */
  const highestGen = (records, signer) => records.reduce((g, r) => (r.kind === "refs" && r.signer === signer ? Math.max(g, r.gen) : g), 0);
  const refRecordsOf = (records, signer) => records.filter((r) => (r.kind === "ref" || r.kind === "refs") && r.signer === signer).length;

  /** One batch of every slot of `signer`'s (its winner), `moves` (entries) in place of theirs; null past MAX_BATCH. */
  function foldOf(records, signer, moves) {
    const by = new Map();
    for (const e of slotWinners(records).values()) if (e.signer === signer) by.set(e.name, { name: e.name, seq: e.seq, target: e.target });
    for (const m of moves) by.set(m.name, m);
    const entries = [...by.values()].sort((a, b) => (a.name < b.name ? -1 : 1));
    return entries.length && entries.length <= MAX_BATCH ? { kind: "refs", signer, gen: highestGen(records, signer) + 1, entries } : null;
  }

  /**
   * HV-185: what `signer` signs for `moves` ([{ name, target }], distinct names; all zeros
   * deletes) in the hive `records`: { body, compacted, replaced, room } with one batch, or a fold
   * of the signer's refs with the moves in it when the batch would pass a limit or leave
   * REFS_COMPACT_AT records (as the git helper's planRefs); { full: { over, room } } when neither fits.
   */
  function planRefs(records, signer, moves) {
    const entries = moves.map((m) => ({ name: m.name, seq: nextSeq(records, m.name), target: m.target })).sort((a, b) => (a.name < b.name ? -1 : 1));
    const batch = { kind: "refs", signer, gen: highestGen(records, signer) + 1, entries };
    const room = refRoom(withBody(records, batch));
    const mine = refRecordsOf(records, signer);
    const fits = !overOf(room), near = room.records >= REFS_COMPACT_AT && mine + 1 >= REFS_FOLD_MIN;
    if (fits && !near) return { body: batch, compacted: false, replaced: 0, room };
    const fold = mine > 0 ? foldOf(records, signer, entries) : null;
    if (fold) {
      const r = refRoom(withBody(records, fold));
      if (!overOf(r)) return { body: fold, compacted: true, replaced: mine, room: r };
      if (!fits) return { full: { over: overOf(r), room: r } };
    }
    if (fits) return { body: batch, compacted: false, replaced: 0, room };
    return { full: { over: overOf(room), room } };
  }

  /** `signer`'s refs folded into one batch (Settings' "Fold"), or null when they're in one record or none. */
  const refsFold = (records, signer) => (refRecordsOf(records, signer) < 2 ? null : foldOf(records, signer, []));

  const FEWER = "A deleted branch or tag still counts. Push fewer of them (with git, only the release tags, for example: git push hive 'refs/tags/v*').";

  /** HV-185: a full plan's words. */
  function refsFullText({ over, room }) {
    if (over === "entries") return `This would give the repository ${room.entries} branches and tags, and a repository holds ${MAX_REF_ENTRIES}. ${FEWER}`;
    if (over === "bytes") return `This would make the repository's branches and tags take ${Math.ceil(room.bytes / 1024)} KiB, and a repository holds ${MAX_REF_BYTES / 1024} KiB of them (long names take more). ${FEWER}`;
    return `The repository's branches and tags would be in ${room.records} signed records, and a repository holds ${MAX_REFS}. Folding yours into one isn't enough: the other maintainers fold theirs (git hive compact). Ask them to, then try again.`;
  }

  /** HV-185: why a write wouldn't fit, in the page's words, or null. `moves`: [{ name, target }]; `combs`: new pushes it lists. */
  function fullReason(records, signer, moves, combs = 0) {
    const plan = moves.length ? planRefs(records, signer, moves) : null;
    if (plan && plan.full) return refsFullText(plan.full);
    const listed = records.filter((r) => r.kind === "comb").length + combs;
    if (combs && listed > MAX_COMBS) return `This would make the repository list ${listed} pushes, and a repository lists ${MAX_COMBS}. Compact pushes in Settings, then try again.`;
    return null;
  }

  /** HV-185: the contract's "the hive is full" (any limit), counted from `records`, the hive as it is now. */
  function fullMessage(records, signer, moves, combs = 0) {
    const room = refRoom(records);
    return fullReason(records, signer, moves, combs)
      || `The repository is full: it has ${room.entries} of the ${MAX_REF_ENTRIES} branches and tags a repository can hold (a deleted one still counts), in ${room.records} of its ${MAX_REFS} signed records, and ${records.filter((r) => r.kind === "comb").length} of the ${MAX_COMBS} pushes.`;
  }

  /**
   * HV-185: a state an older release's contract made, as the current contract keeps it: at most
   * MAX_SNAPS snapshots (the first lines; the rest are a cache). Everything else moves as it is.
   */
  const MAX_SNAPS = 32;
  function movableState(text) {
    let snaps = 0;
    return text.split("\n").filter((l) => !l.startsWith("snap ") || ++snaps <= MAX_SNAPS).join("\n");
  }

  // ---- compaction (src/contracts/hive.zig, "combs"; DESIGN.md, "Compaction") ----------------

  const coverOf = (b, key) => { const c = b.covers.find((e) => e.key === key); return c ? c.n : 0; };

  /** `b` holds everything `x` holds: x's own push and everything x covers (hive.zig `covers`). */
  function covers(b, x) {
    return coverOf(b, x.signer) >= x.n && x.covers.every((e) => coverOf(b, e.key) >= e.n);
  }

  /** Keys whose combs can be covered: the owner, the keepers, retired keepers (HV-06). */
  function knownKeys(records, owner) {
    const m = meta(records);
    return new Set([owner, ...(m ? m.keepers : []), ...(m ? m.retired.map((r) => r.key) : [])]);
  }

  /**
   * As the contract drops covered combs: a comb with covers covers others only
   * if every key it lists is known, and a comb is coverable only if its signer
   * and every key it lists are known. Returns the combs not covered.
   */
  function uncovered(combs, known) {
    const allKnown = (c) => c.covers.every((e) => known.has(e.key));
    const coverers = combs.filter((b) => b.covers.length && allKnown(b));
    return combs.filter((x) => !(known.has(x.signer) && allKnown(x) && coverers.some((b) => b !== x && covers(b, x))));
  }

  /** The covers vector a comb needs to cover all of `combs`: per key the highest n it holds, sorted by key. */
  function coversFor(combs) {
    const v = new Map();
    const raise = (key, n) => v.set(key, Math.max(v.get(key) || 0, n));
    for (const c of combs) {
      raise(c.signer, c.n);
      for (const e of c.covers) raise(e.key, e.n);
    }
    return [...v].sort(([a], [b]) => (a < b ? -1 : 1)).map(([key, n]) => ({ key, n }));
  }

  // ---- about: base64 of UTF-8 JSON, not read by the contract ---------------------

  function encodeAbout(obj) {
    const bytes = new TextEncoder().encode(JSON.stringify(obj));
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    const b64 = btoa(bin);
    if (b64.length > MAX_ABOUT) throw new Error(obj && Array.isArray(obj.labels) && obj.labels.length ? "The description and the tags are too long for the repository's settings: shorten the description or remove a tag." : "the description is too long");
    return b64;
  }

  const ABOUT_KNOWN = ["description", "default_branch", "topics", "swarm_of", "buzz", "moved_to", "archived", "labels"];

  // ---- tags (HV-72): a hive's set in its about; posts name them by id ---------------
  // Page-only: the contracts don't read the about's JSON or a post's text. A hive
  // with no `labels` in its about has the starter set; its ids are fixed, so the
  // first save of the settings writes the same set and tags set before keep
  // their meaning. A new tag takes an id above every one used (STARTER_LABELS'
  // too), so an id never comes back with another meaning.

  const MAX_LABELS = 24;
  const MAX_LABEL_ID = 9999;
  const STARTER_LABELS = Object.freeze([
    { id: 1, name: "bug", hue: 0 },
    { id: 2, name: "idea", hue: 270 },
    { id: 3, name: "question", hue: 210 },
    { id: 4, name: "docs", hue: 180 },
    { id: 5, name: "good first issue", hue: 120 },
  ].map(Object.freeze));
  const LABEL_RULE = "A tag is 1 to 24 letters, digits, spaces, dots, dashes or underscores, starting and ending with a letter or digit.";
  const validLabelName = (s) => typeof s === "string" && s.length <= 24 && /^[\p{L}\p{N}](?:[\p{L}\p{N} ._-]*[\p{L}\p{N}])?$/u.test(s) && !/ {2}/.test(s);
  const validLabelId = (v) => Number.isInteger(v) && v >= 1 && v <= MAX_LABEL_ID;
  const labelKey = (name) => name.toLowerCase();

  /** An about's `labels`, as read: well-formed tags only, ids and names (case-blind) once each, at most 24. */
  function cleanLabels(list) {
    const out = [], ids = new Set(), names = new Set();
    for (const x of Array.isArray(list) ? list : []) {
      if (out.length >= MAX_LABELS) break;
      if (!x || typeof x !== "object" || !validLabelId(x.id) || !validLabelName(x.name)) continue;
      if (ids.has(x.id) || names.has(labelKey(x.name))) continue;
      ids.add(x.id); names.add(labelKey(x.name));
      out.push({ id: x.id, name: x.name, hue: Number.isInteger(x.hue) && x.hue >= 0 && x.hue <= 359 ? x.hue : 30 });
    }
    return out;
  }

  /** The tags the owner is about to save; throws with a message for people. */
  function checkLabels(list) {
    if (!Array.isArray(list)) throw new Error("No tags given.");
    if (list.length > MAX_LABELS) throw new Error(`At most ${MAX_LABELS} tags.`);
    const ids = new Set(), names = new Set();
    for (const x of list) {
      if (!validLabelName(x.name)) throw new Error(`“${x.name}”: ${LABEL_RULE}`);
      if (!validLabelId(x.id) || ids.has(x.id)) throw new Error("A tag's id is missing or taken twice: reload the settings.");
      if (names.has(labelKey(x.name))) throw new Error(`There are two tags called “${x.name}”.`);
      if (!(Number.isInteger(x.hue) && x.hue >= 0 && x.hue <= 359)) throw new Error("A tag's color is a hue from 0 to 359.");
      ids.add(x.id); names.add(labelKey(x.name));
    }
    return list.map((x) => ({ id: x.id, name: x.name, hue: x.hue }));
  }

  /** A hive's tags: its about's (null: none written yet) or the starter set. */
  const labelsOf = (aboutLabels) => (Array.isArray(aboutLabels) ? aboutLabels : STARTER_LABELS);

  /**
   * Never throws: `about` is whatever the owner signed. Only known fields are
   * read; the others come back in `extra`, so saving settings keeps them.
   * `moved_to` (HV-20): the hive this one moved to, { owner (hex key), name }.
   */
  function decodeAbout(b64) {
    try {
      const bin = atob(b64);
      const obj = JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, (c) => c.charCodeAt(0))));
      const str = (v, max) => (typeof v === "string" ? v.slice(0, max) : "");
      const byte = (v, max) => (Number.isInteger(v) && v >= 0 && v <= max ? v : 0);
      return {
        description: str(obj.description, 500),
        // a branch name only, not an option: it goes into the commands the Push tab shows (HV-46)
        default_branch: typeof obj.default_branch === "string" && validRefName(`refs/heads/${obj.default_branch}`) ? obj.default_branch : "",
        topics: Array.isArray(obj.topics) ? obj.topics.filter((t) => typeof t === "string").slice(0, 10).map((t) => t.slice(0, 30)) : [],
        swarm_of: obj.swarm_of && typeof obj.swarm_of === "object" ? { owner: str(obj.swarm_of.owner, 64), name: str(obj.swarm_of.name, 64) } : null,
        // the buzz instance (HV-08, src/contracts/buzz.zig params): proof of work and series, 0 by default
        buzz: obj.buzz && typeof obj.buzz === "object" ? { difficulty: byte(obj.buzz.difficulty, 32), series: byte(obj.buzz.series, 255) } : null,
        // renamed or retired (HV-20)
        moved_to: obj.moved_to && typeof obj.moved_to === "object" && isHex(obj.moved_to.owner, 64) && validName(obj.moved_to.name) ? { owner: obj.moved_to.owner, name: obj.moved_to.name } : null,
        archived: obj.archived === true,
        // tags (HV-72): null when the owner never saved any (the starter set shows)
        labels: Array.isArray(obj.labels) ? cleanLabels(obj.labels) : null,
        extra: obj && typeof obj === "object" && !Array.isArray(obj) ? Object.fromEntries(Object.entries(obj).filter(([k]) => !ABOUT_KNOWN.includes(k))) : {},
      };
    } catch {
      return { description: "", default_branch: "", topics: [], swarm_of: null, buzz: null, moved_to: null, archived: false, labels: null, extra: {} };
    }
  }

  // ---- key backups ---------------------------------------------------------------
  // The keeper's seed (keeper.zig "export") as one string to keep somewhere
  // safe: "hive-key-" + base58(seed ‖ 4-byte check). Needs freenet.js.

  const BACKUP_PREFIX = "hive-key-";
  const backupCheck = (seed) => FreenetClient.util.blake3(FreenetClient.util.concatBytes(new TextEncoder().encode("hive key backup"), seed)).subarray(0, 4);

  /** seed (64 hex) -> backup string */
  function backupString(seedHex) {
    const seed = fromHex(seedHex);
    return BACKUP_PREFIX + FreenetClient.util.base58Encode(FreenetClient.util.concatBytes(seed, backupCheck(seed)));
  }

  /** backup string -> seed (64 hex); throws with a message for people */
  function parseBackup(text) {
    const s = text.trim();
    if (!s.startsWith(BACKUP_PREFIX)) throw new Error(`A Hive key backup starts with “${BACKUP_PREFIX}”.`);
    let bytes;
    try { bytes = FreenetClient.util.base58Decode(s.slice(BACKUP_PREFIX.length)); } catch { throw new Error("That backup has a character that can't be in one: check for typos."); }
    if (bytes.length !== 36) throw new Error("That backup is too short or too long: copy all of it.");
    const seed = bytes.subarray(0, 32);
    if (toHex(backupCheck(seed)) !== toHex(bytes.subarray(32))) throw new Error("That backup doesn't check out: a character is wrong.");
    return toHex(seed);
  }

  return {
    HEADER, emptyState, validName, NAME_RULE, validRefName, params, parseParams, backupString, parseBackup,
    MAX_INT, int, readLines, formatBody, parseLine, parseState, meta, keepers, effectiveRefs, nextSeq, nextN,
    MAX_REFS, MAX_REF_ENTRIES, MAX_REF_BYTES, MAX_COMBS, MAX_BATCH, MAX_SNAPS, REFS_COMPACT_AT, REFS_FOLD_MIN,
    refEntries, slotWinners, keptRefRecords, myWinner, refRoom, overOf, planRefs, refsFold, refRecordsOf, refsFullText,
    fullReason, fullMessage, movableState,
    covers, knownKeys, uncovered, coversFor, snapOf,
    encodeAbout, decodeAbout, toHex, fromHex, isHex,
    MAX_LABELS, MAX_LABEL_ID, STARTER_LABELS, LABEL_RULE, validLabelName, cleanLabels, checkLabels, labelsOf,
  };
})();
