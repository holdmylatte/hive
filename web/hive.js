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
      default: throw new Error(`unknown record: ${line.slice(0, 40)}`);
    }
    if (formatBody(r) !== unsigned || !isHex(sig, SIG_HEX)) throw new Error(`malformed record: ${line.slice(0, 60)}`);
    // the contract refuses these too (records.zig parseLine); a ref's name goes into the commands the page shows
    if (r.kind === "ref" && !validRefName(r.name)) throw new Error(`malformed record: ${line.slice(0, 60)}`);
    return Object.assign(r, { line, sig });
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

  /** What each ref points to: highest seq across slots, ties to the smaller key; deleted refs left out. */
  function effectiveRefs(records) {
    const best = new Map();
    for (const r of records) {
      if (r.kind !== "ref") continue;
      const b = best.get(r.name);
      if (!b || r.seq > b.seq || (r.seq === b.seq && r.signer < b.signer)) best.set(r.name, r);
    }
    return [...best.values()].filter((r) => !/^0+$/.test(r.target)).sort((a, b) => (a.name < b.name ? -1 : 1));
  }

  /** The quick-browse snapshot of commit `target` (HV-09): its comb id (hex), or null. The contract keeps one per tip. */
  function snapOf(records, target) {
    const s = records.find((r) => r.kind === "snap" && r.target === target);
    return s ? s.id : null;
  }

  /** The seq a new record for `name` needs to win. */
  function nextSeq(records, name) {
    return 1 + records.filter((r) => r.kind === "ref" && r.name === name).reduce((m, r) => Math.max(m, r.seq), 0);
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
   * A hive holds this many ref records (`ref` lines and `refs` batches: one signature each) and
   * lists this many pushes. While every ref is its own line, MAX_REFS is also how many branches
   * and tags fit; batches (HV-185 step 2) hold up to MAX_REF_ENTRIES in all, in MAX_REF_BYTES of
   * lines.
   */
  const MAX_REFS = 512, MAX_REF_ENTRIES = 8192, MAX_REF_BYTES = 768 * 1024, MAX_COMBS = 512;

  /**
   * HV-185: a hive's ref slots, one per (name, signer) of a maintainer, a deleted branch or tag's
   * included: its line (target 0…0) has to beat the older one a peer may still hold, so it keeps its
   * place. A state as the contract stores it has one line per slot.
   */
  const refSlots = (records) => records.filter((r) => r.kind === "ref").length;

  /** HV-185: the slots once `signer` signs refs named `names`: a name they have no line for takes a new one. */
  function refSlotsAfter(records, signer, names) {
    const have = new Set(records.filter((r) => r.kind === "ref" && r.signer === signer).map((r) => r.name));
    return refSlots(records) + new Set(names.filter((n) => !have.has(n))).size;
  }

  /** HV-185: why a write wouldn't fit, in the page's words, or null. `combs`: new pushes it lists. */
  function fullReason(records, signer, names, combs = 0) {
    const slots = refSlotsAfter(records, signer, names);
    if (slots > MAX_REFS) return `This would give the repository ${slots} branches and tags, and a repository holds ${MAX_REFS}. A deleted branch or tag still takes its place. Push fewer of them (with git, only the release tags, for example: git push hive 'refs/tags/v*').`;
    const listed = records.filter((r) => r.kind === "comb").length + combs;
    if (combs && listed > MAX_COMBS) return `This would make the repository list ${listed} pushes, and a repository lists ${MAX_COMBS}. Compact pushes in Settings, then try again.`;
    return null;
  }

  /** HV-185: the contract's "the hive is full" (either limit), counted from `records`, the hive as it is now. */
  function fullMessage(records, signer, names, combs = 0) {
    return fullReason(records, signer, names, combs)
      || `The repository is full: it has ${refSlots(records)} of the ${MAX_REFS} branches and tags (a deleted one still counts) and ${records.filter((r) => r.kind === "comb").length} of the ${MAX_COMBS} pushes a repository can hold.`;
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
    MAX_REFS, MAX_REF_ENTRIES, MAX_REF_BYTES, MAX_COMBS, refSlots, refSlotsAfter, fullReason, fullMessage,
    covers, knownKeys, uncovered, coversFor, snapOf,
    encodeAbout, decodeAbout, toHex, fromHex, isHex,
    MAX_LABELS, MAX_LABEL_ID, STARTER_LABELS, LABEL_RULE, validLabelName, cleanLabels, checkLabels, labelsOf,
  };
})();
