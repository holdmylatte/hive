// Buzz in the browser (HV-08): a hive's issues and pollen (pull requests),
// the same text records as src/contracts/buzz.zig. The node checks signatures, work
// and moderation; the page formats records for the keeper to sign, stamps
// posts with proof of work when the hive asks for it, and reads threads
// out of a state. Defines one global, HiveBuzz. Needs hive.js, and
// freenet.js for BLAKE3 (post ids).
"use strict";

const HiveBuzz = (() => {
  const H = HiveRecords;
  const HEADER = "hive-buzz-v1";
  const SIG_HEX = 128;
  const MAX_TEXT = 8 * 1024; // src/contracts/buzz.zig max_post
  const MAX_HIDE_IDS = 64;
  const KINDS = ["issue", "pollen", "comment", "edit", "close", "reopen", "merge"];
  const REASONS = ["spam", "abuse", "off-topic", "other"];
  const isHex = H.isHex;
  const enc = new TextEncoder();

  // ---- params: hive params ‖ difficulty ‖ series -----------------------------------

  /** The buzz instance of a hive: `difficulty` and `series` come from the hive's about (`buzz`), 0 by default. */
  function params(hiveParams, difficulty = 0, series = 0) {
    if (!(difficulty >= 0 && difficulty <= 32 && series >= 0 && series <= 255)) throw new Error("bad buzz settings");
    const out = new Uint8Array(hiveParams.length + 2);
    out.set(hiveParams);
    out[hiveParams.length] = difficulty;
    out[hiveParams.length + 1] = series;
    return out;
  }

  // ---- records ------------------------------------------------------------------------

  const list = (items) => (items && items.length ? items.join(",") : "-");

  /** The unsigned part of a record; byte-identical to buzz.zig formatBody. */
  function formatBody(b) {
    switch (b.kind) {
      case "post":
        return `post ${b.author} ${b.time} ${b.type} ${b.thread || "-"} ${b.target || "-"} ${b.nonce || 0} ${b.text || "-"}`;
      case "hide":
        return `hide ${b.signer} ${b.reason} ${b.ids.join(",")}`;
      case "mods":
        return `mods ${b.version} ${list(b.mods)} ${list(b.banned)}`;
      default:
        throw new Error(`unknown buzz record ${b.kind}`);
    }
  }

  const optId = (s) => (s === "-" ? null : s);
  const keys = (s) => (s === "-" ? [] : s.split(","));

  /** A post's id: BLAKE3 of its unsigned part, hex. Other records name posts by it. */
  const postId = (unsigned) => H.toHex(FreenetClient.util.blake3(enc.encode(unsigned)));
  /** What a post's work is counted on: BLAKE3 of the buzz params ‖ its unsigned part, hex (src/contracts/buzz.zig workId, HV-45). */
  const workId = (params, unsigned) => H.toHex(FreenetClient.util.blake3(FreenetClient.util.concatBytes(params, enc.encode(unsigned))));

  function parseLine(line) {
    const sig = line.slice(-SIG_HEX);
    const unsigned = line.slice(0, -SIG_HEX - 1);
    const f = unsigned.split(" ");
    let r;
    switch (f[0]) {
      case "post":
        r = { kind: "post", author: f[1], time: H.int(f[2]), type: f[3], thread: optId(f[4]), target: optId(f[5]), nonce: H.int(f[6]), text: f[7] === "-" ? "" : f[7] };
        if (!KINDS.includes(r.type)) throw new Error(`unknown post kind ${r.type}`);
        r.id = postId(unsigned);
        break;
      case "hide": r = { kind: "hide", signer: f[1], reason: f[2], ids: f[3].split(",") }; break;
      case "mods": r = { kind: "mods", version: H.int(f[1]), mods: keys(f[2]), banned: keys(f[3]) }; break;
      default: throw new Error(`unknown buzz record: ${line.slice(0, 40)}`);
    }
    if (formatBody(r) !== unsigned || !isHex(sig, SIG_HEX)) throw new Error(`malformed buzz record: ${line.slice(0, 60)}`);
    return Object.assign(r, { line, sig });
  }

  /** A buzz state (text) -> records; a line this page can't read is skipped (H.readLines), so the other threads still show (HV-42). */
  function parseState(text, strict = false) {
    if (!text.startsWith(HEADER + "\n")) throw new Error("not a buzz");
    return H.readLines(text.slice(HEADER.length + 1).split("\n").filter(Boolean), parseLine, "buzz", strict);
  }

  const emptyState = HEADER + "\n";

  /** The owner's moderation record (normalized: at most one). */
  function modsOf(records) {
    return records.find((r) => r.kind === "mods") || { version: 0, mods: [], banned: [] };
  }

  // ---- text: base64 of UTF-8 JSON ---------------------------------------------------

  /**
   * How much of a post's 8 KiB the text takes (HV-58): `size`, the length of
   * its base64 field, and `left`, about how many more characters fit (UTF-8
   * bytes: a character outside ASCII takes two to four). Negative when over.
   */
  function room(obj) {
    const size = 4 * Math.ceil(enc.encode(JSON.stringify(obj)).length / 3);
    return { size, left: Math.floor(((MAX_TEXT - size) * 3) / 4) };
  }

  function encodeText(obj) {
    const r = room(obj);
    if (r.size > MAX_TEXT) throw new Error(`That's too long: a post holds about ${(Math.floor((MAX_TEXT * 3) / 4 / 100) * 100).toLocaleString("en")} characters of text. Remove about ${(-r.left).toLocaleString("en")}.`);
    const bytes = enc.encode(JSON.stringify(obj));
    let bin = "";
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin);
  }

  /** HV-91: a refs/for pull request's pushes, at most this many (a push split into 20 MiB parts, HV-12). */
  const MAX_PUSHED_COMBS = 32;

  /**
   * A refs/for pull request's `from` (HV-91): { combs: [comb id, hex], tip:
   * commit, topic: "" or a branch-like name }, or null when any of it isn't
   * so (src/shared/views.zig pushedFrom reads it the same way).
   */
  function pushedFrom(f) {
    const { combs, tip } = f;
    const topic = f.topic === undefined ? "" : f.topic;
    if (combs.length > MAX_PUSHED_COMBS || !combs.every((c) => isHex(c, 64)) || new Set(combs).size !== combs.length) return null;
    if (!(isHex(tip, 40) || isHex(tip, 64))) return null;
    if (typeof topic !== "string" || topic.length > 64 || (topic !== "" && !H.validRefName(`refs/heads/${topic}`))) return null;
    return { combs: [...combs], tip, topic };
  }

  const isCommit = (s) => /^[0-9a-f]{40}([0-9a-f]{24})?$/.test(s);

  /** HV-101: the forges `git hive import` brings issues from, as an imported post names them. */
  const IMPORT_FORGES = { github: "GitHub", forgejo: "Forgejo", gitea: "Gitea" };
  const IMPORT_URL = /^https:\/\/[\x21\x23-\x3b\x3d\x3f-\x5b\x5d-\x7e]{1,504}$/; // printable ASCII but " < > \, 512 at most
  const IMPORT_LOGIN = /^[A-Za-z0-9._\-[\]]{1,64}$/;
  const utf8Length = (s) => new TextEncoder().encode(s).length;
  /**
   * HV-101: where an imported post comes from: { from, url, login, number,
   * time, pull: { state, base, head, commit } }, the known fields only; null
   * when any of it isn't so (src/shared/views.zig importedFrom reads it the
   * same way). Its signer is the owner or a moderator who imported it: threads keeps it only
   * from them or a keeper (HV-144).
   */
  function importedFrom(x) {
    if (!x || typeof x !== "object" || Array.isArray(x)) return null;
    if (!Object.hasOwn(IMPORT_FORGES, x.from) || typeof x.url !== "string" || !IMPORT_URL.test(x.url)) return null;
    const out = { from: x.from, url: x.url, login: "" };
    const has = (k) => x[k] !== undefined; // present: then as it should be, null too is refused
    if (has("login")) { if (typeof x.login !== "string" || !IMPORT_LOGIN.test(x.login)) return null; out.login = x.login; }
    if (has("number")) { if (!(Number.isInteger(x.number) && x.number >= 1 && x.number <= 1_000_000_000)) return null; out.number = x.number; }
    if (has("time")) { if (!(Number.isInteger(x.time) && x.time >= 0 && x.time <= Number.MAX_SAFE_INTEGER)) return null; out.time = x.time; }
    if (has("pull")) {
      const p = x.pull;
      if (!p || typeof p !== "object" || Array.isArray(p) || !["open", "closed", "merged"].includes(p.state)) return null;
      const pull = { state: p.state, base: "", head: "", commit: "" };
      for (const k of ["base", "head"]) {
        if (p[k] === undefined) continue;
        if (typeof p[k] !== "string" || utf8Length(p[k]) > 200) return null;
        pull[k] = p[k];
      }
      if (p.commit !== undefined) { if (typeof p.commit !== "string" || !isCommit(p.commit)) return null; pull.commit = p.commit; }
      out.pull = pull;
    }
    return out;
  }

  /** HV-92: a review's verdict: accept, ask for changes, or only comment. */
  const REVIEWS = ["accept", "changes", "comment"];
  const MAX_LINE_COMMENTS = 50;
  /**
   * A review's line comments (HV-92): [{ path, line, side, text }], `side`
   * "new" (an added or unchanged line, numbered in the pull request's
   * version) or "old" (a removed line, numbered in the target's). Those not
   * so are dropped; at most MAX_LINE_COMMENTS.
   */
  function lineComments(list) {
    if (!Array.isArray(list)) return [];
    const out = [];
    for (const c of list) {
      if (out.length >= MAX_LINE_COMMENTS) break;
      if (!c || typeof c !== "object") continue;
      const { path, line, side, text } = c;
      if (typeof path !== "string" || !path || path.length > 4096 || path.startsWith("/") || path.split("/").some((x) => !x || x === "." || x === "..")) continue;
      if (!Number.isInteger(line) || line < 1 || line > 10_000_000 || (side !== "new" && side !== "old")) continue;
      if (typeof text !== "string" || !text.trim()) continue;
      out.push({ path, line, side, text: text.slice(0, MAX_TEXT) });
    }
    return out;
  }

  // HV-192: a decision's options: 2 to 4, each 1 to MAX_OPTION characters with something but spaces
  const MIN_OPTIONS = 2, MAX_OPTIONS = 4, MAX_OPTION = 200;
  /** HV-192: how much a decision weighs, the queue's order: major first. */
  const IMPACTS = ["major", "normal", "minor"];

  /**
   * HV-192: an issue's `decision` ({ options, recommended?, impact? }): { options,
   * recommended (an index, or null), impact ("normal" when not given) }, all of it as written or
   * null (src/shared/views.zig decisionFrom reads it the same way). The question is the issue's
   * title, its context the body.
   */
  function decisionFrom(x) {
    if (!x || typeof x !== "object" || Array.isArray(x) || !Array.isArray(x.options)) return null;
    const options = x.options;
    if (options.length < MIN_OPTIONS || options.length > MAX_OPTIONS) return null;
    if (!options.every((o) => typeof o === "string" && o.length >= 1 && o.length <= MAX_OPTION && /[^ \t\r\n]/.test(o))) return null;
    let recommended = null;
    if (x.recommended !== undefined && x.recommended !== null) {
      if (!Number.isInteger(x.recommended) || x.recommended < 0 || x.recommended >= options.length) return null;
      recommended = x.recommended;
    }
    let impact = "normal";
    if (x.impact !== undefined) {
      if (!IMPACTS.includes(x.impact)) return null;
      impact = x.impact;
    }
    return { options: [...options], recommended, impact };
  }

  /** Never throws: text is whatever its author signed. Only known fields, as strings. */
  function decodeText(b64) {
    const str = (v, max) => (typeof v === "string" ? v.slice(0, max) : "");
    try {
      if (!b64) return { title: "", body: "" };
      const obj = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))));
      const out = { title: str(obj.title, 200), body: str(obj.body, MAX_TEXT) };
      if (obj.from && typeof obj.from === "object" && Array.isArray(obj.from.combs)) {
        // HV-91: pushed with `git push … HEAD:refs/for/<branch>`: the pushes it stored (unlisted
        // combs, in order), its tip and the push's topic; all of it as written, or no branch at all
        const p = pushedFrom(obj.from);
        if (p) out.from = p;
      } else if (obj.from && typeof obj.from === "object") {
        out.from = { owner: str(obj.from.owner, 64), name: str(obj.from.name, 64), ref: str(obj.from.ref, 200), target: str(obj.from.target, 64) };
        if (!isHex(out.from.owner, 64) || !H.validName(out.from.name) || !H.validRefName(out.from.ref)) delete out.from;
      }
      if (typeof obj.into === "string" && H.validRefName(obj.into)) out.into = obj.into;
      if (typeof obj.commit === "string" && /^[0-9a-f]{40}([0-9a-f]{24})?$/.test(obj.commit)) out.commit = obj.commit;
      // tags (HV-72): ids of the hive's tags; on an opening post its first set, on a comment the thread's new set
      if (Array.isArray(obj.labels)) out.labels = [...new Set(obj.labels.filter((x) => Number.isInteger(x) && x >= 1 && x <= H.MAX_LABEL_ID))].slice(0, H.MAX_LABELS);
      // HV-92: a pull request's draft state (its opening post, or a comment that changes it), the
      // commit a comment is about (`tip`), a revision it records, and a review with its line comments
      if (obj.draft === true || obj.draft === false) out.draft = obj.draft;
      if (typeof obj.tip === "string" && isCommit(obj.tip)) out.tip = obj.tip;
      if (out.tip && Number.isInteger(obj.revision) && obj.revision >= 1 && obj.revision <= 100_000) out.revision = obj.revision;
      if (REVIEWS.includes(obj.review)) {
        out.review = obj.review;
        out.lineComments = lineComments(obj.comments);
      }
      // HV-101: brought by `git hive import` from another forge
      if (obj.imported !== undefined) {
        const im = importedFrom(obj.imported);
        if (im) out.imported = im;
      }
      // HV-123: a maintainer's go-ahead for CI to run a pull request's commit (a stranger's
      // waits for one: HV-118 step 5); counts only from the owner or a hive keeper (threads)
      if (typeof obj.approve === "string" && isCommit(obj.approve)) out.approve = obj.approve;
      // HV-192: a decision (an issue's opening post: its options), an answer to one (a comment's
      // `decide`: an option's index, or "other") and a maintainer taking one up (`accept_decision`);
      // who may do what is read in threads
      if (obj.decision !== undefined) {
        const d = decisionFrom(obj.decision);
        if (d) out.decision = d;
      }
      if (obj.decide === "other" || (Number.isInteger(obj.decide) && obj.decide >= 0 && obj.decide < MAX_OPTIONS)) out.decide = obj.decide;
      if (obj.accept_decision === true) out.acceptDecision = true;
      return out;
    } catch {
      return { title: "", body: "" };
    }
  }

  // ---- proof of work ----------------------------------------------------------------

  /** Leading zero bits of a hex hash. */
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
   * The post with the first nonce whose work hash in the buzz `params` has
   * the params' difficulty in zero bits. Hashes in slices, yielding to the
   * page between them (a delegate can't do it: the node limits its time).
   * `progress(tries)` after each slice.
   */
  async function stamp(params, post, progress = () => {}) {
    for (let from = 0; ; from += SLICE) {
      const found = stampSlice(params, post, from);
      if (found) return found;
      progress(from + SLICE);
      await new Promise((r) => setTimeout(r, 0));
    }
  }

  const SLICE = 2000;

  /** The post with the first nonce in [from, from + SLICE) that has the params' difficulty, or null. */
  function stampSlice(params, post, from) {
    const p = { ...post, kind: "post", nonce: from };
    const bytes = Uint8Array.from(params);
    const difficulty = bytes[bytes.length - 2];
    if (!difficulty) return { ...p, nonce: 0 };
    for (; p.nonce < from + SLICE; p.nonce++) if (work(workId(bytes, formatBody(p))) >= difficulty) return p;
    return null;
  }

  // ---- threads ----------------------------------------------------------------------

  /**
   * The order of a thread's posts and events (HV-59): by time, then by author
   * key, then by id, so every viewer sees the same order. A time is the
   * author's claim; the page stamps a post in a thread at least a second
   * after the thread's newest post (LiveModel.postAll), so one person's posts
   * keep the order they were made in. Different people's posts in the same
   * second have no "first": author then id is just the same answer everywhere.
   */
  const order = (a, b) => a.time - b.time || (a.author < b.author ? -1 : a.author > b.author ? 1 : 0) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
  const EVENTS = ["close", "reopen", "merge"];

  /**
   * A tag change's text (HV-72): the thread's whole new set as ids, and a body
   * that pages from before tags (1.0.2 and older) show as the comment.
   */
  const labelsText = (defs, ids) => {
    const names = ids.map((id) => (defs.find((d) => d.id === id) || {}).name).filter(Boolean);
    return { body: names.length ? `Tags: ${names.join(", ")}` : "Tags: none", labels: ids };
  };

  /** The ids among `ids` that are the hive's tags, in the hive's order. */
  const knownLabels = (defs, ids) => defs.filter((d) => ids.includes(d.id)).map((d) => d.id);

  /**
   * Threads out of a normalized state, newest first. The contract keeps every
   * post; who may do what is read here:
   *   - an edit counts if its author wrote the post it edits (the latest wins);
   *   - close and reopen count from the thread's author, the owner, a mod or a
   *     hive keeper; merge (pollen only) from the owner or a hive keeper;
   *   - tags (HV-72): the thread's author sets them in the opening post; after
   *     that a comment with `labels` from the owner or a keeper sets the whole
   *     set (the newest wins) and shows as an event. One from anyone else is a
   *     plain comment: its tags count for nothing.
   *   - pull requests (HV-92): `draft` in the opening post, then a comment
   *     with `draft` from the thread's author, the owner or a keeper changes
   *     it (an event "draft" or "ready" when it does; never a comment).
   *     `revisions` [{ n, tip, from, id, author, time }]: the tip it opened
   *     with, then each new one: a refs/for pull request's from its author's
   *     edits (`from` its pushes), a branch's from comments with `revision`
   *     and `tip` by the same people. Reviews stay comments (`review`,
   *     `lineComments`, `tip`).
   *   - CI (HV-123): a comment on a pull request with `approve` (a commit) from
   *     the owner or a keeper lets runners run that commit (`approvals`); from
   *     anyone else, or on an issue, it's a plain comment.
   *   - decisions (HV-192): an issue whose opening post has `decision` (its
   *     options) is one: `decision` { options, recommended, impact, accepted,
   *     acceptedBy, answer }. The owner's or a keeper's stands at once;
   *     anyone else's is proposed until a comment with `accept_decision` from
   *     them (an event "accepted"). A comment with `decide` from them answers
   *     it (an event "decided"; a later one replaces the answer). Anyone
   *     else's is a plain comment, and neither does anything more.
   * ctx: { owner, keepers, labels } (hex keys; the hive's tags, H.labelsOf).
   */
  function threads(records, { owner, keepers = [], labels = H.STARTER_LABELS }) {
    const m = modsOf(records);
    const mods = new Set([owner, ...m.mods]);
    const keeperSet = new Set([owner, ...keepers]);
    // HV-144: `imported` (another forge's login, date and number) counts only from the owner, a
    // mod or a keeper (`git hive import` posts as the owner or a mod); anyone else's is a plain post
    const importsCount = (k) => mods.has(k) || keeperSet.has(k);
    const posts = records.filter((r) => r.kind === "post");
    const items = new Map(); // id -> a shown post: opening posts and comments
    const tagPosts = []; // comments that set a thread's tags
    for (const p of posts) {
      if (p.type === "edit" || EVENTS.includes(p.type)) continue;
      const t = decodeText(p.text);
      if (!importsCount(p.author)) delete t.imported; // HV-144
      if (p.type === "comment" && t.labels && keeperSet.has(p.author)) { tagPosts.push({ ...p, labels: t.labels }); continue; }
      if (p.type === "comment") delete t.labels;
      // HV-92: drafts are pull requests'; revisions and reviews are comments
      if (p.type === "issue") delete t.draft;
      if (p.type !== "comment") for (const k of ["tip", "revision", "review", "lineComments", "approve", "decide", "acceptDecision"]) delete t[k];
      if (p.type !== "issue") delete t.decision; // HV-192: a decision is an issue's
      const x = { id: p.id, type: p.type, author: p.author, time: p.time, thread: p.thread, ...t, edited: false };
      // a pull request's revisions (HV-92): the tip it opened with, first
      if (p.type === "pollen" && t.from) {
        const tip = t.from.combs ? t.from.tip : isCommit(t.from.target) ? t.from.target : null;
        x.revisions = tip ? [{ n: 1, tip, from: t.from.combs ? t.from : null, id: p.id, author: p.author, time: p.time }] : [];
      }
      items.set(p.id, x);
    }
    for (const e of posts.filter((p) => p.type === "edit").sort(order)) {
      const x = items.get(e.target);
      if (!x || x.author !== e.author || (x.thread || x.id) !== e.thread) continue;
      const t = decodeText(e.text);
      Object.assign(x, { body: t.body, edited: true }, x.thread ? {} : { title: t.title || x.title });
      // HV-91: pushing again to refs/for edits the opening post with its new pushes and tip;
      // HV-92: each new tip is the pull request's next revision
      if (!x.thread && x.from && x.from.combs && t.from && t.from.combs) {
        x.from = t.from;
        const last = x.revisions[x.revisions.length - 1];
        if (!last || last.tip !== t.from.tip) x.revisions.push({ n: x.revisions.length + 1, tip: t.from.tip, from: t.from, id: e.id, author: e.author, time: e.time });
      }
    }
    const out = [];
    for (const x of items.values()) {
      if (x.thread) continue;
      const th = { ...x, kind: x.type, status: "open", statusBy: null, events: [], labels: knownLabels(labels, x.labels || []) };
      th.posts = [...items.values()].filter((c) => c.thread === th.id).sort(order);
      // HV-92: a pull request's author and its maintainers mark it a draft or ready (an event,
      // not a comment) and record a branch's new tip as a revision; anyone else's say is a comment
      const draftEvents = [];
      if (th.kind === "pollen") {
        th.draft = !!x.draft;
        // HV-123: CI approvals, [{ commit, author, time, id }] in order: a comment with `approve`
        // from the owner or a hive keeper (it stays a comment); anyone else's approves nothing
        th.approvals = [];
        const counts = (c) => c.author === th.author || keeperSet.has(c.author);
        const branch = th.from && !th.from.combs && th.revisions;
        th.posts = th.posts.filter((c) => {
          if (c.approve) {
            if (keeperSet.has(c.author)) th.approvals.push({ commit: c.approve, author: c.author, time: c.time, id: c.id });
            else delete c.approve;
          }
          if (c.draft !== undefined && counts(c)) {
            if (c.draft !== th.draft) draftEvents.push({ id: c.id, type: c.draft ? "draft" : "ready", author: c.author, time: c.time, body: c.body });
            th.draft = c.draft;
            return false;
          }
          delete c.draft;
          if (c.revision && branch && counts(c)) {
            const last = th.revisions[th.revisions.length - 1];
            if (!last || last.tip !== c.tip) th.revisions.push({ n: th.revisions.length + 1, tip: c.tip, from: null, id: c.id, author: c.author, time: c.time });
          }
          return true;
        });
      } else {
        delete th.draft;
        for (const c of th.posts) delete c.approve; // an issue has nothing to run
      }
      // HV-192: a decision: the owner's or a keeper's stands at once, anyone else's is proposed until
      // the owner or a keeper takes it up (`accept_decision`: an event when it changes it, never a
      // comment); their `decide` answers it (an event, which takes it up too; a later one replaces
      // the answer). The options are the opening post's, which edits don't change. Anyone else's
      // say is a plain comment, and an answer does nothing more (no close: the page posts one).
      const decisionEvents = [];
      if (th.kind === "issue" && x.decision) {
        const own = keeperSet.has(th.author);
        const d = th.decision = { ...x.decision, accepted: own, acceptedBy: own ? th.author : null, answer: null };
        th.posts = th.posts.filter((c) => {
          const counts = keeperSet.has(c.author);
          if (counts && c.decide !== undefined && (c.decide === "other" || c.decide < d.options.length)) {
            decisionEvents.push({ id: c.id, type: "decided", author: c.author, time: c.time, body: c.body, choice: c.decide, replaced: !!d.answer });
            d.answer = { choice: c.decide, author: c.author, time: c.time, id: c.id, body: c.body };
            if (!d.accepted) Object.assign(d, { accepted: true, acceptedBy: c.author });
            return false;
          }
          if (counts && c.acceptDecision) {
            if (!d.accepted) {
              Object.assign(d, { accepted: true, acceptedBy: c.author });
              decisionEvents.push({ id: c.id, type: "accepted", author: c.author, time: c.time, body: c.body });
            }
            return false;
          }
          delete c.decide;
          delete c.acceptDecision;
          return true;
        });
      } else {
        delete th.decision;
        for (const c of th.posts) { delete c.decide; delete c.acceptDecision; }
      }
      for (const ev of posts.filter((p) => p.thread === th.id && EVENTS.includes(p.type)).sort(order)) {
        const may = ev.type === "merge" ? th.kind === "pollen" && keeperSet.has(ev.author)
          : ev.author === th.author || mods.has(ev.author) || keeperSet.has(ev.author);
        if (!may) continue;
        const t = decodeText(ev.text);
        th.events.push({ id: ev.id, type: ev.type, author: ev.author, time: ev.time, body: t.body, commit: t.commit || null, ...(t.imported && importsCount(ev.author) ? { imported: t.imported } : {}) });
        th.status = ev.type === "close" ? "closed" : ev.type === "merge" ? "merged" : "open";
        th.statusBy = ev.author;
      }
      for (const tp of tagPosts.filter((p) => p.thread === th.id).sort(order)) {
        const next = knownLabels(labels, tp.labels);
        const added = next.filter((id) => !th.labels.includes(id)), removed = th.labels.filter((id) => !next.includes(id));
        th.labels = next;
        if (added.length || removed.length) th.events.push({ id: tp.id, type: "labels", author: tp.author, time: tp.time, added, removed });
      }
      th.events.push(...draftEvents, ...decisionEvents);
      th.comments = th.posts.length;
      out.push(th);
    }
    return out.sort((a, b) => order(b, a));
  }

  /** How many posts `author` has in the state (the contract keeps 256 per key, except the owner's and mods'). */
  const postsBy = (records, author) => records.filter((r) => r.kind === "post" && r.author === author).length;

  return {
    HEADER, emptyState, KINDS, REASONS, MAX_TEXT, MAX_HIDE_IDS, MAX_AUTHOR_POSTS: 256, MAX_PUSHED_COMBS,
    params, formatBody, parseLine, parseState, postId, workId, modsOf, room, encodeText, decodeText, work, stamp, stampSlice, order, threads, postsBy,
    labelsText, knownLabels, REVIEWS, MAX_LINE_COMMENTS, lineComments, IMPORT_FORGES, importedFrom,
    MIN_OPTIONS, MAX_OPTIONS, MAX_OPTION, IMPACTS, decisionFrom,
  };
})();
