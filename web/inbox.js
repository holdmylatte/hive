// The inbox (HV-93): what's new in the repositories you watch, from what
// their lists of issues hold. No subscriptions: Home reads each watched
// repository's buzz and list of issues once after it shows, and again only
// on Refresh or when the tab comes back, at most once per CHECK_GAP_MS.
// The list (buzz-index) has each thread's open, with its time and title,
// but no comment times: a thread past the old buzz is read only when it's
// yours, one you follow (a mark in `seen`), or new since you last looked,
// MAX_THREAD_READS in all per check.
//
// What you've read is marks in the keeper's `seen` list (on your node, the
// same on every device): `h-<hive tag>-<time>` (everything in a repository
// up to then) and `t-<thread start>-<time>` (one thread). Activity older
// than WINDOW is never unread, so marks older than it are dropped.
//
// HV-192: the decisions waiting for you (as the owner or a maintainer) come
// from the same reads: a decision in a thread past the old buzz is read when
// it's yours, or once it was listed (its thread mark keeps it followed).
//
// Pure functions; the model reads and writes. Defines one global, HiveInbox.
// Needs buzz.js and threads.js.
"use strict";

const HiveInbox = (() => {
  const B = HiveBuzz, T = HiveThreads;
  const WINDOW = 14 * 86400; // seconds: activity older than this is never unread
  const CHECK_GAP_MS = 5 * 60_000; // the inbox is read again at most this often
  const MAX_SEEN = 400; // marks kept (the keeper's lists hold 1000 items)
  const MAX_THREAD_READS = 24; // threads past the old buzz read per check, in all
  const MAX_WATCHED = 50; // repositories read per check
  const SKEW = 600; // a post dated further ahead of the clock than this isn't counted (HV-59's THREAD_SKEW)
  const NOTED = ["comment", "close", "reopen", "merge", "issue", "pollen"]; // edits aren't news

  // ---- marks -----------------------------------------------------------------------

  const MARK = /^([ht])-([0-9a-f]{16})-(\d{1,12})$/;
  const threadTag = (id) => id.slice(0, 16);
  const markItem = (kind, tag, time) => `${kind}-${tag}-${time}`;

  /** The keeper's `seen` list -> { hives: Map(tag -> { time, item }), threads: Map(tag -> { time, item }) }; the newest per tag. */
  function parseMarks(lines) {
    const out = { hives: new Map(), threads: new Map() };
    for (const item of lines) {
      const m = MARK.exec(item);
      if (!m) continue;
      const map = m[1] === "h" ? out.hives : out.threads, time = Number(m[3]);
      const old = map.get(m[2]);
      if (!old || old.time < time) map.set(m[2], { time, item });
    }
    return out;
  }

  /** Read up to: the newest of the window's start, the repository's mark and the thread's. */
  function readUpTo(marks, hiveTag, thread, now) {
    const h = marks.hives.get(hiveTag), t = marks.threads.get(threadTag(thread));
    return Math.max(now - WINDOW, h ? h.time : 0, t ? t.time : 0);
  }

  /**
   * The items to remove from `seen`: marks older than the window (they say
   * nothing the window doesn't), duplicates of a tag, and the oldest thread
   * marks past MAX_SEEN.
   */
  function pruneMarks(lines, now) {
    const kept = parseMarks(lines);
    const keep = new Set([...kept.hives.values(), ...kept.threads.values()].filter((m) => m.time > now - WINDOW).map((m) => m.item));
    const threads = [...kept.threads.values()].filter((m) => keep.has(m.item)).sort((a, b) => a.time - b.time);
    for (const m of threads.slice(0, Math.max(0, keep.size - MAX_SEEN))) keep.delete(m.item);
    return lines.filter((item) => !keep.has(item));
  }

  // ---- mentions ----------------------------------------------------------------------

  const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

  /**
   * Whether `text` mentions you: `@` and at least the first 6 characters of
   * your key (base58, as names show it), or `@` and your profile's name.
   * A name isn't unique (anyone can take it): a mention by name is a hint.
   */
  function mentions(text, myId, myName = "") {
    if (!text || !text.includes("@")) return false;
    for (const m of text.matchAll(/@([1-9A-HJ-NP-Za-km-z]{6,50})/g)) if (myId.startsWith(m[1])) return true;
    const name = (myName || "").trim();
    if (name.length >= 2 && new RegExp(`(^|[^\\w@])@${escapeRe(name)}(?![\\w])`, "iu").test(text)) return true;
    return false;
  }

  // ---- what a repository's lists say ---------------------------------------------------

  /**
   * One repository's threads, from what was read: `posts` (the old buzz's
   * and any thread parts', parsed), `indexParts` (the list's). Per thread:
   * { id, kind, title, author, opened, old (opening post in the old buzz),
   * status (the newest head's, or null), posts: [...] }.
   */
  function threadsOf({ posts = [], indexParts = [], oldIds = null }) {
    const out = new Map();
    const get = (id) => {
      if (!out.has(id)) out.set(id, { id, kind: null, title: "", author: null, opened: null, old: false, status: null, seq: 0, posts: [] });
      return out.get(id);
    };
    const seenLine = new Set();
    for (const p of posts) {
      if (p.kind !== "post" || seenLine.has(p.line)) continue;
      seenLine.add(p.line);
      const root = p.thread || p.id;
      const t = get(root);
      if (!p.thread) {
        t.kind = p.type; t.author = p.author; t.opened = p.time;
        if (!t.title) t.title = B.decodeText(p.text).title;
        if (oldIds && oldIds.has(p.id)) t.old = true;
      }
      t.posts.push(p);
    }
    for (const part of indexParts) for (const r of part.records) {
      if (r.kind === "open") {
        const t = get(r.thread);
        t.kind ??= r.type;
        if (!t.title) t.title = T.decodeTitle(r.title);
        if (t.opened === null || r.time < t.opened) { t.opened = r.time; t.author ??= r.author; }
      } else if (r.kind === "head") {
        const t = get(r.thread);
        if (r.seq > t.seq) { t.seq = r.seq; t.status = r.status; }
      }
    }
    for (const t of out.values()) t.author ??= null;
    return [...out.values()].filter((t) => t.kind);
  }

  /**
   * Threads to read (their parts past the old buzz), most wanted first:
   * your open ones, then open ones you follow (a thread mark: you read it
   * from the inbox, or posted in it), then ones opened since you last looked.
   * An old buzz thread only once its buzz is full (its comments go on in
   * parts). `repos`: [{ tag, threads, buzzFull }]. Returns [{ repo, id }], at most `max`.
   */
  function threadsToRead(repos, { me, marks, now, max = MAX_THREAD_READS }) {
    const picks = [];
    for (const repo of repos) {
      for (const t of repo.threads) {
        if (t.old && !repo.buzzFull) continue;
        const open = t.status === null || t.status === "open";
        const mark = readUpTo(marks, repo.tag, t.id, now);
        let rank = null;
        if (t.author === me && open) rank = 0;
        else if (marks.threads.has(threadTag(t.id)) && open) rank = 1;
        else if (t.author !== me && t.opened > mark && t.opened <= now + SKEW) rank = 2;
        if (rank !== null) picks.push({ repo, id: t.id, rank, at: t.opened || 0 });
      }
    }
    picks.sort((a, b) => a.rank - b.rank || b.at - a.at);
    return picks.slice(0, max);
  }

  /**
   * One repository's inbox items: threads with posts by others newer than
   * what you've read. Each: { id, kind, title, time (the newest), by (its
   * author), what (its type: comment, close, merge, issue, pollen…),
   * count (posts), mention, opened (new since you looked) }. A thread only
   * the list names (its parts not read) counts its open.
   */
  function itemsOf(repo, { me, myId, myName = "", marks, now }) {
    const items = [];
    for (const t of repo.threads) {
      const mark = readUpTo(marks, repo.tag, t.id, now);
      const fresh = (time) => time > mark && time <= now + SKEW;
      const news = t.posts.filter((p) => p.author !== me && NOTED.includes(p.type) && fresh(p.time));
      const listedOnly = !t.posts.some((p) => !p.thread) && t.author !== me && t.opened !== null && fresh(t.opened);
      if (!news.length && !listedOnly) continue;
      news.sort((a, b) => a.time - b.time);
      const last = news[news.length - 1];
      let mention = false;
      for (const p of news) {
        const x = B.decodeText(p.text);
        // HV-101: an "@name" there is someone on the other forge; HV-144: only in a post the
        // owner or a mod imported (`repo.importers`), anyone else's mentions count as written
        if (x.imported && repo.importers && repo.importers.has(p.author)) continue;
        if (mentions(`${p.thread ? "" : x.title + "\n"}${x.body}`, myId, myName)) { mention = true; break; }
      }
      if (!mention && listedOnly && mentions(t.title, myId, myName)) mention = true;
      items.push({
        id: t.id, kind: t.kind, title: t.title || "(untitled)", status: t.status,
        time: last ? last.time : t.opened, by: last ? last.author : t.author, what: last ? last.type : t.kind,
        count: news.length || 1, mention, opened: t.opened !== null && fresh(t.opened) && t.author !== me,
      });
    }
    return items;
  }

  /** Newest first, mentions not set apart (they're marked). */
  const byNewest = (a, b) => b.time - a.time || (a.id < b.id ? -1 : 1);

  // ---- decisions (HV-192) ----------------------------------------------------------

  /**
   * One repository's decisions waiting for an answer, as web/buzz.js threads reads them from
   * what was read (`posts`: the old buzz's and the thread parts read; `keepers`: the owner and
   * its maintainers): open issues asking a decision that the owner or a keeper stands behind,
   * with no answer yet. Each: { id, title, author, time (opened), impact, options,
   * recommended (the option's text, or null), proposedBy (when someone else asked it) }.
   */
  function decisionsOf({ ownerKey, keepers = [], posts = [] }) {
    const seenLine = new Set(), recs = [];
    for (const p of posts) if (p.kind === "post" && !seenLine.has(p.line)) { seenLine.add(p.line); recs.push(p); }
    const out = [];
    for (const th of B.threads(recs, { owner: ownerKey, keepers })) {
      const d = th.decision;
      if (!d || !d.accepted || d.answer || th.status !== "open") continue;
      out.push({
        id: th.id, title: th.title || "(untitled)", author: th.author, time: th.time, impact: d.impact, options: d.options,
        recommended: d.recommended === null ? null : d.options[d.recommended], proposedBy: d.acceptedBy === th.author ? null : th.author,
      });
    }
    return out;
  }

  /** The decisions queue's order: major first, then the oldest. */
  const byImpact = (a, b) => B.IMPACTS.indexOf(a.impact) - B.IMPACTS.indexOf(b.impact) || a.time - b.time || (a.id < b.id ? -1 : 1);

  /**
   * Whether a listed decision's thread mark needs writing so the next checks read it again
   * (threadsToRead's "followed", rank 1): none yet, or one in the older half of the window
   * (marks older than WINDOW are dropped). The mark is `readUpTo`: it marks nothing read.
   */
  function keepFollowing(marks, hiveTag, thread, now) {
    const t = marks.threads.get(threadTag(thread));
    return !t || t.time < now - WINDOW / 2 ? readUpTo(marks, hiveTag, thread, now) : null;
  }

  return {
    WINDOW, CHECK_GAP_MS, MAX_SEEN, MAX_THREAD_READS, MAX_WATCHED,
    threadTag, markItem, parseMarks, readUpTo, pruneMarks, mentions, threadsOf, threadsToRead, itemsOf, byNewest,
    decisionsOf, byImpact, keepFollowing,
  };
})();
