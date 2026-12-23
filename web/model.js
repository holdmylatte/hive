// Hive data: one Hive shape for the views, from two sources.
//
//   LiveModel   the user's node: hive and comb contracts, the keeper delegate
//   DemoModel   web/demo.js turned into real git objects (opened from a file)
//
// Defines one global, HiveModel.
"use strict";

const HiveModel = (() => {
  const G = HiveGit, H = HiveRecords, B = HiveBuzz, P = HiveProfile, Y = HiveHoney, M = HiveMeadow, T = HiveThreads, S = HiveShards;
  const C = HiveChunks, PAR = HiveParity, CI = HiveCI, V = HiveViso;
  // HV-130: open runners and their scores (the page loads both; tests that don't need them don't)
  const XC = () => (typeof HiveExchange === "undefined" ? null : HiveExchange);
  const CB = () => (typeof HiveCIBoard === "undefined" ? null : HiveCIBoard);
  const W = () => (typeof HiveCIWanted === "undefined" ? null : HiveCIWanted); // HV-130 step 6b: the CI wanted board
  // HV-191 step 3b: seals and the accepted tip (the page loads both; tests that don't need them don't)
  const SL = () => (typeof HiveSeals === "undefined" ? null : HiveSeals);
  const AC = () => (typeof HiveAccepted === "undefined" ? null : HiveAccepted);
  const enc = new TextEncoder();
  const MAX_COMB = 20 * 1024 * 1024; // src/contracts/comb.zig max_bundle
  // HV-113: a bundle over MAX_COMB goes in chunks (web/chunks.js), as the git helper's pushes do.
  // The page checks a dropped bundle by reading every object of it into memory, inflated, so it
  // takes one up to this size; past it, the git helper (which keeps one chunk in memory)
  const MAX_PAGE_PUSH = 64 * 1024 * 1024;
  // HV-113: files read from pushes stored in chunks are kept up to this many bytes between views
  // (their commits and folders always are); the chunks themselves, 12 at most (ChunkedPack)
  const LAZY_BLOB_BYTES = 128 * 1024 * 1024;
  const ORIGIN_WAIT_MS = 2500; // HV-171: how long a load waits for a fork's original repository (then it fills in later)
  // HV-113: where a push goes in chunks, the most the page pushes, the most a chunk is cut to and
  // the chunks a chunked push keeps in memory (HiveModel.limits: the tests cut smaller); and the
  // commits a folder's last changes are looked for in when they lie in a chunked push (each costs
  // its folders' trees, read from the chunks they lie in): entries older say so (HV-131)
  // HV-168: and what the Code view fetches on its own for a folder's last changes, per repository
  // a page has open (pushes, newest first, until the folder's entries all have one)
  // HV-178: the budget is a hard cap: chunks and index chunks count, a read whose size is known is
  // refused when it would pass it, and the pushes it fetches are at most autoHistorySteps, failures too
  const limits = { maxComb: MAX_COMB, maxPagePush: MAX_PAGE_PUSH, chunkSize: C.DEFAULT_CHUNK, chunkCacheBytes: 12 * C.DEFAULT_CHUNK, lazyLastCommits: 300, autoHistoryBytes: 20 * 1024 * 1024, autoHistorySteps: 64 };

  /**
   * HV-178: what the page fetches on its own (the Code view's last changes, HV-113 and HV-168) is
   * metered: the progress callback it passes carries the repository's budget (`meter`: { fetched,
   * steps, stopped }), so the reads under it (a push, a chunked push's index chunks and chunks)
   * are counted, a read whose size is known is refused before it would pass the budget, a push or
   * chunk the node doesn't find isn't asked for again, and no further push is fetched for a miss.
   * Such a refusal is an `autoStop` error: the automatic step stops, nothing is marked missing,
   * and the view's button reads the rest.
   */
  const metered = (progress, meter) => Object.assign((m) => progress(m), { meter });
  const meterOf = (progress) => (progress && progress.meter) || null;
  const autoStop = (message) => Object.assign(new Error(message), { autoStop: true });
  /** Before a read of `bytes` under `progress`'s meter: refused (autoStop) when it would pass the budget. */
  function preCharge(progress, bytes) {
    const m = meterOf(progress);
    if (m && m.fetched + bytes > limits.autoHistoryBytes) { m.stopped = true; throw autoStop("the history the page reads on its own is read"); }
  }
  /** A read of `bytes` made under `progress`'s meter: counted. */
  function charge(progress, bytes) {
    const m = meterOf(progress);
    if (m) m.fetched += bytes;
  }
  const MAX_PROOF = 2000; // commits a branch move sends as proof (HV-13); the keeper reads up to 20,000
  const THREAD_SKEW = 600; // seconds: a thread time this far ahead of the clock is left out of the next stamp (HV-59)
  // HV-66: contracts that may not exist yet (a repository's buzz or honey, a profile, a meadow). On a
  // network node a get for one nobody has put can go unanswered instead of coming back empty.
  const OPTIONAL_MS = 8000; // how long such a lookup waits before it counts as "not there (yet)"
  const OWNER_SEAL_MS = 30000; // HV-199: the owner's seal contract, which every guarded branch starts from: waited for longer
  // HV-69: how long a miss is reused, across reloads too (kept in the keeper's "absent" list): the
  // node said "not there", or didn't answer in time. A write from this page forgets it at once.
  const ABSENT_MS = 600_000;
  const LATE_MS = 120_000;
  const MAX_ABSENT = 300; // misses kept in the keeper at most (the rest only for this page)
  const OWN_PROFILE_MS = 86_400_000; // HV-69: "you have no profile" (prefs) is checked again after a day
  const OWN_PROFILE_LATE_MS = 3_600_000; // HV-70: after no answer for it, after an hour (it may exist)
  // HV-70: contracts a view keeps reading. Once the page has one, it subscribes, so the node keeps it
  // and the page's copy stays current. HV-108: only an open repository's hive and the first part of
  // its list of issues (buzz-index part 0, `followed: part 0` in readParts): every subscription
  // draws on the node's renewals, shared by every app on it (HV-107), and a page can't drop one.
  // Everything else (buzz, honey, the meadows and their shards, later index parts, threads) is read
  // with a get each time it's shown, as before HV-70 (a node holds what it fetched for a while, so
  // a view opened again is usually answered from the node itself); profiles stay read once each.
  const FOLLOW_KINDS = new Set(["hive", "buzz-index"]);
  // HV-108: the most subscriptions a page makes, follows and keeps together (a page loaded long
  // enough to view more repositories reads the rest with gets)
  const MAX_PAGE_SUBS = 6;
  // HV-67: a view shows once its own contract is here; parts that may take the network a while
  // (a repository's buzz and honey) get this long, then fill in when they come.
  const GRACE_MS = 250;
  // HV-197: how long the key takeover waits before asking an earlier keeper build again
  const TAKEOVER_RETRY_MS = 2000;
  /** HV-197: the key takeover didn't finish: the page offers Try again, not demo mode. */
  function takeoverError(message) {
    const err = new Error(message);
    err.kind = "takeover";
    return err;
  }
  const SUMMARY_MS = 60_000; // Home's repository summaries: shown at once from the last read, read again after this
  // HV-107: Hive's share of a node's subscriptions stays small (the node renews about 40 in any two
  // minutes, for every app on it together). Beyond the repositories it views (FOLLOW_KINDS), a page
  // subscribes only to the newest default-branch snapshot it stores, at most this many per page
  // load, within MAX_PAGE_SUBS (HV-108)
  const MAX_PAGE_KEEPS = 2;
  // HV-175: the most parts of another repository's list a post reads to link into it (64 × 448 threads)
  const LINK_OTHER_PARTS = 64;
  // HV-107: waits before asking again for a push the node didn't find (as the git helper's, HV-85)
  const PUSH_RETRY_MS = [3000, 6000];
  // HV-154: how long the comb code that last answered has before the others are asked too
  const COMB_HEAD_START_MS = 1500;
  // HV-160: once one instance of an index part has answered, how long the other gets (dualIndex)
  const INDEX_GRACE_MS = 1500;
  // HV-156: how long an older comb code's answer waits for the current code's, which wins if it
  // has the push too (a push "Move it" copied is under both)
  const COMB_CURRENT_GRACE_MS = 1500;
  // HV-186: how long an older hive code's state waits for the current code's, which wins (a
  // repository "Move it" moved is under both): paid where the current one doesn't exist and the node
  // doesn't say so (a network node), once per repository and page, until it is moved
  const HIVE_CURRENT_GRACE_MS = 5000;
  // HV-186: how long the current hive code has before the older codes are asked too
  const HIVE_HEAD_START_MS = 1500;
  // HV-107: a maintainer's page puts a kept repository's newest snapshot again at most this often
  const REPUT_EVERY_MS = 86_400_000;
  // HV-107: the repositories the keeper keeps online, at most (20 subscriptions, two each)
  const MAX_KEPT_REPOS = 10;

  /**
   * HV-67: a timing log for slow pages on a network node. Off unless the
   * keeper's prefs say `timing=on` (hiveTiming() in the console sets it),
   * the address has `?timing`, or localStorage.hiveTiming is "1". One line per
   * contract request: kind, GET/PUT/UPDATE/SUBSCRIBE, ms, and where it came
   * from (the node, or this page's own copy, which costs nothing).
   */
  // ---- HV-125: CI checks, both models ----
  // a view that shows checks reads them again (a get per trusted runner, as buzz and honey are read
  // when shown, HV-108), unless they were read this recently; and while one it shows is queued or
  // running, again every CI_MS
  const CI_FRESH_MS = 3_000;
  const CI_MS = 30_000;
  // HV-130 step 8: a view whose commit has open runners' results that don't count yet (not confirmed, or
  // disputed) reads its checks again on a slow schedule, backing off (the last delay repeats), CI_SETTLE_TRIES
  // times at most (about 80 minutes): a second open runner takes the commit on its own rounds. Each read is
  // the view's (the board, its runners' ci contracts, the listed runners'), gets only.
  const CI_SETTLE_MS = [120_000, 180_000, 300_000, 600_000, 900_000];
  const CI_SETTLE_TRIES = 8;
  /** The default branch's `.hive/ci`: { tip, file (parsed) }, or null when it has none (or its push can't be had). */
  async function ciFileOf(hive) {
    if (hive.kind === "fgit") return null;
    const branch = hive.resolveRef(hive.defaultBranch);
    if (!branch || branch.pinned) return null;
    let f = null;
    try { f = await hive.need(() => hive.readFile(branch, CI.PATH)); } catch { return null; }
    return f && !f.binary ? { tip: branch.target, file: CI.parse(f.text) } : null;
  }
  /** Checks with no runs: no file, a file with errors, or no trusted runner (and no `open:`). */
  const ciEmpty = (got) => ({ tip: got ? got.tip : null, file: got ? got.file : null, runners: [], runs: [], missing: [], open: null, board: [], strangers: [], strangerMissing: [] });

  // ---- HV-130: open runners (a repository's ci-board) and their global scores ----
  // HV-145: a repository's checks read every runner on its board (at most the board's 64), so no
  // order (this page's scores, the grindable rank) decides whose results are seen.
  const SCORE_MS = 86_400_000; // a score is kept a day: two readers agree up to a day's change
  const SCORE_LIST = "ci-scores"; // the keeper's list: <runner hex>.<score>.<owner hex | ->.<first seen>.<computed> (Unix seconds)
  const MAX_SCORES = 64; // scores kept in it, the newest
  const SCORES_AT_ONCE = 2; // computed in the background at once
  const BOARD_RUNNERS_PER_REPO = 4; // a step-1 repository's open runners read (by board rank) for step 2's candidates
  const SCORE_CARDS = 24; // other runners' cards read per score, to find runners of the subject's (or step 2's) owner
  const MEADOW_MS = 600_000; // an owner's public-meadow listings, kept this long for scores
  /** "<owner base58>/<name>" as runner cards' `served` and web/exchange.js name repositories. */
  const hiveId = (b58, name) => `${b58}/${name}`;
  /** A promise that gives up after `ms` (null). */
  const within = (p, ms) => { let t; return Promise.race([p.finally(() => clearTimeout(t)), new Promise((r) => { t = setTimeout(() => r(null), ms); })]); };
  /**
   * A model's checks by repository: the newest read's, kept. A read started
   * less than CI_FRESH_MS ago is reused (joined while it's out), unless
   * `fresh`; an older one isn't joined (a get for a contract the node lacks
   * can wait OPTIONAL_MS, from before the runner posted). The newest read
   * started wins, whichever ends first.
   */
  function ciCache(model) {
    if (model.ciStore) return model.ciStore;
    const by = new Map(); // "owner/name" -> { value, started, loading, seq, done }
    const key = (hive) => `${hive.ownerKey || hive.prefix}/${hive.name || hive.label}`;
    return (model.ciStore = {
      cached: (hive) => { const c = by.get(key(hive)); return c ? c.value : null; },
      read(hive, fresh, fn) {
        const k = key(hive);
        if (!by.has(k)) by.set(k, { value: null, started: 0, loading: null, seq: 0, done: 0 });
        const c = by.get(k), now = Date.now();
        if (!fresh && now - c.started < CI_FRESH_MS) return c.loading || Promise.resolve(c.value);
        const seq = ++c.seq;
        const loading = fn().then((value) => {
          if (seq > c.done) { c.done = seq; c.value = value; }
          return seq >= c.done ? value : c.value;
        }).finally(() => { if (c.seq === seq) c.loading = null; });
        Object.assign(c, { started: now, loading });
        return loading;
      },
    });
  }

  /** Runs `fn` over `items`, `n` at a time (HV-93: a few requests out at once, not a burst). */
  async function pool(items, n, fn) {
    let next = 0;
    const lane = async () => { while (next < items.length) await fn(items[next++]); };
    await Promise.all(Array.from({ length: Math.min(n, items.length) }, lane));
  }

  const timing = {
    on: false,
    init() {
      try { if (globalThis.localStorage && localStorage.getItem("hiveTiming") === "1") this.on = true; } catch { /* a sandboxed page has no storage */ }
      try { if (/[?&]timing(?:=1)?(?:&|$)/.test(String(location.search || "")) || /[?&]timing(?:=1)?(?:&|$)/.test(String(location.hash || ""))) this.on = true; } catch { /* no location */ }
      return this.on;
    },
    now: () => (globalThis.performance && performance.now ? performance.now() : Date.now()),
    line(kind, op, ms, from, extra = "") {
      if (!this.on) return;
      console.log(`hive timing  ${op.padEnd(9)} ${String(kind).padEnd(7)} ${String(Math.round(ms)).padStart(6)} ms  ${from}${extra ? "  " + extra : ""}`);
    },
    /** The page answered from its own copy: no request. */
    cached(kind, op, what = "page copy") { this.line(kind, op, 0, what); },
  };

  /**
   * The client, with every contract handle's requests timed when the log is
   * on (one check per call when it's off). A handle also says its `kind`.
   */
  function timedClient(client, onWrite = () => {}) {
    const OPS = { get: "GET", getText: "GET", put: "PUT", update: "UPDATE", subscribe: "SUBSCRIBE" };
    // everything else goes to the real object, its methods bound to it (they keep their own state)
    const pass = (target, p) => { const v = Reflect.get(target, p, target); return typeof v === "function" ? v.bind(target) : v; };
    const wrap = (handle, kind) => new Proxy(handle, {
      get(target, p) {
        if (p === "kind") return kind;
        const op = typeof p === "string" && Object.prototype.hasOwnProperty.call(OPS, p) ? OPS[p] : null;
        if (!op || typeof target[p] !== "function") return pass(target, p);
        const call = target[p].bind(target);
        if (op === "PUT" || op === "UPDATE") { // the page's copy of it is out of date until the node says
          return (...args) => {
            const id = target.idString, t0 = timing.now();
            onWrite(id);
            const out = call(...args);
            Promise.resolve(out).then(() => { onWrite(id); timing.line(kind, op, timing.now() - t0, "node"); },
              (e) => { onWrite(id); timing.line(kind, op, timing.now() - t0, "node", `failed: ${e && e.message}`); });
            return out; // the node's own promise: no extra steps for the caller
          };
        }
        if (!timing.on) return call;
        return async (...args) => {
          const t0 = timing.now();
          try {
            const out = await call(...args);
            timing.line(kind, op, timing.now() - t0, "node", op === "GET" && out === null ? "(not there)" : "");
            return out;
          } catch (e) {
            timing.line(kind, op, timing.now() - t0, "node", `failed: ${e && e.timedOut ? "timed out" : e && e.message}`);
            throw e;
          }
        };
      },
    });
    return new Proxy(client, {
      get(target, p) {
        if (p === "contract") return (kind, params) => wrap(target.contract(kind, params), kind);
        if (p === "contractAt" && typeof target.contractAt === "function") return (id, codeHash) => wrap(target.contractAt(id, codeHash), "older");
        return pass(target, p);
      },
    });
  }

  /** The view's hive: metadata plus a git object store with every comb loaded. */
  class Hive {
    /** `branches` as given are every ref; `branches` and `tags` split them (HV-17). */
    constructor({ branches = [], ...f }) {
      Object.assign(this, f);
      this.refs = branches;
      this.lastCache = new Map(); // listDir's last changes, by tip, path and what's loaded
      this.lastLazy = new Set(); // HV-113: the folders whose last changes were read from a chunked push's chunks
      this.lastCapped = new Set(); // HV-131: those whose read stopped at limits.lazyLastCommits, entries left unresolved
      this.lastPending = null; // a last-changes walk to finish after the view shows (HV-17)
      this.lastEnd = new Map(); // HV-168: why each cached walk stopped (git.js lastChangesWalk's `end`)
      this.autoStopped = false; // HV-168: the Code view stopped at limits.autoHistoryBytes, pushes left
      this.lazyStopped = new Set(); // HV-178: listDir keys whose chunked read stopped at that budget
      this.lazyCut = false; // HV-178: the folder listDir showed last is one of them
      this.lazyFailedKeys = new Set(); // HV-182: those of them stopped by a chunk that didn't come, not the budget
      this.lazyFailed = false; // HV-182: the folder listDir showed last is one of those
    }

    /** Branches: every ref but tags. */
    get branches() { return this.refs.filter((r) => !r.ref.startsWith("refs/tags/") && !r.ref.startsWith("refs/heads/hive/next/")); } // HV-191: candidates aren't branches to pick

    /** Tags, by ref; `name` is "tags/<tag>", `tag` the tag's own name. */
    get tags() { return this.refs.filter((r) => r.ref.startsWith("refs/tags/")).map((r) => ({ ...r, tag: r.ref.slice("refs/tags/".length) })); }

    get id() { return `${this.owner}/${this.name}`; }

    /** Pushes not read yet (HV-09), newest first: by n, compactions (older history) last. */
    get unloaded() {
      if (!this.store.loadedCombs) return [];
      return this.combs.filter((c) => !this.store.loadedCombs.has(c.id) && !(this.failed && this.failed.has(c.id)))
        .sort((a, b) => (a.covers.length > 0) - (b.covers.length > 0) || b.n - a.n);
    }

    /**
     * Runs `fn` (which reads objects from the store) until it has everything it
     * asked for: each time something was missing, the next push is fetched
     * (newest first) and `fn` runs again. Stops when nothing is missing or
     * every push is loaded; then `fn`'s result is what the hive has.
     */
    async need(fn, progress = () => {}) {
      this.store.trimLazy(LAZY_BLOB_BYTES); // HV-113: between views, never while one runs
      for (;;) {
        const { result, error, misses } = this.store.track(fn);
        // HV-113: objects of a push stored in chunks: the chunks they lie in, before another push
        if (this.store.wanted()) { await this.store.fetchWanted(progress); continue; }
        // HV-178: a run the page makes on its own (metered) reads chunks of pushes it has, never another push
        if (!misses.length || !this.loadMore || !this.unloaded.length || meterOf(progress)) {
          if (error) throw Object.assign(error, { unread: true }); // it missed objects that can't be had: the view says so
          return result;
        }
        await this.loadMore(progress);
      }
    }

    /** Whether a run that missed objects can still fetch for them: chunks of a chunked push (HV-113), or the next push. */
    get canFetch() { return this.store.wanted() || !!(this.loadMore && this.unloaded.length); }

    /** Fetches what `canFetch` saw: the wanted chunks first, else the next push. */
    async fetchMore(progress = () => {}) {
      if (this.store.wanted()) await this.store.fetchWanted(progress);
      else await this.loadMore(progress);
    }

    /** HV-113: the pushes stored in chunks that the page has read the list of: [{ bytes, chunks, parity, keys }]. */
    get chunkedPushes() { return this.combs.filter((c) => c.chunked).map((c) => c.chunked); }

    /** Fetches every push (compaction, "Load history"). */
    async loadAll(progress = () => {}) {
      while (this.loadMore && this.unloaded.length) await this.loadMore(progress);
    }

    /** A branch by short name, or the default one, or the first. */
    branch(name) {
      return this.refs.find((b) => b.name === name)
        || this.branches.find((b) => b.name === this.defaultBranch)
        || this.branches[0] || this.refs[0] || null;
    }

    /**
     * The ref a view names (HV-57): a branch or tag by name first (as git
     * does), else a commit id, else null: no such branch or commit, never
     * quietly the default branch. No ref at all is the default branch (a
     * repository's own page).
     *
     * A commit id is the store's full length (40, or 64 for SHA-256): the
     * view's `need` fetches pushes until it has it, like any object. Shorter,
     * 7 hex or more: only if exactly one commit the page already knows (a
     * branch or tag tip, a commit read so far) starts with it. A pinned ref is
     * { name: the full id, target: it, pinned: true }.
     */
    resolveRef(ref) {
      if (ref === null || ref === undefined || ref === "") return this.branch();
      const named = this.refs.find((b) => b.name === ref);
      if (named) return named;
      if (!/^[0-9a-f]{7,64}$/.test(ref)) return null;
      const pin = (id) => ({ name: id, target: id, pinned: true });
      const full = this.store.format === "sha256" ? 64 : 40;
      if (ref.length === 40 || ref.length === 64) return this.store.isEmpty() || ref.length === full ? pin(ref) : null;
      if (ref.length > full) return null;
      const known = new Set(this.refs.map((r) => r.target));
      for (const id of this.store.commits.keys()) known.add(id);
      for (const [id, o] of this.store.objects) if (o.type === "commit") known.add(id);
      const hits = [...known].filter((id) => id.startsWith(ref));
      return hits.length === 1 ? pin(hits[0]) : null;
    }

    /** Directory listing with the last commit that changed each entry. */
    listDir(branch, path) {
      const tip = this.store.commit(branch.target);
      if (!tip) return null;
      const dir = this.store.lookup(tip.tree, path);
      if (!dir || dir.type !== "tree") return null;
      // from loaded history only: the first 300 commits now, the rest after the view shows (HV-17)
      const st = this.store;
      const key = `${branch.target} ${path} ${st.loadedCombs ? st.loadedCombs.size : 0} ${st.loadedSnaps ? st.loadedSnaps.size : 0}`;
      let last = this.lastCache.get(key);
      if (!last) {
        const walk = st.lastChangesWalk(branch.target, path);
        walk.step(300);
        last = walk.result;
        const entries = this.store.tree(dir.id) || [];
        // HV-113: history in a push stored in chunks isn't in memory until asked for: after the
        // view shows, the newest commits' folders are read from their chunks (once per folder)
        const lazy = walk.done && last.size < entries.length && st.packs.some((p) => p.lazy) && !this.lastLazy.has(key);
        if (lazy) {
          const loaded = last;
          this.lastPending = { key, lazy: true, finish: async ({ progress = () => {} } = {}) => {
            this.lastLazy.add(key); // one read per folder at a time; a stopped one is cleared by releaseAuto
            const n = limits.lazyLastCommits;
            // HV-178: on the repository's budget (chunks counted, the next push never fetched), until
            // the view's button released it
            const spent = this.autoBudget || (this.autoBudget = { fetched: 0, steps: 0 });
            let read;
            try {
              read = await this.need(() => { const w = st.lastChangesWalk(branch.target, path, { noted: true }); return { result: w.result, capped: !w.step(n), end: w.end }; }, spent.released ? progress : metered(progress, spent));
            } catch (e) {
              // HV-182: a read that stopped (the budget) or failed (a chunk that didn't come, an object
              // that didn't read) leaves the view's row with its button, which reads again
              if (!e.autoStop) console.warn("Hive: last changes from a chunked push stopped:", e.message);
              if (!e.autoStop || e.missed) this.lazyFailedKeys.add(key); // not the budget: a chunk that didn't come
              this.lazyStopped.add(key);
              this.lastCache.set(key, loaded);
              return;
            }
            // HV-182: the walk ended at history that isn't here while a chunk of a push is lost, or a
            // push is left that the metered read doesn't fetch: stopped, not final (the row's button)
            if (read.end === "missing" && read.result.size < entries.length && (st.packs.some((p) => p.lazy && p.lazy.lost.size) || this.unloaded.length)) {
              this.lazyStopped.add(key);
              if (!this.unloaded.length) this.lazyFailedKeys.add(key);
              this.lastCache.set(key, read.result.size >= loaded.size ? read.result : loaded);
              return;
            }
            // HV-131: walked n commits and entries are left: their last change is older than n commits
            // (not when it stopped at the first commit or at history that can't be had)
            if (read.capped) this.lastCapped.add(key);
            this.lastCache.set(key, read.result);
          } };
        } else if (walk.done) { this.lastCache.set(key, last); this.lastEnd.set(key, walk.end); }
        else this.lastPending = { key, finish: async () => { await walk.finish(); this.lastCache.set(key, walk.result); this.lastEnd.set(key, walk.end); } };
      }
      if (!this.lastPending) this.autoHistory(key, last, (this.store.tree(dir.id) || []).length);
      this.lazyCut = this.lazyStopped.has(key);
      this.lazyFailed = this.lazyFailedKeys.has(key);
      const older = this.lastCapped.has(key);
      return this.store.tree(dir.id).map((e) => ({ ...e, last: last.get(e.name) || null, older: older && !last.has(e.name) }));
    }

    /**
     * HV-168: a folder whose walk stopped at history that isn't loaded, with
     * entries left: the next push (newest first) is fetched after the view
     * shows, one per showing, and the view walks again; it stops as soon as
     * every entry has its last change, or once the pushes it fetched reach
     * limits.autoHistoryBytes (autoStopped: the view's button says what's
     * left). Not for a repository that moved (its owner pushes elsewhere),
     * nor once a chunked push's lazy read (HV-113) has the folder.
     *
     * HV-178: a hard cap: the step is metered (see `metered`): a chunked
     * push's index chunks count, a read whose size is known is refused before
     * it would pass the budget, at most limits.autoHistorySteps pushes are
     * asked for (those not found too), and one the node doesn't find, or
     * doesn't send in time, isn't asked for again: the steps stop there. A
     * plain push's size isn't known before it comes (a comb record has none),
     * so the last one can end past the budget, by one push of 20 MiB at most.
     */
    autoHistory(key, last, count) {
      if (this.lastEnd.get(key) !== "missing" || last.size >= count || !this.loadMore || !this.unloaded.length || this.movedTo) return;
      // the model's per repository (LiveModel.autoBudgetOf): a copy of the repository built again
      // (HV-108) doesn't start over; pushes it reads from the page's copies cost nothing
      const spent = this.autoBudget || (this.autoBudget = { fetched: 0, steps: 0 });
      if (spent.stopped || spent.fetched >= limits.autoHistoryBytes || (spent.steps || 0) >= limits.autoHistorySteps) { this.autoStopped = true; return; }
      this.lastPending = { key, auto: true, finish: async ({ live = () => true, progress = () => {} } = {}) => {
        if (!live()) return;
        spent.steps = (spent.steps || 0) + 1;
        try { await this.loadMore(metered(progress, spent)); } catch (e) {
          if (!e.autoStop) throw e;
          spent.stopped = true;
          this.autoStopped = true;
        }
      } };
    }

    /**
     * HV-178: the view's button ("Load the rest"): what the page fetches on its own is no longer
     * metered for this repository, and folders whose chunked read stopped at the budget are read again.
     */
    releaseAuto() {
      const spent = this.autoBudget || (this.autoBudget = { fetched: 0, steps: 0 });
      spent.released = true;
      for (const key of this.lazyStopped) { this.lastLazy.delete(key); this.lastCache.delete(key); }
      // HV-182: chunks that didn't come a moment ago are asked for again on this click
      for (const p of this.store.packs) if (p.lazy && p.lazy.lost) p.lazy.lost.clear();
      this.lazyStopped.clear();
      this.lazyCut = false;
      this.lazyFailedKeys.clear();
      this.lazyFailed = false;
    }

    /**
     * The tags, newest first (HV-17): { name, tag, ref, target, commit (the id
     * it peels to, or null), annotated ({ tagger, message, title, signed }
     * of the outermost tag object) or null, time }. Read through the store,
     * so `need` fetches what isn't loaded.
     */
    tagList() {
      return this.tags.map((t) => {
        const p = this.store.peel(t.target);
        const a = p.tags[0] || null;
        const c = p.type === "commit" ? this.store.commit(p.id) : null;
        return {
          ...t, commit: p.type === "commit" ? p.id : null, kind: p.type, commitTitle: c ? c.title : "",
          annotated: a && { id: a.id, tagger: a.tagger, message: a.message.trim(), title: a.title, signed: a.signed, sig: a.sig }, // HV-166: sig, its SSH signature
          time: a && a.tagger ? a.tagger.time : c ? c.committer.time : 0,
        };
      }).sort((x, y) => y.time - x.time || (x.tag < y.tag ? -1 : 1));
    }

    readFile(branch, path) {
      const tip = this.store.commit(branch.target);
      const e = tip && this.store.lookup(tip.tree, path);
      if (!e || e.type !== "blob") return null;
      const data = this.store.blob(e.id);
      if (!data) return null; // not read (noted: `need` fetches for it), or in a push or chunk that can't be had
      return { ...e, data, binary: isBinary(data), text: isBinary(data) ? "" : G.text(data) };
    }

    log(branch, max = 200, after = null) {
      return branch ? this.store.log(branch.target, max, after) : [];
    }

    /**
     * HV-95: a file's (or folder's) history, or a file's blame, at a commit:
     * the store's walk run in slices of `sliceMs`, letting the page breathe
     * between them, fetching the next push (newest first, as `need` does)
     * when it asks for one; no push left to fetch ends it as "missing".
     * `cancelled()` stops it between slices (the view was left): null then.
     * Kept for the same commit, path, start and loaded pushes (a view drawn
     * again doesn't walk again).
     */
    async walkPath(kind, commit, path, { from = null, progress = () => {}, cancelled = () => false, sliceMs = 25, ...opts } = {}) {
      if (!this.walkCache) this.walkCache = new Map();
      const st = this.store;
      const key = `${kind} ${commit} ${from || ""} ${path} ${st.loadedCombs ? st.loadedCombs.size : 0}`;
      const kept = this.walkCache.get(key);
      if (kept) return kept;
      const walk = kind === "blame" ? st.blameWalk(commit, path, opts) : st.historyWalk(from || commit, path, opts);
      const say = () => progress(kind === "blame"
        ? `Blame: ${walk.changes} change${walk.changes === 1 ? "" : "s"} in ${walk.walked} commit${walk.walked === 1 ? "" : "s"} read…`
        : `History of ${path || "the repository"}: ${walk.changes.length} change${walk.changes.length === 1 ? "" : "s"} in ${walk.walked} commit${walk.walked === 1 ? "" : "s"} read…`);
      for (;;) {
        const t = Date.now();
        let r = "more";
        while (r === "more" && Date.now() - t < sliceMs) r = walk.step();
        if (r === "done") break;
        if (cancelled()) return null;
        if (r === "need") {
          if (this.canFetch) await this.fetchMore(progress);
          else walk.stop("missing");
        } else {
          say();
          await new Promise((res) => setTimeout(res, 0));
        }
        if (cancelled()) return null;
      }
      const loaded = `${kind} ${commit} ${from || ""} ${path} ${st.loadedCombs ? st.loadedCombs.size : 0}`; // pushes fetched meanwhile
      if (this.walkCache.size >= 8) this.walkCache.delete(this.walkCache.keys().next().value);
      this.walkCache.set(loaded, walk);
      return walk;
    }

    /**
     * A commit with its changed files and their diffs. `files` is null when
     * one of its folders can't be read: a snapshot knows recent commits
     * without their folders, and those may lie in a push, or a chunk of one
     * (HV-113), that isn't on the network. The commit still shows.
     */
    commitDetail(id) {
      const c = this.store.commit(id);
      if (!c) return null;
      const parent = c.parents.length ? this.store.commit(c.parents[0]) : null;
      try {
        return { commit: c, files: filesDiff(this.store, parent ? parent.tree : null, c.tree) };
      } catch (e) {
        if (!e.missingTree) throw e;
        return { commit: c, files: null }; // (the miss is noted: `need` fetches for it and runs this again while it can)
      }
    }

    /** An issue or a pollen thread by id (HV-08). */
    thread(id) {
      return [...(this.buzz || []), ...(this.pollen || [])].find((t) => t.id === id) || null;
    }

    /**
     * The clone scripts' pushes, by key: `plain` (fetched as push.bundle),
     * `chunked` (HV-113: the pushes stored in chunks whose list the page has
     * read: their chunks are fetched), `unread` (the plain ones the page hasn't
     * read yet: one of them may be chunked, which the script checks).
     */
    cloneParts() {
      const read = this.store.loadedCombs; // (a live repository's: the demo and freenet-git have no chunked pushes)
      const key = (c) => c.key || c.id.slice(0, 12);
      return {
        plain: this.combOrder.filter((c) => !c.chunked).map(key),
        chunked: this.combOrder.filter((c) => c.chunked).map((c) => ({ key: key(c), chunked: c.chunked })),
        unread: read && this.kind !== "fgit" ? this.combOrder.filter((c) => !c.chunked && !read.has(c.id)).map(key) : [],
      };
    }

    /** `git init`'s flag for a SHA-256 repository (HV-82: its bundles don't go into a SHA-1 one), by its refs' length as the git helper tells. */
    initFormat() {
      return this.refs.some((b) => b.target.length === 64) ? " --object-format=sha256" : "";
    }

    /** A shell script that clones the hive with curl and plain git (a freenet-git repo: its own command). */
    cloneScript(nodeUrl) {
      if (this.kind === "fgit") return HiveFgit.cloneCommand(this.prefix, this.label);
      if (!this.combs.length) return "# Nothing has been pushed to this hive yet.";
      const keys = this.combOrder.map((c) => c.key || c.id.slice(0, 12));
      const { plain, chunked, unread } = this.cloneParts();
      const lines = [
        `git init${this.initFormat()} '${this.name}' && cd '${this.name}'`, // a checked name (HV-55), quoted all the same
        ...(plain.length ? [
          `for c in ${plain.join(" ")}; do`,
          `  curl -fsS --retry 3 -o $c.bundle ${nodeUrl}/v1/contract/web/$c/push.bundle || exit 1`, // HV-120: -S says why, --retry asks again
          `done`] : []),
        // HV-113: a push stored in chunks: its chunks, in order, are its bundle
        ...chunked.map((c) => `: > ${c.key}.bundle; for k in ${c.chunked.keys.join(" ")}; do curl -fsS --retry 3 ${nodeUrl}/v1/contract/web/$k/chunk >> ${c.key}.bundle || exit 1; done`),
        // a push the page hasn't read may be one: its bundle then holds only the list of its chunks
        ...(unread.length ? [`for c in ${unread.join(" ")}; do case "$(LC_ALL=C sed -n 2p $c.bundle)" in *" ${C.MANIFEST_REF}") echo "Push $c is stored in chunks, which this script doesn't list. In Hive, open the repository, choose Read every push under the script, and copy it again." >&2; exit 1;; esac; done`] : []),
        // in order when the page knew it; a push whose prerequisites aren't fetched yet waits a round
        `left="${keys.join(" ")}"; while [ -n "$left" ]; do next=""; for c in $left; do git fetch -q $c.bundle "+refs/*:refs/pushes/$c/*" 2>/dev/null || next="$next $c"; done; [ "$(echo $next)" = "$(echo $left)" ] && exit 1; left=$next; done`,
        ...this.refs.map((b) => `git update-ref ${b.ref} ${b.target}`),
        `git for-each-ref --format='delete %(refname)' refs/pushes | git update-ref --stdin && rm ./*.bundle`,
      ];
      const def = this.branch();
      if (def) lines.push(`git checkout -q ${def.name}`);
      return lines.join("\n");
    }

    /**
     * The clone script for Windows PowerShell 5.1 and PowerShell 7 (HV-19): the
     * same steps as cloneScript, with Invoke-WebRequest for curl. Native
     * commands' stderr isn't made an error (that would stop 5.1 on git's
     * notes); only a failed download stops it.
     */
    cloneScriptPowerShell(nodeUrl) {
      if (this.kind === "fgit" || !this.combs.length) return this.cloneScript(nodeUrl);
      const list = this.combOrder.map((c) => `'${c.key || c.id.slice(0, 12)}'`).join(", ");
      const { plain, chunked, unread } = this.cloneParts();
      const quoted = (keys) => keys.map((k) => `'${k}'`).join(", ");
      const lines = [
        `git init${this.initFormat()} '${this.name}'; Set-Location '${this.name}'`,
        `$ProgressPreference = 'SilentlyContinue'`,
        ...(plain.length ? [`foreach ($c in ${quoted(plain)}) { Invoke-WebRequest -UseBasicParsing -ErrorAction Stop -OutFile "$c.bundle" "${nodeUrl}/v1/contract/web/$c/push.bundle" }`] : []),
        // HV-113: a push stored in chunks: its chunks, in order, are its bundle (closed also when a
        // download fails, or Windows keeps the half-written file locked for the rest of the session)
        ...chunked.map((c) => `$out = [IO.File]::Create((Join-Path (Get-Location).Path '${c.key}.bundle')); try { foreach ($k in ${quoted(c.chunked.keys)}) { Invoke-WebRequest -UseBasicParsing -ErrorAction Stop -OutFile "$k.part" "${nodeUrl}/v1/contract/web/$k/chunk"; $b = [IO.File]::ReadAllBytes((Join-Path (Get-Location).Path "$k.part")); $out.Write($b, 0, $b.Length); Remove-Item "$k.part" } } finally { $out.Close() }`),
        ...(unread.length ? [`foreach ($c in ${quoted(unread)}) { if (@(Get-Content -TotalCount 2 "$c.bundle")[1] -like '* ${C.MANIFEST_REF}') { throw "Push $c is stored in chunks, which this script doesn't list. In Hive, open the repository, choose Read every push under the script, and copy it again." } }`] : []),
        // in order when the page knew it; a push whose prerequisites aren't fetched yet waits a round
        `$left = @(${list}); while ($left.Count) { $next = @($left | Where-Object { git fetch -q "$_.bundle" "+refs/*:refs/pushes/$_/*" 2>$null | Out-Null; $LASTEXITCODE -ne 0 }); if ($next.Count -eq $left.Count) { throw "These pushes need commits none of the others has: $next" }; $left = $next }`,
        ...this.refs.map((b) => `git update-ref ${b.ref} ${b.target}`),
        `git for-each-ref --format='%(refname)' refs/pushes | ForEach-Object { git update-ref -d $_ }; Remove-Item *.bundle`,
      ];
      const def = this.branch();
      if (def) lines.push(`git checkout -q ${def.name}`);
      return lines.join("\n");
    }
  }

  function isBinary(data) {
    const n = Math.min(data.length, 8000);
    for (let i = 0; i < n; i++) if (data[i] === 0) return true;
    return false;
  }

  /**
   * HV-104: the files under a tag (its commit's tree, or a tree), as a source
   * archive takes them: { entries: [{ path, kind, data }], submodules,
   * missing (objects the store doesn't have) }. Submodules have no files here.
   * A name that isn't UTF-8 (read as U+FFFD) is refused: `git hive source`
   * reads its bytes and would make another archive.
   */
  function sourceEntries(store, target) {
    const p = store.peel(target);
    const root = p.type === "commit" ? store.commit(p.id)?.tree : p.type === "tree" ? p.id : null;
    if (p.type !== "commit" && p.type !== "tree" && p.id && store.has(p.id)) throw new Error("The tag doesn't point to a commit or a tree.");
    const entries = [];
    let missing = 0, submodules = 0, total = 0;
    if (!root) return { entries, submodules, missing: 1 };
    const stack = [["", root]];
    while (stack.length) {
      const [dir, id] = stack.pop();
      const t = store.tree(id);
      if (!t) { missing++; continue; }
      for (const e of t) {
        if (e.name.includes("�")) throw new Error(`A path in the tag isn't UTF-8 (${dir ? `${dir}/` : ""}${e.name}): only git hive source could name it, and the archive would differ.`);
        const path = dir ? `${dir}/${e.name}` : e.name;
        if (e.type === "tree") { stack.push([path, e.id]); continue; }
        if (e.type === "commit") { submodules++; continue; }
        const data = store.blob(e.id);
        if (!data) { missing++; continue; }
        total += 1024 + data.length + path.length;
        if (total > G.SOURCE_MAX) throw new Error(`The tag's files are over ${G.SOURCE_MAX >> 20} MiB: a source archive holds ${G.SOURCE_MAX >> 20} MiB at most.`);
        entries.push({ path, kind: e.mode === "120000" ? "symlink" : e.mode === "100755" ? "executable" : "file", data });
      }
    }
    return { entries, submodules, missing };
  }

  /**
   * Pushes in an order git can fetch them (the clone script): each after the
   * pushes holding its prerequisites, otherwise by signer and n. The hive state
   * sorts its lines as text, which puts a signer's push 10 before push 9.
   */
  function fetchOrder(combs, infoOf, store) {
    const base = [...combs].sort((a, b) => (a.signer < b.signer ? -1 : a.signer > b.signer ? 1 : a.n - b.n));
    // `infoOf(c)`: { prerequisites, idx } of the push's bundle (HV-113: a chunked push's big bundle, not its list's)
    const parsed = new Map(base.map((c) => {
      const f = infoOf(c);
      return [c, { prereqs: f.prerequisites.map((p) => p.id), idx: { idx: G.parseIdx(f.idx, store.format) } }];
    }));
    const holders = (id) => base.filter((c) => store.findIn(parsed.get(c).idx, id) >= 0);
    const deps = new Map(base.map((c) => [c, new Set(parsed.get(c).prereqs.flatMap(holders).filter((d) => d !== c))]));
    const out = [], placed = new Set();
    while (out.length < base.length) {
      const next = base.find((c) => !placed.has(c) && [...deps.get(c)].every((d) => placed.has(d)))
        || base.find((c) => !placed.has(c)); // a cycle can't happen; never loop forever
      out.push(next);
      placed.add(next);
    }
    return out;
  }

  /**
   * The order to push bundles in (HV-12): each after the bundles whose
   * branch tips it needs. A prerequisite that's neither in the hive (`has`)
   * nor any bundle's tip is taken to be inside an earlier bundle (a side
   * branch forked from the middle of one, say): it doesn't order anything,
   * and push() checks it. Bundles needing it go after those that need
   * nothing unknown. Returns indexes: `order`, and `unplaced` (a cycle).
   */
  function orderBundles(bundles, has) {
    const tipOf = new Map(); // commit -> the bundle with that tip
    bundles.forEach((b, i) => b.refs.forEach((r) => tipOf.set(r.target, i)));
    const placed = new Set(), order = [], left = bundles.map((_, i) => i);
    const known = (id) => has(id) || (tipOf.has(id) && placed.has(tipOf.get(id)));
    const waits = (id) => !has(id) && tipOf.has(id) && !placed.has(tipOf.get(id));
    while (left.length) {
      // first a bundle that needs nothing unknown, else one that waits for no other bundle
      let k = left.findIndex((i) => bundles[i].prerequisites.every((p) => known(p.id)));
      if (k < 0) k = left.findIndex((i) => !bundles[i].prerequisites.some((p) => waits(p.id) && tipOf.get(p.id) !== i));
      if (k < 0) break;
      placed.add(left[k]);
      order.push(...left.splice(k, 1));
    }
    return { order, unplaced: left };
  }

  /** HV-113: whether a comb's bundle lists a chunked push (one that names only refs/hive/chunks, read or not). */
  const listsChunks = (bundle) => { try { return C.manifestOf(bundle) !== null; } catch { return true; } };
  /**
   * HV-135: why the page can't compact when pushes stored in chunks hold the
   * rest back, in plain words and pointing to the command that can (a user's
   * freenet-core repository: a chunked first push, then 16 small pushes from
   * the same key). `held` are pushes a compaction would have to drop the
   * chunked one to take (made after it with its key); `free` the rest.
   */
  function chunkedRefusal(chunked, held, free, total) {
    const ids = (rs) => new Set(rs.map((r) => r.id)).size; // pushes, not records (HV-116)
    const nc = ids(chunked), nh = ids(held), one = nc === 1;
    if (nh) {
      const sameKey = held.every((r) => chunked.some((x) => x.signer === r.signer));
      const after = nh === 1 ? `the one made after ${one ? "it" : "them"}` : `the ${nh} made after ${one ? "it" : "them"}`;
      if (one && !free.length && nh === total - 1 && sameKey) {
        return `The first push is stored in chunks, and ${nh === 1 ? "the one after it is" : `the ${nh} after it are`} from the same key: only git hive compact can combine them.`;
      }
      return `${one ? "The push stored in chunks stays as it is" : `The ${nc} pushes stored in chunks stay as they are`}, and so ${nh === 1 ? "does" : "do"} ${after}${sameKey ? " with the same key" : ""}: only git hive compact can combine them.`;
    }
    return `There's nothing to compact: ${one ? "the push stored in chunks stays as it is" : `the ${nc} pushes stored in chunks stay as they are`}, and ${free.length ? "only one other push is left" : "there's no other push"}.`;
  }

  const DIFF_FILE_BYTES = 2_000_000; // one file, both sides: diffed below this
  const DIFF_BYTES = 8_000_000; // all of a commit's files together (HV-48)
  // HV-61: a pull request's commits are checked for copies against the target's newest `maxInto` commits since the base,
  // at most `commitBytes` of files read per commit (as a diff, HV-48) and `maxBytes` in all
  const COPY_LIMITS = { maxBranch: 250, maxInto: 1000, commitBytes: DIFF_BYTES, fileBytes: DIFF_FILE_BYTES, maxBytes: 32_000_000 };

  /**
   * The files that differ between two trees, with line diffs. A file too big
   * to diff, or past what the commit's other files already read, isn't read at
   * all (its sizes come from the pack): `skipped` is "size" or "budget".
   */
  function filesDiff(store, aTree, bTree) {
    let budget = DIFF_BYTES;
    return G.diffTrees(store, aTree, bTree).map((f) => {
      const sa = f.a ? store.sizeOf(f.a) : 0, sb = f.b ? store.sizeOf(f.b) : 0;
      // HV-113: in a push stored in chunks, its size not read yet (noted: the view runs again once
      // it is): not read whole just to learn it's too big
      if (sa === undefined || sb === undefined) return { ...f, binary: false, lines: null, adds: 0, dels: 0, skipped: "size", size: 0 };
      if (sa !== null && sb !== null) { // null: not loaded yet, so read it (and note the miss)
        const skipped = sa + sb >= DIFF_FILE_BYTES ? "size" : sa + sb > budget ? "budget" : null;
        if (skipped) return { ...f, binary: false, lines: null, adds: 0, dels: 0, skipped, size: Math.max(sa, sb) };
      }
      const a = f.a ? store.blob(f.a) : new Uint8Array(0);
      const b = f.b ? store.blob(f.b) : new Uint8Array(0);
      budget -= (a ? a.length : 0) + (b ? b.length : 0);
      if ((a && isBinary(a)) || (b && isBinary(b))) return { ...f, binary: true, lines: null };
      const lines = a && b && a.length + b.length < DIFF_FILE_BYTES ? G.diffLines(G.text(a), G.text(b)) : null;
      return { ...f, binary: false, lines: lines && G.hunks(lines), adds: lines ? lines.filter(([k]) => k === "add").length : 0, dels: lines ? lines.filter(([k]) => k === "del").length : 0 };
    });
  }

  // ---- HV-92: drafts, revisions and reviews of pull requests, as comments ----
  // A body is what older pages show (they read only `body`), so it says all of it.

  /** HV-192: a line of someone's text, quoted in an answer: one line, at most 200 characters. */
  const quoteLine = (s) => { const t = String(s || "").replace(/\s+/g, " ").trim(); return t.length > 200 ? t.slice(0, 199) + "…" : t; };
  const draftText = (draft) => ({ body: draft ? "Marked this pull request as a draft." : "Marked this pull request ready for review.", draft });
  const revisionText = (n, from, tip) => ({ body: `Revision ${n}: the branch moved ${from ? `from \`${from.slice(0, 7)}\` ` : ""}to \`${tip.slice(0, 7)}\`.`, revision: n, tip });
  /** A review's first line, by verdict (older pages show it; this page shows a pill instead, REVIEW_HEAD). */
  const REVIEW_LINES = { accept: "Review: accepted", changes: "Review: changes requested", comment: "Review: commented" };
  /** A review body's first line, as reviewBody writes it, so the page can leave it out. */
  const REVIEW_HEAD = /^Review: (accepted|changes requested|commented) on `[0-9a-f]{7}`\.\n*/;
  const quote = (text) => text.trim().split("\n").map((l) => (l ? `> ${l}` : ">")).join("\n");
  function reviewBody(verdict, summary, lines, tip) {
    const parts = [`${REVIEW_LINES[verdict]} on \`${tip.slice(0, 7)}\`.`];
    if (summary.trim()) parts.push(summary.trim());
    for (const c of lines) parts.push(`**${c.path}**, ${c.side === "old" ? "removed line" : "line"} ${c.line}:\n\n${quote(c.text)}`);
    return parts.join("\n\n");
  }

  /** A module's released code hashes (hex), current first, then earlier releases' (versions.js, generated from release/hashes.txt). */
  const versions = (module) => (typeof HIVE_VERSIONS === "undefined" ? [] : HIVE_VERSIONS[module] || []);

  const mib = (n) => (n < 1 << 20 ? `${(n / 1024).toFixed(0)} KiB` : `${(n / (1 << 20)).toFixed(1)} MiB`);

  /**
   * `hive.need` over two hives at once (HV-60: a pull request's walk reads the
   * target's store and the branch's): runs `fn`, and while either store
   * missed something it can still fetch, fetches that hive's next push and
   * runs `fn` again. The same hive twice is one `need`.
   */
  async function needBoth(a, b, fn, progress = () => {}) {
    if (a === b) return a.need(fn, progress);
    for (;;) {
      let inner;
      const outer = a.store.track(() => { inner = b.store.track(fn); return inner.result; });
      // HV-113: chunks of a chunked push that the run asked for, else (when it missed something) the next push
      const can = (h, missed) => h.store.wanted() || !!(missed && h.loadMore && h.unloaded.length);
      const canA = can(a, outer.misses.length), canB = can(b, inner && inner.misses.length);
      if (!canA && !canB) {
        if (outer.error) throw outer.error;
        if (inner && inner.error) throw inner.error;
        return outer.result;
      }
      if (canA) await a.fetchMore(progress);
      if (canB && can(b, inner && inner.misses.length)) await b.fetchMore(progress);
    }
  }

  const shortRef = (ref) => ref.replace(/^refs\/heads\//, "").replace(/^refs\/tags\//, "tags/");

  /**
   * HV-71: an item of the keeper's "fgit" list (saved freenet-git
   * repositories), `<prefix>/<label>`, the label possibly empty → { prefix,
   * label }, or null for one the page won't use.
   */
  function parseFgitItem(item) {
    const F = HiveFgit, i = item.indexOf("/");
    if (i < 0) return null;
    const prefix = item.slice(0, i), label = item.slice(i + 1);
    return F.validPrefix(prefix) && (label === "" || F.validLabel(label)) ? { prefix, label } : null;
  }

  // ---- live: the user's node ----------------------------------------------------

  /** `me` on a node with no key (HV-129): nobody's key equals "", so nothing is yours. */
  const nobody = () => ({ key: "", id: "", name: "" });
  const NO_ACCOUNT = "That needs an account on this node. Nothing was done.";

  class LiveModel {
    constructor(client) {
      timing.init();
      // a write: the page's copy of that contract, and Home's summary from it, are out of date (HV-67)
      this.client = timedClient(client, (id) => {
        if (!id) return;
        this.live.delete(id);
        for (const k of this.getting.keys()) if (k.startsWith(`${id}|`)) this.getting.delete(k); // HV-70: a read after it asks again
        this.forgetAbsent(id); // HV-69: written here, so it's there
        const summary = this.summaryIds.get(id);
        if (summary) this.summaryCache.delete(summary);
      });
      this.mode = "live";
      this.live = new Map(); // contract id (base58) -> its state as text, kept current by its subscription (HV-67)
      this.followed = new Set(); // contract ids (base58) this page subscribed to
      this.summaryCache = new Map(); // "owner/name" -> { at, summary }: Home shows these at once (HV-67)
      this.summaryIds = new Map(); // a hive's or its honey's contract id (base58) -> its "owner/name" in summaryCache
      this.onFill = () => {}; // a hive's buzz or honey came after the view showed (HV-67)
      this.onMe = () => {}; // your own profile came after the page showed (HV-67)
      this.combFiles = new Map(); // comb id -> { bundle, idx } (combs never change)
      this.autoBudgets = new Map(); // HV-168: "owner/name" -> { fetched }: what the Code view fetched on its own
      // HV-113: comb id -> a push stored in chunks: { m (its manifest), head (the big bundle's header, parsed),
      // idx (its pack index), lazy (its pack, a few chunks in memory), info (for the views), owners, lost }
      this.chunked = new Map();
      this.chunkRepairs = []; // chunks rebuilt from parity and put back: "<push> <chunk's name>"
      this.snapFiles = new Map(); // snapshot comb id -> { bundle, idx }
      this.hives = new Map(); // "owner/name" -> Hive
      this.profiles = new Map(); // key hex -> { version, name, bio, hue, avatar } or null (none); this session
      this.profileLoads = new Map(); // key hex -> its fetch
      this.originTies = new Map(); // HV-171: "owner/name" of a fork's original -> the keys tied to it
      this.originLoads = new Map(); // HV-171: the same, being read
      this.sigChecks = new Map(); // HV-166: a signed commit's or tag's id -> its check: { state: "pending"|"good"|"bad"|"unknown", key }
      this.visoFaces = new Map(); // HV-129 step 5: account key hex -> { at, keep, face (a promise: visoFace's) }
      this.absent = new Map(); // contract id (base58) -> { until, late, item }: a lookup found it missing or got no answer (HV-66, HV-69)
      this.absentChain = Promise.resolve(); // the keeper's "absent" list, changed one message at a time (HV-69)
      this.filling = new Map(); // contract id (base58) -> the put of its empty state (HV-69)
      this.getting = new Map(); // "<contract id>|<wait>" -> the get out for it: callers asking meanwhile share it (HV-70)
      this.following = new Set(); // contract ids (base58) subscribed or being subscribed (HV-70)
      this.pageKeeps = 0; // HV-107: snapshots this page subscribed to (keep), at most MAX_PAGE_KEEPS
      this.pageSubs = 0; // HV-108: subscriptions this page made (follow and keep), at most MAX_PAGE_SUBS
      this.hiveBuilds = 0; // HV-108: repositories built from the node so far (a view that built its own doesn't reread it)
      this.reput = new Set(); // HV-107: comb ids (hex) this page put again after finding them late
      this.keptLoad = null; // HV-107: the keeper's kept list, read once (again after a push)
      this.pushRetryMs = PUSH_RETRY_MS;
      this.combCodeOf = new Map(); // HV-154: "owner/name" -> the comb code hash (hex) that last answered for it
      this.combCodeLast = null; // HV-154: the one that last answered for any repository
      this.combCurrentChecked = new Set(); // HV-156: "owner/name"s whose older answer the current code was asked to beat, once a page
      this.hiveOf = new Map(); // a hive's, its buzz's or its honey's contract id (base58) -> "owner/name" in `hives` (HV-70)
      this.summaryLoads = new Map(); // "owner/name" -> the summary being read for Home (HV-70)
      this.hiveLoads = new Map(); // "owner/name" -> a loadHive in progress (HV-70)
      this.lastHive = new Map(); // "owner/name" -> the last Hive built for it: a change shows on its view (HV-70)
      this.ciLogs = new Map(); // HV-125: a CI log's chunk id -> its text (logs never change)
      this.ciAtts = new Map(); // HV-190: an attestation's chunk id ‖ runner -> { status: "ok" | "missing" | "invalid", att }
      this.ciScores = new Map(); // HV-130: runner hex -> { score, owner, firstSeen, at, item } (cached a day, the keeper's ci-scores)
      this.ciScoresLoad = null; // the keeper's list, read once
      this.scoreRuns = new Map(); // runner hex -> a score being computed
      this.scoreQueue = []; // runners waiting for a background score
      this.scoreBusy = 0;
      this.scoreFull = new Map(); // runner hex -> the last score computed this session, with its evidence (the runner page)
      this.meadowOf = new Map(); // owner hex -> { at, names: Promise(Set) }: public-meadow listings for scores
      this.onScores = () => {}; // the page: a background score came in
      this.onChange = () => {};
      // HV-175: a post's links, written after it, one repository at a time (linkQueue): the jobs not
      // finished, and the page's note of them
      this.linkJobs = [];
      this.linkQueue = Promise.resolve();
      this.onLinks = () => {};
      this.onNotice = () => {};
      this.modsPushed = new Set(); // HV-73: "<part's contract id>:<mods version>" copied there this session
      this.threadDone = new Set(); // HV-73: a thread's head written, or an open put again, this session
      this.v1Texts = new Map(); // HV-160: an index part's old instance as last read (by today's id), merged into its changes
      this.migrated = new Set(); // HV-160: index parts copied from the old instance into today's this page
      this.healed = new Set(); // HV-160: index parts whose two instances this page brought together (id and sizes)
      this.onPrefs = () => {}; // the page's settings kept in the keeper, as soon as it can say (theme.js)
      // HV-129: how the account is held: { kind: "none" } (this node has no key: the page reads,
      // and asks at the first thing that needs one, `needKey`), { kind: "hive" } (a key made on
      // this node, or restored to it), or { kind: "viso", cert } (a key made from a Viso persona;
      // `cert` is its signed answer)
      this.account = { kind: "none" };
      this.me = nobody();
      this.visoReturn = null; // what Viso sent back with this page load (V.parseReturn), set by the page
      this.startNotice = ""; // something to tell the user once the page is up
      this.startAsk = ""; // a sign-in with Viso that came back without a key: why (the page asks again, saying so)
      this.startPlace = ""; // the view the user left for Viso from (`#/…`): where the page goes back to
      this.switchBack = null; // Viso's answer to "Hold this account with Viso" (step 4), for `finishSwitch` once the page is up
      this.heldHere = null; // HV-140: this key is a Viso persona's app key, and its profile holds an account moved to that persona: { key, link, copy }
      this.keyAsk = null; // the question in `needKey`, while it is open
      this.onAccount = () => {}; // this node got its key after the page showed
      this.unsavedKey = null; // HV-129, the owner's 7B: a Hive key this page made, not backed up yet (prefs `key-unsaved`)
      const u = FreenetClient.util;
      this.b58 = (hex) => u.base58Encode(H.fromHex(hex));
      this.nodeUrl = /^https?:$/.test(location.protocol) ? `${location.protocol}//${location.host}` : "http://127.0.0.1:7509";
    }

    async init() {
      this.keeper = await this.client.delegate("keeper");
      // first, so the page shows in the chosen theme as soon as possible
      const prefs = await this.prefs();
      if (prefs.timing === "on") timing.on = true; // HV-67: hiveTiming() in the console
      this.onPrefs(prefs);
      let [key] = await this.keeper.sendText("whoami");
      if (!key) {
        key = await this.adoptEarlierKey();
        if (key) this.onPrefs(await this.prefs()); // they came over with the key
        this.keyCameOver = !!key; // HV-197: Home's checklist says so
      }
      // HV-140: a sign-in waits only while the user is at Viso: any other page load drops it
      // (its one-time key's public half is in the browser's history, and anyone can seal to it)
      if (!V.isAnswer(this.visoReturn)) await this.dropVisoPending().catch(() => {});
      // HV-129: a node with no key reads without one: nothing is asked until something needs
      // the key (`needKey`). Viso's answer, if this page load is one, is taken now.
      if (!key) key = await this.visoArrival();
      else await this.lateVisoReturn();
      await this.loadAbsent(); // HV-69: misses remembered from earlier visits
      if (key) await this.enter(key, prefs);
      return this;
    }

    /**
     * This node's key is `key`: who you are, how the account is held, and your
     * profile (not waited for long). At the start, or later when a node that
     * had no key gets one (`needKey`).
     */
    async enter(key, prefs = null) {
      prefs = prefs || await this.prefs();
      this.me = { key, id: this.b58(key), name: "You" };
      this.account = await this.loadAccount(key);
      this.unsavedKey = prefs["key-unsaved"] === key.slice(0, 16) ? key : null;
      // HV-69: a key that has no profile (this node found none, within a day) isn't looked up at
      // every start: on a network node that lookup waits the whole OPTIONAL_MS for nothing
      // the key's first characters too: prefs stay on the node when another key is restored
      // HV-70: `late-…` when the lookup got no answer: skipped for an hour only (it may exist)
      const none = /^(none|late)-([0-9a-f]{8})-(\d+)$/.exec(prefs.profile || "");
      this.ownProfileNoneAt = none && none[2] === key.slice(0, 8) ? Number(none[3]) * 1000 : null;
      this.ownProfileLate = !!(none && none[1] === "late");
      const skipFor = this.ownProfileLate ? OWN_PROFILE_LATE_MS : OWN_PROFILE_MS;
      if (this.ownProfileNoneAt !== null && Date.now() - this.ownProfileNoneAt < skipFor) this.profiles.set(key, null);
      // HV-67: the page doesn't wait long for your own profile; when it comes, onMe says so
      const own = this.loadProfile(key).then((p) => {
        this.noteOwnProfile(p);
        const name = this.personName(key);
        if (name !== this.me.name) { this.me.name = name; this.onMe(); }
        // HV-129: an account held with Viso says so in its profile; written now if it isn't there.
        // An account that came back on this node has a new certificate of the same persona: the
        // profile's own still stands, and isn't written again.
        // HV-140: a persona's app key whose profile holds an account moved to that persona: that
        // record is never written over; the page offers to bring the account here
        if (p && p.held && this.account.kind === "viso" && !V.switched(this.account.cert, key)) { this.heldHere = p.held; this.onMe(); return; }
        if (this.account.kind === "viso" && !(p && V.samePersona(p.viso, this.account.cert))) this.publishVisoCert().catch((e) => console.warn(`Hive: the Viso certificate wasn't published: ${e.message}`));
      }, () => {});
      let timer;
      await Promise.race([own, new Promise((r) => { timer = setTimeout(r, GRACE_MS); })]);
      clearTimeout(timer);
      this.me.name = this.personName(key);
    }

    /**
     * A new keeper build has empty secrets (src/keeper/keeper.zig): the key is still
     * in an earlier build on this node. Asks the released builds
     * (versions.js, from release/hashes.txt), newest first, and carries the first key found over.
     * Returns the key, or null if no earlier build has one. A build that has a
     * key but doesn't hand it over stops here: making a new key would hide the
     * old one, so the next start tries again.
     *
     * HV-197: a build the node doesn't answer for (a time-out, a dropped connection) isn't taken
     * for one that isn't there: asked again once, then the takeover stops with an error whose
     * `kind` is "takeover", which the page answers with Try again (never demo mode, never a new
     * key). `onTakeover`, if set, is told before the export question, which a network node shows
     * in its own window for 60 s.
     */
    async adoptEarlierKey() {
      const current = this.keeper.codeHash ? H.toHex(this.keeper.codeHash) : "";
      const builds = versions("keeper");
      for (const codeHash of builds) {
        if (codeHash === current) continue;
        const key = await this.earlierWhoami(codeHash);
        if (!key) continue;
        try {
          if (this.onTakeover) this.onTakeover();
          const old = this.client.delegateAt(codeHash);
          const [text] = await this.askKeeper(old, "export");
          await this.askKeeper(this.keeper, `import\n${text}`);
          const [now] = await this.keeper.sendText("whoami");
          if (now === key) return key;
          throw new Error("the new version of Hive on your node didn't take it");
        } catch (e) {
          throw takeoverError(`Your Hive key is in an earlier version of Hive on your node, and moving it over didn't finish (${e.message}).`);
        }
      }
      return null;
    }

    /**
     * HV-197: the key an earlier keeper build `codeHash` holds, or null when it holds none or
     * isn't on this node (the node refuses: MissingDelegate, or the build's own error). A node
     * that doesn't answer is asked once more after `TAKEOVER_RETRY_MS`, then it's a takeover
     * error: the key may well be there.
     */
    async earlierWhoami(codeHash) {
      for (let attempt = 0; ; attempt++) {
        try {
          const [key] = await this.client.delegateAt(codeHash).sendText("whoami");
          return key || null;
        } catch (e) {
          // the node's backoff after a delegate's error (freenet-zig docs/internals.md) isn't a refusal either
          const refused = e && e.name === "FreenetError" && e.kind !== "Timeout" && e.kind !== "Disconnect" && !/rate limited/.test(e.message || "");
          if (refused) return null; // not on this node
          if (attempt > 0) throw takeoverError(`An earlier version of Hive on your node didn't answer whether it holds your Hive key (${e.message}).`);
          await new Promise((r) => setTimeout(r, TAKEOVER_RETRY_MS));
        }
      }
    }

    /**
     * Sends a request that the keeper may confirm with the user first. A
     * network node shows the keeper's question itself; a node in local mode
     * hands it to this page (PromptNotShown), which asks with `this.confirm`.
     */
    async askKeeper(handle, text, { approve = null } = {}) {
      const said = (e) => (/not approved/.test(e.message) ? new Error("Cancelled: nothing was signed or shared.") : e);
      try {
        return await handle.sendText(text, { timeoutMs: 90000 });
      } catch (e) {
        if (e.kind !== "PromptNotShown") throw said(e);
        const p = e.prompts[0];
        // the page answers a question it has already checked itself (HV-13, sign)
        const label = approve && p.labels.includes(approve) ? approve : await this.confirm(p.message, p.labels);
        // As a message: nodes from 0.2.155 refuse a UserResponse from a page
        // (freenet-core #6103). A keeper without `answer` (an earlier build)
        // still takes a UserResponse on older nodes.
        try {
          return await handle.sendText(`answer ${p.requestId}\n${label || ""}`);
        } catch (e2) {
          if (e2.message !== "unknown request") throw said(e2);
        }
        try {
          const replies = await handle.respond(p.requestId, label || "", { timeoutMs: 90000 });
          return replies.map((b) => new TextDecoder().decode(b));
        } catch (e2) { throw said(e2); }
      }
    }

    /** Asks the user `message` with `labels` (the safe one first); resolves to the chosen label or "". The page sets it. */
    async confirm() { return ""; }

    // ---- an account held with Viso (HV-129, web/viso.js) ----

    /** The page's WebCrypto, or null: a page not at the node's own address has none. */
    subtle() { return (typeof crypto !== "undefined" && crypto.subtle) || null; }

    /** This page's own address: its origin, and its path on the node (`/v1/contract/web/<id>/`). */
    pageAddress() { return { origin: `${location.protocol}//${location.host}`, host: location.host, pathname: location.pathname || "/" }; }

    /** Leaves for another page on this node, through the node's shell. The page can set it. */
    leave(href) { FreenetClient.navigate(href); }

    /**
     * Asked when something needs a key on a node that has none: { way: "hive" }
     * (make a key here), { way: "restore", backup } (a key's backup string),
     * { way: "viso" } (sign in with Viso), or { way: "" } (not now). `notice`:
     * what came of the way just tried, or "". The page sets it.
     */
    async chooseAccount() { return { way: "hive" }; }

    /**
     * Asked when Viso signed in a persona on a node with no key and no account
     * moved to that persona was found: { way: "new" } (the persona's own
     * account: a new one, or the one it made before), { way: "link", text } (a
     * link that names the account moved to it), or { way: "" } (cancel).
     * `notice`: why the last link didn't do. The page sets it.
     */
    async findAccount() { return { way: "new" }; }

    /**
     * HV-140: Viso answered with the persona `pk`. Asked before anything is
     * made from the answer (a new account imported, or the key exported for a
     * switch): is this the persona the user just picked in Viso? An answer can
     * be sent by anyone who saw the sign-in's address. `purpose` is "new" or
     * "switch"; `persona` resolves to readPersona's answer. Resolves to true to
     * go on. The page sets it; without it nothing is made.
     */
    async confirmPersona() { return false; }

    /**
     * A Viso persona's face, from its record (one read, no subscription):
     * { pk, status, face } as visoFace's answer ("ok", "destroyed", "missing",
     * "unreadable", "nocrypto").
     */
    async readPersona(pk) {
      const subtle = this.subtle();
      if (!subtle) return { pk, status: "nocrypto" };
      let state;
      try {
        state = await this.client.contractAt(HivePersona.contractId(pk), V.IDENTITY_CODE).get({ timeoutMs: OPTIONAL_MS });
      } catch (e) {
        if (!e || !e.timedOut) throw e;
        state = null;
      }
      if (!state) return { pk, status: "missing" };
      try {
        const face = await HivePersona.face(subtle, pk, state);
        return { pk, status: face.destroyed ? "destroyed" : "ok", face };
      } catch { return { pk, status: "unreadable" }; }
    }

    /** HV-140: confirmPersona, asked; throws `no` unless the user says it is their persona. */
    async mustConfirmPersona(purpose, pk, no) {
      const persona = this.readPersona(pk).catch(() => ({ pk, status: "unreadable" }));
      let yes = false;
      try { yes = await this.confirmPersona({ purpose, pk, persona }); } catch { yes = false; }
      if (yes !== true) throw new Error(no);
    }

    /** The view the user is at (`#/…`), kept over a trip to Viso. The page can set it. */
    place() { return typeof location !== "undefined" && location.hash ? location.hash : ""; }

    /**
     * Before anything that signs, or that is yours: this node's key. A node
     * that has none asks the user how to hold an account (`chooseAccount`) and
     * makes it: a new key, a key restored from its backup string, or a trip to
     * Viso (which ends this page: the answer comes with the next, `init`).
     * Throws if the user says "not now". One question at a time: whatever
     * asks meanwhile waits for the same answer.
     */
    needKey(notice = "") {
      if (this.me.key) return Promise.resolve(this.me);
      if (!this.keyAsk) this.keyAsk = this.askForKey(notice).finally(() => { this.keyAsk = null; });
      return this.keyAsk;
    }

    async askForKey(notice) {
      let [key] = await this.keeper.sendText("whoami"); // another tab may have made it meanwhile
      let restored = false;
      while (!key) {
        const answer = (await this.chooseAccount(notice)) || {};
        notice = "";
        if (!answer.way) throw new Error(NO_ACCOUNT);
        try {
          if (answer.way === "viso") await this.startViso(); // returns only by throwing
          else if (answer.way === "restore") {
            const seed = H.parseBackup(answer.backup);
            await this.keeper.sendText(`import\nhive-keeper-export-v1\nseed ${seed}\n`); // no key here: nothing is asked
            restored = true;
          } else await this.keeper.sendText("create");
          [key] = await this.keeper.sendText("whoami");
          if (!key) notice = "Your node didn't keep the key. Try again.";
        } catch (e) { notice = e.message; }
      }
      await this.enter(key);
      // a key that was somewhere before may own what this page has read as someone else's
      if (restored || this.account.kind === "viso") { this.hives.clear(); this.summaryCache.clear(); }
      // a new Hive key is only on this node: the page says so until it's backed up (kept in prefs: a reload keeps saying it)
      else if (!restored) { this.unsavedKey = key; await this.setPref("key-unsaved", key.slice(0, 16)).catch(() => {}); }
      this.onAccount(restored ? "restored" : "made");
      return this.me;
    }

    /** Signing without a key is a mistake of this page's (`needKey` comes first): said, not sent. */
    mustHaveKey() { if (!this.me.key) throw new Error(NO_ACCOUNT); }

    /** Why this page can't sign in with Viso, for people; "" if it can. */
    visoUnusable() { return V.unusable(this.subtle(), this.pageAddress().host); }

    /**
     * On a node with no key: the key Viso just sent back, if this page load is
     * its answer, else null. An answer that can't be used leaves why in
     * `startAsk`, for the page to ask again with.
     */
    async visoArrival() {
      const back = this.visoReturn;
      this.visoReturn = null;
      if (!back) return null;
      try { return await this.finishViso(back); } catch (e) { this.startAsk = e.message; return null; }
    }

    /** The sign-in waiting for `nonce` in the keeper's `viso-pending` list, or null; what is too old is removed (and said, if it is that one). */
    async visoPending(nonce) {
      const [text] = await this.keeper.sendText(`list ${V.PENDING_LIST}`);
      const { waiting, late, drop } = V.sortPending(text, nonce, Date.now());
      for (const item of drop) await this.keeper.sendText(`remove ${V.PENDING_LIST} ${item}`);
      if (late) throw new Error("That answer from Viso came too late. Start again.");
      return waiting;
    }

    /** Removes every sign-in on its way, the one-time private keys with them. Returns the view the user left from, if one was kept. */
    async dropVisoPending() {
      const [text] = await this.keeper.sendText(`list ${V.PENDING_LIST}`);
      let place = "";
      for (const item of text.split("\n").filter(Boolean)) {
        const p = V.parsePending(item);
        if (p && p.place) place = p.place;
        await this.keeper.sendText(`remove ${V.PENDING_LIST} ${item}`);
      }
      return place;
    }

    /**
     * Sends the user to Viso's page for an account (a new one, or one held with
     * Viso that comes back: the same key): a one-time X25519 pair, kept in the
     * keeper with the view the user is at, while this page is away. Returns
     * only by throwing: the page couldn't leave.
     */
    async startViso(purpose = "new") {
      const subtle = this.subtle(), at = this.pageAddress();
      const no = V.unusable(subtle, at.host);
      if (no) throw new Error(no);
      const pair = await V.makePair(subtle);
      await this.dropVisoPending();
      await this.keeper.sendText(`add ${V.PENDING_LIST} ${V.pendingItem({ purpose, time: Math.floor(Date.now() / 1000), ...pair, place: this.place() })}`);
      this.leave(V.requestHref({ epk: pair.epk, back: at.origin + at.pathname, base: V.canonicalBase(at.pathname) }));
      await new Promise((r) => setTimeout(r, this.leaveMs || 20000));
      await this.dropVisoPending();
      throw new Error("Your node didn't open Viso's page. Is Viso reachable from this node?");
    }

    /**
     * Viso's answer to a sign-in, on a node with no key: the key it carries
     * becomes this node's Hive key. Returns the key, or null when this page
     * load isn't such an answer; throws what to tell the user when it is one
     * that can't be used. The one-time key is removed either way, and the view
     * the user left from is in `startPlace`.
     */
    async finishViso(back) {
      if (back.viso === "denied") {
        const [text] = await this.keeper.sendText(`list ${V.PENDING_LIST}`);
        if (!text.trim()) return null; // an old address opened again
        this.startPlace = await this.dropVisoPending();
        throw new Error("You didn't share a persona, so no account was made.");
      }
      if (back.viso !== "ok") {
        if (!back.sealed) return null; // someone else's address bar, copied
        this.startPlace = await this.dropVisoPending();
        throw new Error("That answer from Viso can't be read. Start again.");
      }
      let pending;
      try { pending = await this.visoPending(back.nonce); } finally {
        this.startPlace = await this.dropVisoPending(); // an answer is read once: the one-time key goes now, whatever comes of it
      }
      if (pending && pending.place) this.startPlace = pending.place;
      const subtle = this.subtle(), at = this.pageAddress();
      const no = V.unusable(subtle, at.host);
      if (no) throw new Error(no);
      if (!pending || pending.purpose !== "new") V.checkReturn(back, null, Date.now());
      const got = await V.finish(subtle, back, pending, { canonical: V.canonicalBase(at.pathname), returned: at.origin + at.pathname });
      // HV-140: the answer could be anyone's (they need only the sign-in's address): the user says it is their persona first
      await this.mustConfirmPersona("new", got.cert.pk, "Not your persona, so nothing was made. If you didn't just sign in with Viso, someone else sent that answer.");
      const held = await this.heldBy(got); // step 4: an account moved to this persona, or the persona's own
      await this.keeper.sendText(`import\nhive-keeper-export-v1\nseed ${held.seed}\n`); // an empty keeper: nothing is asked
      const [key] = await this.keeper.sendText("whoami");
      if (key !== held.key) throw new Error(held.cert.app ? "Your node didn't take your account's key. Reload to try again." : "Your node didn't take the key Viso made. Reload to try again.");
      await this.keeper.sendText(`add ${V.ACCOUNT_LIST} ${V.accountItem(key, held.cert)}`);
      this.startNotice = held.cert.app ? "Signed in with Viso: your account is back on this node." : "Signed in with Viso. Your Viso seed is this account's backup.";
      return key;
    }

    /**
     * Step 4: which account Viso's sign-in `got` ({ seed, key, cert }: the app
     * key Viso derived for this persona) brings to this node. The app key's own
     * profile says first: a `held` record is the copy of an account moved to the
     * persona; any other profile is the persona's own account (made with Viso).
     * With neither found, the user is asked (`findAccount`): the persona's own
     * account, or a link to the moved one, whose profile has the copy too.
     * -> { seed, key, cert } to import. Throws a message for people.
     */
    async heldBy(got) {
      const app = got.key, own = { seed: got.seed, key: app, cert: got.cert };
      let rec = null, late = false;
      try { const r = await this.optional(this.profileHandle(app), { fresh: true }); rec = P.parseState(r.text); late = r.late; } catch { /* unreadable or no answer: as none */ }
      const p = rec ? P.decode(rec.about) : null;
      if (p && p.held) return this.openHeld(got, p.held.key, p.held);
      if (rec) return own;
      // HV-140: no answer about the persona's record isn't the same as none: said, so an account moved to it isn't passed over
      for (let notice = late ? "The persona's record for Hive didn't come from the network in time. If you moved an account to this persona, paste its link, or cancel and sign in again in a moment." : ""; ;) {
        const answer = (await this.findAccount(notice)) || {};
        if (answer.way === "new") return own;
        if (answer.way !== "link") throw new Error("No account was brought to this node: nothing was made.");
        try {
          const key = this.keyOfLink(answer.text);
          const got2 = await this.optional(this.profileHandle(key), { fresh: true });
          const theirs = got2.text ? P.parseState(got2.text) : null;
          const v = theirs ? P.decode(theirs.about).viso : null;
          if (!theirs) throw new Error(got2.late ? "That account's profile didn't come from the network. Try again in a moment." : "That account has no profile, so it isn't held with Viso.");
          if (!v || !v.app) throw new Error("That account isn't held with Viso.");
          if (v.app !== app) throw new Error("That account is held with another persona. Sign in with that one.");
          return await this.openHeld(got, key, v);
        } catch (e) { notice = e.message; }
      }
    }

    /** The account `key` moved to the persona of `got`, from its copy `held`: its seed, opened, and this sign-in's certificate. */
    async openHeld(got, key, held) {
      const seed = await V.openCopy(this.subtle(), got.seed, held, key, got.key);
      return { seed, key, cert: { ...got.cert, app: got.key } };
    }

    /** The key (hex) a pasted link names; throws a message for people. */
    keyOfLink(text) {
      const tok = V.ownerOf(text);
      let hex = "";
      if (H.isHex(tok, 64)) hex = tok;
      else if (tok) { try { const b = FreenetClient.util.base58Decode(tok); if (b.length === 32) hex = H.toHex(b); } catch { /* not base58 */ } }
      if (!hex) throw new Error("That isn't a link to a profile or a repository. Open your profile on Hive, or one of your repositories, and copy its address.");
      return hex;
    }

    /** Step 4: "Hold this account with Viso": leaves for Viso's page; returns only by throwing. */
    async startSwitch() {
      this.mustHaveKey();
      // HV-162: an account whose persona was destroyed in Viso may move to another persona
      if (this.account.kind !== "hive" && !(await this.visoDestroyed())) throw new Error("This account is held with Viso already.");
      return this.startViso("switch");
    }

    /**
     * Step 4: Viso's answer to "Hold this account with Viso" (`switchBack`), once
     * the page is up. Opens the answer (Viso's app secret for this persona), checks
     * the persona holds no other account, asks the keeper to export the key (the
     * keeper's question), encrypts the seed with a key derived from the app secret,
     * and keeps the copy in two places: the app key's profile (`held`, signed here
     * with the app secret) and the account's own profile (its certificate). Then
     * the keeper's `account` list says the account is Viso's. The key doesn't
     * change. Returns what to tell the user; throws a message for people (nothing
     * is changed but, possibly, the app key's record, which a retry overwrites).
     */
    async finishSwitch() {
      const sw = this.switchBack;
      this.switchBack = null;
      if (!sw) return "";
      const key = this.me.key, subtle = this.subtle(), at = this.pageAddress();
      // HV-162: the persona it was held with destroyed in Viso: moved to another one (its certificate replaced)
      const from = this.account.kind === "viso" ? this.account.cert : null;
      if (!key || (from && !(await this.visoDestroyed()))) throw new Error("This account is held with Viso already.");
      const no = V.unusable(subtle, at.host);
      if (no) throw new Error(no);
      const got = await V.finish(subtle, sw.back, sw.pending, { canonical: V.canonicalBase(at.pathname), returned: at.origin + at.pathname });
      if (from && V.samePersona(got.cert, from)) throw new Error("That's the persona that was destroyed. Nothing was changed: pick another persona in Viso (or make a new one), and try again.");
      const app = got.key;
      // the persona's app key must be free: no account of its own, no other account moved to it
      const handle = this.profileHandle(app);
      let rec = null;
      try { rec = P.parseState((await this.optional(handle, { fresh: true })).text); } catch { throw new Error("The persona's record for Hive can't be read. Nothing was changed."); }
      const had = rec ? P.decode(rec.about) : null;
      if (rec && !(had.held && had.held.key === key)) throw new Error("That persona holds another Hive account already. Nothing was changed: make another persona in Viso for this account, and try again.");
      // HV-140: the answer could be anyone's: the copy would be made for whoever sent it. The user says it is their persona first
      await this.mustConfirmPersona("switch", got.cert.pk, "Not your persona, so your key wasn't exported and nothing was changed: the account stays on its Hive key. If you didn't just pick a persona in Viso, someone else sent that answer.");
      // the key's seed: the keeper asks the user
      let seed;
      try {
        const [text] = await this.askKeeper(this.keeper, "export");
        seed = (/^seed ([0-9a-f]{64})$/m.exec(text) || [])[1];
      } catch (e) { throw new Error(/^Cancelled/.test(e.message) ? "Your key wasn't exported, so nothing was changed: the account stays on its Hive key." : e.message); }
      if (!seed || (await V.publicOf(subtle, seed)) !== key) throw new Error("Your node's export isn't this account's key. Nothing was changed.");
      const copy = await V.sealCopy(subtle, got.seed, seed, key, app);
      const link = await V.signLink(subtle, got.seed, key, app);
      seed = null;
      const cert = { ...got.cert, app, link, copy };
      // the account's profile as it is, and whether the copy fits in it: said before anything is written
      const now = await this.optional(this.profileHandle(key), { fresh: true });
      const mine = now.text ? P.parseState(now.text) : null;
      // HV-157: no answer is what a network node gives for a profile nobody put (a new account that
      // never saved a name), and asking again can't change that: go on. saveProfile writes version 1
      // and checks the node kept it; a newer profile elsewhere still wins on the network (the higher
      // version does), so no name or bio is written over, and the persona's record (written first)
      // holds the copy that signing in with Viso finds either way
      const f = mine ? P.decode(mine.about) : null;
      const fields = f ? { name: f.name, bio: f.bio, hue: f.hue, avatar: f.avatar || "", runners: f.runners || [], emails: f.emails || [] } : {};
      try { P.encode({ ...fields, viso: cert }); } catch (e) { throw new Error(`${e.message} The copy for Viso takes about 650 characters of your profile. Nothing was changed.`); }
      // first place: the app key's own profile, signed with the app secret
      const body = P.formatBody({ version: (rec ? rec.version : 0) + 1, about: P.encode({ held: { key, link, copy } }) });
      const line = await V.profileLine(subtle, got.seed, app, body);
      await handle.put(`${P.emptyState}${line}\n`);
      this.present(handle);
      const kept = P.parseState(await handle.getText());
      if (!kept || kept.line !== line) throw new Error("The persona's record for Hive wasn't kept. Nothing else was changed: try again.");
      // second place: the account's profile, its fields as they are
      const before = this.account;
      this.account = { kind: "viso", cert };
      try {
        this.profileWithCopy = true; // this save writes the new copy, whatever the profile had
        await this.saveProfile(fields);
        const item = V.accountItem(key, cert);
        await this.keeper.sendText(`add ${V.ACCOUNT_LIST} ${item}`);
        // HV-162: the destroyed persona's item goes (the list's first item for a key is the one read)
        if (from) {
          const [list] = await this.keeper.sendText(`list ${V.ACCOUNT_LIST}`);
          for (const old of String(list || "").split("\n")) if (old.startsWith(`viso.${key}.`) && old !== item) await this.keeper.sendText(`remove ${V.ACCOUNT_LIST} ${old}`);
        }
      } catch (e) {
        this.account = before;
        throw new Error(`${e.message} The persona's record for Hive was written: signing in with Viso may already bring this account back. Try again to finish.`);
      } finally { this.profileWithCopy = false; }
      this.hives.clear();
      this.visoFaces.delete(key); // its persona read again: the new one
      if (from) return "This account is held with your new persona now: signing in with Viso with it brings the account back on any node. The destroyed persona can't. Backup strings of this key you saved before still work, and always will: keep them safe, or destroy them.";
      return "This account is held with Viso now: signing in with Viso brings it back on any node. Backup strings of this key you saved before still work, and always will: keep them safe, or destroy them.";
    }

    /**
     * HV-140: this node's key is a Viso persona's app key ("Use this persona's
     * account", taken when the persona's record didn't come in time), and its
     * profile holds an account moved to that persona (`heldHere`): brings that
     * account here. The keeper asks twice: to export this key (the persona's
     * secret, which opens the copy), and to replace it with the account's.
     * Returns the account's key; throws a message for people.
     */
    async bringHeldAccount() {
      this.mustHaveKey();
      const app = this.me.key, subtle = this.subtle(), at = this.pageAddress();
      if (this.account.kind !== "viso" || V.switched(this.account.cert, app)) throw new Error("This account isn't a Viso persona's own.");
      const no = V.unusable(subtle, at.host);
      if (no) throw new Error(no);
      const rec = P.parseState((await this.optional(this.profileHandle(app), { fresh: true })).text);
      const held = rec ? P.decode(rec.about).held : null;
      if (!held) throw new Error("The persona's record of the account moved to it didn't come from the network. Try again in a moment.");
      let secret;
      try {
        const [text] = await this.askKeeper(this.keeper, "export");
        secret = (/^seed ([0-9a-f]{64})$/m.exec(text) || [])[1];
      } catch (e) { throw new Error(/^Cancelled/.test(e.message) ? "Nothing was changed: this node keeps the persona's own account." : e.message); }
      if (!secret || (await V.publicOf(subtle, secret)) !== app) throw new Error("Your node's export isn't this persona's key. Nothing was changed.");
      const seed = await V.openCopy(subtle, secret, held, held.key, app);
      secret = null;
      try { await this.askKeeper(this.keeper, `import\nhive-keeper-export-v1\nseed ${seed}\n`); } catch (e) { throw new Error(/^Cancelled/.test(e.message) ? "Nothing was changed: this node keeps the persona's own account." : e.message); }
      const [key] = await this.keeper.sendText("whoami");
      if (key !== held.key) throw new Error("Your node didn't take your account's key. Reload to try again.");
      await this.keeper.sendText(`add ${V.ACCOUNT_LIST} ${V.accountItem(key, { ...this.account.cert, app })}`);
      this.heldHere = null;
      this.hives.clear();
      this.summaryCache.clear();
      await this.enter(key);
      return key;
    }

    /** The certificate the account's profile carries (and a save keeps): the profile's own if it is this persona's, else this node's. */
    profileCert(now = null) {
      if (this.account.kind !== "viso") return null;
      const cert = this.account.cert;
      if (this.profileWithCopy) return cert;
      const had = now ? P.decode(now.about).viso : (this.profiles.get(this.me.key) || {}).viso;
      return V.samePersona(had, cert) && (!V.switched(cert, this.me.key) || had.copy) ? had : cert;
    }

    /**
     * Viso's answer arriving at a node that has a key already: the answer to
     * "Hold this account with Viso" (step 4: kept in `switchBack` for
     * `finishSwitch`), else said once, if it was this node's own sign-in.
     */
    async lateVisoReturn() {
      const back = this.visoReturn;
      this.visoReturn = null;
      if (!back || back.viso === "bad") return;
      const [text] = await this.keeper.sendText(`list ${V.PENDING_LIST}`).catch(() => [""]);
      if (!text.trim()) {
        // HV-140: an answer carrying a key isn't a reload (its fragment is gone by then): one nobody waits for any more
        if (back.viso === "ok") this.startNotice = `${V.STALE} Nothing was changed.`;
        return;
      }
      const switching = text.split("\n").some((item) => { const p = V.parsePending(item); return !!p && p.purpose === "switch"; });
      let pending = null, why = "";
      if (back.viso === "ok" && switching) { try { pending = await this.visoPending(back.nonce); } catch (e) { why = e.message; } }
      this.startPlace = await this.dropVisoPending(); // read once: the one-time key goes now
      if (pending && pending.place) this.startPlace = pending.place;
      if (!switching) { if (back.viso === "ok") this.startNotice = "This node already has a Hive key, so the sign-in with Viso wasn't used."; return; }
      if (back.viso === "denied") { this.startNotice = "You didn't share a persona: this account stays on its Hive key."; return; }
      if (!pending || pending.purpose !== "switch") { this.startNotice = `${(why || "That answer from Viso isn't for a sign-in this node is waiting for.").replace(/ Start again\.$/, "")} Nothing was changed.`; return; }
      this.switchBack = { back, pending };
    }

    /** How the key `key` is held, from the keeper's `account` list. */
    async loadAccount(key) {
      try {
        const [text] = await this.keeper.sendText(`list ${V.ACCOUNT_LIST}`);
        const cert = V.parseAccount(text, key);
        return cert ? { kind: "viso", cert } : { kind: "hive" };
      } catch { return { kind: "hive" }; }
    }

    /** Writes the account's Viso certificate into the user's profile, next to what the profile has. */
    async publishVisoCert() {
      if (this.account.kind !== "viso" || this.publishingCert) return;
      this.publishingCert = true;
      try {
        const got = await this.optional(this.profileHandle(this.me.key), { fresh: true });
        if (got.late) return; // no answer: a profile there may be; next start
        const rec = P.parseState(got.text);
        const now = rec ? P.decode(rec.about) : null;
        if (now && now.held) return; // HV-140: a persona's record of the account it holds: never written over
        if (now && V.samePersona(now.viso, this.account.cert)) return;
        await this.saveProfile(now ? { name: now.name, bio: now.bio, hue: now.hue, avatar: now.avatar || "" } : {});
      } finally { this.publishingCert = false; }
    }

    // ---- the face of an account held with Viso (HV-129 step 5, web/persona.js) ----

    /**
     * The Viso persona holding the account `key`, as the page shows it: read
     * when a view shows it (one read of the persona's record, no subscription),
     * kept for this session (a record that didn't come is asked again after a
     * minute). Resolves to null (no persona: the profile names none) or
     * { pk, status, face }: status "ok" (face: HivePersona.face's, every badge
     * on it checked here), "destroyed" (the persona was destroyed in Viso),
     * "unsigned" (the profile names a persona whose signature over this account
     * doesn't check: nothing of it is shown), "missing" (its record didn't
     * come), "unreadable", or "nocrypto" (this page has no WebCrypto here).
     */
    visoFace(key) {
      const had = this.visoFaces.get(key);
      if (had && (had.keep || Date.now() - had.at < 60000)) return had.face;
      const entry = { at: Date.now(), keep: false, face: null, done: false, value: null };
      entry.face = this.readVisoFace(key).then((f) => { entry.keep = !f || !["missing", "unreadable"].includes(f.status); return f; },
        (e) => { console.warn(`Hive: a Viso persona wasn't read: ${e.message}`); return null; })
        .then((f) => { entry.done = true; entry.value = f; return f; });
      this.visoFaces.set(key, entry);
      return entry.face;
    }

    /** visoFace's answer if it is in already (a view drawn again shows it at once), else undefined. */
    visoFaceNow(key) {
      const had = this.visoFaces.get(key);
      return had && had.done ? had.value : undefined;
    }

    async readVisoFace(key) {
      const p = await this.loadProfile(key);
      // the certificate the profile carries (anyone's: checked); your own account's from your
      // keeper when the profile has none yet (it is yours: written by this node)
      let cert = p && p.viso ? p.viso : null, checked = false;
      if (!cert && key === this.me.key && this.account.kind === "viso") { cert = this.account.cert; checked = true; }
      if (!cert) return null;
      const subtle = this.subtle();
      if (!subtle) return { pk: cert.pk, status: "nocrypto" };
      if (!checked && !(await V.checkCert(subtle, key, cert, V.canonicalBase(this.pageAddress().pathname)))) return { pk: cert.pk, status: "unsigned" };
      return this.readPersona(cert.pk);
    }

    /**
     * HV-162: whether this account's Viso persona was destroyed in Viso (its
     * record carries the destruction marker, signed with the persona's key):
     * then signing in with Viso can't bring the account back, so its key may be
     * backed up, and the account moved to another persona. Read fresh each time
     * (one read of the persona's record). A record that didn't come or can't be
     * read isn't that: it may be a slow network.
     */
    async visoDestroyed() {
      if (!this.account || this.account.kind !== "viso") return false;
      const p = await this.readPersona(this.account.cert.pk).catch(() => null);
      return !!p && p.status === "destroyed";
    }

    /** The key as a backup string (the keeper asks the user first). */
    async backupKey() {
      if (this.account.kind === "viso" && !(await this.visoDestroyed())) throw new Error("This account is held with Viso: its backup is your Viso seed, kept in Viso.");
      const [text] = await this.askKeeper(this.keeper, "export");
      const m = /^seed ([0-9a-f]{64})$/m.exec(text);
      if (!m) throw new Error("Your node's export has no key in it.");
      // shown to the user: what the new-key banner (7B) waited for
      if (this.unsavedKey) { this.unsavedKey = null; await this.setPref("key-unsaved", null).catch(() => {}); }
      return H.backupString(m[1]);
    }

    /** Makes `backup` this node's Hive key (the keeper asks first if it replaces one). */
    async restoreKey(backup) {
      const seed = H.parseBackup(backup);
      await this.askKeeper(this.keeper, `import\nhive-keeper-export-v1\nseed ${seed}\n`);
      const [key] = await this.keeper.sendText("whoami");
      this.me = { key, id: this.b58(key), name: "You" };
      this.account = await this.loadAccount(key); // HV-129: by key, so a restored key is a Hive key's account
      await this.loadProfiles([key]);
      this.me.name = this.personName(key);
      this.hives.clear();
      this.summaryCache.clear(); // HV-67: Home reads them again for this key
      return this.me;
    }

    /**
     * HV-79: the devices paired with your key (a computer's git helper, which
     * then signs as you through the keeper): [{ key (hex), id (base58), label }].
     */
    async devices() {
      const [text] = await this.keeper.sendText("devices");
      // HV-166: which of them may sign commits without asking (a keeper from before 1.4.0 says nothing).
      // HV-177: in any build on this node, since a helper that names an earlier build's hash still
      // signs through it: one grant left anywhere is "signs commits"
      const grants = new Set();
      const add = (g) => { for (const k of (g || "").split("\n")) if (k) grants.add(k); };
      const current = this.keeper.codeHash ? H.toHex(this.keeper.codeHash) : "";
      await Promise.all([
        this.keeper.sendText("git-grants").then(([g]) => add(g), () => { /* an older keeper */ }),
        ...versions("keeper").filter((h) => h !== current).map((h) =>
          this.client.delegateAt(h).sendText("git-grants").then(([g]) => add(g), () => { /* not on this node, or from before grants */ })),
      ]);
      return (text || "").split("\n").filter(Boolean).map((line) => {
        const key = line.slice(0, 64);
        return { key, id: this.b58(key), label: line.slice(65), signsCommits: grants.has(key) };
      });
    }

    /**
     * HV-166: stops a paired device signing commits without asking (its pushing stays).
     * HV-177: here and in earlier builds of the keeper on this node, as unpairDevice does: a
     * new build takes the grants over and the old one keeps its own, so a helper that names the
     * old build's hash would otherwise go on signing through it.
     */
    async revokeCommitSigning(key) {
      await this.keeper.sendText(`git-revoke ${key}`);
      const current = this.keeper.codeHash ? H.toHex(this.keeper.codeHash) : "";
      for (const codeHash of versions("keeper")) {
        if (codeHash === current) continue;
        try { await this.client.delegateAt(codeHash).sendText(`git-revoke ${key}`); } catch { /* not on this node, or from before grants */ }
      }
    }

    /**
     * Pairs a device: `keyText` as `git hive pair` prints it (hex) or `git hive
     * whoami` (base58), `label` a name for it. The keeper asks first.
     */
    async pairDevice(keyText, label) {
      const text = (keyText || "").trim();
      let key;
      try { key = H.isHex(text.toLowerCase(), 64) ? text.toLowerCase() : this.keyOf(text); } catch { key = null; }
      if (!key) throw new Error("That isn't a device key: run git hive pair on the computer and paste the line it prints.");
      if (key === this.me.key) throw new Error("That's your Hive key, not a device's.");
      const name = (label || "").trim().replace(/\s+/g, " ");
      if (!name || name.length > 64 || /[^\x20-\x7e]/.test(name)) throw new Error("Give the device a name of 1 to 64 characters (letters, digits and punctuation), such as “MacBook”.");
      await this.askKeeper(this.keeper, `pair ${key} ${name}`);
    }

    /**
     * Unpairs a device, here and in earlier builds of the keeper on this node
     * (they kept the key, and the devices, when a new build took them over).
     */
    async unpairDevice(key) {
      await this.keeper.sendText(`unpair ${key}`);
      const current = this.keeper.codeHash ? H.toHex(this.keeper.codeHash) : "";
      for (const codeHash of versions("keeper")) {
        if (codeHash === current) continue;
        try { await this.client.delegateAt(codeHash).sendText(`unpair ${key}`); } catch { /* not on this node, or from before devices */ }
      }
    }

    keyOf(ownerId) {
      if (H.isHex(ownerId, 64)) return ownerId;
      const bytes = FreenetClient.util.base58Decode(ownerId);
      if (bytes.length !== 32) throw new Error("that isn't a Hive owner key");
      return H.toHex(bytes);
    }

    /**
     * How the page names a key. A profile's name is a claim (anyone can call
     * themselves "Mira"), so it comes with the key's first characters, always.
     */
    personName(key, { markYou = true } = {}) {
      const { name, frag, you } = this.personParts(key);
      if (you && markYou) return name ? `${name} (you)` : "You";
      if (you) return name || `${frag}…`; // HV-62: where it's plainly you (a path, a title)
      return name ? `${name} · ${frag}…` : `${frag}…`;
    }

    /**
     * The pieces of personName, for the page to set the key fragment apart
     * from the name (HV-52): { name ("" without a profile), frag (the key's
     * first 6 base58 characters), id (the whole key), you }.
     * HiveProfile's cleaning keeps "·", "…" and "(you)" out of names, so
     * personName's plain text can't be imitated either.
     */
    personParts(key) {
      const p = this.profiles.get(key);
      const name = p && p.name ? p.name : "";
      const id = this.b58(key);
      return { name, frag: id.slice(0, 6), id, you: key === this.me.key };
    }

    /** The avatar hue a key's profile chose, or null. */
    hueOf(key) {
      const p = this.profiles.get(key);
      return p ? p.hue : null;
    }

    /** The avatar picture a key's profile chose ("<pixie key>/image.<ext>"), or null. */
    avatarOf(key) {
      const p = this.profiles.get(key);
      return p ? p.avatar : null;
    }

    /**
     * HV-66: the state of a contract that may not exist yet, as text, or null.
     * { text, late }: late when the node didn't answer within OPTIONAL_MS (a
     * network node may not answer for a contract nobody has put, or may be
     * slow to find one far away); either way the lookup isn't repeated for
     * ABSENT_MS unless this page puts it (`present`). Other errors throw.
     */
    async optional(handle, { fresh = false, fill = null, follow = false } = {}) {
      const k = handle.idString;
      // HV-67: a contract this page follows is kept current by its subscription: no request
      if (!fresh && this.live.has(k)) { timing.cached(handle.kind, "GET"); return { text: this.live.get(k), late: false }; }
      const seen = this.absent.get(k);
      if (seen && Date.now() < seen.until) { // as before HV-69, a fresh load too: a write elsewhere forgets it
        timing.cached(handle.kind, "GET", "page copy: not there (yet)");
        // a miss remembered from before whose empty state wasn't put then: put it now
        if (fill !== null) return this.fillIn(handle, fill, follow, seen.late);
        return { text: null, late: seen.late };
      }
      try {
        const text = await this.fetchText(handle, OPTIONAL_MS);
        if (text === null) {
          this.noteAbsent(k, false);
          if (fill !== null) return this.fillIn(handle, fill, follow);
        } else this.forgetAbsent(k);
        if (text !== null && this.followed.has(k)) this.live.set(k, text);
        if (text !== null && follow) this.follow(handle, text);
        return { text, late: false };
      } catch (e) {
        if (!e || !e.timedOut) throw e;
        this.noteAbsent(k, true);
        // HV-70: on a network node a contract nobody put is often not answered at all rather than
        // "not there". Putting its empty state is safe either way: a put merges with what the
        // node or the network has (buzz, honey and the meadow merge as unions), so an empty one
        // changes nothing where it exists, and makes it exist where it doesn't.
        if (fill !== null) return this.fillIn(handle, fill, follow, true);
        return { text: null, late: true };
      }
    }

    /**
     * HV-70: a contract's state as text, with one request per contract at a
     * time: a caller that asks while one is out shares it (Home's two lists,
     * the repository view and its summary used to send three). A write from
     * this page drops the share, so a read after it asks again.
     */
    fetchText(handle, timeoutMs = 0) {
      const key = `${handle.idString}|${timeoutMs}`;
      const out = this.getting.get(key);
      if (out) { timing.cached(handle.kind, "GET", "joined the request already out"); return out; }
      const p = handle.getText(timeoutMs ? { timeoutMs } : undefined);
      this.getting.set(key, p);
      const done = () => { if (this.getting.get(key) === p) this.getting.delete(key); };
      p.then(done, done);
      return p;
    }

    /**
     * HV-70: subscribes to a contract the page has (`FOLLOW_KINDS`), once:
     * the node then keeps it (a network node fetches one it doesn't host
     * again on every get: 7–8 s each in the owner's log), and every change
     * comes with the whole new state, kept in `live`, so the next view reads
     * the page's copy. The get went out on its lane, at once; the Subscribe,
     * on the main connection, follows it (a get with `subscribe: true` would
     * go out on the main connection too, one at a time, behind the rest).
     */
    follow(handle, text = null) {
      const id = handle.idString;
      if (!FOLLOW_KINDS.has(handle.kind) || this.following.has(id)) return;
      // HV-108: a page subscribes to few (the node renews few for every app on it), and can't drop
      // one: past MAX_PAGE_SUBS, a repository viewed is read with gets instead
      if (this.pageSubs >= MAX_PAGE_SUBS) return;
      this.following.add(id);
      this.pageSubs++;
      handle.subscribe((u) => this.changed(id, u)).then(() => {
        this.followed.add(id);
        if (typeof text === "string" && !this.live.has(id)) this.live.set(id, text);
      }, () => { this.following.delete(id); this.pageSubs--; }); // the next read tries again
    }


    /**
     * HV-87, HV-107: subscribes to a snapshot this page stored, so the
     * network keeps it while the page is open (a put alone counts as use for
     * only 8 minutes). Only the newest default-branch snapshot of a push, and
     * at most MAX_PAGE_KEEPS per page load: the node renews few subscriptions
     * for every app on it together, and a page can't drop one (only closing
     * the page does). Pushes themselves aren't subscribed (a Move or
     * compaction would subscribe hundreds at once); what keeps a repository
     * online is the keeper (HV-107) and re-puts. As `follow`: the put went
     * out on its lane, the Subscribe follows on the main connection. Combs
     * never change: nothing goes into `live`.
     */
    keep(handle) {
      const id = handle.idString;
      if (this.following.has(id) || this.pageKeeps >= MAX_PAGE_KEEPS || this.pageSubs >= MAX_PAGE_SUBS) return;
      this.following.add(id);
      this.pageKeeps++;
      this.pageSubs++;
      handle.subscribe(() => {}).catch(() => { this.following.delete(id); this.pageKeeps--; this.pageSubs--; });
    }

    /**
     * HV-107: a push the node found only when asked again: put it once more
     * from this copy, so the next reader finds it at once (a put refreshes a
     * contract on every node on its way). Once per push per page load.
     */
    reputPush(id, state) {
      if (this.reput.has(id)) return;
      this.reput.add(id);
      this.client.contract("comb", H.fromHex(id)).put(state).catch((e) => console.warn(`Hive: couldn't put push ${id.slice(0, 8)}… again:`, e.message));
    }

    /**
     * HV-107: the repositories the keeper keeps online from this node:
     * [{ ownerKey, owner (base58), name, issues, slots }] (`issues`: the first
     * part of its list of issues too, HV-108; `slots`: the subscriptions it
     * takes, two, more for a moved buzz's list).
     */
    async keptRepositories() {
      if (!this.keptLoad) {
        this.keptLoad = this.keeper.sendText("kept").then(([text]) => {
          const lines = (text || "").split("\n").filter(Boolean).map((l) => l.split(" "));
          const lists = lines.filter(([k]) => k === "index").map(([, x]) => x);
          return lines.filter(([k, x]) => k === "hive" && x && x.length > 64).map(([, x]) => {
            const ownerKey = x.slice(0, 64);
            const n = lists.filter((b) => b.length === x.length + 8 && b.startsWith(x)).length;
            return { ownerKey, owner: this.b58(ownerKey), name: new TextDecoder().decode(H.fromHex(x.slice(64))), issues: n > 0, slots: 2 + Math.max(0, n - 1) };
          });
        });
        this.keptLoad.catch(() => { this.keptLoad = null; });
      }
      return this.keptLoad;
    }

    /** HV-107: how many repositories the keeper keeps online at most. */
    get maxKeptRepositories() { return MAX_KEPT_REPOS; }

    /** HV-107: whether the keeper has no room for another repository (keeper.zig max_kept, two each). */
    keptFull(kept) { return kept.reduce((n, k) => n + k.slots, 0) + 2 > 2 * MAX_KEPT_REPOS; }

    /**
     * HV-107: a maintainer's page puts the newest snapshot of a repository
     * this node keeps online again, at most once a day (the time kept in
     * localStorage; without storage, never), so it stays findable for others.
     * Only that snapshot: putting every push again is `git hive reseed`
     * (HV-89), which the user runs.
     */
    async reputKeptSnapshot(hive, snapId) {
      if (!hive.isKeeper || hive.olderVersion || this.mode !== "live") return;
      const files = this.snapFiles.get(snapId);
      if (!files || !files.state) return; // made by this page: put just now
      const key = `hiveReput:${snapId}`;
      let last;
      try { last = Number(localStorage.getItem(key)) || 0; } catch { return; }
      if (Date.now() - last < REPUT_EVERY_MS) return;
      const kept = await this.keptRepositories();
      if (!kept.some((k) => k.ownerKey === hive.ownerKey && k.name === hive.name)) return;
      try { localStorage.setItem(key, String(Date.now())); } catch { return; }
      await this.client.contract("comb", H.fromHex(snapId)).put(files.state);
    }

    /** HV-70: a followed contract changed (or was read again after a reconnect). */
    changed(id, u) {
      const dec = new TextDecoder();
      // HV-90: a zero-length state isn't a copy to keep (as the client's emptyIsMissing reads it): the next read asks
      if (u && u.state && u.state.length) this.live.set(id, typeof u.state === "string" ? u.state : dec.decode(u.state)); else this.live.delete(id);
      const summary = this.summaryIds.get(id);
      if (summary) this.summaryCache.delete(summary);
      const k = this.hiveOf.get(id);
      if (!k) return;
      const hive = this.hives.get(k) || this.lastHive.get(k);
      this.hives.delete(k); // the next view builds it again, from the page's copies
      // a repository the user saved or keeps: the view shows the change at once (as before HV-70)
      if (hive && (hive.tended || hive.isKeeper)) this.onChange(hive);
    }

    /**
     * HV-69: a contract the network says it doesn't have, whose empty state
     * anyone may put (a repository's buzz or honey, a meadow): put it once,
     * so it exists from now on and nobody's page waits on the network for it
     * again. Resolves like `optional`: the state once it's put (read back:
     * a miss remembered from earlier may be out of date), or null if the put
     * failed (the first post or vote puts it then).
     */
    fillIn(handle, empty, follow = false, late = false) {
      const k = handle.idString;
      if (!this.filling.has(k)) {
        this.filling.set(k, (async () => {
          try {
            await handle.put(empty); // merges with whatever is there: putting the empty state changes nothing
            this.present(handle);
            // what the node has now (another page may have put it first, with records): it has it here
            const text = await handle.getText({ timeoutMs: OPTIONAL_MS }).catch(() => null);
            if (follow) this.follow(handle, text);
            return { text: text !== null ? text : empty, late: false };
          } catch (e) {
            console.warn(`Hive: couldn't put an empty ${handle.kind || "contract"}:`, e.message);
            this.filling.delete(k); // another view may try again
            return { text: null, late }; // still unknown after no answer: the view says it didn't arrive
          }
        })());
      }
      return this.filling.get(k);
    }

    /** A contract this page just put: look it up again from now on (HV-66), and not from the page's copy (HV-67). */
    present(handle) { this.forgetAbsent(handle.idString); this.live.delete(handle.idString); }

    /**
     * HV-69: the misses remembered in the keeper's "absent" list
     * (`<contract id>.<until, Unix seconds>.<n: not there | t: no answer>`),
     * so a reload doesn't wait on the network for them again. Expired ones
     * are taken out.
     */
    async loadAbsent() {
      let text = "";
      try { [text] = await this.keeper.sendText("list absent"); } catch { return; }
      const stale = [];
      for (const item of text.split("\n").filter(Boolean)) {
        const m = /^([1-9A-HJ-NP-Za-km-z]{32,44})\.(\d+)\.([nt])$/.exec(item);
        const until = m ? Number(m[2]) * 1000 : 0;
        if (m && until > Date.now() && !this.absent.has(m[1])) this.absent.set(m[1], { until, late: m[3] === "t", item });
        else stale.push(item);
      }
      for (const item of stale) this.keepAbsent(item, null);
    }

    noteAbsent(k, late) {
      const old = this.absent.get(k);
      const until = Date.now() + (late ? LATE_MS : ABSENT_MS);
      const kept = [...this.absent.values()].filter((x) => x.item).length;
      const item = old || kept < MAX_ABSENT ? `${k}.${Math.ceil(until / 1000)}.${late ? "t" : "n"}` : null;
      this.absent.set(k, { until, late, item });
      this.keepAbsent(old && old.item, item);
    }

    forgetAbsent(k) {
      const old = this.absent.get(k);
      if (!old) return;
      this.absent.delete(k);
      if (old.item) this.keepAbsent(old.item, null);
    }

    /** Changes the keeper's "absent" list in the background, one message at a time; a failure only costs a lookup later. */
    keepAbsent(remove, add) {
      if (!this.keeper || (!remove && !add)) return;
      this.absentChain = this.absentChain.then(async () => {
        if (remove) await this.keeper.sendText(`remove absent ${remove}`);
        if (add) await this.keeper.sendText(`add absent ${add}`);
      }).catch(() => {});
    }

    /**
     * HV-69: your own profile, as found: none (the network says not there)
     * is kept in prefs as `profile=none-<key's first 8 hex>-<Unix seconds>`, so the next starts
     * within a day don't look it up; one found takes that away.
     */
    noteOwnProfile(p) {
      const had = this.ownProfileNoneAt;
      if (p) { if (had !== null) { this.ownProfileNoneAt = null; this.setPref("profile", null).catch(() => {}); } return; }
      // HV-70: no answer counts too (on a network node a profile nobody put is often not answered),
      // kept as `late-…` and skipped for an hour instead of a day: it may exist after all
      const seen = this.absent.get(this.profileHandle(this.me.key).idString);
      const skipFor = this.ownProfileLate ? OWN_PROFILE_LATE_MS : OWN_PROFILE_MS;
      if (seen && (had === null || Date.now() - had >= skipFor)) {
        this.ownProfileNoneAt = Date.now();
        this.ownProfileLate = seen.late;
        this.setPref("profile", `${seen.late ? "late" : "none"}-${this.me.key.slice(0, 8)}-${Math.floor(this.ownProfileNoneAt / 1000)}`).catch(() => {});
      }
    }

    /**
     * HV-67: a contract's text from the page's followed copy, or the node.
     * `fresh` always asks the node (after a write, the copy may not have
     * the change yet).
     */
    async liveText(handle, { fresh = false, follow = false } = {}) {
      const k = handle.idString;
      if (!fresh && this.live.has(k)) { timing.cached(handle.kind, "GET"); return this.live.get(k); }
      const text = await this.fetchText(handle);
      if (text !== null && this.followed.has(k)) this.live.set(k, text);
      if (text !== null && follow) this.follow(handle, text);
      return text;
    }

    profileOf(key) { return this.profiles.get(key) || null; }

    // ---- profiles (HV-10, src/contracts/profile.zig) ----

    profileHandle(key) { return this.client.contract("profile", H.fromHex(key)); }

    /** A key's profile (cached for the session), or null. A profile that can't be read counts as none, and is asked again next time. */
    loadProfile(key) {
      if (this.profiles.has(key)) return Promise.resolve(this.profiles.get(key));
      if (!this.profileLoads.has(key)) {
        this.profileLoads.set(key, (async () => {
          try {
            const rec = P.parseState((await this.optional(this.profileHandle(key))).text);
            const p = rec ? { version: rec.version, ...P.decode(rec.about) } : null;
            this.profiles.set(key, p);
            return p;
          } catch {
            return null;
          } finally {
            this.profileLoads.delete(key);
          }
        })());
      }
      return this.profileLoads.get(key);
    }

    /**
     * Fetches the profiles of `keys`, waiting at most `waitMs`: a page isn't
     * held up by a slow network. Profiles that come later are used from then on.
     */
    async loadProfiles(keys, waitMs = 1500) {
      const all = Promise.all([...new Set(keys)].filter((k) => H.isHex(k, 64)).map((k) => this.loadProfile(k)));
      let timer;
      await Promise.race([all, new Promise((r) => { timer = setTimeout(r, waitMs); })]);
      clearTimeout(timer);
    }

    /** Signs and stores the user's profile (a new version); returns it. */
    async saveProfile(fields) {
      const handle = this.profileHandle(this.me.key);
      const now = P.parseState((await this.optional(handle, { fresh: true })).text); // the version after the newest
      // HV-140: this key's record holds an account moved to a Viso persona (this key is the persona's
      // app key): writing a profile over it would lose the copy that signing in with Viso finds
      if (now && P.decode(now.about).held) throw new Error("This key's profile is your Viso persona's record of the account you moved to it, and isn't written over. Bring that account to this node first (Home).");
      // HV-129: an account held with Viso keeps its certificate in every version: the one the
      // profile has, if it is this persona's (signed where the account was made), else this node's
      // (step 4: a switched account's copy is in the profile's, not in the keeper's)
      const cert = this.profileCert(now);
      if (cert && V.switched(cert, this.me.key) && !cert.copy) throw new Error("Your profile didn't come from the network, and saving it now would leave out the copy of your key that signing in with Viso finds. Try again in a moment.");
      // HV-130: the runners you list stay in every version, unless this save says otherwise
      const runners = fields.runners !== undefined ? fields.runners : (now ? P.decode(now.about).runners || [] : []);
      // HV-165: and the emails you commit with (hashes)
      const emails = fields.emails !== undefined ? fields.emails : (now ? P.decode(now.about).emails || [] : []);
      const about = P.encode(cert ? { ...fields, runners, emails, viso: cert } : { ...fields, runners, emails });
      const body = P.formatBody({ version: (now ? now.version : 0) + 1, about });
      const [line] = await this.askKeeper(this.keeper, `sign\nprofile\n${this.me.key}\n${body}`);
      await handle.put(`${P.emptyState}${line}\n`); // merges if the profile exists: the higher version wins
      this.present(handle);
      this.profiles.delete(this.me.key);
      if (this.ownProfileNoneAt !== null) { this.ownProfileNoneAt = null; await this.setPref("profile", null).catch(() => {}); } // HV-69
      const p = await this.loadProfile(this.me.key);
      if (!p || P.parseState(await handle.getText()).line !== line) throw new Error("The profile wasn't kept.");
      this.me.name = this.personName(this.me.key);
      this.hives.clear(); // names in cached hives
      return p;
    }

    // ---- HV-130 step 4: your CI runners (a runner is yours when its card names you and your profile lists it) ----

    /** A runner's key as hive-runner prints it (base58) or 64 hex -> hex; throws a message for people. */
    runnerKeyOf(text) {
      const t = String(text || "").trim();
      let key = null;
      try { key = H.isHex(t.toLowerCase(), 64) ? t.toLowerCase() : this.keyOf(t); } catch { key = null; }
      if (!key) throw new Error("That isn't a runner's key: run hive-runner key on the runner's machine and paste what it prints.");
      if (key === this.me.key) throw new Error("That's your Hive key, not a runner's.");
      return key;
    }

    /** A key's profile as the network has it now (not the session's copy), as loadProfile gives it, or null. */
    async freshProfile(key) {
      const rec = P.parseState((await this.optional(this.profileHandle(key), { fresh: true })).text);
      return rec ? { version: rec.version, ...P.decode(rec.about) } : null;
    }

    /**
     * The runners your profile lists, each with its card and whether the link
     * holds both ways: [{ key, id, card (or null), link: HiveProfile.runnerLink's word }].
     * From the profiles this page read (one get per runner the first time, none
     * after: Home shows again without asking the network); `fresh` reads them
     * all again, for a card hive-runner wrote since.
     */
    async myRunners({ fresh = false } = {}) {
      const read = async (key) => {
        if (!fresh) return this.loadProfile(key);
        this.forgetAbsent(this.profileHandle(key).idString); // a card written since a read found none
        const p = await this.freshProfile(key);
        this.profiles.set(key, p);
        return p;
      };
      const mine = await read(this.me.key);
      const keys = (mine && mine.runners) || [];
      return Promise.all(keys.map(async (key) => {
        let p = null;
        try { p = await read(key); } catch { p = null; }
        return { key, id: this.b58(key), card: p && p.runner ? p.runner : null, link: P.runnerLink(key, p, this.me.key, mine) };
      }));
    }

    /** Lists a runner in your profile (a new version, signed by your key). */
    async addRunner(text) {
      const key = this.runnerKeyOf(text);
      const now = await this.freshProfile(this.me.key);
      const runners = (now && now.runners) || [];
      if (runners.includes(key)) throw new Error("That runner is listed already.");
      if (runners.length >= P.MAX_RUNNERS) throw new Error(`Your profile lists at most ${P.MAX_RUNNERS} runners: remove one first.`);
      await this.saveProfile({ ...this.fieldsOf(now), runners: [...runners, key] });
    }

    /** Takes a runner out of your profile. Its card may still name you: that alone links nothing. */
    async removeRunner(key) {
      const now = await this.freshProfile(this.me.key);
      await this.saveProfile({ ...this.fieldsOf(now), runners: ((now && now.runners) || []).filter((k) => k !== key) });
    }

    // ---- HV-165: the emails you commit with (your profile holds their hashes) ----

    /**
     * The emails your profile lists: [{ hash, email }], `email` the address
     * when this node's keeper remembers it (prefs `email-<hash>`, written when
     * it was added here), else "". Null when your profile didn't come.
     */
    async myEmails({ fresh = false } = {}) {
      let now;
      try { now = fresh ? await this.freshProfile(this.me.key) : (this.profileOf(this.me.key) || await this.loadProfile(this.me.key)); } catch { return null; }
      const prefs = await this.prefs();
      return ((now && now.emails) || []).map((hash) => ({ hash, email: prefs[`email-${hash}`] || "" }));
    }

    /** Lists an email you commit with in your profile (its hash; the address stays on this node). */
    async addEmail(text) {
      const email = P.normEmail(text);
      if (!email) throw new Error("Type the email you commit with (git config user.email).");
      if (email.length > P.MAX_EMAIL || /\s/.test(email)) throw new Error("That isn't an email git would keep.");
      const hash = P.emailKey(email);
      const now = await this.freshProfile(this.me.key);
      const emails = (now && now.emails) || [];
      if (emails.includes(hash)) throw new Error("That email is listed already.");
      if (emails.length >= P.MAX_EMAILS) throw new Error(`Your profile lists at most ${P.MAX_EMAILS} emails: remove one first.`);
      await this.saveProfile({ ...this.fieldsOf(now), emails: [...emails, hash] });
      await this.setPref(`email-${hash}`, email).catch(() => {});
    }

    /** Takes an email out of your profile (and this node's note of its address). */
    async removeEmail(hash) {
      const now = await this.freshProfile(this.me.key);
      await this.saveProfile({ ...this.fieldsOf(now), emails: ((now && now.emails) || []).filter((k) => k !== hash) });
      await this.setPref(`email-${hash}`, null).catch(() => {});
    }

    /**
     * The keys tied to a repository (HV-165): its owner, its maintainers and
     * the keys that moved its branches or signed its pushes, owner first.
     */
    tiedKeys(hive) {
      if (!hive) return [];
      const out = [hive.ownerKey, ...(hive.keepers || []).map((k) => k.key), ...(hive.branches || []).map((b) => b.signerKey), ...(hive.combs || []).map((c) => c.signer)];
      return [...new Set(out.filter((k) => H.isHex(k, 64)))];
    }

    /** tiedKeys from a hive's records alone (HV-171: a fork's original, read but not opened). */
    tiedOfRecords(ownerKey, records) {
      const out = [ownerKey, ...H.keepers(records, ownerKey), ...H.effectiveRefs(records).map((r) => r.signer), ...records.filter((r) => r.kind === "comb").map((r) => r.signer)];
      return [...new Set(out.filter((k) => H.isHex(k, 64)))];
    }

    /**
     * HV-171: the repository `hive` names as the one it was forked from (its
     * about's `swarm_of`), or null: none, malformed, or itself. It is the
     * fork owner's own word, so claimOf never lets it raise the fork owner.
     */
    originOf(hive) {
      const s = hive && hive.swarmOf;
      if (!s || !H.isHex(s.owner, 64) || !s.name || (s.owner === hive.ownerKey && s.name === hive.name)) return null;
      return { owner: s.owner, name: s.name };
    }

    /**
     * HV-171: the keys tied to `hive`'s original repository, as far as the
     * page has read it: [] until loadOrigin has, or when there's none. No read.
     */
    originTied(hive) {
      const o = this.originOf(hive);
      return o ? (this.originTies.get(`${o.owner}/${o.name}`) || []) : [];
    }

    /**
     * HV-171: reads `hive`'s original repository once per session (its hive
     * state only: the page's copy when it has one, else one get; never its
     * pushes) and its tied keys' profiles, so a commit's email in a fork is
     * matched against the original's people first. Resolves to their keys.
     */
    loadOrigin(hive) {
      const o = this.originOf(hive);
      if (!o) return Promise.resolve([]);
      const k = `${o.owner}/${o.name}`;
      if (this.originTies.has(k)) return Promise.resolve(this.originTies.get(k));
      if (!this.originLoads.has(k)) {
        const p = (async () => {
          let keys = [];
          try {
            const known = this.hives.get(k);
            if (known) keys = this.tiedKeys(known);
            else {
              const text = (await this.optional(this.handle(o.owner, o.name))).text;
              keys = text ? this.tiedOfRecords(o.owner, H.parseState(text)) : [];
            }
          } catch { keys = []; }
          this.originTies.set(k, keys);
          await this.loadProfiles(keys);
          return keys;
        })();
        this.originLoads.set(k, p);
        p.finally(() => this.originLoads.delete(k)).catch(() => {});
      }
      return this.originLoads.get(k);
    }

    /**
     * HV-166: a commit's or tag's SSH signature (`obj.sig`, from the store),
     * checked once per object with the browser's WebCrypto and kept: { state:
     * "good", key } (the signing key, hex), { state: "bad" }, { state:
     * "unknown" } (this browser can't check one) or, while checking, { state:
     * "pending" }; null when it isn't signed. A check that ends draws the
     * repository's view again.
     */
    sigCheck(obj, hive = null) {
      if (!obj || !obj.sig || !obj.id) return null;
      const kept = this.sigChecks.get(obj.id);
      if (kept) return kept;
      const pending = { state: "pending" };
      this.sigChecks.set(obj.id, pending);
      G.verifySsh(this.subtle(), obj.sig.armored, obj.sig.payload).then((key) => {
        this.sigChecks.set(obj.id, key ? { state: "good", key } : key === false ? { state: "bad" } : { state: "unknown" });
      }, () => this.sigChecks.set(obj.id, { state: "unknown" })).then(() => { if (hive) this.onChange(hive); });
      return pending;
    }

    /**
     * HV-166: what a commit's or tag's signature says in `hive`: { kind:
     * "verified", key } when a key tied to it (as claimOf counts them: the
     * original repository's, `hive`'s, `also`'s, and `extra`, a pull
     * request's author) made a good one, with fork: true when only `also`
     * ties it (HV-177: the source fork's owner lists its keepers, so the page
     * says "of the fork", not the same as this repository's own); { kind:
     * "untied", key } when another key did; { kind: "bad" } when it doesn't
     * match; null when it's unsigned, still being checked, or can't be
     * checked here. Verified beats every claim of the author's email
     * (claimOf), so the page shows it instead.
     */
    signedBy(hive, obj, extra = [], also = []) {
      const c = this.sigCheck(obj, hive);
      if (!c || c.state === "pending" || c.state === "unknown") return null;
      if (c.state === "bad") return { kind: "bad" };
      const tied = new Set([...this.originTied(hive), ...this.tiedKeys(hive), ...extra]);
      if (tied.has(c.key)) return { kind: "verified", key: c.key };
      if (also.some((x) => this.tiedKeys(x).includes(c.key))) return { kind: "verified", key: c.key, fork: true };
      return { kind: "untied", key: c.key };
    }

    /**
     * Who claims a commit person's email ({ name, email }) in `hive`
     * (HV-165, ranked by HV-171), or null: the email empty, or nobody.
     * { keys, rank }: the claimants of the best rank that has any, owner of
     * the repository first. Ranks, best first:
     *   0. a Verified signature (HV-166: signedBy), which the page shows instead of any claim;
     *   1. keys tied to the repository `hive` was forked from (originTied),
     *      except `hive`'s own owner: it names the original, so that can't
     *      raise its own claim;
     *   2. keys tied to `hive`, or to `also` (a pull request's source fork);
     *   3. `extra` (a pull request's author), only when no one above claims it.
     * Several keys of one rank: all of them, and the page says "claimed by
     * n people". Only profiles the page has read count; no read is made here.
     */
    claimOf(hive, person, extra = [], also = []) {
      const hash = person && person.email ? this.emailHashOf(person.email) : "";
      if (!hash) return null;
      const claims = (k) => { const p = this.profileOf(k); return !!(p && p.emails && p.emails.includes(hash)); };
      const own = hive ? hive.ownerKey : null;
      const tiers = [
        this.originTied(hive).filter((k) => k !== own),
        [...this.tiedKeys(hive), ...also.flatMap((x) => this.tiedKeys(x))],
        extra,
      ];
      const seen = new Set();
      for (let i = 0; i < tiers.length; i++) {
        const keys = [];
        for (const k of tiers[i]) {
          if (!H.isHex(k, 64) || seen.has(k)) continue;
          seen.add(k);
          if (claims(k)) keys.push(k);
        }
        if (keys.length) return { keys, rank: i + 1 };
      }
      return null;
    }

    /** P.emailKey, kept per address (a history repeats the same few). */
    emailHashOf(email) {
      this.emailHashes ??= new Map();
      let h = this.emailHashes.get(email);
      if (h === undefined) {
        if (this.emailHashes.size > 2000) this.emailHashes.clear();
        h = P.emailKey(email);
        this.emailHashes.set(email, h);
      }
      return h;
    }

    /** A decoded profile's form fields, as a save writes them back. */
    fieldsOf(p) { return p ? { name: p.name, bio: p.bio, hue: p.hue, avatar: p.avatar || "" } : {}; }

    /** People's names in a hive, from the profiles read so far. */
    nameHive(hive) {
      hive.ownerName = this.personName(hive.ownerKey);
      for (const k of hive.keepers) k.name = this.personName(k.key);
      for (const b of hive.refs) b.signerName = this.personName(b.signerKey);
      return hive;
    }

    // keeper lists

    /**
     * The page's settings, kept in the keeper's "prefs" list as `name=value`
     * items (the sandboxed page has no storage of its own): { theme: "dark" }.
     * Unreadable: none.
     */
    async prefs() {
      try {
        const [text] = await this.keeper.sendText("list prefs");
        const out = {};
        for (const item of text.split("\n")) {
          const m = /^([a-z][a-z0-9-]*)=(\S+)$/.exec(item);
          if (m) out[m[1]] = m[2];
        }
        return out;
      } catch { return {}; }
    }

    /** Sets (or, with null, forgets) one setting in the keeper's "prefs" list. */
    async setPref(name, value) {
      const [text] = await this.keeper.sendText("list prefs");
      for (const item of text.split("\n")) if (item.startsWith(`${name}=`) && item !== `${name}=${value}`) await this.keeper.sendText(`remove prefs ${item}`);
      if (value) await this.keeper.sendText(`add prefs ${name}=${value}`);
    }

    async list(name) {
      const [text] = await this.keeper.sendText(`list ${name}`);
      return text.split("\n").filter(Boolean).map((hex) => H.parseParams(H.fromHex(hex))).filter(Boolean);
    }

    async setListed(list, hive, on) {
      const hex = H.toHex(H.params(hive.ownerKey, hive.name));
      await this.keeper.sendText(`${on ? "add" : "remove"} ${list} ${hex}`);
      const set = this.watchSets && this.watchSets[list]; // HV-93: the inbox's copy of the list
      if (set) { if (on) set.add(hex); else set.delete(hex); }
    }

    // ---- the inbox (HV-93, web/inbox.js): watched repositories, unread threads, mentions ----

    /**
     * The keeper's lists the inbox reads, once per page (setListed keeps
     * them current): your repositories ("hives") and saved ones ("tended",
     * yours included) are watched unless in "unwatched"; others you watch
     * are in "watched". Each a Set of hive params in hex.
     */
    watchLists() {
      if (this.watchSets) return Promise.resolve(this.watchSets);
      if (!this.watchLoad) {
        this.watchLoad = (async () => {
          const read = async (name) => new Set((await this.keeper.sendText(`list ${name}`))[0].split("\n").filter(Boolean));
          const [hives, tended, watched, unwatched] = await Promise.all(["hives", "tended", "watched", "unwatched"].map(read));
          this.watchSets = { hives, tended, watched, unwatched };
          return this.watchSets;
        })();
        this.watchLoad.catch(() => {}).finally(() => { this.watchLoad = null; });
      }
      return this.watchLoad;
    }

    /** Whether you watch the repository, from the lists read (null before they are). */
    isWatched(ownerKey, name) {
      const w = this.watchSets;
      if (!w) return null;
      const hex = H.toHex(H.params(ownerKey, name));
      return w.watched.has(hex) || ((w.hives.has(hex) || w.tended.has(hex)) && !w.unwatched.has(hex));
    }

    /** The watched repositories: yours, then saved ones, then the others watched. [{ ownerKey, name }] */
    async watchedHives() {
      const w = await this.watchLists();
      const out = [], seen = new Set();
      for (const hex of [...w.hives, ...w.tended, ...w.watched]) {
        if (seen.has(hex)) continue;
        seen.add(hex);
        const p = H.parseParams(H.fromHex(hex));
        if (p && this.isWatched(p.owner, p.name)) out.push({ ownerKey: p.owner, name: p.name });
      }
      return out;
    }

    /**
     * Watch or stop watching. Your repositories and saved ones are watched
     * by default ("unwatched" stops that); a repository you start watching
     * starts from now: its earlier threads don't flood the inbox.
     */
    async setWatched(hive, on) {
      const w = await this.watchLists();
      const hex = H.toHex(H.params(hive.ownerKey, hive.name));
      const byDefault = w.hives.has(hex) || w.tended.has(hex);
      if (on) {
        if (w.unwatched.has(hex)) await this.setListed("unwatched", hive, false);
        if (!byDefault && !w.watched.has(hex)) await this.setListed("watched", hive, true);
        this.queueMark("h", this.hiveTag(hive.ownerKey, hive.name), Math.floor(Date.now() / 1000));
        await this.flushMarks();
      } else {
        if (w.watched.has(hex)) await this.setListed("watched", hive, false);
        if (byDefault && !w.unwatched.has(hex)) await this.setListed("unwatched", hive, true);
        if (this.inboxState) this.inboxState.items = this.inboxState.items.filter((x) => !(x.ownerKey === hive.ownerKey && x.name === hive.name));
      }
      hive.watched = on;
    }

    /** A repository's mark tag: the first 16 hex of BLAKE3 of its params. */
    hiveTag(ownerKey, name) { return H.toHex(FreenetClient.util.blake3(H.params(ownerKey, name))).slice(0, 16); }

    /** The keeper's `seen` list as marks (HiveInbox.parseMarks), read once per page. */
    async seenMarks() {
      if (!this.seen) {
        const [text] = await this.keeper.sendText("list seen");
        const lines = text.split("\n").filter(Boolean);
        this.seen = { lines: new Set(lines), marks: HiveInbox.parseMarks(lines), pruned: false };
      }
      return this.seen.marks;
    }

    /** A mark to write: kept here at once, written to the keeper with the others a moment later (flushMarks). */
    queueMark(kind, tag, time) {
      this.markQueue ??= new Map();
      const k = `${kind}-${tag}`;
      if ((this.markQueue.get(k) || 0) < time) this.markQueue.set(k, time);
      if (this.seen) {
        const map = kind === "h" ? this.seen.marks.hives : this.seen.marks.threads;
        const old = map.get(tag);
        if (!old || old.time < time) map.set(tag, { time, item: old ? old.item : null, pending: true });
      }
      clearTimeout(this.markTimer);
      this.markTimer = setTimeout(() => this.flushMarks().catch((e) => console.warn("Hive: couldn't keep what you read:", e.message)), 1500);
    }

    /**
     * Writes the queued marks to the keeper's `seen` list: one add and one
     * remove (the mark it replaces) each; no signatures, nothing on the
     * network. Marks past the window or MAX_SEEN go too (HiveInbox.pruneMarks).
     */
    async flushMarks() {
      clearTimeout(this.markTimer);
      const queue = this.markQueue || new Map();
      this.markQueue = new Map();
      await this.seenMarks();
      const s = this.seen;
      const write = async (cmd, item) => { await this.keeper.sendText(`${cmd} seen ${item}`); if (cmd === "add") s.lines.add(item); else s.lines.delete(item); };
      const now = Math.floor(Date.now() / 1000);
      for (const [k, time] of queue) {
        const kind = k[0], tag = k.slice(2);
        const item = HiveInbox.markItem(kind, tag, time);
        if (s.lines.has(item)) continue;
        const olds = [...s.lines].filter((x) => x.startsWith(`${kind}-${tag}-`));
        if (olds.some((x) => Number(x.slice(k.length + 1)) >= time)) continue;
        await write("add", item);
        for (const x of olds) await write("remove", x);
        (kind === "h" ? s.marks.hives : s.marks.threads).set(tag, { time, item });
      }
      if (!s.pruned || s.lines.size > HiveInbox.MAX_SEEN) {
        s.pruned = true;
        for (const x of HiveInbox.pruneMarks([...s.lines], now)) await write("remove", x);
        const fresh = HiveInbox.parseMarks([...s.lines]);
        for (const [kind, map] of [["hives", s.marks.hives], ["threads", s.marks.threads]]) {
          for (const [tag, m] of map) if (!m.pending && !fresh[kind].has(tag)) map.delete(tag);
        }
      }
    }

    /** The inbox as last read: { items, at (ms), watched, more, problems }, or null before the first read. */
    inbox() { return this.inboxState || null; }

    /**
     * Reads the inbox again, if it may: "load" (Home showing) reads only the
     * first time; "visible" (the tab came back) and "refresh" (the button)
     * at most once per CHECK_GAP_MS. No subscriptions; two repositories at a
     * time. Returns { state, read } (read: whether it read the network).
     */
    async refreshInbox({ reason = "load" } = {}) {
      if (this.inboxReading) return { state: await this.inboxReading, read: true };
      const st = this.inboxState;
      if (st && (reason === "load" || Date.now() - st.at < HiveInbox.CHECK_GAP_MS)) return { state: st, read: false };
      this.inboxReading = this.readInbox();
      try { return { state: await this.inboxReading, read: true }; } finally { this.inboxReading = null; }
    }

    /** When the inbox may be read again (ms), or 0. */
    inboxNextAt() { return this.inboxState ? this.inboxState.at + HiveInbox.CHECK_GAP_MS : 0; }

    async readInbox() {
      const I = HiveInbox, me = this.me.key, now = Math.floor(Date.now() / 1000);
      const [watched, marks] = await Promise.all([this.watchedHives(), this.seenMarks()]);
      const list = watched.slice(0, I.MAX_WATCHED);
      const repos = [], problems = [];
      await pool(list, 2, async (w) => {
        try {
          const r = await this.inboxRepo(w);
          if (r) repos.push(r);
        } catch (e) { problems.push(`${w.name}: ${e.message}`); }
      });
      for (const r of repos) r.threads = I.threadsOf(r);
      // threads past the old buzz: only the ones the list can't speak for (HiveInbox.threadsToRead)
      const picks = I.threadsToRead(repos, { me, marks, now });
      await pool(picks, 2, async ({ repo, id }) => {
        try { repo.posts.push(...await this.inboxThread(repo.bp, id)); } catch { /* the list's open stands for it */ }
      });
      const items = [];
      const myName = this.myName();
      for (const r of repos) {
        r.threads = I.threadsOf(r);
        for (const x of I.itemsOf(r, { me, myId: this.me.id, myName, marks, now })) items.push({ ...x, ownerKey: r.ownerKey, owner: this.b58(r.ownerKey), name: r.name });
      }
      items.sort(I.byNewest);
      // HV-192: the decisions waiting in the repositories you keep; each stays followed, so read again
      const decisions = [];
      for (const r of repos) {
        if (!r.keepers.includes(me)) continue;
        for (const d of I.decisionsOf(r)) {
          decisions.push({ ...d, ownerKey: r.ownerKey, owner: this.b58(r.ownerKey), name: r.name });
          const at = I.keepFollowing(marks, r.tag, d.id, now);
          if (at !== null) this.queueMark("t", I.threadTag(d.id), at);
        }
      }
      decisions.sort(I.byImpact);
      await this.loadProfiles([...new Set([...items.slice(0, 20).map((x) => x.by), ...decisions.slice(0, 20).map((x) => x.proposedBy)].filter(Boolean))]).catch(() => {});
      this.inboxState = { items, decisions, at: Date.now(), watched: list.length, more: watched.length - list.length, problems };
      return this.inboxState;
    }

    /** A watched repository's lists: its buzz and its list of issues' parts, read with gets (never followed, never put). Null if it isn't there. */
    async inboxRepo({ ownerKey, name }) {
      const settings = await this.buzzSettingsOf(ownerKey, name);
      if (settings === undefined) return null;
      const bp = this.buzzParams({ ownerKey, name, buzzSettings: settings });
      const buzz = (await this.optional(this.client.contract("buzz", bp))).text;
      const buzzRecords = buzz ? B.parseState(buzz) : [];
      const indexParts = [];
      for (let part = 0; part <= 0xffff; part++) {
        const got = (await this.optional(this.indexPartHandle(bp, part))).text; // HV-160: both instances
        if (got === null) break;
        const records = T.parseIndexState(got);
        indexParts.push({ part, records });
        if (!T.indexFull(records)) break;
      }
      const posts = buzzRecords.filter((r) => r.kind === "post");
      // HV-144: who may import (the owner and the newest mods record's mods): their imported posts' @names aren't mentions
      const mods = this.newestMods({ ownerKey, buzzRecords, indexParts });
      // HV-192: its maintainers: the page's copy's when it has one, else the mods record (the page keeps them the same, syncMods)
      const known = this.hives.get(`${ownerKey}/${name}`);
      const keepers = known && known.keepers ? [ownerKey, ...known.keepers.map((k) => k.key)] : [ownerKey, ...mods.mods];
      return {
        ownerKey, name, tag: this.hiveTag(ownerKey, name), bp, indexParts, posts, importers: new Set([ownerKey, ...mods.mods]), keepers,
        oldIds: new Set(posts.filter((p) => !p.thread).map((p) => p.id)), buzzFull: buzz ? T.buzzFull(buzzRecords, buzz) : false,
      };
    }

    /**
     * A repository's buzz settings (its issues' difficulty and series): from the page's copy or
     * Home's summary when there is one (read moments ago), else the hive itself; undefined when
     * the repository isn't there.
     */
    async buzzSettingsOf(ownerKey, name) {
      const known = this.hives.get(`${ownerKey}/${name}`), summed = this.summaryCache.get(`${ownerKey}/${name}`);
      if (known) return known.buzzSettings || null;
      if (summed && summed.summary.buzzSettings !== undefined) return summed.summary.buzzSettings;
      const { text } = await this.hiveTextOf(ownerKey, name); // HV-186: an unmoved repository's too
      if (text === null) return undefined;
      const metaRec = H.meta(H.parseState(text));
      return H.decodeAbout(metaRec ? metaRec.about : "").buzz || null;
    }

    /** A thread's posts past the old buzz, every part (gets). */
    async inboxThread(bp, id) {
      const out = [];
      for (let part = 0; part < 256; part++) {
        const got = (await this.optional(this.client.contract(T.THREAD_TYPE, T.threadParams(bp, id, part)))).text;
        if (got === null) break;
        const records = T.parseThreadState(got);
        out.push(...records.filter((r) => r.kind === "post"));
        if (!T.threadFull(records, got)) break;
      }
      return out;
    }

    /** Marks a thread read (the inbox's ✓, or its view): written with the next marks. */
    markRead(ownerKey, name, id) {
      const st = this.inboxState;
      const item = st && st.items.find((x) => x.ownerKey === ownerKey && x.name === name && x.id === id);
      if (st) st.items = st.items.filter((x) => x !== item);
      const now = Math.floor(Date.now() / 1000);
      this.queueMark("t", HiveInbox.threadTag(id), Math.max(now, item ? Math.min(item.time, now + 600) : 0));
    }

    /** A thread's view: read, if the inbox had it unread (no write otherwise). */
    markThreadRead(hive, id) {
      const st = this.inboxState;
      if (st && st.items.some((x) => x.ownerKey === hive.ownerKey && x.name === hive.name && x.id === id)) this.markRead(hive.ownerKey, hive.name, id);
    }

    /** Everything in the inbox read: one mark per repository, written now. */
    async markAllRead() {
      const st = this.inboxState;
      if (!st) return;
      const now = Math.floor(Date.now() / 1000);
      const newest = new Map();
      for (const x of st.items) {
        const k = this.hiveTag(x.ownerKey, x.name);
        newest.set(k, Math.max(newest.get(k) || now, Math.min(x.time, now + 600)));
      }
      for (const [tag, time] of newest) this.queueMark("h", tag, time);
      st.items = [];
      await this.flushMarks();
    }

    /** After you post in a thread of a watched repository: you follow it (a thread mark), so its replies reach the inbox. */
    followThread(hive, id) {
      if (!id || !this.isWatched(hive.ownerKey, hive.name)) return;
      this.queueMark("t", HiveInbox.threadTag(id), Math.floor(Date.now() / 1000) + 1);
    }

    /**
     * Signs a hive record with the keeper. A ref that moves a branch goes with
     * `proof` (HV-13, `branchProof`): the commits linking the branch's current
     * tip to the new one, which the keeper hashes and checks against the hive
     * as the node holds it, asking the user when they don't link up. A node in
     * local mode never hands the keeper the hive, so the keeper doesn't answer:
     * the page then asks it to ask instead (`sign-unchecked`), and answers that
     * question itself when its own check passed (a local node's questions go
     * to the page anyway). A compaction (a comb with covers, HV-44) is read
     * the same way, and the keeper always asks about it: the page leaves that
     * question to the user (the Compact button has no question of its own).
     */
    async sign(params, body, proof = null, { keep = true } = {}) {
      this.mustHaveKey();
      const head = `hive\n${H.toHex(params)}\n${H.formatBody(body)}`;
      // HV-106, HV-107: from the second push the keeper keeps the hive online, which must be on this
      // node by then (it would fetch one that isn't, holding the signature back); "nokeep" asks it
      // neither to count the push nor to keep anything
      const sign = keep ? "sign" : "sign nokeep", unchecked = keep ? "sign-unchecked" : "sign-unchecked nokeep";
      if (body.kind === "comb" && body.covers && body.covers.length) {
        const [line] = await this.askKeeper(this.keeper, `${sign}\n${head}`);
        if (line) return line;
        const [asked] = await this.askKeeper(this.keeper, `${unchecked}\n${head}`);
        return asked;
      }
      // HV-185: a batch of refs goes with every moved branch's commits in one list (`batchProof`);
      // the keeper checks each entry as it checks a ref, and a local node's question is answered
      // with `approve` when the page's own checks passed
      if (body.kind === "refs") {
        const p = proof || { lines: ["-"], approve: null };
        const [line] = await this.askKeeper(this.keeper, `${sign}\n${head}${p.lines.length ? "\n" + p.lines.join("\n") : ""}`);
        if (line) return line;
        const [checked] = await this.askKeeper(this.keeper, `${unchecked}\n${head}`, { approve: p.approve });
        return checked;
      }
      if (body.kind !== "ref" || /^0+$/.test(body.target)) {
        const [line] = await this.askKeeper(this.keeper, `${sign}\n${head}`);
        return line;
      }
      const p = proof || { lines: ["-"], keeps: false };
      const [line] = await this.askKeeper(this.keeper, `${sign}\n${head}${p.lines.length ? "\n" + p.lines.join("\n") : ""}`);
      if (line) return line;
      const [checked] = await this.askKeeper(this.keeper, `${unchecked}\n${head}`, { approve: p.keeps ? "Move branch" : null });
      return checked;
    }

    /**
     * What `sign` sends with a branch move (HV-13): the commits from `target`
     * back to branch `name`'s current tip in the hive as the network has it now
     * (each as its raw object, hex), found breadth-first in `store`; `keeps`
     * whether they link up. More than MAX_PROOF commits: "-" (the keeper asks).
     */
    async branchProof(hive, name, target, store = hive.store) {
      return this.proofFrom(await this.freshRecords(hive), name, target, store);
    }

    /** `branchProof` against the records `recs`. */
    proofFrom(recs, name, target, store, limit = MAX_PROOF) {
      const now = H.effectiveRefs(recs).find((r) => r.name === name);
      if (!now || now.target === target) return { lines: [], keeps: true };
      const child = new Map([[target, null]]); // commit -> the commit it was reached from
      const queue = [target];
      let found = false;
      while (queue.length && child.size <= limit) {
        const id = queue.shift();
        if (id === now.target) { found = true; break; }
        const c = store.quiet(() => store.commit(id));
        if (!c) continue;
        for (const parent of c.parents) if (!child.has(parent)) { child.set(parent, id); queue.push(parent); }
      }
      if (!found) return { lines: child.size > limit ? ["-"] : [], keeps: false };
      const lines = [];
      for (let id = child.get(now.target); id !== null; id = child.get(id)) lines.push(H.toHex(store.get(id).data));
      return { lines, keeps: true };
    }

    /**
     * HV-185: what `sign` sends with a batch of refs: the commits of every branch `moves` move
     * ([{ name, target }]) from its tip in the hive as the network has it now, at most MAX_PROOF in
     * all, "-" for a move with none of its own. `approve`: the label a local node's question may
     * be answered with, when every move links up and nothing that exists is deleted ("Sign" for a
     * batch with deletions in it, which the keeper asks about, else "Move branch").
     */
    async batchProof(hive, moves, body, store = hive.store) {
      const recs = await this.freshRecords(hive);
      const lines = [];
      let partial = false, ok = true;
      for (const m of moves) {
        if (/^0+$/.test(m.target)) {
          if (H.effectiveRefs(recs).some((r) => r.name === m.name)) ok = false; // deleting one that's there
          continue;
        }
        const p = this.proofFrom(recs, m.name, m.target, store, MAX_PROOF - lines.length);
        if (!p.keeps) ok = false;
        if (p.lines.length === 1 && p.lines[0] === "-") { partial = true; continue; }
        if (lines.length + p.lines.length > MAX_PROOF) { partial = true; continue; }
        lines.push(...p.lines);
      }
      if (partial) lines.push("-");
      const zeros = body.entries.some((e) => /^0+$/.test(e.target));
      return { lines, approve: ok ? (zeros ? "Sign" : "Move branch") : null };
    }

    /**
     * HV-185: signs `moves` ([{ name, target }]) as one batch planned from `recs` (a fold of the
     * user's refs when the hive nears its limits). Throws in the page's words when they don't fit.
     */
    async signMoves(hive, params, recs, moves, progress = () => {}, store = hive.store) {
      const plan = H.planRefs(recs, this.me.key, moves);
      if (plan.full) throw new Error(H.refsFullText(plan.full));
      if (plan.compacted) progress(`Folding your ${plan.replaced} records of branches and tags into one…`);
      return this.sign(params, plan.body, await this.batchProof(hive, moves, plan.body, store));
    }

    handle(ownerKey, name) { return this.client.contract("hive", H.params(ownerKey, name)); }

    /**
     * Instances of contract `module` (hive, comb) with `params` made by older
     * releases (versions.js, newest first): a contract's address hashes
     * its code, so each release's code is a different instance (HV-03,
     * DESIGN.md "Releases"). The current code's own hash is skipped.
     */
    /**
     * HV-130: a contract the page reads but never puts, by the code hash the site carries
     * (codes.js, HIVE_CODES) instead of its code: `ci-board`. Without codes.js (the tests'
     * fake node), the client's own `contract(name, params)`.
     */
    readOnly(module, params) {
      const h = typeof HIVE_CODES !== "undefined" && HIVE_CODES ? HIVE_CODES[module] : null;
      if (!h) return this.client.contract(module, params);
      const u = FreenetClient.util;
      return this.client.contractAt(u.blake3(u.concatBytes(H.fromHex(h), params)), h);
    }

    olderInstances(module, params, current) {
      const u = FreenetClient.util;
      const now = current && current.codeHash ? H.toHex(current.codeHash) : "";
      return versions(module).filter((h) => h !== now).map((h) => ({ codeHash: h, handle: this.client.contractAt(u.blake3(u.concatBytes(H.fromHex(h), params)), h) }));
    }

    /**
     * A comb's state, from the current comb contract or an older release's ({ state, older }).
     *
     * HV-154: on a network node a GET for a contract nobody put isn't answered "not found":
     * it goes unanswered until the client's timeout (30 s). Each release that changes the comb
     * code leaves every earlier push at the earlier code's address only, so asking the current
     * code first and the others after cost 30 s per push and then failed the view. Now the
     * code that last answered (`hint`: the repository's, else any repository's) is asked first
     * and the others after COMB_HEAD_START_MS without an answer, or at once when it answers
     * "not found" or fails; with nothing learned yet, all at once. The first state wins. A GET
     * that lost the race still holds its lane (one of freenet.js's 4 connections, one request
     * at a time) until its own timeout: once per repository at most when the hint is right.
     * A timeout or a refusal reads as missing ({ state: null, timedOut }), never as a dropped
     * connection; only a lost connection (no instance answered and one said so) throws.
     *
     * HV-156: a push "Move it" copied is under the current code and an older one, and the older
     * can answer first; taken as it came, the repository kept saying it was in an older version.
     * So an older code's state waits up to COMB_CURRENT_GRACE_MS for the current code's, which
     * wins when it has the push; else (not found, no answer, a refusal, or the grace is over) the
     * older state is taken. Where the current code wasn't asked (an older code learned first),
     * it's asked then once per repository and page (`combCurrentChecked`). A repository still in
     * an older version so pays the grace once a page, plus one GET for the current code that
     * holds its lane until its timeout; its other pushes take the older answer at once.
     */
    async combState(id, hint = null) {
      const params = H.fromHex(id);
      const current = this.client.contract("comb", params);
      const all = [{ codeHash: current.codeHash ? H.toHex(current.codeHash) : "", handle: current, older: false },
        ...this.olderInstances("comb", params, current).map((o) => ({ ...o, older: true }))];
      const prefer = (hint && this.combCodeOf.get(hint)) || this.combCodeLast;
      const first = prefer ? all.find((x) => x.codeHash === prefer) : null;
      const order = first ? [first, ...all.filter((x) => x !== first)] : all;
      const cur = all[0];
      return new Promise((resolve) => {
        let pending = 0, timedOut = false, lost = null, done = false, timer = null, graceTimer = null;
        let held = null; // HV-156: an older code's answer, waiting for the current code's
        let curOut = false; // the current code answered with nothing (not found, no answer, a refusal)
        const asked = new Set();
        const learn = (x) => { if (x.codeHash) { this.combCodeLast = x.codeHash; if (hint) this.combCodeOf.set(hint, x.codeHash); } };
        const finish = (out) => { if (done) return; done = true; clearTimeout(timer); clearTimeout(graceTimer); resolve(out); };
        const take = (x, s) => { learn(x); finish({ state: s, older: x.older }); };
        const settled = (x) => {
          pending--;
          if (x === cur) curOut = true;
          if (done) return;
          if (held && (x === cur || !asked.has(cur) || pending === 0)) return take(held.x, held.s); // the current code had nothing
          if (pending > 0) return;
          if (asked.size < order.length) return startRest();
          if (lost && !timedOut) finish(Promise.reject(lost));
          else finish({ state: null, older: false, timedOut });
        };
        const ask = (x) => {
          if (asked.has(x)) return;
          asked.add(x); pending++;
          x.handle.get().then((s) => {
            if (done) return;
            if (s !== null) {
              if (!x.older) return take(x, s); // the current code: at once
              if (held) { pending--; return; } // another older code was first: that one waits
              held = { x, s };
              if (!asked.has(cur) && hint && !this.combCurrentChecked.has(hint)) { this.combCurrentChecked.add(hint); ask(cur); }
              if (!asked.has(cur) || curOut) return take(x, s); // the current code isn't being asked, or had nothing: no wait
              pending--;
              graceTimer = setTimeout(() => { if (!done) take(x, s); }, COMB_CURRENT_GRACE_MS);
              return;
            }
            settled(x);
          }, (e) => {
            if (done) return;
            if (e && e.timedOut) timedOut = true;
            else if (e && /^(not connected|connection closed)$/.test(e.message)) lost = e;
            // else a refusal: that release's contract isn't reachable here
            settled(x);
          });
        };
        const startRest = () => { clearTimeout(timer); for (const x of order) ask(x); };
        if (!first) return startRest();
        ask(first);
        timer = setTimeout(() => { if (!done && !held) startRest(); }, COMB_HEAD_START_MS);
      });
    }

    // reading

    /**
     * Hive summaries for Home (no combs loaded), read in parallel (HV-67):
     * a repository this page already has is used as it is, the rest come
     * from the node. Each is kept for `quickSummaries`.
     */
    async summaries(list) {
      const items = await this.list(list);
      const names = this.loadProfiles(items.map((x) => x.owner));
      const out = await Promise.all(items.map(({ owner, name }) => this.summaryOf(owner, name)));
      await names;
      for (const x of out) x.ownerName = this.personName(x.ownerKey);
      return out;
    }

    /** HV-70: Home's two lists (yours, saved) share a repository's summary being read. */
    summaryOf(owner, name) {
      const k = `${owner}/${name}`;
      if (!this.summaryLoads.has(k)) {
        const p = this.readSummary(owner, name);
        this.summaryLoads.set(k, p);
        p.finally(() => { if (this.summaryLoads.get(k) === p) this.summaryLoads.delete(k); }).catch(() => {});
      }
      return this.summaryLoads.get(k);
    }

    async readSummary(owner, name) {
      const base = { owner: this.b58(owner), ownerKey: owner, ownerName: this.personName(owner), name };
      for (const h of [this.handle(owner, name), this.honeyHandle(owner, name)]) this.summaryIds.set(h.idString, `${owner}/${name}`);
      let summary;
      const known = this.hives.get(`${owner}/${name}`);
      if (known) {
        timing.cached("hive", "GET", "page copy (summary)");
        summary = { ...base, description: known.description, topics: known.topics, swarmOf: known.swarmOf, archived: known.archived, movedTo: known.movedTo, honeyCount: known.honeyCount, honeyFull: known.honeyFull, buzzSettings: known.buzzSettings || null, olderVersion: known.olderVersion || null };
      } else {
        try {
          const [{ text, olderVersion }, honey] = await Promise.all([this.hiveTextOf(owner, name), this.honeyOf(owner, name).catch(() => null)]); // HV-186: an unmoved one's too
          const about = text ? H.decodeAbout((H.meta(H.parseState(text)) || {}).about || "") : null;
          summary = { ...base, description: about ? about.description : "(not found on the network)", topics: about ? about.topics : [], swarmOf: about ? about.swarm_of : null,
            archived: about ? about.archived : false, movedTo: about ? about.moved_to : null, honeyCount: honey ? honey.count : null, honeyFull: honey ? honey.full : false,
            buzzSettings: about ? about.buzz || null : undefined, // HV-93: the inbox's buzz params, without reading the hive again
            olderVersion: text ? olderVersion : null }; // HV-197: Home's Move all
        } catch (e) {
          return { ...base, description: `(${e.message})`, topics: [] };
        }
      }
      this.summaryCache.set(`${owner}/${name}`, { at: Date.now(), summary });
      return summary;
    }

    /**
     * HV-67: Home at once, from the keeper's lists and the summaries read
     * before (this session); one not read yet is `pending`. `stale` when any
     * is missing or older than SUMMARY_MS: then Home reads them again and
     * shows the new ones.
     */
    async quickSummaries(list) {
      let stale = false;
      if (list === "fgit") { // HV-71: saved freenet-git repositories
        const out = (await this.fgitList()).map(({ prefix, label }) => {
          const c = this.summaryCache.get(`f:${prefix}`);
          if (!c || Date.now() - c.at > SUMMARY_MS) stale = true;
          return c ? c.summary : { kind: "fgit", prefix, label, name: label || prefix, description: "", topics: [], pending: true };
        });
        return { items: out, stale };
      }
      const items = await this.list(list);
      const out = items.map(({ owner, name }) => {
        const c = this.summaryCache.get(`${owner}/${name}`);
        if (!c || Date.now() - c.at > SUMMARY_MS) stale = true;
        return c ? { ...c.summary, ownerName: this.personName(owner) }
          : { owner: this.b58(owner), ownerKey: owner, ownerName: this.personName(owner), name, description: "", topics: [], honeyCount: null, honeyFull: false, pending: true };
      });
      return { items: out, stale };
    }

    async myHives() { return this.summaries("hives"); }
    async tendedHives() { return this.summaries("tended"); }

    // ---- a key's repositories on its profile (HV-119): the keeper's lists, opened ones too, and the public meadow ----

    /**
     * HV-119: a repository opened from its page goes into the keeper's
     * `visited` list, once a page (the keeper keeps one of each); not yours
     * (they're in "hives"). A full list (the keeper's 1000) stops it without
     * a word. In the background: never throws.
     */
    noteVisited(hive) {
      if (!hive || hive.kind === "fgit" || hive.ownerKey === this.me.key || this.visitedFull) return;
      const hex = H.toHex(H.params(hive.ownerKey, hive.name));
      this.visitedNoted ??= new Set();
      if (this.visitedNoted.has(hex)) return;
      this.visitedNoted.add(hex);
      this.keeper.sendText(`add visited ${hex}`).catch((e) => {
        if (/full/.test(e.message)) this.visitedFull = true;
        else { this.visitedNoted.delete(hex); console.warn("Hive: couldn't keep an opened repository in the keeper:", e.message); }
      });
    }

    /**
     * HV-119: the repositories by `key` (hex) this node knows of: in the
     * keeper's lists of yours, saved, watched and opened ones, one each, as
     * summaries (read as Home reads them).
     */
    async knownHivesOf(key) {
      const lists = await Promise.all(["hives", "tended", "watched", "visited"].map((l) => this.list(l).catch(() => [])));
      const names = [...new Set(lists.flat().filter((x) => x.owner === key).map((x) => x.name))];
      const profiles = this.loadProfiles([key]).catch(() => {});
      const out = await Promise.all(names.map((name) => this.summaryOf(key, name)));
      await profiles;
      return out.map((x) => ({ ...x, ownerName: this.personName(key) }));
    }

    /**
     * HV-119: `key`'s listings in the public meadow, from its shard in each
     * generation (read, not followed): as Explore shows them, so not the ones
     * moderators hid or banned (the shard drops those) nor the ones you hid
     * for yourself. [{ owner, ownerKey, ownerName, name, description, topics, hive, … }]
     */
    async meadowHivesOf(key) {
      const none = { hives: new Set(), keys: new Set() };
      const [shards, mine] = await Promise.all([this.shardsOfKey(key), this.myMeadowHides().catch(() => none)]);
      if (mine.keys.has(key)) return [];
      const seen = new Set();
      return shards.flatMap((sh) => sh.items)
        .filter((x) => x.ownerKey === key && !mine.hives.has(x.hive) && !seen.has(x.hive) && seen.add(x.hive))
        .map((x) => ({ ...x, ownerName: this.personName(key) }));
    }

    // ---- saved freenet-git repositories (HV-71): the keeper's "fgit" list ----

    /**
     * The saved freenet-git repositories, as the keeper lists them: { prefix, label }.
     * The label is cosmetic (not part of the address): one per prefix.
     */
    async fgitList() {
      const [text] = await this.keeper.sendText("list fgit");
      const seen = new Set();
      return text.split("\n").filter(Boolean).map(parseFgitItem).filter((x) => x && !seen.has(x.prefix) && seen.add(x.prefix));
    }

    /** Home's Saved card: the saved freenet-git repositories' summaries (their repo contract only, never packs). */
    async savedRepos() {
      const items = await this.fgitList();
      return Promise.all(items.map(({ prefix, label }) => this.repoSummaryOf(prefix, label)));
    }

    /** HV-70's sharing for a freenet-git repository's summary being read. */
    repoSummaryOf(prefix, label) {
      const k = `f:${prefix}`;
      if (!this.summaryLoads.has(k)) {
        const p = this.readRepoSummary(prefix, label);
        this.summaryLoads.set(k, p);
        p.finally(() => { if (this.summaryLoads.get(k) === p) this.summaryLoads.delete(k); }).catch(() => {});
      }
      return this.summaryLoads.get(k);
    }

    /**
     * A saved freenet-git repository's summary: its name and description,
     * from its repo contract (each freenet-git version's, current first),
     * waiting at most OPTIONAL_MS for each (HV-66): no answer in time is
     * "not found". Kept in `summaryCache` as `f:<prefix>`.
     */
    async readRepoSummary(prefix, label) {
      const F = HiveFgit, u = FreenetClient.util;
      const base = { kind: "fgit", prefix, label, name: label || prefix, description: "", topics: [] };
      let state = null;
      for (const code of F.CODE.repo) {
        try { state = await this.client.contractAt(F.repoId(prefix, code)).get({ timeoutMs: OPTIONAL_MS }); } catch (e) {
          if (!e || !e.timedOut) return { ...base, description: `(${e && e.message})` };
          continue;
        }
        if (state !== null) break;
      }
      let summary;
      if (state === null) summary = { ...base, description: "(not found on the network)", missing: true };
      else {
        try {
          const r = F.decodeState(state);
          if (!u.base58Encode(u.hexToBytes(r.owner)).startsWith(prefix)) return { ...base, description: "(its owner doesn't match its address)" };
          summary = this.repoSummary(prefix, label, r.name, r.description, r.owner);
        } catch (e) { return { ...base, description: `(${e.message})` }; }
      }
      this.summaryCache.set(`f:${prefix}`, { at: Date.now(), summary });
      return summary;
    }

    /** A freenet-git repository's summary; its name as the repository's view shows it (loadRepo). */
    repoSummary(prefix, label, name, description, ownerKey) {
      return { kind: "fgit", prefix, label, ownerKey, name: label || name || prefix, description: description || "", topics: [] };
    }

    async loadHive(ownerId, name, { fresh = false, progress = () => {} } = {}) {
      const ownerKey = this.keyOf(ownerId);
      const cacheKey = `${ownerKey}/${name}`;
      if (!fresh && this.hives.has(cacheKey)) {
        const cached = this.hives.get(cacheKey);
        // HV-108: a hive the page doesn't follow (past MAX_PAGE_SUBS) can't drop its copy on a change:
        // its contract is read again (one get), and the copy built again if it changed
        const id = this.handle(ownerKey, name).idString;
        if (this.followed.has(id) || cached.olderVersion || cached.kind === "fgit") { timing.cached("hive", "GET"); return this.nameHive(cached); }
        const text = await this.fetchText(this.handle(ownerKey, name)).catch(() => undefined);
        if (this.hives.get(cacheKey) !== cached) return this.loadHive(ownerId, name, { progress }); // changed meanwhile
        if (text === undefined || text === null || text === cached.stateText) return this.nameHive(cached);
        this.hives.delete(cacheKey);
      }
      // HV-70: two views asking for the same repository at once (a redraw while it loads) share the load
      if (!fresh && this.hiveLoads.has(cacheKey)) { timing.cached("hive", "GET", "joined the load already out"); return this.hiveLoads.get(cacheKey); }
      const p = this.readHive(ownerKey, name, { fresh, progress });
      if (!fresh) {
        this.hiveLoads.set(cacheKey, p);
        p.finally(() => { if (this.hiveLoads.get(cacheKey) === p) this.hiveLoads.delete(cacheKey); }).catch(() => {});
      }
      return p;
    }

    /**
     * HV-186: a hive's text ({ text, olderVersion }), from the current code's instance (liveText,
     * `follow` as there) or an older release's (`olds`; olderVersion its code hash). A network node doesn't
     * answer for a contract nobody put, so asking the current code first and waiting for it left an
     * unmoved repository on a 30 s wait and then an error, never the "Move it" banner. Now the older
     * codes are asked too once the current one has had HIVE_HEAD_START_MS without an answer, or at
     * once when it has nothing (as combState, HV-154): a repository the page follows, or one the node
     * answers for quickly, costs no GET for older codes (each would hold one of freenet.js's lanes
     * until its timeout where nobody put it). As HV-156: the current code's text is taken when it
     * comes; an older code's waits up to HIVE_CURRENT_GRACE_MS for it (a moved repository is under
     * both, the older one as it was at the move), or not at all when the current one had nothing.
     * With no text anywhere: null, or the current code's error (a timeout, a lost connection).
     */
    hiveText(handle, olds, { fresh = false, follow = false } = {}) {
      const current = this.liveText(handle, { fresh, follow });
      if (!olds.length) return current.then((text) => ({ text, olderVersion: null }));
      return new Promise((resolve, reject) => {
        let pending = 1 + olds.length, done = false, held = null, curOut = false, curErr = null, graceTimer = null;
        const finish = (fn) => { if (done) return; done = true; clearTimeout(graceTimer); fn(); };
        const take = (x) => finish(() => resolve({ text: x.text, olderVersion: x.codeHash }));
        const settled = () => {
          if (done || --pending > 0) return;
          if (held) return take(held);
          finish(() => (curErr ? reject(curErr) : resolve({ text: null, olderVersion: null })));
        };
        current.then((text) => {
          if (text !== null) return finish(() => { clearTimeout(headStart); resolve({ text, olderVersion: null }); });
          curOut = true;
          if (held) return take(held);
          askOlds();
          settled();
        }, (e) => {
          curOut = true; curErr = e;
          if (held) return take(held);
          askOlds();
          settled();
        });
        let headStart = null;
        const askOlds = () => { if (headStart === "asked") return; clearTimeout(headStart); headStart = "asked"; for (const old of olds) askOld(old); };
        const askOld = (old) => {
          old.handle.getText().then((text) => {
            if (done) return;
            if (text !== null && !held) {
              held = { text, codeHash: old.codeHash };
              if (curOut) return take(held);
              graceTimer = setTimeout(() => take(held), HIVE_CURRENT_GRACE_MS);
            }
            settled();
          }, () => settled()); // a refusal (that release's contract isn't reachable here) or no answer
        };
        headStart = setTimeout(() => { if (!done) askOlds(); }, HIVE_HEAD_START_MS);
      });
    }

    /** HV-186: hiveText for a repository: its current code's instance and the older codes'. */
    hiveTextOf(ownerKey, name, { fresh = false, follow = false } = {}) {
      const handle = this.handle(ownerKey, name);
      return this.hiveText(handle, this.olderInstances("hive", H.params(ownerKey, name), handle), { fresh, follow });
    }

    async readHive(ownerKey, name, { fresh = false, progress = () => {} } = {}) {
      const cacheKey = `${ownerKey}/${name}`;
      const handle = this.handle(ownerKey, name);
      progress("Fetching the repository…");
      this.hiveOf.set(handle.idString, cacheKey);
      // an older release's hive contract (its code hash) holds it, or "combs": only some pushes
      let { text, olderVersion } = await this.hiveTextOf(ownerKey, name, { fresh, follow: true });
      if (text === null) return null;
      const records = H.parseState(text);
      const metaRec = H.meta(records);
      const about = H.decodeAbout(metaRec ? metaRec.about : "");
      const keeperKeys = H.keepers(records, ownerKey);
      // names for the owner, keepers and branch signers (HV-10), while the rest loads (HV-67)
      const names = this.loadProfiles([ownerKey, ...keeperKeys, ...records.filter((r) => r.kind === "ref" || r.kind === "refs" || r.kind === "comb").map((r) => r.signer)]); // HV-165: pushers' too, for commit emails
      const lists = Promise.all([this.list("tended"), this.list("honey"), this.watchLists().catch(() => null)]); // HV-93: watched

      // pushes: fetched when a view needs them (HV-09), once each (they never change)
      const previous = this.hives.get(cacheKey);
      const store = previous ? previous.store : new G.ObjectStore();
      store.loadedCombs ??= new Set();
      store.loadedSnaps ??= new Set();
      // each push once (HV-116): `git hive compact` signs a big push's id again, and two maintainers doing
      // that at the same time leave it two records, neither covering the other; the one with covers is shown
      const combRecs = records.filter((r) => r.kind === "comb");
      const combs = combRecs.filter((r) => !combRecs.some((x) => x !== r && x.id === r.id && ((x.covers.length > 0) - (r.covers.length > 0) || x.n - r.n || (x.line < r.line ? 1 : -1)) > 0))
        .map((r) => ({ id: r.id, key: this.client.contract("comb", H.fromHex(r.id)).idString, signer: r.signer, n: r.n, covers: r.covers,
          chunked: this.chunked.has(r.id) ? this.chunked.get(r.id).info : null })); // HV-113

      const branches = H.effectiveRefs(records).map((r) => ({
        name: shortRef(r.name), ref: r.name, target: r.target, signer: this.b58(r.signer), signerKey: r.signer, signerName: this.personName(r.signer), seq: r.seq,
      }));
      const [tended, honeyed] = await lists;
      const listed = (l) => l.some((x) => x.owner === ownerKey && x.name === name);
      const watched = this.isWatched(ownerKey, name);
      const hive = new Hive({
        owner: this.b58(ownerKey), ownerKey, ownerName: this.personName(ownerKey), name,
        description: about.description, topics: about.topics, defaultBranch: about.default_branch || "main", swarmOf: about.swarm_of, buzzSettings: about.buzz,
        archived: about.archived, movedTo: about.moved_to, aboutExtra: about.extra,
        labelsSet: about.labels, labels: H.labelsOf(about.labels), // HV-72: null = never saved, the starter set
        branches, combs, combOrder: [], records, metaVersion: metaRec ? metaRec.version : 0,
        keepers: keeperKeys.map((k) => ({ key: k, id: this.b58(k), name: this.personName(k), isOwner: k === ownerKey })),
        retired: metaRec ? metaRec.retired : [],
        isOwner: ownerKey === this.me.key, isKeeper: keeperKeys.includes(this.me.key),
        tended: listed(tended), honeyed: listed(honeyed), honeyCount: null, honeyFull: false, watched: watched === null ? listed(tended) : watched,
        stats: null, pollen: null, buzz: null,
        // HV-73: the index parts read, the thread parts read (thread id -> parts), threads not found
        indexParts: [], threadParts: new Map(), threadMissing: new Set(), heads: new Map(), opens: new Map(),
        store, problems: [], failed: new Set(), olderVersion, stateText: text, fetched: 0,
      });
      this.hiveBuilds++;
      hive.loadMore = (p) => this.loadNextComb(hive, p);
      hive.autoBudget = this.autoBudgetOf(cacheKey);
      // HV-67: buzz and honey (which may not exist yet, or come from far away), the snapshot and
      // the names start together. The view waits for the snapshot (it's the code) and, briefly, for
      // the rest; buzz and honey that come later fill in (onFill). A fresh load, after a write,
      // waits for everything: the write is checked against it.
      this.setBuzz(hive, null);
      hive.buzzPending = true;
      // HV-73: the buzz and the index's parts together: one list of issues and pull requests
      this.indexStepped(hive); // HV-164: `indexStep` settles as the index's parts come, `indexFirst` once part 0 shows
      hive.indexFirst = new Promise((r) => { hive.indexFirstDone = r; });
      const buzzLoad = this.loadBuzz(hive, { fresh });
      const indexLoad = this.loadIndex(hive, { fresh, progressive: !fresh });
      const buzzReady = Promise.all([buzzLoad, indexLoad]).finally(() => { hive.buzzPending = false; });
      // HV-164: a list of issues or pull requests can show once the buzz and the index's part 0 are
      // in (indexMore: later parts are on their way), or once everything is
      hive.listReady = Promise.all([buzzLoad, Promise.race([indexLoad, hive.indexFirst])]);
      const honeyReady = this.loadHoney(hive, { fresh });
      // HV-171: a fork's original repository and its people's profiles, for commit emails; a slow or
      // missing original holds no view (bounded like the names), and its keys count once they're read
      let originIn = false;
      const origin = this.loadOrigin(hive).catch(() => []).then((keys) => { originIn = true; return keys; });
      let originTimer;
      const originReady = !this.originOf(hive) ? origin
        : Promise.race([origin, new Promise((r) => { originTimer = setTimeout(r, ORIGIN_WAIT_MS); })]).finally(() => clearTimeout(originTimer));
      hive.filled = Promise.all([buzzReady, honeyReady, names, originReady]);
      // came after the wait: the views drawn without it are drawn again once (onFill)
      originReady.then(() => { if (!originIn) origin.then((keys) => { if (keys.length && this.hives.get(cacheKey) === hive) this.onFill(hive); }); });
      // pushes this page read before (combs never change): registered again, no fetch
      for (const c of combs) if (this.combFiles.has(c.id)) await this.loadComb(hive, c, progress);
      hive.combOrder = this.combOrderOf(hive);
      // the default branch's quick-browse snapshot: one small fetch instead of every push
      const def = hive.branch();
      const snap = def && H.snapOf(records, def.target);
      const snapshot = snap ? this.loadSnapshot(hive, snap, progress) : null;
      let late = false;
      if (fresh) await hive.filled;
      else {
        let timer;
        late = await Promise.race([hive.filled.then(() => false), new Promise((r) => { timer = setTimeout(() => r(true), GRACE_MS); })]);
        clearTimeout(timer);
      }
      await snapshot;
      if (snap) this.reputKeptSnapshot(hive, snap).catch((e) => console.warn("Hive: couldn't put the snapshot again:", e.message)); // HV-107
      hive.filled.then(() => this.afterFill(hive)).catch(() => {}); // HV-73: the page's duties to the parts it read
      this.nameHive(hive);
      this.hives.set(cacheKey, hive);
      this.lastHive.set(cacheKey, hive);
      this.watch(hive);
      this.policyOf(hive).catch(() => {}); // HV-191 step 3b: guarded branches at their accepted tips (from what's here)
      if (late) hive.filled.then(() => {
        if (this.hives.get(cacheKey) !== hive) return; // a newer copy took its place
        this.watch(hive); // now that they may exist
        this.nameHive(hive);
        this.onFill(hive);
      });
      return hive;
    }

    /** HV-67: waits for a hive's buzz and honey, where an action needs them (they may come after the view). */
    async filled(hive) { if (hive && hive.filled) await hive.filled; }

    /**
     * A freenet-git repository (HV-27, web/fgit.js) as a read-only Hive:
     * its refs as branches, its packs in an object store. null if no
     * freenet-git version's repo contract has it.
     */
    async loadRepo(prefix, label = "", { progress = () => {} } = {}) {
      const F = HiveFgit, u = FreenetClient.util;
      if (!F.validPrefix(prefix)) throw new Error("that isn't a freenet-git address");
      if (!F.validLabel(label)) label = ""; // it goes into the clone command (HV-46)
      progress("Fetching the repository…");
      let state = null, olderVersion = null;
      for (const [i, code] of F.CODE.repo.entries()) {
        try { state = await this.client.contractAt(F.repoId(prefix, code)).get(); } catch (e) { if (i === 0) throw e; continue; }
        if (state !== null) { if (i > 0) olderVersion = code; break; }
      }
      if (state === null) return null;
      const r = F.decodeState(state);
      if (!u.base58Encode(u.hexToBytes(r.owner)).startsWith(prefix)) throw new Error("that repository's owner doesn't match its address");
      const saved = this.fgitList().catch(() => []); // HV-71: Save's state, while the packs load

      this.fgitPacks ??= new Map(); // pack or manifest hash -> the pack's bytes (packs never change)
      const store = new G.ObjectStore();
      store.setFormat("sha1");
      const problems = [];
      // a pack contract's bytes (single packs, chunk lists, chunks), one get per contract at a time (HV-70)
      this.fgitGets ??= new Map();
      const getPack = (hash) => {
        let p = this.fgitGets.get(hash);
        if (!p) {
          p = this.client.contractAt(F.packId(u.hexToBytes(hash))).get();
          this.fgitGets.set(hash, p);
          const done = () => { if (this.fgitGets.get(hash) === p) this.fgitGets.delete(hash); };
          p.then(done, done);
        }
        return p;
      };
      for (const [i, b] of r.bundles.entries()) {
        const key = b.packHash || b.manifestHash, name = `pack ${key.slice(0, 8)}…`;
        let pack = this.fgitPacks.get(key);
        if (!pack && b.kind === "single") {
          progress(`Fetching pack ${i + 1} of ${r.bundles.length}…`);
          try { pack = await getPack(b.packHash); } catch (e) { problems.push(`${name}: ${e.message}`); continue; }
          if (pack === null) { problems.push(`${name} isn't on the network`); continue; }
          if (u.bytesToHex(u.blake3(pack)) !== b.packHash) { problems.push(`${name} doesn't match its hash`); continue; }
          this.fgitPacks.set(key, pack);
        } else if (!pack) {
          // HV-74: over 1 MiB, freenet-git pushes a pack in chunks
          progress(`Fetching pack ${i + 1} of ${r.bundles.length} (${b.chunks} chunks)…`);
          try {
            pack = await F.readChunked(b, getPack, { progress: (done, of) => progress(`Fetching pack ${i + 1} of ${r.bundles.length}: chunk ${done} of ${of}…`) });
          } catch (e) { problems.push(`${name} (${b.chunks} chunks): ${e.message}`); continue; }
          this.fgitPacks.set(key, pack);
        }
        try { store.addPack(pack); } catch (e) { problems.push(`${name}: ${e.message}`); }
      }

      const ownerName = this.personName(r.owner);
      const branches = r.refs.filter((x) => /^refs\/(heads|tags)\//.test(x.name)).map((x) => ({
        name: shortRef(x.name), ref: x.name, target: x.target, signer: prefix, signerKey: x.updater, signerName: ownerName, seq: x.seq,
      }));
      const name = label || r.name || prefix; // shown escaped
      // in links and the clone command: the address's label, the repo's own name if it is one, else the prefix
      const cloneLabel = label || (F.validLabel(r.name) ? r.name : prefix);
      const tended = (await saved).some((x) => x.prefix === prefix);
      return new Hive({
        kind: "fgit", prefix, label: cloneLabel, mirrorMode: r.mirrorMode,
        owner: prefix, ownerKey: r.owner, ownerName, name,
        description: r.description || "", topics: [], defaultBranch: shortRef(r.defaultBranch || "refs/heads/main"), swarmOf: null,
        branches, combs: r.bundles.map((b) => ({ id: b.id, key: b.packHash || b.manifestHash })), combOrder: [], records: [], metaVersion: 0,
        keepers: [{ key: r.owner, id: u.base58Encode(u.hexToBytes(r.owner)), name: ownerName, isOwner: true }], retired: [],
        isOwner: false, isKeeper: false, tended, honeyed: false, honeyCount: null, honeyFull: false,
        stats: null, pollen: null, buzz: null,
        store, problems, olderVersion, stateText: "",
      });
    }

    /** Registers push `c` in the hive's store, fetching it once. A push that isn't on the network is a problem, not an error. */
    async loadComb(hive, c, progress = () => {}) {
      if (hive.store.loadedCombs.has(c.id) || hive.failed.has(c.id)) return;
      let files = this.combFiles.get(c.id);
      if (!files) {
        const done = hive.store.loadedCombs.size + hive.failed.size;
        progress(`Fetching push ${done + 1} of ${hive.combs.length}${hive.fetched ? ` (${mib(hive.fetched)} so far)` : ""}…`);
        const hint = `${hive.ownerKey}/${hive.name}`;
        let { state, older, timedOut } = await this.combState(c.id, hint);
        // HV-107 (as the git helper's HV-85): a network node can say "not found" at once for a push
        // the network has; asking again a few seconds later often finds it. Found then, it's put again.
        // HV-154: not after a timeout: no answer in 30 s isn't that, and asking again costs as much
        // HV-178: a push the page reads on its own isn't asked for again, nor named missing: the step stops
        if (state === null && meterOf(progress)) { meterOf(progress).stopped = true; throw autoStop(`push ${c.key.slice(0, 8)}… didn't come`); }
        for (const ms of state === null && !timedOut && this.mode === "live" ? this.pushRetryMs : []) {
          progress(`Push ${c.key.slice(0, 8)}… wasn't found yet: asking again…`);
          await new Promise((r) => setTimeout(r, ms));
          ({ state, older, timedOut } = await this.combState(c.id, hint));
          if (state !== null) { if (!older) this.reputPush(c.id, state); break; }
          if (timedOut) break;
        }
        if (state === null) {
          hive.problems.push(timedOut ? `push ${c.key.slice(0, 8)}… didn't come from the network in time` : `push ${c.key.slice(0, 8)}… isn't on the network`);
          hive.failed.add(c.id);
          return;
        }
        hive.fetched += state.length;
        charge(progress, state.length);
        // HV-156: a read that started before "Move it" doesn't put back the older copy it found
        files = this.combFiles.get(c.id) || { ...G.combFiles(state), state, older };
        this.combFiles.set(c.id, files);
      }
      if (files.older) hive.olderVersion ??= "combs";
      try {
        // HV-113: a comb whose bundle names only refs/hive/chunks lists a push stored in chunks
        const list = C.manifestOf(files.bundle);
        if (list) await this.loadChunked(hive, c, list, progress);
        else hive.store.addIndexedBundle(files.bundle, files.idx);
      } catch (e) {
        if (e.autoStop) throw e; // HV-178: read later, on a click
        hive.problems.push(`push ${c.key.slice(0, 8)}…: ${e.message}`);
        hive.failed.add(c.id);
        return;
      }
      hive.store.loadedCombs.add(c.id);
      hive.combOrder = this.combOrderOf(hive);
    }

    // ---- pushes stored in chunks (HV-112, HV-113, HV-115) ----

    /**
     * Registers the chunked push that comb `c` lists (`text`: its manifest):
     * its pack index is fetched (the `ichunk`s, checked), its pack isn't: a
     * view's objects are read from the chunks they lie in, when asked for
     * (git.js addLazyPack; `chunkOf` fetches one). Read once per push; a hive
     * built again, or a pull request's own store, registers the same pack.
     */
    async loadChunked(hive, c, text, progress = () => {}) {
      const u = FreenetClient.util;
      let ch = this.chunked.get(c.id);
      if (!ch) {
        const m = C.parse(text), parts = [];
        // HV-178: the index chunks' sizes are in the manifest: refused at once when they'd pass the budget
        preCharge(progress, m.ichunks.reduce((n, p) => n + p.len, 0));
        ch = this.chunkedEntry(c.id, c.key, m, null);
        ch.owners.push(hive);
        for (let i = 0; i < m.ichunks.length; i++) parts.push(await this.chunkOf(ch, m.chunks.length + i, progress));
        ch.idx = G.concat(parts);
        if (u.bytesToHex(u.blake3(ch.idx)) !== m.indexHash) throw new Error("its index chunks together aren't the index it lists");
        hive.fetched += ch.idx.length;
        this.chunked.set(c.id, ch);
      }
      ch.owners = [hive, ...ch.owners.filter((h) => h !== hive)].slice(0, 4);
      for (const msg of ch.lost.values()) if (!hive.problems.includes(msg)) hive.problems.push(msg);
      hive.store.addLazyPack(ch.lazy, ch.idx, ch.head.format);
      c.chunked = ch.info;
      for (const x of hive.combs) if (x.id === c.id) x.chunked = ch.info;
    }

    /** What the page keeps of a chunked push (`this.chunked`): comb `id` (hex) and `key`, its manifest, its pack index. */
    chunkedEntry(id, key, m, idx) {
      const ch = { id, key, m, head: G.parseBundle(m.header, true), idx, lazy: null, owners: [], lost: new Map(),
        info: { bytes: m.bundleLen, chunks: m.chunks.length + m.ichunks.length, parity: m.parity.length,
          keys: m.chunks.map((p) => this.client.contract("chunk", H.fromHex(p.id)).idString) } };
      ch.lazy = new C.ChunkedPack(m, (i, say) => this.chunkOf(ch, i, say).then((bytes) => { this.chunkFound(ch, i); return bytes; }, (e) => { if (!e.autoStop) this.chunkLost(ch, i, e.message); throw e; }), { maxBytes: limits.chunkCacheBytes });
      return ch;
    }

    /** A chunk of a chunked push can't be had: said on the views of the repositories that list the push. */
    chunkLost(ch, i, message) {
      const msg = `push ${ch.key.slice(0, 8)}…: ${message}`;
      ch.lost.set(i, msg);
      for (const h of ch.owners) if (!h.problems.includes(msg)) h.problems.push(msg);
    }

    /** …and it was found after all (asked for again a while later): no longer said. */
    chunkFound(ch, i) {
      const msg = ch.lost.get(i);
      if (msg === undefined) return;
      ch.lost.delete(i);
      for (const h of ch.owners) { const at = h.problems.indexOf(msg); if (at >= 0) h.problems.splice(at, 1); }
    }

    /** "chunk 7 of 53", "index chunk 1 of 1": data chunk `i` of manifest `m`, counting the bundle's, then the index's. */
    chunkName(m, i) {
      return i < m.chunks.length ? `chunk ${i + 1} of ${m.chunks.length}` : `index chunk ${i - m.chunks.length + 1} of ${m.ichunks.length}`;
    }

    /**
     * A chunk's bytes from the node: `piece` is its manifest line ({ id, len }).
     * null when the node doesn't find it, or what it has isn't the chunk the
     * push lists (its state must hash to the id, its bytes be that long).
     * `reput`: found only on asking again, it's put once more (HV-107).
     */
    async chunkGet(piece, { reput = false } = {}) {
      const u = FreenetClient.util, params = H.fromHex(piece.id);
      const current = this.client.contract("chunk", params);
      let state = await current.get(), older = false;
      if (state === null) {
        for (const old of this.olderInstances("chunk", params, current)) {
          try { state = await old.handle.get(); } catch { continue; }
          if (state !== null) { older = true; break; }
        }
      }
      if (state === null || u.bytesToHex(u.blake3(state)) !== piece.id) return null;
      let bytes;
      try { bytes = C.chunkBytes(state); } catch { return null; }
      if (bytes.length !== piece.len) return null;
      if (reput && !older && !this.reput.has(piece.id)) {
        this.reput.add(piece.id);
        current.put(state).catch((e) => console.warn(`Hive: couldn't put chunk ${piece.id.slice(0, 8)}… again:`, e.message));
      }
      return bytes;
    }

    /**
     * Data chunk `i` of chunked push `ch` (the bundle's chunks, then the
     * index's), checked against its id. One the node doesn't find is asked
     * for again (HV-107, as a push), then rebuilt from its group's other
     * chunks and parity (HV-115); HV-182: one the node doesn't answer for in
     * time the same. Throws when it can't be had; the message names the
     * chunk.
     */
    async chunkOf(ch, i, progress = () => {}) {
      const m = ch.m, piece = i < m.chunks.length ? m.chunks[i] : m.ichunks[i - m.chunks.length];
      const name = this.chunkName(m, i), push = `push ${ch.key.slice(0, 8)}…`;
      preCharge(progress, piece.len); // HV-178
      progress(`Fetching ${name} of ${push} (${mib(piece.len)})…`);
      // HV-182: a get the node doesn't answer in time (freenet.js gives up after 30 s; a 4 MiB chunk
      // on a network node often takes longer) is a chunk that didn't come, as one not found: asked
      // for again and rebuilt from parity, or, read on its own, the step stops
      let failed = null;
      const ask = (opts) => this.chunkGet(piece, opts).catch((e) => { failed = e; return null; });
      let bytes = await ask();
      if (bytes) charge(progress, bytes.length);
      // HV-178: a chunk the page reads on its own isn't asked for again, rebuilt or named missing: the step stops
      if (bytes === null && meterOf(progress)) { meterOf(progress).stopped = true; throw Object.assign(autoStop(`${name} of ${push} didn't come`), { missed: true }); }
      for (const ms of bytes === null && this.mode === "live" ? this.pushRetryMs : []) {
        progress(`${name[0].toUpperCase()}${name.slice(1)} of ${push} ${failed ? "didn't come" : "wasn't found"} yet: asking again…`);
        await new Promise((r) => setTimeout(r, ms));
        bytes = await ask({ reput: true });
        if (bytes) break;
      }
      if (bytes) return bytes;
      if (!m.parity.length) throw new Error(failed ? `${name} didn't come from your node (${failed.message})` : `${name} isn't on the network`);
      if (!failed) return this.rebuildChunk(ch, i, progress);
      return this.rebuildChunk(ch, i, progress).catch((e) => { throw new Error(`${e.message} (${name}: ${failed.message})`); });
    }

    /**
     * HV-115: data chunk `i` of `ch` isn't on the network. Its group's other
     * chunks and both parity chunks are read, one in memory at a time beside
     * the two running sums, and every chunk of the group that's missing (2 at
     * most, data or parity) is made again, checked against its id in the
     * manifest and put back. Resolves to chunk `i`'s bytes.
     */
    async rebuildChunk(ch, i, progress = () => {}) {
      const u = FreenetClient.util, m = ch.m, n = m.chunks.length + m.ichunks.length;
      const piece = (k) => (k < m.chunks.length ? m.chunks[k] : m.ichunks[k - m.chunks.length]);
      const g = PAR.groupOf(n, i), gr = PAR.group(n, g);
      const push = `push ${ch.key.slice(0, 8)}…`;
      progress(`${push}: ${this.chunkName(m, i)} isn't on the network: reading its group (${gr.len} chunks and 2 parity chunks) to rebuild it…`);
      const acc = new PAR.Acc(C.groupLen(m, g));
      const lost = [];
      for (let k = gr.first; k < gr.first + gr.len; k++) {
        const b = k === i ? null : await this.chunkGet(piece(k)).catch(() => null); // HV-182: one that doesn't come is lost here
        if (b) acc.add(k - gr.first, b); else lost.push(k - gr.first);
      }
      const pieces = [m.parity[PAR.GROUP_PARITY * g], m.parity[PAR.GROUP_PARITY * g + 1]];
      const [p, q] = [await this.chunkGet(pieces[0]).catch(() => null), await this.chunkGet(pieces[1]).catch(() => null)];
      if (p) acc.addP(p);
      if (q) acc.addQ(q);
      const parityName = (k) => `parity chunk ${PAR.GROUP_PARITY * g + k + 1} of ${m.parity.length}`;
      const missing = [...lost.map((place) => this.chunkName(m, gr.first + place)), ...(p ? [] : [parityName(0)]), ...(q ? [] : [parityName(1)])];
      if (missing.length > PAR.GROUP_PARITY) {
        const names = missing.length > 1 ? `${missing.slice(0, -1).join(", ")} and ${missing[missing.length - 1]}` : missing[0];
        throw new Error(`${names} aren't on the network: parity rebuilds 2 chunks of a group, not more`);
      }
      const solved = acc.solve(lost, !!p, !!q);
      // each chunk made again must be the one the push lists, before it's used or put
      const made = [
        ...lost.map((place, k) => ({ name: this.chunkName(m, gr.first + place), piece: piece(gr.first + place), bytes: solved.data[k].slice(0, piece(gr.first + place).len), at: gr.first + place })),
        ...(p ? [] : [{ name: parityName(0), piece: pieces[0], bytes: solved.p }]),
        ...(q ? [] : [{ name: parityName(1), piece: pieces[1], bytes: solved.q }]),
      ];
      let mine = null;
      for (const x of made) {
        const state = C.chunkState(x.bytes, HIVE_CHUNK_PAGE);
        if (u.bytesToHex(u.blake3(state)) !== x.piece.id) throw new Error(`${this.chunkName(m, i)} isn't on the network, and the push's parity chunks don't rebuild it (they aren't this push's)`);
        if (x.at === i) mine = x.bytes;
        else if (x.at !== undefined && x.at < m.chunks.length && ch.lazy) ch.lazy.keep(x.at, x.bytes);
        progress(`${push}: ${x.name} rebuilt from parity: putting it back…`);
        try {
          await this.client.contract("chunk", H.fromHex(x.piece.id)).put(state);
          this.chunkRepairs.push(`${ch.id.slice(0, 12)} ${x.name}`);
        } catch (e) { console.warn(`Hive: ${x.name} of ${push} was rebuilt from parity, but couldn't be put back:`, e.message); }
      }
      return mine;
    }

    /**
     * The whole bundle of chunked push `ch`, its chunks fetched in order and
     * checked together (HV-113: for one bundle of the whole repository, when
     * it fits the page). Resolves to its pack.
     */
    async wholePack(ch, progress = () => {}) {
      const u = FreenetClient.util, m = ch.m;
      const bundle = new Uint8Array(m.bundleLen);
      let at = 0;
      for (let i = 0; i < m.chunks.length; i++) { bundle.set(await this.chunkOf(ch, i, progress), at); at += m.chunks[i].len; }
      if (u.bytesToHex(u.blake3(bundle)) !== m.bundleHash) throw new Error(`Push ${ch.key.slice(0, 8)}…: its chunks together aren't the bundle it lists.`);
      for (let k = 0; k < m.header.length; k++) if (bundle[k] !== m.header[k]) throw new Error(`Push ${ch.key.slice(0, 8)}…: its chunks don't start with the bundle header it lists.`);
      return bundle.subarray(m.header.length);
    }

    /** HV-168: what the Code view fetched on its own for a repository's last changes, kept while the page is open. */
    autoBudgetOf(id) {
      let b = this.autoBudgets.get(id);
      if (!b) this.autoBudgets.set(id, (b = { fetched: 0, steps: 0 }));
      return b;
    }

    /** The next push a view may need (newest first); false when all are loaded. */
    async loadNextComb(hive, progress) {
      const next = hive.unloaded[0];
      if (!next) return false;
      await this.loadComb(hive, next, progress);
      return true;
    }

    /** Loads the quick-browse snapshot of a branch, if it has one (the default branch's loads with the hive). */
    async loadBranchSnapshot(hive, branchName, progress = () => {}) {
      const b = hive.resolveRef(branchName);
      const snap = b && H.snapOf(hive.records, b.target);
      if (snap) await this.loadSnapshot(hive, snap, progress);
    }

    /** Registers a quick-browse snapshot (a comb that isn't a push) in the hive's store. */
    async loadSnapshot(hive, id, progress = () => {}) {
      if (hive.store.loadedSnaps.has(id)) return;
      let files = this.snapFiles.get(id);
      if (!files) {
        progress("Fetching a snapshot of the branch…");
        const { state, older } = await this.combState(id, `${hive.ownerKey}/${hive.name}`);
        if (state === null) return; // not on the network (or no answer in time, HV-154): the pushes will do
        hive.fetched += state.length;
        files = this.snapFiles.get(id) || { ...G.combFiles(state), state, older }; // the state for a maintainer's daily put (HV-107); HV-156: one moved meanwhile stays moved
        this.snapFiles.set(id, files);
      }
      // HV-133: the view reads a snapshot, not every push, so a snapshot an older comb contract
      // holds is what tells it the repository's pushes are there too ("Move it")
      if (files.older) hive.olderVersion ??= "combs";
      try { hive.store.addIndexedBundle(files.bundle, files.idx); } catch { return; }
      hive.store.loadedSnaps.add(id);
    }

    /** Pushes in fetch order: exact once all are loaded (prerequisites), else compactions first, then by signer and n. */
    combOrderOf(hive) {
      const loaded = hive.combs.filter((c) => hive.store.loadedCombs.has(c.id));
      const info = (c) => { // HV-113: a chunked push's own bundle: its header (in the manifest) and index
        const ch = this.chunked.get(c.id), f = this.combFiles.get(c.id);
        return ch ? { prerequisites: ch.head.prerequisites, idx: ch.idx } : { prerequisites: G.parseBundle(f.bundle).prerequisites, idx: f.idx };
      };
      if (loaded.length === hive.combs.length) return fetchOrder(loaded, info, hive.store);
      return hive.combs.filter((c) => !hive.failed.has(c.id))
        .sort((a, b) => (b.covers.length > 0) - (a.covers.length > 0) || (a.signer < b.signer ? -1 : a.signer > b.signer ? 1 : a.n - b.n));
    }

    /**
     * HV-104: a tag's source archive, the bytes `git hive source` makes
     * (src/shared/source.zig): its tree's files, fetching the pushes that hold
     * them, put on the node as a source contract unless the node has it.
     * Only when asked (the Tags tab's button): each is a put of the whole tree.
     * { key, file, size, files, submodules, put }.
     */
    async sourceArchive(hive, tagName, progress = () => {}) {
      const t = hive.tags.find((x) => x.tag === tagName);
      if (!t) throw new Error(`This repository has no tag ${tagName}.`);
      progress("Reading the tag's files…");
      const got = await hive.need(() => sourceEntries(hive.store, t.target), progress);
      if (got.missing) throw new Error(`${got.missing === 1 ? "One of the tag's files isn't" : `${got.missing} of the tag's files aren't`} on the network: the pushes that hold ${got.missing === 1 ? "it" : "them"} can't be read.`);
      progress("Packing the archive…");
      const built = G.sourceState(hive.name, tagName, got.entries, HIVE_SOURCE_PAGE);
      const handle = this.client.contract("source", FreenetClient.util.blake3(built.state));
      progress("Looking for it on your node…");
      let have = false, timer;
      try {
        have = (await Promise.race([handle.get(), new Promise((r) => { timer = setTimeout(() => r(null), OPTIONAL_MS); })])) !== null;
      } catch { have = false; } finally { clearTimeout(timer); }
      if (!have) {
        progress("Putting it on your node…");
        await handle.put(built.state);
      }
      return { key: handle.idString, file: built.file, size: built.size, files: got.entries.length, submodules: got.submodules, put: !have };
    }

    /**
     * A quick-browse snapshot of `target` (HV-09): its commit, trees and small
     * files as a comb, built from what the store has (pack entries copied, as
     * in compaction). Returns the comb id (hex) after storing it.
     */
    async storeSnapshot(hive, refName, target, extraPacks = [], progress = () => {}, { tags = [] } = {}) {
      // the hive's tags ride along (HV-17): the pushed ones first, then those it has
      const tagTargets = [...new Set([...tags, ...hive.tags.map((t) => t.target)])];
      const ids = await hive.need(() => G.snapshotIds(hive.store, target, { tags: tagTargets }), progress);
      if (!ids) return null;
      const packOf = (f) => ({ pack: f.bundle.subarray(G.parseBundle(f.bundle).packStart), idx: f.idx });
      const packs = [
        ...extraPacks,
        // (HV-113: not a chunked push's: what the snapshot takes from one is read through the store)
        ...hive.combs.filter((c) => hive.store.loadedCombs.has(c.id) && !this.chunked.has(c.id)).map((c) => packOf(this.combFiles.get(c.id))),
        ...[...hive.store.loadedSnaps].map((id) => packOf(this.snapFiles.get(id))),
      ];
      const out = await hive.need(() => G.compactPacks(hive.store.format, packs, [{ name: refName, target }], (id) => hive.store.get(id), ids), progress);
      const state = G.combState(out.bundle, out.idx, HIVE_COMB_PAGE);
      const id = FreenetClient.util.blake3(state);
      const comb = this.client.contract("comb", id);
      await comb.put(state);
      if (refName === `refs/heads/${hive.defaultBranch}`) this.keep(comb); // HV-87, HV-107: the default branch's only
      this.snapFiles.set(H.toHex(id), G.combFiles(state));
      return H.toHex(id);
    }

    /**
     * Keeps this page's copy of a repository current while the user is here
     * (HV-70): HV-108, only its hive and the first part of its list of issues
     * (buzz-index part 0, where new issues and status changes land for its
     * first 448 threads), each subscribed once, within the page's
     * MAX_PAGE_SUBS. Its buzz, honey, later parts and threads are read again
     * when shown. A part not loaded (nobody put it yet) is left until it is: a
     * node can't subscribe to a contract it doesn't have (HV-66). A change
     * comes with the whole new state (`changed`); a saved or kept repository's
     * view shows it at once.
     */
    watch(hive) {
      const k = `${hive.ownerKey}/${hive.name}`;
      const first = (hive.indexParts || []).find((p) => p.part === 0);
      for (const [handle, has, text] of [
        [this.handle(hive.ownerKey, hive.name), true, hive.stateText],
        [this.indexHandle(hive, 0), !!first, first ? first.text : null],
      ]) {
        this.hiveOf.set(handle.idString, k);
        if (has) this.follow(handle, text);
      }
    }

    /**
     * HV-108: a repository view shown again from the page's cached copy reads
     * again what the page doesn't follow (its buzz and honey, the list's
     * parts past part 0, the thread `thread` shown):
     * a followed contract would have dropped the copy on a change, these
     * can't. Resolves to true when something changed: the copy is dropped,
     * and the next loadHive builds it again. (A view that built its copy
     * just now, `hiveBuilds` moved, doesn't ask.)
     */
    async reread(hive, thread = null) {
      if (!hive || hive.kind === "fgit" || !hive.threadParts) return false;
      const k = `${hive.ownerKey}/${hive.name}`;
      if (this.hives.get(k) !== hive) return false; // not the cached copy: as built
      const same = async (handle, text) => this.followed.has(handle.idString) || (await this.optional(handle)).text === (text ?? null);
      // a part list's parts as read, and the next one if the last was full (more may have come)
      const partsSame = async (parts, handleOf, isFull) => {
        const last = parts[parts.length - 1];
        const checks = parts.map((p) => same(p.handle, p.text));
        if (last && isFull(last.records, last.text)) checks.push(same(handleOf(last.part + 1), null));
        return (await Promise.all(checks)).every(Boolean);
      };
      const checks = [ // (the hive itself: loadHive read it again just now when it isn't followed)
        same(this.buzzHandle(hive), hive.buzzText),
        same(this.honeyHandle(hive.ownerKey, hive.name), hive.honeyText),
        partsSame(hive.indexParts || [], (p) => this.indexHandle(hive, p), T.indexFull),
      ];
      if (thread && hive.threadParts.has(thread)) checks.push(partsSame(hive.threadParts.get(thread), (p) => this.threadHandle(hive, thread, p), T.threadFull));
      let unchanged;
      try { unchanged = (await Promise.all(checks)).every(Boolean); } catch { return false; }
      if (unchanged || this.hives.get(k) !== hive) return false;
      this.hives.delete(k);
      return true;
    }

    // writing

    async createHive({ name, description, defaultBranch, swarmOf = null, keepers = [], buzz = null, labels = null }) {
      if (!H.validName(name)) throw new Error(H.NAME_RULE);
      const params = H.params(this.me.key, name);
      const handle = this.client.contract("hive", params);
      // a name taken: this node's list of your repositories, then the network. A network node may not
      // answer for a repository nobody made (HV-66): no answer in time counts as free
      if ((await this.list("hives")).some((x) => x.owner === this.me.key && x.name === name)) throw new Error(`You already have a repository called ${name}.`);
      // HV-90: an empty hive (its header alone, which anyone may put, as zero bytes reads as not
      // there) isn't one you made: only your own meta makes it yours, and the put below merges with it
      const now = (await this.optional(handle)).text;
      if (now !== null && now !== H.emptyState) throw new Error(`You already have a repository called ${name}.`);
      const about = H.encodeAbout({ description, default_branch: defaultBranch, ...(swarmOf ? { swarm_of: swarmOf } : {}), ...(buzz ? { buzz } : {}), ...(labels ? { labels: H.checkLabels(labels) } : {}) });
      const meta = await this.sign(params, { kind: "meta", version: 1, about, ...(keepers.length ? { keepers: [...new Set(keepers)].filter((k) => k !== this.me.key).sort() } : {}) });
      const made0 = `${H.emptyState}${meta}\n`;
      await handle.put(made0);
      this.present(handle);
      this.follow(handle, made0); // HV-87: subscribed from the start, as a viewed one is (HV-70)
      // its issues and pull requests (buzz) and its honey, empty, so they exist from the start: a page
      // that opens the repository finds them instead of waiting on the network for them (HV-66)
      // HV-73: and the first part of its list of issues and pull requests
      const made = { ownerKey: this.me.key, name, buzzSettings: buzz };
      const related = [this.buzzHandle(made), this.honeyHandle(this.me.key, name), this.indexHandle(made, 0)];
      for (const [h, empty] of [[related[0], B.emptyState], [related[1], Y.emptyState], [related[2], T.emptyIndex]]) {
        try { await h.put(empty); this.present(h); } catch (e) { console.warn("Hive: couldn't put an empty contract for the new repository:", e.message); } // the first post or vote puts it
      }
      const hive = { ownerKey: this.me.key, name };
      await this.setListed("hives", hive, true);
      await this.setListed("tended", hive, true);
      return { owner: this.me.id, name };
    }

    /** Adds a bundle to the hive as a new comb and moves its branches. */
    async push(hive, bundle, progress = () => {}, { snapshots = true } = {}) {
      if (!hive.isKeeper) throw new Error("Your key isn't a maintainer of this repository.");
      if (hive.archived) throw new Error("This repository is archived. Its owner can unarchive it in Settings.");
      // HV-113: over a comb's size it goes in chunks, as the git helper's pushes do
      if (bundle.length > limits.maxPagePush) throw new Error(`The bundle is ${mib(bundle.length)}. The page pushes up to ${mib(limits.maxPagePush)} (it reads every object into memory to check it): push it with git and Hive's git helper, which stores a push of any size.`);
      let b = G.parseBundle(bundle);
      if (!hive.store.isEmpty() && b.format !== hive.store.format) throw new Error(`This repository uses ${hive.store.format}; the bundle is ${b.format}.`);
      // the snapshots of the branches it moves: their recent commits (HV-28) are the
      // prerequisites, usually, and what the new snapshots carry on
      for (const r of b.refs) {
        const old = hive.refs.find((x) => x.ref === r.name);
        const snap = old && H.snapOf(hive.records, old.target);
        if (snap) await this.loadSnapshot(hive, snap, progress);
      }
      const missing = await hive.need(() => b.prerequisites.filter((p) => !hive.store.commit(p.id)), progress);
      if (missing.length) throw new Error(`The bundle needs ${missing.length} commit(s) this repository doesn't have, starting with ${missing[0].id.slice(0, 7)}.`);
      const refs = b.refs.filter((r) => H.validRefName(r.name));
      if (!refs.length) throw new Error("The bundle has no branches or tags (only HEAD?). Name a branch: git bundle create push.bundle main");
      progress("Checking the objects…");
      // every object read and checked, without freezing the page; delta bases from pushes not read yet are fetched
      let { idx, thin } = await hive.store.addBundleAsync(bundle, (ids) => hive.need(() => ids.forEach((id) => hive.store.get(id)), progress));
      for (const r of refs) if (!hive.store.has(r.target)) throw new Error(`${r.name} points to an object that isn't in the bundle.`);
      // HV-185: a hive's limits, counted before anything is stored
      const full = H.fullReason(hive.records, this.me.key, refs.map((r) => ({ name: r.name, target: r.target })), 1);
      if (full) throw new Error(full);

      let state, files, listed = null;
      if (bundle.length > limits.maxComb) {
        if (thin) {
          // a chunked push's pack stands alone (chunks.zig): the deltas a thin bundle leans on
          // earlier pushes for are written whole, the rest copied as it is
          progress("Making the bundle stand alone…");
          const whole = G.compactPacks(b.format, [{ pack: bundle.subarray(b.packStart), idx }], b.refs, (id) => hive.store.get(id), null, b.prerequisites);
          bundle = whole.bundle;
          idx = whole.idx;
          b = G.parseBundle(bundle);
          if (bundle.length > limits.maxPagePush) throw new Error(`Made to stand alone, the bundle is ${mib(bundle.length)}: over the ${mib(limits.maxPagePush)} the page pushes. Push it with git and Hive's git helper.`);
        }
        ({ state, files, m: listed } = await this.storeChunked(bundle, b, idx, progress));
      } else {
        progress("Storing the push…");
        state = G.combState(bundle, idx, HIVE_COMB_PAGE);
        files = { bundle, idx, state, older: false };
      }
      const combId = FreenetClient.util.blake3(state);
      const comb = this.client.contract("comb", combId);
      await comb.put(state);
      this.keptLoad = null; // HV-107: a second push may make the keeper keep the repository
      this.combFiles.set(H.toHex(combId), files); // the page made it: no need to fetch it back
      if (listed) this.chunked.set(H.toHex(combId), this.chunkedEntry(H.toHex(combId), comb.idString, listed, idx)); // HV-113

      // a quick-browse snapshot of each pushed branch (HV-09), unless its commit has one: the hive
      // keeps one per commit (the smallest line), so a second would be dropped
      const snaps = [];
      for (const r of snapshots ? refs.filter((x) => x.name.startsWith("refs/heads/") && !H.snapOf(hive.records, x.target)) : []) {
        progress("Storing a snapshot of the branch…");
        try {
          const id = await this.storeSnapshot(hive, r.name, r.target, [{ pack: bundle.subarray(b.packStart), idx }], progress,
            { tags: refs.filter((x) => x.name.startsWith("refs/tags/")).map((x) => x.target) });
          if (id) snaps.push({ target: r.target, id });
        } catch (e) { console.warn("hive: no snapshot:", e.message); } // a push works without one
      }

      progress("Signing on your node…");
      const params = H.params(hive.ownerKey, hive.name);
      const me = this.me.key, combHex = H.toHex(combId);
      // n and seq come from the records read; another push with this key at the same
      // time (a second tab, the git helper) can take the same ones (HV-14)
      const combLine = (recs) => this.sign(params, { kind: "comb", signer: me, n: H.nextN(recs, me), id: combHex, covers: [] });
      // HV-185: the refs in one batch (a fold of the user's when the hive nears its limits)
      const moves = (rs) => rs.map((r) => ({ name: r.name, target: r.target }));
      const refsLine = (recs, rs) => this.signMoves(hive, params, recs, moves(rs), progress);
      const snapLine = (sp) => this.sign(params, { kind: "snap", signer: me, target: sp.target, id: sp.id });
      let send = [await combLine(hive.records)];
      if (refs.length) send.push(await refsLine(hive.records, refs));
      for (const sp of snaps) send.push(await snapLine(sp));

      for (let attempt = 0; ; attempt++) {
        progress(attempt ? "Another push came in at the same time: signing the branches again…" : "Updating the repository…");
        await this.handle(hive.ownerKey, hive.name).update(send.join("\n") + "\n").catch((e) => this.fullError(e, hive, moves(refs), 1));
        const fresh = await this.loadHive(hive.owner, hive.name, { fresh: true });
        // the push and its refs must be there (each the winner of the user's slot); a snap is
        // optional (another one of the same commit can win)
        const kept = fresh.records.some((x) => x.kind === "comb" && x.id === combHex);
        const lost = refs.filter((r) => { const w = H.myWinner(fresh.records, me, r.name); return !w || w.target !== r.target; });
        if (kept && !lost.length) return { comb: combHex, refs: refs.map((r) => shortRef(r.name)), hive: fresh };
        if (!fresh.isKeeper) throw new Error("The repository didn't keep the push. Is your key still a maintainer?");
        if (attempt >= 2) throw new Error(`Someone else is pushing to ${lost.length ? lost.map((r) => shortRef(r.name)).join(", ") : "this repository"} with your key right now. Wait for it to finish, then push again.`);
        // signed again from the records as they are now; the comb is stored already
        const recs = fresh.records;
        send = [];
        if (!kept) send.push(await combLine(recs));
        if (lost.length) send.push(await refsLine(recs, lost));
        for (const sp of snaps) if (!H.snapOf(recs, sp.target)) send.push(await snapLine(sp));
      }
    }

    /**
     * HV-185: the contract refuses a write over either of a hive's limits with the same words ("the
     * hive is full"): rethrown as which one, counted from the hive as it is now (another write may
     * have come in since the page counted). Any other error is rethrown as it is.
     */
    async fullError(e, hive, moves, combs) {
      if (!/the hive is full/.test(e && e.message)) throw e;
      const now = await this.loadHive(hive.owner, hive.name, { fresh: true }).catch(() => hive);
      throw new Error(H.fullMessage(now.records, this.me.key, moves, combs));
    }

    /**
     * HV-113: a bundle over a comb's size, stored as the git helper stores one
     * (src/helper/remote.zig storeChunked): cut by bytes into chunks, then its
     * pack index the same way, each put as a `chunk` contract; every group of
     * up to 8 of them gets its 2 parity chunks (HV-115), put when the group is
     * complete; the comb to list is a manifest naming them all. The cut is the
     * helper's (HiveChunks.cut: full groups of chunks as equal as can be, so
     * parity weighs a quarter and little more), so the same bundle gives the
     * same chunks and manifest as the helper's. Resolves to
     * { state (the manifest comb's), files (its bundle and index), m (the manifest) }.
     */
    async storeChunked(bundle, b, idx, progress = () => {}) {
      const u = FreenetClient.util;
      const plan = C.cut(bundle.length, idx.length, limits.chunkSize);
      if (!plan) throw new Error(`The push is over ${(C.MAX_CHUNKS * C.MAX_CHUNK) / 2 ** 30} GiB: one push holds no more.`);
      const n = plan.chunks.length + plan.ichunks.length;
      const groups = PAR.groupCount(n);
      const put = async (bytes) => {
        const state = C.chunkState(bytes, HIVE_CHUNK_PAGE);
        const id = u.blake3(state);
        await this.client.contract("chunk", id).put(state);
        return { id: H.toHex(id), len: bytes.length };
      };
      const parity = [];
      let acc = null, longest = 0, done = 0;
      const store = async (stream, cuts) => {
        const pieces = [];
        for (const { start, len } of cuts) {
          const bytes = stream.subarray(start, start + len);
          progress(`Storing chunk ${done + 1} of ${n} (${mib(len)})…`);
          pieces.push(await put(bytes));
          const g = PAR.groupOf(n, done), gr = PAR.group(n, g);
          if (done === gr.first) { acc = new PAR.Acc(Math.max(plan.chunks[0].len, plan.ichunks[0].len)); longest = 0; }
          acc.add(done - gr.first, bytes);
          longest = Math.max(longest, len);
          done++;
          if (done < gr.first + gr.len) continue;
          for (const sum of [acc.p, acc.q]) {
            progress(`Storing parity chunk ${parity.length + 1} of ${PAR.GROUP_PARITY * groups} (${mib(longest)})…`);
            parity.push(await put(sum.subarray(0, longest)));
          }
        }
        return pieces;
      };
      const chunks = await store(bundle, plan.chunks), ichunks = await store(idx, plan.ichunks);
      const m = { bundleLen: bundle.length, bundleHash: u.bytesToHex(u.blake3(bundle)), indexLen: idx.length, indexHash: u.bytesToHex(u.blake3(idx)),
        chunks, ichunks, parity, header: bundle.subarray(0, b.packStart) };
      let text;
      try { text = C.write(m); } catch { throw new Error(`The push names over ${C.MAX_HEADER >> 10} KiB of branches, tags and earlier commits: push fewer branches or tags at once.`); }
      progress(`Storing the push's list of its ${n + parity.length} chunks…`);
      const list = C.manifestBundle(text);
      const listIdx = new G.ObjectStore("sha1").addBundle(list).idx;
      const state = G.combState(list, listIdx, HIVE_COMB_PAGE);
      return { state, m, files: { bundle: list, idx: listIdx, state, older: false } };
    }

    /**
     * Several bundles in one go (HV-12): a history in parts, dropped in any
     * order (HV-113: a part over 20 MiB goes in chunks). Pushed one after another in
     * prerequisite order (`orderBundles`), each a normal push with its own
     * refs, so a failure halfway leaves the hive as after the last part that
     * went in. Only the last part stores quick-browse snapshots.
     */
    async pushMany(hive, bundles, progress = () => {}) {
      const parsed = bundles.map((bytes) => ({ bytes, b: G.parseBundle(bytes) }));
      const { order, unplaced } = orderBundles(parsed.map((x) => x.b), (id) => hive.store.has(id) || hive.refs.some((br) => br.target === id));
      const seq = [...order, ...unplaced].map((i) => parsed[i]); // the unplaced last: push() says what they miss
      let h = hive;
      const refs = new Set();
      for (const [i, { bytes }] of seq.entries()) {
        const step = (m) => progress(`Part ${i + 1} of ${seq.length}: ${m}`);
        const res = await this.push(h, bytes, step, { snapshots: i === seq.length - 1 });
        res.refs.forEach((r) => refs.add(r));
        h = res.hive;
      }
      return { pushed: seq.length, refs: [...refs], hive: h };
    }

    /**
     * What compacting would do (HV-07): the pushes it takes, their size, and
     * why it can't, if it can't. All pushes if they fit in one (20 MiB);
     * else the oldest (by n), plus any push their covers would also cover, so
     * the new push covers exactly what it holds. Pushes the contract can't
     * drop (an unknown signer or covers key, HV-06) are left out: they stay.
     *
     * HV-113: a push stored in chunks is left out, and never covered: the
     * new push would have to hold its objects, which don't fit one comb.
     * Covers count per key, up to a push number, so a push that would raise
     * a key's cover to a chunked push's number is left out too: the ones
     * made after it with the same key, and compactions that already cover
     * that far. `chunked` and `held` count the two kinds.
     */
    compactionPlan(hive) {
      if (!hive.isKeeper) return { error: "Only keepers compact." };
      const known = H.knownKeys(hive.records, hive.ownerKey);
      const recs = hive.records.filter((r) => r.kind === "comb");
      const total = new Set(recs.map((r) => r.id)).size; // pushes, not records: one can have two (HV-116)
      const missing = recs.filter((r) => hive.failed && hive.failed.has(r.id));
      if (missing.length) return { error: `${missing.length} of its pushes aren't on the network: compacting would lose them.` };
      // pushes not fetched yet (HV-09): compacting fetches them first; the size is known then
      if (recs.some((r) => !this.combFiles.has(r.id))) {
        return total < 2 ? { error: "There's nothing to compact: one push or none.", take: recs, total } : { take: recs, size: null, total };
      }
      const chunked = recs.filter((r) => this.chunked.has(r.id) || listsChunks(this.combFiles.get(r.id).bundle));
      const isChunked = new Set(chunked);
      // what a push would raise a key's cover to, were it taken
      const reach = (r, key) => Math.max(r.signer === key ? r.n : 0, ...r.covers.filter((e) => e.key === key).map((e) => e.n));
      const holds = (r) => chunked.some((x) => reach(r, x.signer) >= x.n);
      const held = recs.filter((r) => !isChunked.has(r) && holds(r));
      const left = { chunked: chunked.length, held: held.length };
      const droppable = recs.filter((r) => !isChunked.has(r) && !holds(r) && known.has(r.signer) && r.covers.every((e) => known.has(e.key)));
      const size = (set) => set.reduce((n, r) => n + this.combFiles.get(r.id).bundle.length, 0);
      const closure = (set) => {
        const s = new Set(set);
        for (let grew = true; grew;) {
          grew = false;
          const v = { covers: H.coversFor([...s]) };
          for (const r of droppable) if (!s.has(r) && H.covers(v, r)) { s.add(r); grew = true; }
        }
        return [...s];
      };
      // the oldest pushes that fit in one, leaving chunked pushes and those they hold back (HV-113)
      const plain = () => {
        let take = closure(droppable);
        if (size(take) > MAX_COMB) {
          const oldest = [...droppable].sort((a, b) => a.n - b.n || (a.signer < b.signer ? -1 : 1));
          take = [];
          for (let k = 1; k <= oldest.length; k++) {
            const t = closure(oldest.slice(0, k));
            if (size(t) > MAX_COMB) break;
            take = t;
          }
        }
        if (take.length < 2) {
          const error = total < 2 ? "There's nothing to compact: one push or none."
            : chunked.length && droppable.length < 2 ? chunkedRefusal(chunked, held, droppable, total)
            : "No two pushes fit in one push of 20 MiB.";
          return { error, take, size: size(take), total, ...left, reason: chunked.length && droppable.length < 2 ? "chunked" : undefined };
        }
        // never a manifest comb, and never a covers vector that would drop one
        const v = { covers: H.coversFor(take) };
        if (take.some((r) => isChunked.has(r)) || chunked.some((x) => H.covers(v, x))) return { error: "This compaction would drop a push stored in chunks: nothing was changed.", take: [], size: 0, total, ...left };
        return { take, size: size(take), total, ...left };
      };
      const ordinary = plain();
      // HV-136: a push stored in chunks can stay in place while the rest become one, when that leaves fewer
      const inPlace = chunked.length ? this.inPlacePlan(hive, recs, known, total) : null;
      if (inPlace && !inPlace.error) {
        const ordinaryAfter = ordinary.error ? total : total - new Set(ordinary.take.map((r) => r.id)).size + 1;
        if (inPlace.after < ordinaryAfter) return inPlace;
      }
      if (!ordinary.error || !inPlace) return ordinary;
      return { ...ordinary, error: inPlace.error, reason: "chunked" }; // why it couldn't stay in place: the closer answer
    }

    /**
     * HV-136: compaction around a push stored in chunks, as `git hive
     * compact` does it (compact.zig): the push stays where it is, its chunks
     * not stored again, and the pushes beside it become one small push. The
     * kept push is the first coverable chunked push (compactions first, then
     * by number, then by key) with parity, no prerequisites and the
     * repository's object format, that a current maintainer signed (HV-141:
     * a former maintainer's is covered, never kept). The pushes read whole
     * beside it come to at most what the page reads at once (HV-141). The small push holds every object of the
     * pushes it replaces that the kept one doesn't (owner's call 3A: no walk
     * through history); a push stored in chunks among them is read whole, up
     * to what the page reads at once (4B). At most a quarter of the kept push
     * and one comb (2A), else `git hive compact`. Then two records in one
     * update: the small push, and the kept push's id again with covers over
     * everything read.
     *
     * Null when it doesn't apply: no chunked push can stay (one without
     * parity: HV-135's refusal says so), or it would leave as many pushes as
     * there are. `{ error }` when it would apply but the page can't do it.
     * Else the plan: `keep` ({ id, key, bytes }), `take` (every record it
     * covers, the kept one's too), `others`, `replaced` (pushes, each once),
     * `whole` (chunked pushes read whole: { id, key, bytes }), `only` (the
     * small push's objects), `size` (about how big it is: its entries as
     * stored now), `after` (pushes listed afterwards).
     */
    inPlacePlan(hive, recs, known, total) {
      const format = hive.store.format;
      const ids = (rs) => new Set(rs.map((r) => r.id));
      const coverable = recs.filter((r) => known.has(r.signer) && r.covers.every((e) => known.has(e.key)));
      const chunkedOf = (r) => this.chunked.get(r.id);
      const seen = new Set();
      const order = coverable.filter((r) => chunkedOf(r) && !seen.has(r.id) && seen.add(r.id))
        .sort((a, b) => (b.covers.length > 0) - (a.covers.length > 0) || a.n - b.n || (a.signer < b.signer ? -1 : a.signer > b.signer ? 1 : 0));
      const fits = order.map(chunkedOf).filter((ch) => ch.m.parity.length && !ch.head.prerequisites.length && ch.head.format === format);
      // HV-141: the kept push isn't read, only taken at its header's and index's word: one a current
      // maintainer signed (the owner or a keeper, not a retired one), as compact.zig `mayStay`
      const current = new Set(H.keepers(hive.records, hive.ownerKey));
      const keep = fits.find((ch) => coverable.some((r) => r.id === ch.id && current.has(r.signer)));
      if (!keep) {
        return fits.length ? { error: `Push ${fits[0].id.slice(0, 12)}… is stored in chunks by a former maintainer, so it can't stay in place: git hive compact stores everything again as one push.` } : null;
      }
      const others = coverable.filter((r) => r.id !== keep.id);
      const replaced = ids(others).size;
      if (!replaced) return null;
      const short = `push ${keep.id.slice(0, 12)}…`;
      const whole = [];
      for (const id of ids(others.filter(chunkedOf))) {
        const ch = this.chunked.get(id);
        if (ch.m.bundleLen > limits.maxPagePush) {
          return { error: `Push ${id.slice(0, 12)}… is stored in chunks too (${mib(ch.m.bundleLen)}), more than the page reads at once (${mib(limits.maxPagePush)}): only git hive compact can combine them.` };
        }
        whole.push(ch);
      }
      // HV-141: and all of them together, since they're read whole at once
      const wholeBytes = whole.reduce((n, ch) => n + ch.m.bundleLen, 0);
      if (wholeBytes > limits.maxPagePush) {
        return { error: `The pushes stored in chunks beside ${short} come to ${mib(wholeBytes)}, more than the page reads at once (${mib(limits.maxPagePush)}): only git hive compact can combine them.` };
      }
      // the objects the small push holds, each with its size as stored now
      const keptIdx = { idx: G.parseIdx(keep.idx, format) };
      const hashLen = format === "sha256" ? 32 : 20;
      const sizes = new Map();
      const add = (idxBytes, packLen) => {
        const x = G.parseIdx(idxBytes, format);
        const at = Array.from({ length: x.n }, (_, i) => [x.offset(i), i]).sort((a, b) => a[0] - b[0]);
        at.forEach(([off, i], k) => {
          const id = G.hex(x.name(i));
          if (sizes.has(id) || hive.store.findIn(keptIdx, id) >= 0) return;
          sizes.set(id, (k + 1 < at.length ? at[k + 1][0] : packLen - hashLen) - off);
        });
      };
      for (const id of ids(others.filter((r) => !chunkedOf(r)))) {
        const f = this.combFiles.get(id);
        add(f.idx, f.bundle.length - G.parseBundle(f.bundle, true).packStart);
      }
      for (const ch of whole) add(ch.idx, ch.m.bundleLen - ch.m.header.length);
      let size = 0;
      for (const n of sizes.values()) size += n;
      const after = new Set([...recs.filter((r) => !coverable.includes(r)).map((r) => r.id), keep.id]).size + (sizes.size ? 1 : 0);
      if (after >= total) return null;
      const quarter = Math.floor(keep.m.bundleLen / 4);
      if (size > Math.min(quarter, limits.maxComb)) {
        return { error: size > quarter
          ? `What came after ${short} is about ${mib(size)}, over a quarter of its ${mib(keep.m.bundleLen)}: only git hive compact can combine them (it stores everything again as one push).`
          : `What came after ${short} is about ${mib(size)}, over the ${mib(limits.maxComb)} one push holds: only git hive compact can combine them.` };
      }
      return {
        inPlace: true, keep: { id: keep.id, key: keep.key, bytes: keep.m.bundleLen }, take: coverable, others, replaced,
        whole: whole.map((ch) => ({ id: ch.id, key: ch.key, bytes: ch.m.bundleLen })), only: [...sizes.keys()], size, total, after,
      };
    }

    /**
     * Compacts pushes into one (HV-07, DESIGN.md "Compaction"): a bundle with
     * every object of the pushes it takes, checked on its own before it's
     * signed, and a comb record whose covers drop them from the hive.
     */
    async compact(hive, progress = () => {}) {
      await hive.loadAll(progress); // compaction needs every object of the pushes it takes
      const plan = this.compactionPlan(hive);
      if (plan.error) throw new Error(plan.error);
      if (plan.inPlace) return this.compactInPlace(hive, plan, progress);
      progress(`Copying ${plan.take.length} pushes into one…`);
      const files = plan.take.map((r) => this.combFiles.get(r.id));
      const packs = files.map((f) => ({ pack: f.bundle.subarray(G.parseBundle(f.bundle).packStart), idx: f.idx }));
      // the refs it can name: the hive's branches whose commits it holds, else its pushes' own
      const inSet = (target) => packs.some((p) => hive.store.findIn({ idx: G.parseIdx(p.idx, hive.store.format) }, target) >= 0);
      let refs = H.effectiveRefs(hive.records).filter((r) => inSet(r.target)).map((r) => ({ name: r.name, target: r.target }));
      if (!refs.length) refs = files.flatMap((f) => G.parseBundle(f.bundle).refs).filter((r) => inSet(r.target)).slice(0, 1);
      const out = G.compactPacks(hive.store.format, packs, refs, (id) => hive.store.get(id));
      if (out.bundle.length > MAX_COMB) throw new Error(`The compacted push would be ${(out.bundle.length / 1048576).toFixed(1)} MiB, over ${MAX_COMB >> 20} MiB.`);

      progress("Checking every object…");
      const check = new G.ObjectStore();
      await check.addBundleAsync(out.bundle); // inflates and hashes every object; throws if a base is missing
      const want = new Set(files.flatMap((f) => { const x = G.parseIdx(f.idx, hive.store.format); return Array.from({ length: x.n }, (_, i) => G.hex(x.name(i))); }));
      for (const id of want) if (!check.has(id)) throw new Error(`The compacted push lost object ${id.slice(0, 7)}; nothing was changed.`);

      progress("Storing the compacted push…");
      const state = G.combState(out.bundle, out.idx, HIVE_COMB_PAGE);
      const combId = FreenetClient.util.blake3(state);
      const comb = this.client.contract("comb", combId);
      await comb.put(state);

      progress("Signing on your node…");
      const params = H.params(hive.ownerKey, hive.name);
      // n from the hive as it is now: a push made since the page read it keeps its own n,
      // and the covers (from what this page read) don't reach it
      const now = await this.handle(hive.ownerKey, hive.name).getText();
      const n = H.nextN(now ? H.parseState(now) : hive.records, this.me.key);
      const line = await this.sign(params, { kind: "comb", signer: this.me.key, n, id: H.toHex(combId), covers: H.coversFor(plan.take) });

      progress("Updating the repository…");
      await this.handle(hive.ownerKey, hive.name).update(line + "\n");
      const fresh = await this.loadHive(hive.owner, hive.name, { fresh: true });
      if (!fresh.records.some((r) => r.line === line)) throw new Error("The repository didn't keep the compacted push. Is your key still a maintainer?");
      return { before: plan.total, after: fresh.combs.length, took: plan.take.length, size: out.bundle.length, hive: fresh };
    }

    /**
     * HV-136: compacts around a push stored in chunks (`inPlacePlan`). The
     * small push: `compactPacks` over the replaced pushes' packs, only the
     * objects the kept push doesn't hold; a delta whose base is in the kept
     * push is written whole, its base read from the chunks it lies in (a
     * bundle dropped on the page can be thin, 5A). Checked on its own (every
     * object hashed), its prerequisites (the commits its commits name that it
     * doesn't hold) each in the kept push or a push that stays. Then signed:
     * the small push as an ordinary push, the kept push's id above it with
     * covers over everything read (the keeper's one question), both lines in
     * one update, so a cancel or a failure lists nothing.
     */
    async compactInPlace(hive, plan, progress = () => {}) {
      const format = hive.store.format, keep = this.chunked.get(plan.keep.id);
      const short = `push ${plan.keep.id.slice(0, 12)}…`;
      const only = new Set(plan.only);
      let small = null;
      if (only.size) {
        const packs = [], named = [];
        for (const id of new Set(plan.others.map((r) => r.id))) {
          const ch = this.chunked.get(id);
          if (ch) {
            progress(`Reading push ${id.slice(0, 12)}… whole (${mib(ch.m.bundleLen)})…`);
            packs.push({ pack: await this.wholePack(ch, progress), idx: ch.idx });
            named.push(...ch.head.refs);
          } else {
            const f = this.combFiles.get(id), b = G.parseBundle(f.bundle, true);
            packs.push({ pack: f.bundle.subarray(b.packStart), idx: f.idx });
            named.push(...b.refs);
          }
        }
        // the refs it can name: the repository's whose commits it holds, else its pushes' own
        let refs = H.effectiveRefs(hive.records).filter((r) => only.has(r.target)).map((r) => ({ name: r.name, target: r.target }));
        if (!refs.length) refs = named.filter((r) => only.has(r.target)).slice(0, 1);
        if (!refs.length) throw new Error(`No branch or tag names anything that came after ${short}: nothing was changed. Only git hive compact can combine them.`);
        progress(`Copying ${plan.replaced} pushes into one…`);
        const out = await hive.need(() => G.compactPacks(format, packs, refs, (id) => hive.store.get(id), only), progress);

        progress("Checking every object…");
        const check = new G.ObjectStore();
        await check.addBundleAsync(out.bundle); // inflates and hashes every object; throws if a base is missing
        for (const id of only) if (!check.has(id)) throw new Error(`The compacted push lost object ${id.slice(0, 7)}; nothing was changed.`);
        // its prerequisites, each in a push that stays: the kept one, or one this compaction doesn't take
        const prerequisites = [];
        for (const id of only) {
          if (check.get(id).type !== "commit") continue;
          for (const p of check.commit(id).parents) if (!only.has(p) && !prerequisites.some((x) => x.id === p)) prerequisites.push({ id: p, note: "" });
        }
        const taken = new Set(plan.take.map((r) => r.id));
        const stay = [{ idx: G.parseIdx(keep.idx, format) }, ...[...new Set(hive.records.filter((r) => r.kind === "comb" && !taken.has(r.id)).map((r) => r.id))]
          .map((id) => this.chunked.get(id) ? this.chunked.get(id).idx : this.combFiles.get(id).idx).map((idx) => ({ idx: G.parseIdx(idx, format) }))];
        const lost = prerequisites.find((p) => !stay.some((x) => hive.store.findIn(x, p.id) >= 0));
        if (lost) throw new Error(`What came after ${short} needs commit ${lost.id.slice(0, 7)}, which no push that stays holds: nothing was changed. git hive compact --full stores everything again from a full clone.`);
        const bundle = G.concat([G.bundleHeader(format, prerequisites, refs), out.bundle.subarray(G.parseBundle(out.bundle, true).packStart)]);
        const quarter = Math.floor(keep.m.bundleLen / 4);
        if (bundle.length > Math.min(quarter, limits.maxComb)) {
          throw new Error(`What came after ${short} packs to ${mib(bundle.length)}, over ${bundle.length > quarter ? `a quarter of its ${mib(keep.m.bundleLen)}` : `the ${mib(limits.maxComb)} one push holds`}: nothing was changed. Only git hive compact can combine them.`);
        }

        progress("Storing the compacted push…");
        const state = G.combState(bundle, out.idx, HIVE_COMB_PAGE);
        const id = FreenetClient.util.blake3(state);
        await this.client.contract("comb", id).put(state);
        this.combFiles.set(H.toHex(id), { bundle, idx: out.idx, state, older: false });
        small = { id: H.toHex(id), bytes: bundle.length };
      }

      progress("Signing on your node…");
      const params = H.params(hive.ownerKey, hive.name), me = this.me.key;
      // n from the hive as it is now (as compact): the small push first, as an ordinary push (signed
      // without a question); then the kept push's id above it, covering everything read before
      const now = await this.handle(hive.ownerKey, hive.name).getText();
      const n = H.nextN(now ? H.parseState(now) : hive.records, me);
      const lines = small ? [await this.sign(params, { kind: "comb", signer: me, n, id: small.id, covers: [] })] : [];
      const line = await this.sign(params, { kind: "comb", signer: me, n: small ? n + 1 : n, id: plan.keep.id, covers: H.coversFor(plan.take) });
      lines.push(line);

      progress("Updating the repository…");
      await this.handle(hive.ownerKey, hive.name).update(lines.join("\n") + "\n");
      const fresh = await this.loadHive(hive.owner, hive.name, { fresh: true });
      if (!fresh.records.some((r) => r.line === line)) throw new Error("The repository didn't keep the compaction. Is your key still a maintainer?");
      return { before: plan.total, after: fresh.combs.length, took: plan.replaced, size: small ? small.bytes : 0, kept: plan.keep, small: !!small, hive: fresh };
    }

    /**
     * Copies a hive an older release made into the current hive contract: its
     * signed records as they are (signatures cover the hive's params, not the
     * contract), which the current contract checks. Needs no key.
     */
    async moveHive(hive) {
      if (!hive.olderVersion) return hive;
      await hive.loadAll();
      // pushes an older comb contract holds: the same state, at the current one's address
      for (const c of hive.combs) {
        const files = this.combFiles.get(c.id);
        if (!files || !files.older) continue;
        const comb = this.client.contract("comb", H.fromHex(c.id));
        await comb.put(files.state);
        files.older = false;
      }
      // and the snapshots this page read from one (HV-133): they're combs too
      for (const id of hive.store.loadedSnaps) {
        const files = this.snapFiles.get(id);
        if (!files || !files.older) continue;
        await this.client.contract("comb", H.fromHex(id)).put(files.state);
        files.older = false;
      }
      // HV-185: the current contract keeps 32 snapshots: an older state with more moves without the rest
      if (hive.olderVersion !== "combs") await this.handle(hive.ownerKey, hive.name).put(H.movableState(hive.stateText));
      // HV-156: its pushes are under the current code now: asked first from here on, and the banner goes
      const cur = this.client.contract("comb", new Uint8Array(32)).codeHash;
      if (cur) { const hex = H.toHex(cur); this.combCodeOf.set(`${hive.ownerKey}/${hive.name}`, hex); this.combCodeLast = hex; }
      hive.olderVersion = null;
      this.summaryCache.delete(`${hive.ownerKey}/${hive.name}`); // HV-197: Home's checklist reads it again
      return this.loadHive(hive.owner, hive.name, { fresh: true });
    }

    /** The repository's records as the network has them now: the page's copy may miss what others did since it was read. */
    async freshRecords(hive) {
      const now = await this.handle(hive.ownerKey, hive.name).getText();
      return now ? H.parseState(now) : hive.records;
    }

    /**
     * The maintainers that saving `keepers` would remove (HV-18), each with how
     * many of their pushes this page hadn't seen. Those are kept (saveSettings
     * caps from the fresh state); only a push in flight while saving can be lost.
     */
    async removals(hive, keepers) {
      const recs = await this.freshRecords(hive);
      const keep = new Set(keepers);
      return H.keepers(recs, hive.ownerKey).filter((k) => k !== hive.ownerKey && !keep.has(k))
        .map((key) => ({ key, name: this.personName(key), unseen: Math.max(0, H.nextN(recs, key) - H.nextN(hive.records, key)) }));
    }

    /** `archived` and `movedTo` (HV-20) stay as they are when not given. */
    async saveSettings(hive, { description, defaultBranch, keepers, archived = hive.archived, movedTo = hive.movedTo, labels = hive.labels || H.STARTER_LABELS }) {
      if (!hive.isOwner) throw new Error("Only the owner changes a repository's settings.");
      // HV-72: every save writes the tags, the starter set on the first one (same ids), so tags set before keep their meaning
      const tags = H.checkLabels(labels);
      await this.filled(hive); // the buzz's mods follow the keepers (syncMods)
      const keys = [...new Set(keepers)].filter((k) => k !== hive.ownerKey).sort();
      if (keys.length > 32) throw new Error("At most 32 maintainers.");
      // Removed keepers keep the combs they added so far (HV-18): caps, keepers
      // and the meta version come from the hive as it is now, not as this page
      // read it, so a push the page hadn't seen isn't dropped.
      const recs = await this.freshRecords(hive);
      const now = H.meta(recs);
      const retired = new Map((now ? now.retired : []).map((r) => [r.key, r.cap]));
      for (const k of H.keepers(recs, hive.ownerKey)) {
        if (k === hive.ownerKey || keys.includes(k)) continue;
        retired.set(k, H.nextN(recs, k) - 1);
      }
      for (const k of keys) retired.delete(k);
      // HV-199: a maintainer taken out takes their seals' weight with them: first the owner's
      // checkpoints of what's accepted now (each guarded branch), so no branch goes back
      const removing = H.keepers(recs, hive.ownerKey).some((k) => k !== hive.ownerKey && !keys.includes(k));
      if (removing && AC() && SL()) {
        const st = await this.policyRead(hive);
        if (st && st.on) {
          if (st.unknown) throw new Error("The owner's seal contract can't be read now, so the guarded branches can't be checkpointed before the maintainer goes: try again in a minute.");
          await this.sealMet(hive, st);
        }
      }
      const meta = await this.sign(H.params(hive.ownerKey, hive.name), {
        kind: "meta", version: (now ? now.version : 0) + 1, keepers: keys,
        retired: [...retired].sort(([a], [b]) => (a < b ? -1 : 1)).map(([key, cap]) => ({ key, cap })),
        about: H.encodeAbout({
          ...(hive.aboutExtra || {}), // fields a newer page wrote: kept
          description, default_branch: defaultBranch, ...(hive.topics && hive.topics.length ? { topics: hive.topics } : {}),
          ...(hive.swarmOf ? { swarm_of: hive.swarmOf } : {}), ...(hive.buzzSettings ? { buzz: hive.buzzSettings } : {}),
          ...(archived ? { archived: true } : {}), ...(movedTo ? { moved_to: { owner: movedTo.owner, name: movedTo.name } } : {}),
          labels: tags,
        }),
      });
      await this.handle(hive.ownerKey, hive.name).update(meta + "\n");
      try {
        await this.syncMods(hive, keys);
      } catch (e) {
        throw new Error(`Settings saved, but the issue moderators weren't updated (${e.message}). Save again to retry.`);
      }
      return this.loadHive(hive.owner, hive.name, { fresh: true });
    }

    /**
     * One bundle with every object and branch of the hive (HV-19), for
     * `git clone repo.bundle`: no shell, no curl, any git (Windows too). Built
     * like a compaction (every push's pack, objects copied once), with no size
     * cap since it's never stored. HEAD names the default branch, so the clone
     * checks it out.
     */
    async wholeBundle(hive, progress = () => {}) {
      if (!hive.combs.length) throw new Error("Nothing has been pushed to this repository yet.");
      await hive.loadAll(progress);
      if (hive.failed && hive.failed.size) throw new Error(`${hive.failed.size} of this repository's pushes can't be fetched from the network right now, so the bundle would miss commits. Try again later.`);
      progress(`Packing ${hive.combs.length === 1 ? "the push" : `${hive.combs.length} pushes`} into one bundle…`);
      const packs = [];
      for (const c of this.combOrderOf(hive)) {
        const ch = this.chunked.get(c.id), f = this.combFiles.get(c.id);
        if (!ch) { packs.push({ pack: f.bundle.subarray(G.parseBundle(f.bundle).packStart), idx: f.idx }); continue; }
        // HV-113: a push stored in chunks is read whole, when the page can hold it
        if (ch.m.bundleLen > limits.maxPagePush) throw new Error(`A push of this repository is stored in chunks (${mib(ch.m.bundleLen)}), too much for the page to pack into one bundle. Clone it with git and Hive's git helper, or with the script below.`);
        packs.push({ pack: await this.wholePack(ch, progress), idx: ch.idx });
      }
      // a branch whose commit no push holds (HV-18) is left out
      const refs = H.effectiveRefs(hive.records).filter((r) => hive.store.has(r.target)).map((r) => ({ name: r.name, target: r.target }));
      if (!refs.length) throw new Error("This repository has no branches to download.");
      const def = hive.branch();
      const head = def && hive.store.has(def.target) ? [{ name: "HEAD", target: def.target }] : [];
      return G.compactPacks(hive.store.format, packs, [...head, ...refs], (id) => hive.store.get(id)).bundle;
    }

    /** A fork: a new hive of the user's that lists the same combs and branches. */
    async swarm(hive) {
      return this.copyHive(hive, hive.name, { description: hive.description, defaultBranch: hive.defaultBranch, swarmOf: { owner: hive.ownerKey, name: hive.name } });
    }

    /**
     * Your own hive under a new name (HV-20): a copy listing the same pushes,
     * branches, tags and snapshots (nothing uploaded again), with the same
     * maintainers and settings, not marked a fork. With `markMoved`, the old
     * hive's settings then say it moved there. Issues stay with the old hive.
     */
    async rename(hive, newName, { markMoved = true } = {}) {
      if (!hive.isOwner) throw new Error("Only the owner can copy a repository to a new name.");
      if (newName === hive.name) throw new Error("That's its name already.");
      const made = await this.copyHive(hive, newName, {
        description: hive.description, defaultBranch: hive.defaultBranch, swarmOf: hive.swarmOf,
        keepers: hive.keepers.map((k) => k.key), buzz: hive.buzzSettings, labels: hive.labelsSet,
      });
      if (markMoved) {
        await this.saveSettings(hive, { description: hive.description, defaultBranch: hive.defaultBranch, keepers: hive.keepers.map((k) => k.key), movedTo: { owner: this.me.key, name: newName } });
      }
      return made;
    }

    /** A new hive of the user's called `name`, listing `hive`'s combs, refs and snapshots. */
    async copyHive(hive, name, about) {
      const made = await this.createHive({ name, ...about });
      const params = H.params(this.me.key, name);
      const lines = [];
      let n = 0;
      // the new hive's pushes are the old one's, which may not be on this node: they don't count as
      // pushes for the keeper to keep it (HV-106, HV-107)
      for (const c of this.combOrderOf(hive)) lines.push(await this.sign(params, { kind: "comb", signer: this.me.key, n: ++n, id: c.id, covers: [] }, null, { keep: false }));
      // HV-185: every branch and tag in one batch; a new hive has no branch to keep
      const entries = hive.refs.map((b) => ({ name: b.ref, seq: 1, target: b.target })).sort((x, y) => (x.name < y.name ? -1 : 1));
      if (entries.length) lines.push(await this.sign(params, { kind: "refs", signer: this.me.key, gen: 1, entries }, { lines: [], approve: "Move branch" }));
      for (const b of hive.refs) {
        const snap = H.snapOf(hive.records, b.target);
        if (snap) lines.push(await this.sign(params, { kind: "snap", signer: this.me.key, target: b.target, id: snap }, null, { keep: false }));
      }
      if (lines.length) await this.handle(this.me.key, name).update(lines.join("\n") + "\n");
      return made;
    }

    async setTended(hive, on) {
      if (hive.kind === "fgit") { // HV-71: a list of its own, one item per prefix (older pages read "tended" as hive params)
        if (on) await this.keeper.sendText(`add fgit ${hive.prefix}/${hive.label}`);
        else {
          const [text] = await this.keeper.sendText("list fgit");
          for (const item of text.split("\n").filter(Boolean)) {
            const x = parseFgitItem(item);
            if (x && x.prefix === hive.prefix) await this.keeper.sendText(`remove fgit ${item}`);
          }
        }
        hive.tended = on;
        // Home shows it at once, from the view's copy
        if (on) this.summaryCache.set(`f:${hive.prefix}`, { at: Date.now(), summary: this.repoSummary(hive.prefix, hive.label, hive.name, hive.description, hive.ownerKey) });
        return;
      }
      const was = this.isWatched(hive.ownerKey, hive.name);
      await this.setListed("tended", hive, on);
      hive.tended = on;
      if (on) this.watch(hive);
      // HV-93: saved is watched (unless you stopped watching it); from now, as Watch does
      const watched = this.isWatched(hive.ownerKey, hive.name);
      if (watched !== null) hive.watched = watched;
      if (watched && was === false) this.queueMark("h", this.hiveTag(hive.ownerKey, hive.name), Math.floor(Date.now() / 1000));
      if (!watched && this.inboxState) this.inboxState.items = this.inboxState.items.filter((x) => !(x.ownerKey === hive.ownerKey && x.name === hive.name));
    }

    // ---- buzz: issues and pollen (HV-08, src/contracts/buzz.zig) ----

    buzzParams(hive) {
      const s = hive.buzzSettings || { difficulty: 0, series: 0 };
      return B.params(H.params(hive.ownerKey, hive.name), s.difficulty, s.series);
    }

    buzzHandle(hive) { return this.client.contract("buzz", this.buzzParams(hive)); }

    /**
     * The hive's threads and moderation. A buzz that can't be read is a
     * problem, not an error; one the network doesn't have (yet), or that
     * didn't arrive in time, is an empty one (HV-66): `buzzLate` says which.
     */
    async loadBuzz(hive, { fresh = false } = {}) {
      let text = null;
      try {
        const got = await this.optional(this.buzzHandle(hive), { fresh, fill: B.emptyState }); // HV-69: missing: put it once; HV-108: not followed
        text = got.text;
        hive.buzzText = text;
        hive.buzzLoaded = text !== null; // watched only once it exists
        hive.buzzLate = got.late;
        this.setBuzz(hive, text);
        await this.loadProfiles(hive.buzzRecords.filter((r) => r.kind === "post").map((r) => r.author));
      } catch (e) {
        hive.problems.push(`its issues and pollen: ${e.message}`);
        this.setBuzz(hive, null);
      }
    }

    setBuzz(hive, text) {
      hive.buzzRecords = text ? B.parseState(text) : [];
      hive.buzzFull = text ? T.buzzFull(hive.buzzRecords, text) : false; // HV-73: its threads continue in buzz-threads
      this.setThreads(hive);
    }

    // ---- HV-73: buzz-index and buzz-thread (web/threads.js), past the buzz's limit ----

    /**
     * HV-160: an index part, read from and written to both of its instances during the change-over:
     * today's code's and 1.1.0–1.3.2's (buzz-index-v1, embedded), which 1.3.x pages and helpers
     * read and write. One signed line fits both (a record is signed for the contract's type and
     * params, not its code). See `dualIndex`.
     */
    indexHandle(hive, part) { return this.indexPartHandle(this.buzzParams(hive), part); }

    /** HV-160: `indexHandle` by the buzz's params. */
    indexPartHandle(bp, part) {
      const params = T.indexParams(bp, part);
      const current = this.client.contract(T.INDEX_TYPE, params);
      let v1 = null;
      try { v1 = this.client.contract(T.INDEX_V1_TYPE, params); } catch { /* a client without it (a test): today's only */ }
      return v1 ? this.dualIndex(current, v1, params) : current;
    }

    /**
     * HV-160: a handle over an index part's two instances. Reads ask both at once and merge what
     * came (HV-154's rule: never today's first and the old one after, since on a network node a
     * contract nobody put isn't answered); once one has answered, the other gets INDEX_GRACE_MS.
     * "Not there" from both is null; no answer from either is a timeout, as one contract's. When
     * only the old instance has the part (a repository from before 1.3.3), it is put into today's
     * once per page, so the keeper (which follows today's) and the next reads find it. Puts go to
     * both (the old one gets only the kinds it reads, `T.forV1`); the subscription is today's.
     */
    dualIndex(current, v1, params) {
      const model = this;
      const dec = new TextDecoder();
      const textOf = (x) => (typeof x === "string" ? x : x ? dec.decode(x) : x);
      return {
        kind: current.kind, idString: current.idString, id: current.id, codeHash: current.codeHash, current, v1,
        getText(opts) {
          return new Promise((resolve, reject) => {
            const got = [undefined, undefined]; // undefined: pending; null: not there; text; or an Error
            let left = 2, timer = null, done = false;
            // HV-178: what to write, once both have answered or failed (not when the grace ran out
            // with one still on its way): the old part copied into today's when today's has none
            // (not there, or no answer: a network node doesn't answer for a contract nobody put),
            // healed when both have it; never a copy because today's was only slower
            const decide = () => {
              const [now, old] = got;
              if (typeof old !== "string") return;
              model.v1Texts.set(current.idString, old);
              if (typeof now === "string") model.healIndex(current, v1, now, old, params);
              else model.migrateIndex(current, old);
            };
            const finish = () => {
              if (done) return;
              done = true;
              clearTimeout(timer);
              const old = got[1];
              if (typeof old === "string") model.v1Texts.set(current.idString, old);
              const texts = got.filter((x) => typeof x === "string");
              if (texts.length) return resolve(texts.length === 1 ? texts[0] : T.mergeIndexTexts(texts));
              if (got.some((x) => x === null)) return resolve(null);
              const errs = got.filter((x) => x instanceof Error);
              if (errs.length === 2) return reject(errs.find((e) => e.timedOut) || errs[0]);
              resolve(null);
            };
            const settle = (i, x) => {
              got[i] = x;
              if (--left === 0) { decide(); return finish(); }
              if (!timer && typeof x === "string") timer = setTimeout(finish, INDEX_GRACE_MS);
            };
            [current, v1].forEach((h, i) => h.getText(opts).then((t) => settle(i, t), (e) => settle(i, e instanceof Error ? e : new Error(String(e)))));
          });
        },
        async get(opts) {
          const t = await this.getText(opts);
          return t === null ? null : new TextEncoder().encode(t);
        },
        async put(state, o) {
          const text = textOf(state);
          const [a, b] = await Promise.allSettled([current.put(text, o), v1.put(T.forV1(text))]);
          if (b.status === "rejected") console.warn("Hive: couldn't write the list for 1.3.x pages too:", b.reason && b.reason.message);
          if (a.status === "rejected") throw a.reason;
          return a.value;
        },
        async update(delta) {
          // a delta of lines: today's takes them all, the old one the kinds it reads (if any)
          const lines = textOf(delta).split("\n").filter(Boolean);
          const old = lines.filter((l) => T.V1_KINDS.includes(l.slice(0, l.indexOf(" "))));
          const [a, b] = await Promise.allSettled([current.update(lines.join("\n") + "\n"), old.length ? v1.update(old.join("\n") + "\n") : Promise.resolve()]);
          if (b.status === "rejected") console.warn("Hive: couldn't write the list for 1.3.x pages too:", b.reason && b.reason.message);
          if (a.status === "rejected") throw a.reason;
          return a.value;
        },
        subscribe(cb) {
          // today's instance only (the keeper's too: one subscription per part, as before); a change
          // comes merged with the old instance's state as last read, so the page's copy keeps both
          return current.subscribe((u) => {
            const old = model.v1Texts.get(current.idString);
            const now = u && u.state && u.state.length ? textOf(u.state) : null;
            cb(now !== null && old ? { ...u, state: T.mergeIndexTexts([now, old]) } : u);
          });
        },
      };
    }

    /**
     * HV-160: both instances of an index part answered and each lacks lines the other has (a 1.3.x
     * page's or helper's open or head is only in the old one; a write to it that failed, only in
     * today's): the merged part is put into the one that lacks them, once per page per
     * difference, in the background, so the keeper's copy (today's) and 1.3.x readers' both list
     * every issue.
     */
    healIndex(current, v1, now, old, params) {
      const lines = (t) => new Set(t.slice(T.emptyIndex.length).split("\n").filter(Boolean));
      const a = lines(now), b = lines(old);
      const toNow = [...b].some((l) => !a.has(l));
      const toOld = [...a].some((l) => !b.has(l) && T.V1_KINDS.includes(l.slice(0, l.indexOf(" "))));
      if (!toNow && !toOld) return;
      const key = `${current.idString}|${a.size}|${b.size}`;
      if (this.healed.has(key)) return;
      this.healed.add(key);
      let merged;
      try { merged = T.canonical(T.INDEX_TYPE, H.toHex(params.subarray(0, 32)), [...a, ...b]); } catch (e) { return console.warn("Hive: the list's two contracts don't merge:", e.message); }
      const warn = (e) => console.warn("Hive: couldn't bring the list's contracts together:", e && e.message);
      if (toNow) current.put(merged).then(() => this.present(current), warn);
      if (toOld) v1.put(T.forV1(merged)).catch(warn);
    }

    /** HV-160: an index part only the old instance had, put into today's once per page (in the background). */
    migrateIndex(current, oldText) {
      if (this.migrated.has(current.idString)) return;
      this.migrated.add(current.idString);
      current.put(oldText).then(() => this.present(current), (e) => {
        this.migrated.delete(current.idString);
        console.warn("Hive: couldn't copy the list of issues to its new contract:", e.message);
      });
    }
    threadHandle(hive, thread, part) { return this.client.contract(T.THREAD_TYPE, T.threadParams(this.buzzParams(hive), thread, part)); }

    /**
     * A contract's parts, 0, 1, … while the one read is full (a part that
     * may not exist is looked up once, past a full one; misses are
     * remembered, HV-69). Each read part is tied to the hive; part 0 is
     * followed with `follow0` (HV-70, HV-108: the list of issues' first part
     * only), so a change there shows on its view. { parts: [{ part, text, records,
     * handle }], late } (late: part 0 didn't answer in time).
     */
    async readParts(hive, handleOf, parse, isFull, { fresh = false, fill = null, max = 256, follow0 = false, onPart = null } = {}) {
      const parts = [];
      for (let part = 0; part < max; part++) {
        const handle = handleOf(part);
        this.hiveOf.set(handle.idString, `${hive.ownerKey}/${hive.name}`);
        const got = await this.optional(handle, { fresh, fill: part === 0 ? fill : null, follow: follow0 && part === 0 });
        if (got.text === null) return { parts, late: part === 0 && got.late };
        const records = parse(got.text);
        parts.push({ part, text: got.text, records, handle });
        if (!isFull(records, got.text)) break;
        // HV-164: a full part, so another may follow: the parts so far, for a view that shows them meanwhile
        if (onPart && part + 1 < max) await onPart(parts.slice());
      }
      return { parts, late: false };
    }

    /** The index's parts: the list of threads past the buzz, with their status and tags (heads). Part 0 is put once if missing (HV-69). */
    async loadIndex(hive, { fresh = false, progressive = false } = {}) {
      const authors = (parts) => parts.flatMap((p) => p.records.filter((r) => r.kind === "open").map((r) => r.author));
      // HV-164: on a hive's first load, the list shows from part 0 while later parts come: each full
      // part read is published (indexParts, the threads) and `indexStep` settles, so a list view
      // draws again; `indexMore` is true until the last part is in. A later read (after a write)
      // swaps the parts at the end only, so a list never shrinks while it reads again.
      const publish = progressive ? async (parts) => {
        if (!hive.indexMore) await this.loadProfiles(authors(parts)); // part 0's names, before the list first shows
        else this.loadProfiles(authors(parts.slice(-1))).catch(() => {});
        hive.indexParts = parts;
        hive.indexMore = true;
        this.setThreads(hive);
        this.indexStepped(hive);
        if (hive.indexFirstDone) hive.indexFirstDone();
      } : null;
      try {
        const { parts, late } = await this.readParts(hive, (p) => this.indexHandle(hive, p), T.parseIndexState, T.indexFull, { fresh, fill: T.emptyIndex, max: 0x10000, follow0: true, onPart: publish });
        await this.loadProfiles(authors(parts));
        hive.indexParts = parts;
        hive.indexLate = late;
        this.setThreads(hive);
      } catch (e) {
        hive.problems.push(`its list of issues and pull requests: ${e.message}`);
        hive.indexParts = [];
        this.setThreads(hive);
      } finally {
        if (progressive) { hive.indexMore = false; this.indexStepped(hive); }
      }
    }

    /** HV-164: a list view waiting on `hive.indexStep` hears that the index's parts moved on (a part came, or the last). */
    indexStepped(hive) {
      const done = hive.indexStepDone;
      hive.indexStep = new Promise((r) => { hive.indexStepDone = r; });
      if (done) done();
    }

    /** The newest mods record among the buzz and the parts read: the parts hold copies of the buzz's own (one signature for all). */
    newestMods(hive) {
      let best = B.modsOf(hive.buzzRecords || []);
      const consider = (recs) => {
        for (const r of recs) if (r.kind === "mods" && r.version > best.version && !r.mods.includes(hive.ownerKey) && !r.banned.includes(hive.ownerKey)) best = r;
      };
      for (const p of hive.indexParts || []) consider(p.records);
      for (const parts of (hive.threadParts || new Map()).values()) for (const p of parts) consider(p.records);
      return best;
    }

    /** A thread whose opening post is in the old buzz. */
    isOldThread(hive, id) {
      return (hive.buzzRecords || []).some((r) => r.kind === "post" && r.id === id && !r.thread);
    }

    /**
     * The repository's issues and pull requests, one list, newest first
     * (HV-73): the old buzz's threads and every index part's opens. A thread
     * whose parts were read (its view) is the thread itself, posts and all:
     * it's right where its head in the index disagrees. One read only from
     * the index shows its open's title and its head's status and tags.
     */
    setThreads(hive) {
      if (!hive.threadParts) return;
      const mods = this.newestMods(hive);
      const isMod = (k) => k === hive.ownerKey || mods.mods.includes(k);
      const banned = (k) => mods.banned.includes(k); // filtered here until the parts get the newest mods (step 3b)
      const seen = new Set(), posts = [];
      const add = (r) => { if (r.kind === "post" && !seen.has(r.line) && !banned(r.author)) { seen.add(r.line); posts.push(r); } };
      (hive.buzzRecords || []).forEach(add);
      for (const parts of hive.threadParts.values()) for (const p of parts) p.records.forEach(add);
      const labels = hive.labels || H.STARTER_LABELS;
      const threads = B.threads([...(mods.line ? [mods] : []), ...posts], { owner: hive.ownerKey, keepers: hive.keepers.map((k) => k.key), labels });
      // HV-178: the union of a part's two instances, hides and the newest bans applied across it
      const shown = hive.indexShown = T.shownParts(hive.indexParts, isMod, banned);
      const opens = new Map(); // thread -> its opens (anyone may sign one naming a public thread id)
      for (const p of shown) for (const r of p.records) {
        if (r.kind !== "open" || banned(r.author)) continue;
        if (!opens.has(r.thread)) opens.set(r.thread, []);
        opens.get(r.thread).push({ ...r, part: p.part });
      }
      const loaded = new Map(threads.map((t) => [t.id, t]));
      // who wrote a thread: its opening post when read; else its opens' one author (two: nobody, as the contract)
      const authorOf = (id) => {
        if (loaded.has(id)) return loaded.get(id).author;
        const os = opens.get(id) || [];
        return os.length && os.every((o) => o.author === os[0].author) ? os[0].author : null;
      };
      const heads = T.headsOf(shown, isMod, authorOf);
      const titles = T.titlesOf(shown, isMod, authorOf, banned); // HV-160: edited titles
      const fromHead = (h) => ({ status: h.status, statusBy: h.signer, labels: B.knownLabels(labels, h.tags) });
      const out = [];
      for (const t of threads) {
        const old = this.isOldThread(hive, t.id);
        const read = (hive.threadParts.get(t.id) || []).length > 0;
        // an old thread whose buzz filled: its status moves on in orphan heads, while its parts aren't read
        const item = { ...t, old, ownTitle: t.title, claims: (opens.get(t.id) || []).filter((o) => o.author !== t.author) };
        if (old && !read && heads.has(t.id)) Object.assign(item, fromHead(heads.get(t.id)));
        // HV-180: a title the owner or a mod gave another's thread stands over the author's own
        const kt = !old && titles.get(t.id);
        if (kt && isMod(kt.signer) && kt.signer !== t.author) {
          const shownTitle = T.decodeTitle(kt.title);
          if (shownTitle && shownTitle !== t.title) Object.assign(item, { title: shownTitle, retitledBy: kt.signer });
        }
        out.push(item);
      }
      for (const [id, os] of opens) {
        if (loaded.has(id)) continue;
        const o = [...os].sort((a, b) => a.time - b.time || (a.line < b.line ? -1 : 1))[0];
        const h = heads.get(id), kt = titles.get(id);
        out.push({
          id, kind: o.type, type: o.type, title: T.decodeTitle(kt ? kt.title : o.title), body: "", author: o.author, time: o.time,
          ownTitle: null, ...(kt && isMod(kt.signer) && kt.signer !== o.author ? { retitledBy: kt.signer } : {}), // HV-180
          status: "open", statusBy: null, labels: B.knownLabels(labels, o.tags), ...(h ? fromHead(h) : {}),
          posts: [], events: [], comments: 0, edited: false, indexOnly: true, missing: hive.threadMissing.has(id),
          claimed: new Set(os.map((x) => x.author)).size > 1, claims: [],
        });
      }
      out.sort((a, b) => B.order(b, a));
      Object.assign(hive, {
        buzzMods: mods, heads, opens, titles,
        buzz: out.filter((t) => t.kind === "issue"), pollen: out.filter((t) => t.kind === "pollen"),
        isMod: mods.mods.includes(this.me.key), canModerate: hive.isOwner || mods.mods.includes(this.me.key),
        banned: mods.banned.includes(this.me.key),
      });
    }

    /**
     * A thread's parts (its view): a new thread's always; an old one's when
     * its buzz is full or the index has its status, else in the background
     * (its comments go to the buzz while it has room, so there's rarely
     * anything), showing when found. Read once per Hive unless `fresh`.
     */
    loadThread(hive, id, { fresh = false } = {}) {
      if (!hive || hive.kind === "fgit" || !hive.threadParts || !H.isHex(id, 64)) return Promise.resolve();
      hive.threadLoads ??= new Map(); // one read per thread at a time: a view and a change share it
      if (!fresh && hive.threadLoads.has(id)) return hive.threadLoads.get(id);
      const p = this.readThread(hive, id, fresh);
      hive.threadLoads.set(id, p);
      p.catch(() => { if (hive.threadLoads.get(id) === p) hive.threadLoads.delete(id); });
      return p;
    }

    async readThread(hive, id, fresh) {
      await this.filled(hive);
      const old = this.isOldThread(hive, id);
      // a thread the index doesn't list (yet, or any more: its open pushed out) is still read: its address names it
      const read = async () => {
        const { parts } = await this.readParts(hive, (p) => this.threadHandle(hive, id, p), T.parseThreadState, T.threadFull, { fresh, max: 256 });
        await this.loadProfiles(parts.flatMap((p) => p.records.filter((r) => r.kind === "post").map((r) => r.author)));
        hive.threadParts.set(id, parts);
        if (!old && !parts.length) hive.threadMissing.add(id); else hive.threadMissing.delete(id);
        this.setThreads(hive);
        return parts;
      };
      if (old && !hive.buzzFull && !hive.heads.has(id)) {
        hive.threadParts.set(id, []);
        read().then((parts) => { if (parts.length) { this.afterThread(hive, id); this.onChange(hive); } }, () => {});
        return;
      }
      try { await read(); } catch (e) { hive.threadParts.set(id, []); hive.problems.push(`this thread: ${e.message}`); return; }
      this.afterThread(hive, id);
    }

    /**
     * HV-73 step 3b, the page's duties to the parts it read: each gets the
     * newest mods record if it lacks it (a removed mod's older record would
     * let them hide there), and a thread two opens claim has its part 0 read,
     * so the list shows its real author's status. In the background.
     */
    afterFill(hive) {
      if (hive.kind === "fgit" || !hive.indexParts) return;
      this.pushMods(hive, hive.indexParts);
      for (const [id, os] of hive.opens) {
        if (new Set(os.map((o) => o.author)).size > 1 && !hive.threadParts.has(id)) {
          this.loadThread(hive, id).then(() => this.onChange(hive), () => {});
        }
      }
    }

    /** After a thread's parts are read: the newest mods there, your own open put again if the index lost it, its head made right. */
    afterThread(hive, id) {
      this.pushMods(hive, hive.threadParts.get(id) || []);
      (async () => {
        await this.reputOpen(hive, id);
        await this.syncHead(hive, id);
        await this.syncTitle(hive, id).catch((e) => console.warn("Hive: couldn't write the thread's title to the list:", e.message)); // HV-160
      })().catch((e) => console.warn("Hive: couldn't bring a thread's entry in the list up to date:", e.message));
    }

    /** The newest mods line, if `records` (a part's) don't have it or a newer one. */
    modsLineFor(hive, records) {
      const m = hive.buzzMods || this.newestMods(hive);
      if (!m.line) return null;
      const have = records.find((r) => r.kind === "mods");
      return have && have.version >= m.version ? null : m.line;
    }

    /** Copies the newest mods record into parts that lack it (a delta: no signature, it's the owner's own). */
    pushMods(hive, parts) {
      for (const p of parts) {
        const line = this.modsLineFor(hive, p.records);
        if (!line || !p.handle) continue;
        const key = `${p.handle.idString}:${hive.buzzMods.version}`;
        if (this.modsPushed.has(key)) continue;
        this.modsPushed.add(key);
        p.handle.update(line + "\n").catch((e) => { this.modsPushed.delete(key); console.warn("Hive: couldn't copy the moderators to a part:", e.message); });
      }
    }

    /**
     * A record signed by your key for a contract of `type` with `params`.
     * `keep: false` (HV-108): the node may not hold that contract yet, so the
     * keeper mustn't subscribe to it (it would hold the signature back while
     * the node fetches it): an index part this page hasn't read.
     */
    async signFor(type, params, unsigned, { keep = true } = {}) {
      this.mustHaveKey();
      const [line] = await this.askKeeper(this.keeper, `sign${keep ? "" : " nokeep"}\n${type}\n${H.toHex(params)}\n${unsigned}`);
      return line;
    }

    /** Puts `lines` (with the newest mods if the part lacks it) and reads the part back: its records, or null. */
    async putLines(hive, handle, empty, parse, records, lines) {
      const mods = this.modsLineFor(hive, records);
      // the part as this page knows it, with the new lines, in the contract's own order: a node that
      // doesn't have the part yet checks the put as it is, and the contracts take only canonical
      // states (a mods line ahead of a post was refused); with the part's own records, so a line that
      // needs them (a mod's hide needs the part's mods record) isn't dropped by the ordering
      const type = empty === T.emptyThread ? T.THREAD_TYPE : T.INDEX_TYPE;
      await handle.put(T.canonical(type, hive.ownerKey, [...records.map((r) => r.line), ...(mods ? [mods] : []), ...lines]));
      this.present(handle);
      const text = await handle.getText({ timeoutMs: OPTIONAL_MS }).catch(() => null);
      return text === null ? null : { text, records: parse(text) };
    }

    /**
     * A thread's open and first head into the newest index part with room
     * (one update: the contract keeps an author's head only with their
     * open). One pushed out (an earlier-dated open took its place) goes into
     * the next part. Returns whether the index kept it.
     */
    async putOpen(hive, o, progress = () => {}) {
      const me = this.me.key, bp = this.buzzParams(hive);
      const mods = hive.buzzMods || this.newestMods(hive);
      const isMod = me === hive.ownerKey || mods.mods.includes(me);
      let { parts } = await this.readParts(hive, (p) => this.indexHandle(hive, p), T.parseIndexState, T.indexFull, { fresh: true, max: 0x10000 });
      // HV-174: the first part with room for an open, as 1.1.0–1.3.2 read them, whatever links did
      let partNo = T.openPart(parts);
      for (let tries = 0; tries < 4 && partNo <= 0xffff; tries++) {
        const records = (parts.find((p) => p.part === partNo) || { records: [] }).records;
        if (!isMod && records.filter((r) => r.kind === "open" && r.author === me).length >= T.MAX_AUTHOR_OPENS) {
          throw new Error(`Your key has ${T.MAX_AUTHOR_OPENS} issues and pull requests in this part of the repository's list, the most it keeps from one key until the part fills up. Ask the owner to make you a maintainer.`);
        }
        const params = T.indexParams(bp, partNo);
        const open = await T.stamp(T.INDEX_TYPE, params, bp, { kind: "open", author: me, time: o.time, type: o.type, thread: o.id, tags: o.tags, title: T.encodeTitle(o.title) },
          (n) => progress(`Doing the repository's proof of work (${n.toLocaleString()} tries)…`));
        const head = { kind: "head", signer: me, thread: o.id, seq: T.topSeq(parts, o.id) + 1, status: o.status, tags: o.tags };
        progress("Signing on your node…");
        const keep = parts.some((p) => p.part === partNo); // HV-108: a part read, so the node holds it
        const lines = [await this.signFor(T.INDEX_TYPE, params, T.formatBody(open), { keep }), await this.signFor(T.INDEX_TYPE, params, T.formatBody(head), { keep })];
        progress("Adding it to the repository's list…");
        const handle = this.indexHandle(hive, partNo);
        const got = await this.putLines(hive, handle, T.emptyIndex, T.parseIndexState, records, lines);
        if (got && got.records.some((r) => r.line === lines[0])) return true;
        if (got && got.records.some((r) => r.kind === "mods" && r.banned.includes(me))) throw new Error("The repository's owner has banned your key from its issues and pull requests.");
        if (!got || !T.opensFull(got.records)) break;
        // pushed out of a full part: the next one, which pages read once this one is full
        parts = [...parts.filter((p) => p.part !== partNo), { part: partNo, text: got.text, records: got.records, handle }];
        partNo++;
      }
      return false;
    }

    // ---- HV-167: links between threads, in the list of the thread named ----

    /**
     * The threads `texts` name (HV-99's references: "#<id start>", "owner/name#<id start>", a
     * link to a thread's page), as { ownerKey (hex), name, id (as written) }: this repository's
     * own with its owner and name. Never thread `from` itself. HV-175: not in quoted lines (a
     * quote-reply's words are someone else's). A link's text (`[words](#/h/…)`) counts: a reader
     * sees a link there.
     */
    mentionsIn(hive, from, texts) {
      const Md = typeof HiveMarkdown === "undefined" ? null : HiveMarkdown;
      const Ln = typeof HiveLines === "undefined" ? null : HiveLines;
      const out = new Map();
      if (!Md) return [];
      const add = (owner, name, id) => {
        let ownerKey = hive.ownerKey;
        if (owner !== null) try { ownerKey = this.keyOf(owner); } catch { return; }
        if (owner === null) name = hive.name;
        if (!H.validName(name) || !/^[0-9a-f]{7,64}$/.test(id)) return;
        if (ownerKey === hive.ownerKey && name === hive.name && from.startsWith(id)) return;
        out.set(`${ownerKey}/${name}#${id}`, { ownerKey, name, id });
      };
      for (const text of texts) for (const r of Md.refs(text, { quotes: false })) {
        if (!r.url) add(r.owner, r.name, r.id);
        else if (Ln) {
          const p = Ln.parseLink(r.url);
          if (p && p.kind === "h" && p.segs.length >= 4 && ["buzz", "pollen"].includes(p.segs[2])) add(p.segs[0], p.segs[1], p.segs[3]);
        }
      }
      return [...out.values()];
    }

    /**
     * HV-175: which of a post's mentions get a link: this repository's first (they cost no other
     * repository's reads), then the others' in the order the text names them, at most T.POST_LINKS
     * in all and into at most T.POST_LINK_REPOS repositories. { repos: [[ "owner/name", ms ]], dropped }.
     */
    linkPlan(hive, from, texts) {
      const own = `${hive.ownerKey}/${hive.name}`, where = (m) => `${m.ownerKey}/${m.name}`;
      const ms = this.mentionsIn(hive, from, texts);
      const byRepo = new Map();
      let links = 0, dropped = 0;
      for (const m of [...ms.filter((x) => where(x) === own), ...ms.filter((x) => where(x) !== own)]) {
        const k = where(m);
        if (links >= T.POST_LINKS || (!byRepo.has(k) && byRepo.size >= T.POST_LINK_REPOS)) { dropped++; continue; }
        if (!byRepo.has(k)) byRepo.set(k, []);
        byRepo.get(k).push(m);
        links++;
      }
      return { repos: [...byRepo], dropped };
    }

    /**
     * HV-167: after a post to thread `from` of `hive`, a `link` for each thread its `texts` name,
     * in the list of issues of that thread's repository (this one's or another's): the thread named
     * then lists it under Related without reading every thread. An id start names a thread only when
     * one thread there has it. Into the newest part, with the repository's proof of work; one
     * already there (yours or a keeper's) isn't written again. Best effort: what isn't kept is only
     * noted. HV-175: within linkPlan's caps; `job` (queueLinks') says how far it got and can stop it.
     * Returns { own (links this repository's list kept), kept, notes (what wasn't written, and why) }.
     */
    async putLinks(hive, from, texts, progress = () => {}, job = null) {
      const plan = this.linkPlan(hive, from, texts);
      const out = { own: 0, kept: 0, notes: [] };
      if (plan.dropped) out.notes.push(`${plan.dropped} mention${plan.dropped === 1 ? "" : "s"} past the ${T.POST_LINKS} links into ${T.POST_LINK_REPOS} repositories a post writes`);
      if (job) { job.repos = plan.repos.length; job.done = 0; }
      for (const [k, ms] of plan.repos) {
        if (job && job.stopped) { out.notes.push("stopped before the rest"); break; }
        try {
          const got = await this.putLinksInto(hive, from, ms, progress, job);
          out.kept += got.kept;
          if (k === `${hive.ownerKey}/${hive.name}`) out.own += got.kept;
          if (got.note) out.notes.push(got.note);
        } catch (e) {
          if (job && job.stopped) { out.notes.push("stopped before the rest"); break; }
          console.warn(`Hive: couldn't list a mention in ${k}:`, e.message);
          out.notes.push(`${this.whereText(ms[0])}: ${e.message}`);
        }
        if (job) { job.done++; this.onLinks(this.linkJobs); }
      }
      return out;
    }

    /** HV-175: a repository as a note names it: its owner key's start (base58, as links show it) and its name. */
    whereText(m) { return `${this.b58(m.ownerKey).slice(0, 6)}…/${m.name}`; }

    /**
     * putLinks into one repository's list: `ms` all name threads of the same one. { kept, note }.
     * HV-175: another repository's only while its proof of work is at most T.OTHER_LINK_BITS and
     * its list at most LINK_OTHER_PARTS parts (a post doesn't read a huge list to link into it).
     */
    async putLinksInto(hive, from, ms, progress, job = null) {
      const own = ms[0].ownerKey === hive.ownerKey && ms[0].name === hive.name;
      const stop = () => { if (job && job.stopped) throw new Error("stopped"); };
      let target = hive, ids;
      if (own) ids = new Set([...(hive.buzz || []), ...(hive.pollen || [])].map((t) => t.id));
      else {
        const settings = await this.buzzSettingsOf(ms[0].ownerKey, ms[0].name);
        if (settings === undefined) return { kept: 0, note: `${this.whereText(ms[0])}: not found` };
        target = { ownerKey: ms[0].ownerKey, name: ms[0].name, buzzSettings: settings, buzzMods: { version: 0, mods: [], banned: [], line: null } };
        const bits = T.difficultyOf(this.buzzParams(target));
        if (bits > T.OTHER_LINK_BITS) return { kept: 0, note: `${this.whereText(ms[0])}: its proof of work is ${bits} bits (a post links into another repository up to ${T.OTHER_LINK_BITS})` };
        stop();
        const buzz = (await this.optional(this.client.contract("buzz", this.buzzParams(target)))).text;
        ids = new Set(buzz ? B.parseState(buzz).filter((r) => r.kind === "post" && !r.thread).map((r) => r.id) : []);
      }
      stop();
      const max = own ? 0x10000 : LINK_OTHER_PARTS;
      const { parts } = await this.readParts(target, (p) => this.indexHandle(target, p), T.parseIndexState, T.indexFull, { fresh: true, max });
      if (!own && parts.length === max && T.indexFull(parts[max - 1].records)) return { kept: 0, note: `${this.whereText(ms[0])}: its list is longer than a post reads (${max} parts)` };
      for (const p of parts) for (const r of p.records) if (r.kind === "open") ids.add(r.thread);
      const fromRepo = own ? null : { owner: hive.ownerKey, name: hive.name };
      // HV-174: listed already by you or a keeper there (one per signer now: someone else's copy
      // can go with their key, a ban or a hide, so it doesn't count)
      const keepers = new Set([target.ownerKey, ...(own ? (hive.buzzMods || this.newestMods(hive)).mods : [])]);
      const have = (to) => parts.some((p) => p.records.some((r) => r.kind === "link" && r.to === to && r.thread === from && !r.rel
        && (r.signer === this.me.key || keepers.has(r.signer))
        && (r.from ? !!fromRepo && r.from.owner === fromRepo.owner && r.from.name === fromRepo.name : !fromRepo)));
      const tos = [...new Set(ms.map((m) => {
        const found = [...ids].filter((id) => id.startsWith(m.id));
        return found.length === 1 ? found[0] : null;
      }))].filter((to) => to && !(own && to === from) && !have(to));
      if (!tos.length) return { kept: 0, note: "" };
      // the newest part (HV-174: the next one when it's full of links)
      const partNo = T.linkPart(parts);
      const bp = this.buzzParams(target), params = T.indexParams(bp, partNo);
      const now = Math.floor(Date.now() / 1000), lines = [];
      const where = own ? "" : ` in ${this.whereText(ms[0])}`;
      for (const [i, to] of tos.entries()) {
        stop();
        const say = (tries) => {
          stop();
          progress(`Listing it under Related${where} (${i + 1} of ${tos.length}): proof of work${tries ? `, ${tries.toLocaleString("en")} tries` : ""}…`);
        };
        if (T.difficultyOf(bp)) say(0);
        const link = await T.stamp(T.INDEX_TYPE, params, bp, { kind: "link", signer: this.me.key, time: now, from: fromRepo, thread: from, to, rel: "" }, say);
        stop();
        progress(`Listing it under Related${where} (${i + 1} of ${tos.length}): signing on your node…`);
        // HV-108: the keeper keeps (follows) only this repository's parts that were read
        lines.push(await this.signFor(T.INDEX_TYPE, params, T.formatBody(link), { keep: own && parts.some((p) => p.part === partNo) }));
      }
      stop();
      const records = (parts.find((p) => p.part === partNo) || { records: [] }).records;
      const got = await this.putLines(target, this.indexHandle(target, partNo), T.emptyIndex, T.parseIndexState, records, lines);
      const kept = got ? lines.filter((l) => got.records.some((r) => r.line === l)).length : 0;
      if (kept < lines.length) {
        console.warn(`Hive: ${target.ownerKey.slice(0, 8)}/${target.name}'s list kept ${kept} of ${lines.length} links (it keeps ${T.MAX_LINKS} a part, ${T.MAX_SIGNER_LINKS} from one key)`);
        return { kept, note: `${own ? "this repository" : this.whereText(ms[0])}: its list kept ${kept} of ${lines.length} (it keeps ${T.MAX_SIGNER_LINKS} from one key a part)` };
      }
      return { kept, note: "" };
    }

    /**
     * HV-175: a post's links, after the post: queued (one job at a time, so two posts' links don't
     * race for a part), each job one repository and one link at a time, stoppable (stopLinks), its
     * progress on `onLinks(jobs)`. A failure is only noted (`onNotice`): the post stands. When this
     * repository's list kept one, its list is read again and its view drawn (`onChange`).
     */
    queueLinks(hive, from, texts) {
      const plan = this.linkPlan(hive, from, texts);
      if (!plan.repos.length) return null;
      const job = { from, where: `${hive.ownerKey}/${hive.name}`, repos: plan.repos.length, done: 0, note: "Waiting to list it under Related…", stopped: false, result: null };
      this.linkJobs.push(job);
      this.onLinks(this.linkJobs);
      const run = async () => {
        if (job.stopped) return;
        job.note = "Listing it under Related in the threads it mentions…";
        this.onLinks(this.linkJobs);
        const progress = (m) => { job.note = m; this.onLinks(this.linkJobs); };
        try {
          job.result = await this.putLinks(hive, from, texts, progress, job);
          if (job.result.own) {
            const cur = this.hives.get(job.where) || hive;
            await this.loadIndex(cur, { fresh: true });
            this.onChange(cur);
          }
          if (job.result.notes.length && !job.stopped) this.onNotice(`Posted; not listed under Related in every thread it mentions: ${job.result.notes.join("; ")}.`);
        } catch (e) {
          console.warn("Hive: couldn't list the threads it mentions:", e.message);
          if (!job.stopped) this.onNotice(`Posted; couldn't list it under Related: ${e.message}`);
        }
      };
      this.linkQueue = this.linkQueue.then(run).finally(() => {
        this.linkJobs = this.linkJobs.filter((j) => j !== job);
        this.onLinks(this.linkJobs);
      });
      return job;
    }

    /** HV-175: stops every post's links still being written (what was put stays). */
    stopLinks() {
      for (const j of this.linkJobs) j.stopped = true;
      this.onLinks(this.linkJobs);
    }

    /** HV-175: resolves when every queued post's links are written (or stopped). */
    linksSettled() { return this.linkQueue; }

    /** Your own thread whose open the index lost (pushed out, or never kept): put again, with its status. Once per session. */
    async reputOpen(hive, id) {
      const t = hive.thread(id);
      if (!t || t.indexOnly || t.old || t.author !== this.me.key || hive.indexLate || hive.banned) return;
      if ((hive.opens.get(id) || []).some((o) => o.author === this.me.key)) return;
      const key = `${hive.ownerKey}/${hive.name}/${id}/open`;
      if (this.threadDone.has(key)) return;
      this.threadDone.add(key);
      if (await this.putOpen(hive, { id, type: t.kind, time: t.time, title: t.ownTitle || t.title, tags: T.tagsFor(t.labels), status: t.status })) {
        const { parts } = await this.readParts(hive, (p) => this.indexHandle(hive, p), T.parseIndexState, T.indexFull, { fresh: true, max: 0x10000 });
        hive.indexParts = parts;
        this.setThreads(hive);
      }
    }

    /**
     * Where a thread's head in the index disagrees with the thread (its
     * status or tags), the thread is right: the page writes a fresh head, if
     * your key may. The thread's author, in the part with their open, while no
     * keeper's head stands. The owner or a mod when the list is theirs to
     * keep: an old thread (orphan heads), a keeper's head already there, the
     * last change a keeper's, or no open of the author's to write in. (A
     * keeper's head beats the author's for good, decision B: a keeper merely
     * viewing an author's thread doesn't take it over.) Once per session per
     * state.
     */
    async syncHead(hive, id) {
      const t = hive.thread(id);
      if (!t || t.indexOnly || hive.banned) return;
      if (t.old && !(hive.threadParts.get(id) || []).some((p) => p.records.some((r) => r.kind === "post"))) return; // its status is the buzz's
      const me = this.me.key, mods = hive.buzzMods;
      const keeper = (k) => k === hive.ownerKey || mods.mods.includes(k);
      const tags = T.tagsFor(t.labels);
      const head = hive.heads.get(id);
      if (head && head.status === t.status && head.tags.join() === tags.join()) return;
      const os = hive.opens.get(id) || [];
      const own = os.find((o) => o.author === t.author);
      const mine = !t.old && t.author === me ? own : null;
      const last = t.events.filter((e) => e.type !== "draft" && e.type !== "ready").sort(B.order).pop(); // HV-92: a draft doesn't touch the head
      const byAuthor = mine && !(head && keeper(head.signer));
      const byKeeper = keeper(me) && (t.old || (head && keeper(head.signer)) || !own || (last && keeper(last.author)));
      if (!byAuthor && !byKeeper) return;
      const partNo = mine ? mine.part : own ? own.part : hive.indexParts.length ? hive.indexParts[hive.indexParts.length - 1].part : 0;
      const key = `${hive.ownerKey}/${hive.name}/${id}/head/${t.status}/${tags.join()}`;
      if (this.threadDone.has(key)) return;
      this.threadDone.add(key);
      const params = T.indexParams(this.buzzParams(hive), partNo);
      const line = await this.signFor(T.INDEX_TYPE, params, T.formatBody({ kind: "head", signer: me, thread: id, seq: T.topSeq(hive.indexParts, id) + 1, status: t.status, tags }), { keep: hive.indexParts.some((p) => p.part === partNo) });
      const records = (hive.indexParts.find((p) => p.part === partNo) || { records: [] }).records;
      const got = await this.putLines(hive, this.indexHandle(hive, partNo), T.emptyIndex, T.parseIndexState, records, [line]);
      if (!got || !got.records.some((r) => r.line === line)) console.warn("Hive: the repository's list didn't keep a thread's status");
    }

    /**
     * HV-160: where the list's title of a thread (an edited one from the index, else its earliest
     * open's) isn't the thread's own (its opening post with edits applied), the page writes a
     * `title` to the index, if your key may: the thread's author, in the part with their open,
     * while no keeper's title stands; the owner or a mod only once a keeper's title stands (the
     * list is theirs to keep). HV-176, syncHead's decision B: a keeper's title beats the author's
     * for good, so a keeper merely viewing or commenting on an author's thread whose list title is
     * stale writes nothing; the author's own page catches it up, and their later retitles keep
     * reaching the list. HV-180: a keeper's title on another's thread is a retitle (`retitle`),
     * on purpose, and stands: nobody's sync writes over it, the author's retitles stay in the
     * thread's history, and a keeper changes it only by retitling again. So the author writes
     * while no keeper's title stands or the standing one is their own (a keeper's own thread);
     * `force` (a keeper's own edit of their own thread's title) writes over another keeper's.
     * Once per session per title. True when it wrote one.
     */
    async syncTitle(hive, id, { force = false } = {}) {
      const t = hive.thread(id);
      const ownTitle = t && (t.ownTitle !== undefined ? t.ownTitle : t.title);
      if (!t || t.indexOnly || t.old || hive.banned || !ownTitle) return;
      const os = hive.opens.get(id) || [];
      const own = os.find((o) => o.author === t.author);
      if (!own) return; // no open of the author's: the contract keeps a title only beside one
      const listed = (hive.titles && hive.titles.get(id)) || null;
      const first = [...os].sort((a, b) => a.time - b.time || (a.line < b.line ? -1 : 1))[0];
      if (T.decodeTitle(listed ? listed.title : first.title) === ownTitle) return;
      const me = this.me.key, mods = hive.buzzMods;
      const keeper = (k) => k === hive.ownerKey || mods.mods.includes(k);
      const listedByKeeper = !!listed && keeper(listed.signer);
      // HV-176: a keeper never writes over an author's title by viewing; HV-180: nor over a keeper's retitle
      if (t.author !== me || (listedByKeeper && listed.signer !== me && !(force && keeper(me)))) return;
      const key = `${hive.ownerKey}/${hive.name}/${id}/title/${ownTitle}`;
      if (this.threadDone.has(key)) return;
      this.threadDone.add(key);
      const partNo = own.part;
      const params = T.indexParams(this.buzzParams(hive), partNo);
      const line = await this.signFor(T.INDEX_TYPE, params, T.formatBody({ kind: "title", signer: me, thread: id, seq: T.topTitleSeq(hive.indexParts, id) + 1, title: T.encodeTitle(ownTitle) }), { keep: hive.indexParts.some((p) => p.part === partNo) });
      const records = (hive.indexParts.find((p) => p.part === partNo) || { records: [] }).records;
      const got = await this.putLines(hive, this.indexHandle(hive, partNo), T.emptyIndex, T.parseIndexState, records, [line]);
      if (!got || !got.records.some((r) => r.line === line)) console.warn("Hive: the repository's list didn't keep a thread's title");
      return true;
    }

    /**
     * HV-180: a new title for a thread. Its author edits the opening post (the title in the
     * thread and, by syncTitle, in lists; a keeper's own thread writes over another keeper's
     * retitle). The owner or a mod retitles another's thread with a `title` of their own in the
     * index part with the author's open: it beats the author's for good (index.zig), so lists and
     * the thread show it, marked as retitled, and the author's later edits stay in the thread's
     * history. Not for a thread from before the list kept titles (an old buzz thread): only its
     * author retitles one. Returns the hive, read again.
     */
    async retitle(hive, id, title) {
      this.mustHaveKey();
      const t = hive.thread(id);
      if (!t) throw new Error("No such thread.");
      const words = String(title || "").replace(/\s+/g, " ").trim();
      if (!words) throw new Error("A title can't be empty.");
      if (new TextEncoder().encode(words).length > T.MAX_TITLE) throw new Error(`A title is at most ${T.MAX_TITLE} bytes.`);
      const me = this.me.key, mods = hive.buzzMods || this.newestMods(hive);
      const keeper = me === hive.ownerKey || mods.mods.includes(me);
      if (hive.banned) throw new Error("The repository's owner has banned your key from its issues and pull requests.");
      if (t.author === me && !t.indexOnly) return this.editOpening(hive, id, { title: words, body: t.body });
      if (!keeper) throw new Error("Only the thread's author, the repository's owner or a moderator can change its title.");
      if (t.old) throw new Error("This thread is from before the repository's list kept titles: only its author can change its title.");
      const own = (hive.opens.get(id) || []).find((o) => o.author === t.author);
      if (!own) throw new Error("The repository's list has no entry by the thread's author, so it can't keep another title. Try again once the author's page has listed it.");
      const params = T.indexParams(this.buzzParams(hive), own.part);
      const line = await this.signFor(T.INDEX_TYPE, params, T.formatBody({ kind: "title", signer: me, thread: id, seq: T.topTitleSeq(hive.indexParts, id) + 1, title: T.encodeTitle(words) }), { keep: hive.indexParts.some((p) => p.part === own.part) });
      const records = (hive.indexParts.find((p) => p.part === own.part) || { records: [] }).records;
      const got = await this.putLines(hive, this.indexHandle(hive, own.part), T.emptyIndex, T.parseIndexState, records, [line]);
      if (!got || !got.records.some((r) => r.line === line)) throw new Error("The repository's list didn't keep the title. Try again in a moment.");
      const fresh = await this.loadHive(hive.owner, hive.name, { fresh: true });
      if (!t.indexOnly) await this.loadThread(fresh, id, { fresh: true }).catch(() => {});
      return fresh;
    }

    /** HV-180: the author's edit of their opening post (title and text); a keeper's own thread takes the list's title back from another keeper's. */
    async editOpening(hive, id, text) {
      const { hive: fresh } = await this.post(hive, { type: "edit", thread: id, target: id, text });
      const me = this.me.key, mods = fresh.buzzMods || this.newestMods(fresh);
      if (me === fresh.ownerKey || mods.mods.includes(me)) {
        const wrote = await this.syncTitle(fresh, id, { force: true }).catch((e) => console.warn("Hive: couldn't write the thread's title to the list:", e.message));
        if (!wrote) return fresh;
        const again = await this.loadHive(fresh.owner, fresh.name, { fresh: true });
        await this.loadThread(again, id, { fresh: true }).catch(() => {});
        return again;
      }
      return fresh;
    }

    /** A signed buzz record line. */
    async signBuzz(hive, body) {
      this.mustHaveKey();
      const [line] = await this.askKeeper(this.keeper, `sign\nbuzz\n${H.toHex(this.buzzParams(hive))}\n${B.formatBody(body)}`);
      return line;
    }

    /** Sends signed lines to the hive's buzz and checks it kept them. Returns the hive, read again. */
    async sendBuzz(hive, lines) {
      const handle = this.buzzHandle(hive);
      if ((await this.optional(handle)).text === null) { // the first post of a hive makes its buzz
        await handle.put(B.emptyState); // merges with one that was only slow to arrive
        this.present(handle);
      }
      await handle.update(lines.map((l) => l + "\n").join(""));
      const fresh = await this.loadHive(hive.owner, hive.name, { fresh: true });
      const have = new Set(fresh.buzzRecords.map((r) => r.line));
      if (!lines.every((l) => have.has(l))) {
        if (fresh.banned) throw new Error("The repository's owner has banned your key from its issues and pull requests.");
        if (B.postsBy(fresh.buzzRecords, this.me.key) >= B.MAX_AUTHOR_POSTS) throw new Error(`Your key has ${B.MAX_AUTHOR_POSTS} posts in this repository, the most it keeps from one key. Ask the owner to make you a maintainer.`);
        throw new Error("The repository's issues didn't keep it.");
      }
      return fresh;
    }

    /**
     * HV-59: the newest time among a thread's posts (its opening post,
     * comments, edits, closes…, anyone's), or -1. postAll stamps a post in a
     * thread a second after it, even if this clock is behind, so posts made
     * in the same second keep their order (B.order sorts by time first).
     * A time more than THREAD_SKEW ahead of this clock is left out: a post
     * claiming a far-off time doesn't drag every reply after it into the
     * future; the reply just sorts before that post. HV-73: the thread's
     * parts past the buzz count too.
     */
    threadNewest(hive, thread, now) {
      let newest = -1;
      const parts = (hive.threadParts && hive.threadParts.get(thread)) || [];
      for (const r of [...(hive.buzzRecords || []), ...parts.flatMap((p) => p.records)]) {
        if (r.kind === "post" && (r.id === thread || r.thread === thread) && r.time <= now + THREAD_SKEW && r.time > newest) newest = r.time;
      }
      return newest;
    }

    /**
     * A new post: type issue, pollen, comment, edit, close, reopen or merge;
     * `text` an object (title, body, ...). Stamped with proof of work if the
     * hive's buzz asks for it. Returns { id, hive }.
     */
    async post(hive, { type, thread = null, target = null, text = null }, progress = () => {}) {
      const { ids, hive: fresh } = await this.postAll(hive, [{ type, thread, target, text }], progress);
      return { id: ids[0], hive: fresh };
    }

    /**
     * Several posts to one thread in one update, in order (a comment and then
     * the close it came with): each is stamped and signed, then they go to
     * the node in one update; if it didn't keep every one, this throws.
     * Returns { ids, hive } like post.
     *
     * HV-73: a new issue or pull request goes to the new contracts, always
     * (its buzz-thread's part 0 and an open in the index). An old buzz
     * thread's posts go to the buzz while it has room (pages 1.0.x see
     * them), then to a buzz-thread with the same id. Status and tag changes
     * past the buzz also write a head to the index.
     */
    async postAll(hive, items, progress = () => {}) {
      if (hive.kind === "fgit") throw new Error("freenet-git repositories have no issues or pull requests here.");
      const out = await this.postAllOnly(hive, items, progress);
      // HV-167: the threads its text names list it under Related (their repositories' lists).
      // HV-175: after the post, in the background (queueLinks): the post is done when it's put
      const first = items[0], thread = first.type === "issue" || first.type === "pollen" ? out.ids[0] : first.thread;
      const texts = items.flatMap((i) => (i.text ? [i.text.title, i.text.body] : [])).filter((x) => typeof x === "string" && x);
      if (texts.length && thread) {
        try { this.queueLinks(out.hive, thread, texts); } catch (e) { console.warn("Hive: couldn't list the threads it mentions:", e.message); }
      }
      return out;
    }

    async postAllOnly(hive, items, progress) {
      await this.filled(hive); // times follow the thread's newest (HV-59)
      const first = items[0];
      if (first.type === "issue" || first.type === "pollen") return this.openThread(hive, first, progress);
      if (this.isOldThread(hive, first.thread) && !hive.buzzFull) {
        try {
          const out = await this.postToBuzz(hive, items, progress);
          this.followThread(hive, first.thread); // HV-93
          return out;
        } catch (e) {
          // the buzz filled meanwhile: its threads continue in buzz-threads; any other refusal stands
          const fresh = await this.loadHive(hive.owner, hive.name, { fresh: true });
          if (!fresh || !fresh.buzzFull || fresh.banned) throw e;
          hive = fresh;
        }
      }
      await this.loadThread(hive, first.thread, { fresh: true });
      const out = await this.postToThread(hive, first.thread, items, progress);
      this.followThread(hive, first.thread); // HV-93
      return out;
    }

    /** postAll into the old buzz. */
    async postToBuzz(hive, items, progress = () => {}) {
      const difficulty = (hive.buzzSettings || {}).difficulty || 0;
      const now = Math.floor(Date.now() / 1000);
      const lines = [], ids = [];
      const newest = new Map(); // thread -> the newest time in it, this batch's posts included
      for (const { type, thread = null, target = null, text = null } of items) {
        const time = thread ? Math.max(now, (newest.has(thread) ? newest.get(thread) : this.threadNewest(hive, thread, now)) + 1) : now;
        if (thread) newest.set(thread, time);
        const body = { kind: "post", author: this.me.key, time, type, thread, target, text: text ? B.encodeText(text) : "" };
        if (difficulty) progress("Doing the repository's proof of work…");
        const stamped = await B.stamp(this.buzzParams(hive), body, (n) => progress(`Doing the repository's proof of work (${n.toLocaleString()} tries)…`));
        progress("Signing on your node…");
        lines.push(await this.signBuzz(hive, stamped));
        ids.push(B.postId(B.formatBody(stamped)));
      }
      progress("Posting…");
      return { ids, hive: await this.sendBuzz(hive, lines) };
    }

    /**
     * A new issue or pull request (HV-73): its opening post, stamped for its
     * own thread, into the thread's part 0; then its open and first head
     * into the index. Returns { ids: [thread id], hive }.
     */
    async openThread(hive, { type, text }, progress = () => {}) {
      if (hive.banned) throw new Error("The repository's owner has banned your key from its issues and pull requests.");
      const bp = this.buzzParams(hive);
      const now = Math.floor(Date.now() / 1000);
      if (T.difficultyOf(bp)) progress("Doing the repository's proof of work…");
      const { post, id } = await T.stampOpening(bp, { author: this.me.key, time: now, type, text: B.encodeText(text) }, (n) => progress(`Doing the repository's proof of work (${n.toLocaleString()} tries)…`));
      progress("Signing on your node…");
      const line = await this.signFor(T.THREAD_TYPE, T.threadParams(bp, id, 0), B.formatBody(post));
      progress("Posting…");
      const got = await this.putLines(hive, this.threadHandle(hive, id, 0), T.emptyThread, T.parseThreadState, [], [line]);
      if (!got || !got.records.some((r) => r.line === line)) {
        if (got && got.records.some((r) => r.kind === "mods" && r.banned.includes(this.me.key))) throw new Error("The repository's owner has banned your key from its issues and pull requests.");
        throw new Error("The new thread wasn't kept on the network. Try again in a moment.");
      }
      const tags = T.tagsFor(B.knownLabels(hive.labels || H.STARTER_LABELS, text.labels || []));
      const listed = await this.putOpen(hive, { id, type, time: now, title: text.title, tags, status: "open" }, progress);
      if (!listed) console.warn("Hive: the repository's list didn't keep the new thread; it's there, and your page will put it in the list again");
      const fresh = await this.loadHive(hive.owner, hive.name, { fresh: true });
      return { ids: [id], hive: fresh };
    }

    /**
     * Posts to a thread past the buzz: the newest part with room (a full part
     * continues in the next, which pages read). A post pushed out of a full
     * part (an earlier-dated one took its place) goes again into the next
     * one. The only limit you meet is your own: 256 posts and 512 KiB per
     * part from one key (the owner and mods: none). Then its head, if the
     * thread's status or tags changed.
     */
    async postToThread(hive, thread, items, progress = () => {}) {
      const me = this.me.key, bp = this.buzzParams(hive);
      const mods = hive.buzzMods;
      const isMod = me === hive.ownerKey || mods.mods.includes(me);
      let parts = hive.threadParts.get(thread) || [];
      const last = parts[parts.length - 1];
      let partNo = !last ? 0 : T.threadFull(last.records, last.text) ? last.part + 1 : last.part;
      const now = Math.floor(Date.now() / 1000);
      let ids = [];
      for (let tries = 0; ; tries++) {
        if (partNo > 255) throw new Error("This thread is as long as Hive keeps one (256 parts). Open a new one.");
        const records = (parts.find((p) => p.part === partNo) || { records: [] }).records;
        const params = T.threadParams(bp, thread, partNo);
        const lines = [];
        ids = [];
        const newest = new Map();
        for (const { type, target = null, text = null } of items) {
          const time = Math.max(now, (newest.has(thread) ? newest.get(thread) : this.threadNewest(hive, thread, now)) + 1);
          newest.set(thread, time);
          const body = { kind: "post", author: me, time, type, thread, target, text: text ? B.encodeText(text) : "" };
          if (T.difficultyOf(bp)) progress("Doing the repository's proof of work…");
          const stamped = await T.stamp(T.THREAD_TYPE, params, bp, body, (n) => progress(`Doing the repository's proof of work (${n.toLocaleString()} tries)…`));
          progress("Signing on your node…");
          lines.push(await this.signFor(T.THREAD_TYPE, params, B.formatBody(stamped)));
          ids.push(B.postId(B.formatBody(stamped)));
        }
        if (!isMod) {
          const used = T.usedBy(records, me);
          const bytes = lines.reduce((n, l) => n + l.length + 1, 0);
          if (used.posts + lines.length > T.MAX_AUTHOR_POSTS || used.bytes + bytes > T.MAX_AUTHOR_BYTES) {
            throw new Error(`Your key has ${used.posts} posts (${Math.round(used.bytes / 1024)} KiB) in this part of the thread, the most it keeps from one key until the part fills up. Ask the owner to make you a maintainer.`);
          }
        }
        progress("Posting…");
        const handle = this.threadHandle(hive, thread, partNo);
        const got = await this.putLines(hive, handle, T.emptyThread, T.parseThreadState, records, lines);
        if (got && lines.every((l) => got.records.some((r) => r.line === l))) break;
        if (got && got.records.some((r) => r.kind === "mods" && r.banned.includes(me))) throw new Error("The repository's owner has banned your key from its issues and pull requests.");
        if (!got || !T.threadFull(got.records, got.text) || tries >= 3) throw new Error("The thread didn't keep it. Try again in a moment.");
        // pushed out of a part that filled meanwhile: the next one
        parts = [...parts.filter((p) => p.part !== partNo), { part: partNo, text: got.text, records: got.records, handle }];
        partNo++;
      }
      const fresh = await this.loadHive(hive.owner, hive.name, { fresh: true });
      await this.loadThread(fresh, thread, { fresh: true });
      await this.syncHead(fresh, thread).catch((e) => console.warn("Hive: couldn't write the thread's status to the list:", e.message));
      await this.syncTitle(fresh, thread).catch((e) => console.warn("Hive: couldn't write the thread's title to the list:", e.message)); // HV-160
      return { ids, hive: fresh };
    }

    /**
     * Pollen: a branch of a swarm (or of this hive), brought to one of this
     * hive's branches. `from` is "owner/name"; the post records the branch's
     * commit at the time.
     */
    async bringPollen(hive, { from, branch, into, title, body, labels = [], draft = false }, progress = () => {}) {
      await this.filled(hive);
      const m = /^([^/\s]+)\/([a-z0-9][a-z0-9._-]{0,63})$/.exec(from.trim());
      if (!m) throw new Error("Name the repository it comes from as owner/name.");
      const src = await this.loadHive(m[1], m[2], { progress });
      if (!src) throw new Error(`There's no repository ${from} on the network.`);
      const b = src.branches.find((x) => x.name === branch);
      if (!b) throw new Error(`${src.name} has no branch ${branch}.`);
      const intoRef = `refs/heads/${into}`;
      if (!H.validRefName(intoRef)) throw new Error("That isn't a branch name.");
      if (src.ownerKey === hive.ownerKey && src.name === hive.name && b.ref === intoRef) throw new Error("That's the same branch.");
      if (!title.trim()) throw new Error("Give it a title.");
      return this.post(hive, { type: "pollen", text: { title: title.trim(), body, from: { owner: src.ownerKey, name: src.name, ref: b.ref, target: b.target }, into: intoRef, ...(labels.length ? { labels } : {}), ...(draft ? { draft: true } : {}) } }, progress);
    }

    /**
     * HV-92: a pull request marked a draft, or ready for review: a comment
     * with `draft` that counts from its author, the owner or a keeper. Its
     * body is what older pages show.
     */
    async setDraft(hive, th, draft, progress = () => {}) {
      if (!(this.me && (th.author === this.me.key || hive.isKeeper))) throw new Error("Only its author and the maintainers mark a pull request a draft or ready.");
      return this.post(hive, { type: "comment", thread: th.id, text: draftText(draft) }, progress);
    }

    /**
     * HV-92: records a branch's new tip as the pull request's next revision
     * (a refs/for pull request's come with its author's pushes). Counts from
     * its author, the owner or a keeper.
     */
    async recordRevision(hive, th, tip, progress = () => {}) {
      if (!(this.me && (th.author === this.me.key || hive.isKeeper))) throw new Error("Only its author and the maintainers record a revision.");
      const revs = th.revisions || [];
      const last = revs[revs.length - 1];
      if (last && last.tip === tip) throw new Error("That's the newest revision already.");
      return this.post(hive, { type: "comment", thread: th.id, text: revisionText(revs.length + 1, last ? last.tip : null, tip) }, progress);
    }

    /**
     * HV-92: a review of a pull request at `tip`: a verdict ("accept",
     * "changes", "comment"), a summary and line comments [{ path, line,
     * side, text }]. With `revision`, it also records `tip` as that revision
     * (a branch's tip nobody recorded yet). Its body says all of it for
     * older pages.
     */
    async review(hive, th, { verdict, summary = "", comments = [], tip, revision = null }, progress = () => {}) {
      if (!B.REVIEWS.includes(verdict)) throw new Error("A review accepts, asks for changes, or comments.");
      if (!/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(tip || "")) throw new Error("Which revision is this review of?");
      const lines = B.lineComments(comments);
      if (verdict === "comment" && !summary.trim() && !lines.length) throw new Error("Write something first.");
      const may = revision && this.me && (th.author === this.me.key || hive.isKeeper);
      const text = { body: reviewBody(verdict, summary, lines, tip), review: verdict, tip, ...(lines.length ? { comments: lines } : {}), ...(may ? { revision } : {}) };
      return this.post(hive, { type: "comment", thread: th.id, text }, progress);
    }

    /**
     * A thread's tags (HV-72): a comment holding the whole new set, which
     * counts from the owner or a keeper; its body is what older pages show.
     */
    async setLabels(hive, th, ids, progress = () => {}) {
      if (!hive.isKeeper) throw new Error("Only the owner and the maintainers change a thread's tags.");
      const known = B.knownLabels(hive.labels, ids);
      return this.post(hive, { type: "comment", thread: th.id, text: B.labelsText(hive.labels, known) }, progress);
    }

    /**
     * What a pollen thread brings: the source branch as it is now, its commits
     * since it left the target branch (first parents, up to 250) and the files
     * changed since then. `ff`: the target branch can move to it (a
     * fast-forward), which is the merge this page does.
     *
     * The line diffs are the costly part, so they're read only with `files`
     * (the pull request's Files changed tab); otherwise `changed` lists the
     * changed paths from the trees alone, and `files` is there only if an
     * earlier call read them for the same tips (kept per base and tip).
     *
     * With `copies` (the Commits tab, HV-61): which of the branch's commits
     * the target branch already has under another id (cherry-picked or
     * rebased), checked against the target's newest COPY_LIMITS.maxInto commits since
     * the base; kept per pair of tips.
     */
    async pollenDetail(hive, th, progress = () => {}, { files: wantFiles = true, copies: wantCopies = false, tip: atTip = null } = {}) {
      const from = th.from;
      if (!from || !th.into) return { error: "This pollen doesn't say which branches it's about." };
      const src = await this.pollenSource(hive, th, progress);
      if (!src) return { error: "The hive it comes from isn't on the network." };
      // HV-92: `tip`, an earlier revision of a branch (its commits stay in the pushes that brought them)
      const branch = from.combs ? src.refs[0] : src.refs.find((b) => b.ref === from.ref) || (atTip ? { ref: from.ref, name: shortRef(from.ref), target: atTip } : null);
      if (!branch) return { error: `${src.name} has no branch ${shortRef(from.ref)} any more.`, src };
      const into = hive.refs.find((b) => b.ref === th.into) || null;
      const tip = atTip || branch.target;
      // HV-60: the real merge-base and every commit only the branch has (all
      // parents), over both hives' stores; each one fetches what it misses
      const walk = await needBoth(hive, src, () => G.compareBranches((id, side) => {
        const [mine, other] = side === "tip" ? [src, hive] : [hive, src];
        return mine.store.commit(id) || (other !== mine ? other.store.quiet(() => other.store.commit(id)) : null);
      }, into ? into.target : null, tip, { maxInto: wantCopies && into ? COPY_LIMITS.maxInto : 0 }), progress);
      if (into && !walk.base) {
        return { error: walk.cut
          ? `Couldn't find where ${shortRef(from.ref)} left ${shortRef(th.into)}: it's more than 20,000 commits back.`
          : walk.missing ? `Couldn't find where ${shortRef(from.ref)} left ${shortRef(th.into)}: part of their history isn't on the network.`
            : `${shortRef(from.ref)} and ${shortRef(th.into)} share no history.`, src };
      }
      const trees = () => {
        const t = src.store.commit(tip);
        const b = walk.base ? src.store.commit(walk.base) : null;
        return t ? [b ? b.tree : null, t.tree] : null;
      };
      const memoKey = `${walk.base || "-"}:${tip}`;
      this.pollenFiles ??= new Map(); // base:tip -> files with line diffs (both are commit ids, so it never goes stale)
      let files = this.pollenFiles.get(memoKey) || null;
      let changed;
      if (files) changed = files;
      else if (wantFiles) {
        // (over both hives, as the walk: the base's files may lie in a push of the target not read yet,
        // or, HV-113, in chunks of one)
        files = await needBoth(hive, src, () => { const tt = trees(); return tt ? filesDiff(src.store, tt[0], tt[1]) : []; }, progress);
        this.pollenFiles.set(memoKey, files);
        changed = files;
      } else changed = await needBoth(hive, src, () => { const tt = trees(); return tt ? G.diffTrees(src.store, tt[0], tt[1]) : []; }, progress);
      const upToDate = !!into && into.target === tip;
      const ff = !into || walk.base === into.target;
      const copies = wantCopies && into && walk.commits.length ? await this.pollenCopies(hive, src, into, tip, walk, progress) : null;
      return { src, branch, into, tip, base: walk.base, commits: walk.commits, more: walk.more, files, changed, ff, upToDate, copies };
    }

    /** Where a pull request's commits are: its pushes (refs/for), this hive, or the hive its branch is in; null if that isn't on the network. */
    async pollenSource(hive, th, progress = () => {}) {
      const from = th.from;
      return from.combs ? this.pushedSource(hive, th)
        : from.owner === hive.ownerKey && from.name === hive.name ? hive : await this.loadHive(from.owner, from.name, { progress });
    }

    /**
     * HV-92: a pull request as one of its revisions (B.threads `revisions`):
     * pollenDetail at that revision's tip; a refs/for one's own pushes.
     */
    pollenAt(hive, th, rev, progress = () => {}, opts = {}) {
      if (rev.from) return this.pollenDetail(hive, { ...th, from: rev.from }, progress, opts);
      return this.pollenDetail(hive, th, progress, { ...opts, tip: rev.tip });
    }

    /**
     * HV-92: what changed between two revisions of a pull request (`a`
     * earlier, `b` later; { tip, from }), as a diff of their tips' files
     * (with the target's changes between them, after a rebase). Kept per
     * pair of tips. { files } or { error }.
     */
    async interdiff(hive, th, a, b, progress = () => {}) {
      const key = `${a.tip}:${b.tip}`;
      this.interdiffs ??= new Map();
      if (this.interdiffs.has(key)) return this.interdiffs.get(key);
      const src = a.from && b.from
        ? this.pushedSource(hive, { ...th, from: { combs: [...new Set([...a.from.combs, ...b.from.combs])], tip: b.tip, topic: b.from.topic } })
        : await this.pollenSource(hive, th, progress);
      if (!src) return { error: "The hive it comes from isn't on the network." };
      progress("Comparing the revisions…");
      const files = await needBoth(src, hive, () => {
        const x = src.store.commit(a.tip), y = src.store.commit(b.tip);
        return x && y ? filesDiff(src.store, x.tree, y.tree) : null;
      }, progress);
      const out = files ? { files } : { error: "Part of an earlier revision isn't on the network: the two can't be compared." };
      if (files) this.interdiffs.set(key, out);
      return out;
    }

    /**
     * HV-91: what a pull request pushed with `git push … HEAD:refs/for/<branch>`
     * brings, as a hive for pollenDetail and mergePollen: its pushes (combs
     * nobody lists until a keeper merges them) in a store of their own over
     * the target hive's (they were packed against its branches), fetched as a
     * view needs them, and one branch, its tip. A push a node only found on
     * asking again is put back (loadComb, HV-107). Kept per thread and pushes.
     */
    pushedSource(hive, th) {
      const from = th.from;
      const key = `${hive.ownerKey}/${hive.name}:${th.id}:${from.tip}:${from.combs.join(",")}`;
      this.pushedSources ??= new Map();
      const kept = this.pushedSources.get(key);
      if (kept && kept.store.base === hive.store) return kept;
      const store = new G.ObjectStore(hive.store.isEmpty() ? undefined : hive.store.format, { base: hive.store });
      store.loadedCombs = new Set();
      store.loadedSnaps = new Set();
      const name = from.topic ? `refs/for/${shortRef(th.into)}/${from.topic}` : `refs/for/${shortRef(th.into)}`;
      const src = new Hive({
        kind: "pushed", owner: hive.owner, ownerKey: hive.ownerKey, ownerName: hive.ownerName, name: hive.name,
        branches: [{ name, ref: name, target: from.tip, signerKey: th.author }],
        combs: from.combs.map((id, i) => ({ id, key: this.client.contract("comb", H.fromHex(id)).idString, signer: th.author, n: i + 1, covers: [],
          chunked: this.chunked.has(id) ? this.chunked.get(id).info : null })),
        combOrder: [], records: [], store, problems: [], failed: new Set(), fetched: 0,
      });
      src.loadMore = (p) => this.loadNextComb(src, p);
      this.pushedSources.set(key, src);
      return src;
    }

    /**
     * HV-61: G.findCopies over a pull request's walk; each side's objects from
     * its own hive first (the other's without noting a miss, as the walk
     * does). Kept per pair of tips (commit ids), unless part of the history
     * was missing. { copies, unchecked, intoCut, missing }.
     */
    async pollenCopies(hive, src, into, tip, walk, progress) {
      const key = `${into.target}:${tip}`;
      this.pollenCopyMemo ??= new Map();
      const kept = this.pollenCopyMemo.get(key);
      if (kept) return kept;
      const read = (mine, other) => {
        const one = (m) => (id) => {
          const v = mine.store[m](id);
          if (v !== null && v !== undefined) return v;
          const o = other !== mine ? other.store.quiet(() => other.store[m](id)) : null;
          // HV-113: a size not read yet from a chunked push stays "not yet" (undefined), not "not here"
          return o !== null && o !== undefined ? o : m === "sizeOf" && v === undefined ? undefined : null;
        };
        return { commit: one("commit"), tree: one("tree"), blob: one("blob"), sizeOf: one("sizeOf") };
      };
      progress(`Looking for copies in ${shortRef(into.ref)}…`);
      const r = await needBoth(hive, src, () => G.findCopies(read(src, hive), read(hive, src), walk.commits, walk.into, COPY_LIMITS), progress);
      const out = { ...r, intoCut: r.intoCut || walk.intoMore > 0, missing: walk.missing > 0 || r.intoLost > 0 };
      if (!out.missing) this.pollenCopyMemo.set(key, out);
      return out;
    }

    /**
     * Merges pollen as a fast-forward: the hive lists the source hive's
     * pushes it doesn't have (pushes are shared, as in a swarm), the target
     * branch moves to the source's tip, then a `merge` post closes the thread.
     */
    async mergePollen(hive, th, progress = () => {}) {
      await this.filled(hive);
      if (!hive.isKeeper) throw new Error("Only maintainers merge.");
      await this.policyOf(hive).catch(() => null); // HV-191: a guarded target's branch is its accepted tip
      const d = await this.pollenDetail(hive, th, progress, { files: false });
      if (d.error) throw new Error(d.error);
      // HV-191 step 3b: into a guarded branch, Merge when ready: the pull request's tip becomes this
      // maintainer's candidate (hive/next/<into>) with their approval; the branch moves, and the
      // thread reads merged, once its evidence meets the policy (sealMet, any maintainer's page)
      const pol = await this.policyForPull(hive, th, d.tip).catch(() => null);
      if (pol && pol.merged) return this.post(hive, { type: "merge", thread: th.id, text: { commit: d.tip } }, progress);
      if (!d.ff) throw new Error(`${shortRef(th.into)} has moved on: merge it with git (fetch the pull request, merge, push), then mark it merged.`);
      if (pol) {
        const fresh = await this.candidateMove(hive, d, AC().nextOf(pol.name), progress);
        progress("Approving it as a maintainer…");
        await this.putSealLine(fresh, { kind: "approve", ref: th.into, seq: this.sealSeq(), commit: d.tip }, progress);
        progress("Checking the merge policy…");
        await this.policyOf(fresh, { fresh: true, seal: true }).catch(() => null);
        return { hive: await this.loadHive(fresh.owner, fresh.name, { fresh: true }), waiting: true };
      }
      if (!d.upToDate) {
        const params = H.params(hive.ownerKey, hive.name);
        const now = await this.handle(hive.ownerKey, hive.name).getText();
        const recs = now ? H.parseState(now) : hive.records;
        const have = new Set(recs.filter((r) => r.kind === "comb").map((r) => r.id));
        let n = H.nextN(recs, this.me.key);
        progress("Signing on your node…");
        const lines = [];
        const newCombs = this.combOrderOf(d.src).filter((c) => !have.has(c.id));
        // HV-185: a hive's limits, counted before anything is signed
        const move = [{ name: th.into, target: d.tip }];
        const full = H.fullReason(recs, this.me.key, move, newCombs.length);
        if (full) throw new Error(full);
        for (const c of newCombs) lines.push(await this.sign(params, { kind: "comb", signer: this.me.key, n: n++, id: c.id, covers: [] }));
        lines.push(await this.signMoves(hive, params, recs, move, progress, d.src.store)); // HV-185: a batch
        // The quick-browse snapshot is extra: the contract keeps one per commit
        // (the smaller line), so a branch of this same hive already has one and
        // a second would be dropped. Only the pushes and the ref must be kept.
        const must = lines.slice();
        const snap = H.snapOf(d.src.records, d.tip);
        if (snap && !H.snapOf(recs, d.tip)) lines.push(await this.sign(params, { kind: "snap", signer: this.me.key, target: d.tip, id: snap }));
        progress("Updating the repository…");
        await this.handle(hive.ownerKey, hive.name).update(lines.join("\n") + "\n").catch((e) => this.fullError(e, hive, move, newCombs.length));
        const fresh = await this.loadHive(hive.owner, hive.name, { fresh: true });
        const have2 = new Set(fresh.records.map((r) => r.line));
        if (!must.every((l) => have2.has(l))) throw new Error("The repository didn't keep the merge. Is your key still a maintainer?");
        hive = fresh;
      }
      return this.post(hive, { type: "merge", thread: th.id, text: { commit: d.tip } }, progress);
    }

    /**
     * HV-191 step 3b: Merge when ready's move: the pull request's pushes listed in the hive (as
     * mergePollen) and `name` (this maintainer's slot of hive/next/<into>) moved to its tip, in one
     * update. Resolves to the hive read again.
     */
    async candidateMove(hive, d, name, progress = () => {}) {
      const params = H.params(hive.ownerKey, hive.name);
      const now = await this.handle(hive.ownerKey, hive.name).getText();
      const recs = now ? H.parseState(now) : hive.records;
      const have = new Set(recs.filter((r) => r.kind === "comb").map((r) => r.id));
      let n = H.nextN(recs, this.me.key);
      const newCombs = this.combOrderOf(d.src).filter((c) => !have.has(c.id));
      const move = [{ name, target: d.tip }];
      const full = H.fullReason(recs, this.me.key, move, newCombs.length);
      if (full) throw new Error(full);
      progress("Signing on your node…");
      const lines = [];
      for (const c of newCombs) lines.push(await this.sign(params, { kind: "comb", signer: this.me.key, n: n++, id: c.id, covers: [] }));
      lines.push(await this.signMoves(hive, params, recs, move, progress, d.src.store));
      progress("Updating the repository…");
      await this.handle(hive.ownerKey, hive.name).update(lines.join("\n") + "\n").catch((e) => this.fullError(e, hive, move, newCombs.length));
      const fresh = await this.loadHive(hive.owner, hive.name, { fresh: true });
      const kept = new Set(fresh.records.map((r) => r.line));
      if (!lines.every((l) => kept.has(l))) throw new Error("The repository didn't keep the merge. Is your key still a maintainer?");
      return fresh;
    }

    /**
     * Hides posts for good (the owner and mods): their text leaves the
     * contract. HV-73: each hide goes where its post is: the buzz, or a
     * thread's part (a whole thread's id: every part read of it, and its
     * opens and heads in the index); an open in the index (one claiming
     * someone else's thread) by its own id.
     */
    async hide(hive, ids, reason) {
      await this.filled(hive);
      if (!hive.canModerate) throw new Error("Only the owner and the repository's maintainers hide posts.");
      const inBuzz = new Set((hive.buzzRecords || []).filter((r) => r.kind === "post").map((r) => r.id));
      const buzzIds = [];
      const where = new Map(); // a part's contract id -> { type, params, handle, records, ids }
      const add = (type, params, handle, records, id) => {
        const k = handle.idString;
        if (!where.has(k)) where.set(k, { type, params, handle, records, ids: new Set() });
        where.get(k).ids.add(id);
      };
      const bp = this.buzzParams(hive);
      for (const id of new Set(ids)) {
        let found = false;
        if (inBuzz.has(id)) { buzzIds.push(id); found = true; }
        for (const [thread, parts] of hive.threadParts) for (const p of parts) {
          if (thread === id || p.records.some((r) => r.kind === "post" && r.id === id)) { add(T.THREAD_TYPE, T.threadParams(bp, thread, p.part), p.handle, p.records, id); found = true; }
        }
        for (const p of hive.indexParts) for (const r of p.records) {
          const listed = r.kind === "open" || r.kind === "head" || r.kind === "title"; // HV-160: a hidden thread's title goes too
          if ((listed && r.thread === id && !this.isOldThread(hive, id)) || (listed && r.id === id)) {
            add(T.INDEX_TYPE, T.indexParams(bp, p.part), p.handle, p.records, r.id);
            found = true;
          }
        }
        if (!found) throw new Error("That post isn't in what this page has read. Reload and try again.");
      }
      const chunks = (set) => { const sorted = [...set].sort(), out = []; for (let i = 0; i < sorted.length; i += B.MAX_HIDE_IDS) out.push(sorted.slice(i, i + B.MAX_HIDE_IDS)); return out; };
      for (const w of where.values()) {
        const lines = [];
        for (const c of chunks(w.ids)) lines.push(await this.signFor(w.type, w.params, B.formatBody({ kind: "hide", signer: this.me.key, reason, ids: c })));
        const [empty, parse, max] = w.type === T.THREAD_TYPE ? [T.emptyThread, T.parseThreadState, T.MAX_HIDES] : [T.emptyIndex, T.parseIndexState, T.MAX_INDEX_HIDES];
        const got = await this.putLines(hive, w.handle, empty, parse, w.records, lines);
        if (!got || !lines.every((l) => got.records.some((r) => r.line === l))) {
          throw new Error(got && got.records.filter((r) => r.kind === "hide").length >= max
            ? `That part holds as many hides as it keeps (${max}), the owner's first. Ban the key instead, or ask the owner.`
            : "The hide wasn't kept. Try again in a moment.");
        }
      }
      if (buzzIds.length) {
        const lines = [];
        for (const c of chunks(buzzIds)) lines.push(await this.signBuzz(hive, { kind: "hide", signer: this.me.key, reason, ids: c }));
        return this.sendBuzz(hive, lines);
      }
      return this.loadHive(hive.owner, hive.name, { fresh: true });
    }

    /** Drops every post of a key, now and later (the owner only); the newest mods record decides. */
    async ban(hive, key, on = true) {
      await this.filled(hive);
      if (!hive.isOwner) throw new Error("Only the owner bans.");
      const m = hive.buzzMods;
      if (key === hive.ownerKey || m.mods.includes(key)) throw new Error("The owner and the repository's maintainers can't be banned.");
      const banned = new Set(m.banned);
      if (on) banned.add(key); else banned.delete(key);
      if (banned.size > 192) throw new Error("At most 192 banned keys: hide posts instead.");
      const line = await this.signBuzz(hive, { kind: "mods", version: m.version + 1, mods: m.mods, banned: [...banned].sort() });
      return this.sendBuzz(hive, [line]);
    }

    /**
     * Keeps the buzz's mods equal to the hive's keepers (the buzz contract
     * can't read the hive's). Hides by a mod who leaves would be dropped
     * with their mod status, so the owner signs those ids again.
     */
    async syncMods(hive, keepers) {
      await this.filled(hive);
      const m = hive.buzzMods || { version: 0, mods: [], banned: [] };
      const want = [...keepers].sort();
      if (want.join() === m.mods.join()) return;
      const lines = [await this.signBuzz(hive, { kind: "mods", version: m.version + 1, mods: want, banned: m.banned.filter((k) => !want.includes(k)) })];
      const leaving = m.mods.filter((k) => !want.includes(k));
      const byReason = new Map();
      for (const r of hive.buzzRecords || []) if (r.kind === "hide" && leaving.includes(r.signer)) byReason.set(r.reason, [...(byReason.get(r.reason) || []), ...r.ids]);
      for (const [reason, ids] of byReason) {
        const sorted = [...new Set(ids)].sort();
        for (let i = 0; i < sorted.length; i += B.MAX_HIDE_IDS) lines.push(await this.signBuzz(hive, { kind: "hide", signer: this.me.key, reason, ids: sorted.slice(i, i + B.MAX_HIDE_IDS) }));
      }
      const fresh = await this.sendBuzz(hive, lines);
      // HV-73: the same in every part read: the leaving mods' hides signed by the owner, with the new
      // mods record in the same update (else the part drops their hides as the record arrives)
      if (!hive.isOwner || !leaving.length) return;
      const bp = this.buzzParams(hive);
      const parts = [
        ...hive.indexParts.map((p) => ({ ...p, type: T.INDEX_TYPE, params: T.indexParams(bp, p.part), empty: T.emptyIndex, parse: T.parseIndexState })),
        ...[...hive.threadParts].flatMap(([thread, ps]) => ps.map((p) => ({ ...p, type: T.THREAD_TYPE, params: T.threadParams(bp, thread, p.part), empty: T.emptyThread, parse: T.parseThreadState }))),
      ];
      fresh.buzzMods = this.newestMods(fresh);
      for (const p of parts) {
        const mine = new Map();
        for (const r of p.records) if (r.kind === "hide" && leaving.includes(r.signer)) mine.set(r.reason, [...(mine.get(r.reason) || []), ...r.ids]);
        if (!mine.size) continue;
        const own = [];
        for (const [reason, ids] of mine) {
          const sorted = [...new Set(ids)].sort();
          for (let i = 0; i < sorted.length; i += B.MAX_HIDE_IDS) own.push(await this.signFor(p.type, p.params, B.formatBody({ kind: "hide", signer: this.me.key, reason, ids: sorted.slice(i, i + B.MAX_HIDE_IDS) })));
        }
        await this.putLines(fresh, p.handle, p.empty, p.parse, p.records, own).catch((e) => console.warn("Hive: couldn't keep a former mod's hides in a part:", e.message));
      }
    }

    // ---- honey (HV-15, src/contracts/honey.zig): a shared count of signed votes ----

    honeyHandle(ownerKey, name) { return this.client.contract("honey", H.params(ownerKey, name)); }

    /** { count, full, mine } of a hive's honey; a hive nobody gave honey yet has none. */
    async honeyOf(ownerKey, name, { fresh = false, fill = false } = {}) {
      // HV-69: `fill` (the repository is known to exist, and is being viewed): a missing honey is put
      // once (HV-108: not followed, read again when shown)
      const { text } = await this.optional(this.honeyHandle(ownerKey, name), { fresh, fill: fill ? Y.emptyState : null });
      return { ...Y.summary(Y.parseState(text), this.me.key), exists: text !== null, text };
    }

    /**
     * The shared count for the hive page. The user's own record in it decides
     * the button: the keeper's `honey` list is the node's, not the key's (a
     * restored key finds the lists already there). Not readable: no count, and
     * the list decides.
     */
    async loadHoney(hive, { fresh = false } = {}) {
      try {
        const honey = await this.honeyOf(hive.ownerKey, hive.name, { fresh, fill: true });
        hive.honeyLoaded = honey.exists; // watched only once it exists (HV-66)
        hive.honeyText = honey.text;
        hive.honeyCount = honey.count;
        hive.honeyFull = honey.full;
        hive.honeyed = !!(honey.mine && honey.mine.on);
      } catch { hive.honeyCount = null; }
    }

    /**
     * Gives honey or takes it back: a vote (or unvote) signed by the user's key,
     * one higher than their last, in the hive's honey contract; the keeper's
     * `honey` list keeps it for this node too. The keeper signs it without asking.
     */
    async setHoney(hive, on) {
      await this.filled(hive);
      const params = H.params(hive.ownerKey, hive.name);
      const handle = this.honeyHandle(hive.ownerKey, hive.name);
      const before = Y.summary(Y.parseState((await this.optional(handle, { fresh: true })).text), this.me.key); // your newest seq
      const body = Y.formatBody({ on, key: this.me.key, seq: (before.mine ? before.mine.seq : 0) + 1 });
      const [line] = await this.askKeeper(this.keeper, `sign\nhoney\n${H.toHex(params)}\n${body}`);
      await handle.put(`${Y.emptyState}${line}\n`); // merges with the votes already there
      this.present(handle);
      hive.honeyLoaded = true;
      await this.setListed("honey", hive, on);
      const after = Y.summary(Y.parseState(await handle.getText()), this.me.key);
      hive.honeyed = on;
      hive.honeyCount = after.count;
      hive.honeyFull = after.full;
      if (!after.mine || after.mine.line !== line) {
        if (on && after.full) throw new Error(`The honey jar is full (${Y.MAX} keys): yours wasn't kept.`);
        throw new Error("The honey wasn't kept.");
      }
    }

    // ---- CI checks (HV-125): the trusted runners' `ci` contracts, read with gets ----

    /** The checks last read for `hive` (ciChecks), or null: what a view shows at once. */
    ciCached(hive) { return ciCache(this).cached(hive); }

    /**
     * The checks of `hive`: { tip, file, runners, runs, missing } (ciRead).
     * Read again when the last read started over CI_FRESH_MS ago, or
     * `fresh` (ciCache). Each trusted runner's contract is one get (HV-108: never a
     * subscription), its logs only when one is opened (ciLog).
     */
    ciChecks(hive, { fresh = false } = {}) { return ciCache(this).read(hive, fresh, () => this.ciRead(hive)); }

    async ciRead(hive) {
      const got = await ciFileOf(hive);
      const open = !!(got && got.file.valid && got.file.open && CB() && XC());
      if (!got || !got.file.valid || (!got.file.runners.length && !open)) return ciEmpty(got);
      const params = H.params(hive.ownerKey, hive.name);
      const read = async (runner) => {
        const handle = this.client.contract("ci", CI.runs.params(params, runner.key));
        let text = null;
        // its own get, not one already out (fetchText's sharing): that may be from before the runner posted
        try { text = await handle.getText({ timeoutMs: OPTIONAL_MS }); } catch { /* no answer in time: nothing from it now */ }
        return { runner, text };
      };
      const states = [];
      await pool(got.file.runners, 4, async (runner) => { states.push(await read(runner)); });
      const out = { ...ciEmpty(got), runners: got.file.runners, runs: CI.checks.collect(got.file, states), missing: states.filter((s) => s.text === null).map((s) => s.runner.key) };
      if (!open) return out;
      // HV-130: `open:`: the board (one get), then the ci contracts of its runners, one get each.
      // HV-145: all of them (at most 64), the same for every reader: before, 16 picked by this page's
      // own scores, then the board's rank (work a key can grind), so readers saw different results
      // and 16 high-work keys hid honest runners. Each is asked on every read, as the listed runners
      // are: a runner that posts its first result shows at the next read.
      await this.loadScores();
      const board = await this.ciBoard(params);
      const listed = new Set(got.file.runners.map((r) => r.key));
      const pick = board.filter((b) => !listed.has(b.key)).sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
      const others = [];
      await pool(pick, 4, async (b) => { others.push(await read({ key: b.key, label: "" })); });
      // `strangers`: the board runners with a result that says something (passed or failed): the ones
      // whose scores confirming needs (HV-145: not every key on the board)
      const theirs = CI.checks.strangers(got.file, others);
      const said = [...new Set(theirs.filter((r) => r.status === "passed" || r.status === "failed").map((r) => r.runner.key))].sort();
      return { ...out, open: got.file.open, board, strangers: said, runs: [...out.runs, ...theirs], strangerMissing: others.filter((s) => s.text === null).map((s) => s.runner.key) };
    }

    /** HV-130: a repository's ci-board (`params`: its hive's): its runners [{ key, platforms, seq, rank }], [] when it has none. One get. */
    async ciBoard(params) {
      const B = CB();
      if (!B) return [];
      let text = null;
      try { text = await this.readOnly(B.KIND, params).getText({ timeoutMs: OPTIONAL_MS }); } catch { text = null; }
      if (!text) return [];
      let recs = [];
      try { recs = B.parseState(params, text); } catch { return []; }
      return recs.filter((r) => r.kind === "runner").map((r) => ({ key: r.key, platforms: r.platforms, seq: r.seq, rank: r.rank }));
    }

    /**
     * A run's log (its `log`: the chunk contract a runner put it in, by the
     * BLAKE3 of its state) as text, or null when the node doesn't find it.
     * Logs never change: each is read once a page load.
     */
    async ciLog(hash) {
      if (!/^[0-9a-f]{64}$/.test(hash || "")) throw new Error("That isn't a log's id.");
      if (this.ciLogs.has(hash)) return this.ciLogs.get(hash);
      const text = await this.ciChunkText(hash, "log");
      if (text !== null) this.ciLogs.set(hash, text);
      return text;
    }

    /**
     * HV-190: a run's attestation (its ext.att), as this page last read it:
     * { status: "ok", att } (web/ci.js attest.read, every certificate's
     * signature checked when this browser can: att.signed true, or null when it
     * can't), { status: "missing" } (not on the network now), { status:
     * "invalid" }; undefined before it's read (ciAttestations).
     */
    ciAttCached(id, runner) { return this.ciAtts.get(`${id} ${runner}`); }

    /** HV-190: the attestations of `runs` (ciChecks' rows) this page hasn't read: a get each, 4 at a time, at most `max`. */
    async ciAttestations(runs, max = 48) {
      const todo = [];
      for (const r of runs) {
        const id = CI.runs.extOf(r).att;
        if (id && !this.ciAtts.has(`${id} ${r.runner.key}`) && !todo.some((x) => x.id === id && x.runner === r.runner.key)) todo.push({ id, runner: r.runner.key });
      }
      await pool(todo.slice(0, max), 4, async ({ id, runner }) => {
        let got;
        try {
          const text = await this.ciChunkText(id, "attestation");
          if (text === null) got = { status: "missing" };
          else {
            const att = CI.attest.read(text, runner);
            const signed = await CI.attest.verify(att);
            got = signed === false ? { status: "invalid" } : { status: "ok", att: { ...att, signed } };
          }
        } catch { got = { status: "invalid" }; }
        // "missing" is asked again on the next view; the rest never change
        this.ciAtts.set(`${id} ${runner}`, got);
        if (got.status === "missing") setTimeout(() => this.ciAtts.delete(`${id} ${runner}`), CI_FRESH_MS);
      });
    }

    /** A chunk contract's state by its id (the BLAKE3 of the state, hex), as the node gives it, or null when it doesn't find it. */
    async chunkStateOf(hash) {
      const params = H.fromHex(hash);
      const current = this.client.contract("chunk", params);
      let state = await current.get({ timeoutMs: OPTIONAL_MS }).catch(() => null);
      if (state === null) {
        for (const old of this.olderInstances("chunk", params, current)) {
          state = await old.handle.get({ timeoutMs: OPTIONAL_MS }).catch(() => null);
          if (state !== null) break;
        }
      }
      return state;
    }

    /** A CI chunk's text (a log, an attestation: the chunk contract by the BLAKE3 of its state), or null when the node doesn't find it. */
    async ciChunkText(hash, what) {
      const u = FreenetClient.util;
      const state = await this.chunkStateOf(hash);
      if (state === null) return null;
      if (u.bytesToHex(u.blake3(state)) !== hash) throw new Error(`The node's copy of this ${what} doesn't match its id.`);
      return new TextDecoder().decode(C.chunkBytes(state));
    }

    // ---- HV-191 step 3b: the merge policy, enforced by readers (web/accepted.js) ----

    /** A keeper's seal contract for a repository (the hive's params ‖ the keeper's key). */
    sealHandle(hive, keeper) { return this.client.contract(SL().KIND, SL().params(H.params(hive.ownerKey, hive.name), keeper)); }

    /** What checks a seal's Ed25519 signatures: the page's WebCrypto (the tests set `sealSubtle`). */
    sealSubtleOf() { return this.sealSubtle !== undefined ? this.sealSubtle : this.subtle(); }

    /**
     * The repository's merge policy as this page reads it: every guarded branch's accepted tip,
     * its waiting candidates and what they miss (HiveAccepted.compute; null where it doesn't
     * apply). Read once per copy of the hive (a fresh load makes a new copy) unless `fresh`, in
     * the background from readHive; the views that need it wait for it. When it's in, the hive's
     * branches show their accepted tips (`applyPolicy`) and a maintainer's page seals what's met
     * (`sealMet`): before this resolves when `seal`, else after.
     */
    policyOf(hive, { fresh = false, seal = false } = {}) {
      if (!hive || hive.kind || !AC() || !SL()) return Promise.resolve(null);
      if (!fresh && hive.policyLoad) return hive.policyLoad;
      const load = (async () => {
        const st = await this.policyRead(hive);
        this.applyPolicy(hive, st);
        const sealing = st && st.on && hive.isKeeper ? this.sealMet(hive, st).catch((e) => { st.sealError = e.message; console.warn("Hive: couldn't seal what the policy met:", e.message); }) : null;
        if (seal) await sealing;
        return st;
      })();
      hive.policyLoad = load;
      // not known yet (the default branch's files aren't here): the next view that reads them asks again
      load.then((st) => { if (st && st.unknown && hive.policyLoad === load) hive.policyLoad = null; }, () => { if (hive.policyLoad === load) hive.policyLoad = null; });
      load.catch((e) => console.warn("Hive: couldn't read the merge policy:", e && e.message));
      return load;
    }

    /** The policy's state, as policyOf last read it (undefined before). */
    policyCached(hive) { return hive ? hive.policy : undefined; }

    /** HiveAccepted.compute over this hive and the network. */
    async policyRead(hive) {
      const params = H.params(hive.ownerKey, hive.name);
      this.policyChecks ??= new Map(); // checked seals and signatures, kept for the page's life (they never change)
      const profileReads = new Map(); // key -> its profile's read, once per reading (HV-198)
      const store = hive.store;
      const need = async (fn) => {
        await hive.need(fn);
        const t = store.track(fn);
        if (t.error) throw t.error;
        if (t.misses.length) throw Object.assign(new Error("Part of it isn't on the network."), { unread: true });
        return t.result;
      };
      const io = {
        owner: hive.ownerKey, maintainers: H.keepers(hive.records, hive.ownerKey), defaultBranch: hive.defaultBranch,
        now: Date.now(),
        records: hive.records, hiveParams: params, store, need, subtle: this.sealSubtleOf(), cache: this.policyChecks,
        peek: (fn) => { const t = store.track(fn); return t.error || t.misses.length ? undefined : t.result; },
        loadSeals: async (keepers) => {
          const out = new Map();
          await pool(keepers, 4, async (k) => {
            // a get each time, never the page's memory of contracts that weren't there (`optional`
            // keeps a miss for 10 minutes): a maintainer's first approval makes their contract
            // HV-199: no answer (or a state this page can't read) is unread, left out of the map:
            // unknown, not empty. The owner's is waited for longer.
            try {
              const text = await this.fetchText(this.sealHandle(hive, k), k === hive.ownerKey ? OWNER_SEAL_MS : OPTIONAL_MS);
              out.set(k, text ? SL().parseState(text) : []);
            } catch { /* no answer: unread */ }
          });
          hive.sealStates = out;
          return out;
        },
        // the state as the node gives it: HiveSeals.check checks it's the chunk the seal names
        evidenceChunk: (id) => this.chunkStateOf(id),
        runsOf: async (listed) => {
          const out = [];
          await pool(listed, 4, async (key) => {
            let text = null;
            try { text = await this.client.contract("ci", CI.runs.params(params, key)).getText({ timeoutMs: OPTIONAL_MS }); } catch { text = null; }
            if (!text) return;
            let recs = [];
            try { recs = CI.runs.parseState(text); } catch { return; }
            for (const rec of recs) out.push({ runner: key, rec });
          });
          return out;
        },
        ownersOf: async (runners) => {
          const out = new Map();
          // HV-198: a get each time, as loadSeals, never the page's memory of profiles that weren't
          // there (`optional` keeps a miss for 10 minutes, across reloads too): a runner's card or its
          // owner's link written since then counts now. A followed profile's copy is current. At most
          // one get per key in a reading: 16 listed runners and their owners, 4 at a time.
          const line = (k) => {
            if (!profileReads.has(k)) profileReads.set(k, (async () => {
              try {
                const h = this.profileHandle(k);
                const text = this.live.has(h.idString) ? this.live.get(h.idString) : await this.fetchText(h, OPTIONAL_MS);
                if (text !== null) this.forgetAbsent(h.idString); // other views read it again too
                const rec = P.parseState(text);
                // HV-199: read as the seals' evidence is (HiveSeals.aboutOf, sealcheck.zig): one that
                // isn't clean UTF-8 JSON links nothing
                const about = rec ? SL().aboutOf(rec) : null;
                return rec && about ? { rec, p: { version: rec.version, ...about } } : null;
              } catch { return null; }
            })());
            return profileReads.get(k);
          };
          await pool(runners, 4, async (k) => {
            const r = await line(k);
            const card = r && r.p.runner;
            const o = card && H.isHex(card.owner || "", 64) ? await line(card.owner) : null;
            const owner = r && o ? P.ownerOfRunner(k, r.p, o.p) : "";
            out.set(k, { owner: owner || null, lines: owner ? [{ key: k, line: r.rec.line }, { key: owner, line: o.rec.line }] : [] });
          });
          return out;
        },
      };
      const st = await AC().compute(io);
      // HV-199: the owner's seal contract unread: not known now, asked again by the next view
      const def = st && st.branches.get(hive.defaultBranch);
      if (def && def.unknown === "unread") st.unknown = true;
      return st;
    }

    /**
     * HV-199: the accepted tips this page last read, per repository and branch ("<owner>/<name> <ref>"),
     * kept for the page's life, and in localStorage where there is one (the node's sandboxed page has
     * none): where a guarded branch shows while its seals can't be read (stale, never wrong).
     */
    knownTips() {
      if (!this.knownTipsMap) {
        let o = {};
        try { o = JSON.parse(localStorage.getItem("hive.knownTips") || "{}") || {}; } catch { o = {}; }
        this.knownTipsMap = new Map(Object.entries(o).filter(([, v]) => typeof v === "string" && /^[0-9a-f]{40}([0-9a-f]{24})?$/.test(v)));
      }
      return this.knownTipsMap;
    }

    rememberTip(hive, ref, tip) {
      const m = this.knownTips(), key = `${hive.ownerKey}/${hive.name} ${ref}`;
      if (m.get(key) === tip) return;
      m.delete(key);
      m.set(key, tip);
      while (m.size > 500) m.delete(m.keys().next().value); // the oldest first
      try { localStorage.setItem("hive.knownTips", JSON.stringify(Object.fromEntries(m))); } catch { /* private mode: memory only */ }
    }

    /**
     * The hive's refs as readers take them: each guarded branch at its accepted tip (the
     * contract's own target kept as `rawTarget`), a branch the owner's override deleted left out,
     * and the candidates' refs (hive/next/…) out of the branch lists (`hive.nextRefs`). A view
     * drawn before shows again (onFill) when a tip changed. HV-199: a branch whose place isn't
     * known now (`unknown`) shows at the tip this browser last read, else not at all; with the
     * default branch's unknown because the owner's seal contract wasn't read, every branch does
     * (which ones the policy guards isn't known either). Each such ref is marked `stale` (the why).
     */
    applyPolicy(hive, st) {
      hive.policy = st;
      if (!st || !st.on) return;
      const next = hive.refs.filter((r) => r.ref.startsWith(AC().NEXT));
      let refs = hive.refs.filter((r) => !r.ref.startsWith(AC().NEXT));
      let changed = next.length > 0;
      const known = this.knownTips();
      const keep = (r, why) => {
        const tip = known.get(`${hive.ownerKey}/${hive.name} ${r.ref}`);
        if (!tip) { refs = refs.filter((x) => x !== r); changed = true; return; }
        if (r.target !== tip) { r.rawTarget ??= r.target; r.target = tip; changed = true; }
        r.stale = why;
      };
      const def = st.branches.get(hive.defaultBranch);
      if (def && def.unknown === "unread") {
        for (const r of [...refs]) if (r.ref.startsWith("refs/heads/")) keep(r, def.why);
        hive.refs = refs;
        hive.nextRefs = next;
        if (changed && this.hives.get(`${hive.ownerKey}/${hive.name}`) === hive) { hive.lastCache.clear(); this.onFill(hive); }
        return;
      }
      for (const b of st.branches.values()) {
        const r = refs.find((x) => x.ref === b.ref);
        if (b.unknown) {
          if (r) keep(r, b.why);
          continue;
        }
        if (b.accepted) this.rememberTip(hive, b.ref, b.accepted);
        if (r) delete r.stale;
        if (!b.accepted) {
          if (r && b.start && b.start.by === "override") { refs = refs.filter((x) => x !== r); changed = true; }
          continue;
        }
        if (r && r.target !== b.accepted) {
          r.rawTarget ??= r.target;
          r.target = b.accepted;
          changed = true;
        } else if (!r) {
          refs.push({ name: b.name, ref: b.ref, target: b.accepted, signer: "", signerKey: "", signerName: "", seq: 0 });
          changed = true;
        }
      }
      hive.refs = refs;
      hive.nextRefs = next;
      if (changed && this.hives.get(`${hive.ownerKey}/${hive.name}`) === hive) {
        hive.lastCache.clear();
        this.onFill(hive);
      }
    }

    /**
     * Signs `body` (a seal record) with this page's key into its own seal contract for `hive`; resolves to the
     * line, once the contract kept it. Its seq: Unix ms, and above every line the contract has already (a
     * signer never goes back, whatever this machine's clock says).
     */
    async putSealLine(hive, body, progress = () => {}) {
      const S_ = SL(), me = this.me.key;
      const params = S_.params(H.params(hive.ownerKey, hive.name), me);
      const handle = this.sealHandle(hive, me);
      const { text } = await this.optional(handle, { fresh: true });
      const top = Math.max(0, ...S_.parseState(text || "").map((r) => r.seq));
      if (body.seq <= top) { body = { ...body, seq: top + 1 }; this.lastSealSeq = Math.max(this.lastSealSeq || 0, top + 1); }
      progress("Signing on your node…");
      const line = await this.signFor(S_.KIND, params, S_.formatBody(body));
      progress("Storing it in your seal contract…");
      await handle.put(S_.merge(text || S_.EMPTY, line + "\n"));
      this.present(handle);
      const back = await handle.getText({ timeoutMs: OPTIONAL_MS }).catch(() => null);
      if (back !== null && !back.split("\n").includes(line)) throw new Error("Your seal contract didn't keep it.");
      return line;
    }

    /**
     * A maintainer's approval of `commit` for branch `name` (a short name), in their seal contract:
     * it stands beside their approvals of other commits until a newer line of theirs withdraws it
     * ("no"). Counts toward `maintainers:` once the commit is a candidate (Merge when ready, a push).
     */
    async approveMerge(hive, name, commit, progress = () => {}) {
      if (!hive.isKeeper) throw new Error("Only the repository's owner or a maintainer approves a merge.");
      if (!/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(commit || "")) throw new Error("Which commit?");
      const line = await this.putSealLine(hive, { kind: "approve", ref: AC().heads(name), seq: this.sealSeq(), commit }, progress);
      await this.policyOf(hive, { fresh: true, seal: true }).catch(() => null);
      return line;
    }

    /** A seq for this page's seal records: Unix ms, above the last one it used. */
    sealSeq() { this.lastSealSeq = Math.max(Date.now(), (this.lastSealSeq || 0) + 1); return this.lastSealSeq; }

    /**
     * On a maintainer's page: seals each step the live evidence met (its evidence copied to a
     * chunk, the seal in their seal contract, the contract's branch moved to it in one batch with
     * their own hive/next slot, the pull requests it brings marked merged), and on the owner's,
     * a checkpoint: the accepted tip sealed by the owner when the chain to it isn't theirs (the
     * first policy too). A step that isn't a fast-forward is left for the band's Seal button
     * (the keeper would ask). Each step once per page.
     */
    async sealMet(hive, st, { only = null, progress = () => {} } = {}) {
      this.sealing ??= new Map(); // "<hive> <ref> <commit>" -> the seal being written, or done (a step is sealed once per page)
      const me = this.me.key, done = [];
      // each step once: a second caller waits for the first one's (a load's read in the background, a Merge)
      const once = async (key, fn) => {
        if (this.sealing.has(key)) return this.sealing.get(key);
        const p = fn();
        this.sealing.set(key, p);
        try { await p; } catch (e) { this.sealing.delete(key); throw e; }
      };
      // HV-199: the other guarded branches first, the default branch last: a branch's seals name a
      // policy the default branch accepted, so the owner's checkpoints of them come before it moves
      const order = [...st.branches.values()].sort((x, y) => (x.name === hive.defaultBranch) - (y.name === hive.defaultBranch));
      for (const b of order) {
        if (only && b.name !== only) continue;
        const memo = (commit) => `${hive.ownerKey}/${hive.name} ${b.ref} ${commit}`;
        if (b.step && (!b.step.rewrite || only)) {
          await once(memo(b.step.commit), () => this.sealStep(hive, b, b.step, progress));
          done.push(b.step.commit);
          continue;
        }
        // HV-199: keepers sealed and nobody checkpointed: the owner's page checkpoints the contract's
        // branch, as at the policy's first start
        if (me === hive.ownerKey && b.unknown === "no-checkpoint" && b.raw) {
          await once(memo(b.raw), () => this.ownerCheckpoint(hive, st, { ...b, accepted: b.raw }, null, progress));
          done.push(b.raw);
          continue;
        }
        if (me !== hive.ownerKey || b.unknown || !b.accepted || b.step || b.why) continue;
        const last = b.chain.length ? b.chain[b.chain.length - 1] : null;
        if (b.start && (b.start.by === "owner" || b.start.by === "override") && !last) continue;
        if (last && last.keeper === me) continue;
        await once(memo(b.accepted), () => this.ownerCheckpoint(hive, st, b, last, progress));
        done.push(b.accepted);
      }
      return done;
    }

    /** sealMet's checkpoint on the owner's page: the chain's last step sealed by the owner, or the first policy's start. */
    async ownerCheckpoint(hive, st, b, last, progress) {
      // the chain's last step as it is, or the bootstrap (no base, nothing needed)
      const body = last
        ? { kind: "seal", ref: b.ref, seq: this.sealSeq(), commit: last.rec.commit, base: last.rec.base, config: last.rec.config, evidence: last.rec.evidence }
        : { kind: "seal", ref: b.ref, seq: this.sealSeq(), commit: b.accepted, base: "", config: st.config || b.accepted, evidence: "" };
      await this.putSealLine(hive, body, progress);
      // a mark that the repository uses a policy, which no other key can take away: the owner's own
      // candidate slot, when nobody has one yet (readers look for one before reading any seal)
      if (!H.refEntries(hive.records).some((e) => e.name.startsWith(AC().NEXT))) {
        await this.moveRefs(hive, [{ name: AC().nextOf(b.name), target: b.accepted }], progress).catch((e) => console.warn("Hive: couldn't mark the policy's branch:", e.message));
      }
    }

    /** Seals one met step of branch `b` (sealMet), then marks the pull requests it brings merged. */
    async sealStep(hive, b, step, progress = () => {}, { explicit = false } = {}) {
      const S_ = SL(), u = FreenetClient.util;
      let evidence = "";
      if (step.verdict.items.length) {
        const text = S_.evidence.write({ ref: b.ref, commit: step.commit, base: step.base, config: step.config }, step.items);
        const state = C.chunkState(enc.encode(text), HIVE_CHUNK_PAGE);
        const id = u.blake3(state);
        progress("Storing the evidence…");
        await this.client.contract("chunk", id).put(state);
        evidence = H.toHex(id);
      }
      await this.putSealLine(hive, { kind: "seal", ref: b.ref, seq: this.sealSeq(), commit: step.commit, base: step.base, config: step.config, evidence }, progress);
      // the contract's branch follows (older pages and helpers read it) when that's a fast-forward from
      // where it is; a direct move elsewhere stays for the band's Seal (the keeper would ask)
      let ff = !b.raw || b.raw === step.base || b.raw === step.commit;
      if (!ff) { try { ff = (await hive.need(() => AC().walkTo(hive.store, step.commit, b.raw))).found; } catch { ff = false; } }
      if (b.raw !== step.commit && (ff || explicit)) {
        progress(`Moving ${b.name} to ${step.commit.slice(0, 7)}…`);
        await this.moveRefs(hive, [{ name: b.ref, target: step.commit }], progress);
      }
      await this.mergedBy(hive, b, step, progress).catch((e) => console.warn("Hive: couldn't mark a pull request merged:", e.message));
    }

    /** Moves refs ([{ name, target }]) as one signed batch into the hive contract, checked against a fresh read. */
    async moveRefs(hive, moves, progress = () => {}) {
      const params = H.params(hive.ownerKey, hive.name);
      const handle = this.handle(hive.ownerKey, hive.name);
      const now = await handle.getText();
      const recs = now ? H.parseState(now) : hive.records;
      const full = H.fullReason(recs, this.me.key, moves, 0);
      if (full) throw new Error(full);
      const line = await this.signMoves(hive, params, recs, moves, progress);
      await handle.update(line + "\n");
      this.present(handle);
      return line;
    }

    /** The open pull requests into `b` whose tip the sealed step brings: a `merge` post each, naming its tip. */
    async mergedBy(hive, b, step, progress) {
      await this.filled(hive);
      const pulls = (hive.pollen || []).filter((th) => th.status === "open" && (!th.from || th.into === b.ref));
      if (!pulls.length) return;
      const inStep = new Set([step.commit]);
      try {
        await hive.need(() => {
          const queue = [step.commit];
          while (queue.length && inStep.size <= AC().MAX_WALK) {
            const c = hive.store.commit(queue.shift());
            if (!c) continue;
            for (const p of c.parents) if (p !== step.base && !inStep.has(p)) { inStep.add(p); queue.push(p); }
          }
        });
      } catch { /* what's read counts */ }
      for (const listed of pulls) {
        if (!listed.from) await this.loadThread(hive, listed.id).catch(() => {}); // known from the index only: its opening post has the tip
        const th = hive.thread(listed.id) || listed;
        if (!th.from || th.status !== "open" || th.into !== b.ref) continue;
        const tips = [...new Set([th.from.tip, th.from.target, ...(th.revisions || []).map((r) => r.tip)].filter(Boolean))];
        const tip = tips.reverse().find((t) => inStep.has(t));
        if (tip) await this.post(hive, { type: "merge", thread: th.id, text: { commit: tip } }, progress);
      }
    }

    /**
     * The band's Seal (a maintainer): seals branch `name`'s met step now, a rewrite too (the
     * keeper asks about moving the branch back). Reads the policy again first.
     */
    async sealNow(hive, name, progress = () => {}) {
      if (!hive.isKeeper) throw new Error("Only the repository's owner or a maintainer seals.");
      const st = await this.policyOf(hive, { fresh: true });
      const b = st && st.branches.get(name);
      if (!b || !b.step) throw new Error(`Nothing of ${name}'s is met and waiting to be sealed.`);
      this.sealing ??= new Map();
      const p = this.sealStep(hive, b, b.step, progress, { explicit: true });
      this.sealing.set(`${hive.ownerKey}/${hive.name} ${b.ref} ${b.step.commit}`, p);
      await p;
      return this.loadHive(hive.owner, hive.name, { fresh: true });
    }

    /**
     * HV-191 step 5: the owner's override of a guarded branch `name` (a short name): readers take
     * `commit` as the branch with nothing else needed, from now on until the next step; null
     * deletes the branch for them. A signed `override` line in the owner's seal contract with
     * `reason` (shown to everyone with the time), then the contract's branch moved there (or
     * deleted) for earlier readers: the keeper asks when that isn't a fast-forward. Only the owner.
     */
    async overrideBranch(hive, name, commit, reason, progress = () => {}) {
      if (!this.me || this.me.key !== hive.ownerKey) throw new Error("Only the repository's owner overrides the merge policy.");
      const why = String(reason || "").trim();
      if (!why) throw new Error("Give a reason: everyone sees it with the override.");
      const bytes = enc.encode(why);
      if (bytes.length > 288) throw new Error(`The reason is too long: ${bytes.length} bytes, at most 288.`);
      const st = await this.policyOf(hive, { fresh: true });
      const b = st && st.on && st.branches.get(name);
      if (!b) throw new Error(`${name} isn't a branch the merge policy guards.`);
      const len = (b.accepted || b.raw || (b.start && b.start.commit) || "").length || (hive.store.format === "sha256" ? 64 : 40);
      if (commit !== null) {
        if (!/^[0-9a-f]+$/.test(commit || "") || commit.length !== len) throw new Error("Which commit? Give its full id.");
        let c = null;
        try { c = await hive.need(() => hive.store.commit(commit)); } catch { c = null; }
        if (!c) throw new Error(`${commit.slice(0, 7)} isn't in any push of this repository: push it first (to any branch).`);
      }
      const target = commit === null ? "0".repeat(len) : commit;
      let bin = "";
      for (const x of bytes) bin += String.fromCharCode(x);
      await this.putSealLine(hive, { kind: "override", ref: b.ref, seq: this.sealSeq(), commit: target, reason: btoa(bin) }, progress);
      // the contract's branch follows, for earlier pages and helpers
      if (commit === null ? b.raw : b.raw !== commit) {
        progress(commit === null ? `Deleting ${name}…` : `Moving ${name} to ${commit.slice(0, 7)}…`);
        await this.moveRefs(hive, [{ name: b.ref, target }], progress);
      }
      return this.loadHive(hive.owner, hive.name, { fresh: true });
    }

    /**
     * What a pull request needs before its target takes it, for its card: null when the target
     * isn't guarded; else { guarded, name, accepted, merged, verdict, words, rewrite, why, waiting }
     * (`waiting`: Merge when ready put it up as a candidate).
     */
    async policyForPull(hive, th, tip) {
      const st = await this.policyOf(hive);
      if (!st || !st.on || !st.policy || !tip) return null;
      const name = shortRef(th.into);
      if (!HivePolicy.guards(st.policy, name, hive.defaultBranch)) return null;
      const b = st.branches.get(name);
      if (!b) return null;
      const p = await st.preview(name, tip);
      return p && { guarded: true, name, accepted: b.accepted, ...p };
    }

    /**
     * A maintainer's go-ahead for CI runners to run a pull request's commit
     * (HV-123: a comment with `approve`; a stranger's pull request waits for
     * one, and a new push for a new one). Its body says so to older pages.
     */
    async approveRun(hive, th, commit) {
      if (!hive.isKeeper) throw new Error("Only the repository's owner or a maintainer can approve a run.");
      if (th.kind !== "pollen") throw new Error("Only a pull request's commits are approved to run.");
      if (!/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(commit || "")) throw new Error("Which commit should run?");
      return this.post(hive, { type: "comment", thread: th.id, text: { body: `Approved CI runs at ${commit.slice(0, 7)}.`, approve: commit } });
    }

    /**
     * HV-192: a decision answered: a comment with `decide` (an option's index, or "other" with
     * the owner's or a keeper's words), its body quoting the question and the chosen option for
     * older pages and so later edits to the question can't change what was chosen, then a close,
     * in one update. Counts from the owner or a keeper; triggers nothing else.
     */
    async answerDecision(hive, th, choice, other = "", progress = () => {}) {
      if (!hive.isKeeper) throw new Error("Only the repository's owner or a maintainer answers a decision.");
      const d = th.decision;
      if (!d) throw new Error("That isn't a decision.");
      const words = String(other || "").trim();
      let body;
      if (choice === "other") {
        if (!words) throw new Error("Say what you decided.");
        body = `Decided “${quoteLine(th.title)}”: ${words}`;
      } else {
        if (!Number.isInteger(choice) || choice < 0 || choice >= d.options.length) throw new Error("Which option?");
        body = `Decided “${quoteLine(th.title)}”: ${quoteLine(d.options[choice])}${words ? `\n\n${words}` : ""}`;
      }
      const items = [{ type: "comment", thread: th.id, text: { body, decide: choice } }];
      if (th.status === "open") items.push({ type: "close", thread: th.id });
      return this.postAll(hive, items, progress);
    }

    /** HV-192: a decision someone else proposed, taken up by the owner or a keeper (it then shows in Decisions). */
    async acceptDecision(hive, th, progress = () => {}) {
      if (!hive.isKeeper) throw new Error("Only the repository's owner or a maintainer takes up a decision.");
      if (!th.decision) throw new Error("That isn't a decision.");
      return this.post(hive, { type: "comment", thread: th.id, text: { body: "Accepted as a decision to make.", accept_decision: true } }, progress);
    }

    // ---- HV-130: runners' global scores (web/exchange.js), read with gets by PLAN's rules ----

    /** The keeper's ci-scores list, read once: the scores computed in the last day. */
    loadScores() {
      if (!this.ciScoresLoad) {
        this.ciScoresLoad = (async () => {
          let text = "";
          try { [text] = await this.keeper.sendText(`list ${SCORE_LIST}`); } catch { return; }
          const stale = [];
          for (const item of text.split("\n").filter(Boolean)) {
            const m = /^([0-9a-f]{64})\.(\d{1,3})\.([0-9a-f]{64}|-)\.(\d{1,12})\.(\d{1,12})$/.exec(item);
            const at = m ? Number(m[5]) * 1000 : 0;
            if (m && Date.now() - at < SCORE_MS && Number(m[2]) <= 100 && !this.ciScores.has(m[1])) this.ciScores.set(m[1], { score: Number(m[2]), owner: m[3] === "-" ? "" : m[3], firstSeen: Number(m[4]), at, item });
            else stale.push(item);
          }
          for (const item of stale) this.keeper.sendText(`remove ${SCORE_LIST} ${item}`).catch(() => {});
        })();
      }
      return this.ciScoresLoad;
    }

    /** A runner's score from the last day (this page's or the keeper's list), or null. */
    scoreOf(key) {
      const e = this.ciScores.get(key);
      return e && Date.now() - e.at < SCORE_MS ? e.score : null;
    }

    /** The owner a runner's score found (linked both ways), "" for none, null when not known. */
    runnerOwnerOf(key) {
      const e = this.ciScores.get(key);
      return e && Date.now() - e.at < SCORE_MS ? e.owner : null;
    }

    /** What web/ci.js `judge` needs for `hive`'s checks: { hiveOwner, maintainers, owners, scores }, from this page's scores. */
    ciContext(hive) {
      const ci = this.ciCached(hive);
      const owners = new Map(), scores = new Map();
      for (const k of (ci && ci.strangers) || []) {
        const sc = this.scoreOf(k), o = this.runnerOwnerOf(k);
        scores.set(k, sc);
        if (o) owners.set(k, o);
      }
      return { hiveOwner: hive.ownerKey, maintainers: (hive.keepers || []).map((k) => k.key), owners, scores };
    }

    /** Keeps a score (this page, and the keeper's list: the newest MAX_SCORES). */
    keepScore(key, r) {
      const item = `${key}.${r.score}.${r.owner || "-"}.${Math.floor(r.firstSeen)}.${Math.floor(r.at / 1000)}`;
      const old = this.ciScores.get(key);
      this.ciScores.set(key, { score: r.score, owner: r.owner || "", firstSeen: r.firstSeen, at: r.at, item });
      const drop = [old && old.item].filter((x) => x && x !== item);
      const kept = [...this.ciScores.entries()].filter(([, e]) => e.item).sort((a, b) => b[1].at - a[1].at);
      for (const [, e] of kept.slice(MAX_SCORES)) { drop.push(e.item); e.item = null; }
      if (!this.keeper) return;
      this.scoreChain = (this.scoreChain || Promise.resolve()).then(async () => {
        for (const x of drop) await this.keeper.sendText(`remove ${SCORE_LIST} ${x}`);
        await this.keeper.sendText(`add ${SCORE_LIST} ${item}`);
      }).catch(() => {});
    }

    /**
     * The scores of `keys` a view needs and this page doesn't have from the
     * last day: computed in the background, SCORES_AT_ONCE at a time
     * (onScores tells the page as each comes). Resolves when all are done.
     */
    needScores(keys) {
      const want = [...new Set(keys)].filter((k) => this.scoreOf(k) === null);
      return Promise.all(want.map((k) => {
        if (!this.scoreRuns.has(k)) {
          this.scoreRuns.set(k, new Promise((resolve) => this.scoreQueue.push({ key: k, resolve })));
          this.nextScore();
        }
        return this.scoreRuns.get(k);
      }));
    }

    nextScore() {
      while (this.scoreBusy < SCORES_AT_ONCE && this.scoreQueue.length) {
        const { key, resolve } = this.scoreQueue.shift();
        this.scoreBusy++;
        this.runnerScore(key, { fresh: true }).catch(() => null).then((r) => {
          this.scoreBusy--;
          this.scoreRuns.delete(key);
          resolve(r);
          try { this.onScores(key, r); } catch { /* the page's to mind */ }
          this.nextScore();
        });
      }
    }

    /** The public-meadow repositories of owner `key` (hex) as "<owner base58>/<name>": its shards, read (not followed), kept a few minutes. */
    meadowNamesOf(key) {
      const e = this.meadowOf.get(key);
      if (e && Date.now() - e.at < MEADOW_MS) return e.names;
      const names = this.shardsOfKey(key).then((shards) => new Set(shards.flatMap((sh) => sh.items).filter((x) => x.ownerKey === key).map((x) => hiveId(this.b58(key), x.name))), () => new Set());
      this.meadowOf.set(key, { at: Date.now(), names });
      return names;
    }

    /** Of a card's `served` repositories, the ones in the public meadow (a Set): each owner's shards, read once. */
    async meadowSet(served, count) {
      const owners = [...new Set((served || []).map((h) => h.slice(0, h.indexOf("/"))))];
      const out = new Set();
      await pool(owners, 4, async (b58) => {
        let key;
        try { key = this.keyOf(b58); } catch { return; }
        if (!this.meadowOf.has(key) || Date.now() - this.meadowOf.get(key).at >= MEADOW_MS) count.shards++;
        for (const h of await this.meadowNamesOf(key)) out.add(h);
      });
      return out;
    }

    /**
     * One repository of a score's neighbourhood (`id` "<owner base58>/<name>"),
     * read with gets: its hive, its default branch's `.hive/ci` (from the
     * branch's snapshot), and then the ci contracts of `subject`, of each
     * runner the file lists and, with `board`, of up to
     * BOARD_RUNNERS_PER_REPO of its ci-board's runners. `room` is what's
     * left of PLAN.maxGets: a repository that doesn't fit isn't read past
     * its file (`over`). -> { id, ownerKey, file, listed, runs: [result], gets, left (why, or ""), over }
     */
    async scoreRepo(id, subject, room, { board = false } = {}) {
      const X = XC(), ms = X.PLAN.answerSeconds * 1000;
      const out = { id, ownerKey: "", file: null, listed: [], runs: [], gets: 0, left: "", over: false };
      if (room < 3) { out.over = true; out.left = "over the reads a score may make"; return out; }
      const slash = id.indexOf("/");
      let ownerKey;
      try { ownerKey = this.keyOf(id.slice(0, slash)); } catch { out.left = "not a repository's name"; return out; }
      const name = id.slice(slash + 1);
      out.ownerKey = ownerKey;
      const params = H.params(ownerKey, name);
      const loaded = this.hives.get(`${ownerKey}/${name}`);
      let file = null;
      if (loaded && loaded.kind !== "fgit") {
        const got = await within(ciFileOf(loaded), ms);
        file = got ? got.file : null;
      } else {
        out.gets++;
        const text = await within(this.client.contract("hive", params).getText({ timeoutMs: ms }).catch(() => null), ms + 500);
        if (!text) { out.left = "didn't answer in time"; return out; }
        let records;
        try { records = H.parseState(text); } catch { out.left = "its state didn't read"; return out; }
        const about = H.decodeAbout((H.meta(records) || {}).about || "");
        const ref = H.effectiveRefs(records).find((r) => r.name === `refs/heads/${about.default_branch || "main"}`);
        const snap = ref && H.snapOf(records, ref.target);
        if (!snap) { out.left = "no snapshot of its default branch to read .hive/ci from"; return out; }
        let files = this.snapFiles.get(snap);
        if (!files) {
          out.gets++;
          const got = await within(this.combState(snap).catch(() => null), ms);
          if (!got || got.state === null) { out.left = "its snapshot didn't answer in time"; return out; }
          try { files = { ...G.combFiles(got.state), state: got.state }; } catch { out.left = "its snapshot didn't read"; return out; }
          this.snapFiles.set(snap, files);
        }
        try {
          const st = new G.ObjectStore();
          st.addIndexedBundle(files.bundle, files.idx);
          const tip = st.commit(ref.target);
          const e = tip && st.lookup(tip.tree, CI.PATH);
          const data = e && e.type === "blob" ? st.blob(e.id) : null;
          file = data ? CI.parse(G.text(data)) : null;
        } catch { file = null; }
      }
      out.file = file;
      out.listed = file && file.valid ? file.runners.map((r) => r.key) : [];
      const keys = [...new Set([subject, ...out.listed])];
      let boardRunners = [];
      if (board && file && file.valid && file.open) {
        if (out.gets + 1 + keys.length > room) { out.over = true; out.left = "over the reads a score may make"; return out; }
        out.gets++;
        boardRunners = ((await within(this.ciBoard(params), ms)) || []).filter((b) => !keys.includes(b.key))
          .sort((a, b) => (a.rank < b.rank ? -1 : a.rank > b.rank ? 1 : 0)).slice(0, BOARD_RUNNERS_PER_REPO).map((b) => b.key);
      }
      const all = [...keys, ...boardRunners];
      if (out.gets + all.length > room) { out.over = true; out.left = "over the reads a score may make"; return out; }
      out.gets += all.length;
      await pool(all, X.PLAN.inFlight, async (key) => {
        let text = null;
        try { text = await this.client.contract("ci", CI.runs.params(params, key)).getText({ timeoutMs: ms }); } catch { text = null; }
        if (!text) return;
        let recs;
        try { recs = CI.runs.parseState(text); } catch { return; }
        for (const r of recs) out.runs.push({ hive: id, hiveOwner: ownerKey, runner: key, commit: r.commit, job: r.job, platform: r.platform, status: r.status, started: r.started, ended: r.ended, cpus: CI.runs.extOf(r).cpus || 0 });
      });
      return out;
    }

    /**
     * HV-130: runner `key`'s global score (web/exchange.js `score`) and its
     * evidence, read now by PLAN's rules: its card's `served` repositories in
     * the public meadow (the first 8 by BLAKE3 order), the runners it agreed
     * with most there (4, each from its first 2 repositories), at most 120
     * gets, 4 at a time, no subscriptions. Kept a day (keepScore). `fresh`
     * reads again; else this session's last result. `progress(text)`.
     * -> { key, score, owner, firstSeen, at, card, evidence }
     */
    async runnerScore(key, { fresh = false, progress = () => {} } = {}) {
      if (!fresh && this.scoreFull.has(key)) return this.scoreFull.get(key);
      const X = XC();
      if (!X) throw new Error("This page can't compute scores.");
      const PLAN = X.PLAN, now = Math.floor(Date.now() / 1000);
      const count = { gets: 0, profiles: 0, shards: 0 };
      const profile = async (k) => { if (!this.profiles.has(k)) count.profiles++; return this.loadProfile(k).catch(() => null); };
      const linkedOwner = async (runner, p) => {
        const card = p && p.runner;
        if (!card || !card.owner) return "";
        return P.ownerOfRunner(runner, p, await profile(card.owner));
      };
      progress("Reading the runner's card…");
      // a score computed now reads the card now (one get of ~120): this session's copy may be from before the
      // runner served anything (HV-130 step 9: a page open since the runner was linked scored its first card)
      this.profiles.delete(key);
      this.forgetAbsent(this.profileHandle(key).idString); // a card written since this page read none
      const mine = await profile(key);
      const card = mine && mine.runner ? mine.runner : null;
      const owner = await linkedOwner(key, mine);
      const read = [], left = [];
      const anchors = new Map(); // runner -> Set(owner of a meadow repository listing it)
      const owners = new Map(); // runner -> its owner (linked both ways)
      if (owner) owners.set(key, owner);
      const results = [];
      const take = (r) => {
        count.gets += r.gets;
        read.push(r);
        if (r.left) { left.push({ hive: r.id, why: r.left }); return; }
        for (const k of r.listed) { if (!anchors.has(k)) anchors.set(k, new Set()); anchors.get(k).add(r.ownerKey); }
        results.push(...r.runs);
      };
      let repos1 = [];
      if (card) {
        progress("Finding its repositories in the public meadow…");
        const meadow = await this.meadowSet(card.served, count);
        repos1 = X.firstRepos(key, card.served, meadow);
        for (let i = 0; i < repos1.length; i++) {
          progress(`Read ${i} of ${repos1.length} of its repositories…`);
          const r = await this.scoreRepo(repos1[i], key, PLAN.maxGets - count.gets, { board: true });
          take(r);
          if (r.over) { for (const h of repos1.slice(i + 1)) left.push({ hive: h, why: "over the reads a score may make" }); break; }
        }
      }
      const input = () => ({
        subject: key, now,
        anchors: [...anchors].map(([runner, os]) => ({ runner, owners: [...os].sort() })).sort((a, b) => (a.runner < b.runner ? -1 : 1)),
        owners: [...owners].map(([runner, o]) => ({ runner, owner: o })).sort((a, b) => (a.runner < b.runner ? -1 : 1)),
        repos1, results,
      });
      // step 2: the runners it agreed with most there, each from its own first repositories
      const pre = X.score(input());
      const stepOwners = new Set(owner ? [owner] : []);
      for (const s of pre.step2) {
        const p = await profile(s);
        const so = await linkedOwner(s, p);
        if (so) { owners.set(s, so); stepOwners.add(so); }
        if (!p || !p.runner) continue;
        const meadow = await this.meadowSet(p.runner.served, count);
        let over = false;
        for (const h of X.secondRepos(s, p.runner.served, meadow)) {
          if (read.some((r) => r.id === h && !r.left)) continue;
          progress(`Reading ${h}, for a runner it agreed with…`);
          const r = await this.scoreRepo(h, s, PLAN.maxGets - count.gets);
          take(r);
          if (r.over) { over = true; break; }
        }
        if (over) break;
      }
      // the same owner: other runners' cards (by key, SCORE_CARDS at most) that name the subject's or a step-2 runner's owner
      if (stepOwners.size) {
        const others = [...new Set(results.map((r) => r.runner))].filter((k) => k !== key && !owners.has(k)).sort().slice(0, SCORE_CARDS);
        await pool(others, 4, async (k) => {
          const p = await profile(k);
          if (p && p.runner && stepOwners.has(p.runner.owner)) { const o = await linkedOwner(k, p); if (o) owners.set(k, o); }
        });
      }
      const inp = input();
      const got = X.score(inp);
      const at = Date.now();
      const out = { key, score: got.score, owner, firstSeen: got.firstSeen, at, card, evidence: this.scoreEvidence(key, inp, got, read, left, count) };
      this.keepScore(key, out);
      this.scoreFull.set(key, out);
      return out;
    }

    /**
     * What a runner page shows of a score: its runs, its comparisons with
     * anchors and step-2 runners (each with that runner's score when this
     * page has one), the meadow repositories that list it, what was read
     * and left out, and the personal note (runners your own repositories
     * list, from the ones this page has open).
     */
    scoreEvidence(key, input, got, read, left, count) {
      const X = XC();
      const anchors = new Set(input.anchors.map((a) => a.runner));
      const step2 = new Set(got.step2);
      const mineRuns = input.results.filter((r) => r.runner === key && X.outcome(r.status));
      const others = input.results.filter((r) => r.runner !== key && X.outcome(r.status));
      const comparisons = [];
      for (const r of mineRuns) {
        for (const o of others) {
          const a = X.agree(r, o);
          if (a === null || !(anchors.has(o.runner) || step2.has(o.runner))) continue;
          comparisons.push({ hive: r.hive, commit: r.commit, job: r.job, platform: r.platform, other: o.runner, agree: a, anchor: anchors.has(o.runner), otherScore: this.scoreOf(o.runner) });
        }
      }
      comparisons.sort((a, b) => (a.agree - b.agree) || (b.otherScore || 0) - (a.otherScore || 0) || (a.hive < b.hive ? -1 : a.hive > b.hive ? 1 : 0) || (a.commit < b.commit ? -1 : 1));
      const ownListed = new Set();
      for (const h of this.hives.values()) {
        if (!(h.isOwner || h.isKeeper) || h.kind === "fgit") continue;
        const ci = this.ciCached(h);
        for (const r of (ci && ci.file && ci.file.valid ? ci.file.runners : [])) ownListed.add(r.key);
      }
      const personal = comparisons.filter((c) => c.agree && ownListed.has(c.other)).length;
      return {
        runs: mineRuns.length, agreements: got.agreements, disagreements: got.disagreements, e1000: got.e1000, step2: got.step2,
        comparisons: comparisons.slice(0, 40), compared: comparisons.length,
        listedBy: read.filter((r) => !r.left && r.listed.includes(key)).map((r) => r.id),
        read: read.filter((r) => !r.left).map((r) => r.id), left,
        gets: count.gets, profiles: count.profiles, shards: count.shards,
        personal: { agreements: personal, listedByYours: ownListed.has(key), yours: ownListed.size },
      };
    }

    // ---- the meadow (HV-16, src/contracts/meadow.zig): curated meadows; the public one is in shards (HV-77, below) ----

    /** A curated meadow (the curator's hex key). HV-77: the single public meadow (curator null) is retired from the page: the shards hold it. */
    meadowHandle(curator) {
      if (!curator) throw new Error("The public meadow is in shards now (HV-77).");
      return this.client.contract("meadow", M.curatedParams(curator));
    }

    /** The meadows to pick from: the public one, then the curated ones in the keeper's `meadows` list. */
    async meadows() {
      const [text] = await this.keeper.sendText("list meadows");
      const keys = text.split("\n").filter((k) => H.isHex(k, 64));
      await this.loadProfiles(keys);
      return [{ curator: null, name: "Public meadow" }, ...keys.map((k) => ({ curator: k, id: this.b58(k), name: this.personName(k), mine: k === this.me.key }))];
    }

    async setMeadow(curator, on) {
      if (!H.isHex(curator, 64)) throw new Error("A meadow is named by its curator's key.");
      await this.keeper.sendText(`${on ? "add" : "remove"} meadows ${curator}`);
    }

    /** A meadow's records, as the network has them now. */
    async meadowRecords(curator) {
      // HV-69: a meadow nobody listed in yet is put once, empty: the next look finds it at once
      // HV-108: not followed; read again each time Explore or Settings shows it
      return M.parseState((await this.optional(this.meadowHandle(curator), { fill: M.emptyState })).text);
    }

    /** The hives a meadow shows, with owners' names: [{ owner (id), ownerKey, ownerName, name, description, topics, archived, movedTo, hive, seq }]. */
    async loadMeadow(curator, records = null) {
      const items = M.listings(records || (await this.meadowRecords(curator)));
      await this.loadProfiles([...new Set(items.map((x) => x.owner))]);
      return items.map((x) => ({ ...x, ownerKey: x.owner, owner: this.b58(x.owner), ownerName: this.personName(x.owner), movedTo: x.moved_to }))
        .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : a.ownerName < b.ownerName ? -1 : 1));
    }

    // ---- the public meadow in shards (HV-77, src/contracts/meadow_shard.zig, web/shards.js) ----

    /** A shard of the public meadow, owned by M.PUBLIC_OWNER: a generation's `count`, its `index`, a series. */
    shardHandle(count, index, series = 0) { return this.client.contract(S.KIND, S.shardParams(M.PUBLIC_OWNER, series, count, index)); }

    /** The shards a visit of Explore walks: every generation's, from a random one (`start`, 0 to 1). */
    shardOrder(start = Math.random()) { return S.visitOrder(S.GENERATIONS, start); }

    /**
     * One shard of the public meadow, every series of it (a moved shard is
     * read on to its newest; the older ones still hold listings): { count,
     * index, parts: [{ series, handle, params, text, records, mod }], series
     * (the newest), items }. A shard nobody wrote yet is put empty once
     * (HV-69); not followed (HV-108): read again each time it's shown.
     */
    async loadShard(count, index) {
      const parts = [];
      for (let series = 0; ;) {
        const handle = this.shardHandle(count, index, series);
        const { text } = await this.optional(handle, { fill: S.emptyState });
        const records = S.parseState(text);
        const mod = S.moderation(records);
        parts.push({ series, handle, params: S.shardParams(M.PUBLIC_OWNER, series, count, index), text: text || S.emptyState, records, mod });
        if (!(mod.moved > series) || mod.moved > 255) break;
        series = mod.moved;
      }
      return { count, index, parts, series: parts[parts.length - 1].series, items: this.shardItems(count, index, parts) };
    }

    /**
     * The listings a shard shows, the newest series' record of each hive
     * first: [{ owner (id), ownerKey, ownerName (the profile's, once read),
     * owner_name (the listing's), name, description, topics, archived,
     * movedTo, hive, seq, count, index, series }].
     */
    shardItems(count, index, parts) {
      const seen = new Map();
      for (const part of [...parts].reverse()) {
        for (const r of part.records) if ((r.kind === "list" || r.kind === "unlist") && !seen.has(r.hive)) seen.set(r.hive, { r, series: part.series });
      }
      return [...seen.values()].filter(({ r }) => r.on).map(({ r, series }) => {
        const l = S.decodeListing(r.about);
        return { ...r, ...l, ownerKey: r.owner, owner: this.b58(r.owner), ownerName: this.personParts(r.owner).name, movedTo: l.moved_to, count, index, series };
      });
    }

    /**
     * The public meadow's moderation over the shards read (`shards`, from
     * loadShard): { owner, isOwner, mayModerate, version, mods, hides, bans,
     * targets (every moderation record), parts (per part: count, index,
     * series, targets, listings), fullest (the most targets in one part) }.
     * The newest mods record anywhere names the mods (every generation gets
     * the same version).
     */
    shardModeration(shards) {
      const owner = M.PUBLIC_OWNER;
      let mods = null;
      const hides = [], bans = [], parts = [];
      let targets = 0;
      for (const sh of shards) for (const part of sh.parts) {
        if (part.mod.version && (!mods || part.mod.version > mods.version)) mods = part.mod;
        targets += part.mod.targets;
        parts.push({ count: sh.count, index: sh.index, series: part.series, targets: part.mod.targets, listings: part.mod.listings, moved: part.mod.moved });
        for (const r of part.mod.hides) hides.push({ hive: r.hive, ownerKey: r.owner, owner: this.b58(r.owner), name: r.name, by: r.signer });
        for (const r of part.mod.bans) bans.push({ key: r.key, id: this.b58(r.key), by: r.signer });
      }
      const modKeys = mods ? mods.mods : [];
      return {
        owner, isOwner: this.me.key === owner, mayModerate: this.me.key === owner || modKeys.includes(this.me.key),
        version: mods ? mods.version : 0, mods: modKeys, hides, bans, targets, parts,
        fullest: parts.reduce((n, p) => Math.max(n, p.targets), 0),
      };
    }

    /** The public meadow's shards an owner key belongs to: one per generation, read. */
    shardsOfKey(key) { return Promise.all(S.GENERATIONS.map((count) => this.loadShard(count, S.shardOf(key, count)))); }

    /** Signs a shard record (`params`: the shard's, or the generation's for mods) as contract type meadow: the keeper asks its meadow questions. */
    async signShard(params, body) {
      this.mustHaveKey();
      const [line] = await this.askKeeper(this.keeper, `sign\n${S.SIGN_TYPE}\n${H.toHex(params)}\n${S.formatBody(body)}`);
      return line;
    }

    /**
     * Puts `lines` into a shard's part with what the page knows of it (and the
     * generation's newest mods line, if the part lacks it), as the contract's
     * canonical state: a node that doesn't have the part checks the put as it
     * is. Returns the part's records as the node has them after, or null.
     */
    async putShard(part, lines, modsLine = null) {
      const add = modsLine && !part.records.some((r) => r.line === modsLine) ? [modsLine] : [];
      await part.handle.put(S.canonical(part.params, [...part.records.map((r) => r.line), ...add, ...lines]));
      this.present(part.handle);
      const text = await part.handle.getText({ timeoutMs: OPTIONAL_MS }).catch(() => null);
      return text === null ? null : S.parseState(text);
    }

    /** The newest mods line of a generation among the shards read, or null. */
    newestModsLine(shards, count) {
      let best = null;
      for (const sh of shards) if (sh.count === count) for (const part of sh.parts) if (part.mod.version && (!best || part.mod.version > best.version)) best = part.mod;
      return best ? best.modsLine : null;
    }

    /**
     * HV-73's lesson for the shards: a part whose mods record is older than
     * its generation's newest (a moderator added or removed since) gets the
     * newest, in the background, once per page. Anyone may put the owner's
     * line. Returns how many parts were brought up to date.
     */
    syncShardMods(shards) {
      this.modsSynced = this.modsSynced || new Set();
      let n = 0;
      for (const count of new Set(shards.map((sh) => sh.count))) {
        const line = this.newestModsLine(shards, count);
        if (!line) continue;
        for (const sh of shards) if (sh.count === count) for (const part of sh.parts) {
          const id = `${part.handle.idString} ${line}`;
          if (part.records.some((r) => r.line === line) || this.modsSynced.has(id)) continue;
          this.modsSynced.add(id);
          n++;
          this.putShard(part, [], line).catch((e) => console.warn("Hive: couldn't bring a meadow shard's moderators up to date:", e.message));
        }
      }
      return n;
    }

    /**
     * Hides a hive in the public meadow, or puts it back (`kind` hide or
     * unhide, `target` the hive's params hex), or bans a key or lifts the ban
     * (ban or unban, `target` the key's hex), in the target's shard: the part
     * holding its listing or its last record (the newest series otherwise),
     * the next seq, signed with your key (the owner's or a mod's). A ban goes
     * into the key's shard in every generation. Hiding and banning ask in
     * your node first. A new target in a part that has MAX_MODERATION is
     * refused (HV-77 5c: past it the contract trims): the error says which
     * part, for the owner to move it to its next series.
     */
    async moderate(kind, target) {
      if (!["hide", "unhide", "ban", "unban"].includes(kind)) throw new Error("not a moderation");
      const hides = kind === "hide" || kind === "unhide";
      const ownerKey = hides ? H.parseParams(H.fromHex(target)).owner : target;
      const shards = await this.shardsOfKey(ownerKey);
      if (!this.shardModeration(shards).mayModerate) throw new Error("Only the meadow's owner and its moderators can do that.");
      const mine = (r) => (hides ? (r.kind === "hide" || r.kind === "unhide") && r.hive === target : (r.kind === "ban" || r.kind === "unban") && r.key === target);
      const last = shards.flatMap((sh) => sh.parts.flatMap((p) => p.records)).filter(mine).reduce((n, r) => Math.max(n, r.seq), 0);
      // where: hides into the part with the hive's listing or record; bans into each generation's newest part and every part where the key lists
      const where = [];
      for (const sh of shards) {
        const newest = sh.parts[sh.parts.length - 1];
        const holding = sh.parts.filter((p) => p.records.some((r) => mine(r) || (hides ? r.hive === target : r.owner === target && r.kind === "list")));
        if (hides) { if (holding.length) where.push(...holding.map((p) => ({ sh, p }))); }
        else for (const p of new Set([newest, ...holding])) where.push({ sh, p });
      }
      if (hides && !where.length) { const sh = shards[shards.length - 1]; where.push({ sh, p: sh.parts[sh.parts.length - 1] }); }
      const body = hides ? { kind, signer: this.me.key, hive: target, seq: last + 1 } : { kind, signer: this.me.key, key: target, seq: last + 1 };
      for (const { sh, p } of where) {
        if ((kind === "hide" || kind === "ban") && !p.records.some(mine) && p.mod.full) {
          throw Object.assign(new Error(`Part ${sh.index + 1} of ${sh.count} of the meadow has ${S.MAX_MODERATION} hides and bans, its most: the meadow's owner can move that part to its next series, which starts with room.`), { full: { count: sh.count, index: sh.index, series: p.series } });
        }
      }
      for (const { sh, p } of where) {
        const line = await this.signShard(p.params, body);
        const got = await this.putShard(p, [line], this.newestModsLine(shards, sh.count));
        if (got && !got.some((r) => r.line === line)) throw new Error("The meadow didn't keep the change.");
      }
    }

    /**
     * What naming `keys` as the public meadow's moderators means (HV-77 5c):
     * per generation, the `kept` ids of former mods' records over every
     * shard of it, and the records past MAX_KEPT that would lapse (`lapsed`,
     * with the part each lives in). Reads every shard.
     */
    async planMods(keys) {
      if (this.me.key !== M.PUBLIC_OWNER) throw new Error("Only the meadow's owner names its moderators.");
      const mods = [...new Set(keys)].filter((k) => k !== M.PUBLIC_OWNER).sort();
      if (mods.some((k) => !H.isHex(k, 64))) throw new Error("A moderator is a key.");
      if (mods.length > S.MAX_MODS) throw new Error(`A meadow has at most ${S.MAX_MODS} moderators.`);
      const shards = await Promise.all(S.visitOrder(S.GENERATIONS, 0).map(({ count, index }) => this.loadShard(count, index)));
      const generations = S.GENERATIONS.map((count) => {
        const where = new Map();
        for (const sh of shards) if (sh.count === count) for (const p of sh.parts) for (const r of p.mod.records) where.set(r.line, { sh, p });
        const { kept, lapsed } = S.keptFor([...where.keys()].map((l) => S.parseLine(l)), M.PUBLIC_OWNER, mods);
        return { count, kept, lapsed: lapsed.map((r) => ({ r, ...where.get(r.line) })) };
      });
      return { mods, shards, generations, lapsed: generations.reduce((n, g) => n + g.lapsed.length, 0), version: this.shardModeration(shards).version };
    }

    /**
     * The owner names the public meadow's moderators: one mods record per
     * generation (signed once, over the generation's params; one question in
     * your node each), put into every shard and series of it. What a removed
     * moderator did stays through `kept`, 512 ids a generation; with `resign`,
     * the records past that are signed again as the owner's (each asks).
     */
    async setMods(keys, { plan = null, resign = false } = {}) {
      plan = plan || (await this.planMods(keys));
      for (const g of plan.generations) {
        const line = await this.signShard(S.generationParams(M.PUBLIC_OWNER, g.count), { kind: "mods", seq: plan.version + 1, mods: plan.mods, kept: g.kept });
        const parts = plan.shards.filter((sh) => sh.count === g.count).flatMap((sh) => sh.parts);
        const got = await Promise.all(parts.map((p) => this.putShard(p, [line]).catch(() => null)));
        if (!got.some((recs) => recs && recs.some((r) => r.line === line))) throw new Error("The meadow didn't keep the change.");
        if (resign) {
          for (const { r, p } of g.lapsed) {
            const body = r.kind === "hide" || r.kind === "unhide" ? { kind: r.kind, signer: this.me.key, hive: r.hive, seq: r.seq + 1 } : { kind: r.kind, signer: this.me.key, key: r.key, seq: r.seq + 1 };
            await this.putShard(p, [await this.signShard(p.params, body)], line);
          }
        }
      }
    }

    /**
     * The owner moves one shard to its next series (HV-77 3b, 5c): a flooded
     * part's moderation is full, the next series starts empty. Signed without
     * the keeper asking and for good (the highest series wins), so the page
     * asks first (app.js) and only ever moves to the current series + 1. The
     * generation's mods line goes into the new series with it.
     */
    async moveShard(count, index) {
      if (this.me.key !== M.PUBLIC_OWNER) throw new Error("Only the meadow's owner moves a part of it.");
      const sh = await this.loadShard(count, index);
      const part = sh.parts[sh.parts.length - 1];
      if (part.series >= 255) throw new Error("This part of the meadow is at its last series: the meadow needs a new generation.");
      const line = await this.signShard(part.params, { kind: "moved", seq: part.series + 1 });
      await this.putShard(part, [line]);
      const next = { series: part.series + 1, handle: this.shardHandle(count, index, part.series + 1), params: S.shardParams(M.PUBLIC_OWNER, part.series + 1, count, index), records: [] };
      const modsLine = this.newestModsLine([sh], count);
      await this.putShard(next, modsLine ? [modsLine] : []);
      return part.series + 1;
    }

    /**
     * The owner opens the next generation (twice the newest's shards): every
     * shard of it put with the moderators' record (one question in your node),
     * so none is a missing contract. Pages read it once a release adds the
     * count to HiveShards.GENERATIONS. Returns the count.
     */
    async openGeneration() {
      if (this.me.key !== M.PUBLIC_OWNER) throw new Error("Only the meadow's owner opens a generation.");
      const last = S.GENERATIONS[S.GENERATIONS.length - 1];
      const count = Math.min(last * 2, 0xffff);
      if (count === last) throw new Error("The meadow has as many shards as it can.");
      const now = await Promise.all(Array.from({ length: last }, (_, index) => this.loadShard(last, index)));
      const m = this.shardModeration(now);
      const line = await this.signShard(S.generationParams(M.PUBLIC_OWNER, count), { kind: "mods", seq: Math.max(1, m.version), mods: m.mods, kept: [] });
      await Promise.all(Array.from({ length: count }, (_, index) => this.putShard({ handle: this.shardHandle(count, index, 0), params: S.shardParams(M.PUBLIC_OWNER, 0, count, index), records: [] }, [line])));
      return count;
    }

    // ---- HV-130 step 6b: the CI wanted board (src/contracts/ci_wanted.zig, web/ciwanted.js) ----

    /** The board's period now, and the one before it: readers read both (a post lives 30 to 60 days). */
    wantedPeriods(ms = Date.now()) { const now = W().periodOf(ms); return now > 0 ? [now, now - 1] : [now]; }

    /** When `period` ends, as a Date (the next one starts). */
    wantedPeriodEnd(period) { return new Date((period + 1) * W().PERIOD_SECONDS * 1000); }

    /** A shard of the board: the public meadow's owner's, period `period`, part `index` of 16. */
    wantedHandle(period, index) { return this.client.contract(W().KIND, W().shardParams(M.PUBLIC_OWNER, period, W().SHARDS, index)); }

    /**
     * One shard of the board, read with a get (never followed; a shard nobody
     * put yet reads as empty, and isn't put: the first poster puts it):
     * { period, index, params, handle, text, records, mod, posts }.
     */
    async loadWantedShard(period, index) {
      const Wd = W();
      const handle = this.wantedHandle(period, index);
      const params = Wd.shardParams(M.PUBLIC_OWNER, period, Wd.SHARDS, index);
      // a shard nobody had put when this page (or an earlier one) looked: asked again when the node said so
      // at once (a local node's "not there" costs nothing); a network node's unanswered wait stays remembered
      const seen = this.absent.get(handle.idString);
      let text = null;
      try {
        if (seen && !seen.late) { text = await this.fetchText(handle, OPTIONAL_MS); if (text !== null) this.forgetAbsent(handle.idString); }
        else ({ text } = await this.optional(handle));
      } catch (e) { if (!e || !e.timedOut) console.warn(`Hive: couldn't read part ${index + 1} of CI wanted:`, e.message); }
      let records = [];
      try { records = Wd.parseState(params, text); } catch { records = []; }
      const mod = Wd.moderation(records);
      return { period, index, params, handle, text, records, mod, posts: Wd.posts(records).map((x) => ({ ...x, period, index })) };
    }

    /** A key's shards of the board: this period's and the last one's. */
    wantedShardsOfKey(key) { const i = W().shardOf(key); return Promise.all(this.wantedPeriods().map((p) => this.loadWantedShard(p, i))); }

    /** The newest mods line among `shards` of the board (one line serves every period), or null. */
    newestWantedMods(shards) {
      let best = null;
      for (const sh of shards) if (sh.mod.version && (!best || sh.mod.version > best.version)) best = sh.mod;
      return best ? best.modsLine : null;
    }

    /** The zero bits a post on the board needs now: 20, plus the newest mods record's `extra` (HV-139, the owner's dial for a flood). */
    wantedBits(shards) {
      let best = null;
      for (const sh of shards) if (sh.mod.version && (!best || sh.mod.version > best.version)) best = sh.mod;
      return W().DIFFICULTY + (best ? best.extra : 0);
    }

    /**
     * Puts `lines` into a board shard with the records the page has of it and
     * the newest mods line known (copying the moderators into a new period's
     * shard), as the contract's canonical state. Returns the records after, or null.
     */
    async putWanted(sh, lines, modsLine = null) {
      const Wd = W();
      const add = modsLine && !sh.records.some((r) => r.line === modsLine) ? [modsLine] : [];
      await sh.handle.put(Wd.canonical(sh.params, [...sh.records.map((r) => r.line), ...add, ...lines]));
      this.present(sh.handle);
      const text = await sh.handle.getText({ timeoutMs: OPTIONAL_MS }).catch(() => null);
      return text === null ? null : Wd.parseState(sh.params, text);
    }

    /** Signs a board record: a post as type ci-wanted (the keeper doesn't ask: the page did), moderation as meadow (the keeper asks its meadow questions). */
    async signWanted(params, body) {
      this.mustHaveKey();
      const q = W().signRequest(params, body);
      const [line] = await this.askKeeper(this.keeper, `sign\n${q.type}\n${q.params}\n${q.line}`);
      return line;
    }

    /** The public meadow's bans and hides for `keys` (owners and signers), which the board honours: { hives: Set, keys: Set }. Cached for the page. */
    async meadowBlocks(keys) {
      this.meadowBlockOf = this.meadowBlockOf || new Map();
      const want = [...new Set(keys)].filter((k) => !this.meadowBlockOf.has(k));
      for (let i = 0; i < want.length; i += 4) {
        await Promise.all(want.slice(i, i + 4).map(async (k) => {
          try { this.meadowBlockOf.set(k, this.shardModeration(await this.shardsOfKey(k))); } catch { this.meadowBlockOf.set(k, null); }
        }));
      }
      const hives = new Set(), banned = new Set();
      for (const k of keys) {
        const m = this.meadowBlockOf.get(k);
        if (!m) continue;
        for (const x of m.hides) hives.add(x.hive);
        for (const x of m.bans) banned.add(x.key);
      }
      return { hives, keys: banned };
    }

    /** Whether `signer` may post for the hive (`hex`, its params): its owner, or a maintainer (one get of the hive, cached). */
    async wantedSignerOk(hex, signer) {
      const p = H.parseParams(H.fromHex(hex));
      if (signer === p.owner) return true;
      this.hiveKeepersOf = this.hiveKeepersOf || new Map();
      if (!this.hiveKeepersOf.has(hex)) {
        let keys = null;
        try {
          const { text } = await this.optional(this.handle(p.owner, p.name));
          keys = text === null ? [] : H.keepers(H.parseState(text), p.owner);
        } catch { keys = null; }
        this.hiveKeepersOf.set(hex, keys);
      }
      const keys = this.hiveKeepersOf.get(hex);
      return keys === null ? null : keys.includes(signer);
    }

    /**
     * Your hive on the board, for Settings: { posts (every signer's, this
     * period's and the last's), mine (your post), mineOld (yours is in the last
     * period only: post again), hidden, banned (the board's or the public
     * meadow's), evicted (you posted and the shard didn't keep it), shards,
     * period, ends }. Two gets (the owner's shard in both periods) and the
     * meadow's moderation of the owner's key.
     */
    async wantedOf(hive) {
      const Wd = W();
      const hex = H.toHex(H.params(hive.ownerKey, hive.name));
      const [shards, meadow, mine] = await Promise.all([
        this.wantedShardsOfKey(hive.ownerKey),
        this.meadowBlocks([hive.ownerKey, this.me.key]),
        this.keeper.sendText("list ci-wanted").then(([t]) => t.split("\n")).catch(() => []),
      ]);
      const [now, last] = shards;
      const hereNow = now.posts.filter((x) => x.hive === hex), hereLast = last ? last.posts.filter((x) => x.hive === hex) : [];
      const boardHidden = shards.some((sh) => sh.mod.hides.some((r) => r.hive === hex));
      const boardBanned = shards.some((sh) => sh.mod.bans.some((r) => r.key === hive.ownerKey || r.key === this.me.key));
      const hidden = boardHidden || meadow.hives.has(hex);
      const banned = boardBanned || meadow.keys.has(hive.ownerKey) || meadow.keys.has(this.me.key);
      const myNow = hereNow.find((x) => x.signer === this.me.key) || null;
      const myLast = hereLast.find((x) => x.signer === this.me.key) || null;
      const posted = mine.includes(`${now.period}.${hex}`);
      return {
        hex, posts: [...hereNow, ...hereLast], mine: myNow || myLast, mineOld: !myNow && !!myLast, hidden, banned,
        evicted: posted && !myNow && !hidden && !banned, shards, period: now.period, ends: this.wantedPeriodEnd(now.period),
        full: now.posts.length >= Wd.MAX_POSTS,
      };
    }

    /**
     * Posts the hive on the board for this period (or updates your post):
     * `platforms` (from `.hive/ci`'s open:), `need` (CPU-minutes a day),
     * `image` and `note` (what the jobs need). The owner or a maintainer only,
     * not hidden or banned; the proof of work in this page (a few seconds,
     * `progress` between slices); signed without the keeper asking (the page
     * asked first: app.js). Then the keeper's `ci-wanted` list notes it.
     */
    async postWanted(hive, { platforms, need, image = "", note = "" }, progress = () => {}) {
      const Wd = W();
      if (!hive.isKeeper) throw new Error("Only the repository's owner and maintainers ask for open runners.");
      const w = await this.wantedOf(hive);
      if (w.banned) throw new Error("Your key, or the repository's owner's, is banned from CI wanted (or the public meadow) by its moderators.");
      if (w.hidden) throw new Error("CI wanted's moderators (or the public meadow's) hid this repository.");
      const list = [...new Set(platforms)].sort();
      if (!list.length || list.length > 8) throw new Error("Name 1 to 8 platforms.");
      const n = Math.round(Number(need));
      if (!(n >= 0 && n <= Wd.MAX_NEED)) throw new Error(`CPU-minutes a day: 0 to ${Wd.MAX_NEED.toLocaleString()}.`);
      const sh = w.shards[0];
      const last = sh.records.filter((r) => (r.kind === "want" || r.kind === "unwant") && r.hive === w.hex && r.signer === this.me.key).reduce((m, r) => Math.max(m, r.seq), 0);
      const body = { kind: "want", hive: w.hex, signer: this.me.key, seq: last + 1, platforms: list, need: n, about: Wd.encodeAbout({ image, note }) };
      progress("Doing CI wanted's proof of work…");
      const stamped = await Wd.stamp(sh.params, body, this.wantedBits(w.shards), (k) => progress(`Doing CI wanted's proof of work (${k.toLocaleString()} tries)…`));
      progress("Signing…");
      const line = await this.signWanted(sh.params, stamped);
      const got = await this.putWanted(sh, [line], this.newestWantedMods(w.shards));
      if (!got || !got.some((r) => r.line === line)) throw new Error("CI wanted didn't keep the post: its part of the board is full. Try again later.");
      await this.keeper.sendText(`add ci-wanted ${sh.period}.${w.hex}`).catch(() => {}); // to tell a post the board dropped
    }

    /** Takes your post back (an `unwant`, with its proof of work) in each period it's in. */
    async unwant(hive, progress = () => {}) {
      const Wd = W();
      const w = await this.wantedOf(hive);
      const where = w.shards.filter((sh) => sh.posts.some((x) => x.hive === w.hex && x.signer === this.me.key));
      if (!where.length) throw new Error("You have no post for this repository on CI wanted.");
      for (const sh of where) {
        const last = sh.records.filter((r) => (r.kind === "want" || r.kind === "unwant") && r.hive === w.hex && r.signer === this.me.key).reduce((m, r) => Math.max(m, r.seq), 0);
        progress("Doing CI wanted's proof of work…");
        const stamped = await Wd.stamp(sh.params, { kind: "unwant", hive: w.hex, signer: this.me.key, seq: last + 1 }, this.wantedBits(w.shards), (k) => progress(`Doing CI wanted's proof of work (${k.toLocaleString()} tries)…`));
        const line = await this.signWanted(sh.params, stamped);
        const got = await this.putWanted(sh, [line], this.newestWantedMods(w.shards));
        if (!got || got.some((r) => r.kind === "want" && r.hive === w.hex && r.signer === this.me.key)) throw new Error("CI wanted didn't take the change.");
        await this.keeper.sendText(`remove ci-wanted ${sh.period}.${w.hex}`).catch(() => {});
      }
    }

    /**
     * The board for Explore: every shard of this period and the last (32
     * gets, 4 at a time, `each` after every one), never followed. Returns the
     * shards read.
     */
    async loadWanted(each = () => {}) {
      const slots = this.wantedPeriods().flatMap((period) => Array.from({ length: W().SHARDS }, (_, index) => ({ period, index })));
      const out = [];
      for (let i = 0; i < slots.length; i += 4) {
        out.push(...(await Promise.all(slots.slice(i, i + 4).map((s) => this.loadWantedShard(s.period, s.index)))));
        each(out);
      }
      return out;
    }

    /**
     * The posts to show from `shards`: per (hive, signer) this period's over
     * the last's, the board's own moderation already applied by the contract;
     * dropped here: posts of hives or keys the public meadow hides or bans
     * (`blocks`, from meadowBlocks), and a maintainer's post the hive doesn't
     * name (`signers`: hex+signer -> true/false/null, null = not checked yet).
     */
    wantedPosts(shards, blocks = { hives: new Set(), keys: new Set() }, signers = new Map()) {
      const now = Math.max(...shards.map((sh) => sh.period));
      const best = new Map();
      for (const sh of [...shards].sort((a, b) => b.period - a.period)) for (const x of sh.posts) {
        const k = `${x.hive} ${x.signer}`;
        if (!best.has(k)) best.set(k, { ...x, current: sh.period === now });
      }
      return [...best.values()].filter((x) => !blocks.hives.has(x.hive) && !blocks.keys.has(x.owner) && !blocks.keys.has(x.signer) && signers.get(`${x.hive} ${x.signer}`) !== false)
        .map((x) => ({ ...x, ownerKey: x.owner, ownerId: this.b58(x.owner), signerChecked: x.own ? true : signers.get(`${x.hive} ${x.signer}`) ?? null }));
    }

    /**
     * The board's moderation over `shards`: { isOwner, mayModerate (the
     * meadow's owner or one of the board's mods), version, mods, meadowMods
     * (the public meadow's, which the board's should match), hides, bans }.
     */
    wantedModeration(shards, meadowMods = null) {
      const owner = M.PUBLIC_OWNER;
      let best = null;
      for (const sh of shards) if (sh.mod.version && (!best || sh.mod.version > best.version)) best = sh.mod;
      const mods = best ? best.mods : [];
      const hides = new Map(), bans = new Map();
      for (const sh of shards) {
        for (const r of sh.mod.hides) hides.set(r.hive, { hive: r.hive, ownerKey: r.owner, name: r.name, by: r.signer });
        for (const r of sh.mod.bans) bans.set(r.key, { key: r.key, by: r.signer });
      }
      // the contract takes moderation from the owner and the board's own mods (its mods line); a meadow mod the
      // board's line doesn't name yet waits for the owner to name the board's moderators (`waiting`)
      const may = !!this.me.key && (this.me.key === owner || mods.includes(this.me.key));
      const waiting = !!this.me.key && !may && (meadowMods || []).includes(this.me.key);
      const behind = !!meadowMods && JSON.stringify([...meadowMods].filter((k) => k !== owner).sort()) !== JSON.stringify([...mods].sort());
      return { owner, isOwner: this.me.key === owner, mayModerate: may, waiting, behind, version: best ? best.version : 0, extra: best ? best.extra : 0, mods, meadowMods, hides: [...hides.values()], bans: [...bans.values()] };
    }

    /**
     * Hides a hive's posts on the board or puts them back (`target` its params
     * hex), or bans a key or lifts it (`target` the key hex): into every shard
     * read (`shards`) where the target posts or owns a post, and the target's
     * own shard this period; signed as meadow (the keeper asks its meadow
     * question each time). The meadow's owner or a mod of the board.
     */
    async moderateWanted(kind, target, shards) {
      const Wd = W();
      if (!["hide", "unhide", "ban", "unban"].includes(kind)) throw new Error("not a moderation");
      const hides = kind === "hide" || kind === "unhide";
      const ownerKey = hides ? H.parseParams(H.fromHex(target)).owner : target;
      const own = await this.wantedShardsOfKey(ownerKey);
      const all = new Map();
      for (const sh of [...own, ...shards]) all.set(`${sh.period} ${sh.index}`, sh);
      const list = [...all.values()];
      const meadow = this.shardModeration(await this.shardsOfKey(M.PUBLIC_OWNER).catch(() => []));
      if (!this.wantedModeration(list, meadow.mods).mayModerate) throw new Error("Only the public meadow's owner and its moderators moderate CI wanted.");
      const touches = (sh) => sh.records.some((r) => (hides ? r.hive === target : r.signer === target || r.owner === target || r.key === target));
      const where = list.filter((sh) => touches(sh) || (sh.period === own[0].period && sh.index === own[0].index));
      const mine = (r) => (hides ? (r.kind === "hide" || r.kind === "unhide") && r.hive === target : (r.kind === "ban" || r.kind === "unban") && r.key === target);
      const modsLine = this.newestWantedMods(list);
      for (const sh of where) {
        if ((kind === "hide" || kind === "ban") && !sh.records.some(mine) && sh.mod.full) throw new Error(`Part ${sh.index + 1} of CI wanted has ${Wd.MAX_MODERATION} hides and bans, its most for this period.`);
        const last = sh.records.filter(mine).reduce((n, r) => Math.max(n, r.seq), 0);
        const body = hides ? { kind, signer: this.me.key, hive: target, seq: last + 1 } : { kind, signer: this.me.key, key: target, seq: last + 1 };
        const line = await this.signWanted(sh.params, body);
        const got = await this.putWanted(sh, [line], modsLine);
        if (got && !got.some((r) => r.line === line)) throw new Error(modsLine ? "CI wanted didn't keep the change." : "CI wanted didn't keep the change: the board has no moderators yet. Its owner names them first (Explore, CI wanted).");
      }
      return where.length;
    }

    /**
     * The meadow's owner names the board's moderators: the public meadow's own
     * (one record serves every period: signed over the board's generation, one
     * question in your node), with `kept` naming what removed moderators did;
     * put into every shard read that holds anything (`shards`), and from then
     * on into every shard a page writes. Returns how many shards took it.
     */
    async setWantedMods(shards, extra = null) {
      const Wd = W();
      if (this.me.key !== M.PUBLIC_OWNER) throw new Error("Only the public meadow's owner names CI wanted's moderators.");
      const meadow = this.shardModeration(await this.shardsOfKey(M.PUBLIC_OWNER));
      const mods = [...meadow.mods].filter((k) => k !== M.PUBLIC_OWNER).sort().slice(0, Wd.MAX_MODS);
      const now = this.wantedModeration(shards);
      const kept = [...new Set(shards.flatMap((sh) => sh.records).filter((r) => ["hide", "unhide", "ban", "unban"].includes(r.kind) && r.signer !== M.PUBLIC_OWNER && !mods.includes(r.signer)).map((r) => Wd.lineId(r.line)))].sort().slice(0, Wd.MAX_KEPT);
      const any = shards[0] || (await this.loadWantedShard(this.wantedPeriods()[0], 0));
      // HV-139: the dial stays where it was unless the owner moves it
      const bits = extra === null ? this.wantedBits(shards) - Wd.DIFFICULTY : extra;
      if (!(Number.isInteger(bits) && bits >= 0 && bits <= Wd.MAX_EXTRA_WORK)) throw new Error(`The extra work is 0 to ${Wd.MAX_EXTRA_WORK} bits.`);
      const line = await this.signWanted(any.params, { kind: "mods", seq: now.version + 1, extra: bits, mods, kept });
      let n = 0;
      for (const sh of shards.filter((x) => x.text !== null || x === any)) {
        const got = await this.putWanted(sh, [line]).catch(() => null);
        if (got && got.some((r) => r.line === line)) n++;
      }
      if (!n) throw new Error("CI wanted didn't keep the change.");
      return n;
    }

    /**
     * HV-73's lesson for the board: shards read that hold anything but an
     * older mods line (or none) get the newest, in the background, once per
     * page; anyone may put the owner's line. Returns how many were sent.
     */
    syncWantedMods(shards) {
      const line = this.newestWantedMods(shards);
      if (!line) return 0;
      this.wantedModsSynced = this.wantedModsSynced || new Set();
      let n = 0;
      for (const sh of shards) {
        const id = `${sh.handle.idString} ${line}`;
        if (sh.text === null || sh.records.some((r) => r.line === line) || this.wantedModsSynced.has(id)) continue;
        this.wantedModsSynced.add(id);
        n++;
        this.putWanted(sh, [], line).catch((e) => console.warn("Hive: couldn't bring a CI wanted shard's moderators up to date:", e.message));
      }
      return n;
    }

    /** What you hid for yourself in any meadow (the keeper's `meadow-hidden` list): { hives: Set of params hex, keys: Set of key hex }. */
    async myMeadowHides() {
      const [text] = await this.keeper.sendText("list meadow-hidden");
      const items = text.split("\n");
      return {
        hives: new Set(items.filter((x) => x.startsWith("hive:")).map((x) => x.slice(5)).filter((x) => /^([0-9a-f]{2})+$/.test(x))),
        keys: new Set(items.filter((x) => x.startsWith("key:")).map((x) => x.slice(4)).filter((x) => H.isHex(x, 64))),
      };
    }

    /** Hides a hive (`kind` "hive", its params hex) or every hive of a key ("key", hex) for yourself, or shows it again. */
    async setMyMeadowHide(kind, value, on) {
      if (!(kind === "hive" ? /^([0-9a-f]{2})+$/.test(value) : H.isHex(value, 64))) throw new Error("Nothing to hide.");
      await this.keeper.sendText(`${on ? "add" : "remove"} meadow-hidden ${kind}:${value}`);
    }

    /**
     * This hive's listing in the public meadow (HV-77: its owner's shard, in
     * every generation and series): { listed, current (its about is what
     * the page would list now), hidden, banned, evicted (you listed it and
     * the shard dropped it: full, or a peer that missed it), full (its part
     * has no room for more listings), older (listed in a part that has
     * moved on: list it again to move it), record }.
     */
    async listingOf(hive) {
      const hex = H.toHex(H.params(hive.ownerKey, hive.name));
      const [shards, mine] = await Promise.all([this.shardsOfKey(hive.ownerKey), this.keeper.sendText("list meadow-listed").then(([t]) => t.split("\n")).catch(() => [])]);
      let found = null;
      for (const sh of shards) for (const p of sh.parts) for (const r of p.records) {
        if ((r.kind === "list" || r.kind === "unlist") && r.hive === hex) found = { r, sh, p }; // the newest generation and series last
      }
      const moderation = shards.flatMap((sh) => sh.parts.flatMap((p) => p.mod.records));
      const won = (kind, test) => { const rs = moderation.filter(test); const top = rs.reduce((b, r) => (!b || r.seq > b.seq || (r.seq === b.seq && r.out) ? r : b), null); return !!top && top.kind === kind; };
      const hidden = won("hide", (r) => (r.kind === "hide" || r.kind === "unhide") && r.hive === hex);
      const banned = won("ban", (r) => (r.kind === "ban" || r.kind === "unban") && r.key === hive.ownerKey);
      const newest = shards[shards.length - 1], part = newest.parts[newest.parts.length - 1];
      const record = found ? found.r : null;
      const listed = !!(record && record.on);
      const older = listed && (found.sh !== newest || found.p !== part);
      const full = part.mod.listings >= S.BUDGET - part.mod.targets;
      const evicted = !listed && !(record && !record.on) && mine.includes(hex) && !hidden && !banned;
      const want = S.encodeListing({ ...this.listingFields(hive), owner_name: this.myName() });
      if (listed && hive.isOwner) this.refreshMyListings(shards).catch(() => {}); // HV-77 6: a stale name in your other listings
      return { listed, record, hidden, banned, evicted, full, older, current: listed && !older && record.about === want };
    }

    listingFields(hive) {
      return { description: hive.description || "", topics: hive.topics || [], default_branch: hive.defaultBranch || "", archived: !!hive.archived, moved_to: hive.movedTo || null };
    }

    /** Your name as your profile has it ("" without one): what your listings carry (HV-77 6). */
    myName() {
      const p = this.profiles.get(this.me.key);
      return p && p.name ? p.name : "";
    }

    /**
     * A listing (or unlisting) of `hex` with `about`, into the part given or
     * the newest part of its owner's shard in the newest generation: a record
     * one seq above its last anywhere, stamped with the shard's proof of
     * work (a few seconds, in slices, `progress` between them), signed by
     * your key after the keeper asks (listing; unlisting doesn't ask).
     */
    async writeListing(hex, on, about, progress = () => {}, shards = null) {
      shards = shards || (await this.shardsOfKey(this.me.key));
      const newest = shards[shards.length - 1], part = newest.parts[newest.parts.length - 1];
      const last = shards.flatMap((sh) => sh.parts.flatMap((p) => p.records)).filter((r) => (r.kind === "list" || r.kind === "unlist") && r.hive === hex).reduce((n, r) => Math.max(n, r.seq), 0);
      const body = { kind: on ? "list" : "unlist", hive: hex, seq: last + 1, about: on ? about : "" };
      progress("Doing the meadow's proof of work…");
      const stamped = await S.stamp(part.params, body, S.DIFFICULTY, (n) => progress(`Doing the meadow's proof of work (${n.toLocaleString()} tries)…`)); // counts in this shard only (HV-45)
      progress(on ? "Signing on your node…" : "Signing…");
      const line = await this.signShard(part.params, stamped);
      const got = await this.putShard(part, [line], this.newestModsLine(shards, newest.count));
      const now = got && got.find((r) => (r.kind === "list" || r.kind === "unlist") && r.hive === hex);
      if (!now || now.line !== line) throw new Error(on ? "The meadow didn't keep the listing: its part of the meadow is full. Try again later." : "The meadow didn't keep the change.");
      await this.keeper.sendText(`${on ? "add" : "remove"} meadow-listed ${hex}`).catch(() => {}); // HV-77: to tell a listing the meadow dropped
    }

    /** Lists the hive in the public meadow (or takes it out), with your name (HV-77 6). */
    async setListing(hive, on, progress = () => {}) {
      if (!hive.isOwner) throw new Error("Only the owner lists a repository.");
      const hex = H.toHex(H.params(hive.ownerKey, hive.name));
      const shards = await this.shardsOfKey(hive.ownerKey);
      if (on) {
        const m = this.shardModeration(shards);
        if (m.bans.some((r) => r.key === hive.ownerKey)) throw new Error("Your key is banned from the public meadow: its moderators took your repositories out.");
        if (m.hides.some((r) => r.hive === hex)) throw new Error("The public meadow's moderators hid this repository.");
      }
      await this.writeListing(hex, on, on ? S.encodeListing({ ...this.listingFields(hive), owner_name: this.myName() }) : "", progress, shards);
    }

    /**
     * HV-77 6: your listings whose owner_name isn't your profile's name are
     * listed again, one at a time in the background, with the same fields and
     * your name (proof of work and your node's question each). Only on a
     * mismatch; one you decline isn't asked again until the page loads again.
     * `shards`: your shards, if read already. Says so through `onNotice`.
     */
    async refreshMyListings(shards = null) {
      const name = this.myName();
      if (!name || this.refreshingNames) return 0;
      this.refreshingNames = true;
      this.refreshDeclined = this.refreshDeclined || new Set();
      let n = 0;
      try {
        shards = shards || (await this.shardsOfKey(this.me.key));
        const newest = new Map();
        for (const sh of shards) for (const p of sh.parts) for (const r of p.records) if ((r.kind === "list" || r.kind === "unlist") && r.owner === this.me.key) newest.set(r.hive, r);
        const stale = [...newest.values()].filter((r) => r.on && S.decodeListing(r.about).owner_name !== name && !this.refreshDeclined.has(r.hive));
        for (const r of stale) {
          try {
            const l = S.decodeListing(r.about);
            await this.writeListing(r.hive, true, S.encodeListing({ ...l, owner_name: name }), () => {}, shards);
            n++;
            if (this.onNotice) this.onNotice(`Your listing of ${r.name} in the meadow now shows your name.`);
            shards = await this.shardsOfKey(this.me.key);
          } catch (e) {
            this.refreshDeclined.add(r.hive); // declined or failed: not again until the next load
          }
        }
      } finally { this.refreshingNames = false; }
      return n;
    }

    /** The curator (you) adds a listed hive to your meadow, or takes it out; adding asks in your node. */
    async setIncluded(item, on) {
      const handle = this.meadowHandle(this.me.key);
      const last = M.parseState((await this.optional(handle, { fresh: true })).text).find((r) => r.hive === item.hive); // its newest seq
      const body = { kind: on ? "include" : "exclude", hive: item.hive, seq: (last ? last.seq : 0) + 1, about: on ? M.encodeListing(item) : "" };
      const [line] = await this.askKeeper(this.keeper, `sign\nmeadow\n${H.toHex(M.curatedParams(this.me.key))}\n${M.formatBody(body)}`);
      await handle.put(`${M.emptyState}${line}\n`);
      this.present(handle);
      const now = M.parseState(await handle.getText()).find((r) => r.hive === item.hive);
      if (!now || now.line !== line) throw new Error("Your meadow didn't keep the change: it may be full.");
    }
  }

  // HV-129: what signs with your key, or makes something yours. On a node with no key each of
  // these first asks how the account is to be held (`needKey`), then goes on with the new key.
  // What only reads, and what the keeper keeps without a key (saved repositories, settings,
  // what you've read), isn't here.
  const NEEDS_KEY = ["saveProfile", "pairDevice", "createHive", "push", "pushMany", "compact", "moveHive", "saveSettings", "swarm", "rename",
    "copyHive", "post", "postAll", "bringPollen", "setDraft", "recordRevision", "review", "setLabels", "mergePollen", "hide", "ban", "setHoney",
    "approveRun", "moderate", "setMods", "moveShard", "openGeneration", "setListing", "setIncluded", "addRunner", "removeRunner", "addEmail", "removeEmail", // HV-165
    "postWanted", "unwant", "moderateWanted", "setWantedMods", // HV-130 step 6b: the CI wanted board
    "retitle", "editOpening", // HV-180
    "answerDecision", "acceptDecision", // HV-192
    "approveMerge", "sealNow", // HV-191 step 3b
    "overrideBranch"]; // HV-191 step 5
  for (const name of NEEDS_KEY) {
    const act = LiveModel.prototype[name];
    LiveModel.prototype[name] = async function (...args) { await this.needKey(); return act.apply(this, args); };
  }

  // ---- demo: web/demo.js as real git objects ----------------------------------------

  class DemoModel {
    constructor() {
      this.mode = "demo";
      const D = HiveDemo;
      this.D = D;
      this.me = { key: D.users[D.me].key, id: D.me, name: D.users[D.me].name };
      this.hives = D.hives.map((h) => this.build(h));
      this.onChange = () => {};
    }

    personName(id) { return this.D.users[id] ? this.D.users[id].name : id; }
    async needKey() { return this.me; } // the demo's user always is someone

    build(h) {
      const D = this.D;
      const store = new G.ObjectStore();
      const now = Math.floor(Date.now() / 1000 / 86400) * 86400;
      // oldest commit first; each commit brings the files whose message is its title
      const commits = [...h.commits].reverse();
      const files = new Map();
      const leftovers = Object.entries(h.files).filter(([, f]) => !commits.some((c) => c.title === f.msg));
      let parent = null;
      const ids = [];
      commits.forEach((c, i) => {
        for (const [path, f] of Object.entries(h.files)) if (f.msg === c.title || (i === 0 && leftovers.some(([p]) => p === path))) files.set(path, enc.encode(f.content));
        const tree = store.writeTree(files);
        const u = D.users[c.author];
        parent = store.writeCommit({ tree, parents: parent ? [parent] : [], name: u ? u.name : c.author, email: `${c.author}@hive.demo`, time: now - c.daysAgo * 86400 + i * 60, message: c.title });
        ids.push(parent);
      });
      const tip = parent;
      const branches = !tip ? [] : h.branches.map((b, i) => ({
        name: b.name, ref: `refs/heads/${b.name}`, target: i === 0 ? tip : ids[Math.max(0, ids.length - 1 - i * 2)],
        signer: b.signer, signerKey: D.users[b.signer] ? D.users[b.signer].key : b.signer, signerName: this.personName(b.signer), seq: b.seq,
      }));
      for (const t of tip ? h.tags || [] : []) {
        const on = ids[Math.max(0, ids.length - 1 - t.back)];
        const u = D.users[t.signer];
        const target = t.message ? store.writeTag({ object: on, tag: t.name, name: u.name, email: `${t.signer}@hive.demo`, time: now - t.back * 86400, message: t.message }) : on;
        branches.push({ name: `tags/${t.name}`, ref: `refs/tags/${t.name}`, target, signer: t.signer, signerKey: u.key, signerName: this.personName(t.signer), seq: 1 });
      }
      const combs = Array.from({ length: h.combs }, (_, i) => ({ id: D.fakeSha(h.name + "comb" + i) + "000000000000000000000000", key: null, signer: h.owner, n: i + 1, covers: [] }));
      const keepers = [h.owner, ...(h.keepers || []).filter((k) => k !== h.owner)];
      return new Hive({
        owner: h.owner, ownerKey: D.users[h.owner].key, ownerName: this.personName(h.owner), name: h.name,
        description: h.description, topics: h.topics, lang: h.lang, defaultBranch: h.defaultBranch, swarmOf: null,
        branches, combs, combOrder: combs, records: [], metaVersion: 1, retired: [],
        keepers: keepers.map((k) => ({ key: D.users[k] ? D.users[k].key : k, id: k, name: this.personName(k), isOwner: k === h.owner })),
        isOwner: h.owner === D.me, isKeeper: keepers.includes(D.me),
        tended: ["mira/hive", "theo/waggle", "ana/honeycomb-css"].includes(`${h.owner}/${h.name}`), honeyed: h.name === "honeycomb-css",
        watched: h.owner === D.me || ["theo/waggle", "ana/honeycomb-css"].includes(`${h.owner}/${h.name}`), // HV-93: yours and saved ones
        honeyCount: h.honey + (h.name === "honeycomb-css" ? 1 : 0), honeyFull: false,
        stats: { swarms: h.swarms },
        pollen: h.pollen.map((i) => this.thread(h, i, "pollen", now, branches)), buzz: h.buzz.map((i) => this.thread(h, i, "issue", now)),
        canModerate: false, banned: false, archived: !!h.archived, movedTo: null,
        labelsSet: null, labels: H.STARTER_LABELS, // HV-72: the starter set
        store, problems: [],
        demoCi: h.ci ? this.demoRuns(h.ci, ids, branches, now) : [],
      });
    }

    /**
     * HV-125: demo.js's CI runs as the `ci` contract's records would read
     * (web/ci.js runs), from the runner the demo's `.hive/ci` trusts, each
     * with its log kept here by a made-up id.
     */
    demoRuns(spec, ids, branches, now) {
      const mira = { key: "a1".repeat(32), label: "mira's mac mini" };
      this.demoLogs = this.demoLogs || new Map();
      return spec.map((r, i) => {
        const commit = typeof r.at === "number" ? ids[ids.length - 1 - r.at] : (branches.find((b) => b.name === r.at) || {}).target || this.D.fakeSha(r.at);
        const ended = CI.runs.done(r.status) ? now - 3600 * (1 + i) : 0;
        // a running one started a minute and a half ago: today's midnight (`now`) would read as timed out (ci.js settle)
        const started = r.status === "queued" ? 0 : ended ? ended - 60 * (r.minutes || 1) : Math.floor(Date.now() / 1000) - 90;
        const log = r.log ? this.D.fakeSha(`log${i}${r.job}${r.platform}`) + "0".repeat(24) : null;
        if (log) this.demoLogs.set(log, r.log);
        // HV-130: an open runner's run (`runner`: its key's two hex digits, repeated), shown as a stranger's
        const runner = r.runner ? { key: r.runner.repeat(32), label: "", stranger: true } : mira;
        // HV-190: a run with `outputs` has an attestation (made up: nothing here is signed)
        let ext = "";
        if (r.outputs) {
          const att = this.D.fakeSha(`att${i}${r.job}${r.platform}`) + "0".repeat(24);
          ext = btoa(JSON.stringify({ att }));
          const job = this.D.fakeSha(`job${commit}${r.job}${r.platform}`).padEnd(64, "0");
          this.demoAtts = this.demoAtts || new Map();
          this.demoAtts.set(`${att} ${runner.key}`, { status: "ok", att: { job, exec: this.D.fakeSha(`exec${i}`).slice(0, 32), image: `sha256:${this.D.fakeSha(r.platform).padEnd(64, "0")}`, commit, platform: r.platform, limits: { cpus: 2, memory_mib: 4096, disk_mib: 4096 }, left: 0, signed: true, demo: true,
            result: { status: r.status }, outputs: r.outputs.map(([name, size, seed]) => ({ name, size, subject: this.D.fakeSha(seed).padEnd(64, "0") })) } });
        }
        return { commit, job: r.job, platform: r.platform, seq: i + 1, status: r.status, started, ended, log, ext, run: `run ${commit} ${r.job} ${r.platform}`, line: "", runner };
      });
    }

    // HV-125: CI checks, made up (demo.js `ci`); the file is the repository's own `.hive/ci`
    ciCached(hive) { return ciCache(this).cached(hive); }
    ciChecks(hive) {
      return ciCache(this).read(hive, false, async () => {
        const got = await ciFileOf(hive);
        if (!got || !got.file.valid || !got.file.runners.length) return ciEmpty(got);
        const open = got.file.open && XC() ? got.file.open : null;
        const runs = hive.demoCi.filter((r) => CI.trusts(got.file, r.runner.key) || (open && r.runner.stranger));
        const strangers = [...new Set(runs.filter((r) => r.runner.stranger).map((r) => r.runner.key))];
        return { ...ciEmpty(got), runners: got.file.runners, runs, open, strangers, board: strangers.map((key) => ({ key, platforms: ["linux-x86_64"], seq: 1, rank: key })) };
      });
    }

    // HV-130: the demo's open runners, scored as demo.js says (nothing is read)
    demoScore(key) { const s = (this.D.ciScores || {})[key.slice(0, 2)]; return s || null; }
    scoreOf(key) { const s = this.demoScore(key); return s ? s.score : null; }
    runnerOwnerOf(key) { const s = this.demoScore(key); return s ? s.owner.repeat(32) : null; }
    ciContext(hive) {
      const ci = this.ciCached(hive);
      const owners = new Map(), scores = new Map();
      for (const k of (ci && ci.strangers) || []) { scores.set(k, this.scoreOf(k)); if (this.runnerOwnerOf(k)) owners.set(k, this.runnerOwnerOf(k)); }
      return { hiveOwner: hive.ownerKey, maintainers: (hive.keepers || []).map((k) => k.key), owners, scores };
    }
    async needScores() { return []; }
    async runnerScore(key) {
      const s = this.demoScore(key);
      if (!s) return { key, score: 0, owner: "", firstSeen: 0, at: Date.now(), card: null, evidence: null };
      return { key, score: s.score, owner: s.owner.repeat(32), firstSeen: Math.floor(Date.now() / 1000) - s.days * 86400, at: Date.now(), card: { owner: s.owner.repeat(32), label: s.label, platforms: ["linux-x86_64"], open: true, served: [] },
        evidence: { runs: s.runs, agreements: s.agreements, disagreements: s.disagreements, e1000: 0, step2: [], comparisons: [], compared: 0, listedBy: s.listedBy || [], read: [], left: [], gets: 0, profiles: 0, shards: 0, personal: { agreements: 0, listedByYours: false, yours: 0 }, demo: true } };
    }
    async ciLog(hash) { return (this.demoLogs && this.demoLogs.get(hash)) || null; }
    ciAttCached(id, runner) { return this.demoAtts ? this.demoAtts.get(`${id} ${runner}`) : undefined; }
    async ciAttestations() {}
    async approveRun() { return this.post(); }

    /** demo.js's list items as threads (web/buzz.js `threads`), without posts. */
    thread(h, i, kind, now, branches = []) {
      // fakeSha reads a seed's first 5 characters only, and its first 8 hex digits only the first: its
      // last 16 lead, so each thread's id start (#f882559, HV-99) is its own
      const idOf = (n, k) => { const x = this.D.fakeSha(`${String(n).padStart(3, "0")}${k[0]} ${h.name}`); return x.slice(24) + x.slice(0, 24) + "0".repeat(24); };
      return {
        id: idOf(i.n, kind), kind, author: i.author, time: now - i.daysAgo * 86400 - i.n * 60,
        title: i.title, body: typeof i.body === "function" ? i.body((n, k) => idOf(n, k).slice(0, 7)) : "", edited: false, status: i.status, statusBy: null, events: [], posts: [], comments: i.comments || 0, fromLabel: i.from || null,
        labels: B.knownLabels(H.STARTER_LABELS, i.labels || []), ...(kind === "pollen" ? { draft: !!i.draft } : {}),
        ...(i.imported ? { imported: i.imported } : {}), // HV-101 (the UI checks give some)
        // HV-192: a decision stands when its author keeps the repository (in the demo, its owner)
        ...(kind === "issue" && i.decision ? { decision: { ...i.decision, accepted: i.author === h.owner, acceptedBy: i.author === h.owner ? i.author : null, answer: null } } : {}),
        // HV-125: a pull request's tip (a branch's, or made up), for its checks; no approvals in the demo
        ...(kind === "pollen" && i.tip ? { revisions: [{ n: 1, tip: (branches.find((b) => b.name === i.tip) || {}).target || this.D.fakeSha(i.tip), from: null, id: idOf(i.n, kind), author: i.author, time: now - i.daysAgo * 86400 }], approvals: [] } : {}),
      };
    }

    async pollenDetail() { return { error: "The demo has no pushes to compare. Open Hive on a Freenet node." }; }
    async post() { throw new Error("Issues and pull requests need a Freenet node. Open Hive on your node to post."); }
    async postAll() { return this.post(); }
    async bringPollen() { return this.post(); }
    async setLabels() { return this.post(); }
    async setDraft() { return this.post(); }
    async answerDecision() { return this.post(); }
    async acceptDecision() { return this.post(); }
    async recordRevision() { return this.post(); }
    async review() { return this.post(); }
    async pollenAt() { return this.pollenDetail(); }
    async interdiff() { return this.pollenDetail(); }
    async mergePollen() { return this.post(); }
    async hide() { return this.post(); }
    async ban() { return this.post(); }
    async retitle() { return this.post(); }
    async editOpening() { return this.post(); }
    // HV-130 step 6b: the CI wanted board lives on Freenet
    async wantedOf() { return null; }
    async postWanted() { throw new Error("CI wanted needs a Freenet node. Open Hive on your node to ask open runners."); }
    async unwant() { return this.postWanted(); }
    async loadWanted() { return []; }
    wantedPosts() { return []; }
    wantedModeration() { return { isOwner: false, mayModerate: false, waiting: false, behind: false, version: 0, extra: 0, mods: [], meadowMods: [], hides: [], bans: [] }; }
    async moderateWanted() { return this.postWanted(); }
    async setWantedMods() { return this.postWanted(); }
    syncWantedMods() { return 0; }

    summary(h) { return { owner: h.owner, ownerKey: h.ownerKey, ownerName: h.ownerName, name: h.name, description: h.description, topics: h.topics, lang: h.lang, stats: h.stats, honeyCount: h.honeyCount, honeyFull: false, archived: h.archived, movedTo: h.movedTo }; }
    async myHives() { return this.hives.filter((h) => h.owner === this.me.id).map((h) => this.summary(h)); }
    async tendedHives() { return this.hives.filter((h) => h.tended).map((h) => this.summary(h)); }
    async savedRepos() { return []; } // HV-71: the demo has no freenet-git repositories
    // HV-119: the demo knows every repository it has; nothing kept, no meadow shards
    async knownHivesOf(key) { return this.hives.filter((h) => h.ownerKey === key).map((h) => this.summary(h)); }
    async meadowHivesOf() { return []; }
    async allHives() { return this.hives.map((h) => this.summary(h)); }
    async loadHive(owner, name) { return this.hives.find((h) => h.owner === owner && h.name === name) || null; }
    async loadRepo() { throw new Error("freenet-git repositories live on Freenet: open Hive from your node to read them."); }
    keyOf(id) { return this.D.users[id] ? this.D.users[id].key : id; }

    async createHive({ name, description, defaultBranch }) {
      if (!H.validName(name)) throw new Error(H.NAME_RULE);
      if (this.hives.some((h) => h.owner === this.me.id && h.name === name)) throw new Error(`You already have a repository called ${name}.`);
      this.hives.push(this.build({ owner: this.me.id, name, description: description || "A brand new hive.", lang: "", topics: [], honey: 0, swarms: 0,
        defaultBranch, branches: [], combs: 0, commits: [], files: {}, pollen: [], buzz: [], keepers: [this.me.id] }));
      return { owner: this.me.id, name };
    }

    /** The demo reads the bundle for real, then stops: nothing is stored. */
    async push(hive, bundle, progress = () => {}) {
      const b = G.parseBundle(bundle);
      progress("Checking the objects…");
      const scratch = new G.ObjectStore(b.format);
      scratch.addBundle(bundle);
      throw new Error(`The bundle is fine (${b.objects} objects, ${b.refs.length} refs), but this is the demo: open Hive on a Freenet node to push.`);
    }

    async pushMany(hive, bundles, progress) { return this.push(hive, bundles[0], progress); }
    async saveSettings() { throw new Error("The demo can't change settings. Open Hive on a Freenet node."); }
    async swarm() { throw new Error("Forking needs a Freenet node."); }
    async rename() { throw new Error("Copying to a new name needs a Freenet node."); }
    async wholeBundle() { throw new Error("Downloading a bundle needs a Freenet node: the demo's commits aren't stored anywhere."); }
    async setTended(hive, on) { hive.tended = on; }
    async setHoney(hive, on) {
      if (on !== hive.honeyed) hive.honeyCount += on ? 1 : -1;
      hive.honeyed = on;
    }

    // the inbox (HV-93): a few of mira/hive's threads, one mentioning you; nothing to read from a network
    inbox() {
      if (!this.inboxState) {
        const h = this.hives.find((x) => x.owner === "mira" && x.name === "hive");
        const pull = h.pollen[0], ask = h.buzz.find((t) => t.status === "open" && t.author !== this.D.me), closed = h.buzz.find((t) => t.status === "closed");
        const now = Math.floor(Date.now() / 1000);
        const item = (t, x) => ({ id: t.id, kind: t.kind, title: t.title, status: t.status, ownerKey: h.ownerKey, owner: h.owner, name: h.name, opened: false, ...x });
        this.inboxState = {
          items: [
            item(pull, { time: now - 1800, by: "theo", what: "comment", count: 2, mention: true }),
            item(ask, { time: now - 7200, by: "juno", what: "comment", count: 1, mention: false }),
            item(closed, { time: now - 86400, by: "theo", what: "close", count: 1, mention: false }),
          ],
          // HV-192: the decisions waiting in the demo's repositories that are Mira's
          decisions: this.hives.filter((x) => x.owner === this.D.me).flatMap((x) => x.buzz.filter((t) => t.decision && t.decision.accepted && !t.decision.answer && t.status === "open").map((t) => ({
            id: t.id, title: t.title, author: t.author, time: t.time, impact: t.decision.impact, options: t.decision.options,
            recommended: t.decision.recommended === null ? null : t.decision.options[t.decision.recommended], proposedBy: null, ownerKey: x.ownerKey, owner: x.owner, name: x.name,
          }))).sort(HiveInbox.byImpact),
          at: Date.now(), watched: this.hives.filter((x) => x.watched).length, more: 0, problems: [],
        };
      }
      return this.inboxState;
    }
    async refreshInbox() { return { state: this.inbox(), read: false }; }
    inboxNextAt() { return 0; }
    markRead(ownerKey, name, id) { const st = this.inbox(); st.items = st.items.filter((x) => !(x.ownerKey === ownerKey && x.name === name && x.id === id)); }
    markThreadRead(hive, id) { this.markRead(hive.ownerKey, hive.name, id); }
    async markAllRead() { this.inbox().items = []; }
    async flushMarks() {}
    async setWatched(hive, on) {
      hive.watched = on;
      if (!on) { const st = this.inbox(); st.items = st.items.filter((x) => !(x.ownerKey === hive.ownerKey && x.name === hive.name)); }
    }

    // the meadow (HV-16): every demo hive is listed but one; Theo curates a small meadow
    demoMeadow() {
      if (!this.meadowState) {
        const theo = this.D.users.theo.key;
        this.meadowState = {
          open: new Set(this.hives.filter((h) => h.name !== "pollen-bot").map((h) => h.id)),
          curated: new Map([[theo, new Set(this.hives.filter((h) => ["hive", "waggle"].includes(h.name)).map((h) => h.id))]]),
          mine: new Set(),
          picked: [theo],
          myHides: { hives: new Set(), keys: new Set() },
        };
      }
      return this.meadowState;
    }
    async meadows() {
      const m = this.demoMeadow();
      const name = (k) => (Object.values(this.D.users).find((u) => u.key === k) || { name: k.slice(0, 6) + "…" }).name;
      return [{ curator: null, name: "Public meadow" }, ...m.picked.map((k) => ({ curator: k, id: k, name: name(k), mine: k === this.me.key }))];
    }
    async setMeadow(curator, on) {
      const m = this.demoMeadow();
      m.picked = m.picked.filter((k) => k !== curator).concat(on ? [curator] : []);
      if (curator === this.me.key && !m.curated.has(curator)) m.curated.set(curator, m.mine);
    }
    async loadMeadow(curator) {
      const m = this.demoMeadow();
      const ids = curator ? m.curated.get(curator) || new Set() : m.open;
      return this.hives.filter((h) => ids.has(h.id)).map((h) => ({ ...this.summary(h), hive: h.id, seq: 1 }))
        .sort((a, b) => (a.name < b.name ? -1 : 1));
    }
    // the public meadow as one shard (HV-77's API; no moderation in the demo)
    shardOrder() { return [{ count: 1, index: 0 }]; }
    async loadShard(count, index) { return { count, index, parts: [], series: 0, items: (await this.loadMeadow(null)).map((x) => ({ ...x, owner_name: x.ownerName || "", count, index, series: 0 })) }; }
    shardModeration() { return { owner: "", isOwner: false, mayModerate: false, version: 0, mods: [], hides: [], bans: [], targets: 0, parts: [], fullest: 0 }; }
    syncShardMods() { return 0; }
    async refreshMyListings() { return 0; }
    async moderate() { throw new Error("Moderating the meadow needs a Freenet node."); }
    async planMods() { throw new Error("Moderating the meadow needs a Freenet node."); }
    async setMods() { throw new Error("Moderating the meadow needs a Freenet node."); }
    async moveShard() { throw new Error("Moderating the meadow needs a Freenet node."); }
    async openGeneration() { throw new Error("Moderating the meadow needs a Freenet node."); }
    async myMeadowHides() { return this.demoMeadow().myHides; }
    async setMyMeadowHide(kind, value, on) {
      const set = this.demoMeadow().myHides[kind === "hive" ? "hives" : "keys"];
      if (on) set.add(value); else set.delete(value);
    }
    async listingOf(hive) { const listed = this.demoMeadow().open.has(hive.id); return { listed, record: null, hidden: false, banned: false, evicted: false, full: false, older: false, current: listed }; }
    async setListing() { throw new Error("Listing in the meadow needs a Freenet node."); }
    async setIncluded(item, on) {
      const m = this.demoMeadow();
      if (!m.curated.has(this.me.key)) m.curated.set(this.me.key, m.mine);
      if (on) m.mine.add(item.hive); else m.mine.delete(item.hive);
    }
  }

  return { Hive, LiveModel, DemoModel, NEEDS_KEY, CI_MS, CI_SETTLE_MS, CI_SETTLE_TRIES, shortRef, orderBundles, MAX_COMB, MAX_PAGE_PUSH, limits, MAX_PROOF, COPY_LIMITS, REVIEW_HEAD, timing };
})();
