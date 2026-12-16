// The accepted tip of a repository's guarded branches (HV-191 step 3b): what
// every up-to-date reader takes as the branch, worked out from public data
// alone. The design is HV-191's task file ("Design", section 4); DESIGN.md
// "The accepted tip".
//
//   1. Start: the newest checkpoint of the branch (a seal or override in the
//      owner's seal contract, or the same step sealed by a quorum of keepers).
//      Without one: a base a quorum of keepers sealed steps from, never one
//      keeper's (HV-199); without any seal: the contract's branch (the
//      bootstrap: today's trust, once). The owner's seal contract unread, or
//      keepers' seals with neither: the branch is unknown (`unknown`), and the
//      caller keeps what it had.
//   2. Seals after it: each step checked from its own evidence copy
//      (HiveSeals.check), with what's live of it (the runners' newer results,
//      withdrawn approvals: HV-199, they only take away); a step that doesn't
//      check ends the chain there. Of
//      the commits reached, one another was reached through never wins: the
//      tip is the newest end of the seals (HV-199), and only ends that don't
//      build on each other (forks) are told apart by their last seal's seq.
//   3. Live candidates: every maintainer's `hive/next/<branch>` slot, and the
//      contract's branch when it isn't the sealed tip (a direct move by an
//      earlier Hive or a key outside the policy). Judged by HivePolicy.verdict
//      against the sealed tip with the evidence on the network now; the newest
//      one met is the accepted tip.
//
// A seal record's seq is its signer's clock (Unix ms): a record more than a
// day (MAX_AHEAD_MS) ahead of the reader's clock (`io.now`) is left out until
// it isn't.
//
// Stale, never wrong: whatever can't be read or checked leaves the branch at
// the last tip that could, and says why. Pure apart from `io` (the model's
// reads), so tests/accepted_test.js runs it over a store and fakes.
//
// Needs HiveRecords (hive.js), HivePolicy (policy.js), HiveSeals (seals.js)
// and HiveCI (ci.js) when called.
"use strict";

const HiveAccepted = (() => {
  const NEXT = "refs/heads/hive/next/";
  const MAX_WALK = 2000; // commits a candidate is walked back to the accepted tip, at most (HV-13's proof limit)
  const MAX_EDGES = 64 * 33; // seals followed per branch, at most (64 a keeper, the owner and 32 keepers)
  const MAX_AHEAD_MS = 24 * 60 * 60 * 1000; // a seal record's seq this far ahead of the reader's clock, at most
  const MAX_EVIDENCE_MISSES = 16; // evidence chunks a reading may fail to get before it stops asking (HV-199)
  const UNREAD_MS = 60 * 1000; // a seal that couldn't be checked isn't asked about again for this long (HV-199)
  const isZeros = (s) => /^0*$/.test(s || "");
  const heads = (b) => `refs/heads/${b}`;
  const nextOf = (b) => `${NEXT}${b}`;
  /** Which ranks first: the higher seq, then the smaller line (the contracts' own order). */
  const newer = (a, b) => (a.seq !== b.seq ? a.seq > b.seq : a.line < b.line);

  /** The file at `path` in `commit`: { text, binary } or null when it has none. Reads the store (inside `need`). */
  function fileAt(store, commit, path) {
    const c = store.commit(commit);
    if (!c) return null;
    const e = store.lookup(c.tree, path);
    if (!e || e.type !== "blob") return null;
    const data = store.blob(e.id);
    if (!data) return null;
    const binary = data.includes(0);
    return { binary, text: binary ? "" : new TextDecoder().decode(data) };
  }

  /**
   * From `tip` back to `base`: { found, chain, over }. `chain` the first-parent
   * commits from `tip` (first) down to but not including `base`, when `base` is
   * on that line; `found` whether `base` is an ancestor by any parent; `over`
   * when the walk stopped at MAX_WALK commits before it could tell.
   */
  function walkTo(store, tip, base) {
    if (tip === base) return { found: true, chain: [], over: false };
    const chain = [];
    let id = tip, onLine = false;
    for (let i = 0; i < MAX_WALK && id; i++) {
      if (id === base) { onLine = true; break; }
      chain.push(id);
      const c = store.commit(id);
      id = c && c.parents.length ? c.parents[0] : null;
    }
    if (onLine) return { found: true, chain, over: false };
    const seen = new Set([tip]), queue = [tip];
    while (queue.length) {
      if (seen.size > MAX_WALK) return { found: false, chain: [], over: true };
      const c = store.commit(queue.shift());
      if (!c) continue;
      for (const p of c.parents) {
        if (p === base) return { found: true, chain: [], over: false };
        if (!seen.has(p)) { seen.add(p); queue.push(p); }
      }
    }
    return { found: false, chain: [], over: false };
  }

  /** The policy (HivePolicy.parse) and job file at a commit: { policy (null: none), jobs, listed, ci }. */
  function configAt(store, commit) {
    const pf = fileAt(store, commit, HivePolicy.PATH);
    const cf = fileAt(store, commit, HiveCI.PATH || ".hive/ci");
    const policy = pf ? HivePolicy.parse(pf.binary ? "\0" : pf.text) : null;
    const ci = cf && !cf.binary ? HiveCI.parse(cf.text) : null;
    return {
      policy, ci,
      jobs: ci && ci.valid ? ci.jobs.map((j) => j.name) : [],
      listed: ci && ci.valid ? ci.runners.map((r) => r.key) : [],
    };
  }

  /**
   * Works out every guarded branch's accepted tip. `io`:
   *   owner (hex), maintainers (hex: the owner and the keepers not retired), defaultBranch (short name),
   *   records (the hive contract's), hiveParams (bytes), store,
   *   need(fn): runs fn until the objects it reads are here; throws { unread } when they can't be had,
   *   peek(fn) (optional): fn over what's here only, undefined when it missed something (the first look for a
   *     policy then fetches nothing: `unknown` in the answer, and a view that reads the files asks again),
   *   sealsOf: Map keeper hex -> that keeper's seal records (HiveSeals.parseState); a keeper missing wasn't read
   *     (or loadSeals(maintainers): the same, read only when the repository has a policy or candidates),
   *   evidenceChunk(id): the evidence chunk's state (bytes) as the node gives it, or null when it doesn't find it
   *     (HiveSeals.check checks it's the chunk the seal names),
   *   runsOf(listed): every line of those runners' ci contracts: [{ runner, rec }],
   *   ownersOf(runners): Map runner -> { owner (hex or null: linked both ways), lines: [{ key, line }] (their profile lines) },
   *   subtle (Ed25519, or null), cache (a Map kept by the caller: checked seals),
   *   now (optional): the reader's clock, Unix ms (Date.now()).
   * Returns { on, policy, config, ci, maintainers, branches: Map short name -> branch, approvals, problems }, and
   * `preview(name, commit)`: what a commit would need to become the branch's accepted tip now.
   */
  async function compute(io) {
    const H = HiveRecords;
    const cache = io.cache || new Map();
    const store = io.store;
    const maintainers = [...new Set(io.maintainers)];
    const out = { on: false, policy: null, config: null, ci: null, maintainers, branches: new Map(), approvals: new Map(), problems: [], unread: [] };
    const winners = [...H.slotWinners(io.records).values()];
    const effective = new Map(H.effectiveRefs(io.records).map((r) => [r.name, r]));
    const rawDefault = effective.get(heads(io.defaultBranch));
    const hasNext = winners.some((w) => w.name.startsWith(NEXT));
    let rawConfig = null;
    if (rawDefault && !hasNext) {
      // only from what's here already (`peek`, when given): a view that reads the default branch's files asks again
      if (io.peek) {
        rawConfig = io.peek(() => fileAt(store, rawDefault.target, HivePolicy.PATH));
        if (rawConfig === undefined) { out.unknown = true; return out; }
      } else {
        try { rawConfig = await io.need(() => fileAt(store, rawDefault.target, HivePolicy.PATH)); } catch { out.unknown = true; return out; }
      }
    }
    if (!hasNext && !rawConfig) return out; // no policy, no candidates: every branch is as the contract has it
    out.on = true;

    // each maintainer's seal records, those further ahead of this reader's clock than a day left out;
    // a keeper missing from what was read is unread, not empty (HV-199)
    const nowMs = io.now ?? Date.now();
    const maxSeq = nowMs + MAX_AHEAD_MS;
    const read = io.sealsOf || (io.loadSeals ? await io.loadSeals(maintainers) : new Map());
    const sealsOf = new Map([...read].map(([k, recs]) => [k, recs.filter((r) => r.seq <= maxSeq)]));
    const unread = maintainers.filter((k) => !read.has(k));
    out.unread = unread;
    let evidenceMisses = 0;
    const sealParams = (k) => HiveSeals.params(io.hiveParams, k);
    const recordsOf = (k) => sealsOf.get(k) || [];
    const verified = async (k, rec) => {
      const key = `sig ${k} ${rec.line}`;
      if (cache.has(key)) return cache.get(key);
      const ok = await HiveSeals.verify(sealParams(k), rec, io.subtle);
      if (ok !== null) cache.set(key, ok);
      return ok;
    };
    const configs = new Map(); // commit -> configAt, or null when it can't be read
    const configOf = async (commit) => {
      if (configs.has(commit)) return configs.get(commit);
      let c = null;
      try { c = await io.need(() => configAt(store, commit)); } catch { c = null; }
      configs.set(commit, c);
      return c;
    };
    const treeOf = (commit) => { const c = store.commit(commit); return c ? c.tree : undefined; };
    /** The change base -> commit: { paths, rewrite } or { why }. */
    const changeOf = async (base, commit) => {
      let w, diff;
      try {
        w = base ? await io.need(() => walkTo(store, commit, base)) : { found: true, chain: [], over: false };
        diff = await io.need(() => {
          const a = base ? treeOf(base) : null, b = treeOf(commit);
          if (a === undefined || b === undefined) return { missing: true, paths: [] };
          return HivePolicy.changedPaths(store, a, b);
        });
      } catch { return { why: "part of its history isn't on the network" }; }
      if (w.over) return { why: `it is more than ${MAX_WALK.toLocaleString("en")} commits from the accepted tip` };
      if (diff.missing) return { why: "part of its files isn't on the network" };
      return { paths: diff.paths, rewrite: !w.found, chain: w.chain };
    };

    // the approvals standing now, by ref: per maintainer, ref and commit, the newest line says yes
    for (const k of maintainers) {
      for (const r of HiveSeals.standing(recordsOf(k), maxSeq)) {
        if (!out.approvals.has(r.ref)) out.approvals.set(r.ref, []);
        out.approvals.get(r.ref).push({ keeper: k, commit: r.commit, rec: r });
      }
    }

    // CI's lines of the listed runners, read once per job file
    const runsCache = new Map();
    const runsFor = async (listed) => {
      const key = [...listed].sort().join(",");
      if (!runsCache.has(key)) runsCache.set(key, listed.length ? io.runsOf(listed) : Promise.resolve([]));
      return runsCache.get(key);
    };
    const ownersCache = new Map();
    const ownersFor = async (runners) => {
      const key = [...runners].sort().join(",");
      if (!ownersCache.has(key)) ownersCache.set(key, runners.length ? io.ownersOf(runners) : Promise.resolve(new Map()));
      return ownersCache.get(key);
    };

    /** A candidate's verdict against `base` under `cfg`, with the evidence on the network now. */
    const judge = async (ref, base, commit, cfg, change) => {
      const runs = (await runsFor(cfg.listed)).filter((x) => x.rec.commit === commit);
      const owners = await ownersFor(cfg.listed);
      const newest = new Map();
      for (const x of runs) {
        const id = `${x.runner} ${x.rec.run}`, had = newest.get(id);
        if (!had || newer(x.rec, had.rec)) newest.set(id, x);
      }
      const approvals = (out.approvals.get(ref) || []).filter((a) => a.commit === commit);
      const evidence = {
        ciJobs: cfg.jobs,
        runners: cfg.listed.map((k) => ({ key: k, listed: true, owner: (owners.get(k) || {}).owner || null })),
        runs: [...newest.values()].map((x) => ({ runner: x.runner, job: x.rec.job, platform: x.rec.platform, status: x.rec.status })),
        maintainers, endorsers: approvals.map((a) => a.keeper), override: false,
      };
      const verdict = HivePolicy.verdict(cfg.policy, change.paths, change.rewrite, evidence);
      // what a seal would copy: every line of the listed runners for the commit (failed ones too), the
      // approvals counted, and the profiles that link the runners to their owners
      const items = [
        ...[...newest.values()].map((x) => ({ kind: "run", key: x.runner, line: x.rec.line })),
        ...approvals.map((a) => ({ kind: "approve", key: a.keeper, line: a.rec.line })),
      ];
      for (const k of new Set(runs.map((x) => x.runner))) for (const l of (owners.get(k) || {}).lines || []) items.push({ kind: "profile", key: l.key, line: l.line });
      return { verdict, words: HivePolicy.missingWords(verdict), items };
    };

    /** What the network shows now of a sealed step (HV-199): the listed runners' lines of the commit, the maintainers' approve lines of it. */
    const liveOf = async (ref, commit, listed) => ({
      runs: (await runsFor(listed)).filter((x) => x.rec.commit === commit),
      approvals: maintainers.flatMap((k) => recordsOf(k).filter((r) => r.kind === "approve" && r.ref === ref && r.commit === commit).map((rec) => ({ keeper: k, rec }))),
    });

    /**
     * Whether a seal holds (cached by its line, keeper, the maintainers it was checked for, the default
     * branch's chain and what's live of it). One that couldn't be checked is kept for UNREAD_MS.
     */
    const sealHolds = async (k, rec, defaultChain) => {
      if (!rec.base) return { ok: false, why: "it names no base" };
      // on the default branch the policy is the step's base's; on another guarded branch a commit the default branch accepted
      if (defaultChain ? rec.config !== rec.base : !(out.defaultChain || new Set()).has(rec.config)) return { ok: false, why: "its policy isn't one the default branch accepted" };
      const cfg = await configOf(rec.config);
      if (!cfg) return { ok: null, why: "its policy isn't on the network" };
      const live = await liveOf(rec.ref, rec.commit, cfg.listed);
      const liveKey = [...live.runs.map((x) => `r ${x.runner} ${x.rec.line}`), ...live.approvals.map((x) => `a ${x.keeper} ${x.rec.line}`)].sort().join("\n");
      const key = `seal ${k} ${rec.line} ${maintainers.join(",")} ${defaultChain ? "d" : [...(out.defaultChain || [])].join(",")}\n${liveKey}`;
      const had = cache.get(key);
      if (had && (had.ok !== null || nowMs < had.until)) return had;
      const done = (r) => { cache.set(key, r.ok === null ? { ...r, until: nowMs + UNREAD_MS } : r); return r; };
      const change = await changeOf(rec.base, rec.commit);
      if (change.why) return done({ ok: null, why: change.why });
      if (!cfg.policy) { // nothing guarded then: only its signature
        const sig = await verified(k, rec);
        return done(sig === null ? { ok: null, why: "this browser can't check Ed25519 signatures" } : { ok: sig, why: sig ? "" : "its signature doesn't check" });
      }
      let chunk = null;
      if (rec.evidence) {
        if (evidenceMisses >= MAX_EVIDENCE_MISSES) return { ok: null, why: "too many seals' evidence couldn't be read in this reading" };
        try { chunk = await io.evidenceChunk(rec.evidence); } catch { chunk = null; }
        if (chunk == null) { evidenceMisses++; return done({ ok: null, why: "its evidence isn't on the network" }); }
        if (chunk.length > HiveSeals.evidence.MAX_STATE) evidenceMisses++;
      }
      const r = await HiveSeals.check({ hive: io.hiveParams, keeper: k, seal: rec.line, chunk, policy: cfg.policy, ciJobs: cfg.jobs, listed: cfg.listed, paths: change.paths, rewrite: change.rewrite, maintainers, live }, io.subtle);
      return done({ ok: r.ok, why: r.why });
    };

    /** How many keepers a quorum takes (accepted.zig quorumNeed): two at least, each named policy's and `floor`'s `maintainers:`. */
    const quorumNeed = async (group, floor) => {
      let need = 2;
      for (const x of group) {
        const cfg = await configOf(x.rec.config);
        if (cfg && cfg.policy) need = Math.max(need, HivePolicy.strictest(cfg.policy).maintainers || 0);
      }
      if (floor && floor.policy) need = Math.max(need, HivePolicy.strictest(floor.policy).maintainers || 0);
      return need;
    };

    /** One seal per keeper whose signature checks and whose config can be read (on the default branch: its base) (accepted.zig quorumOf). */
    const quorumOf = async (group, isDefault) => {
      const ok = [];
      for (const x of group) {
        if (unread.includes(x.keeper) || ok.some((y) => y.keeper === x.keeper)) continue;
        if (isDefault && x.rec.config !== x.rec.base) continue;
        if (!(await configOf(x.rec.config))) continue;
        if (await verified(x.keeper, x.rec)) ok.push(x);
      }
      return ok;
    };

    /** A branch's accepted tip: start, the seals after it, then the live candidates. */
    const branchOf = async (name, isDefault, cfgNow) => {
      const ref = heads(name);
      const raw = effective.get(ref) || null;
      const b = { name, ref, raw: raw ? raw.target : null, rawSigner: raw ? raw.signer : null, accepted: null, start: null, sealed: null, chain: [], step: null, candidates: [], why: "", unknown: null };
      // the owner's seal contract unread: no start can be trusted (HV-199): stale, never wrong
      if (unread.includes(io.owner)) { b.unknown = "unread"; b.why = "the owner's seal contract couldn't be read"; return b; }
      // 1. checkpoints: the owner's seals and overrides, a quorum's seals
      const seals = [];
      for (const k of maintainers) for (const r of recordsOf(k)) if (r.ref === ref && (r.kind === "seal" || (r.kind === "override" && k === io.owner))) seals.push({ keeper: k, rec: r });
      const checkpoints = [];
      let ownerTop = null, cantCheck = false;
      const byCommit = new Map(), byBase = new Map();
      const push = (m, key, s) => { if (!m.has(key)) m.set(key, []); m.get(key).push(s); };
      for (const s of seals) {
        if (s.keeper === io.owner) {
          const ok = await verified(s.keeper, s.rec);
          if (ok === null) cantCheck = true;
          if (ok) { checkpoints.push(s); if (!ownerTop || newer(s.rec, ownerTop.rec)) ownerTop = s; }
          continue;
        }
        if (s.rec.kind !== "seal") continue;
        push(byCommit, s.rec.commit, s);
        if (s.rec.base) push(byBase, s.rec.base, s);
      }
      // the policy a quorum must meet at least: the one in force (another guarded branch: the default
      // branch's accepted tip's; the default branch: its owner's newest checkpoint's)
      const floor = isDefault ? (ownerTop && !isZeros(ownerTop.rec.commit) ? await configOf(ownerTop.rec.commit) : null) : cfgNow;
      for (const [, group] of byCommit) {
        const ok = await quorumOf(group, isDefault);
        if (ok.length < 2 || ok.length < (await quorumNeed(ok, floor))) continue;
        checkpoints.push(ok.reduce((x, y) => (newer(x.rec, y.rec) ? x : y)));
      }
      const top = checkpoints.reduce((x, y) => (x && newer(x.rec, y.rec) ? x : y), null);
      if (top) {
        if (isZeros(top.rec.commit)) { b.start = { commit: null, by: "override", keeper: top.keeper, rec: top.rec }; b.why = "deleted by the owner's override"; return b; }
        b.start = { commit: top.rec.commit, by: top.rec.kind === "override" ? "override" : top.keeper === io.owner ? "owner" : "quorum", keeper: top.keeper, rec: top.rec };
      } else if (!byCommit.size) {
        // no seal at all: the contract's branch, trusted once; not while a maintainer's seals can't be seen
        if (unread.length) { b.unknown = "unread"; b.why = "it has no checkpoint, and a maintainer's seal contract couldn't be read"; return b; }
        if (raw) b.start = { commit: raw.target, by: "bootstrap", keeper: raw.signer, rec: null };
        else return b; // no such branch
      } else {
        // keepers sealed steps but nobody checkpointed: a base enough of them sealed from (the earliest
        // such), never one keeper's (HV-199: one key could name any commit as a base)
        let best = null;
        for (const [, group] of byBase) {
          const ok = await quorumOf(group, isDefault);
          if (ok.length < 2 || ok.length < (await quorumNeed(ok, floor))) continue;
          const oldest = ok.reduce((x, y) => (newer(x.rec, y.rec) ? y : x));
          if (!best || newer(best.rec, oldest.rec)) best = oldest;
        }
        if (!best) {
          b.unknown = "no-checkpoint";
          b.why = cantCheck ? "this browser can't check Ed25519 signatures, so not the owner's checkpoint either" : "keepers sealed it, but it has no checkpoint yet: the owner's page or helper makes one";
          return b;
        }
        b.start = { commit: best.rec.base, by: "seals", keeper: best.keeper, rec: best.rec };
      }
      // 2. the seals after it, breadth first from the start: each commit reached once, by the
      // first seal from a reached commit that holds. A commit another was reached through is built
      // on, so it isn't the tip; of the ends (forks), the one whose last seal ranks first.
      const edges = seals.filter((s) => s.rec.kind === "seal").slice(0, MAX_EDGES);
      const seen = new Set([b.start.commit]);
      const queue = [{ commit: b.start.commit, path: [] }];
      for (let head = 0; head < queue.length; head++) {
        const at = queue[head];
        for (const s of edges) {
          if (s.rec.base !== at.commit || seen.has(s.rec.commit)) continue;
          const r = await sealHolds(s.keeper, s.rec, isDefault);
          if (!r.ok) { if (r.ok === null && !b.why) b.why = `a seal of ${s.rec.commit.slice(0, 7)} couldn't be checked: ${r.why}`; continue; }
          seen.add(s.rec.commit);
          queue.push({ commit: s.rec.commit, path: [...at.path, s] });
        }
      }
      const builtOn = new Set(queue.slice(1).map((n) => n.path[n.path.length - 1].rec.base));
      const best = { commit: b.start.commit, path: [], last: null };
      for (const n of queue.slice(1)) {
        if (builtOn.has(n.commit)) continue;
        const last = n.path[n.path.length - 1];
        if (!best.last || newer(last.rec, best.last.rec)) Object.assign(best, { commit: n.commit, path: n.path, last });
      }
      b.sealed = best.commit;
      b.chain = best.path;
      b.accepted = b.sealed;
      Object.defineProperty(b, "cfg", { value: cfgNow, enumerable: false, configurable: true, writable: true });
      if (!cfgNow || !cfgNow.policy) return b;
      // 3. live candidates against the sealed tip
      const targets = new Map(); // commit -> { commit, from: [{ signer, kind, seq }] }
      const add = (commit, from) => {
        if (!commit || isZeros(commit) || commit === b.sealed) return;
        if (!targets.has(commit)) targets.set(commit, { commit, from: [] });
        targets.get(commit).from.push(from);
      };
      for (const w of winners) if (w.name === nextOf(name) && maintainers.includes(w.signer)) add(w.target, { signer: w.signer, kind: "next", seq: w.seq });
      if (raw) add(raw.target, { signer: raw.signer, kind: "direct", seq: raw.seq });
      const met = [];
      for (const t of targets.values()) {
        const change = await changeOf(b.sealed, t.commit);
        // a candidate the sealed tip already holds (a slot left behind after a later step was
        // sealed) waits for nothing: judged as a rewrite it would take the branch back
        if (!change.why && change.rewrite) {
          let back = null;
          try { back = await io.need(() => walkTo(store, b.sealed, t.commit)); } catch { back = null; }
          if (back && back.found) continue;
        }
        const cand = { commit: t.commit, from: t.from, met: false, verdict: null, words: [], rewrite: false, why: "", picked: null };
        b.candidates.push(cand);
        if (change.why) { cand.why = change.why; continue; }
        cand.rewrite = change.rewrite;
        // the target, then the commits on its first-parent line that have evidence of their own
        const ids = [t.commit];
        if (!change.rewrite) for (const id of change.chain.slice(1)) {
          const runs = (await runsFor(cfgNow.listed)).some((x) => x.rec.commit === id);
          const approved = (out.approvals.get(b.ref) || []).some((a) => a.commit === id);
          if (runs || approved) ids.push(id);
        }
        for (const id of ids) {
          const ch = id === t.commit ? change : await changeOf(b.sealed, id);
          if (ch.why) continue;
          const j = await judge(b.ref, b.sealed, id, cfgNow, ch);
          if (id === t.commit) Object.assign(cand, { verdict: j.verdict, words: j.words, met: j.verdict.met });
          if (j.verdict.met) {
            cand.picked = id;
            met.push({ commit: id, chain: new Set(change.chain), seq: Math.max(...t.from.map((f) => f.seq)), verdict: j.verdict, items: j.items, rewrite: ch.rewrite, paths: ch.paths });
            break;
          }
        }
      }
      if (met.length) {
        // the newest: one built on the others wins, then the newest move, then the smaller id
        const score = (m) => met.filter((o) => o !== m && m.chain.has(o.commit)).length;
        met.sort((x, y) => score(y) - score(x) || y.seq - x.seq || (x.commit < y.commit ? -1 : 1));
        const m = met[0];
        b.accepted = m.commit;
        b.step = { base: b.sealed, commit: m.commit, config: cfgNow.commit, verdict: m.verdict, items: m.items, rewrite: m.rewrite, paths: m.paths };
      }
      return b;
    };

    // the default branch first: its accepted tip holds the policy for every guarded branch
    const def = await branchOf(io.defaultBranch, true, null);
    if (def.sealed) {
      const cfgSealed = await configOf(def.sealed);
      if (cfgSealed) {
        const now = { ...cfgSealed, commit: def.sealed };
        const again = await branchOf(io.defaultBranch, true, now);
        Object.assign(def, again);
        Object.defineProperty(def, "cfg", { value: now, enumerable: false, configurable: true, writable: true });
      } else if (!def.why) def.why = "its .hive/policy isn't on the network";
    }
    out.branches.set(io.defaultBranch, def);
    out.defaultChain = new Set([def.start && def.start.commit, ...def.chain.map((s) => s.rec.commit), def.accepted].filter(Boolean));
    out.config = def.accepted;
    const cfg = def.accepted ? await configOf(def.accepted) : null;
    out.policy = cfg ? cfg.policy : null;
    out.ci = cfg ? { file: cfg.ci, jobs: cfg.jobs, listed: cfg.listed } : null;
    /**
     * What a commit would need to become `name`'s accepted tip now (a pull request's tip, say):
     * { merged } when the accepted tip has it already, else { verdict, words, rewrite, why, waiting }
     * (`waiting`: a candidate holds it). null when `name` isn't guarded.
     */
    Object.defineProperty(out, "preview", { enumerable: false, value: async (name, commit) => {
      const b = out.branches.get(name);
      if (!b || !b.accepted || !b.cfg || !b.cfg.policy) return null;
      const waiting = b.candidates.find((c) => c.commit === commit) || null;
      let had;
      try { had = commit === b.accepted || (await io.need(() => walkTo(store, b.accepted, commit))).found; } catch { had = false; }
      if (had) return { merged: true };
      const change = await changeOf(b.accepted, commit);
      if (change.why) return { merged: false, verdict: null, words: [], rewrite: false, why: change.why, waiting };
      const j = await judge(b.ref, b.accepted, commit, b.cfg, change);
      return { merged: false, verdict: j.verdict, words: j.words, rewrite: change.rewrite, why: "", waiting };
    } });

    if (!out.policy) return out; // no policy at the accepted tip: no other branch is guarded

    const names = new Set();
    for (const r of effective.values()) if (r.name.startsWith("refs/heads/") && !r.name.startsWith(NEXT)) names.add(r.name.slice("refs/heads/".length));
    for (const w of winners) if (w.name.startsWith(NEXT)) names.add(w.name.slice(NEXT.length));
    for (const n of [...names].sort()) {
      if (n === io.defaultBranch || !HivePolicy.guards(out.policy, n, io.defaultBranch)) continue;
      out.branches.set(n, await branchOf(n, false, { ...cfg, commit: def.accepted }));
    }
    return out;
  }

  /** Whether `name` (a short branch name) is a candidate's (hive/next/…), which views hide. */
  const isNext = (name) => name.startsWith("hive/next/");

  return { NEXT, MAX_WALK, MAX_AHEAD_MS, MAX_EVIDENCE_MISSES, compute, fileAt, walkTo, configAt, isNext, heads, nextOf };
})();
