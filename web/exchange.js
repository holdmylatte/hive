// CI's exchange (HV-130 step 5; HV-118 phase 2): when a stranger's result
// counts, a runner's global trust score, the minutes a person earns and
// spends, and the reads both stand on. Pure functions over parsed runs, no
// I/O: the page (step 6) and hive-runner (step 7) read the same contracts by
// the same rules and give these the same inputs, so every reader gets the
// same answers. src/shared/exchange.zig is the twin; both run the vectors in
// src/shared/testdata/exchange_vectors.json (tests/exchange_test.js).
//
// A result, the shape every function here takes (web/ci.js HiveCI.runs'
// parsed lines with where they came from):
//   { hive, hiveOwner, runner, commit, job, platform, status, started, ended, cpus }
// hive is "<owner base58>/<name>" (as runner cards' `served`), keys are
// strings compared as they are (hex in real use), status is the ci
// contract's. A run is (hive, commit, job, platform); only `passed` and
// `failed` say anything (`error`, `cancelled`, `queued`, `running` don't).
//
// **Same bits everywhere.** The score uses only + − × ÷ and √ on doubles
// (IEEE, correctly rounded in JS and Zig alike), its own e^−x (no Math.exp,
// whose last bits differ between engines), sums in one fixed order, and
// rounds once at the end. Minutes are integers (vCPU-seconds).
"use strict";

const HiveExchange = (() => {
  // ---- the rules' numbers (tunable with a site and runner update; no contract) ----
  const PLAN = {
    step1Repos: 8, // a runner's repositories read for its score
    step2Runners: 4, // the runners it agreed with most, read one step further
    step2Repos: 2, // and of each of those, its first repositories
    maxGets: 120, // gets per score at most
    inFlight: 4, // at once
    answerSeconds: 8, // a repository that doesn't answer in time is left out (and named)
  };
  const CAP_PER_OWNER = 10; // agreements counted per repository owner
  const SELF_ANCHOR = 5; // evidence an anchor has of its own, times its seed weight
  const STEP2_WEIGHT = 0.5;
  const SCALE = 20; // evidence for 1 − 1/e of the way
  const Z2 = 3.8416, Z = 1.96; // Wilson's 95%
  const AGE_DAYS = 30;
  const WINDOW_SECONDS = 90 * 86400; // the balance's window
  const DEFAULT_CPUS = 2, MAX_CPUS = 64; // hive-runner's --cpus default; a claim past 64 is 64
  const MAX_AHEAD_SECONDS = 86400; // HV-145: a result whose end is more than this ahead of the reader's clock earns and spends nothing
  const DEFAULT_TIMEOUT = 60; // minutes: ci.zig's default_timeout, for a job whose file isn't known

  const outcome = (status) => (status === "passed" || status === "failed" ? status : null);
  /** Whether two results agree: true, false, or null when they aren't the same run or one says nothing. */
  function agree(a, b) {
    if (a.hive !== b.hive || a.commit !== b.commit || a.job !== b.job || a.platform !== b.platform) return null;
    const x = outcome(a.status), y = outcome(b.status);
    return x && y ? x === y : null;
  }
  /** An anchor's seed weight by how many distinct meadow owners list it. */
  const seedWeight = (owners) => (owners >= 3 ? 1 : owners === 2 ? 0.8 : owners === 1 ? 0.5 : 0);
  const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  const runId = (r) => `${r.hive} ${r.commit} ${r.job} ${r.platform}`;

  /** e^(−x) for x ≥ 0 with + − × ÷ only: Taylor at x/256 (Horner, 12 terms), squared 8 times. */
  function expNeg(x) {
    if (!(x > 0)) return 1;
    if (x >= 64) return 0;
    const y = x / 256;
    let t = 1;
    for (let k = 12; k >= 1; k--) t = 1 - (y * t) / k;
    for (let i = 0; i < 8; i++) t = t * t;
    return t;
  }

  /** Wilson's lower bound (95%) of a agreements in n comparisons; 0 for none. */
  function wilson(a, n) {
    if (n === 0) return 0;
    const p = a / n;
    const centre = p + Z2 / (2 * n);
    const margin = Z * Math.sqrt((p * (1 - p)) / n + Z2 / (4 * n * n));
    const lb = (centre - margin) / (1 + Z2 / n);
    return lb > 0 ? lb : 0;
  }

  // ---- when a result counts (design 4) ----

  /**
   * One run's results (same hive, commit, job, platform) and what counts of them:
   *   { listed: [runner], open: null | { agree, score, platforms: [..] }, platform,
   *     hiveOwner, maintainers: [person], owners: [{ runner, owner }], scores: [{ runner, score }],
   *     results: [{ runner, status }] }
   * -> { state: "none"|"confirmed"|"unconfirmed"|"disputed", outcome, roles: [{ runner, role }] }
   * Listed runners count on their own (phase 1); if they disagree, disputed. Otherwise strangers
   * count when the file has `open:` for the platform: those scoring at least `score`, not the
   * repository owner's or a maintainer's, one voice per linked owner and one for every unlinked
   * runner together. `agree` voices on one side confirm it; any counted voice on the other side
   * then makes it disputed. Roles: listed, counted, disputes, agrees, outvoted, ineligible,
   * unconfirmed, none (no outcome).
   */
  function confirm(input) {
    const listed = new Set(input.listed || []);
    const ownerOf = new Map((input.owners || []).map((o) => [o.runner, o.owner]));
    const scoreOf = new Map((input.scores || []).map((s) => [s.runner, s.score]));
    const keepers = new Set([input.hiveOwner, ...(input.maintainers || [])]);
    const res = [...(input.results || [])].sort((a, b) => cmp(a.runner, b.runner) || cmp(a.status, b.status));
    const roles = new Map();
    const said = res.filter((r) => outcome(r.status));
    for (const r of res) if (!outcome(r.status)) roles.set(r.runner, "none");
    const done = (state, out) => ({ state, outcome: out, roles: [...roles].map(([runner, role]) => ({ runner, role })).sort((a, b) => cmp(a.runner, b.runner)) });
    if (!said.length) return done("none", null);

    const fromListed = said.filter((r) => listed.has(r.runner));
    const strangers = said.filter((r) => !listed.has(r.runner));
    if (fromListed.length) {
      const outs = new Set(fromListed.map((r) => r.status));
      for (const r of fromListed) roles.set(r.runner, "listed");
      if (outs.size > 1) {
        for (const r of strangers) roles.set(r.runner, "unconfirmed");
        return done("disputed", null);
      }
      const out = fromListed[0].status;
      for (const r of strangers) roles.set(r.runner, r.status === out ? "agrees" : "outvoted");
      return done("confirmed", out);
    }

    const open = input.open;
    const takes = open && (!open.platforms || open.platforms.includes(input.platform));
    if (!takes) {
      for (const r of strangers) roles.set(r.runner, "unconfirmed");
      return done("unconfirmed", null);
    }
    const eligible = (r) => {
      const owner = ownerOf.get(r.runner) || "";
      return (scoreOf.get(r.runner) || 0) >= open.score && !(owner && keepers.has(owner));
    };
    const voices = { passed: new Set(), failed: new Set() };
    for (const r of strangers) if (eligible(r)) voices[r.status].add(ownerOf.get(r.runner) || "");
    const p = voices.passed.size, f = voices.failed.size;
    let state = "unconfirmed", out = null;
    if (p >= open.agree || f >= open.agree) {
      if (p && f) state = "disputed";
      else { state = "confirmed"; out = p ? "passed" : "failed"; }
    }
    for (const r of strangers) {
      if (!eligible(r)) roles.set(r.runner, state === "confirmed" ? (r.status === out ? "agrees" : "outvoted") : "ineligible");
      else if (state === "confirmed") roles.set(r.runner, r.status === out ? "counted" : "disputes");
      else if (state === "disputed") roles.set(r.runner, "disputes");
      else roles.set(r.runner, "unconfirmed");
    }
    return done(state, out);
  }

  // ---- the score (design 5) ----

  /**
   * The runs of a neighbourhood: id -> Map(runner -> outcome), from results that say something.
   * A runner with two different outcomes for one run (can't happen in one ci contract) says nothing there.
   */
  function runsOf(results) {
    const runs = new Map(), owner = new Map(), at = new Map();
    for (const r of results) {
      const o = outcome(r.status);
      if (!o) continue;
      const id = runId(r);
      if (!runs.has(id)) { runs.set(id, new Map()); at.set(id, new Map()); }
      owner.set(id, r.hiveOwner);
      const m = runs.get(id);
      m.set(r.runner, m.has(r.runner) && m.get(r.runner) !== o ? "" : o);
      // HV-145: each runner's earliest time on the run (`started`, else `ended`), where it gave one
      const t = r.started > 0 ? r.started : (r.ended || 0), times = at.get(id);
      if (t > 0 && (!times.has(r.runner) || t < times.get(r.runner))) times.set(r.runner, t);
    }
    for (const m of runs.values()) for (const [k, v] of m) if (!v) m.delete(k);
    return { ids: [...runs.keys()].sort(cmp), runs, hiveOwner: owner, at };
  }

  /** Keeps at most CAP_PER_OWNER contributions per repository owner (heaviest first) and sums them in one order. */
  function capped(contribs) {
    const sorted = [...contribs].sort((a, b) => cmp(a.hiveOwner, b.hiveOwner) || (b.weight - a.weight) || cmp(a.run, b.run) || cmp(a.other, b.other));
    let sum = 0, kept = 0, owner = null, n = 0;
    for (const c of sorted) {
      if (c.hiveOwner !== owner) { owner = c.hiveOwner; n = 0; }
      if (n === CAP_PER_OWNER) continue;
      n++;
      kept++;
      sum = sum + c.weight;
    }
    return { sum, kept };
  }

  /**
   * A runner's global trust score over a neighbourhood the readers fetched by PLAN's rules:
   *   { subject, now, firstSeen, anchors: [{ runner, owners: [meadow owner] }],
   *     owners: [{ runner, owner }], repos1: [hive], results: [result] }
   * -> { score (0–100), e1000 (evidence × 1000, rounded), agreements, disagreements, step2: [runner] }
   * Anchors: runners listed by public-meadow repositories, weighted by distinct listing owners.
   * Step 1: agreements with anchors (not of the subject's own linked owner; a run where the
   * other anchors disagree among themselves counts for nobody). Step 2: the PLAN.step2Runners
   * non-anchors it agreed with most in repos1, each at half weight times its own step-1
   * strength. At most CAP_PER_OWNER agreements per repository owner.
   * score = 100 × (1 − e^(−E/20)) × Wilson(agreements, comparisons) × (0.5 + 0.5 × min(1, days/30)).
   */
  function score(input) {
    const weightOf = new Map((input.anchors || []).map((a) => [a.runner, seedWeight(new Set(a.owners || []).size)]));
    const w = (r) => weightOf.get(r) || 0;
    const ownerOf = new Map((input.owners || []).map((o) => [o.runner, o.owner]));
    const sameOwner = (x, y) => { const o = ownerOf.get(x) || ""; return o !== "" && o === (ownerOf.get(y) || ""); };
    const { ids, runs, hiveOwner, at } = runsOf(input.results || []);
    const R = input.subject;

    /** Whether the anchors in a run (but `x`, and not of x's owner) disagree among themselves. */
    const anchorsSplit = (m, x) => {
      let seen = null;
      for (const [k, o] of m) {
        if (k === x || !w(k) || sameOwner(k, x)) continue;
        if (seen && seen !== o) return true;
        seen = o;
      }
      return false;
    };
    /** Step 1 of runner x: its contributions with anchors, and its disagreements with them. */
    function step1(x) {
      const contribs = [];
      let d = 0;
      for (const id of ids) {
        const m = runs.get(id);
        if (!m.has(x) || anchorsSplit(m, x)) continue;
        const keys = [...m.keys()].sort(cmp);
        for (const k of keys) {
          if (k === x || !w(k) || sameOwner(k, x)) continue;
          if (m.get(k) === m.get(x)) contribs.push({ hiveOwner: hiveOwner.get(id), weight: w(k), run: id, other: k });
          else d++;
        }
      }
      return { contribs, d };
    }
    function strength(x) {
      const s = step1(x);
      const c = capped(s.contribs);
      const e = SELF_ANCHOR * w(x) + c.sum;
      const n = c.kept + s.d;
      const q = n > 0 ? wilson(c.kept, n) : (w(x) > 0 ? 1 : 0);
      return (1 - expNeg(e / SCALE)) * q;
    }

    // step 2's runners: non-anchors it agreed with most in its step-1 repositories
    const repos1 = new Set(input.repos1 || []);
    const together = new Map();
    for (const id of ids) {
      const m = runs.get(id);
      const hive = id.slice(0, id.indexOf(" "));
      if (!repos1.has(hive) || !m.has(R)) continue;
      for (const [k, o] of m) {
        if (k === R || w(k) || sameOwner(k, R) || o !== m.get(R)) continue;
        together.set(k, (together.get(k) || 0) + 1);
      }
    }
    const step2 = [...together].sort((a, b) => (b[1] - a[1]) || cmp(a[0], b[0])).slice(0, PLAN.step2Runners).map(([k]) => k);

    const s1 = step1(R);
    const contribs = [...s1.contribs];
    let d = s1.d;
    const vouching = new Set(); // HV-145: the step-2 runners that count
    for (const s of step2) {
      const st = strength(s);
      if (!(st > 0)) continue;
      vouching.add(s);
      for (const id of ids) {
        const m = runs.get(id);
        if (!m.has(R) || !m.has(s) || anchorsSplit(m, R)) continue;
        if (m.get(s) === m.get(R)) contribs.push({ hiveOwner: hiveOwner.get(id), weight: STEP2_WEIGHT * st, run: id, other: s });
        else d++;
      }
    }
    const c = capped(contribs);
    const e = SELF_ANCHOR * w(R) + c.sum;
    const n = c.kept + d;
    const q = n > 0 ? wilson(c.kept, n) : (w(R) > 0 ? 1 : 0);
    // HV-145: the oldest time others vouch R was there: over the runs where an anchor (not of R's
    // owner, the anchors not split) or a counted step-2 runner gave R's outcome, the later of R's own
    // time there and the earliest such runner's, the oldest of those; else now. A runner's own times
    // alone never make it older (a new key could sign `started=1`).
    const now = input.now || 0;
    let firstSeen = now;
    for (const id of ids) {
      const m = runs.get(id);
      if (!m.has(R) || anchorsSplit(m, R)) continue;
      const times = at.get(id);
      let other = null;
      for (const [k, o] of m) {
        if (o !== m.get(R) || k === R || sameOwner(k, R) || (!w(k) && !vouching.has(k)) || !times.has(k)) continue;
        if (other === null || times.get(k) < other) other = times.get(k);
      }
      if (other === null) continue;
      const t = Math.max(other, times.get(R) || 0);
      if (t < firstSeen) firstSeen = t;
    }
    const days = Math.max(0, now - firstSeen) / 86400;
    const age = 0.5 + 0.5 * Math.min(1, days / AGE_DAYS);
    const raw = (1 - expNeg(e / SCALE)) * q * age;
    const points = Math.floor(raw * 100 + 0.5);
    return { score: Math.max(0, Math.min(100, points)), e1000: Math.floor(e * 1000 + 0.5), agreements: c.kept, disagreements: d, step2, firstSeen };
  }

  // ---- what reads a score needs (design 5's bounded neighbourhood) ----

  /**
   * A runner's repositories in the order every reader reads them: its card's `served`, kept to
   * those in the public meadow (a Set or array of hives), without repeats, by BLAKE3(runner key ‖
   * hive) (hex, lowest first), the first `n`. Needs freenet.js for BLAKE3.
   */
  function reposOf(runnerKey, served, meadow, n) {
    const inMeadow = meadow instanceof Set ? meadow : new Set(meadow || []);
    const key = Uint8Array.from((runnerKey.match(/../g) || []), (h) => parseInt(h, 16));
    const enc = new TextEncoder(), u = FreenetClient.util;
    const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
    const seen = new Set(), out = [];
    for (const h of served || []) {
      if (seen.has(h) || !inMeadow.has(h)) continue;
      seen.add(h);
      out.push({ hive: h, order: hex(u.blake3(u.concatBytes(key, enc.encode(h)))) });
    }
    return out.sort((a, b) => cmp(a.order, b.order) || cmp(a.hive, b.hive)).slice(0, n).map((x) => x.hive);
  }
  const firstRepos = (runnerKey, served, meadow) => reposOf(runnerKey, served, meadow, PLAN.step1Repos);
  const secondRepos = (runnerKey, served, meadow) => reposOf(runnerKey, served, meadow, PLAN.step2Repos);
  /** Gets one repository costs: its hive, its default branch's `.hive/ci`, and the ci contracts of the runner and each listed runner. */
  const repoGets = (listed, runnerListed) => 2 + 1 + listed - (runnerListed ? 1 : 0);
  /** Of repositories in reading order ([{ hive, gets }]), the ones read within PLAN.maxGets (stops at the first that doesn't fit). */
  function withinBudget(repos) {
    const out = [];
    let total = 0;
    for (const r of repos) {
      if (total + r.gets > PLAN.maxGets) break;
      total += r.gets;
      out.push(r.hive);
    }
    return out;
  }

  // ---- minutes (design 6) ----

  /**
   * A confirmed run's vCPU-seconds per runner that gave `outcome`:
   *   { outcome, now (seconds; 0 or missing: no end clamped), timeout (minutes; 60 if 0 or missing),
   *     results: [{ runner, status, started, ended, cpus }] }
   * -> [{ runner, vcpuSeconds, ended }]: (ended − started), capped at twice the fastest agreeing run
   * and at the job's timeout, times the VM's CPUs (`ext.cpus`; 2 if missing, at most 64), but
   * HV-145: never more CPUs than another agreeing run claims, the most of theirs. Each end is at
   * most `now` (`ended`, which the balance's window goes by), and a result whose end is more than a
   * day ahead of `now` takes no part.
   */
  function runSeconds(input) {
    const now = input.now || 0;
    const agreeing = [];
    for (const r of input.results || []) {
      if (r.status !== input.outcome || r.ended < r.started) continue;
      if (now > 0 && r.ended > now + MAX_AHEAD_SECONDS) continue;
      const ended = now > 0 ? Math.min(r.ended, now) : r.ended;
      if (ended < r.started) continue;
      agreeing.push({ ...r, ended });
    }
    if (!agreeing.length) return [];
    const dur = (r) => r.ended - r.started;
    let fastest = dur(agreeing[0]);
    for (const r of agreeing) if (dur(r) < fastest) fastest = dur(r);
    const cap = Math.min(2 * fastest, (input.timeout || DEFAULT_TIMEOUT) * 60);
    const claimed = (r) => (Number.isInteger(r.cpus) && r.cpus >= 1 ? Math.min(r.cpus, MAX_CPUS) : DEFAULT_CPUS);
    const cpus = (r, i) => {
      let others = null; // the most CPUs another agreeing run claims
      agreeing.forEach((x, j) => { if (j !== i) others = Math.max(others || 0, claimed(x)); });
      return others === null ? claimed(r) : Math.min(claimed(r), others);
    };
    return agreeing.map((r, i) => ({ runner: r.runner, vcpuSeconds: Math.min(dur(r), cap) * cpus(r, i), ended: r.ended }))
      .sort((a, b) => cmp(a.runner, b.runner));
  }

  /**
   * A person's minutes over the last 90 days:
   *   { person, now, entries: [{ runnerOwner, hiveOwner, maintainers: [person], confirmed, ended, vcpuSeconds }] }
   * -> { earned, spent, balance } in vCPU-seconds, and balanceMinutes (toward zero).
   * An entry is an exchange run when it's confirmed, its runner is linked to an owner, and that
   * owner is neither the repository's owner nor a maintainer: it earns its runner's owner and
   * spends the repository's owner. Your own repositories, unlinked runners and unconfirmed runs:
   * nothing either way.
   */
  function balance(input) {
    let earned = 0, spent = 0;
    const since = (input.now || 0) - WINDOW_SECONDS;
    for (const e of input.entries || []) {
      if (!e.confirmed || !e.runnerOwner || e.ended < since) continue;
      if (e.runnerOwner === e.hiveOwner || (e.maintainers || []).includes(e.runnerOwner)) continue;
      if (e.runnerOwner === input.person) earned += e.vcpuSeconds;
      if (e.hiveOwner === input.person) spent += e.vcpuSeconds;
    }
    const b = earned - spent;
    return { earned, spent, balance: b, balanceMinutes: Math.trunc(b / 60) };
  }

  return { PLAN, CAP_PER_OWNER, outcome, agree, seedWeight, expNeg, wilson, confirm, score, firstRepos, secondRepos, repoGets, withinBudget, runSeconds, balance };
})();
