// CI's job file, `.hive/ci` (HV-122, HV-118 phase 1): the reader of
// src/shared/ci.zig, line for line. The format is described there. Both read
// the vectors in src/shared/testdata/ci_vectors.json (tests/ci_test.js and
// ci.zig's tests), so the page and `hive-runner` agree on every file: the same
// jobs, the same trusted runners, the same errors on the same lines.
//
// Trust: only the default branch's file names the runners whose results
// count; a pull request's own file says what to run for it, never who is
// trusted. A file with errors runs nothing and trusts nobody.
"use strict";

const HiveCI = (() => {
  const PATH = ".hive/ci";
  const PLATFORMS = ["linux-x86_64", "linux-arm64", "macos-arm64", "windows-x86_64"];
  const MAX_BYTES = 16 * 1024, MAX_LINE = 1024, MAX_RUNNERS = 16, MAX_JOBS = 32, MAX_RUNS = 64, MAX_ENV = 32, MAX_PROBLEMS = 20;
  const DEFAULT_TIMEOUT = 60, MAX_TIMEOUT = 360;
  const DEFAULT_AGREE = 2, MAX_AGREE = 5, DEFAULT_SCORE = 25, MAX_SCORE = 100; // `open:` (HV-130)
  const UNKNOWN_PLATFORM = (name) => `unknown platform "${name}": expected linux-x86_64, linux-arm64, macos-arm64 or windows-x86_64`;
  const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
  const DEP_KINDS = ["zig"]; // HV-184: what `deps:` may name (ci.zig dep_kinds)
  const ENV_RULE = '"env:" is NAME=value, NAME in A-Z, 0-9 and "_", not starting with a digit';

  const enc = new TextEncoder();
  const isSpace = (c) => c === " " || c === "\t";
  const trim = (s) => { let a = 0, b = s.length; while (a < b && isSpace(s[a])) a++; while (b > a && isSpace(s[b - 1])) b--; return s.slice(a, b); };
  /** The text before a comment: a `#` at the start or after a space or tab. */
  function beforeComment(s) {
    for (let i = 0; i < s.length; i++) if (s[i] === "#" && (i === 0 || isSpace(s[i - 1]))) return s.slice(0, i);
    return s;
  }
  const validJobName = (s) => /^[a-z][a-z0-9-]{0,31}$/.test(s);
  const validEnvName = (s) => /^[A-Z_][A-Z0-9_]{0,63}$/.test(s);
  const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");

  /** A key as 64 lowercase hex: 64 hex characters, or base58 of exactly 32 bytes. Null if neither. */
  function parseKey(text) {
    if (text.length === 64) return /^[0-9a-fA-F]{64}$/.test(text) ? text.toLowerCase() : null;
    if (text.length === 0 || text.length > 50) return null;
    const n = new Uint8Array(40);
    for (const ch of text) {
      let carry = ALPHABET.indexOf(ch);
      if (carry < 0) return null;
      for (let i = n.length; i > 0;) {
        i--;
        carry += n[i] * 58;
        n[i] = carry & 0xff;
        carry >>= 8;
      }
      if (carry !== 0) return null;
    }
    let zeros = 0;
    while (zeros < text.length && text[zeros] === "1") zeros++;
    let first = 0;
    while (first < n.length && n[first] === 0) first++;
    if (n.length - first + zeros !== 32) return null;
    const out = new Uint8Array(32);
    out.set(n.subarray(first), zeros);
    return hex(out);
  }

  /**
   * Reads a job file: { runners: [{ key (hex), label, line }], jobs: [{ name,
   * line, platforms, timeout, env: [[name, value]], run, deps (HV-184) }], open: null or {
   * line, platforms, platformsGiven, agree, score } (HV-130: what strangers'
   * runners may run; platforms, when not given, are every platform the jobs
   * name), problems: [{ line, message }] (by line; 0 is the whole file), valid }.
   */
  function parse(text) {
    const runners = [], jobs = [], problems = [];
    let job = null, seenRunners = false, section = "none", open = null;
    const fail = (line, message) => { problems.push({ line, message }); return problems.length < MAX_PROBLEMS; };
    const endJob = () => {
      const j = job;
      if (!j) return true;
      job = null;
      let ok = true;
      if (!j.hasPlatforms) ok = fail(j.line, `job "${j.name}" has no "platforms:"`);
      if (ok && j.run.length === 0) ok = fail(j.line, `job "${j.name}" has no "run:"`);
      jobs.push({ name: j.name, line: j.line, platforms: j.platforms, timeout: j.timeout === null ? DEFAULT_TIMEOUT : j.timeout, env: j.env, run: j.run, deps: j.deps });
      return ok;
    };
    const done = () => {
      let opened = null;
      if (open) {
        const used = (name) => jobs.some((j) => j.platforms.includes(name));
        let platforms;
        if (open.platformsLine !== null) {
          platforms = open.platforms;
          for (const name of platforms) if (!used(name) && problems.length < MAX_PROBLEMS) fail(open.platformsLine, `"open:" names platform "${name}", which no job runs on`);
        } else platforms = PLATFORMS.filter(used);
        opened = { line: open.line, platforms, platformsGiven: open.platformsLine !== null, agree: open.agree === null ? DEFAULT_AGREE : open.agree, score: open.score === null ? DEFAULT_SCORE : open.score };
      }
      problems.sort((x, y) => x.line - y.line); // stable, as ci.zig's insertion sort
      return { runners, jobs, open: opened, problems, valid: problems.length === 0 };
    };
    if (enc.encode(text).length > MAX_BYTES) { fail(0, "the file is over 16 KiB"); return done(); }

    const lines = text.split("\n");
    read: for (let k = 0; k < lines.length; k++) {
      const number = k + 1;
      const line = lines[k].endsWith("\r") ? lines[k].slice(0, -1) : lines[k];
      if (enc.encode(line).length > MAX_LINE) { if (!fail(number, "the line is over 1024 characters")) break; continue; }
      if (/[\x00-\x08\x0a-\x1f\x7f]/.test(line)) { if (!fail(number, "a control character (only tabs are allowed)")) break; continue; }
      const content = trim(line);
      if (content.length === 0 || content[0] === "#") continue;
      if (!isSpace(line[0])) {
        if (!endJob()) break;
        const head = trim(beforeComment(content));
        if (head === "runners:") {
          if (seenRunners) { section = "ignore"; if (!fail(number, '"runners:" appears twice')) break; }
          else section = "runners";
          seenRunners = true;
          continue;
        }
        if (head.startsWith("runners:")) { section = "ignore"; if (!fail(number, '"runners:" stands alone: list the keys on the lines under it')) break; continue; }
        if (head === "open:") {
          if (open) { section = "ignore"; if (!fail(number, '"open:" appears twice')) break; }
          else { open = { line: number, platforms: [], platformsLine: null, agree: null, score: null }; section = "open"; }
          continue;
        }
        if (head.startsWith("open:")) { section = "ignore"; if (!fail(number, '"open:" stands alone: put its fields on the lines under it')) break; continue; }
        if (head.startsWith("job") && head.length > 3 && isSpace(head[3])) {
          let name = trim(head.slice(3));
          if (name.endsWith(":")) name = name.slice(0, -1);
          section = "ignore";
          if (!validJobName(name)) { if (!fail(number, 'job names are a-z, 0-9 and "-", starting with a letter, at most 32 characters')) break; continue; }
          if (jobs.some((j) => j.name === name)) { if (!fail(number, `there is already a job "${name}"`)) break; continue; }
          if (jobs.length === MAX_JOBS) { fail(number, `more than ${MAX_JOBS} jobs`); break; }
          job = { name, line: number, platforms: [], hasPlatforms: false, timeout: null, env: [], run: [], deps: [], hasDeps: false };
          section = "job";
          continue;
        }
        section = "ignore";
        if (!fail(number, `unknown section "${head}": expected "runners:", "open:" or "job <name>"`)) break;
        continue;
      }
      switch (section) {
        case "ignore": break;
        case "none":
          section = "ignore";
          if (!fail(number, 'an indented line outside "runners:", "open:" or a job')) break read;
          break;
        case "runners": {
          const before = beforeComment(content);
          const keyText = trim(before);
          const label = before.length < content.length ? trim(content.slice(before.length + 1)) : "";
          if (keyText.length === 0 || /[ \t]/.test(keyText)) { if (!fail(number, 'expected a key, then an optional "# label"')) break read; break; }
          const key = parseKey(keyText);
          if (key === null) { if (!fail(number, "not a key: expected 64 hex characters or a base58 key")) break read; break; }
          if (runners.some((r) => r.key === key)) { if (!fail(number, "this runner is listed twice")) break read; break; }
          if (runners.length === MAX_RUNNERS) { fail(number, `more than ${MAX_RUNNERS} runners`); break read; }
          runners.push({ key, label, line: number });
          break;
        }
        case "open":
          if (!openLine(open, number, content, fail)) break read;
          break;
        case "job":
          if (!jobLine(job, number, content, fail)) break read;
          break;
      }
    }
    endJob();
    return done();
  }

  /** A small number: digits only, at most `max`; null if not (ci.zig smallNumber). */
  const smallNumber = (value, max) => (/^[0-9]+$/.test(value) && Number(value) <= max ? Number(value) : null);

  /** One line of `open:`; false: stop reading. */
  function openLine(o, number, content, fail) {
    const colon = content.indexOf(":");
    if (colon < 0) return fail(number, 'expected "field: value"');
    const field = content.slice(0, colon), value = trim(beforeComment(content.slice(colon + 1)));
    if (field === "platforms") {
      if (o.platformsLine !== null) return fail(number, `"${field}:" appears twice in "open:"`);
      o.platformsLine = number;
      for (const name of value.split(/[ \t]+/).filter(Boolean)) {
        if (!PLATFORMS.includes(name)) { if (!fail(number, UNKNOWN_PLATFORM(name))) return false; continue; }
        if (o.platforms.includes(name)) { if (!fail(number, `platform "${name}" is listed twice`)) return false; }
        else o.platforms.push(name);
      }
      if (value.length === 0) return fail(number, '"platforms:" needs at least one platform');
      return true;
    }
    if (field === "agree") {
      if (o.agree !== null) return fail(number, `"${field}:" appears twice in "open:"`);
      o.agree = DEFAULT_AGREE;
      const n = smallNumber(value, MAX_AGREE);
      if (n === null || n < 1) return fail(number, '"agree:" is how many strangers must agree, 1 to 5');
      o.agree = n;
      return true;
    }
    if (field === "score") {
      if (o.score !== null) return fail(number, `"${field}:" appears twice in "open:"`);
      o.score = DEFAULT_SCORE;
      const n = smallNumber(value, MAX_SCORE);
      if (n === null) return fail(number, '"score:" is the lowest score a stranger needs, 0 to 100');
      o.score = n;
      return true;
    }
    return fail(number, `unknown field "${field}" in "open:": expected platforms, agree or score`);
  }

  /** One line of a job; false: stop reading. */
  function jobLine(j, number, content, fail) {
    const colon = content.indexOf(":");
    if (colon < 0) return fail(number, 'expected "field: value"');
    const field = content.slice(0, colon), rest = content.slice(colon + 1);
    if (field === "run") {
      const cmd = trim(rest);
      if (cmd.length === 0) return fail(number, '"run:" needs a command');
      if (j.run.length === MAX_RUNS) { fail(number, `more than ${MAX_RUNS} "run:" lines in this job`); return false; }
      j.run.push(cmd);
      return true;
    }
    if (field === "env") {
      const v = trim(rest), eq = v.indexOf("=");
      if (eq < 0) return fail(number, ENV_RULE);
      const name = v.slice(0, eq);
      if (!validEnvName(name)) return fail(number, ENV_RULE);
      if (j.env.some(([n]) => n === name)) return fail(number, `"env:" sets ${name} twice`);
      if (j.env.length === MAX_ENV) { fail(number, `more than ${MAX_ENV} "env:" lines in this job`); return false; }
      j.env.push([name, v.slice(eq + 1)]);
      return true;
    }
    const value = trim(beforeComment(rest));
    if (field === "platforms") {
      if (j.hasPlatforms) return fail(number, '"platforms:" appears twice in this job');
      j.hasPlatforms = true;
      for (const name of value.split(/[ \t]+/).filter(Boolean)) {
        if (!PLATFORMS.includes(name)) {
          if (!fail(number, `unknown platform "${name}": expected linux-x86_64, linux-arm64, macos-arm64 or windows-x86_64`)) return false;
          continue;
        }
        if (j.platforms.includes(name)) { if (!fail(number, `platform "${name}" is listed twice`)) return false; }
        else j.platforms.push(name);
      }
      if (value.length === 0) return fail(number, '"platforms:" needs at least one platform');
      return true;
    }
    if (field === "deps") {
      if (j.hasDeps) return fail(number, '"deps:" appears twice in this job');
      j.hasDeps = true;
      for (const name of value.split(/[ \t]+/).filter(Boolean)) {
        if (!DEP_KINDS.includes(name)) { if (!fail(number, `unknown dependency kind "${name}": expected zig`)) return false; continue; }
        if (j.deps.includes(name)) { if (!fail(number, `"${name}" is listed twice in "deps:"`)) return false; }
        else j.deps.push(name);
      }
      if (value.length === 0) return fail(number, '"deps:" needs at least one kind, such as zig');
      return true;
    }
    if (field === "timeout") {
      if (j.timeout !== null) return fail(number, '"timeout:" appears twice in this job');
      let n = 0;
      for (const c of value) n = c >= "0" && c <= "9" && n <= MAX_TIMEOUT ? n * 10 + (c.charCodeAt(0) - 48) : MAX_TIMEOUT + 1;
      if (n < 1 || n > MAX_TIMEOUT) { j.timeout = DEFAULT_TIMEOUT; return fail(number, '"timeout:" is minutes, 1 to 360'); }
      j.timeout = n;
      return true;
    }
    return fail(number, `unknown field "${field}": expected platforms, run, timeout, env or deps`);
  }

  /** Whether `key` (hex or base58) is trusted, when `file` (parsed) is the default branch's. */
  function trusts(file, key) {
    const k = parseKey(key);
    return !!(file && file.valid && k && file.runners.some((r) => r.key === k));
  }

  /** The file as the shared vectors write it (ci.zig `canonical` is the same). */
  function canonical(f) {
    if (!f.valid) return f.problems.map((q) => `error ${q.line} ${q.message}`);
    const out = f.runners.map((r) => (r.label ? `runner ${r.key} ${r.label}` : `runner ${r.key}`));
    if (f.open) {
      const o = f.open;
      out.push(`open line ${o.line}`, `open platforms${o.platforms.length ? " " + o.platforms.join(" ") : ""}${o.platformsGiven ? "" : " (the jobs')"}`, `open agree ${o.agree} score ${o.score}`);
    }
    for (const j of f.jobs) {
      out.push(`job ${j.name} line ${j.line}`, `platforms ${j.platforms.join(" ")}`, `timeout ${j.timeout}`);
      if (j.deps && j.deps.length) out.push(`deps ${j.deps.join(" ")}`);
      for (const [n, v] of j.env) out.push(`env ${n}=${v}`);
      for (const r of j.run) out.push(`run ${r}`);
    }
    return out;
  }

  // ---- run results (HV-123): the `ci` contract's records, src/shared/runs.zig's twin ----
  //
  // One contract per repository and runner: params = the hive's params ‖ the
  // runner's key. Lines, sorted, one per run (commit, job, platform):
  //   run <commit> <job> <platform> <seq> <status> <started> <ended> <log> <ext> <sig>
  // Per run the highest seq wins, then the smaller line; the MAX_RUNS runs
  // ranked first stay. The contract checks signatures; who counts is the
  // default branch's job file (`trusts`). Both run src/shared/testdata/ci_runs_vectors.json.
  const runs = (() => {
    const HEADER = "hive-ci-v1";
    const EMPTY = HEADER + "\n";
    const MAX_RUNS = 1024, MAX_EXT = 512, MAX_JOB = 32, MAX_PLATFORM = 32;
    /** The most bytes of a log a reader takes (a runner writes the tail of a longer one). */
    const MAX_LOG = 1024 * 1024;
    const STATUSES = ["queued", "running", "passed", "failed", "error", "cancelled"];
    const DONE = new Set(["passed", "failed", "error", "cancelled"]);
    const MAX_INT = Number.MAX_SAFE_INTEGER;
    const isHex = (s, n) => s.length === n && /^[0-9a-f]*$/.test(s);
    const validCommit = (s) => isHex(s, 40) || isHex(s, 64);
    const validJob = (s) => /^[a-z][a-z0-9-]{0,31}$/.test(s);
    const validPlatform = (s) => /^[a-z][a-z0-9_-]{0,31}$/.test(s);
    /** Standard base64 with padding, at most MAX_EXT, spelled the one way it encodes back to. */
    function validExt(s) {
      if (!s || s.length > MAX_EXT || s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) return false;
      try { return btoa(atob(s)) === s; } catch { return false; }
    }
    /** A number field: decimal, no leading zeros, at most 2^53 − 1; null if not. */
    const int = (s) => (/^(0|[1-9][0-9]{0,15})$/.test(s) && Number(s) <= MAX_INT ? Number(s) : null);

    /** The params of `runner`'s results (hex) for a hive (its params, bytes). */
    function params(hiveParams, runner) {
      const k = parseKey(runner);
      if (!k) throw new Error("not a runner's key");
      const out = new Uint8Array(hiveParams.length + 32);
      out.set(hiveParams, 0);
      for (let i = 0; i < 32; i++) out[hiveParams.length + i] = parseInt(k.slice(2 * i, 2 * i + 2), 16);
      return out;
    }

    /** One line -> { commit, job, platform, seq, status, started, ended, log, ext, run, line }; throws if it isn't a canonical record. */
    function parseLine(line) {
      const f = line.split(" ");
      const bad = () => { throw new Error("malformed ci record"); };
      if (f.length !== 11 || f[0] !== "run" || !isHex(f[10], 128)) bad();
      const [, commit, job, platform, seqText, status, startText, endText, log, ext] = f;
      const seq = int(seqText), started = int(startText), ended = int(endText);
      if (!validCommit(commit) || !validJob(job) || !validPlatform(platform) || !seq || started === null || ended === null || !STATUSES.includes(status)) bad();
      if (log !== "-" && !isHex(log, 64)) bad();
      if (ext !== "-" && !validExt(ext)) bad();
      const shaped = status === "queued" ? started === 0 && ended === 0
        : status === "running" ? started > 0 && ended === 0
        : status === "passed" || status === "failed" ? started > 0 && ended >= started
        : ended > 0 && ended >= started;
      if (!shaped) bad();
      return { commit, job, platform, seq, status, started, ended, log: log === "-" ? null : log, ext: ext === "-" ? "" : ext, run: f.slice(0, 4).join(" "), line };
    }

    /** A state's records; an empty or missing state has none. A line this page can't read is skipped, unless `strict`. */
    function parseState(text, strict = false) {
      if (!text) return [];
      if (!text.startsWith(EMPTY)) throw new Error("not a ci state");
      const out = [];
      for (const l of text.slice(EMPTY.length).split("\n")) {
        if (l === "") continue;
        try { out.push(parseLine(l)); } catch (e) { if (strict) throw e; }
      }
      return out;
    }

    /** The unsigned part of a run's line (runs.zig formatBody). */
    const formatBody = (r) => `run ${r.commit} ${r.job} ${r.platform} ${r.seq} ${r.status} ${r.started || 0} ${r.ended || 0} ${r.log || "-"} ${r.ext || "-"}`;

    /** Which ranks first: the higher seq, then the smaller line (bytewise; lines are ASCII). */
    const before = (a, b) => (a.seq !== b.seq ? a.seq > b.seq : a.line < b.line);

    /** The contract's merge (runs.zig normalize), without signatures: one line a run, the `cap` ranked first, sorted by line. */
    function normalize(records, cap = MAX_RUNS) {
      const ranked = [...records].sort((a, b) => (before(a, b) ? -1 : before(b, a) ? 1 : 0));
      const seen = new Set(), out = [];
      for (const r of ranked) {
        if (out.length === cap) break;
        if (seen.has(r.run)) continue;
        seen.add(r.run);
        out.push(r);
      }
      return out.sort((a, b) => (a.line < b.line ? -1 : a.line > b.line ? 1 : 0));
    }

    /** A state with `add` (lines) merged in, as the contract would: for fakes and tests. */
    function merge(text, add) {
      return EMPTY + normalize([...parseState(text, true), ...parseState(EMPTY + add, true)]).map((r) => r.line + "\n").join("");
    }

    /** What a line's `ext` says that readers know: { ref, pr, note, cpus, att }, each only when well formed; {} for none or anything else. */
    function extOf(r) {
      if (!r.ext) return {};
      let o;
      try { o = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(r.ext), (c) => c.charCodeAt(0)))); } catch { return {}; }
      if (!o || typeof o !== "object" || Array.isArray(o)) return {};
      const out = {};
      if (typeof o.ref === "string" && o.ref.startsWith("refs/") && o.ref.length <= 200) out.ref = o.ref;
      if (typeof o.pr === "string" && isHex(o.pr, 64)) out.pr = o.pr;
      if (typeof o.note === "string") out.note = o.note.slice(0, 200);
      if (Number.isInteger(o.cpus) && o.cpus >= 1) out.cpus = Math.min(o.cpus, 64); // HV-130: the VM's CPUs, for minutes
      if (typeof o.att === "string" && isHex(o.att, 64)) out.att = o.att; // HV-190: the run's attestation chunk (`attest`)
      return out;
    }

    return { HEADER, EMPTY, MAX_RUNS, MAX_EXT, MAX_JOB, MAX_PLATFORM, MAX_LOG, STATUSES, done: (s) => DONE.has(s), params, parseLine, parseState, formatBody, normalize, merge, extOf };
  })();

  // ---- checks (HV-125): what the page and the MCP show of the trusted runners' results ----
  //
  // A commit's check is its runs from the runners the default branch's file
  // trusts (`trusts`), one per runner, job and platform (the contract keeps one
  // line a run). Its state, the worst first: failed (a failed or error run),
  // running, queued, cancelled, passed; none without runs.
  //
  // HV-130: with `open:`, strangers' runs (open runners on the repository's
  // ci-board) count only as web/exchange.js `confirm` says (`judge`): a run
  // of theirs no listed runner or `agree` rated strangers confirmed is
  // "unconfirmed" (never green or red), one whose counted results disagree
  // "disputed". Both rank between failed and passed.
  const checks = (() => {
    // "timedout" is the page's own word (`settle`): a run still marked running past its job's time limit
    const RANK = { failed: 0, error: 0, timedout: 0, disputed: 1, running: 2, queued: 3, unconfirmed: 4, cancelled: 5, passed: 6 };
    const STATE = ["failed", "disputed", "running", "queued", "unconfirmed", "cancelled", "passed"];

    /**
     * Every trusted runner's runs, from `states` [{ runner: { key, label }, text }]
     * (a missing contract's text is null): [{ ...run, runner: { key, label } }].
     * Only runners `file` (the default branch's, parsed) trusts count.
     */
    function collect(file, states) {
      const out = [];
      for (const { runner, text } of states) {
        if (!trusts(file, runner.key) || !text) continue;
        let recs;
        try { recs = runs.parseState(text); } catch { continue; } // not a ci state: nothing from it
        for (const r of recs) out.push({ ...r, runner });
      }
      return out;
    }

    /**
     * HV-130: the runs of runners `file` doesn't trust (open runners read from
     * the repository's ci-board), as `collect`'s, each runner marked
     * `stranger`. What counts of them is `judge`'s.
     */
    function strangers(file, states) {
      const out = [];
      for (const { runner, text } of states) {
        if (trusts(file, runner.key) || !text) continue;
        let recs;
        try { recs = runs.parseState(text); } catch { continue; }
        for (const r of recs) out.push({ ...r, runner: { ...runner, stranger: true } });
      }
      return out;
    }

    /** A commit's runs, by job, then platform, then runner. */
    function ofCommit(all, commit) {
      return all.filter((r) => r.commit === commit)
        .sort((a, b) => (a.job < b.job ? -1 : a.job > b.job ? 1 : a.platform < b.platform ? -1 : a.platform > b.platform ? 1 : a.runner.key < b.runner.key ? -1 : 1));
    }

    /** { state: "none"|"failed"|"running"|"queued"|"cancelled"|"passed", counts: { status: n }, total }. */
    function summary(list) {
      const counts = {};
      let worst = STATE.length - 1;
      for (const r of list) {
        counts[r.status] = (counts[r.status] || 0) + 1;
        worst = Math.min(worst, RANK[r.status]);
      }
      return { state: list.length ? STATE[worst] : "none", counts, total: list.length };
    }

    /** What a summary says in a few words: "2 of 3 passed, 1 failed". */
    function describe(s) {
      if (!s.total) return "No checks";
      const c = s.counts, n = (k) => c[k] || 0;
      if (n("passed") === s.total) return s.total === 1 ? "The check passed" : `All ${s.total} checks passed`;
      const parts = [];
      if (n("failed") + n("error")) parts.push(`${n("failed") + n("error")} failed`);
      if (n("timedout")) parts.push(`${n("timedout")} timed out`);
      if (n("disputed")) parts.push(`${n("disputed")} disputed`);
      if (n("running")) parts.push(`${n("running")} running`);
      if (n("queued")) parts.push(`${n("queued")} queued`);
      if (n("unconfirmed")) parts.push(`${n("unconfirmed")} not confirmed yet`);
      if (n("cancelled")) parts.push(`${n("cancelled")} cancelled`);
      if (n("passed")) parts.push(`${n("passed")} passed`);
      return `${parts.join(", ")} (of ${s.total})`;
    }

    /** A summary in a word or two, for the sticker beside a commit: "2 passed", "1 failed", "1 running". */
    function short(s) {
      if (!s.total) return "";
      const c = s.counts, n = (k) => c[k] || 0;
      if (n("passed") === s.total) return `${s.total} passed`;
      const word = { failed: "failed", disputed: "disputed", running: "running", queued: "queued", unconfirmed: "not confirmed", cancelled: "cancelled", passed: "passed" }[s.state];
      if (s.state === "failed") return n("failed") + n("error") ? `${n("failed") + n("error") + n("timedout")} failed` : `${n("timedout")} timed out`;
      return `${n(s.state)} ${word}`;
    }

    /**
     * A run still marked running long after its job's time limit: its runner
     * stopped without saying how it ended (a runner that times a job out posts
     * that as failed). Shown as "timedout" from then on, so it doesn't read as
     * running for ever. The limit is the job's `timeout:` in the default
     * branch's file (`file`) when the run was of the default branch
     * (`defaultRef`, its ext's ref), else the most a job may take: a pull
     * request's or another branch's own file may say more. Then
     * STALE_GRACE_S, for the runner to post. `now` in Unix seconds.
     */
    const STALE_GRACE_S = 15 * 60;
    function overdue(r, file, now, defaultRef) {
      if (r.status !== "running" || !r.started) return false;
      const ext = runs.extOf(r);
      const job = file && file.valid && ext.ref === defaultRef ? file.jobs.find((j) => j.name === r.job) : null;
      return now - r.started > (job ? job.timeout : MAX_TIMEOUT) * 60 + STALE_GRACE_S;
    }
    /** `list` with each overdue run's status "timedout" (nothing on the network changes). */
    const settle = (list, file, now, defaultRef) => list.map((r) => (overdue(r, file, now, defaultRef) ? { ...r, status: "timedout" } : r));

    /**
     * Whether a pull request's commit waits for a maintainer's approval
     * before a runner runs it (hive-runner's gate): its author isn't a
     * maintainer and no maintainer approved that very commit. `approvals`
     * are web/buzz.js threads' (only maintainers' count there).
     */
    function waits(authorIsMaintainer, approvals, commit) {
      if (authorIsMaintainer || !commit) return false;
      return !(approvals || []).some((a) => a.commit === commit);
    }

    /**
     * A log as lines to show, each a list of { text, fg, bold } (HV-125, the
     * owner's 4B): the basic colours (SGR 30–37 and 90–97: `fg` 0–15, null
     * for the default) and bold kept; every other escape (other SGR, 256 and
     * true colours, backgrounds, cursor moves, erase, OSC titles and links)
     * and control character but tab removed; \r\n as \n, and a line drawn
     * over with \r (a progress bar) only its last state. A log ending in a
     * newline has an empty last line. The text is the runner's: whoever shows
     * it escapes it.
     */
    const TOKEN = /\x1b\[([0-?]*)([ -/]*)([@-~])|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[ -/]*[0-~]?|\r|\n|[\x00-\x08\x0b-\x1f\x7f]|[^\x00-\x08\x0a-\x1f\x7f]+/g;
    function colourLog(text) {
      const lines = [];
      let line = [], fg = null, bold = false;
      const sgr = (params) => {
        const p = params === "" ? [0] : params.split(";").map((x) => (x === "" ? 0 : Number(x)));
        for (let i = 0; i < p.length; i++) {
          const n = p[i];
          if (n === 0) { fg = null; bold = false; }
          else if (n === 1) bold = true;
          else if (n === 22) bold = false;
          else if (n >= 30 && n <= 37) fg = n - 30;
          else if (n >= 90 && n <= 97) fg = n - 90 + 8;
          else if (n === 39) fg = null;
          else if (n === 38 || n === 48) i += p[i + 1] === 5 ? 2 : p[i + 1] === 2 ? 4 : p.length; // 256 or true colour: left out
        }
      };
      for (const m of text.replace(/\r\n/g, "\n").matchAll(TOKEN)) {
        const t = m[0];
        if (t === "\n") { lines.push(line); line = []; }
        else if (t === "\r") line = [];
        else if (m[3] !== undefined) { if (m[3] === "m" && !m[2] && /^[0-9;]*$/.test(m[1])) sgr(m[1]); }
        else if (!/^[\x00-\x08\x0b-\x1f\x7f]/.test(t)) { // text (escapes and control characters start so)
          const last = line[line.length - 1];
          if (last && last.fg === fg && last.bold === bold) last.text += t;
          else line.push({ text: t, fg, bold });
        }
      }
      lines.push(line);
      return lines;
    }

    /** A log as plain text: colourLog's lines without their colours. */
    const plainLog = (text) => colourLog(text).map((l) => l.map((x) => x.text).join("")).join("\n");

    /** A long log's tail first (`max` lines), and how many came before it. */
    function tail(text, max = 400) {
      // text, or colourLog's lines (an empty last line is the log's final newline)
      const lines = Array.isArray(text) ? (text.length > 1 && !text[text.length - 1].length ? text.slice(0, -1) : text)
        : text.endsWith("\n") ? text.slice(0, -1).split("\n") : text.split("\n");
      return lines.length <= max ? { lines, before: 0 } : { lines: lines.slice(-max), before: lines.length - max };
    }

    /**
     * HV-130: a commit's runs (`list`, ofCommit's: listed runners' and
     * strangers') as the page shows them: { rows, summary, groups }.
     * Without `open:` in `file`, or without strangers, it is phase 1's:
     * the listed runners' runs, their worst state. With them, per job and
     * platform, web/exchange.js `confirm` (HiveExchange, loaded by the page)
     * decides what strangers' results count for; listed runners' runs count
     * as in phase 1 (a failed listed run is a failure), and a group without a
     * listed outcome adds its strangers' state to the summary: their outcome
     * once confirmed, else "disputed" or "unconfirmed". Each row gets its
     * `role` (confirm's: listed, counted, agrees, outvoted, disputes,
     * ineligible, unconfirmed, none).
     *   ctx: { hiveOwner, maintainers: [hex], owners: Map(runner -> owner hex),
     *          scores: Map(runner -> score, null while not known) }
     */
    function judge(file, list, ctx = {}) {
      const listedRuns = list.filter((r) => !r.runner.stranger);
      const strangerRuns = list.filter((r) => r.runner.stranger);
      if (!file || !file.valid || !file.open || !strangerRuns.length || typeof HiveExchange === "undefined") {
        return { rows: listedRuns.map((r) => ({ ...r, role: "listed" })), summary: summary(listedRuns), groups: [] };
      }
      const X = HiveExchange;
      const listed = file.runners.map((r) => r.key);
      const owners = ctx.owners || new Map(), scores = ctx.scores || new Map();
      const roleOf = new Map(), entries = [...listedRuns], groups = [];
      const byGroup = new Map();
      for (const r of list) {
        const k = `${r.job} ${r.platform}`;
        if (!byGroup.has(k)) byGroup.set(k, []);
        byGroup.get(k).push(r);
      }
      for (const [k, rs] of [...byGroup].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))) {
        const keys = rs.map((r) => r.runner.key);
        const c = X.confirm({
          listed, open: { agree: file.open.agree, score: file.open.score, platforms: file.open.platforms }, platform: rs[0].platform,
          hiveOwner: ctx.hiveOwner || "", maintainers: ctx.maintainers || [],
          owners: keys.filter((x) => owners.get(x)).map((x) => ({ runner: x, owner: owners.get(x) })),
          scores: keys.filter((x) => typeof scores.get(x) === "number").map((x) => ({ runner: x, score: scores.get(x) })),
          results: rs.map((r) => ({ runner: r.runner.key, status: r.status })),
        });
        for (const x of c.roles) roleOf.set(`${k} ${x.runner}`, x.role);
        const listedSaid = rs.some((r) => !r.runner.stranger && X.outcome(r.status));
        const strangersSaid = rs.some((r) => r.runner.stranger && X.outcome(r.status));
        if (!listedSaid && strangersSaid) entries.push({ status: c.state === "confirmed" ? c.outcome : c.state === "disputed" ? "disputed" : "unconfirmed" });
        groups.push({ job: rs[0].job, platform: rs[0].platform, state: c.state, outcome: c.outcome, byListed: listedSaid });
      }
      const rows = list.map((r) => ({ ...r, role: r.runner.stranger ? roleOf.get(`${r.job} ${r.platform} ${r.runner.key}`) || "none" : "listed" }));
      return { rows, summary: summary(entries), groups };
    }

    return { collect, strangers, judge, ofCommit, summary, describe, short, settle, STALE_GRACE_S, waits, colourLog, plainLog, tail };
  })();

  // ---- HV-190: what a run was, exactly, and what it made: src/shared/attest.zig's twin ----
  //
  // A run's `ext.att` names a chunk holding its attestation: the job spec (text,
  // its BLAKE3 the job hash), the execution id, the runner's limits, and
  // certificates the runner signed: one test result, one per output file (name,
  // size, BLAKE3). A certificate reads alone (`parseCert`, `verifyCert`). Both
  // run src/shared/testdata/ci_attest_vectors.json. BLAKE3 is freenet.js's.
  const attest = (() => {
    const SPEC_HEADER = "hive-v1 job", CERT_HEADER = "hive-v1 cert";
    const MAX_OUTPUTS = 64, MAX_INPUTS = 16, MAX_NAME = 128, MAX_ATTESTATION = 256 * 1024, MAX_CERT = 4096;
    const KINDS = ["test-result", "output"], STATUSES = ["passed", "failed", "error"];
    const isHex = (s, n) => typeof s === "string" && s.length === n && /^[0-9a-f]*$/.test(s);
    const validCommit = (s) => isHex(s, 40) || isHex(s, 64);
    const validName = (s) => typeof s === "string" && s.length >= 1 && s.length <= MAX_NAME && /^[A-Za-z0-9_][A-Za-z0-9._-]*$/.test(s);
    const validImage = (s) => s === "none" || /^sha256:[0-9a-f]{64}$/.test(s) || /^rootfs-blake3:[0-9a-f]{64}$/.test(s);
    const u = () => (typeof FreenetClient !== "undefined" ? FreenetClient.util : null);
    const blake3Hex = (bytes) => { const x = u(); if (!x) throw new Error("no BLAKE3 here"); return x.bytesToHex(x.blake3(bytes)); };

    /** The job hash: BLAKE3 of the spec's text (hex). */
    const jobHash = (spec) => blake3Hex(enc.encode(spec));
    /** The value of a spec's first `<name> ` line, or null. */
    function specField(spec, name) {
      for (const line of String(spec).split("\n")) if (line.startsWith(name + " ")) return line.slice(name.length + 1);
      return null;
    }

    /** A certificate's body (what its signature covers), or null when it can't be written. */
    function certBody(c) {
      if (c.kind === "test-result" ? !validCommit(c.subject) || !STATUSES.includes(c.status) : c.kind === "output" ? !isHex(c.subject, 64) || !validName(c.name) || !Number.isSafeInteger(c.size) || c.size < 0 : true) return null;
      if (!isHex(c.job, 64) || !isHex(c.exec, 32) || !isHex(c.runner, 64)) return null;
      const inputs = c.inputs || [];
      if (inputs.length > MAX_INPUTS || inputs.some((x, i) => !isHex(x, 64) || (i > 0 && !(inputs[i - 1] < x)))) return null;
      let t = `${CERT_HEADER}\nkind ${c.kind}\nsubject ${c.subject}\njob ${c.job}\nexec ${c.exec}\nrunner ${c.runner}\n`;
      for (const x of inputs) t += `input ${x}\n`;
      t += c.kind === "test-result" ? `status ${c.status}\n` : `name ${c.name}\nsize ${c.size}\n`;
      return t;
    }

    /**
     * A certificate's text, read strictly (the one way attest.zig writes it):
     * { kind, subject, job, exec, runner, inputs, status | name, size, body, sig, id, text }, or null.
     * Its signature isn't checked here (`verifyCert`); `id` needs BLAKE3.
     */
    function parseCert(text) {
      if (typeof text !== "string" || !text.length || text.length > MAX_CERT || !text.endsWith("\n")) return null;
      const lines = text.slice(0, -1).split("\n");
      const sigLine = lines.pop();
      if (!/^sig [0-9a-f]{128}$/.test(sigLine) || lines[0] !== CERT_HEADER) return null;
      const field = (i, name) => (lines[i] && lines[i].startsWith(name + " ") ? lines[i].slice(name.length + 1) : null);
      const c = { kind: field(1, "kind"), subject: field(2, "subject"), job: field(3, "job"), exec: field(4, "exec"), runner: field(5, "runner"), inputs: [] };
      let i = 6;
      while (lines[i] && lines[i].startsWith("input ")) c.inputs.push(lines[i++].slice(6));
      if (c.kind === "test-result") c.status = field(i++, "status");
      else if (c.kind === "output") { c.name = field(i++, "name"); const n = field(i++, "size"); c.size = /^(0|[1-9][0-9]{0,15})$/.test(n || "") ? Number(n) : null; }
      else return null;
      if (i !== lines.length) return null;
      const body = certBody(c);
      if (body === null || body + sigLine + "\n" !== text) return null;
      return { ...c, body, sig: sigLine.slice(4), id: u() ? blake3Hex(enc.encode(text)) : null, text };
    }

    const fromHex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
    /** Whether its runner signed it: Ed25519 with the browser's crypto (`subtle`); null when there's none. */
    async function verifyCert(c, subtle = globalThis.crypto && globalThis.crypto.subtle) {
      if (!subtle) return null;
      try {
        const key = await subtle.importKey("raw", fromHex(c.runner), { name: "Ed25519" }, false, ["verify"]);
        return await subtle.verify({ name: "Ed25519" }, key, fromHex(c.sig), enc.encode(c.body));
      } catch { return null; }
    }

    /**
     * An attestation's text, checked as attest.zig `read` checks it, but for
     * the signatures (`verify`): { spec, job, exec, limits, left, result,
     * outputs (by name), image, commit, tree, platform }. Throws when it
     * isn't one, or isn't `runner`'s (hex).
     */
    function read(text, runner) {
      const bad = (why) => { throw new Error(`not a run's attestation: ${why}`); };
      if (typeof text !== "string" || enc.encode(text).length > MAX_ATTESTATION) bad("too big");
      let o;
      try { o = JSON.parse(text); } catch { bad("not JSON"); }
      if (!o || typeof o !== "object" || o.v !== 1 || o.runner !== runner || !isHex(o.exec, 32) || typeof o.spec !== "string" || !o.spec.startsWith(SPEC_HEADER + "\n") || !Array.isArray(o.certs)) bad("its fields");
      const job = jobHash(o.spec);
      const n = (x, max) => (Number.isSafeInteger(x) && x >= 0 && x <= max ? x : null);
      const l = o.limits && typeof o.limits === "object" ? o.limits : {};
      const limits = n(l.cpus, 255) !== null && n(l.memory_mib, 4294967295) !== null && n(l.disk_mib, 4294967295) !== null ? { cpus: l.cpus, memory_mib: l.memory_mib, disk_mib: l.disk_mib } : null;
      let result = null;
      const outputs = [];
      for (const t of o.certs) {
        if (typeof t !== "string") bad("a certificate");
        const c = parseCert(t);
        if (!c) { if (/\nkind (test-result|output)\n/.test(t)) bad("a certificate"); continue; } // a kind this reader doesn't know: skipped
        if (c.runner !== runner || c.job !== job || c.exec !== o.exec) bad("a certificate of another run");
        if (c.kind === "test-result") {
          if (result || c.subject !== specField(o.spec, "commit")) bad("its test result");
          result = c;
        } else {
          if (outputs.length === MAX_OUTPUTS || outputs.some((x) => x.name === c.name)) bad("its outputs");
          outputs.push(c);
        }
      }
      if (!result) bad("no test result");
      outputs.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
      const image = specField(o.spec, "image");
      return { spec: o.spec, job, exec: o.exec, limits, left: n(o.left, 4294967295) || 0, result, outputs,
        image: validImage(image) ? image : "none", commit: specField(o.spec, "commit"), tree: specField(o.spec, "tree"), platform: specField(o.spec, "platform") };
    }

    /** Every certificate of a read attestation signed by its runner: true, false (one isn't), null (this page can't check). */
    async function verify(att, subtle) {
      for (const c of [att.result, ...att.outputs]) {
        const ok = await verifyCert(c, subtle);
        if (ok !== true) return ok;
      }
      return true;
    }

    /**
     * "Reproduced by N" (HV-190): for a commit's rows (web/ci.js checks.judge's,
     * each with `att`, its read attestation, when this page has it), how many
     * independent runners made each output file: Map(BLAKE3 hex -> N). Only
     * rows whose results count (listed runners', and strangers' counted or
     * agreeing ones) count here, each runner by its owner when it's linked both
     * ways (`owners`: Map(runner -> owner hex)), else by its own key.
     */
    function reproduced(rows, owners = new Map()) {
      const who = new Map();
      for (const r of rows) {
        if (!r.att || (r.runner.stranger && r.role !== "counted" && r.role !== "agrees")) continue;
        const id = owners.get(r.runner.key) || r.runner.key;
        for (const o of r.att.outputs) {
          if (!who.has(o.subject)) who.set(o.subject, new Set());
          who.get(o.subject).add(id);
        }
      }
      return new Map([...who].map(([h, s]) => [h, s.size]));
    }

    return { SPEC_HEADER, CERT_HEADER, MAX_OUTPUTS, jobHash, specField, certBody, parseCert, verifyCert, read, verify, reproduced, validImage, validName };
  })();

  /**
   * HV-189: a first `.hive/ci`, as `hive-runner init` prints it
   * (src/runner/main.zig firstJobFile): these runners (`{ key, label }`, the
   * key as base58 or hex), or a line for one to fill in, and a `test` job for
   * `platform` with a run line to change.
   */
  function starter(runners = [], platform = "linux-arm64") {
    const clean = (s) => String(s || "").replace(/[\r\n]+/g, " ").trim();
    const lines = runners.length
      ? runners.map((r) => `  ${clean(r.key)}  # ${clean(r.label) || "this runner"}`)
      : ["  <your runner's key>  # hive-runner init prints it"];
    return `runners:\n${lines.join("\n")}\n\njob test\n  platforms: ${PLATFORMS.includes(platform) ? platform : "linux-arm64"}\n  run: make test\n`;
  }

  return { DEP_KINDS, PATH, PLATFORMS, DEFAULT_AGREE, DEFAULT_SCORE, parse, parseKey, trusts, canonical, runs, checks, attest, starter };
})();
