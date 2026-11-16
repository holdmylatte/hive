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
  const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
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
   * line, platforms, timeout, env: [[name, value]], run }], problems: [{ line,
   * message }] (by line; 0 is the whole file), valid }.
   */
  function parse(text) {
    const runners = [], jobs = [], problems = [];
    let job = null, seenRunners = false, section = "none";
    const fail = (line, message) => { problems.push({ line, message }); return problems.length < MAX_PROBLEMS; };
    const endJob = () => {
      const j = job;
      if (!j) return true;
      job = null;
      let ok = true;
      if (!j.hasPlatforms) ok = fail(j.line, `job "${j.name}" has no "platforms:"`);
      if (ok && j.run.length === 0) ok = fail(j.line, `job "${j.name}" has no "run:"`);
      jobs.push({ name: j.name, line: j.line, platforms: j.platforms, timeout: j.timeout === null ? DEFAULT_TIMEOUT : j.timeout, env: j.env, run: j.run });
      return ok;
    };
    const done = () => {
      problems.sort((x, y) => x.line - y.line); // stable, as ci.zig's insertion sort
      return { runners, jobs, problems, valid: problems.length === 0 };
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
        if (head.startsWith("job") && head.length > 3 && isSpace(head[3])) {
          let name = trim(head.slice(3));
          if (name.endsWith(":")) name = name.slice(0, -1);
          section = "ignore";
          if (!validJobName(name)) { if (!fail(number, 'job names are a-z, 0-9 and "-", starting with a letter, at most 32 characters')) break; continue; }
          if (jobs.some((j) => j.name === name)) { if (!fail(number, `there is already a job "${name}"`)) break; continue; }
          if (jobs.length === MAX_JOBS) { fail(number, `more than ${MAX_JOBS} jobs`); break; }
          job = { name, line: number, platforms: [], hasPlatforms: false, timeout: null, env: [], run: [] };
          section = "job";
          continue;
        }
        section = "ignore";
        if (!fail(number, `unknown section "${head}": expected "runners:" or "job <name>"`)) break;
        continue;
      }
      switch (section) {
        case "ignore": break;
        case "none":
          section = "ignore";
          if (!fail(number, 'an indented line outside "runners:" or a job')) break read;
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
        case "job":
          if (!jobLine(job, number, content, fail)) break read;
          break;
      }
    }
    endJob();
    return done();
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
    if (field === "timeout") {
      if (j.timeout !== null) return fail(number, '"timeout:" appears twice in this job');
      let n = 0;
      for (const c of value) n = c >= "0" && c <= "9" && n <= MAX_TIMEOUT ? n * 10 + (c.charCodeAt(0) - 48) : MAX_TIMEOUT + 1;
      if (n < 1 || n > MAX_TIMEOUT) { j.timeout = DEFAULT_TIMEOUT; return fail(number, '"timeout:" is minutes, 1 to 360'); }
      j.timeout = n;
      return true;
    }
    return fail(number, `unknown field "${field}": expected platforms, run, timeout or env`);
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
    for (const j of f.jobs) {
      out.push(`job ${j.name} line ${j.line}`, `platforms ${j.platforms.join(" ")}`, `timeout ${j.timeout}`);
      for (const [n, v] of j.env) out.push(`env ${n}=${v}`);
      for (const r of j.run) out.push(`run ${r}`);
    }
    return out;
  }

  return { PATH, PLATFORMS, parse, parseKey, trusts, canonical };
})();
