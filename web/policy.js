// A repository's merge policy, `.hive/policy` (HV-191 step 2a): the reader of
// src/shared/policy.zig, line for line. The format is described there and in
// docs/ci/policy.md. Both read the vectors in
// src/shared/testdata/policy_vectors.json (tests/policy_test.js and
// policy.zig's tests), so the page and the helper agree on every file: the same
// rules, the same errors on the same lines, the same need for the same paths.
//
// The policy is read only from the default branch's accepted tip. A file with
// errors guards every change with its strictest rule, never nothing.
"use strict";

const HivePolicy = (() => {
  const PATH = ".hive/policy";
  const PLATFORMS = ["linux-x86_64", "linux-arm64", "macos-arm64", "windows-x86_64"];
  const MAX_BYTES = 16 * 1024, MAX_LINE = 1024, MAX_RULES = 64, MAX_GLOBS = 32, MAX_BRANCHES = 32, MAX_JOBS = 32, MAX_PROBLEMS = 20;
  const MAX_PASSES = 16, MAX_REVIEWS = 16, MAX_MAINTAINERS = 32, MAX_PATHS = 10000, MAX_PARTS = 256;
  const NEXT_PREFIX = "hive/next/";
  const PASSES_RULE = '"passes:" is how many listed runners must pass, 1 to 16, then optionally "independent"';
  const REVIEWS_RULE = '"reviews:" is how many reviews, 1 to 16, then optionally "models: <n>" (at most the reviews)';

  const enc = new TextEncoder();
  const isSpace = (c) => c === " " || c === "\t";
  const trim = (s) => { let a = 0, b = s.length; while (a < b && isSpace(s[a])) a++; while (b > a && isSpace(s[b - 1])) b--; return s.slice(a, b); };
  /** The text before a comment: a `#` at the start or after a space or tab. */
  function beforeComment(s) {
    for (let i = 0; i < s.length; i++) if (s[i] === "#" && (i === 0 || isSpace(s[i - 1]))) return s.slice(0, i);
    return s;
  }
  const tokens = (s) => s.split(/[ \t]+/).filter((x) => x.length > 0);
  const validJobName = (s) => /^[a-z][a-z0-9-]{0,31}$/.test(s);
  /** A small number: digits only, `min` to `max`; null if not (policy.zig smallNumber). */
  const smallNumber = (value, min, max) => (/^[0-9]{1,3}$/.test(value) && Number(value) >= min && Number(value) <= max ? Number(value) : null);
  const byText = (x, y) => (x < y ? -1 : x > y ? 1 : 0);

  // ---- globs ----

  /** `*` within a part: any run of characters (none too). */
  function matchPart(pattern, name) {
    const star = pattern.indexOf("*");
    if (star < 0) return pattern === name;
    if (!name.startsWith(pattern.slice(0, star))) return false;
    const rest = pattern.slice(star + 1);
    for (let i = star; i <= name.length; i++) if (matchPart(rest, name.slice(i))) return true;
    return false;
  }
  /** Whole parts against whole parts; `**` is any number of parts, none too, but at least one at the end (`docs/**` is what's inside docs, as git's). */
  function matchParts(pattern, parts, pi = 0, i = 0) {
    if (pi === pattern.length) return i === parts.length;
    if (pattern[pi] === "**") {
      for (let k = pi === pattern.length - 1 ? i + 1 : i; k <= parts.length; k++) if (matchParts(pattern, parts, pi + 1, k)) return true;
      return false;
    }
    return i < parts.length && matchPart(pattern[pi], parts[i]) && matchParts(pattern, parts, pi + 1, i + 1);
  }
  /** Whether a path glob covers a changed file's path: the path itself, or a folder on its way. */
  function matchPath(g, path) {
    const parts = path.split("/");
    if (parts.length > MAX_PARTS) return false;
    if (!g.folderOnly && matchParts(g.parts, parts)) return true;
    for (let k = 1; k < parts.length; k++) if (matchParts(g.parts, parts.slice(0, k))) return true;
    return false;
  }
  /** Whether a branch glob matches a branch name: the whole name. */
  function matchBranch(g, name) {
    const parts = name.split("/");
    return parts.length <= MAX_PARTS && matchParts(g.parts, parts);
  }
  /** A glob that covers every path: only `*` and `**` parts, at most one `*`, not folder-only. */
  function coversAll(g) {
    if (g.folderOnly) return false;
    if (g.parts.some((p) => p !== "*" && p !== "**")) return false;
    return g.parts.filter((p) => p === "*").length <= 1;
  }
  /** Reads a glob: { glob } or { problem }. Branch globs aren't anchored or folders. */
  function readGlob(text, branch) {
    if (text[0] === "!") return { problem: `glob "${text}": "!" isn't supported (a rule lists what it covers)` };
    if (/[?[\]\\]/.test(text)) return { problem: `glob "${text}": "?", "[", "]" and "\\" aren't supported` };
    let body = text, anchored = false, folderOnly = false;
    if (!branch) {
      if (body[0] === "/") { anchored = true; body = body.slice(1); }
      if (body.length > 0 && body[body.length - 1] === "/") { folderOnly = true; body = body.slice(0, -1); }
      if (body.includes("/")) anchored = true;
    }
    const parts = !branch && !anchored ? ["**"] : [];
    for (const part of body.split("/")) {
      if (part === "" || part === "." || part === "..") return { problem: `glob "${text}" has an empty, "." or ".." part` };
      if (part.includes("**") && part !== "**") return { problem: `glob "${text}": "**" stands alone between slashes` };
      if (parts.length === 255) return { problem: `glob "${text}" has too many parts` };
      parts.push(part);
    }
    return { glob: { text, parts, folderOnly } };
  }

  // ---- needs ----

  const EMPTY = Object.freeze({ passes: 0, independent: false, allJobs: false, jobs: [], platforms: [], reviews: 0, models: 0, maintainers: 0, locked: false, strict: "" });
  const isEmpty = (n) => !n.locked && n.passes === 0 && n.reviews === 0 && n.maintainers === 0 && n.platforms.length === 0;
  /** Field by field: each number's maximum, `independent` if either, the union of jobs and platforms. */
  function combine(x, y) {
    if (x.locked || y.locked) return { ...EMPTY, locked: true, strict: x.locked ? x.strict : y.strict };
    const allJobs = x.allJobs || y.allJobs;
    return {
      passes: Math.max(x.passes, y.passes),
      independent: x.independent || y.independent,
      allJobs,
      jobs: allJobs ? [] : [...new Set([...x.jobs, ...y.jobs])].sort(byText),
      platforms: PLATFORMS.filter((p) => x.platforms.includes(p) || y.platforms.includes(p)),
      reviews: Math.max(x.reviews, y.reviews),
      models: Math.max(x.models, y.models),
      maintainers: Math.max(x.maintainers, y.maintainers),
      locked: false,
      strict: x.strict || y.strict,
    };
  }
  const inHive = (p) => p === ".hive" || p.startsWith(".hive/");

  // ---- the reader ----

  /**
   * Reads a policy: { branches: [glob], branchesLine, rules: [{ line, globs:
   * [glob], need }], problems: [{ line, message }], warnings: [{ line, message
   * }], unreadable, valid }, a glob being { text, parts, folderOnly } and a
   * need { passes, independent, allJobs, jobs, platforms, reviews, models,
   * maintainers, locked, strict }.
   */
  function parse(text) {
    const branches = [], rules = [], problems = [], warnings = [];
    let branchesLine = 0, rule = null, section = "none", unreadable = false;
    const fail = (line, message) => { problems.push({ line, message }); return problems.length < MAX_PROBLEMS; };
    const endRule = () => {
      const r = rule;
      if (!r) return true;
      rule = null;
      let ok = true;
      if ((r.hasJobs || r.hasPlatforms) && r.passes === null) ok = fail(r.line, '"jobs:" and "platforms:" say what "passes:" needs: this rule has no "passes:"');
      const passes = r.passes || 0;
      const n = { ...EMPTY, passes, independent: passes > 0 && r.independent, reviews: r.reviews || 0, models: r.reviews ? r.models : 0, maintainers: r.maintainers || 0 };
      if (passes > 0) {
        if (r.hasJobs && r.jobs.length > 0) n.jobs = [...r.jobs].sort(byText); else n.allJobs = true;
        n.platforms = PLATFORMS.filter((p) => r.platforms.includes(p));
      }
      if (r.globs.length > 0) rules.push({ line: r.line, globs: r.globs, need: n });
      return ok;
    };
    const done = () => {
      if (!unreadable && rules.length > 0) {
        let all = null;
        for (const r of rules) {
          if (all !== null) { warnings.push({ line: r.line, message: `this rule never applies: the rule on line ${all} covers every path first` }); continue; }
          if (r.globs.some(coversAll)) all = r.line;
        }
        if (all === null) warnings.push({ line: 0, message: 'no rule covers every path (end with "rule *"): a change outside the rules needs the strictest rule' });
      }
      problems.sort((x, y) => x.line - y.line); // stable, as policy.zig's insertion sort
      warnings.sort((x, y) => x.line - y.line);
      return { branches, branchesLine, rules, problems, warnings, unreadable, valid: problems.length === 0 };
    };
    if (enc.encode(text).length > MAX_BYTES) { unreadable = true; fail(0, "the file is over 16 KiB"); return done(); }
    if (text.includes("\0")) { unreadable = true; fail(0, "the file isn't text"); return done(); }

    const globList = (list, number, rest, branch, twice) => {
      for (const t of tokens(rest)) {
        if (list.length === (branch ? MAX_BRANCHES : MAX_GLOBS)) return fail(number, branch ? `more than ${MAX_BRANCHES} branches in "branches:"` : `more than ${MAX_GLOBS} globs in one rule`);
        if (list.some((g) => g.text === t)) { if (!fail(number, twice(t))) return false; continue; }
        const read = readGlob(t, branch);
        if (read.problem) { if (!fail(number, read.problem)) return false; } else list.push(read.glob);
      }
      return true;
    };

    const lines = text.split("\n");
    read: for (let k = 0; k < lines.length; k++) {
      const number = k + 1;
      const line = lines[k].endsWith("\r") ? lines[k].slice(0, -1) : lines[k];
      if (enc.encode(line).length > MAX_LINE) { if (!fail(number, "the line is over 1024 characters")) break; continue; }
      if (/[\x00-\x08\x0a-\x1f\x7f]/.test(line)) { if (!fail(number, "a control character (only tabs are allowed)")) break; continue; }
      const content = trim(line);
      if (content.length === 0 || content[0] === "#") continue;
      if (!isSpace(line[0])) {
        if (!endRule()) break;
        const head = trim(beforeComment(content));
        section = "ignore";
        if (head.startsWith("branches:")) {
          if (branchesLine !== 0) { if (!fail(number, '"branches:" appears twice')) break; continue; }
          branchesLine = number;
          const rest = head.slice("branches:".length);
          if (!globList(branches, number, rest, true, (t) => `branch "${t}" is listed twice`)) break;
          if (tokens(rest).length === 0 && !fail(number, '"branches:" needs at least one branch name or glob on its line')) break;
          continue;
        }
        if (head.startsWith("rule") && (head.length === 4 || isSpace(head[4]))) {
          if (rules.length === MAX_RULES) { fail(number, `more than ${MAX_RULES} rules`); break; }
          rule = { line: number, globs: [], passes: null, independent: false, jobs: [], hasJobs: false, platforms: [], hasPlatforms: false, reviews: null, models: 0, maintainers: null };
          section = "rule";
          const rest = head.slice(4);
          if (!globList(rule.globs, number, rest, false, (t) => `glob "${t}" is listed twice`)) break;
          if (tokens(rest).length === 0 && !fail(number, '"rule" needs at least one path or glob on its line')) break;
          continue;
        }
        if (!fail(number, `unknown section "${head}": expected "branches:" or "rule <paths>"`)) break;
        continue;
      }
      switch (section) {
        case "ignore": break;
        case "none":
          section = "ignore";
          if (!fail(number, "an indented line outside a rule")) break read;
          break;
        case "rule":
          if (!fieldLine(rule, number, content, fail)) break read;
          break;
      }
    }
    endRule();
    if (rules.length === 0 && problems.length < MAX_PROBLEMS) fail(0, 'no rules: add at least one "rule", such as "rule *"');
    return done();
  }

  /** One field of a rule; false: stop reading. */
  function fieldLine(r, number, content, fail) {
    const colon = content.indexOf(":");
    if (colon < 0) return fail(number, 'expected "field: value"');
    const field = content.slice(0, colon);
    const value = trim(beforeComment(content.slice(colon + 1)));
    const words = tokens(value);
    if (field === "passes") {
      if (r.passes !== null) return fail(number, '"passes:" appears twice in this rule');
      r.passes = 0; // seen; a bad value is dropped
      const n = smallNumber(words[0] || "", 1, MAX_PASSES);
      if (n === null) return fail(number, PASSES_RULE);
      r.passes = n;
      if (words.length > 1) {
        if (words[1] !== "independent" || words.length > 2) return fail(number, PASSES_RULE);
        r.independent = true;
      }
      return true;
    }
    if (field === "jobs") {
      if (r.hasJobs) return fail(number, '"jobs:" appears twice in this rule');
      r.hasJobs = true;
      for (const name of words) {
        if (!validJobName(name)) { if (!fail(number, 'job names are a-z, 0-9 and "-", starting with a letter, at most 32 characters')) return false; }
        else if (r.jobs.includes(name)) { if (!fail(number, `job "${name}" is listed twice`)) return false; }
        else if (r.jobs.length === MAX_JOBS) return fail(number, `more than ${MAX_JOBS} jobs in "jobs:"`);
        else r.jobs.push(name);
      }
      if (words.length === 0) return fail(number, '"jobs:" needs at least one job name');
      return true;
    }
    if (field === "platforms") {
      if (r.hasPlatforms) return fail(number, '"platforms:" appears twice in this rule');
      r.hasPlatforms = true;
      for (const name of words) {
        if (!PLATFORMS.includes(name)) { if (!fail(number, `unknown platform "${name}": expected linux-x86_64, linux-arm64, macos-arm64 or windows-x86_64`)) return false; }
        else if (r.platforms.includes(name)) { if (!fail(number, `platform "${name}" is listed twice`)) return false; }
        else r.platforms.push(name);
      }
      if (words.length === 0) return fail(number, '"platforms:" needs at least one platform');
      return true;
    }
    if (field === "reviews") {
      if (r.reviews !== null) return fail(number, '"reviews:" appears twice in this rule');
      r.reviews = 0; // seen; a bad value is dropped
      const n = smallNumber(words[0] || "", 1, MAX_REVIEWS);
      if (n === null) return fail(number, REVIEWS_RULE);
      r.reviews = n;
      if (words.length > 1) {
        if (words[1] !== "models:") return fail(number, REVIEWS_RULE);
        const m = smallNumber(words[2] || "", 1, n);
        if (m === null || words.length > 3) return fail(number, REVIEWS_RULE);
        r.models = m;
      }
      return true;
    }
    if (field === "maintainers") {
      if (r.maintainers !== null) return fail(number, '"maintainers:" appears twice in this rule');
      r.maintainers = 0;
      const n = smallNumber(value, 1, MAX_MAINTAINERS);
      if (n === null) return fail(number, '"maintainers:" is how many maintainers must agree, 1 to 32');
      r.maintainers = n;
      return true;
    }
    return fail(number, `unknown field "${field}": expected passes, jobs, platforms, reviews or maintainers`);
  }

  // ---- what a change needs ----

  /** Whether the policy guards `branch`: the default branch always, `hive/next/…` never, else as `branches:` says. */
  function guards(f, branch, defaultBranch) {
    if (branch.startsWith(NEXT_PREFIX)) return false;
    if (branch === defaultBranch) return true;
    return f.branches.some((g) => matchBranch(g, branch));
  }
  /** The first rule that covers `path`, or null. */
  function ruleFor(f, path) {
    if (f.unreadable) return null;
    return f.rules.find((r) => r.globs.some((g) => matchPath(g, path))) || null;
  }
  /** Every rule combined; locked when nothing can be read, or the file has errors and what's left asks nothing. */
  function strictest(f, why = "") {
    if (f.unreadable || f.rules.length === 0) return { ...EMPTY, locked: true, strict: why };
    let n = EMPTY;
    for (const r of f.rules) n = combine(n, r.need);
    if (!f.valid && isEmpty(n)) return { ...EMPTY, locked: true, strict: why };
    return { ...n, strict: why };
  }
  /** What a change of `paths` needs (a rename: both paths). `rewrite`: the candidate doesn't descend from the accepted tip. */
  function need(f, paths, rewrite = false) {
    if (f.unreadable) return strictest(f, "unreadable");
    if (!f.valid) return strictest(f, "errors");
    if (rewrite) return strictest(f, "rewrite");
    if (paths.length > MAX_PATHS) return strictest(f, "too-many");
    if (paths.some(inHive)) return strictest(f, "hive");
    let n = EMPTY;
    for (const p of paths) {
      const r = ruleFor(f, p);
      if (!r) return strictest(f, "unmatched");
      n = combine(n, r.need);
    }
    return n;
  }

  // ---- canonical text (the shared vectors; policy.zig writes the same) ----

  function needText(n) {
    const parts = [];
    if (n.locked) parts.push("locked");
    else {
      if (n.passes > 0) {
        parts.push(`passes ${n.passes}${n.independent ? " independent" : ""}`);
        parts.push(n.allJobs ? "jobs all" : `jobs ${n.jobs.join(" ")}`);
      }
      if (n.platforms.length) parts.push(`platforms ${n.platforms.join(" ")}`);
      if (n.reviews > 0) parts.push(n.models > 0 ? `reviews ${n.reviews} models ${n.models}` : `reviews ${n.reviews}`);
      if (n.maintainers > 0) parts.push(`maintainers ${n.maintainers}`);
      if (!parts.length) parts.push("nothing");
    }
    return parts.join(", ") + (n.strict ? ` [strictest: ${n.strict}]` : "");
  }
  function canonical(f) {
    const out = [];
    if (f.branchesLine) out.push(`branches ${f.branchesLine}${f.branches.length ? " " : ""}${f.branches.map((g) => g.text).join(" ")}`);
    for (const r of f.rules) out.push(`rule ${r.line} ${r.globs.map((g) => g.text).join(" ")}: ${needText(r.need)}`);
    for (const w of f.warnings) out.push(`warn ${w.line} ${w.message}`);
    for (const q of f.problems) out.push(`error ${q.line} ${q.message}`);
    out.push(`strictest ${needText(strictest(f))}`);
    return out;
  }

  // ---- in words, for the page ----

  const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
  const listWords = (xs) => (xs.length <= 1 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);
  /**
   * A need in words, one phrase a field: ["2 passes of every job, from
   * different runner owners", "2 maintainers"]. `reviews:` says it waits for
   * review runners (HV-193).
   */
  function needWords(n) {
    if (n.locked) return ["2 maintainers when the repository has two keepers, else the owner's override"];
    const out = [];
    if (n.passes > 0) {
      out.push(`${plural(n.passes, "pass", "passes")} of ${n.allJobs ? "every job" : `${n.jobs.length === 1 ? "job" : "jobs"} ${listWords(n.jobs)}`}${n.platforms.length ? ` on ${listWords(n.platforms)}` : ""}${n.independent ? ", from different runner owners" : ""}`);
    }
    if (n.reviews > 0) out.push(`${plural(n.reviews, "review")}${n.models > 0 ? ` by ${plural(n.models, "model")}` : ""} (no review runners yet)`);
    if (n.maintainers > 0) out.push(plural(n.maintainers, "maintainer"));
    if (!out.length) out.push("nothing");
    return out;
  }

  return { PATH, MAX_PATHS, NEXT_PREFIX, parse, guards, ruleFor, strictest, need, combine, needText, needWords, canonical, inHive, matchPath, matchBranch };
})();
