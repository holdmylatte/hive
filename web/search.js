// Go to file and code search in one repository (HV-96): the paths of a
// commit's tree, matched fuzzily, and a text or regex search over its files,
// run in slices so the page stays responsive. Only the ref being viewed;
// never across repositories (DESIGN.md "Goals").
//
// The trees come from the branch's quick-browse snapshot (HV-09) or the
// pushes; files the store doesn't have yet are counted as "not loaded", never
// fetched here: the page asks before fetching pushes for them.
//
// Pure functions over an ObjectStore. Defines one global, HiveSearch.
// Needs git.js.
"use strict";

const HiveSearch = (() => {
  const MAX_FILE = 1 << 20; // bytes: larger files aren't searched
  const MAX_LINE = 2000; // characters of a line searched; the rest of a longer one isn't
  const MAX_MATCHES = 500; // matching lines, in all
  const MAX_FILES = 100; // files with matches
  const MAX_PATHS = 100_000; // paths listed from a tree
  const MAX_QUERY = 500; // characters of a search
  const MAX_FIND = 64; // characters of a go-to-file query
  const FIND_SHOWN = 50; // go-to-file results

  // ---- the files of a tree -------------------------------------------------------------

  /**
   * Every file under `treeId`, sorted by path: { files: [{ path, id, mode }],
   * missingTrees (trees the store doesn't have, under which nothing is
   * listed), capped (more than `max`) }. Submodules aren't files. With
   * `fetch`, a missing tree is asked for through the store (a `need` around
   * this fetches the pushes that have it); without, it's only counted.
   */
  function listFiles(store, treeId, { max = MAX_PATHS, fetch = false } = {}) {
    const files = [];
    let missingTrees = 0, capped = false;
    const stack = [["", treeId]];
    while (stack.length) {
      const [dir, id] = stack.pop();
      if (!fetch && !store.has(id)) { missingTrees++; continue; }
      const t = store.tree(id);
      if (!t) { missingTrees++; continue; }
      for (const e of t) {
        const path = dir ? `${dir}/${e.name}` : e.name;
        if (e.type === "tree") stack.push([path, e.id]);
        else if (e.type === "blob") {
          if (files.length >= max) { capped = true; break; }
          files.push({ path, id: e.id, mode: e.mode });
        }
      }
      if (capped) break;
    }
    files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    return { files, missingTrees, capped };
  }

  // ---- go to file ----------------------------------------------------------------------

  const BOUNDARY = "/_-. ";

  /**
   * How well `query` (already lowercased, no spaces) fuzzily matches `path`:
   * { score, hits (the matched positions) }, or null when its letters aren't
   * all in it, in order. Letters at the start of a word (after / _ - . or a
   * lower-to-upper change), in a row, or in the file's name score more;
   * longer paths a little less.
   */
  function fuzzyMatch(query, path) {
    const q = query, n = path.length, m = q.length;
    if (!m) return null;
    const low = path.toLowerCase();
    if (low.length !== n) return null; // a case change that changes lengths: no reliable positions
    // a quick subsequence check first: most paths fail it
    for (let i = 0, j = 0; ; j++) {
      if (i === m) break;
      if (j === n) return null;
      if (low[j] === q[i]) i++;
    }
    const base = path.lastIndexOf("/") + 1;
    const bonus = (j) => {
      let b = 1;
      const prev = j ? path[j - 1] : "/";
      if (BOUNDARY.includes(prev)) b += 6;
      else if (path[j] !== low[j] && prev === low[j - 1] && prev !== prev.toUpperCase()) b += 5; // camelCase
      if (j >= base) b += 2;
      return b;
    };
    // best score with q[i] at j: from q[i-1] right before (in a row) or anywhere earlier
    const NEG = -Infinity;
    let prev = new Float64Array(n).fill(NEG);
    const from = []; // from[i][j]: where q[i-1] was for the best q[i] at j
    for (let j = 0; j < n; j++) if (low[j] === q[0]) prev[j] = bonus(j);
    from.push(null);
    for (let i = 1; i < m; i++) {
      const cur = new Float64Array(n).fill(NEG);
      const back = new Int32Array(n).fill(-1);
      let bestK = -1; // the best q[i-1] position at least two before j
      for (let j = 1; j < n; j++) {
        if (j >= 2 && prev[j - 2] > NEG && (bestK < 0 || prev[j - 2] > prev[bestK])) bestK = j - 2;
        if (low[j] !== q[i]) continue;
        const b = bonus(j);
        if (prev[j - 1] > NEG) { cur[j] = prev[j - 1] + b + 4; back[j] = j - 1; }
        if (bestK >= 0 && prev[bestK] + b > cur[j]) { cur[j] = prev[bestK] + b; back[j] = bestK; }
      }
      from.push(back);
      prev = cur;
    }
    let end = -1;
    for (let j = 0; j < n; j++) if (prev[j] > NEG && (end < 0 || prev[j] > prev[end])) end = j;
    if (end < 0) return null;
    const hits = new Array(m);
    for (let i = m - 1, j = end; i >= 0; i--) { hits[i] = j; j = i ? from[i][j] : -1; }
    const name = low.slice(base);
    let score = prev[end] - n * 0.05;
    if (name === q) score += 20;
    else if (name.startsWith(q)) score += 10;
    return { score, hits };
  }

  /** A go-to-file query as matched: lowercased, spaces out, at most MAX_FIND characters. */
  const findQuery = (s) => String(s || "").toLowerCase().replace(/\s+/g, "").slice(0, MAX_FIND);

  /** The best `max` paths of `files` for `query`: [{ path, id, score, hits }], best first. */
  function fuzzyFind(query, files, max = FIND_SHOWN) {
    const q = findQuery(query);
    if (!q) return [];
    const out = [];
    for (const f of files) {
      const r = fuzzyMatch(q, f.path);
      if (r) out.push({ ...f, score: r.score, hits: r.hits });
    }
    out.sort((a, b) => b.score - a.score || a.path.length - b.path.length || (a.path < b.path ? -1 : 1));
    return out.slice(0, max);
  }

  // ---- search code ---------------------------------------------------------------------

  const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

  /**
   * A repetition inside a repeated group, like (a+)+ or (\w*)*: on some lines
   * it takes exponential time, which would freeze the page between slices.
   */
  const NESTED = /\((?:[^()\\]|\\.)*(?:[+*]|\{\d*,\d*\})(?:[^()\\]|\\.)*\)(?:[+*]|\{\d*,\d*\})/;

  /**
   * A search as a matcher: { ranges(line) -> [[start, end], …] } (at most 50
   * a line, empty matches left out), or { error } for one that can't run.
   * Plain text matches as typed; case doesn't matter unless `caseSensitive`.
   */
  function compile(query, { regex = false, caseSensitive = false } = {}) {
    const q = String(query || "");
    if (!q) return { error: "Type something to search for." };
    if (q.length > MAX_QUERY) return { error: `A search is ${MAX_QUERY} characters at most.` };
    if (regex && NESTED.test(q)) return { error: "A repetition inside a repeated group, like (a+)+, can take very long on some lines: write it without the outer repetition." };
    let re;
    try { re = new RegExp(regex ? q : escapeRe(q), caseSensitive ? "g" : "gi"); } catch (e) { return { error: `That isn't a regular expression Hive can run: ${e.message}.` }; }
    return {
      ranges(line) {
        const out = [];
        re.lastIndex = 0;
        for (let m; out.length < 50 && (m = re.exec(line));) {
          if (m[0] === "") { re.lastIndex++; if (re.lastIndex > line.length) break; continue; }
          out.push([m.index, m.index + m[0].length]);
        }
        return out;
      },
    };
  }

  /**
   * A file's matching lines: [{ n (from 1), text (the line, at most `maxLine`
   * characters searched and kept), ranges, cut (the line was longer) }], at
   * most `max`.
   */
  function searchText(text, matcher, { maxLine = MAX_LINE, max = Infinity } = {}) {
    const hits = [];
    let start = 0, n = 0;
    while (start <= text.length && hits.length < max) {
      let end = text.indexOf("\n", start);
      if (end < 0) end = text.length;
      if (end === text.length && start === end && n > 0) break; // the newline at the end
      n++;
      let line = text.slice(start, Math.min(end, start + maxLine));
      const cut = end - start > maxLine;
      if (!cut && line.endsWith("\r")) line = line.slice(0, -1);
      const ranges = matcher.ranges(line);
      if (ranges.length) hits.push({ n, text: line, ranges, cut });
      start = end + 1;
    }
    return hits;
  }

  /**
   * Part of a long line around its first match, for showing: { text, ranges
   * (moved, and cut to the part), before, after (text left out there) }.
   */
  function excerpt(text, ranges, width = 240) {
    if (text.length <= width) return { text, ranges, before: false, after: false };
    const first = ranges.length ? ranges[0][0] : 0;
    const from = Math.max(0, Math.min(first - 60, text.length - width));
    const to = from + width;
    return {
      text: text.slice(from, to),
      ranges: ranges.filter(([s, e]) => e > from && s < to).map(([s, e]) => [Math.max(s, from) - from, Math.min(e, to) - from]),
      before: from > 0, after: to < text.length,
    };
  }

  const isBinary = (data) => { for (let i = 0, n = Math.min(data.length, 8000); i < n; i++) if (data[i] === 0) return true; return false; };

  /**
   * A search over `files` ({ path, id, mode }) with `matcher`, a step at a
   * time: step(ms) searches files until `ms` have passed and says "more" or
   * "done". Files the store doesn't have go in `missing`, unsearched; binary
   * files, symbolic links and files over `maxFile` are skipped and counted.
   * Stops at `maxMatches` matching lines or `maxFiles` files with matches
   * (`capped`).
   */
  function searchJob(store, files, matcher, { maxFile = MAX_FILE, maxMatches = MAX_MATCHES, maxFiles = MAX_FILES, maxLine = MAX_LINE, now = () => Date.now() } = {}) {
    const decoder = new TextDecoder();
    const job = {
      total: files.length, pos: 0, searched: 0, matches: 0, results: [], missing: [],
      skipped: { binary: 0, big: 0, links: 0 }, longLines: 0, capped: false, done: false, stopped: false,
      step(ms = 25) {
        const t = now();
        while (!this.done && this.pos < files.length) {
          visit(this, files[this.pos++]);
          if (this.matches >= maxMatches || this.results.length >= maxFiles) { this.capped = true; break; }
          if (now() - t >= ms && this.pos < files.length) return "more";
        }
        this.done = true;
        return "done";
      },
      stop() { if (!this.done) { this.stopped = true; this.done = true; } },
    };
    function visit(j, f) {
      if (f.mode === "120000") { j.skipped.links++; return; }
      if (!store.has(f.id)) { j.missing.push(f); return; }
      const size = store.sizeOf(f.id);
      if (size !== null && size > maxFile) { j.skipped.big++; return; }
      const data = store.blob(f.id);
      if (!data) { j.missing.push(f); return; }
      if (isBinary(data)) { j.skipped.binary++; return; }
      j.searched++;
      const hits = searchText(decoder.decode(data), matcher, { maxLine, max: maxMatches - j.matches });
      if (!hits.length) return;
      j.longLines += hits.filter((x) => x.cut).length;
      j.matches += hits.length;
      j.results.push({ path: f.path, id: f.id, hits });
    }
    return job;
  }

  return {
    MAX_FILE, MAX_LINE, MAX_MATCHES, MAX_FILES, MAX_PATHS, MAX_QUERY, FIND_SHOWN,
    listFiles, fuzzyMatch, fuzzyFind, findQuery, compile, searchText, excerpt, searchJob, isBinary,
  };
})();
