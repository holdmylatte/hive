// Line links (HV-57): a file's lines in the view's address, the way GitHub's
// #L10 / #L10-L20 work, as a query after the route:
//
//   #/h/<owner>/<name>/blob/<ref>/<path…>?L10
//   #/h/<owner>/<name>/blob/<ref>/<path…>?L10-L20
//
// A raw "?" can't be part of a route segment (app.js's hiveUrl escapes a "?"
// in a name as %3F), so it can't be mistaken for a file name; a nested "#"
// would break the hash route, and ":L10" is a valid git file name. The query
// is "&"-separated: "plain" asks a markdown file for its source.
//
// Pure helpers, shared by app.js and tests/web_test.js.
"use strict";

const HiveLines = (() => {
  const MAX = 1000000;

  /** "#/h/a/b/blob/main/x?L3" -> { route: "#/h/a/b/blob/main/x", query: "L3" }. */
  function splitHash(hash) {
    const s = String(hash || "");
    const i = s.indexOf("?");
    return i < 0 ? { route: s, query: "" } : { route: s.slice(0, i), query: s.slice(i + 1) };
  }

  /** 1 to MAX, written plainly (no sign, no leading zero); else 0. */
  const num = (s) => (/^[1-9][0-9]{0,6}$/.test(s) && Number(s) <= MAX ? Number(s) : 0);

  /**
   * "L10", "L10-L20", "L10-20", "L20-L10" (put in order): { a, b } with a ≤ b.
   * Anything else is null: the file opens with nothing selected.
   */
  function parseLines(s) {
    const m = /^L([0-9]+)(?:-L?([0-9]+))?$/.exec(String(s || ""));
    if (!m) return null;
    const a = num(m[1]), b = m[2] === undefined ? a : num(m[2]);
    if (!a || !b) return null;
    return a <= b ? { a, b } : { a: b, b: a };
  }

  /** A query's options: { lines, plain }. Unknown keys are ignored; the first line range wins. */
  function parseQuery(q) {
    let lines = null, plain = false;
    for (const part of String(q || "").split("&")) {
      if (part === "plain") plain = true;
      else if (!lines && part.startsWith("L")) lines = parseLines(part);
    }
    return { lines, plain };
  }

  /** { lines, plain } back to a query, "" for none. Lines imply the source view. */
  function query({ lines = null, plain = false } = {}) {
    if (lines) return lines.a === lines.b ? `L${lines.a}` : `L${lines.a}-L${lines.b}`;
    return plain ? "plain" : "";
  }

  /** "Line 10", "Lines 10–20". */
  const label = (sel) => (sel.a === sel.b ? `Line ${sel.a}` : `Lines ${sel.a}–${sel.b}`);
  /** For screen readers: "Line 10", "Lines 10 to 20". */
  const spoken = (sel) => (sel.a === sel.b ? `Line ${sel.a}` : `Lines ${sel.a} to ${sel.b}`);

  /**
   * What "Go to line" takes: "10", "10-20", "L10", "L10-L20", "10–20", spaces
   * allowed. { a, b } or null.
   */
  function parseTyped(text) {
    const t = String(text || "").replace(/\s+/g, "").replace(/[–—]/g, "-").replace(/^L/i, "L");
    return parseLines(/^L/.test(t) ? t : "L" + t.replace(/-L?/i, "-L"));
  }

  /**
   * A Hive view out of pasted text: a whole link from any node
   * (http://host:port/v1/contract/web/<key>/#/h/…, another port or release
   * included), or just its "#/h/…" or "#/f/…" part. The route as a hash, the
   * query kept; null when there's none. The caller checks owner and name.
   */
  function routeOf(text) {
    const m = /#\/([hf])\/([^\s/?#]+)\/([^\s/?#]+)((?:\/[^\s/?#]+)*)\/?(\?[^\s#]*)?$/.exec(String(text || "").trim());
    return m ? `#/${m[1]}/${m[2]}/${m[3]}${m[4] || ""}${m[5] || ""}` : null;
  }

  return { MAX, splitHash, parseLines, parseQuery, query, label, spoken, parseTyped, routeOf };
})();
