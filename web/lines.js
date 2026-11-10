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

  // ---- short labels for Hive links in posts and READMEs -------------------------------
  //
  // A link to a Hive view, pasted from any node (a whole shell URL,
  // http://host:port/v1/contract/web/<app key>/#/h/…) or written as an in-page
  // "#/…" route, shows as a short label the way GitHub shortens its own links,
  // and opens the route on the viewer's node. Everything here is a fixed number
  // of indexOf/split passes over the link (HV-47: no regex that backtracks).

  const LINK_MAX = 2048; // a Hive route is short; longer text isn't one
  const APP_PATH = /^\/v1\/contract\/web\/[1-9A-HJ-NP-Za-km-z]{30,60}\/?$/;
  const COMMIT = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

  /**
   * A Hive link's parts: { kind ("h" | "f" | "u" | "explore" | "git" | "new" | ""),
   * segs (decoded, after the kind), query, href (the in-page route with its
   * query) }, or null when the text isn't one. A whole URL counts only when its
   * path is a Freenet web app's (/v1/contract/web/<key>/), any host or port.
   */
  function parseLink(url) {
    const s = String(url || "");
    if (s.length > LINK_MAX) return null;
    let hash;
    if (s.startsWith("#")) hash = s;
    else {
      const scheme = s.indexOf("://");
      if (scheme < 0 || !/^https?$/i.test(s.slice(0, scheme))) return null;
      const at = s.indexOf("#");
      if (at < 0) return null;
      const slash = s.indexOf("/", scheme + 3);
      if (slash < 0 || slash > at) return null;
      let path = s.slice(slash, at);
      const q = path.indexOf("?");
      if (q >= 0) path = path.slice(0, q); // the shell's own query (?__sandbox=1)
      if (!APP_PATH.test(path)) return null;
      hash = s.slice(at);
    }
    if (hash !== "#" && !hash.startsWith("#/")) return null;
    const { route, query } = splitHash(hash);
    if (route.indexOf("#", 1) >= 0) return null;
    let segs;
    try { segs = route.slice(1).split("/").filter((p) => p !== "").map(decodeURIComponent); }
    catch { return null; }
    const first = segs.shift() || "";
    if (!["h", "f", "u", "explore", "git", "new", ""].includes(first)) return null;
    if ((first === "h" || first === "f") && segs.length < 2) return null;
    if (first === "u" && segs.length < 1) return null;
    const enc = (p) => encodeURIComponent(p);
    const href = "#/" + [first, ...segs].filter((p) => p !== "").map(enc).join("/") + (query ? "?" + query : "");
    return { kind: first, segs, query, href };
  }

  const NODE_PATH = /^\/v[12]\/contract\/web\/([1-9A-HJ-NP-Za-km-z]{32,44})(?:\/([^?#]*))?$/;

  /**
   * A link to something a Freenet node serves (HV-75; HV-76 shortens them):
   * http(s)://<any host and port>/v1/contract/web/<key>/<path>, or just the
   * path from "/v1/…". { key, path (after the key, without its "/"), query,
   * fragment (without "?" and "#"), local (the same address on this page's
   * own node) }, or null. The writer's host and port don't matter: every
   * reader opens it on their own node.
   */
  function nodeLink(url) {
    const s = String(url || "");
    if (s.length > LINK_MAX) return null;
    let rest = s;
    if (!s.startsWith("/v")) {
      const scheme = s.indexOf("://");
      if (scheme < 0 || !/^https?$/i.test(s.slice(0, scheme))) return null;
      const slash = s.indexOf("/", scheme + 3);
      if (slash < 0) return null;
      rest = s.slice(slash);
    }
    const hashAt = rest.indexOf("#");
    const fragment = hashAt < 0 ? "" : rest.slice(hashAt + 1);
    const beforeHash = hashAt < 0 ? rest : rest.slice(0, hashAt);
    const q = beforeHash.indexOf("?");
    const query = q < 0 ? "" : beforeHash.slice(q + 1);
    const m = NODE_PATH.exec(q < 0 ? beforeHash : beforeHash.slice(0, q));
    if (!m) return null;
    const path = m[2] || "";
    const local = `/v1/contract/web/${m[1]}/${path}${query ? "?" + query : ""}${hashAt < 0 ? "" : "#" + fragment}`;
    return { key: m[1], path, query, fragment, local };
  }

  /**
   * A picture shared with Pixie, Freenet's image app (its Raw link:
   * <node>/v1/contract/web/<key>/image.<ext>, from any node): its address on
   * this page's own node, or null. An encrypted one ("#k=…") only Pixie can
   * open: null.
   */
  function pixieImage(url) {
    const n = nodeLink(url);
    if (!n || !/^image\.[a-z0-9]{2,5}$/i.test(n.path) || /(?:^|&)k=/.test(n.fragment)) return null;
    return `/v1/contract/web/${n.key}/${n.path.toLowerCase()}`;
  }

  /**
   * A Freenet link that isn't a Hive view, shown short (HV-76): { href (the
   * same address on this page's own node: the writer's host and port don't
   * matter), label, node: true }, or null for any other link. Labels:
   *   "River invite"   an invite to a River room (#river_invite=…), whatever
   *                    River's site key is
   *   "Pixie picture"  a picture's Raw link (…/<key>/image.<ext>)
   *   a known site's name (`sites`: key -> name, e.g. Pixie, Hive itself)
   *   "Freenet site · Ex88TL…" anything else: its key's first 6 characters
   */
  function nodeShort(url, sites = null) {
    const n = nodeLink(url);
    if (!n) return null;
    let label;
    if (/(?:^|&)river_invite=/.test(n.fragment)) label = "River invite";
    else if (/^image\.[a-z0-9]{2,5}$/i.test(n.path)) label = "Pixie picture";
    else if (sites && Object.prototype.hasOwnProperty.call(sites, n.key)) label = sites[n.key];
    else label = `Freenet site · ${n.key.slice(0, 6)}…`;
    return { href: n.local, label, node: true };
  }

  /** A path shown short: up to three parts whole, else "…/" and the last two. */
  const shortPath = (parts) => (parts.length <= 3 ? parts.join("/") : "…/" + parts.slice(-2).join("/"));
  /** A ref after "@": a commit id's first 7, a branch or tag name as it is. */
  const shortRef = (ref) => (COMMIT.test(ref) ? ref.slice(0, 7) : ref);

  /**
   * A Hive link's short label and in-page href, or null for any other link.
   *   here: { kind ("h" | "f"), owner, name, defaultBranch } of the repository
   *         being viewed, or null; links into it leave out owner/name.
   *   ownerLabel(owner): how to show a key (a profile name, or its first
   *         characters); defaults to the key's first 6 and "…".
   * Labels: owner/name; name/path, name/path#L7-L9, name/path@98b5639#L7 (a
   * commit or another branch after "@"); name@98b5639 (a commit);
   * name#f882559 (an issue or a pull request); name/issues, name/pulls…
   */
  function shortLink(url, here = null, ownerLabel = null) {
    const p = parseLink(url);
    if (!p) return null;
    const who = (k) => (ownerLabel ? ownerLabel(k) : k.length > 8 ? k.slice(0, 6) + "…" : k);
    const { kind, segs, query } = p;
    if (kind === "") return { href: p.href, label: "Hive" };
    if (kind === "explore") return { href: p.href, label: segs[0] ? `Explore · ${who(segs[0])}` : "Explore" };
    if (kind === "git") return { href: p.href, label: "Hive's git helper" };
    if (kind === "new") return { href: p.href, label: "New repository" };
    if (kind === "u") return { href: p.href, label: "@" + who(segs[0]) };
    const [owner, name, tab = "", ...rest] = segs;
    const same = !!here && here.kind === kind && here.owner === owner && here.name === name;
    const repo = same ? "" : kind === "f" ? name : `${who(owner)}/${name}`;
    const join = (tail) => (repo && tail ? `${repo}/${tail}` : repo || tail);
    const { lines } = parseQuery(query);
    const L = lines ? "#" + (lines.a === lines.b ? `L${lines.a}` : `L${lines.a}-L${lines.b}`) : "";
    let label;
    switch (tab) {
      case "": case "code": label = repo || name; break;
      case "tree": case "blob": {
        const [ref = "", ...path] = rest;
        const at = !ref || (same && ref === here.defaultBranch) ? "" : "@" + shortRef(ref);
        label = path.length ? join(shortPath(path)) + at + L : (repo || name) + at;
        break;
      }
      case "commit": label = (repo || "") + "@" + shortRef(rest[0] || ""); break;
      case "commits": label = join("commits") + (rest[0] && !(same && rest[0] === here.defaultBranch) ? "@" + shortRef(rest[0]) : ""); break;
      case "buzz": case "pollen":
        if (rest[0] === "new") label = join(tab === "buzz" ? "new issue" : "new pull request");
        else if (rest[0]) label = (repo || "") + "#" + rest[0].slice(0, 7) + (tab === "pollen" && (rest[1] === "files" || rest[1] === "commits") ? "/" + rest[1] : "");
        else label = join(tab === "buzz" ? "issues" : "pulls");
        break;
      case "tags": case "push": case "settings": label = join(tab); break;
      default: label = join([tab, ...rest].join("/"));
    }
    return { href: p.href, label };
  }

  return { MAX, splitHash, parseLines, parseQuery, query, label, spoken, parseTyped, routeOf, parseLink, shortLink, nodeLink, pixieImage, nodeShort };
})();
