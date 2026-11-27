// Markdown for Hive (HV-41): the renderer for READMEs, .md files and posts,
// and the editor for issues, pull requests and comments (a real <textarea>
// with Write / Preview tabs and a toolbar). Preview uses the same
// markdown() as the posted post. Defines one global, HiveMarkdown.
//
// The renderer escapes everything first: no raw HTML, links only to
// http(s): and in-page # addresses, pictures only from the repository or
// the viewer's own node (HV-75). Single newlines join into one paragraph
// (as in CommonMark); a blank line starts a new one.
"use strict";

const HiveMarkdown = (() => {
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  /**
   * HV-151: every attribute value the renderer writes, and text that comes
   * from outside the markdown (linkers' labels). inline() holds the HTML it
   * builds as \0N\0 and puts it back at the end, so a placeholder left in an
   * attribute would become a tag there and its quotes would end the
   * attribute. This drops them (and any NUL): attributes never hold one.
   */
  const escA = (s) => esc(String(s ?? "").replace(/\0\d*\0?/g, "").replace(/\0/g, ""));

  // ---- code highlighting --------------------------------------------------------------

  const KEYWORDS = "const|var|let|pub|fn|return|try|if|else|while|for|switch|struct|enum|union|comptime|function|async|await|import|export|true|false|null|undefined|catch|orelse|new|test|def|class|from|use|impl|mut|func|package|type";
  const TOKENS = new RegExp(`((?:^|\\s)(?:\\/\\/|#(?!include|\\[)).*$)|("(?:[^"\\\\]|\\\\.)*"|'(?:[^'\\\\]|\\\\.)*')|\\b(${KEYWORDS})\\b|\\b(\\d+(?:\\.\\d+)?)\\b`, "g");

  function highlight(line) {
    if (line.length > 2000) return esc(line);
    let out = "", last = 0;
    for (const m of line.matchAll(TOKENS)) {
      out += esc(line.slice(last, m.index));
      const cls = m[1] ? "c" : m[2] ? "s" : m[3] ? "k" : "n";
      out += `<span class="tok-${cls}">${esc(m[0])}</span>`;
      last = m.index + m[0].length;
    }
    return out + esc(line.slice(last));
  }

  // ---- inline: code, links, emphasis ------------------------------------------------

  const SAFE_URL = /^(https?:\/\/|#)/i;
  const BARE_URL = /\bhttps?:\/\/[^\s<>"'`\0]+/gi;
  const W = "A-Za-z0-9_"; // a word character, for _ emphasis (snake_case stays as it is)

  /** Bold, italic and strike on escaped text (placeholders \0N\0 pass through). */
  function emphasis(s) {
    return s
      .replace(/\*\*(?!\s)([^*]*?[^\s*])\*\*/g, "<strong>$1</strong>")
      .replace(new RegExp(`(^|[^${W}])__(?!\\s)([^_]*?[^\\s_])__(?![${W}])`, "g"), "$1<strong>$2</strong>")
      .replace(/\*(?!\s)([^*]*?[^\s*])\*/g, "<em>$1</em>")
      .replace(new RegExp(`(^|[^${W}])_(?!\\s)([^_]*?[^\\s_])_(?![${W}])`, "g"), "$1<em>$2</em>")
      .replace(/~~(?!\s)([^~]*?[^\s~])~~/g, "<del>$1</del>");
  }

  /**
   * A bare URL without the punctuation that ends a sentence, or a ")" it
   * doesn't open. One pass from the end, the parentheses counted once
   * (HV-47: linear in the URL's length).
   */
  function trimUrl(url) {
    let opens = 0, closes = 0, end = url.length;
    for (let i = 0; i < end; i++) {
      if (url[i] === "(") opens++;
      else if (url[i] === ")") closes++;
    }
    while (end > 0) {
      const c = url[end - 1];
      if (".,;:!?'*_~".includes(c)) end--;
      else if (c === ")" && opens < closes) { end--; closes--; }
      else break;
    }
    return url.slice(0, end);
  }

  const URL_END = /[)\s]/g;

  /**
   * Every [label](url) in s, left to right, replaced by fn(label, url): the
   * same matches as /\[([^\]]+)\]\(([^)\s]+)\)/g, in linear time (HV-47).
   * The regex rescans to the next "]" (or the end) from every "[", and to the
   * next ")" or space from every "](": here each of those is found once and
   * kept while the scan is still before it.
   */
  function links(s, fn, bang = false) {
    let out = "", last = 0, close = -1, end = -1;
    for (let i = s.indexOf("["); i >= 0; i = s.indexOf("[", i + 1)) {
      if (bang && s[i - 1] !== "!") continue; // images: ![alt](src) only
      if (close <= i) { close = s.indexOf("]", i + 1); if (close < 0) break; }
      if ((close === i + 1 && !bang) || s[close + 1] !== "(") continue; // a picture's alt text may be empty
      const u = close + 2;
      if (end < u) {
        URL_END.lastIndex = u;
        const m = URL_END.exec(s);
        end = m ? m.index : s.length;
      }
      if (end === u || s[end] !== ")") continue;
      out += s.slice(last, bang ? i - 1 : i) + fn(s.slice(i + 1, close), s.slice(u, end));
      last = end + 1;
      i = end;
    }
    return out + s.slice(last);
  }

  /**
   * The page's view of a link (set by app.js): { href, label } for a link to a
   * Hive view (HiveLines.shortLink: a short label, opened on the viewer's own
   * node), or null for any other. Without one, links show as written.
   */
  let linker = null;
  const setLinker = (fn) => { linker = fn; };
  /**
   * A shortened Hive or Freenet link; its whole address in the tooltip. A
   * Freenet site (`node`, HV-76) opens in a new tab on the viewer's node, as
   * the page's other links to Freenet apps do.
   */
  const hiveA = (hive, url, inner) => `<a${inner === null ? ' class="hive-link"' : ""} href="${escA(hive.href)}" title="${escA(url)}"${hive.node ? ' target="_blank" rel="noopener"' : ""}>${inner === null ? escA(hive.label) : inner}</a>`;

  /**
   * Plain text with links (HV-76: bios): its bare http(s) addresses become
   * links, Hive and Freenet ones shortened (the linker), others as written;
   * everything else stays escaped text, never markup. Linear: one BARE_URL
   * pass (HV-47).
   */
  function linkify(text) {
    const s = String(text ?? "").replace(/\0/g, "");
    let out = "", last = 0;
    for (const m of s.matchAll(BARE_URL)) {
      const url = trimUrl(m[0]);
      const link = linker && linker(url);
      out += esc(s.slice(last, m.index)) + (link ? hiveA(link, url, null) : `<a href="${escA(url)}" rel="noreferrer">${esc(url)}</a>`);
      last = m.index + url.length;
    }
    return out + esc(s.slice(last));
  }

  // ---- references to threads (HV-99) --------------------------------------------------
  //
  // "#<id start>" names an issue or a pull request of the repository being
  // viewed, "owner/name#<id start>" one of another repository: a thread's id
  // is its opening post's (64 hex), shown as its first 7 (`#f882559`), so a
  // reference takes 7 to 64 lowercase hex digits. Not after a word character,
  // "/", ".", "-", "&" or "#" (C#, foo#bar, a path, an entity), not before
  // one (#12abc…), and never in code, a URL or a link (inline holds those
  // first). The page decides what a reference is (`refLinker`, set by
  // app.js): { href, label, title } or null (the text stays as written: an
  // id no thread here has, a colour, an owner that isn't a key).

  const REF = /(^|[^A-Za-z0-9_/#&.-])(?:([A-Za-z0-9]{1,64})\/([a-z0-9][a-z0-9._-]{0,63}))?#([0-9a-f]{7,64})(?![A-Za-z0-9_])/g;
  let refLinker = null;
  /** HV-175: a quoted line, as `render` sees one (a blockquote's ">"). */
  const QUOTED = /^\s{0,3}>/;
  const setRefLinker = (fn) => { refLinker = fn; };
  // HV-101: "#123" in a post `git hive import` brought: the forge's issue or
  // pull request number, linked by the page (`numbers` in markdown's options)
  // to the thread imported from it, or to the forge. Only in those posts.
  const NUM_REF = /(^|[^A-Za-z0-9_/#&.-])#(\d{1,9})(?![A-Za-z0-9_])/g;
  let numberLinker = null;

  /**
   * What a text refers to, for backlinks: [{ owner, name, id }] for each
   * reference (owner and name null for "#<id start>") and [{ url }] for each
   * link and bare address, outside code blocks and code spans. Line by line,
   * one pass each (HV-47). HV-175: `quotes: false` leaves out quoted lines
   * (">", as `render` draws a blockquote: a quote-reply's words are someone
   * else's), for the links a post writes.
   */
  function refs(md, { quotes = true } = {}) {
    const out = [];
    let fence = false;
    const text = [];
    for (const line of String(md ?? "").replace(/\0/g, "").split(/\r\n?|\n/)) {
      if (!quotes && QUOTED.test(line)) continue;
      if (/^\s{0,3}```/.test(line)) { fence = !fence; continue; }
      if (!fence) text.push(line);
    }
    let s = text.join("\n").replace(/`[^`]+`/g, " ");
    s = links(s, () => " ", true);
    s = links(s, (_, url) => { out.push({ url }); return " "; });
    s = s.replace(BARE_URL, (m) => { out.push({ url: trimUrl(m) }); return " "; });
    for (const m of s.matchAll(REF)) out.push({ owner: m[2] || null, name: m[3] || null, id: m[4] });
    return out;
  }

  // ---- images (HV-75) -----------------------------------------------------------------
  //
  // ![alt](src) shows a picture from one of two places, never from the web:
  //   - the repository being viewed: a relative path, read from the commit
  //     the README or .md file is in (`ctx`, given by app.js), shown from a
  //     blob: URL. SVG only ever in <img>, where its scripts don't run.
  //   - Pixie, Freenet's image app: its Raw link from any node, loaded from
  //     the viewer's own node (`imager`, set by app.js).
  // An https:// picture would tell its server the address of everyone who
  // opens the page: it shows as a link. Elsewhere (a post has no repository)
  // a relative path stays as the text it is.

  const IMAGE_TYPES = { png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", avif: "image/avif", svg: "image/svg+xml" };
  const IMAGE_MAX = 5 * 1024 * 1024; // one picture
  const PAGE_IMAGE_BYTES = 20 * 1024 * 1024; // all of one file's pictures: a push's own limit
  const PAGE_IMAGES = 64;

  /** An image's type from its file name's extension, or null. */
  function imageType(path) {
    const m = /\.([A-Za-z0-9]{2,5})$/.exec(path);
    return (m && IMAGE_TYPES[m[1].toLowerCase()]) || null;
  }

  /**
   * A relative image path against the folder of the file that names it ("" is
   * the root): "./a.png", "../b/c.svg", "/d.png" (from the root). Its "?" and
   * "#" parts go ("logo.png?raw=true", as some READMEs write), %XX are
   * decoded. Null for anything that leaves the repository or isn't a path.
   */
  function resolvePath(dir, src) {
    let s = String(src);
    const cut = s.search(/[?#]/);
    if (cut >= 0) s = s.slice(0, cut);
    try { s = decodeURIComponent(s); } catch { return null; }
    if (!s || s.includes("\0") || s.includes("\\")) return null;
    const parts = s.startsWith("/") ? [] : String(dir || "").split("/").filter(Boolean);
    for (const p of s.split("/")) {
      if (p === "" || p === ".") continue;
      if (p === "..") { if (!parts.length) return null; parts.pop(); } else parts.push(p);
    }
    return parts.length ? parts.join("/") : null;
  }

  /** A picture's width and height from its first bytes (PNG, GIF, JPEG, WebP), or null. */
  function imageSize(b) {
    const ok = (w, h) => (w > 0 && h > 0 && w <= 65535 && h <= 65535 ? { width: w, height: h } : null);
    const be16 = (i) => (b[i] << 8) | b[i + 1], le16 = (i) => b[i] | (b[i + 1] << 8);
    if (!b || b.length < 24) return null;
    if (b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return ok(be16(16) * 65536 + be16(18), be16(20) * 65536 + be16(22));
    if (b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46) return ok(le16(6), le16(8));
    if (b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) {
      const kind = String.fromCharCode(b[12], b[13], b[14], b[15]);
      if (kind === "VP8L" && b.length >= 25 && b[20] === 0x2f) { const v = b[21] | (b[22] << 8) | (b[23] << 16) | (b[24] << 24); return ok((v & 0x3fff) + 1, ((v >>> 14) & 0x3fff) + 1); }
      if (b.length < 30) return null;
      if (kind === "VP8 ") return ok(le16(26) & 0x3fff, le16(28) & 0x3fff);
      if (kind === "VP8X") return ok((b[24] | (b[25] << 8) | (b[26] << 16)) + 1, (b[27] | (b[28] << 8) | (b[29] << 16)) + 1);
      return null;
    }
    if (b[0] === 0xff && b[1] === 0xd8) {
      // markers up to the frame header: each one's length says where the next is
      for (let i = 2; i + 9 < b.length && i < 1 << 20;) {
        if (b[i] !== 0xff) return null;
        const marker = b[i + 1];
        if (marker === 0xff) { i++; continue; }
        if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) return ok(be16(i + 7), be16(i + 5));
        i += 2 + be16(i + 2);
      }
    }
    return null;
  }

  /**
   * Pixie and other node addresses (set by app.js): url -> { src } for a
   * picture the viewer's own node serves, { node: true } for another link to
   * something a node serves, or null.
   */
  let imager = null;
  const setImager = (fn) => { imager = fn; };

  const MiB = (n) => `${(n / 1048576).toFixed(1)} MiB`;
  /** A picture that won't show: its alt text (or file name) in a small box; why in the tooltip. */
  const imageAlt = (alt, name, why) => `<span class="md-img-alt" title="${escA(why)}">${esc(alt || name)}</span>`;
  /** An <img>: `size` its width and height (either may be missing), `more` an HTML tag's class and title (HV-150). */
  const imgTag = (src, alt, size, more = {}) => `<img class="md-img${more.cls ? " " + more.cls : ""}" src="${escA(src)}" alt="${escA(alt)}" loading="lazy" decoding="async"${size && size.width ? ` width="${size.width}"` : ""}${size && size.height ? ` height="${size.height}"` : ""}${more.title ? ` title="${escA(more.title)}"` : ""}>`;
  const baseName = (s) => { const p = String(s).replace(/[?#].*$/, "").split("/").filter(Boolean); return p.length ? p[p.length - 1] : String(s); };
  /**
   * HV-150: a picture on the web (a badge, mostly) as a small badge-shaped
   * chip with its alt text, never loaded: inside a link (`linked`) a span,
   * so the click goes where the badge pointed; alone a link to the picture.
   * Its address in the tooltip.
   */
  const badge = (alt, src, linked) => linked
    ? `<span class="md-badge" title="${escA(src)}">${esc(alt || baseName(src))}</span>`
    : `<a class="md-badge" href="${escA(src)}" rel="noreferrer" title="${escA(src)}">${esc(alt || baseName(src))}</a>`;

  /**
   * One ![alt](src) as HTML (`whole`: the text as written, for where it can't
   * be a picture; null for an HTML <img>, which then shows its alt text).
   * `more` (HV-150): { linked, width, height, cls, title } from an <img> tag;
   * a markdown picture inside a link says `linked` later (inline's chips).
   */
  function image(alt, src, whole, ctx, more = {}) {
    alt = alt.trim();
    const node = imager && (/^https?:\/\//i.test(src) || src.startsWith("/v")) ? imager(src) : null;
    const given = more.width || more.height ? { width: more.width, height: more.height } : null;
    if (node && node.src) return imgTag(node.src, alt, given, more);
    if (/^https?:\/\//i.test(src)) {
      if (node) return `<a class="md-img-link" href="${escA(src)}" rel="noreferrer" title="${escA(src)}">${esc(alt || baseName(src))} <span class="muted">(image)</span></a>`;
      return badge(alt, src, more.linked);
    }
    // other schemes (data:, javascript:, //host): never a picture
    if (!ctx || /^[a-z][a-z0-9+.-]*:/i.test(src) || src.startsWith("//")) return whole === null ? (src ? imageAlt(alt, baseName(src), ctx ? `${src} isn't a picture Hive shows` : "A post shows pictures from Pixie only") : "") : esc(whole);
    const path = resolvePath(ctx.dir, src);
    if (!path) return imageAlt(alt, baseName(src), `${src} is outside this repository`);
    const type = imageType(path);
    if (!type) return imageAlt(alt, baseName(path), `${path} isn't a picture Hive shows (PNG, JPEG, GIF, WebP, AVIF or SVG)`);
    const used = ctx.used;
    if (used.count >= PAGE_IMAGES) return imageAlt(alt, baseName(path), `Hive shows up to ${PAGE_IMAGES} pictures in one file`);
    const file = ctx.read(path);
    if (!file || !file.data) return imageAlt(alt, baseName(path), `${path} isn't in this version of the repository`);
    if (file.data.length > IMAGE_MAX) return imageAlt(alt, baseName(path), `${path} is ${MiB(file.data.length)}; Hive shows pictures up to ${MiB(IMAGE_MAX)}`);
    if (used.bytes + file.data.length > PAGE_IMAGE_BYTES) return imageAlt(alt, baseName(path), `The pictures above are as much as one file shows (${MiB(PAGE_IMAGE_BYTES)})`);
    const url = ctx.url(file, type);
    if (!url) return imageAlt(alt, baseName(path), "This browser can't show pictures from the repository");
    used.count++;
    used.bytes += file.data.length;
    return imgTag(url, alt, given || (type === "image/svg+xml" ? null : imageSize(file.data)), more);
  }

  // ---- HTML in markdown (HV-150) ------------------------------------------------------
  //
  // GitHub's set of tags and attributes and nothing else: a README's
  // <div align="center">, badges as <a><img></a>, <details>, <kbd>, <br>.
  // The HTML is read by a small tokenizer here (the page's tests run in
  // JavaScriptCore, which has no DOMParser, and both must read it the same)
  // and never passed on: every tag in the output is built here from the
  // allowlist, every attribute value and every text escaped, so the browser
  // reads exactly what was built, whatever the input's tricks. Comments,
  // <!…> and <?…> go; script, style, iframe, svg, math and the like go with
  // what's inside them; other tags vanish and leave their text. Links follow
  // markdown's rules (http(s), in-page and Hive links), pictures HV-75's
  // (the repository or Pixie, never the web: a web picture is a chip). An
  // unmatched closing tag goes; tags left open close at the end. Linear:
  // each "<" is read once, a tag is at most TAG_MAX characters, the open
  // tags at most HTML_DEPTH deep.

  const HTML_TAGS = new Set("div p span a img picture br hr h1 h2 h3 h4 h5 h6 b strong i em s del sub sup kbd code pre blockquote ul ol li table caption thead tbody tfoot tr th td details summary".split(" "));
  const HTML_VOID = new Set("area base br col embed hr img input link meta param source track wbr".split(" "));
  /** Gone with everything inside them, as on GitHub. */
  const HTML_DROP = new Set("script style iframe frame frameset object applet template svg math noscript noembed noframes textarea title xmp select head".split(" "));
  const TAG_MAX = 1024, HTML_DEPTH = 64;
  const ENTITY = /&(?:#\d{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});/g;
  const NAMED = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", copy: "©", reg: "®", trade: "™", hellip: "…", mdash: "—", ndash: "–", middot: "·", bull: "•", laquo: "«", raquo: "»" };

  /**
   * An attribute's value as the browser reads it, for the checks: numeric
   * entities and the common named ones. One the browser knows and this
   * doesn't stays as written and is escaped on the way out, so it shows as
   * text and can never turn into anything.
   */
  const decode = (v) => v.replace(/&(?:#(\d{1,7})|#[xX]([0-9A-Fa-f]{1,6})|([A-Za-z][A-Za-z0-9]{1,31}));?/g, (m, d, h, n) => {
    if (n) return Object.prototype.hasOwnProperty.call(NAMED, n) ? NAMED[n] : m;
    const cp = d ? parseInt(d, 10) : parseInt(h, 16);
    return cp > 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff) ? String.fromCodePoint(cp) : "�";
  });
  /** Text from HTML: escaped, its entities kept. */
  const escText = (s) => {
    let out = "", last = 0;
    for (const m of s.matchAll(ENTITY)) { out += esc(s.slice(last, m.index)) + m[0]; last = m.index + m[0].length; }
    return out + esc(s.slice(last));
  };

  const isSpace = (c) => c === 32 || c === 9 || c === 10 || c === 12 || c === 13;
  const isName = (c) => (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 45;
  const isLetter = (c) => (c >= 97 && c <= 122) || (c >= 65 && c <= 90);

  /**
   * The tag at s[i] === "<": { skip } for a comment, <!…> or <?…>, { open,
   * attrs, self } or { close }, each with `end`; null when it isn't one (then
   * the "<" is text). Names as CommonMark's ([A-Za-z][A-Za-z0-9-]*), followed
   * by a space, "/" or ">"; values quoted or not. `seen` (HV-151, one per
   * string) remembers where the next "-->" and ">" are, so many "<!--" with
   * no end read the rest of s once, not once each.
   */
  function tagAt(s, i, seen = {}) {
    const next = (key, what, from) => {
      if (seen[key] === undefined || (seen[key] >= 0 && seen[key] < from)) seen[key] = s.indexOf(what, from);
      return seen[key];
    };
    const c = s.charCodeAt(i + 1);
    if (c === 33) { // !
      if (s.startsWith("<!--", i)) {
        if (s.startsWith("<!-->", i)) return { skip: true, end: i + 5 };
        if (s.startsWith("<!--->", i)) return { skip: true, end: i + 6 };
        const e = next("comment", "-->", i + 4);
        return e < 0 ? null : { skip: true, end: e + 3 }; // unclosed: text (a block's runs to the end: render)
      }
      const e = next("gt", ">", i + 2);
      return e < 0 ? null : { skip: true, end: e + 1 };
    }
    if (c === 63) { const e = next("gt", ">", i + 2); return e < 0 ? null : { skip: true, end: e + 1 }; } // ?
    // HV-151: a tag ends at a ">"; none within TAG_MAX, none to read
    const gt = next("gt", ">", i + 1);
    if (gt < 0 || gt >= i + TAG_MAX) return null;
    const close = c === 47; // /
    const j = i + (close ? 2 : 1);
    if (!isLetter(s.charCodeAt(j))) return null;
    const limit = Math.min(s.length, i + TAG_MAX);
    let p = j;
    while (p < limit && isName(s.charCodeAt(p))) p++;
    if (p >= limit) return null;
    const name = s.slice(j, p).toLowerCase(), after = s.charCodeAt(p);
    if (!isSpace(after) && after !== 47 && after !== 62) return null;
    if (close) {
      while (p < limit && s.charCodeAt(p) !== 62) p++;
      return p < limit ? { close: name, end: p + 1 } : null;
    }
    const attrs = new Map();
    for (;;) {
      while (p < limit && isSpace(s.charCodeAt(p))) p++;
      if (p >= limit) return null;
      const ch = s.charCodeAt(p);
      if (ch === 62) return { open: name, attrs, self: false, end: p + 1 };
      if (ch === 47) { if (s.charCodeAt(p + 1) === 62) return { open: name, attrs, self: true, end: p + 2 }; p++; continue; }
      let q = p + 1; // a name's first character may be "="
      for (; q < limit; q++) { const k = s.charCodeAt(q); if (isSpace(k) || k === 47 || k === 62 || k === 61) break; }
      const an = s.slice(p, q).toLowerCase();
      p = q;
      while (p < limit && isSpace(s.charCodeAt(p))) p++;
      let value = "";
      if (s.charCodeAt(p) === 61) { // =
        p++;
        while (p < limit && isSpace(s.charCodeAt(p))) p++;
        const quote = s.charCodeAt(p);
        if (quote === 34 || quote === 39) {
          let e = p + 1;
          while (e < limit && s.charCodeAt(e) !== quote) e++;
          if (e >= limit) return null;
          value = s.slice(p + 1, e);
          p = e + 1;
        } else {
          let e = p;
          while (e < limit && !isSpace(s.charCodeAt(e)) && s.charCodeAt(e) !== 62) e++;
          value = s.slice(p, e);
          p = e;
        }
      }
      // a code span inline() held (\0N\0) belongs to no attribute: it goes
      if (!attrs.has(an)) attrs.set(an, decode(value.replace(/\0\d*\0?/g, "")));
    }
  }

  /** s as tokens: { text } runs and tags (tagAt's); comments and the HTML_DROP elements (with their insides) left out. */
  function htmlTokens(s) {
    const out = [], lastGt = s.lastIndexOf(">"), seen = {};
    let lower = null, text = "", i = 0;
    while (i < s.length) {
      const lt = s.indexOf("<", i);
      if (lt < 0 || lt > lastGt) { text += s.slice(i); break; }
      text += s.slice(i, lt);
      const t = tagAt(s, lt, seen);
      if (!t) { text += "<"; i = lt + 1; continue; }
      if (text) { out.push({ text }); text = ""; }
      i = t.end;
      if (t.skip) continue;
      if (t.open && HTML_DROP.has(t.open)) {
        if (!t.self) {
          if (lower === null) lower = s.toLowerCase();
          const e = lower.indexOf("</" + t.open, i);
          const gt = e < 0 ? -1 : s.indexOf(">", e);
          i = gt < 0 ? s.length : gt + 1;
        }
        continue;
      }
      if (t.close && HTML_DROP.has(t.close)) continue;
      out.push(t);
    }
    if (text) out.push({ text });
    return out;
  }

  const capH = (name) => (/^h[4-6]$/.test(name) ? "h3" : name); // headings capped at h3, as markdown's
  const ALIGNED = /^(div|p|h[1-6])$/;
  /** The class an align="…" gives: centre or right on blocks, a float on a picture, cells' own. */
  function alignClass(name, value) {
    const a = String(value || "").trim().toLowerCase();
    if (ALIGNED.test(name)) return a === "center" || a === "right" ? `md-${a}` : "";
    if (name === "td" || name === "th") return a === "center" ? "md-c" : a === "right" ? "md-r" : "";
    if (name === "img") return a === "left" || a === "right" ? `md-float-${a}` : "";
    return "";
  }
  const dimension = (v) => { const t = String(v || "").trim(); return /^\d{1,4}%?$/.test(t) && t !== "0" ? t : null; };
  const inLink = (st) => st.stack.some((e) => e.name === "a" && e.tag);

  /** An open tag as this page writes it ("" when it goes), pushed on the open tags for its close. */
  function openTag(t, st, ctx) {
    const name = t.open, a = t.attrs;
    const title = a.has("title") ? a.get("title").slice(0, 500) : "";
    const titled = title ? ` title="${escA(title)}"` : "";
    if (name === "img") {
      const src = (a.get("src") || "").trim();
      if (!src) return a.get("alt") ? esc(a.get("alt")) : "";
      return image(a.get("alt") || "", src, null, ctx, { linked: inLink(st), width: dimension(a.get("width")), height: dimension(a.get("height")), cls: alignClass("img", a.get("align")), title });
    }
    if (!HTML_TAGS.has(name)) return "";
    if (name === "br" || name === "hr") return `<${name}>`;
    if (st.stack.length >= HTML_DEPTH) return "";
    let tag = capH(name), html;
    if (name === "a") {
      const href = (a.get("href") || "").trim();
      const hive = href && linker && linker(href);
      if (inLink(st) || !href) tag = ""; // a link in a link, or no link: its text only
      else if (hive) html = hiveA(hive, href, "").slice(0, -4);
      else if (SAFE_URL.test(href)) html = `<a href="${escA(href)}" rel="noreferrer"${titled}>`;
      else tag = "";
    } else if (name === "details") html = `<details${a.has("open") ? " open" : ""}${titled}>`;
    else {
      const cls = alignClass(name, a.get("align"));
      html = `<${tag}${cls ? ` class="${cls}"` : ""}${titled}>`;
    }
    st.stack.push({ name, tag });
    return tag ? html : "";
  }

  /** A closing tag: closes its open tag and any opened inside it; "" for one that's not open. */
  function closeTag(name, st) {
    const s = st.stack;
    let k = s.length - 1;
    while (k >= 0 && s[k].name !== name) k--;
    if (k < 0) return "";
    let out = "";
    while (s.length > k) { const e = s.pop(); if (e.tag) out += `</${e.tag}>`; }
    return out;
  }
  const closeAll = (st) => { let out = ""; while (st.stack.length) { const e = st.stack.pop(); if (e.tag) out += `</${e.tag}>`; } return out; };
  const htmlState = () => ({ stack: [] });

  /** An HTML block (a README's <div align="center">…): rebuilt from the allowlist, its text escaped. */
  function htmlBlock(src, st, ctx) {
    let out = "";
    for (const t of htmlTokens(src.replace(/\0/g, ""))) out += t.text !== undefined ? escText(t.text) : t.open ? openTag(t, st, ctx) : closeTag(t.close, st);
    return out;
  }

  /** Inline HTML in a paragraph, a heading or a cell: each tag held, the text left for markdown. */
  function inlineHtml(s, hold, ctx) {
    const st = htmlState();
    let out = "";
    for (const t of htmlTokens(s)) {
      if (t.text !== undefined) { out += t.text; continue; }
      const html = t.open ? openTag(t, st, ctx) : closeTag(t.close, st);
      if (html) out += hold(html);
    }
    const rest = closeAll(st);
    return rest ? out + hold(rest) : out;
  }

  // CommonMark's HTML blocks: 1 <script>/<pre>/<style>/<textarea> to its
  // closing tag, 2 a comment to "-->", 6 a block-level tag and 7 any one
  // whole tag alone on its line (7 can't break a paragraph) to a blank line.
  const HTML_BLOCK = new Set("address article aside base basefont blockquote body caption center col colgroup dd details dialog dir div dl dt fieldset figcaption figure footer form frame frameset h1 h2 h3 h4 h5 h6 head header hr html iframe legend li link main menu menuitem nav noframes ol optgroup option p param search section summary table tbody td tfoot th thead title tr track ul".split(" "));
  const HTML_RAW_END = /<\/(script|pre|style|textarea)>/i;
  /** The kind of HTML block a line starts (1, 2, 6 or 7), or 0. */
  function htmlStart(line, inPara) {
    if (!/^ {0,3}</.test(line)) return 0;
    const t = line.trimStart();
    if (t.startsWith("<!--")) return 2;
    const m = /^<(\/?)([A-Za-z][A-Za-z0-9-]*)(?=[\s/>]|$)/.exec(t);
    if (!m) return 0;
    const name = m[2].toLowerCase();
    if (!m[1] && /^(script|pre|style|textarea)$/.test(name)) return 1;
    if (HTML_BLOCK.has(name)) return 6;
    if (inPara) return 0;
    const tag = tagAt(t, 0);
    return tag && !tag.skip && t.slice(tag.end).trim() === "" ? 7 : 0;
  }

  function inline(text, ctx = null) {
    if (ctx && !ctx.used) ctx = context(ctx);
    const held = [];
    const hold = (html) => `\0${held.push(html) - 1}\0`;
    let s = String(text).replace(/\0/g, "");
    // code spans first: nothing inside them is markdown
    s = s.replace(/`([^`]+)`/g, (_, code) => hold(`<code>${esc(code)}</code>`));
    // HV-150: <https://…> is a link without its brackets; then the HTML tags,
    // each one built here from the allowlist and held (their text stays markdown)
    if (s.includes("<")) {
      s = s.replace(/<(https?:\/\/[^\s<>"'`]+)>/gi, (_, url) => hold(`<a href="${escA(url)}" rel="noreferrer">${esc(url)}</a>`));
      s = inlineHtml(s, hold, ctx);
    }
    // pictures before links, so [![badge](a.svg)](https://…) is a linked picture;
    // a web picture's chip (HV-150) is a span once a link is around it
    const chips = new Map();
    // HV-151: an address with a held tag in it (\0N\0) is neither: it stays text,
    // and a picture's alt text is plain (a tag in it would be one in alt="…")
    s = links(s, (alt, src) => {
      if (src.includes("\0")) return `![${alt}](${src})`;
      alt = alt.replace(/\0\d*\0?/g, "");
      const html = image(alt, src, `![${alt}](${src})`, ctx);
      const at = hold(html);
      if (html.startsWith('<a class="md-badge"')) chips.set(held.length - 1, image(alt, src, null, ctx, { linked: true }));
      return at;
    }, true);
    const linkedChips = (label) => { if (chips.size) for (const m of label.matchAll(/\0(\d+)\0/g)) if (chips.has(+m[1])) held[m[1]] = chips.get(+m[1]); };
    // [label](url): only http(s) and in-page links; others keep their label.
    // A Hive link opens here; its label stays unless it's just the address.
    s = links(s, (label, url) => {
      if (url.includes("\0")) return `[${label}](${url})`;
      const hive = linker && linker(url);
      if (hive) { linkedChips(label); return hold(hiveA(hive, url, label.trim() === url ? null : emphasis(esc(label)))); }
      const inner = emphasis(esc(label));
      if (!SAFE_URL.test(url)) return hold(inner);
      linkedChips(label);
      return hold(`<a href="${escA(url)}" rel="noreferrer">${inner}</a>`);
    });
    // bare https:// addresses; a Hive one shortened
    s = s.replace(BARE_URL, (m) => {
      const url = trimUrl(m);
      const hive = linker && linker(url);
      return hold(hive ? hiveA(hive, url, null) : `<a href="${escA(url)}" rel="noreferrer">${esc(url)}</a>`) + m.slice(url.length);
    });
    // #<id start> and owner/name#<id start> (HV-99): a thread, when the page knows it as one
    if (refLinker) {
      s = s.replace(REF, (m, pre, owner, name, id) => {
        const r = refLinker({ owner: owner || null, name: name || null, id });
        return r ? pre + hold(`<a class="hive-link thread-ref" href="${escA(r.href)}"${r.title ? ` title="${escA(r.title)}"` : ""}>${escA(r.label)}</a>`) : m;
      });
    }
    if (numberLinker) {
      s = s.replace(NUM_REF, (m, pre, n) => {
        const r = numberLinker(Number(n));
        if (!r) return m;
        const title = r.title ? ` title="${escA(r.title)}"` : "";
        return pre + hold(r.external && SAFE_URL.test(r.href) ? `<a href="${escA(r.href)}" rel="noreferrer"${title}>${escA(r.label)}</a>` : `<a class="hive-link thread-ref" href="${escA(r.href)}"${title}>${escA(r.label)}</a>`);
      });
    }
    // HV-150: an entity (&copy;, &#169;, &amp;) stays as written, so it shows its character
    if (s.includes("&")) s = s.replace(ENTITY, (m) => hold(m));
    s = emphasis(esc(s));
    for (let i = 0; i < 4 && s.includes("\0"); i++) s = s.replace(/\0(\d+)\0/g, (_, n) => held[n]);
    return s;
  }

  // ---- blocks -------------------------------------------------------------------------

  const ITEM = /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/;
  const RULE = /^ {0,3}([-*_])(?:\s*\1){2,}\s*$/;
  const indentOf = (s) => s.replace(/\t/g, "  ").length;

  function item(text, ctx) {
    const task = /^\[([ xX])\]\s+(.*)$/.exec(text);
    if (!task) return `<li>${inline(text, ctx)}</li>`;
    return `<li class="task"><input type="checkbox" disabled${task[1] === " " ? "" : " checked"} aria-label="${task[1] === " " ? "To do" : "Done"}"> ${inline(task[2], ctx)}</li>`;
  }
  const listOpen = (ordered, start) => (ordered ? `<ol${start !== 1 ? ` start="${start}"` : ""}>` : "<ul>");
  const listClose = (ordered) => (ordered ? "</ol>" : "</ul>");

  /**
   * A list: its items, and under an item the indented items after it (one
   * level; deeper ones join that level). Each list is ordered or not by its
   * first item.
   */
  function renderList(items, ctx) {
    let out = "", i = 0;
    while (i < items.length) {
      const top = items[i], ordered = top.ordered;
      out += listOpen(ordered, top.start);
      while (i < items.length && items[i].ordered === ordered) {
        const it = items[i++];
        let li = item(it.text, ctx);
        if (i < items.length && items[i].nested) {
          let sub = "";
          while (i < items.length && items[i].nested) {
            const o = items[i].ordered;
            sub += listOpen(o, items[i].start);
            while (i < items.length && items[i].nested && items[i].ordered === o) sub += item(items[i++].text, ctx);
            sub += listClose(o);
          }
          li = li.replace(/<\/li>$/, `${sub}</li>`);
        }
        out += li;
      }
      out += listClose(ordered);
    }
    return out;
  }

  // ---- tables (HV-109) -----------------------------------------------------------------
  //
  // GitHub's pipe tables: a header row, a delimiter row (`---`, `:--`, `:-:`,
  // `--:` per column, with at least one "|"), then body rows up to a blank
  // line or another block. Pipes at the ends are optional; `\|` is a pipe in
  // a cell, also inside a code span (an unescaped one splits the cell there,
  // as on GitHub). A row's missing cells are empty, extra ones dropped.

  /** A row's cells: split at unescaped "|", the outer pipes and spaces gone, `\|` made "|". Linear. */
  function cells(line) {
    let s = line.trim();
    if (s.startsWith("|")) s = s.slice(1);
    if (s.endsWith("|") && !s.endsWith("\\|")) s = s.slice(0, -1);
    const out = [];
    let cur = "";
    for (let i = 0; i < s.length; i++) {
      const c = s[i];
      if (c === "\\" && s[i + 1] === "|") { cur += "|"; i++; }
      else if (c === "|") { out.push(cur.trim()); cur = ""; }
      else cur += c;
    }
    out.push(cur.trim());
    return out;
  }

  const DELIM_CELL = /^:?-+:?$/;
  /** A delimiter row's alignments ("", "l", "c", "r" per column), or null if the line isn't one. */
  function delimiter(line) {
    if (!line || !line.includes("|") || /^\s{4}/.test(line)) return null;
    const cs = cells(line);
    if (!cs.every((c) => DELIM_CELL.test(c))) return null;
    return cs.map((c) => (c.startsWith(":") ? (c.endsWith(":") ? "c" : "l") : c.endsWith(":") ? "r" : ""));
  }

  /** A line that starts a block of its own, so a table's body ends before it. */
  const startsBlock = (line) => /^\s{0,3}```/.test(line) || /^#{1,6} /.test(line) || RULE.test(line) || /^\s{0,3}>/.test(line) || ITEM.test(line) || htmlStart(line, true) > 0;

  function renderTable(head, align, rows, ctx) {
    const n = align.length;
    const cell = (tag, text, j) => `<${tag}${align[j] ? ` class="md-${align[j]}"` : ""}>${text ? inline(text, ctx) : ""}</${tag}>`;
    const row = (tag, cs) => `<tr>${align.map((_, j) => cell(tag, cs[j] ?? "", j)).join("")}</tr>`;
    const body = rows.length ? `<tbody>${rows.map((r) => row("td", cells(r).slice(0, n))).join("")}</tbody>` : "";
    return `<div class="md-table"><table><thead>${row("th", head)}</thead>${body}</table></div>`;
  }

  /**
   * Markdown to HTML: headings, paragraphs, lists (bullets, numbers, tasks),
   * quotes, code fences, rules, tables, pictures. `files` (a README or .md file, HV-75):
   * { dir (its folder, "" at the root), read(path) -> { id, data } | null,
   * url({ id, data }, type) -> a blob: URL } lets relative pictures show.
   */
  /** `opts.numbers` (HV-101): n => { href, label, title, external } or null, for "#123" in an imported post. */
  function markdown(md, files = null, opts = null) {
    const was = numberLinker;
    numberLinker = (opts && opts.numbers) || null;
    try {
      return render(md, 0, files ? context(files) : null);
    } finally {
      numberLinker = was;
    }
  }
  /** One file's pictures: where it is, how to read and show them, and how many it has shown. */
  const context = (files) => ({ dir: files.dir || "", read: files.read, url: files.url, used: { count: 0, bytes: 0 } });

  function render(md, depth, ctx) {
    const out = [];
    const lines = String(md ?? "").replace(/\r\n?/g, "\n").split("\n");
    let para = [], list = [], base = 0;
    const flushPara = () => { if (para.length) out.push(`<p>${inline(para.join(" "), ctx)}</p>`); para = []; };
    const flushList = () => { if (list.length) out.push(renderList(list, ctx)); list = []; };
    const flush = () => { flushPara(); flushList(); };
    const st = htmlState(); // HV-150: tags an HTML block left open, closed by a later one or at the end
    // the next non-blank line at or after i; kept while i is still before it,
    // so a run of blank lines is scanned once, not once per line (HV-47)
    let ahead = -1;
    const nextLine = (i) => {
      if (ahead < i) { ahead = i; while (ahead < lines.length && lines[ahead].trim() === "") ahead++; }
      return ahead < lines.length ? lines[ahead] : null;
    };
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      let m;
      if (/^\s{0,3}```/.test(line)) {
        flush();
        const code = [];
        while (++i < lines.length && !/^\s{0,3}```/.test(lines[i])) code.push(lines[i]);
        out.push(`<pre><code>${code.map(highlight).join("\n")}</code></pre>`);
      } else if (!(list.length && /^\s/.test(line)) && (m = htmlStart(line, para.length > 0))) {
        // HV-150: an HTML block, rebuilt from the allowlist; markdown again after it
        flush();
        const block = [line];
        if (m === 6 || m === 7) {
          while (i + 1 < lines.length && lines[i + 1].trim() !== "") block.push(lines[++i]);
        } else {
          const end = m === 1 ? HTML_RAW_END : /-->/;
          let ended = end.test(m === 2 ? line.slice(line.indexOf("<!--") + 4) : line);
          while (!ended && i + 1 < lines.length) { block.push(lines[++i]); ended = end.test(lines[i]); }
          if (!ended && m === 2) continue; // a comment that never ends hides the rest, as on GitHub
        }
        const html = htmlBlock(block.join("\n"), st, ctx);
        if (html.trim()) out.push(html);
      } else if (/^#{1,6} /.test(line)) {
        flush();
        const level = Math.min(3, line.indexOf(" "));
        out.push(`<h${level}>${inline(line.slice(line.indexOf(" ") + 1), ctx)}</h${level}>`);
      } else if (RULE.test(line)) {
        flush();
        out.push("<hr>");
      } else if (/^\s{0,3}>/.test(line) && depth < 8) {
        flush();
        const quoted = [];
        for (; i < lines.length && /^\s{0,3}>/.test(lines[i]); i++) quoted.push(lines[i].replace(/^\s{0,3}> ?/, ""));
        i--;
        out.push(`<blockquote>${render(quoted.join("\n"), depth + 1, ctx)}</blockquote>`);
      } else if ((m = ITEM.exec(line))) {
        flushPara();
        const indent = indentOf(m[1]);
        if (!list.length) base = indent;
        const ordered = /\d/.test(m[2]);
        list.push({ nested: list.length > 0 && indent >= base + 2, ordered, start: ordered ? parseInt(m[2], 10) : 1, text: m[3] });
      } else if (line.trim() === "") {
        flushPara();
        // a blank line between two items keeps one list
        const next = nextLine(i);
        if (!(list.length && next !== null && ITEM.test(next))) flushList();
      } else if (list.length && /^\s/.test(line)) {
        list[list.length - 1].text += " " + line.trim(); // an item's indented next line
      } else if (line.includes("|") && !/^\s{4}/.test(line) && (m = delimiter(lines[i + 1])) && cells(line).length === m.length) {
        // a table (HV-109): it ends a paragraph above it, as on GitHub
        flush();
        const head = cells(line), rows = [];
        for (i += 2; i < lines.length && lines[i].trim() !== "" && !startsBlock(lines[i]); i++) rows.push(lines[i]);
        i--;
        out.push(renderTable(head, m, rows, ctx));
      } else {
        flushList();
        para.push(line.trim());
      }
    }
    flush();
    const rest = closeAll(st);
    if (rest) out.push(rest);
    return out.join("\n");
  }

  // ---- editing: pure functions of (text, selection) -----------------------------------
  //
  // Each returns an edit { from, to, insert, start, end } (replace text[from,to)
  // with insert, then select [start,end) in the new text) or null (not ours:
  // the browser does what it does).

  const WRAP = { bold: "**", italic: "*", strike: "~~", code: "`" };
  const PREFIX = { heading: "### ", quote: "> ", bullets: "- ", numbers: "1. ", tasks: "- [ ] " };
  const LEAD = /^(\s*)(#{1,6} |> |- \[[ xX]\] |[-*+] |\d{1,9}[.)] )?/;

  /** The text with an edit applied, and the selection after: for tests. */
  function applyEdit(text, e) {
    return { text: text.slice(0, e.from) + e.insert + text.slice(e.to), start: e.start, end: e.end };
  }

  const lineStart = (text, i) => text.lastIndexOf("\n", i - 1) + 1;
  const lineEnd = (text, i) => { const n = text.indexOf("\n", i); return n < 0 ? text.length : n; };

  function wrap(text, s, e, mark) {
    const sel = text.slice(s, e);
    // a fenced block for code over several lines
    if (mark === "`" && sel.includes("\n")) {
      const before = s > 0 && text[s - 1] !== "\n" ? "\n" : "", after = e < text.length && text[e] !== "\n" ? "\n" : "";
      const insert = `${before}\`\`\`\n${sel.replace(/\n$/, "")}\n\`\`\`${after}`;
      return { from: s, to: e, insert, start: s + before.length + 4, end: s + before.length + 4 + sel.replace(/\n$/, "").length };
    }
    const n = mark.length;
    // already wrapped, around or inside the selection: unwrap
    if (text.slice(s - n, s) === mark && text.slice(e, e + n) === mark && !(mark === "*" && text.slice(s - 2, s) === "**" && text.slice(s - 3, s) !== "***"))
      return { from: s - n, to: e + n, insert: sel, start: s - n, end: e - n };
    if (sel.length >= 2 * n && sel.startsWith(mark) && sel.endsWith(mark) && !(mark === "*" && sel.startsWith("**") && !sel.startsWith("***")))
      return { from: s, to: e, insert: sel.slice(n, -n), start: s, end: e - 2 * n };
    // keep spaces at the ends of the selection outside the marks (`** x**` doesn't render)
    const lead = /^\s*/.exec(sel)[0], trail = sel.trim() ? /\s*$/.exec(sel)[0] : "";
    const core = sel.slice(lead.length, sel.length - trail.length);
    return { from: s, to: e, insert: lead + mark + core + mark + trail, start: s + lead.length + n, end: s + lead.length + n + core.length };
  }

  function link(text, s, e) {
    const sel = text.slice(s, e);
    if (/^(https?:\/\/|#\/)\S+$/.test(sel.trim())) {
      const insert = `[](${sel.trim()})`;
      return { from: s, to: e, insert, start: s + 1, end: s + 1 };
    }
    const label = sel || "text";
    const insert = `[${label}](url)`;
    return sel ? { from: s, to: e, insert, start: s + label.length + 3, end: s + label.length + 6 } : { from: s, to: e, insert, start: s + 1, end: s + 1 + label.length };
  }

  /** Heading, quote and lists: every line the selection touches gets the prefix, or loses it if all have it. */
  function prefix(text, s, e, kind) {
    const from = lineStart(text, s), to = lineEnd(text, e > s && text[e - 1] === "\n" ? e - 1 : e);
    const lines = text.slice(from, to).split("\n");
    const want = PREFIX[kind];
    const has = (l) => {
      const lead = LEAD.exec(l)[2] || "";
      if (kind === "numbers") return /^\d/.test(lead);
      if (kind === "heading") return lead.startsWith("#");
      if (kind === "tasks") return lead.startsWith("- [");
      if (kind === "bullets") return /^[-*+] $/.test(lead);
      return lead === want;
    };
    const filled = lines.filter((l) => l.trim());
    const remove = filled.length > 0 && filled.every(has);
    let n = 0;
    const out = lines.map((l) => {
      if (!l.trim() && lines.length > 1) return l;
      const [, indent, lead = ""] = LEAD.exec(l);
      const body = l.slice(indent.length + lead.length);
      if (remove) return indent + body;
      // a list or quote prefix gives way to the new one; a heading keeps its level
      const p = kind === "numbers" ? `${++n}. ` : kind === "heading" && lead.startsWith("#") ? lead : want;
      return indent + p + body;
    });
    const insert = out.join("\n");
    if (s === e) {
      // the caret keeps its place in the line's text
      const [, indent, lead = ""] = LEAD.exec(lines[0]);
      const [, , lead2 = ""] = LEAD.exec(out[0]);
      const at = Math.max(from + indent.length + lead2.length, s + lead2.length - lead.length);
      return { from, to, insert, start: at, end: at };
    }
    return { from, to, insert, start: from, end: from + insert.length };
  }

  /** A toolbar button or shortcut. */
  function format(action, text, s, e) {
    if (WRAP[action]) return wrap(text, s, e, WRAP[action]);
    if (action === "link") return link(text, s, e);
    if (PREFIX[action]) return prefix(text, s, e, action);
    return null;
  }

  const LIST_LINE = /^(\s*)((?:> )*)([-*+] \[[ xX]\] |[-*+] |\d{1,9}[.)] |> ?)/;

  /** Enter in a list or quote: the next item (a number one more, a task unchecked); on an empty item, the list ends. */
  function enter(text, s, e) {
    if (s !== e) return null;
    const from = lineStart(text, s), line = text.slice(from, lineEnd(text, s));
    const m = LIST_LINE.exec(line);
    if (!m || s - from < m[0].length) return null;
    if (!line.slice(m[0].length).trim()) {
      // an empty item: drop its marker and stop the list
      return { from, to: from + line.length, insert: "", start: from, end: from };
    }
    let mark = m[3];
    const num = /^(\d+)([.)]) $/.exec(mark);
    if (num) mark = `${Number(num[1]) + 1}${num[2]} `;
    else if (/\[[ xX]\] $/.test(mark)) mark = mark.replace(/\[[xX]\]/, "[ ]");
    else if (mark.startsWith(">")) mark = "> ";
    const insert = "\n" + m[1] + m[2] + mark;
    return { from: s, to: s, insert, start: s + insert.length, end: s + insert.length };
  }

  /** Tab / Shift+Tab on list lines: indent or outdent them by two spaces. Elsewhere null, so Tab moves focus. */
  function indent(text, s, e, out) {
    const from = lineStart(text, s), to = lineEnd(text, e > s && text[e - 1] === "\n" ? e - 1 : e);
    const lines = text.slice(from, to).split("\n");
    if (!lines.every((l) => !l.trim() || ITEM.test(l)) || !lines.some((l) => ITEM.test(l))) return null;
    let first = 0, total = 0;
    const next = lines.map((l, i) => {
      if (!l.trim()) return l;
      const cut = out ? /^( {1,2}|\t)?/.exec(l)[0].length : -2;
      if (i === 0) first = -cut;
      total -= cut;
      return out ? l.slice(cut) : "  " + l;
    });
    const insert = next.join("\n");
    if (insert === lines.join("\n")) return { from: s, to: s, insert: "", start: s, end: e }; // nothing to outdent: still ours
    const start = s === from && s !== e ? from : Math.max(from, s + first);
    return { from, to, insert, start, end: s === e ? start : e + total };
  }

  /** Pasting an address over a selection makes the selection its link. */
  function paste(text, s, e, pasted) {
    const url = String(pasted).trim();
    const sel = text.slice(s, e);
    if (s === e || sel.includes("\n") || !/^(https?:\/\/|#\/)\S+$/.test(url) || /^(https?:\/\/|#\/)/.test(sel.trim())) return null;
    const insert = `[${sel}](${url})`;
    return { from: s, to: e, insert, start: s + insert.length, end: s + insert.length };
  }

  // ---- the editor in the page ---------------------------------------------------------

  const ICONS = {
    heading: '<path d="M4 3.5v9M12 3.5v9M4 8h8" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>',
    bold: '<path d="M4.5 3h4a2.4 2.4 0 0 1 0 4.8h-4zM4.5 7.8h4.8a2.6 2.6 0 0 1 0 5.2H4.5z" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linejoin="round"/>',
    italic: '<path d="M7 3h5M4 13h5M9.6 3L6.4 13" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>',
    code: '<path d="M5.5 4.5L2 8l3.5 3.5M10.5 4.5L14 8l-3.5 3.5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>',
    link: '<path d="M6.6 9.4l2.8-2.8M7.2 4.6l1.1-1.1a2.6 2.6 0 0 1 3.7 3.7l-1.1 1.1M8.8 11.4l-1.1 1.1a2.6 2.6 0 0 1-3.7-3.7l1.1-1.1" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>',
    quote: '<path d="M3 3.5v9M6.5 5h6.5M6.5 8h6.5M6.5 11h4.5" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>',
    bullets: '<g fill="currentColor"><circle cx="3" cy="4.5" r="1.1"/><circle cx="3" cy="8" r="1.1"/><circle cx="3" cy="11.5" r="1.1"/></g><path d="M6.5 4.5h7M6.5 8h7M6.5 11.5h7" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>',
    numbers: '<g fill="currentColor" font-family="system-ui" font-size="4.6" font-weight="700"><text x="1.2" y="6">1</text><text x="1.2" y="9.6">2</text><text x="1.2" y="13.2">3</text></g><path d="M6.5 4.5h7M6.5 8h7M6.5 11.5h7" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>',
    tasks: '<g fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><rect x="1.8" y="2.6" width="4.4" height="4.4" rx="1"/><path d="M2.8 4.8l.9.9 1.5-1.6"/><rect x="1.8" y="9" width="4.4" height="4.4" rx="1"/><path d="M8.5 4.8h5.5M8.5 11.2h5.5"/></g>',
  };
  const KEYS = { bold: "b", italic: "i", link: "k" };
  const NAMES = { heading: "Heading", bold: "Bold", italic: "Italic", code: "Code", link: "Link", quote: "Quote", bullets: "Bulleted list", numbers: "Numbered list", tasks: "Task list" };
  const FULL = [["heading", "bold", "italic"], ["code", "link", "quote"], ["bullets", "numbers", "tasks"]];
  const COMPACT = [["bold", "italic", "code", "link"], ["quote", "bullets", "tasks"]];

  const isMac = () => typeof navigator !== "undefined" && /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || "");
  const mod = () => (isMac() ? "⌘" : "Ctrl+");

  /**
   * The editor's HTML around a textarea with this id: Write / Preview tabs, a
   * toolbar (`compact`: the inline buttons and quote, bullets, tasks), and a
   * footer with the shortcuts. `submit` is the selector of the button that
   * ⌘/Ctrl+Enter presses.
   */
  function editor(id, { value = "", rows = 8, placeholder = "", compact = false, submit = "", label = "" } = {}) {
    const k = mod();
    const button = (a) => `<button type="button" data-action="mde" data-md="${a}" aria-label="${NAMES[a]}" title="${NAMES[a]}${KEYS[a] ? ` (${k}${KEYS[a].toUpperCase()})` : ""}"><svg viewBox="0 0 16 16" aria-hidden="true"><g filter="url(#hv-ci)">${ICONS[a]}</g></svg></button>`;
    const groups = (compact ? COMPACT : FULL).map((g) => g.map(button).join("")).join('<span class="sep" aria-hidden="true"></span>');
    const tab = (t, on) => `<button type="button" role="tab" id="${id}-tab-${t}" class="${on ? "on" : ""}" aria-selected="${on}" aria-controls="${id}-${t}" tabindex="${on ? 0 : -1}" data-action="mde-tab" data-tab="${t}">${t === "write" ? "Write" : "Preview"}</button>`;
    return `<div class="mde${compact ? " compact" : ""}" data-submit="${esc(submit)}">
      <div class="mde-strip">
        <div class="seg" role="tablist" aria-label="Write or preview">${tab("write", true)}${tab("preview", false)}</div>
        <span class="spacer"></span>
        <div class="mde-tb" role="toolbar" aria-label="Formatting" aria-controls="${id}">${groups}</div>
      </div>
      <div role="tabpanel" id="${id}-write" aria-labelledby="${id}-tab-write"><textarea id="${id}" rows="${rows}"${placeholder ? ` placeholder="${esc(placeholder)}"` : ""}${label ? ` aria-label="${esc(label)}"` : ""}>${esc(value)}</textarea></div>
      <div role="tabpanel" id="${id}-preview" aria-labelledby="${id}-tab-preview" class="markdown mde-preview" hidden></div>
      <div class="mde-foot"><span>Markdown</span><span class="mde-keys"><kbd>${k}B</kbd> <kbd>${k}I</kbd> <kbd>${k}K</kbd></span><span class="spacer"></span><span class="mde-hint">Paste a link over a selection to link it</span><span class="mde-count" aria-live="polite" hidden></span></div>
    </div>`;
  }

  /** Puts an edit into the textarea so ⌘Z undoes it: insertText where the browser has it, setRangeText otherwise. */
  function put(ta, ed) {
    const before = ta.value;
    const want = before.slice(0, ed.from) + ed.insert + before.slice(ed.to);
    ta.focus();
    ta.setSelectionRange(ed.from, ed.to);
    if (want !== before) {
      try {
        if (typeof document.execCommand === "function") document.execCommand(ed.insert ? "insertText" : "delete", false, ed.insert);
      } catch { /* the fallback below */ }
      if (ta.value !== want) {
        ta.value = before;
        ta.setRangeText(ed.insert, ed.from, ed.to, "end");
        ta.dispatchEvent(new Event("input", { bubbles: true }));
      }
    }
    ta.setSelectionRange(ed.start, ed.end);
  }

  const boxOf = (el) => el && el.closest && el.closest(".mde");
  const areaOf = (box) => box.querySelector("textarea");

  function showTab(box, tab) {
    const ta = areaOf(box), pane = box.querySelector(".mde-preview"), write = ta.parentElement;
    const preview = tab === "preview";
    if (preview) {
      pane.style.minHeight = `${write.offsetHeight || 0}px`;
      pane.innerHTML = ta.value.trim() ? markdown(ta.value) : '<p class="muted small">Nothing to preview.</p>';
    }
    write.hidden = preview;
    pane.hidden = !preview;
    box.classList.toggle("previewing", preview);
    for (const b of box.querySelectorAll('[role="tab"]')) {
      const on = b.dataset.tab === tab;
      b.classList.toggle("on", on);
      b.setAttribute("aria-selected", String(on));
      b.tabIndex = on ? 0 : -1;
    }
    for (const b of box.querySelectorAll(".mde-tb button")) b.disabled = preview;
    if (!preview) ta.focus();
  }

  /** A click on a toolbar button or a tab (from the page's click handler); true if it was ours. */
  function click(el) {
    const box = boxOf(el);
    if (!box) return false;
    if (el.dataset.action === "mde-tab") { showTab(box, el.dataset.tab); return true; }
    if (el.dataset.action === "mde") {
      const ta = areaOf(box);
      const ed = format(el.dataset.md, ta.value, ta.selectionStart, ta.selectionEnd);
      if (ed) put(ta, ed);
      return true;
    }
    return false;
  }

  /** A key in an editor's textarea or tabs (from the page's keydown handler); true if it was ours. */
  function key(e) {
    const t = e.target, box = boxOf(t);
    if (!box) return false;
    // arrow keys move between the two tabs (the tablist pattern)
    if (t.getAttribute && t.getAttribute("role") === "tab" && (e.key === "ArrowLeft" || e.key === "ArrowRight")) {
      e.preventDefault();
      const other = box.querySelector(`[role="tab"]:not([data-tab="${t.dataset.tab}"])`);
      showTab(box, other.dataset.tab);
      other.focus();
      return true;
    }
    if (t.tagName !== "TEXTAREA" || e.isComposing) return false;
    const m = isMac() ? e.metaKey : e.ctrlKey;
    let ed = null;
    if (m && !e.altKey && !e.shiftKey) {
      const action = { b: "bold", i: "italic", k: "link" }[e.key.toLowerCase()];
      if (action) ed = format(action, t.value, t.selectionStart, t.selectionEnd);
      else if (e.key === "Enter" && box.dataset.submit) {
        const go = document.querySelector(box.dataset.submit);
        if (go && !go.disabled) { e.preventDefault(); go.click(); return true; }
      }
    } else if (e.key === "Enter" && !e.shiftKey && !e.altKey && !e.metaKey && !e.ctrlKey) ed = enter(t.value, t.selectionStart, t.selectionEnd);
    else if (e.key === "Tab" && !e.altKey && !e.metaKey && !e.ctrlKey) ed = indent(t.value, t.selectionStart, t.selectionEnd, e.shiftKey);
    if (!ed) return false;
    e.preventDefault();
    put(t, ed);
    return true;
  }

  /** A paste into an editor's textarea: an address over a selection becomes its link. */
  function onPaste(e) {
    const t = e.target;
    if (!boxOf(t) || t.tagName !== "TEXTAREA" || !e.clipboardData) return false;
    const ed = paste(t.value, t.selectionStart, t.selectionEnd, e.clipboardData.getData("text/plain"));
    if (!ed) return false;
    e.preventDefault();
    put(t, ed);
    return true;
  }

  return { esc, highlight, inline, markdown, linkify, setLinker, setRefLinker, refs, setImager, imageType, resolvePath, imageSize, IMAGE_MAX, PAGE_IMAGE_BYTES, PAGE_IMAGES, format, enter, indent, paste, applyEdit, editor, click, key, onPaste, showTab };
})();

if (typeof module !== "undefined") module.exports = HiveMarkdown;
