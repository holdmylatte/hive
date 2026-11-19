// Hive's dropdowns: every <select> the page renders gets a button and a list
// in the page's own look instead of the system's menu. The <select> stays in
// the page, hidden, and keeps the value: code reads `.value` as before and
// hears "change" as before. A <select data-native> is left alone.
//
// The pattern is WAI-ARIA's "select-only combobox" as a button and a listbox:
// the button has aria-haspopup="listbox" and aria-expanded; the list has
// role=listbox, its rows role=option with aria-selected; focus stays on the
// list (or on its filter box) and aria-activedescendant names the active row.
// Keys: arrows, Home/End, PageUp/PageDown, Enter or Space to choose, Escape
// to close (focus back on the button), Tab closes, typing jumps to a match.
// Over FILTER_AT options, a filter box sits on top (like a branch picker).
//
// An <option> can carry a quiet second line: data-sub (plain text, also what
// screen readers hear after the label and any data-hint) and, optionally,
// data-sub-html (the line as markup, shown instead of data-sub). data-sub-html
// is page markup built from escaped parts (app.js's branch picker), never
// text from elsewhere. The filter and type-ahead match the label only.
//
// The list is placed in <body>, fixed, under the button (above it when
// there's no room below), so a card's overflow never clips it.
"use strict";

const HiveSelect = (() => {
  const FILTER_AT = 10;   // more options than this: a filter box on top
  const MAX_H = 320;      // the list's height before it scrolls
  const GAP = 6;          // between the button and the list
  const EDGE = 8;         // from the window's edges

  // ---- pure helpers (tests/web_test.js) ---------------------------------------

  /** The active row after a key, for n rows; -1 for keys that don't move. */
  function move(i, n, key) {
    if (n <= 0) return -1;
    switch (key) {
      case "ArrowDown": return Math.min(n - 1, i < 0 ? 0 : i + 1);
      case "ArrowUp": return i < 0 ? n - 1 : Math.max(0, i - 1);
      case "Home": return 0;
      case "End": return n - 1;
      case "PageDown": return Math.min(n - 1, (i < 0 ? 0 : i) + 10);
      case "PageUp": return Math.max(0, (i < 0 ? 0 : i) - 10);
      default: return -1;
    }
  }

  /** Type-ahead: the first label after `from` (wrapping) that starts with
      `query`; the same letter typed again goes to the next one. -1: none. */
  function typeahead(labels, from, query) {
    const q = query.toLowerCase();
    if (!q || !labels.length) return -1;
    const same = q.length > 1 && [...q].every((c) => c === q[0]);
    const want = same ? q[0] : q;
    // a longer query keeps matching the current row; a single letter moves on
    const start = want.length > 1 ? Math.max(from, 0) : from + 1;
    for (let k = 0; k < labels.length; k++) {
      const i = (start + k) % labels.length;
      if (labels[i].toLowerCase().startsWith(want)) return i;
    }
    return -1;
  }

  /** The rows whose label holds `query` (any case), in order. */
  function filter(labels, query) {
    const q = query.trim().toLowerCase();
    const out = [];
    labels.forEach((l, i) => { if (!q || l.toLowerCase().includes(q)) out.push(i); });
    return out;
  }

  /** Where the list goes: under the button, or above it when there's less
      room below than the list needs and more room above. */
  function place(btn, vw, vh, listH, minW) {
    const width = Math.min(vw - 2 * EDGE, Math.max(btn.width, minW));
    const left = Math.max(EDGE, Math.min(btn.left, vw - EDGE - width));
    const below = vh - btn.bottom - GAP - EDGE, above = btn.top - GAP - EDGE;
    const want = Math.min(listH, MAX_H);
    const up = below < want && above > below;
    const maxH = Math.max(80, Math.min(MAX_H, up ? above : below));
    return up ? { left, width, bottom: vh - btn.top + GAP, maxH, up } : { left, width, top: btn.bottom + GAP, maxH, up };
  }

  if (typeof document === "undefined" || typeof MutationObserver === "undefined") return { move, typeahead, filter, place, FILTER_AT };

  // ---- the dropdown ---------------------------------------------------------------

  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  // HV-132 step 4: drawn by hand like the crayon icons, the wobble in the path itself (no filter: at
  // 10–16 px a filter only smears)
  const CHEVRON = '<svg class="dd-chev" viewBox="0 0 10 10" aria-hidden="true"><path d="M2 3.6Q3.4 4.9 5.1 6.7Q6.4 5.1 8.1 3.3" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  const CHECK = '<svg class="dd-check" viewBox="0 0 16 16" aria-hidden="true"><path d="M3.2 8.7Q4.9 10.1 6.5 12Q9.3 7.5 13 4" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/></svg>';
  let ids = 0;
  let open = null; // the one open dropdown: { select, btn, pop, list, find, rows, shown, active, typed, typedAt }

  const labelOf = (select) => select.getAttribute("aria-label") || select.dataset.label || "Choose";
  const optionText = (o) => (o ? o.textContent.trim() : "");
  /** A row with a second line, read aloud: "main, default, moved by Mira, key 7Hq3vX, 79c7ec8". */
  const spoken = (o) => [optionText(o), o.dataset.hint, o.dataset.sub].filter(Boolean).join(", ");

  function enhance(select) {
    if (select.dataset.dd || select.hasAttribute("data-native") || select.multiple) return;
    select.dataset.dd = "1";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "dd-btn";
    btn.id = `dd-${++ids}`;
    btn.setAttribute("aria-haspopup", "listbox");
    btn.setAttribute("aria-expanded", "false");
    if (select.id) btn.dataset.for = select.id;
    // before the <select>: a <label> around both then names and clicks the button
    select.before(btn);
    select.hidden = true;
    select.tabIndex = -1;
    sync(select, btn);
    btn.addEventListener("click", () => (open && open.btn === btn ? close(true) : show(select, btn)));
    btn.addEventListener("keydown", (e) => {
      // a letter opens it and jumps to (or filters by) it; "/" stays the page's search key
      if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key) || (e.key.length === 1 && e.key !== "/" && !e.metaKey && !e.ctrlKey && !e.altKey)) {
        e.preventDefault();
        e.stopPropagation();
        const typed = e.key.length === 1 && e.key !== " " ? e.key : "";
        show(select, btn, e.key === "ArrowUp" ? "last-if-none" : "", typed);
      }
    });
    // code that changes the select's value or options (or disables it) is shown on the button
    select.addEventListener("change", () => sync(select, btn));
  }

  function sync(select, btn) {
    const o = select.options[select.selectedIndex];
    btn.innerHTML = `<span class="dd-value">${esc(optionText(o) || "—")}</span>${CHEVRON}`;
    btn.setAttribute("aria-label", `${labelOf(select)}: ${optionText(o)}`);
    btn.disabled = select.disabled;
    btn.title = optionText(o);
  }

  function show(select, btn, how = "", typed = "") {
    if (btn.disabled) return;
    close(false);
    const opts = [...select.options].filter((o) => !o.hidden);
    const label = labelOf(select);
    const withFind = opts.length > FILTER_AT;
    const listId = `${btn.id}-list`;
    const pop = document.createElement("div");
    pop.className = "dd-pop";
    pop.innerHTML =
      (withFind ? `<div class="dd-find"><input type="text" role="combobox" aria-expanded="true" aria-autocomplete="list" aria-controls="${listId}" aria-label="Find ${esc(label.toLowerCase())}" placeholder="${esc(select.dataset.find || `Find ${label.toLowerCase()}…`)}" autocomplete="off" spellcheck="false"></div>` : "") +
      `<ul class="dd-list" role="listbox" id="${listId}" tabindex="-1" aria-label="${esc(label)}">${opts.map((o, i) =>
        `<li class="dd-opt${o.dataset.sub ? " two" : ""}" role="option" id="${listId}-${i}" data-i="${i}" aria-selected="${o.selected}"${o.disabled ? ' aria-disabled="true"' : ""}${o.dataset.sub ? ` aria-label="${esc(spoken(o))}"` : ""}>${CHECK}${o.dataset.sub
          ? `<span class="dd-body"><span class="dd-text">${esc(optionText(o))}</span><span class="dd-sub">${o.dataset.subHtml || esc(o.dataset.sub)}</span></span>`
          : `<span class="dd-text">${esc(optionText(o))}</span>`}${o.dataset.hint ? `<span class="dd-hint">${esc(o.dataset.hint)}</span>` : ""}</li>`).join("")}</ul>` +
      `<p class="dd-empty" hidden>Nothing matches.</p>`;
    document.body.append(pop);
    const list = pop.querySelector(".dd-list");
    const find = pop.querySelector(".dd-find input");
    const rows = [...list.children];
    open = { select, btn, pop, list, find, opts, rows, shown: rows.map((_, i) => i), active: -1, typed: "", typedAt: 0 };
    btn.setAttribute("aria-expanded", "true");
    btn.setAttribute("aria-controls", listId);
    pop.addEventListener("keydown", onKey);
    pop.addEventListener("mousedown", (e) => { if (e.target !== find) e.preventDefault(); }); // focus stays put
    list.addEventListener("click", (e) => {
      const li = e.target.closest(".dd-opt");
      if (li && li.getAttribute("aria-disabled") !== "true") choose(Number(li.dataset.i));
    });
    list.addEventListener("mousemove", (e) => {
      const li = e.target.closest(".dd-opt");
      if (li) activate(open.shown.indexOf(Number(li.dataset.i)), false);
    });
    if (find) find.addEventListener("input", () => refilter());
    const sel = opts.findIndex((o) => o.selected);
    measure();
    position();
    activate(sel >= 0 ? sel : how === "last-if-none" ? rows.length - 1 : 0, true);
    (find || list).focus({ preventScroll: true });
    if (typed) {
      if (find) { find.value = typed; refilter(); } else typeAhead(typed);
    }
    document.addEventListener("pointerdown", onOutside, true);
    window.addEventListener("resize", position);
    window.addEventListener("scroll", position, true);
    window.addEventListener("blur", onBlur);
  }

  function close(focusButton) {
    if (!open) return;
    const { btn, pop } = open;
    open = null;
    pop.remove();
    btn.setAttribute("aria-expanded", "false");
    btn.removeAttribute("aria-controls");
    document.removeEventListener("pointerdown", onOutside, true);
    window.removeEventListener("resize", position);
    window.removeEventListener("scroll", position, true);
    window.removeEventListener("blur", onBlur);
    if (focusButton && btn.isConnected) btn.focus({ preventScroll: true });
  }

  // the list's own size, measured once it's filled (and after filtering)
  function measure() {
    const { pop } = open;
    Object.assign(pop.style, { left: "0px", top: "0px", bottom: "auto", width: "", maxHeight: "none" });
    open.natH = pop.offsetHeight;
    open.natW = pop.offsetWidth;
  }

  function position(e) {
    if (!open) return;
    if (e && e.type === "scroll" && open.pop.contains(e.target)) return; // the list scrolling itself
    if (!open.btn.isConnected) { close(false); return; }
    const r = open.btn.getBoundingClientRect();
    const { pop } = open;
    const p = place(r, document.documentElement.clientWidth, window.innerHeight, open.natH, Math.min(22 * 16, open.natW + 2));
    pop.classList.toggle("up", p.up);
    Object.assign(pop.style, {
      left: `${p.left}px`, width: `${p.width}px`, maxHeight: `${p.maxH}px`,
      top: p.up ? "auto" : `${p.top}px`, bottom: p.up ? `${p.bottom}px` : "auto",
    });
  }

  function activate(k, scroll) {
    const o = open;
    if (!o || k < 0 || k >= o.shown.length) return;
    if (o.active >= 0 && o.rows[o.shown[o.active]]) o.rows[o.shown[o.active]].classList.remove("active");
    o.active = k;
    const row = o.rows[o.shown[k]];
    row.classList.add("active");
    (o.find || o.list).setAttribute("aria-activedescendant", row.id);
    if (scroll) {
      const top = row.offsetTop, bottom = top + row.offsetHeight;
      if (top < o.list.scrollTop) o.list.scrollTop = top - 4;
      else if (bottom > o.list.scrollTop + o.list.clientHeight) o.list.scrollTop = bottom - o.list.clientHeight + 4;
    }
  }

  function refilter() {
    const o = open;
    const keep = filter(o.opts.map(optionText), o.find.value);
    const set = new Set(keep);
    o.rows.forEach((row, i) => { row.hidden = !set.has(i); row.classList.remove("active"); });
    o.shown = keep;
    o.active = -1;
    o.pop.querySelector(".dd-empty").hidden = keep.length > 0;
    if (keep.length) {
      const sel = keep.findIndex((i) => o.opts[i].selected);
      activate(o.find.value.trim() || sel < 0 ? 0 : sel, true);
    } else o.find.removeAttribute("aria-activedescendant");
    const top = o.list.scrollTop;
    measure();
    position();
    o.list.scrollTop = top;
  }

  function typeAhead(ch) {
    const o = open;
    const now = Date.now();
    o.typed = now - o.typedAt > 600 ? ch : o.typed + ch;
    o.typedAt = now;
    const k = typeahead(o.shown.map((i) => optionText(o.opts[i])), o.active, o.typed);
    if (k >= 0) activate(k, true);
  }

  function choose(i) {
    const o = open;
    if (!o) return;
    const { select, btn } = o;
    const opt = o.opts[i];
    close(true);
    if (!opt || opt.disabled || opt.selected) return;
    select.value = opt.value;
    select.dispatchEvent(new Event("change", { bubbles: true }));
    if (btn.isConnected) sync(select, btn);
  }

  function onKey(e) {
    const o = open;
    if (!o) return;
    const inFind = e.target === o.find;
    if (e.key === "Tab") { close(true); return; } // the browser then moves on from the button
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(true); return; }
    if (e.key === "Enter" || (e.key === " " && !inFind)) {
      e.preventDefault(); e.stopPropagation();
      if (o.active >= 0) choose(o.shown[o.active]);
      return;
    }
    // in the filter box, Home/End move the caret unless the box is empty
    const caretKey = inFind && (e.key === "Home" || e.key === "End") && o.find.value;
    const k = caretKey ? -1 : move(o.active, o.shown.length, e.key);
    if (k >= 0) { e.preventDefault(); e.stopPropagation(); activate(k, true); return; }
    if (!inFind && e.key.length === 1 && !e.metaKey && !e.ctrlKey && !e.altKey) {
      e.preventDefault(); e.stopPropagation();
      typeAhead(e.key);
      return;
    }
    e.stopPropagation(); // the page's own shortcuts ("/") stay out of the list
  }

  // a click outside the page's frame (the node's shell around it) closes it too
  function onBlur() { close(false); }

  function onOutside(e) {
    if (!open) return;
    if (open.pop.contains(e.target) || open.btn.contains(e.target)) return;
    close(false);
  }

  function enhanceAll(root = document) {
    for (const s of root.querySelectorAll("select:not([data-dd])")) enhance(s);
  }

  // every <select> the page renders, now and later (views are innerHTML)
  const watch = () => {
    enhanceAll();
    new MutationObserver(() => {
      enhanceAll();
      if (open && !open.btn.isConnected) close(false);
    }).observe(document.body, { childList: true, subtree: true });
  };
  if (document.body) watch(); else document.addEventListener("DOMContentLoaded", watch);

  return { move, typeahead, filter, place, FILTER_AT, enhance, enhanceAll, close };
})();
