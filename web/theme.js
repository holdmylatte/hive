// Hive: the light/dark switch in the header (#theme-toggle). Loaded in <head>,
// before the page paints. Nothing saved: the page follows the system
// (style.css). Choosing what the system already shows forgets the choice, so
// it follows the system again.
//
// Where the choice is kept: on the node, the page runs in the shell's
// sandboxed iframe, where localStorage throws, so app.js keeps it in the
// keeper's "prefs" list (HiveTheme.onSave) and hands it back once the page
// is connected (HiveTheme.restore). Until then, at most WAIT ms, the page's
// content stays hidden (style.css, data-theme-wait), so a saved theme doesn't
// show the system's first. Opened directly (the demo), localStorage keeps it.
(() => {
  "use strict";
  const KEY = "hive-theme";
  const WAIT = 1500;
  const root = document.documentElement;
  const media = (q) => (window.matchMedia ? window.matchMedia(q) : null);
  const systemDark = media("(prefers-color-scheme: dark)");
  const system = () => (systemDark && systemDark.matches ? "dark" : "light");
  const current = () => root.dataset.theme || system();
  const valid = (t) => t === "light" || t === "dark";

  // HV-132: opened from a file (the demo), fonts.css (generated into the site) is
  // missing: load the font files by URL instead (web/fonts/dev.css)
  if (typeof location !== "undefined" && location.protocol === "file:" && document.head && document.createElement) {
    try {
      const link = document.createElement("link");
      link.rel = "stylesheet";
      link.href = "fonts/dev.css";
      document.head.appendChild(link);
    } catch {}
  }

  let stored = true;
  try {
    const saved = localStorage.getItem(KEY);
    if (valid(saved)) root.dataset.theme = saved;
  } catch {
    stored = false;
  }

  function ready() { delete root.dataset.themeWait; }
  if (!stored && window.parent !== window) {
    root.dataset.themeWait = "";
    setTimeout(ready, WAIT);
  }

  function label() {
    const b = document.getElementById("theme-toggle");
    if (!b) return;
    const text = `Switch to ${current() === "dark" ? "light" : "dark"} mode`;
    b.title = text;
    b.setAttribute("aria-label", text);
  }

  function show(theme) {
    if (!valid(theme) || theme === system()) delete root.dataset.theme;
    else root.dataset.theme = theme;
    label();
  }

  function apply(theme) {
    show(theme);
    const saved = theme === system() ? null : theme;
    try {
      if (saved) localStorage.setItem(KEY, saved);
      else localStorage.removeItem(KEY);
    } catch {}
    if (HiveTheme.onSave) HiveTheme.onSave(saved);
  }

  // the new theme spreads in a circle from the button (style.css, ::view-transition)
  function toggle(button) {
    const next = current() === "dark" ? "light" : "dark";
    const still = media("(prefers-reduced-motion: reduce)");
    if (!document.startViewTransition || (still && still.matches)) return apply(next);
    const r = button.getBoundingClientRect();
    const x = r.left + r.width / 2, y = r.top + r.height / 2;
    root.style.setProperty("--tx", `${x}px`);
    root.style.setProperty("--ty", `${y}px`);
    root.style.setProperty("--tr", `${Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y))}px`);
    document.startViewTransition(() => apply(next));
  }

  const HiveTheme = {
    /** The choice the keeper kept ("light", "dark", or null: the system's); shows the page. */
    restore(theme) { if (stored) return ready(); show(theme); ready(); },
    /** Shows the page without a saved choice (no node, or the keeper couldn't say). */
    ready,
    /** Set by app.js: called with "light", "dark" or null (follow the system) on each switch. */
    onSave: null,
  };
  window.HiveTheme = HiveTheme;

  document.addEventListener("click", (e) => {
    const b = e.target.closest && e.target.closest("#theme-toggle");
    if (b) toggle(b);
  });
  document.addEventListener("DOMContentLoaded", label);
  if (systemDark && systemDark.addEventListener) systemDark.addEventListener("change", label);
})();
