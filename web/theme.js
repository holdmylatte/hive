// Hive: the light/dark switch in the header (#theme-toggle). Loaded in <head>,
// before the page paints, so a saved choice never flashes the other theme.
// Nothing saved: the page follows the system (style.css). Choosing what the
// system already shows forgets the choice, so it follows the system again.
(() => {
  "use strict";
  const KEY = "hive-theme";
  const root = document.documentElement;
  const media = (q) => (window.matchMedia ? window.matchMedia(q) : null);
  const systemDark = media("(prefers-color-scheme: dark)");
  const system = () => (systemDark && systemDark.matches ? "dark" : "light");
  const current = () => root.dataset.theme || system();

  // storage can be off (a sandboxed frame, private mode): then the choice lasts the visit
  try {
    const saved = localStorage.getItem(KEY);
    if (saved === "light" || saved === "dark") root.dataset.theme = saved;
  } catch {}

  function label() {
    const b = document.getElementById("theme-toggle");
    if (!b) return;
    const text = `Switch to ${current() === "dark" ? "light" : "dark"} mode`;
    b.title = text;
    b.setAttribute("aria-label", text);
  }

  function apply(theme) {
    if (theme === system()) delete root.dataset.theme;
    else root.dataset.theme = theme;
    try {
      if (theme === system()) localStorage.removeItem(KEY);
      else localStorage.setItem(KEY, theme);
    } catch {}
    label();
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

  document.addEventListener("click", (e) => {
    const b = e.target.closest && e.target.closest("#theme-toggle");
    if (b) toggle(b);
  });
  document.addEventListener("DOMContentLoaded", label);
  if (systemDark && systemDark.addEventListener) systemDark.addEventListener("change", label);
})();
