// Hive: router and views. Data comes from web/model.js: the user's node
// when the page runs on Freenet, demo data when it's opened from a file.
"use strict";

(() => {
  const G = HiveGit, H = HiveRecords, S = HiveShards;
  const $ = (sel, root = document) => root.querySelector(sel);
  const app = $("#app");

  // Everything that reaches innerHTML goes through esc(): hive names,
  // descriptions, branch names, commit messages and file contents are
  // written by other people.
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

  let model = new HiveModel.DemoModel();
  let renderToken = 0;

  // The node's shell page turns a click on any same-site link into a frame
  // navigation, and closes the page's WebSockets first. For our links, which
  // only change the hash, the frame doesn't reload, so the page lost its
  // connection on every click. Links marked data-freenet-no-intercept are left
  // to the browser; this marks ours as they're clicked (a capturing listener
  // on window runs before the node's on document).
  window.addEventListener("click", (e) => {
    const a = e.target instanceof Element ? e.target.closest('a[href^="#"]') : null;
    if (a) a.dataset.freenetNoIntercept = "1";
  }, true);

  // ---- small helpers -----------------------------------------------------

  function hash32(s) {
    let x = 2166136261;
    for (let i = 0; i < s.length; i++) { x ^= s.charCodeAt(i); x = Math.imul(x, 16777619) >>> 0; }
    return x;
  }

  function rng(seed) {
    let a = seed >>> 0;
    return () => {
      a = (a + 0x6d2b79f5) >>> 0;
      let t = a;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  // Pixie, the image-sharing app on Freenet (../pixie): its site key, the same
  // for every build. People upload an avatar picture there.
  const PIXIE_SITE = "4NMu7hGUwBswEwQQKK4H7PVbucXq6d8ERKzRRWX5RDFD";
  // HV-163: the git helper's released address on a node at 7509, as docs/ci/ writes it
  // (release/hashes.txt's `current tools`, which never changes); ciGuide() puts in this page's own
  const RELEASED_TOOLS_URL = "http://127.0.0.1:7509/v1/contract/web/Dj6zU2SM7SBGk6SsrHEP4o5NtQqi6tN4yiBUuY68thJn";
  // HV-108: how long a repository view shown again waits for what the page doesn't follow to be read again
  const REREAD_WAIT_MS = 400;
  const pixieUrl = () => `/v1/contract/web/${PIXIE_SITE}/`;
  // An avatar picture comes from the viewer's own node, like any Freenet page.
  const avatarSrc = (pic) => `/v1/contract/web/${pic}`;

  /**
   * Avatar pictures kept in memory once loaded: every view is drawn anew, and
   * a new <img> would ask the node again (it sends no cache headers), showing
   * the letter underneath until the picture comes: a blink on each tab
   * switch. src -> a blob: URL, decoded (or the plain src if fetching failed);
   * a promise while it loads. The first drawing uses the node's URL as before.
   */
  const avatarBlobs = new Map();
  function avatarImg(src) {
    const use = avatarBlobs.get(src);
    if (use === undefined && typeof fetch === "function" && typeof URL.createObjectURL === "function") {
      avatarBlobs.set(src, fetch(src)
        .then((r) => (r.ok ? r.blob() : Promise.reject(new Error(String(r.status)))))
        .then(async (b) => {
          const url = URL.createObjectURL(b);
          const pre = new Image();
          pre.src = url;
          await pre.decode().catch(() => {});
          avatarBlobs.set(src, url);
        })
        .catch(() => avatarBlobs.set(src, src)));
    }
    return typeof use === "string" ? `<img class="hex-img" src="${esc(use)}" data-src="${esc(src)}" alt="" decoding="sync">` : `<img class="hex-img" src="${esc(src)}" alt="" loading="lazy">`;
  }

  /**
   * A hexagon identicon; the hue comes from the key's profile (HV-10), else
   * from the key (or any seed). A profile's avatar picture covers it; if the
   * picture can't be loaded, the hexagon shows again (see the "error" listener).
   */
  function avatar(seed, name, size = "", pic = model.avatarOf ? model.avatarOf(seed) : null, hue = undefined) {
    const chosen = hue !== undefined ? hue : model.hueOf ? model.hueOf(seed) : null; // `hue` null: from the key
    const shown = chosen ?? hash32(String(seed)) % 360;
    const initial = (String(name || seed).replace(/[^\p{L}\p{N}]/gu, "")[0] || "?").toUpperCase();
    const img = pic && HiveProfile.AVATAR.test(pic) ? avatarImg(avatarSrc(pic)) : "";
    return `<span class="hex ${size}" title="${esc(name || seed)}" style="--fill:${hexFill(shown)}">${HEX_CELL}${esc(initial)}${img}</span>`;
  }

  /** HV-132: an avatar's crayon hexagon (index.html's #hex-cell), filled with the span's --fill, under its initial. */
  const HEX_CELL = '<svg class="hex-cell" aria-hidden="true"><use href="#hex-cell"/></svg>';
  /** An avatar's fill: one flat crayon colour of the hue (HV-132; a gradient before). */
  const hexFill = (hue) => `hsl(${hue} 85% 70%)`;

  /** The profile form's avatar colors (HV-32): twelve hues and "from your key"; a saved hue off the list gets its own swatch. */
  const SWATCHES = [[0, "Red"], [30, "Orange"], [60, "Yellow"], [90, "Lime"], [120, "Green"], [150, "Mint"], [180, "Teal"], [210, "Sky"], [240, "Blue"], [270, "Violet"], [300, "Magenta"], [330, "Pink"]];
  function hueSwatches(current) {
    const list = [[null, "Automatic: a color from your key"], ...SWATCHES];
    if (current !== null && !SWATCHES.some(([h]) => h === current)) list.push([current, `Your color (hue ${current})`]);
    return list.map(([h, label]) => `<button type="button" class="swatch" data-action="pick-hue" data-hue="${h ?? ""}" aria-pressed="${h === current}" aria-label="${esc(label)}" title="${esc(label)}">${h === null ? '<span class="hex auto"></span>' : `<span class="hex" style="--fill:${hexFill(h)}">${HEX_CELL}</span>`}</button>`).join("");
  }

  const personAvatar = (p, size = "sm") => avatar(p.key || p.id, p.name, size);
  const authorAvatar = (person, size = "sm") => avatar(person.email || person.name, person.name, size);
  const shortKey = (k) => (k.length > 12 ? `${k.slice(0, 6)}…${k.slice(-4)}` : k);

  /**
   * A person by key, as HTML (HV-52): their profile name, then their key's
   * first characters in a chip (.keyfrag) that a name's plain text can't
   * imitate. Screen readers and copy/paste get "Mira, key 7Hq3vX" (the
   * .vh text); you are "Mira (you)" or "You", without a chip. `long` shows
   * shortKey's form in the chip, for you too (the maintainers list).
   * `markYou: false` (HV-62) is for where it's plainly you, an owner/name
   * path: your name alone, or without one your key's chip, never "You/hive".
   * "(you)" stays where you're among others (threads, activity, maintainers).
   * Without profiles (the demo), `plain` as text.
   */
  function personHtml(key, plain = model.personName(key), { long = false, markYou = true } = {}) {
    if (!model.personParts) return esc(plain);
    const { name, frag, id, you } = model.personParts(key);
    if (you && !markYou && name) return esc(name);
    const label = you && markYou ? (name ? `${esc(name)} (you)` : "You") : esc(name);
    if (you && markYou && !long) return label;
    return `${label}<span class="keyfrag${label ? "" : " solo"}" title="Key ${esc(id)}"><span class="vh">${label ? ", key&nbsp;" : "key&nbsp;"}</span>${esc(long ? shortKey(id) : frag)}</span>`;
  }
  /** personHtml's options for an owner in an owner/name path (HV-62). */
  const IN_PATH = { markYou: false };
  /** Your name where it's plainly you (the profile card, the header): no "(you)"; "You" without a profile. */
  const myName = () => (model.personParts ? model.personParts(model.me.key).name || "You" : model.me.name);
  /** personHtml after "by": "moved by you", not "moved by You". */
  const byHtml = (key, plain) => { const html = personHtml(key, plain); return html === "You" ? "you" : html; };
  /**
   * HV-165, HV-171: a commit's author or a tag's tagger ({ name, email }) as
   * h shows them: the git name, always the name (and the avatar from the git
   * identity), and beside it a small "claimed by <person>" when a profile of
   * someone tied to h lists that email (model.claimOf's ranking: a fork's
   * original repository first, then h, then `extra`, a pull request's author;
   * `also`, a pull request's source fork, counts as h). Several claimants of
   * one rank: "claimed by n people", each named in the title. A listed email
   * is that person's own claim, never proof, and the title says so.
   * `compact` (blame): the word "claimed" alone, the people in its title.
   */
  const claimed = (h, who, extra = [], also = []) => (who && model.claimOf ? model.claimOf(h, who, extra, also) : null);
  /** HV-166: what `obj`'s (a commit's or tag's) SSH signature says in h (model.signedBy), or null. */
  const signed = (h, obj, extra = [], also = []) => (obj && model.signedBy ? model.signedBy(h, obj, extra, also) : null);
  /** The git identity's avatar; the person's own when a key tied to h signed it (HV-166: proof, not a claim). */
  function commitAvatar(h, who, { obj = null, extra = [], also = [] } = {}) {
    const s = signed(h, obj, extra, also);
    if (s && s.kind === "verified") return avatar(s.key, model.personName(s.key), "sm");
    return authorAvatar(who);
  }
  /**
   * HV-166: `obj` (the commit or tag) signed with a key tied to h shows
   * "Verified · <person>" beside the git name, and no claim: the signature is
   * the proof. Signed by another key, "Signed, by a key not tied to this
   * repository"; a signature that doesn't match says so. Both keep the claim.
   */
  function commitName(h, who, { strong = true, extra = [], also = [], compact = false, obj = null } = {}) {
    const wrap = (x) => (strong ? `<strong>${x}</strong>` : x);
    const name = wrap(esc(who.name || who.email || "(no name)"));
    const s = signed(h, obj, extra, also);
    if (s && s.kind === "verified") {
      // HV-177: a key only the pull request's source fork ties (its owner lists its keepers) says so
      const title = s.fork
        ? `Signed with ${personSpoken(s.key)}'s Hive key, and this page checked the signature. That key is tied to the fork this pull request comes from, not to this repository.`
        : `Signed with ${personSpoken(s.key)}'s Hive key, and this page checked the signature.`;
      const of = s.fork ? " · of the fork" : "";
      return `${name} <span class="sig-label verified${s.fork ? " fork" : ""}" title="${esc(title)}">${icon("check-circle")}${compact ? `verified${s.fork ? " (fork)" : ""}` : `Verified · ${personHtml(s.key)}${of}`}${compact ? `<span class="vh">: ${esc(personSpoken(s.key))}${of}</span>` : ""}</span>`;
    }
    const sigLabel = !s ? ""
      : s.kind === "bad" ? ` <span class="sig-label bad" title="${esc("This signature doesn't match what it signs: the commit was changed after it was signed, or the signature was never good.")}">${compact ? "bad signature" : "Signature doesn't match"}</span>`
      : ` <span class="sig-label" title="${esc(`A good signature, by the key ${shortKey(s.key)}, which isn't the owner's, a maintainer's or a pusher's here.`)}">${compact ? "signed" : "Signed, by a key not tied to this repository"}</span>`;
    const c = claimed(h, who, extra, also);
    if (!c) return name + sigLabel;
    const people = c.keys.map((k) => personSpoken(k)).join("; ");
    const title = c.keys.length === 1
      ? `Git says ${who.name} <${who.email}>. ${people} lists that email in their profile: their own claim, not proof.`
      : `Git says ${who.name} <${who.email}>. ${c.keys.length} people list that email in their profiles: ${people}. Each is that person's own claim, not proof.`;
    const label = compact ? "claimed"
      : c.keys.length === 1 ? `claimed by ${personHtml(c.keys[0])}`
      : `claimed by ${c.keys.length} people`;
    return `${name}${sigLabel} <span class="claim-label" title="${esc(title)}">${label}${compact || c.keys.length > 1 ? `<span class="vh">: ${esc(people)}</span>` : ""}</span>`;
  }
  /** personHtml's words, for screen readers where markup can't go: "Mira, key 7Hq3vX", "Mira (you)". */
  function personSpoken(key, plain = model.personName(key)) {
    if (!model.personParts) return plain;
    const { name, frag, you } = model.personParts(key);
    return you ? (name ? `${name} (you)` : "you") : name ? `${name}, key ${frag}` : `key ${frag}`;
  }
  // ---- HV-129 step 5: the Viso persona holding an account (model.visoFace) ----
  // Its name, picture and badges, from the persona's own record, each checked
  // by the page (web/persona.js). Shown as a part of its own next to the
  // account's Hive profile, which stays what names the account elsewhere.

  const personaPics = new Map(); // persona key -> a blob: URL of its picture (this session)
  function personaPic(face, size = "") {
    let img = "";
    if (face.avatar && typeof URL !== "undefined" && typeof URL.createObjectURL === "function" && typeof Blob === "function") {
      let url = personaPics.get(face.pk);
      if (!url) { url = URL.createObjectURL(new Blob([face.avatar.bytes], { type: face.avatar.type })); personaPics.set(face.pk, url); }
      img = `<img src="${esc(url)}" alt="">`;
    }
    const initial = (face.name.replace(/[^\p{L}\p{N}]/gu, "")[0] || "V").toUpperCase();
    return `<span class="persona-pic${size ? " " + size : ""}" aria-hidden="true">${img || esc(initial)}</span>`;
  }
  const BADGE_ICONS = {
    level: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M13 2 4 14h6l-1 8 9-12h-6l1-8z"/></svg>',
    proof: '<svg viewBox="0 0 24 24" aria-hidden="true"><path fill-rule="evenodd" d="M12 2l8 3v6c0 5-3.4 9.4-8 11-4.6-1.6-8-6-8-11V5l8-3zm-1.2 13.6 5.7-5.7-1.4-1.4-4.3 4.3-2.1-2.1-1.4 1.4 3.5 3.5z"/></svg>',
    ghost: '<svg viewBox="0 0 24 24" aria-hidden="true"><path fill-rule="evenodd" d="M12 2a7 7 0 0 0-7 7v13l2.3-2 2.4 2 2.3-2 2.3 2 2.4-2 2.3 2V9a7 7 0 0 0-7-7zM9.5 8.5a1.5 1.5 0 1 1 0 3 1.5 1.5 0 0 1 0-3zm5 0a1.5 1.5 0 1 1 0 3 1.5 1.5 0 0 1 0-3z"/></svg>',
  };
  /** A persona's badges, each one the page checked (HivePersona.face): its level, account proofs, Freenet ghostkey. */
  function personaBadges(face) {
    const out = [];
    const lv = face.level;
    if (lv && lv.label) out.push(`<span class="vbadge lv-${esc(lv.id)}" title="Level: ${lv.bits} bits of work were done for this persona (about 2^${lv.bits} tries). It shows the persona cost something to make, not who holds it. Checked by this page.">${BADGE_ICONS.level}${esc(lv.label)} · ${lv.bits} bits</span>`);
    for (const p of face.proofs) out.push(`<span class="vbadge proof" title="${esc(`An anonymous proof, signed by Viso's issuer ${p.keyId}: the persona is backed by such an account, without saying which. Checked by this page.`)}">${BADGE_ICONS.proof}${esc(p.label)}</span>`);
    if (face.ghostkey) out.push(`<span class="vbadge ghost" title="${esc(`Freenet ghostkey ${face.ghostkey.fingerprint}${face.ghostkey.info ? ` (${face.ghostkey.info})` : ""}: a certificate from a donation to Freenet, signed for this persona. Checked by this page.`)}">${BADGE_ICONS.ghost}Freenet ghostkey</span>`);
    return out.join("");
  }
  /**
   * The persona part of a profile (or, `compact`, of Home's account card), from
   * model.visoFace's answer `v`: its picture, name (with the persona key's
   * first characters, as every name in Hive), bio and badges; or why none of
   * it is shown.
   */
  function visoFaceHtml(v, compact = false) {
    if (!v) return "";
    const note = (text) => `<p class="small muted persona-note">${esc(text)}</p>`;
    if (v.status === "unsigned") return note("This profile names a Viso persona, but the persona's signature for this account doesn't check, so nothing of it is shown.");
    if (v.status === "missing") return note("Held with Viso. The persona's record didn't come from the network, so its name and badges aren't shown.");
    if (v.status === "unreadable") return note("Held with Viso. The persona's record couldn't be read, so its name and badges aren't shown.");
    if (v.status === "nocrypto") return note("Held with Viso. At this address the page can't check the persona, so it isn't shown.");
    if (v.status === "destroyed") return note("Held with Viso, by a persona since destroyed in Viso: it has no name or badges any more.");
    const f = v.face, chip = personaChip(v.pk);
    const badges = personaBadges(f);
    const left = f.unchecked.length ? note(`Left out: ${f.unchecked.length === 1 ? "a part" : `${f.unchecked.length} parts`} of the persona this page couldn't check (${f.unchecked.join(", ")}).`) : "";
    return `<div class="persona${compact ? " compact" : ""}" data-persona="${esc(v.pk)}">
      <div class="persona-head">${personaPic(f, compact ? "sm" : "")}<div class="persona-who"><span class="persona-label">Viso persona</span><strong>${f.name ? esc(f.name) : '<span class="muted">No name</span>'}${chip}</strong></div></div>
      ${!compact && f.bio ? `<p class="small persona-bio">${esc(f.bio)}</p>` : ""}
      ${badges ? `<div class="persona-badges">${badges}</div>` : compact ? "" : '<p class="small muted persona-note">No badges.</p>'}
      ${left}
      ${compact ? "" : note("Checked by this page: the persona's signature for this account, and each badge.")}
    </div>`;
  }
  /** A persona key's first characters, as every name in Hive shows its key's. */
  function personaChip(pk, b58 = model.b58) {
    const id = b58(pk);
    return `<span class="keyfrag" title="Persona key ${esc(id)}"><span class="vh">, persona key&nbsp;</span>${esc(id.slice(0, 6))}</span>`;
  }
  /** A box for the persona of the account `key`: drawn now if it was read already, else when it is (showVisoHead). */
  function visoFaceBox(id, key, compact = false, cls = "") {
    const now = model.visoFaceNow ? model.visoFaceNow(key) : undefined;
    if (now === null) return ""; // no persona
    return `<div id="${id}" class="persona-box${compact ? " compact" : ""}${cls ? " " + cls : ""}" data-key="${esc(key)}">${now === undefined ? '<p class="small muted persona-note">Reading the Viso persona…</p>' : visoFaceHtml(now, compact)}</div>`;
  }
  /**
   * HV-129, the owner's 6B: an account held with Viso is headed by its
   * persona (round picture, name, badges; Hive's name and key under them) on
   * its profile and Home's card, once the persona was read, checked and has a
   * name. Until then, or when it can't be, Hive's own head with the persona's
   * part (or why it isn't shown) under it.
   */
  const personaLeads = (v) => !!(v && v.status === "ok" && v.face && v.face.name);
  /** Home's account card head (`#home-head`): yours, persona first when it leads. */
  function homeHead() {
    const me = model.me, v = model.visoFaceNow ? model.visoFaceNow(me.key) : undefined;
    const viso = model.mode === "live" && model.account && model.account.kind === "viso";
    if (viso && personaLeads(v)) {
      const f = v.face, badges = personaBadges(f);
      const left = f.unchecked.length ? `<p class="small muted persona-note">Left out: ${f.unchecked.length === 1 ? "a part" : `${f.unchecked.length} parts`} of the persona this page couldn't check (${esc(f.unchecked.join(", "))}).</p>` : "";
      return `<div id="viso-face-home" class="persona-lead" data-persona="${esc(v.pk)}"><div class="row" style="flex-wrap:nowrap">${personaPic(f)}<div style="min-width:0"><strong class="wrap-any">${esc(f.name)}${personaChip(v.pk)}</strong><div class="small muted">Hive: ${esc(myName())} · <span class="mono" title="${esc(me.id)}">${esc(shortKey(me.id))}</span></div></div></div>
        ${badges ? `<div class="persona-badges">${badges}</div>` : ""}${left}</div>`;
    }
    return `<div class="row">${personAvatar(me, "md")}<div><strong>${esc(myName())}</strong><div class="mono muted small" title="${esc(me.id)}">${esc(shortKey(me.id))}</div></div></div>
      ${viso ? visoFaceBox("viso-face-home", me.key, true) : ""}`;
  }
  /** A profile's head (`#profile-head`): the key's hexagon, name, key and bio; persona first when it leads. */
  function profileHead({ key, id, name, bio, hiveBio, held }) {
    const v = held && model.visoFaceNow ? model.visoFaceNow(key) : undefined;
    const shownId = model.mode === "live" ? id : key;
    if (held && personaLeads(v)) {
      const f = v.face, badges = personaBadges(f);
      const plain = model.mode === "live" ? model.personName(key, { markYou: false }) : name;
      const note = `Checked by this page: the persona's signature for this account, and each badge. Hive's own name for this key: ${plain}.${f.bio && hiveBio ? ` Its Hive bio: “${hiveBio}”` : ""}`;
      return `<div id="viso-face" class="persona-lead stack" data-persona="${esc(v.pk)}">
        <div class="persona-lead-pic">${personaPic(f, "xl")}<span class="persona-lead-hex">${avatar(key, name, "md")}</span></div>
        <div><span class="persona-label">Viso persona</span><h1 style="margin:.15rem 0 0">${esc(f.name)}${personaChip(v.pk)}</h1>
          <div class="small muted">Hive account: ${model.mode === "live" ? personHtml(key) : esc(name)}</div><div class="mono small muted" style="word-break:break-all">${esc(shownId)}</div></div>
        ${badges ? `<div class="persona-badges" style="margin-top:0">${badges}</div>` : ""}
        <p class="wrap-any bio" style="white-space:pre-line">${f.bio ? esc(f.bio) : HiveMarkdown.linkify(bio)}</p>
        ${f.unchecked.length ? `<p class="small muted persona-note" style="margin:0">Left out: ${f.unchecked.length === 1 ? "a part" : `${f.unchecked.length} parts`} of the persona this page couldn't check (${esc(f.unchecked.join(", "))}).</p>` : ""}
        <p class="small muted persona-note wrap-any" style="margin:0;white-space:pre-line">${esc(note)}</p>
      </div>`;
    }
    return `${avatar(key, name, "lg")}
        <div><h1 style="margin:.5rem 0 0">${model.mode === "live" ? personHtml(key) : esc(name)}</h1><div class="mono small muted" style="word-break:break-all">${esc(shownId)}</div></div>
        <p class="wrap-any bio" style="white-space:pre-line">${HiveMarkdown.linkify(bio)}</p>
        ${held ? visoFaceBox("viso-face", key, false, "card card-pad") : ""}`;
  }
  /** The persona of `key` read (once a session): its head at `sel` drawn again by `draw`, if it still shows that key. */
  function showVisoHead(sel, key, draw) {
    if (!model.visoFace || model.visoFaceNow(key) !== undefined) return Promise.resolve();
    return model.visoFace(key).then(() => {
      const slot = $(sel);
      if (slot && slot.dataset.key === key) slot.innerHTML = draw();
    });
  }

  const shortSha = (sha) => esc(String(sha ?? "").slice(0, 7)); // escaped: ids come from pushes (HV-51)
  const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
  const pushes = (n) => `${n} ${n === 1 ? "push" : "pushes"}`;
  // HV-86: from this many listed pushes a keeper is told to compact (each is one fetch more for
  // a clone, and one more contract the network must keep: HV-107 lowered it from 100); from
  // COMPACT_URGENT_AT the hive is nearly full (512). The git helper uses the same numbers
  // (src/helper/remote.zig compact_hint_at). HV-116: a repository with a push stored in chunks is
  // compacted by storing again what came after its big push (`git hive compact`, and since HV-136
  // the page while that's small): it's told at COMPACT_HINT_BIG_AT, and of the command too (the
  // helper's compact_hint_big_at).
  const COMPACT_HINT_AT = 30, COMPACT_HINT_BIG_AT = 100, COMPACT_URGENT_AT = 450, MAX_PUSHES = 512;
  // HV-185: from this many branches and tags (H.MAX_REF_ENTRIES, a deleted one included), bytes of
  // them (H.MAX_REF_BYTES) or signed records of them (H.MAX_REFS) maintainers are told the
  // repository is running out of room for them. The git helper uses the same numbers
  // (src/helper/remote.zig refs_urgent_at, ref_bytes_urgent_at, ref_records_urgent_at).
  const REFS_URGENT_AT = 7680, REF_BYTES_URGENT_AT = 704 * 1024, REF_RECORDS_URGENT_AT = 480;
  // HV-116: the first git helper with `git hive compact`: the page names it with the command, so
  // nobody with an earlier helper is sent to a command it doesn't have
  const COMPACT_HELPER = "1.2.0";
  /** HV-116: where the page's own compaction can't act, the command that can. */
  const compactCommand = (id) => `<span${id ? ` id="${id}"` : ""}>From a full clone, <code>git hive compact</code> combines pushes of any size (Hive's git helper ${COMPACT_HELPER} or later): <a href="#/git">how</a>.</span>`;
  const hiveUrl = (h, ...rest) => (h.kind === "fgit" ? "#/f/" : "#/h/") + (h.kind === "fgit" ? [h.prefix, h.label, ...rest] : [h.owner, h.name, ...rest]).map(encodeURIComponent).join("/");
  const F = HiveFgit;
  /** "#/f/…" for a freenet-git URL (freenet:<prefix>/<label>), else null. */
  const fgitHash = (text) => { const u = F.parseUrl(text); return u ? "#/f/" + [u.prefix, u.label || u.prefix].map(encodeURIComponent).join("/") : null; };
  /** A link to { owner: hex key, name } (swarm_of, moved_to). */
  const hiveRefUrl = (r) => `#/h/${encodeURIComponent(model.mode === "live" ? FreenetClient.util.base58Encode(H.fromHex(r.owner)) : r.owner)}/${encodeURIComponent(r.name)}`;
  const pathUrl = (h, kind, branch, path) => hiveUrl(h, kind, branch, ...path.split("/").filter(Boolean));

  function relTime(unix) {
    const days = Math.floor((Date.now() / 1000 - unix) / 86400);
    if (days <= 0) return "today";
    if (days === 1) return "yesterday";
    if (days < 7) return `${days} days ago`;
    if (days < 30) return plural(Math.round(days / 7), "week") + " ago";
    if (days < 365) return plural(Math.round(days / 30), "month") + " ago";
    return plural(Math.round(days / 365), "year") + " ago";
  }

  const icon = (name, cls = "") => `<svg class="icon ${cls}"><use href="#i-${name}"/></svg>`;
  /** HV-129: Viso's own mark (index.html's #viso-mark, from Viso's viso-icon.svg), before a Viso button's label. */
  const visoMark = (mono = false) => `<svg class="viso-mark" aria-hidden="true"><use href="#viso-mark${mono ? "-mono" : ""}"/></svg>`; // mono: one colour, on a primary button
  /** HV-129: labels of dialog buttons that lead to Viso, which carry its mark. */
  const VISO_MARKED = { "Sign in with Viso": true, "Go to Viso": true };
  /** HV-129 step 4: "Hold this account with Viso", on Home's account card and your own profile (a Hive key's account only). */
  // HV-153: a two-line tile, so the mark is as tall as its two lines and the button says what it's for
  const switchVisoButton = () => `<button class="btn viso-tile" data-action="switch-viso"><svg class="viso-mark big" aria-hidden="true"><use href="#viso-mark"/></svg><span class="tile-text"><span class="tile-title">Hold with Viso</span><span class="tile-sub">Brings it back on any node</span></span></button>`;

  /**
   * HV-175: the note of a post's links being written after it (model.queueLinks): what it's
   * doing, how many posts wait, and Stop (what was put stays). Gone when none is left.
   */
  function drawLinksNote(jobs) {
    const el = $("#links-note");
    if (!el) return;
    const live = jobs.filter((j) => !j.stopped);
    el.hidden = !live.length;
    if (!live.length) { el.innerHTML = ""; return; }
    const j = live[0], more = live.length - 1;
    const step = j.repos > 1 ? ` <span class="muted">(repository ${Math.min(j.done + 1, j.repos)} of ${j.repos})</span>` : "";
    el.innerHTML = `<span class="links-text">${esc(j.note)}${step}${more ? ` <span class="muted">· ${more} more post${more === 1 ? "" : "s"} waiting</span>` : ""}</span><button class="btn small" data-action="stop-links" title="Stop listing your posts under Related in the threads they mention: the posts stay, and what was listed stays">Stop</button>`;
  }

  let toastTimer;
  /** A toast. `mood` "done" (Pip resting: a push finished) or "bad" (Pip worried beside it); one that starts "Couldn't" or "Can't" is bad. */
  function toast(text, mood = "") {
    const t = $("#toast");
    t.textContent = text;
    const m = mood || (/^(Couldn['’]t|Can['’]t|Failed)\b/.test(text) ? "bad" : "");
    t.classList.toggle("bad", m === "bad");
    t.classList.toggle("done", m === "done");
    t.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => t.classList.remove("show"), 3500);
  }

  /**
   * An in-page dialog (the page's sandbox may not allow window.confirm):
   * resolves to { label, value }, label "" if closed. The last label is the
   * primary button; put the safe choice first.
   */
  function dialog({ title, body = "", labels, input = null, inputValue = "", titleField = null, textarea = null, markdown: md = false, layout = "" }) {
    return new Promise((resolve) => {
      const overlay = document.createElement("div");
      overlay.className = "overlay";
      overlay.innerHTML = `<div class="dialog card card-pad" role="dialog" aria-modal="true">
        <h2>${esc(title)}</h2>${body}
        ${titleField !== null ? `<label class="small" for="dialog-title">Title</label><input type="text" id="dialog-title" value="${esc(titleField)}" maxlength="256" autocomplete="off" style="width:100%;margin-bottom:.5rem">` : ""}
        ${input ? `<input type="text" id="dialog-input" placeholder="${esc(input)}" value="${esc(inputValue)}" spellcheck="false" autocomplete="off" style="width:100%">` : ""}
        ${textarea !== null ? (md ? HiveMarkdown.editor("dialog-input", { value: textarea, rows: 8, label: title, submit: ".dialog .dialog-buttons .btn.primary" }) : `<textarea id="dialog-input" rows="8" style="width:100%">${esc(textarea)}</textarea>`) : ""}
        <div class="row dialog-buttons${layout ? ` ${layout}` : ""}">${labels.map((l, i) => `<button class="btn${i === labels.length - 1 ? " primary" : ""}" data-i="${i}">${VISO_MARKED[l] ? visoMark(i === labels.length - 1) : ""}${esc(l)}</button>`).join("")}</div>
      </div>`;
      const field = () => overlay.querySelector("#dialog-input");
      const done = (label) => {
        const value = field() ? field().value : "";
        const titled = overlay.querySelector("#dialog-title");
        overlay.remove();
        document.removeEventListener("keydown", onKey);
        resolve({ label, value, title: titled ? titled.value : null });
      };
      const onKey = (e) => {
        if (e.key === "Escape") done("");
        else if (e.key === "Enter" && input && e.target && e.target.id === "dialog-input") { e.preventDefault(); done(labels[labels.length - 1]); }
      };
      overlay.addEventListener("click", (e) => {
        const b = e.target.closest("button[data-i]");
        if (b) done(labels[Number(b.dataset.i)]);
        else if (e.target === overlay) done("");
      });
      document.addEventListener("keydown", onKey);
      document.body.append(overlay);
      (field() && field().type !== "hidden" ? field() : overlay.querySelector("button")).focus(); // a hidden field (HV-72's tag picker): the first button
    });
  }

  /**
   * HV-197: `live.init()`, asked again for as long as the key takeover doesn't finish (its
   * question missed, closed or refused): never demo mode, which would hide a key that's there.
   * Other errors are thrown, as before.
   */
  async function initRetrying(live) {
    for (;;) {
      try {
        return await live.init();
      } catch (err) {
        if (err.kind !== "takeover") throw err;
        const pill = $("#status");
        pill.textContent = "Key not moved yet";
        pill.title = err.message;
        let label = "";
        while (label !== "Try again") {
          ({ label } = await dialog({
            title: "Your Hive key hasn't come over yet",
            body: `<p>${esc(err.message)}</p><p>Your key is safe in the earlier version. Choose Try again, then confirm “Export my key” in your node's question: a node shows it in its own window over this page for 60 s.</p>`,
            labels: ["Try again"],
          }));
        }
        pill.textContent = "Connecting…";
      }
    }
  }

  // ---- HV-132: Pip, the coder bee ----------------------------------------
  // Pip shows Hive's moments: flying while the network works, resting when it's done,
  // writing by the comment box, worried beside an error (whose text stays plain red),
  // asleep in an empty list. An idle page is still: only a flying Pip moves.

  /** Reduced motion asked for: a flying Pip is drawn without its animations. */
  const stillMotion = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;
  /** Pip in a pose (a symbol in index.html: pip, pip-write, pip-worried, pip-sleep, logo-pip). A label makes it an image; else it's decoration. */
  const pip = (pose, cls = "", label = "") =>
    `<svg class="pip ${cls}"${label ? ` role="img" aria-label="${esc(label)}"` : ' aria-hidden="true"'}><use href="#${pose}"/></svg>`;
  /**
   * Pip flying, only while the network works: wings flapping and a small bob, in steps
   * (8 a second, as FC-127 found cheapest: the browser draws only when a step changes).
   * Inline, not a symbol, so the animations run wherever it's drawn. Under reduced
   * motion it is drawn still, and motionWatch stops any already drawn.
   */
  function pipFly(cls = "", label = "") {
    const still = stillMotion();
    const flap = still ? "" : '<animate attributeName="ry" values="14;8" dur="0.25s" calcMode="discrete" repeatCount="indefinite"/>';
    const bob = still ? "" : '<animateTransform attributeName="transform" type="translate" values="0 0;0 -2;0 -3;0 -2" dur="1s" calcMode="discrete" repeatCount="indefinite"/>';
    const wing = (cx, a) => `<ellipse cx="${cx}" cy="16" rx="9" ry="14" transform="rotate(${a} ${cx} 16)">${flap}</ellipse>`;
    return `<svg class="pip pip-flying ${cls}" viewBox="0 -4 60 68"${label ? ` role="img" aria-label="${esc(label)}"` : ' aria-hidden="true"'}><g>${bob}`
      + `<g style="filter:var(--pip-wing, url(#hv-cr))" fill="#fff" fill-opacity=".88" stroke="currentColor" stroke-width="2.5">${wing(15, -42)}${wing(45, 42)}</g>`
      + '<use href="#bee-body" width="60" height="64"/><use href="#pip-scarf" width="60" height="64"/><use href="#bee-face" width="60" height="64"/></g></svg>';
  }
  /** Reduced motion turned on while Pip flies: stop him (new drawings follow stillMotion). */
  function motionWatch() {
    if (typeof matchMedia !== "function") return;
    const mq = matchMedia("(prefers-reduced-motion: reduce)");
    const stop = () => { if (mq.matches) for (const a of document.querySelectorAll("svg.pip animate, svg.pip animateTransform")) a.remove(); };
    if (mq.addEventListener) mq.addEventListener("change", stop); else if (mq.addListener) mq.addListener(stop);
  }

  /** An empty list: Pip asleep in a cell. `mood` "fly" for a view still loading, "worried" for one that couldn't be read. */
  function emptyState(title, body, action = "", mood = "sleep") {
    const art = mood === "fly" ? pipFly("empty-pip") : mood === "worried" ? pip("pip-worried", "empty-pip") : '<svg aria-hidden="true"><use href="#sleepy-bee"/></svg>';
    return `<div class="empty">${art}<h2>${esc(title)}</h2><p>${body}</p>${action}</div>`;
  }

  const loading = (what) => `<div class="card">${emptyState("Buzzing…", `<span id="progress">${esc(what)}</span>`, "", "fly")}</div>`;
  let progressText = "";
  const setProgress = (text) => { progressText = text; const p = $("#progress"); if (p) p.textContent = text; };
  // Renders of #app, counted, and the navigation animation (#app.enter, or
  // #app.switch between tabs of one repository) put on with a new view's
  // first content rather than before it: the old page can stay up while the
  // new one loads (loadingSoon) and mustn't replay. Without MutationObserver
  // (the UI tests' stub DOM) the loader shows at once.
  let renders = 0, enterToken = 0, enterClass = "enter";
  const watching = typeof MutationObserver !== "undefined";
  if (watching) new MutationObserver(() => {
    renders++;
    if (enterToken && enterToken === renderToken) app.classList.add(enterClass);
    enterToken = 0;
  }).observe(app, { childList: true });

  // The Clone card's command stays one line that scrolls; an edge fades
  // while there's more of it that way (.clone-line.more-left/.more-right).
  function fadeEdges(line) {
    const pre = line.firstElementChild;
    if (!pre) return;
    const more = pre.scrollWidth - pre.clientWidth;
    line.classList.toggle("more-left", pre.scrollLeft > 1);
    line.classList.toggle("more-right", pre.scrollLeft < more - 1);
  }
  if (watching) {
    let queued = false;
    const fadeAll = () => {
      if (queued) return;
      queued = true;
      requestAnimationFrame(() => { queued = false; for (const l of document.querySelectorAll(".clone-line")) fadeEdges(l); });
    };
    new MutationObserver(fadeAll).observe(app, { childList: true, subtree: true });
    window.addEventListener("resize", fadeAll);
    if (document.fonts) document.fonts.ready.then(fadeAll);
    document.addEventListener("scroll", (e) => {
      const line = e.target.parentElement;
      if (line && line.classList && line.classList.contains("clone-line")) fadeEdges(line);
    }, true);
  }
  /**
   * The loading card, but only once `token`'s view has taken 250 ms without
   * rendering: a quick reload (a cached repository after Honey or Save)
   * swaps the page in place instead of blinking. Progress meanwhile is kept.
   */
  function loadingSoon(token, what) {
    progressText = what;
    if (!watching) { app.innerHTML = loading(what); return; }
    const seen = renders;
    setTimeout(() => { if (token === renderToken && renders === seen) app.innerHTML = loading(progressText); }, 250);
  }

  // ---- honeycomb activity graph ------------------------------------------

  function hexPath(cx, cy, r) {
    let d = "";
    for (let i = 0; i < 6; i++) {
      const a = (Math.PI / 180) * (60 * i - 90);
      d += `${i ? "L" : "M"}${(cx + r * Math.cos(a)).toFixed(2)} ${(cy + r * Math.sin(a)).toFixed(2)}`;
    }
    return d + "Z";
  }

  /** 52 weeks of hex cells, rows offset so they nest. `counts`: day index (0 = 364 days ago) -> n, or a seed for demo noise. */
  function honeycomb(counts, title) {
    const r = 5.6, w = Math.sqrt(3) * r, dy = 1.5 * r, weeks = 52;
    const rand = typeof counts === "string" ? rng(hash32(counts)) : null;
    let cells = "", total = 0;
    for (let wk = 0; wk < weeks; wk++) {
      const busy = rand ? (rand() < 0.15 ? 2 : rand() < 0.5 ? 1 : 0.4) : 1;
      for (let day = 0; day < 7; day++) {
        let n;
        if (rand) { n = Math.floor(rand() * 5 * busy * (day === 0 || day === 6 ? 0.35 : 1)); if (rand() < 0.3) n = 0; }
        else n = counts.get(wk * 7 + day) || 0;
        total += n;
        const level = n === 0 ? 0 : n < 2 ? 1 : n < 4 ? 2 : n < 6 ? 3 : 4;
        const cx = w / 2 + wk * w + (day % 2 ? w / 2 : 0);
        cells += `<path d="${hexPath(cx, r + day * dy, r * 0.88)}" fill="var(--cell-${level})" style="--w:${wk}"><title>${plural(n, "commit")}</title></path>`;
      }
    }
    const W = weeks * w + w / 2, Hh = 6 * dy + 2 * r;
    const legend = [0, 1, 2, 3, 4].map((l) => `<i style="background:var(--cell-${l})"></i>`).join("");
    return `<div class="card card-pad honeycomb">${pip("pip", "perch")}
      <h2 style="margin:0 0 .5rem">${esc(title(total))}</h2>
      <svg viewBox="0 0 ${W.toFixed(1)} ${Hh.toFixed(1)}" role="img" aria-label="Activity over the last year"><g filter="url(#hv-ci)">${cells}</g></svg>
      <div class="legend">Less ${legend} More</div>
    </div>`;
  }

  // ---- code highlighting and markdown ------------------------------------

  // the renderer and the editor live in markdown.js (HV-41): READMEs, .md files and posts
  const { markdown, highlight } = HiveMarkdown;

  const L = HiveLines;

  /**
   * Hive links in posts and READMEs: a short label, opened on
   * the viewer's own node, not the poster's. Owners show as their key's first
   * characters, not a profile name: a name is a claim (HV-52), and a link's
   * label has no room for the key chip. Links into the repository being viewed
   * leave out owner/name.
   */
  // Freenet sites known by name (HV-76): Pixie, and Hive itself (this page's own key)
  const SITES = { [PIXIE_SITE]: "Pixie" };
  try {
    const own = /^\/v[12]\/contract\/web\/([1-9A-HJ-NP-Za-km-z]{32,44})\//.exec(location.pathname);
    if (own) SITES[own[1]] = "Hive";
  } catch { /* no location: not in a browser */ }
  HiveMarkdown.setLinker((url) => {
    const h = currentHive;
    const here = h ? (h.kind === "fgit" ? { kind: "f", owner: h.prefix, name: h.label, defaultBranch: h.defaultBranch } : { kind: "h", owner: h.owner, name: h.name, defaultBranch: h.defaultBranch }) : null;
    // a freenet-git address (freenet:<prefix>/<label>) as its view here (HV-27)
    const fg = /^freenet:/i.test(url) ? fgitHash(url) : null;
    // any other Freenet link (HV-76): a River invite, Pixie, another site,
    // shortened and opened on the viewer's own node
    const link = L.shortLink(fg || url, here);
    if (!link) return fg ? null : L.nodeShort(url, SITES);
    const [kind, owner, name] = link.href.slice(2).split("?")[0].split("/").map((p) => { try { return decodeURIComponent(p); } catch { return ""; } });
    if (kind === "h" && !H.validName(name)) return null;
    if (kind === "f" && !new RegExp(`^${F.PREFIX}$`).test(owner)) return null;
    return link;
  });
  // pictures in markdown (HV-75): a Pixie link from any node shows from the
  // viewer's own node; another node address is a link; the web never loads
  HiveMarkdown.setImager((url) => {
    const pic = L.pixieImage(url);
    return pic ? { src: pic } : L.nodeLink(url) ? { node: true } : null;
  });

  // ---- references between threads (HV-99) --------------------------------
  //
  // "#f882559" in a post or a README is a thread of the repository being
  // viewed when it has one with that id start (else it stays text: a colour,
  // an id from elsewhere); "owner/name#f882559" is one of another repository,
  // linked by its id start: the view finds the thread when it opens
  // (`resolveThreadRoute`).

  /** A key as written in a link (base58 or hex), as hex, or null. */
  const keyOrNull = (owner) => { try { const k = model.keyOf(owner); return model.mode === "live" || k !== owner ? k : null; } catch { return null; } };
  const isHive = (h, owner, name) => !!h && h.kind !== "fgit" && name === h.name && (owner === h.owner || keyOrNull(owner) === h.ownerKey);
  /** The thread of h whose id is, or starts with, `id`; null when none or two. */
  function threadByStart(h, id) {
    if (!h || !/^[0-9a-f]{7,64}$/.test(id)) return null;
    const found = [...(h.buzz || []), ...(h.pollen || [])].filter((t) => t.id.startsWith(id));
    return found.length === 1 ? found[0] : null;
  }
  HiveMarkdown.setRefLinker(({ owner, name, id }) => {
    const h = currentHive;
    if (owner === null || isHive(h, owner, name)) {
      const th = threadByStart(h, id);
      if (th) return { href: hiveUrl(h, tabOf(th.kind), th.id), label: (owner === null ? "" : name) + "#" + shortId(th.id), title: th.title || "(untitled)" };
      if (owner === null) return null;
    }
    if (!H.validName(name) || !keyOrNull(owner)) return null;
    const who = owner.length > 8 ? owner.slice(0, 6) + "…" : owner;
    return { href: `#/h/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/buzz/${id}`, label: `${who}/${name}#${id.slice(0, 7)}`, title: `${owner}/${name}#${id}` };
  });

  /**
   * What a thread's text refers to (HiveMarkdown.refs), by text: posts don't
   * change, so a thread view scans each once per load.
   */
  const refCache = new Map();
  function refsOf(text) {
    if (!text) return [];
    let r = refCache.get(text);
    if (!r) {
      if (refCache.size >= 4000) refCache.clear();
      r = HiveMarkdown.refs(text);
      refCache.set(text, r);
    }
    return r;
  }
  /** Whether a text in h refers to thread th: "#<start>", "owner/name#<start>" or a link to it. */
  function mentions(h, th, text) {
    return refsOf(text).some((r) => {
      if (!r.url) return th.id.startsWith(r.id) && (r.owner === null || isHive(h, r.owner, r.name));
      const p = L.parseLink(r.url);
      if (!p || p.kind !== "h" || p.segs.length < 4 || !["buzz", "pollen"].includes(p.segs[2])) return false;
      return /^[0-9a-f]{7,64}$/.test(p.segs[3]) && th.id.startsWith(p.segs[3]) && isHive(h, p.segs[0], p.segs[1]);
    });
  }
  /**
   * Threads of h that mention th (HV-99), among those the page has read: an
   * entry the repository's list has but whose posts weren't read isn't
   * looked at, and nothing is read to find more.
   */
  function backlinksOf(h, th) {
    return [...(h.buzz || []), ...(h.pollen || [])]
      .filter((t) => t.id !== th.id && !t.indexOnly && [t.body, ...(t.posts || []).map((p) => p.body)].some((x) => mentions(h, th, x)))
      .sort((a, b) => HiveBuzz.order(a, b));
  }
  /**
   * HV-167: a thread's Related card. "Mentioned in": the threads whose posts name it, from the
   * list's links (every one, other repositories' too: a link is written with the post) and, for
   * mentions from before links, the threads read so far (HV-99). "Mentions": the threads it names,
   * from its own posts and the list's links. A link of this repository's shows only for a thread
   * the list has.
   */
  function backlinksCard(h, th) {
    const MAX = 12;
    const all = [...(h.buzz || []), ...(h.pollen || [])];
    const byId = new Map(all.map((t) => [t.id, t]));
    const local = (t) => `<a href="${hiveUrl(h, tabOf(t.kind), t.id)}" title="${esc(t.title || "(untitled)")}"><span class="mono">#${shortId(t.id)}</span> ${esc(t.title || "(untitled)")}</a>`;
    const away = (owner, name, id) => `<a href="#/h/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/buzz/${encodeURIComponent(id)}" title="${esc(`${owner}/${name}#${id}`)}">${personHtml(owner)}<span class="mono">/${esc(name)}#${esc(id.slice(0, 7))}</span></a>`;
    // HV-175: another repository's link only says where it's from (anyone can sign one naming any
    // thread there): its owner as a key, not a profile's name, under "Links say…", and the title
    // says whose word it is; nothing is read to check it
    const frag = (k) => (model.personParts ? model.personParts(k).frag : k.slice(0, 6));
    const said = (owner, name, id, signers) => `<a href="#/h/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/buzz/${encodeURIComponent(id)}" title="${esc(`A link signed by key ${signers.map(frag).join(", ")} says ${frag(owner)}…/${name}#${id.slice(0, 7)} mentions this thread. It's that key's word: open it to see.`)}"><span class="keyfrag solo"><span class="vh">key&nbsp;</span>${esc(frag(owner))}</span><span class="mono">/${esc(name)}#${esc(id.slice(0, 7))}</span></a>`;
    // HV-178: the list as setThreads took it (hides and bans across both instances of a part)
    const mods = h.indexParts ? model.newestMods(h) : null;
    const links = h.indexParts ? HiveThreads.linksOf(h.indexShown || h.indexParts, th.id, (k) => mods.banned.includes(k)) : { from: [], to: [] };
    // mentioned in: the list's links, then the threads read so far
    const from = new Map(), elsewhere = new Map();
    for (const r of links.from) {
      if (!r.from) { const t = byId.get(r.thread); if (t && t.id !== th.id) from.set(t.id, local(t)); }
      else if (!isHive(h, r.from.owner, r.from.name)) {
        const k = `${r.from.owner}/${r.from.name}#${r.thread}`;
        const x = elsewhere.get(k) || { r, signers: [] };
        if (!x.signers.includes(r.signer)) x.signers.push(r.signer);
        elsewhere.set(k, x);
      }
    }
    const claims = new Map([...elsewhere].map(([k, x]) => [k, said(x.r.from.owner, x.r.from.name, x.r.thread, x.signers)]));
    let scanned = false;
    for (const t of backlinksOf(h, th)) if (!from.has(t.id)) { from.set(t.id, local(t)); scanned = true; }
    // mentions: its own posts' references, and the list's links from it
    const to = new Map();
    for (const r of links.to) { const t = byId.get(r.to); if (t) to.set(t.id, local(t)); }
    for (const text of [th.body, ...(th.posts || []).map((p) => p.body)]) for (const r of refsOf(text)) {
      if (r.url) continue;
      if (r.owner === null || isHive(h, r.owner, r.name)) {
        const t = threadByStart(h, r.id);
        if (t && t.id !== th.id) to.set(t.id, local(t));
      } else {
        const owner = keyOrNull(r.owner);
        if (owner && H.validName(r.name)) to.set(`${owner}/${r.name}#${r.id}`, away(owner, r.name, r.id));
      }
    }
    if (!from.size && !to.size && !claims.size) return "";
    const row = (label, items, note = "") => {
      const list = [...items.values()];
      const more = list.length > MAX ? ` and ${list.length - MAX} more` : "";
      return `<div><span class="muted">${label}</span> ${list.slice(0, MAX).join(", ")}${more}${note}</div>`;
    };
    return `<div class="card card-pad small backlinks" id="thread-backlinks">${from.size ? row("Mentioned in", from, scanned ? ' <span class="muted">· among the threads read so far</span>' : "") : ""}${claims.size ? row("Other repositories' links say it's mentioned in", claims, ' <span class="muted">· their signers\' word</span>') : ""}${to.size ? row("Mentions", to) : ""}</div>`;
  }

  /**
   * A thread's address by its id start or under the other tab (HV-99: a
   * reference from another repository can't know either): the thread's own
   * address, or null when the repository has no one thread like that.
   */
  function resolveThreadRoute(h, tab, id) {
    if (h.thread(id)) {
      const th = h.thread(id);
      return tabOf(th.kind) === tab ? null : th;
    }
    return threadByStart(h, id);
  }

  /**
   * Pictures a README or .md file names from its repository (HV-75): read from
   * the commit the file is in, shown from blob: URLs. One URL per picture (by
   * its git id), kept while views use it and revoked once a view that doesn't
   * has shown (`dropImageUrls`).
   */
  const imageUrls = new Map(); // blob id -> { url, token }
  function repoImages(h, branch, dir) {
    const tip = h.store.commit(branch.target);
    return {
      dir,
      read(path) {
        const e = tip && h.store.lookup(tip.tree, path);
        if (!e || e.type !== "blob") return null;
        const data = h.store.blob(e.id);
        return data ? { id: e.id, data } : null;
      },
      url(file, type) {
        let kept = imageUrls.get(file.id);
        if (!kept) {
          if (typeof URL === "undefined" || typeof URL.createObjectURL !== "function") return null;
          imageUrls.set(file.id, kept = { url: URL.createObjectURL(new Blob([file.data], { type })) });
        }
        kept.token = renderToken;
        return kept.url;
      },
    };
  }
  function dropImageUrls(token) {
    for (const [id, kept] of imageUrls) {
      if (kept.token === token) continue;
      if (kept.url && typeof URL.revokeObjectURL === "function") URL.revokeObjectURL(kept.url);
      imageUrls.delete(id);
    }
  }

  const CODE_MAX_LINES = 20000;
  const fileLines = (text) => text.replace(/\n$/, "").split("\n");

  /**
   * A file's lines with numbers. `links`: a file view's table, whose numbers
   * select lines (HV-57): one delegated listener reads the row, so a 20,000-line
   * file gets no per-line handlers. `sel` ({ a, b }, already clamped) marks
   * the selected rows and puts the "⋯" chip by the first.
   */
  function codeTable(text, { links = false, sel = null } = {}) {
    const lines = fileLines(text);
    if (lines.length > CODE_MAX_LINES) {
      const past = sel ? ` ${esc(L.label(sel))} is past what Hive shows.` : "";
      return `<div class="card-pad muted">This file has ${lines.length} lines; Hive shows up to 20,000.${past}</div>`;
    }
    const row = (l, i) => {
      const n = i + 1, on = sel && n >= sel.a && n <= sel.b;
      const cls = on ? ` class="sel${n === sel.a ? " first" : ""}${n === sel.b ? " last" : ""}"` : "";
      return `<tr${cls}><td class="ln">${on && n === sel.a ? lineChip(sel) : ""}${n}${on ? '<span class="vh"> selected</span>' : ""}</td><td>${highlight(l)}</td></tr>`;
    };
    return `<div class="code${links ? " lines" : ""}"><table>${lines.map(row).join("")}</table></div>`;
  }

  /** The "⋯" chip beside the first selected line: Copy link, Copy link to the branch, Clear selection. */
  const lineChip = (sel) => `<button type="button" class="line-chip" data-action="line-menu" aria-haspopup="menu" aria-expanded="false" aria-label="${esc(L.spoken(sel))}: link options">⋯</button>`;

  // READMEs and .md files have no size limit (a push goes up to 20 MiB):
  // above 256 KiB one isn't formatted, with a note (HV-47); its lines show
  // numbered instead (HV-57)
  const MARKDOWN_MAX = 256 * 1024;
  function markdownFile(f, table = { links: false }, images = null) {
    if (f.data.length <= MARKDOWN_MAX) return `<div class="markdown">${markdown(f.text, images)}</div>`;
    return `<div class="card-pad muted">This file is ${formatBytes(f.data.length)}; Hive formats markdown up to 256 KiB.</div>${codeTable(f.text, table)}`;
  }

  /**
   * Saves bytes as a file (HV-19). The node's sandbox allows downloads; a link
   * with `download` is one the node's link handler leaves alone (DESIGN.md,
   * "Downloads from the sandbox").
   */
  function saveFile(name, bytes) {
    const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.setAttribute("data-freenet-no-intercept", "");
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 60000);
  }

  const formatBytes = (n) => (n < 1024 ? `${n} bytes` : n < 1 << 20 ? `${(n / 1024).toFixed(1)} KiB` : `${(n / (1 << 20)).toFixed(1)} MiB`);

  // ---- meadow (home) ------------------------------------------------------

  /** "archived" or "moved" (HV-20), as a pill; empty for an active hive. */
  const retiredPill = (h) => (h.movedTo ? '<span class="pill archived">moved</span>' : h.archived ? '<span class="pill archived">archived</span>' : "");
  /** Active hives first, moved and archived ones after (HV-20). */
  const activeFirst = (hives) => [...hives.filter((h) => !h.movedTo && !h.archived), ...hives.filter((h) => h.movedTo || h.archived)];

  /** The shared honey count (HV-15), "N+" once the jar is full; null when it isn't known. */
  const honeyCount = (h) => (h.honeyCount == null ? null : `${h.honeyCount}${h.honeyFull ? "+" : ""}`);

  function hiveCard(h) {
    const s = h.stats, honey = honeyCount(h);
    return `<a class="hive-card card" href="${hiveUrl(h)}">
      <div class="row" style="flex-wrap:nowrap">${avatar(h.ownerKey, h.ownerName, "sm")}<h3 class="hc-title"><span class="hc-owner muted">${personHtml(h.ownerKey, h.owner, IN_PATH)}</span><strong class="hc-name">${esc(h.name)}</strong></h3>${retiredPill(h)}</div>
      <p class="muted small wrap-any" style="margin:.4rem 0 0">${h.pending ? "Reading it from the network…" : esc(h.description)}</p>
      ${s || honey !== null ? `<div class="hive-meta">${h.lang ? `<span><i class="lang-dot" style="background:${{ Zig: "#f7a41d", CSS: "#663399", JavaScript: "#f1e05a" }[h.lang] || "#aaa"}"></i>${esc(h.lang)}</span>` : ""}${honey !== null ? `<span title="Honey: like a star. Anyone can make keys, so it's a hint, not a rank.">${icon("pot", "pot")} ${honey}</span>` : ""}${s ? `<span>${plural(s.swarms, "fork")}</span>` : ""}</div>` : ""}
    </a>`;
  }

  const hiveRow = (h) => `<li>${avatar(h.ownerKey, h.ownerName, "sm")}<a href="${hiveUrl(h)}">${personHtml(h.ownerKey, h.owner, IN_PATH)} / <strong>${esc(h.name)}</strong></a>${retiredPill(h)}</li>`;
  /** HV-71: a saved freenet-git repository, after the Hive ones: no hive, honey or profile, only its repo contract. */
  const repoRow = (r) => `<li>${avatar(r.ownerKey || r.prefix, r.name, "sm")}<span class="wrap-any" style="min-width:0"><a href="${hiveUrl(r)}" ${r.description && !r.missing ? `title="${esc(r.description)}"` : ""}><span class="mono">${esc(r.prefix)}</span> / <strong>${esc(r.name)}</strong></a> <span class="pill">freenet-git</span>${r.missing ? '<br><span class="muted small">(not found on the network)</span>' : ""}</span></li>`;
  const hiveList = (hives, none, repos = []) => hives.length || repos.length
    ? `<ul class="list">${activeFirst(hives).map(hiveRow).join("")}${repos.map(repoRow).join("")}</ul>`
    : `<div class="card-pad muted small">${none}</div>`;

  async function meadow(token) {
    loadingSoon(token, "Gathering your repositories…");
    refreshNamesOnce(); // HV-77 6: in the background; signs only where a listing's name is stale
    // HV-67: from the keeper's lists and what this page read before, at once; the summaries the
    // network has to send fill in after
    if (model.quickSummaries) {
      const [qm, qt, qf] = await Promise.all([model.quickSummaries("hives"), model.quickSummaries("tended"), model.quickSummaries("fgit")]);
      if (token !== renderToken) return;
      meadowView(qm.items, qt.items.concat(qf.items));
      if (qm.stale || qt.stale || qf.stale) {
        // HV-93: the inbox's first read after Home has shown and its summaries came (not competing with them)
        viewLater(token, Promise.all([model.myHives(), model.tendedHives(), model.savedRepos()]).finally(() => { if (token === renderToken) startInbox("load"); }).then(([mine, tended, repos]) => {
          if (token !== renderToken) return;
          // the view again, keeping what was typed: the open box, and (HV-124) the device
          // form's key and name, which a refresh landing mid-paste used to empty
          const kept = ["#pair-key", "#pair-name", "#runner-key"].map((sel) => {
            const el = $(sel);
            return { sel, typed: el ? el.value : "", focused: !!el && document.activeElement === el };
          });
          meadowView(mine, tended.concat(repos));
          for (const k of kept) {
            const again = $(k.sel);
            if (again && k.typed) { again.value = k.typed; if (k.focused && again.focus) again.focus(); }
          }
        }, () => {}));
      } else startInbox("load");
      return;
    }
    const [mine, tended, repos] = await Promise.all([model.myHives(), model.tendedHives(), model.savedRepos()]);
    const all = model.mode === "demo" ? await model.allHives() : [];
    if (token !== renderToken) return;
    meadowView(mine, tended.concat(repos), all);
    startInbox("load");
  }

  function meadowView(mine, saved, all = []) {
    const me = model.me;
    const repos = saved.filter((h) => h.kind === "fgit");
    const others = saved.filter((h) => h.kind !== "fgit" && h.ownerKey !== me.key);

    // HV-147: the main column is tabs (the owner's E): Inbox, Repositories, Saved and, with a key
    // on a live node, Devices, Runners and Kept online; the side keeps only the account card
    const node = model.mode === "live" && !!me.key;
    const shown = HOME_TABS.filter(([t]) => (t === "inbox" || t === "decisions" ? !!model.inbox : NODE_TABS.includes(t) ? node : true)).map(([t]) => t);
    const tab = homeTabNow(shown);
    let repoBody;
    const pointer = `<div class="row home-tools"><p class="small muted">To open any repository, paste its link or <code>owner/name</code> in the box at the top (<kbd>/</kbd>), or explore the meadow, where owners list theirs.</p>
        <a class="btn" href="#/explore">Explore</a>${me.key || model.mode === "demo" ? '<a class="btn primary" href="#/new">New repository</a>' : ""}</div>`;
    if (model.mode === "demo") {
      const feed = [];
      for (const h of model.hives) for (const c of h.log(h.branch(), 3)) feed.push({ c, h });
      feed.sort((a, b) => b.c.committer.time - a.c.committer.time);
      repoBody = `${pointer}${mine.length ? `<div class="hive-grid">${activeFirst(mine).map(hiveCard).join("")}</div>` : ""}
        ${honeycomb(me.key, (n) => `${n} contributions in the last year`)}
        <div class="card"><div class="card-head"><strong>Activity</strong><span class="muted small">recent pushes</span></div>
          <ul class="list">${feed.slice(0, 8).map(({ c, h }) => `<li>${commitAvatar(h, c.author, { obj: c })}<span>${commitName(h, c.author, { obj: c })} pushed <a href="${hiveUrl(h, "commit", c.id)}">${esc(c.title)}</a> to <a href="${hiveUrl(h)}">${esc(h.id)}</a></span><span class="spacer"></span><span class="muted small">${relTime(c.committer.time)}</span></li>`).join("")}</ul></div>
        <h2 class="section-title" style="margin-top:1.75rem">Most honey</h2>
        <div class="hive-grid">${[...all].sort((a, b) => b.honeyCount - a.honeyCount).map(hiveCard).join("")}</div>`;
    } else {
      repoBody = `${pointer}${upgradeChecklist(mine)}${mine.length ? `<div class="hive-grid">${activeFirst(mine).map(hiveCard).join("")}</div>`
        : `<div class="card">${emptyState("No hives yet", me.key ? "Create your first repository, then push to it with git." : "Repositories you create show here. Set up an account to make one.", me.key ? `<a class="btn primary" href="#/new">New repository</a>` : "")}</div>`}`;
    }
    const savedBody = `<p class="small muted home-note">Repositories you saved: Save on a repository's page adds one here.</p>
      ${others.length ? `<div class="hive-grid">${activeFirst(others).map(hiveCard).join("")}</div>` : ""}
      ${repos.length ? `<div class="card" id="saved-repos"><div class="card-head"><strong>freenet-git</strong><span class="muted small">repositories pushed with freenet-git</span></div>${hiveList([], "", repos)}</div>` : ""}
      ${others.length || repos.length ? "" : '<div class="card card-pad muted small">Nothing saved yet. Save a repository from its page to find it here.</div>'}`;
    const count = (n) => `<span class="count">${n}</span>`;
    const bodies = {
      inbox: [inboxCard(), inboxTabCount()],
      decisions: [decisionsCard(), decisionsTabCount()], // HV-192
      repositories: [repoBody, model.mode === "demo" || me.key ? count(mine.length) : ""],
      saved: [savedBody, count(others.length + repos.length)],
      devices: [devicesCard(), ""],
      runners: [runnersCard(), ""],
      kept: [keptCard(), ""],
    };
    const label = Object.fromEntries(HOME_TABS);
    app.innerHTML = `<div class="grid-meadow">
      <aside class="stack">
        ${!me.key ? `<div class="card card-pad" id="no-account">
          <strong>No account on this node yet</strong>
          <p class="small muted" style="margin:.4rem 0 0">You can read everything without one. To create repositories, push, comment or give honey, make an account, or bring yours back: a Hive key's backup, or Viso.</p>
          <button class="btn primary" style="margin-top:.6rem" data-action="account">Set up an account</button>
        </div>` : `<div class="card card-pad">
          <div id="home-head" data-key="${esc(me.key)}">${homeHead()}</div>
          ${model.mode === "live" ? `<p class="small muted" style="margin:.6rem 0 0">Your key lives on your own node. Share it so owners can make you a maintainer.</p><button class="btn" style="margin-top:.5rem" data-action="copy-text" data-text="${esc(me.id)}">Copy your key</button>
          ${model.account && model.account.kind === "viso"
    ? `<p class="small muted" style="margin:.8rem 0 0" id="viso-account">${HiveViso.switched(model.account.cert, me.key)
      ? "This account is held with Viso: signing in with Viso brings it back on any node, from an encrypted copy of its key on the network. Your Viso seed is what opens it: keep that seed safe, in Viso."
      : "This account is held with Viso: its key is made from your Viso seed, which is its only backup. Keep that seed safe, in Viso."}</p>
          <div id="viso-destroyed" data-key="${esc(me.key)}">${visoDestroyedHtml()}</div>
          <div class="btn-group" style="margin-top:.5rem"><button class="btn" data-action="restore-key">Restore a key</button></div>`
    : `<p class="small muted" style="margin:.8rem 0 0">If this node's data is lost, so is the key, and with it your repositories. Keep a backup, or hold the account with Viso.</p>
          <div class="btn-group" style="margin-top:.5rem"><button class="btn" data-action="backup-key" title="Back up your key">Back up</button><button class="btn" data-action="restore-key" title="Restore a key">Restore</button></div>
          <div style="margin-top:.6rem">${switchVisoButton()}</div>`}` : ""}
        </div>`}
      </aside>
      <section class="stack">
        <nav class="tabs home-tabs" id="home-tabs" role="tablist" aria-label="Home">${shown.map((t) => `<a role="tab" id="home-tab-${t}" href="#/?tab=${t}" data-action="home-tab" data-tab="${t}" aria-controls="home-panel-${t}" aria-selected="${t === tab}" tabindex="${t === tab ? 0 : -1}" class="${t === tab ? "active" : ""}">${label[t]}<span class="tab-count" id="home-count-${t}">${bodies[t][1]}</span></a>`).join("")}</nav>
        ${shown.map((t) => `<div class="home-panel" role="tabpanel" id="home-panel-${t}" aria-labelledby="home-tab-${t}"${t === tab ? "" : " hidden"}>${bodies[t][0]}</div>`).join("")}
      </section>
    </div>`;
    const tabs = $("#home-tabs");
    if (tabs) tabs.onkeydown = (e) => homeTabKey(e, shown);
    if (node) { showDevices(); showRunners(); showKept(); }
    if (model.mode === "live" && me.key && model.account && model.account.kind === "viso") {
      showVisoHead("#home-head", me.key, homeHead).catch(() => {});
      // HV-162: the persona destroyed in Viso: warned, with the way out, once it's read
      if (model.visoFace) model.visoFace(me.key).then(() => {
        const slot = $("#viso-destroyed");
        if (slot && slot.dataset.key === me.key) slot.innerHTML = visoDestroyedHtml();
      }, () => {});
    }
  }

  /**
   * HV-197: after a Hive release, Home's Repositories tab says what's left to do once: your key
   * (carried over at the start, when it was in an earlier version) and your repositories still in
   * an earlier release's contracts, with Move all. Nothing when nothing's left.
   */
  function upgradeChecklist(mine) {
    const older = mine.filter((h) => h.olderVersion && !h.pending);
    if (!older.length || !model.me.key) return "";
    return `<div class="card card-pad small" id="upgrade-checklist" style="margin-bottom:1rem">
      <strong>After Hive's update</strong>
      <ol style="margin:.4rem 0 .6rem 1.2rem;padding:0">
        <li>Your Hive key: ${model.keyCameOver ? "it came over from the earlier version of Hive on this node. Done." : "in this version. Done."}</li>
        <li>${older.length === 1 ? "One of your repositories is" : `${older.length} of your repositories are`} still in an earlier version of Hive's contracts: ${older.map((h) => `<a href="${hiveUrl(h)}">${esc(h.name)}</a>`).join(", ")}. Move them so new pushes and settings reach them. A git push moves one too.</li>
      </ol>
      <button class="btn primary" data-action="move-all">Move all</button>
    </div>`;
  }

  /**
   * HV-162: Home's warning when your account's Viso persona was destroyed in Viso (its
   * record's signed marker, checked): signing in with Viso can't bring the account back,
   * so its key is backed up, or the account held with another persona (model.backupKey
   * and startSwitch allow both then). Only "destroyed": a record that didn't come may be
   * a slow network.
   */
  function visoDestroyedHtml() {
    const me = model.me, v = model.visoFaceNow ? model.visoFaceNow(me.key) : undefined;
    if (!v || v.status !== "destroyed" || !model.account || model.account.kind !== "viso" || v.pk !== model.account.cert.pk) return "";
    return `<div class="banner" id="viso-destroyed-warning" role="alert" style="margin:.8rem 0 0">
      <span class="small"><strong>Your Viso persona was destroyed.</strong> Signing in with Viso can't bring this account back any more, so it lives only in this node's data. Back up its key now, or hold it with another persona.</span>
      <div class="btn-group"><button class="btn primary" data-action="backup-key">Back up your key</button><button class="btn" data-action="switch-viso">Hold with another persona</button></div>
    </div>`;
  }

  // ---- Home's tabs (HV-147) --------------------------------------------------------

  const HOME_TABS = [["inbox", "Inbox"], ["decisions", "Decisions"], ["repositories", "Repositories"], ["saved", "Saved"], ["devices", "Devices"], ["runners", "Runners"], ["kept", "Kept online"]];
  const NODE_TABS = ["devices", "runners", "kept"];
  const HOME_TAB_KEY = "hive.homeTab";
  // the tab last chosen, kept where the page can keep it: the keeper's prefs on a node (its
  // sandboxed page has no storage, see theme.js), else localStorage; `homeTabPick` is this visit's
  // choice, so Home drawn again (fresh summaries) stays on it even under another ?tab=
  let homeTabSaved = null, homeTabPick = null;
  const homeTabOk = (t) => HOME_TABS.some(([x]) => x === t);
  function rememberedHomeTab() {
    if (homeTabSaved) return homeTabSaved;
    try { const t = globalThis.localStorage && localStorage.getItem(HOME_TAB_KEY); return homeTabOk(t) ? t : null; } catch { return null; }
  }
  /** The tab Home opens on: this visit's pick, then ?tab=, then the remembered one, else Repositories. */
  function homeTabNow(shown) {
    const asked = (/(?:^|&)tab=([a-z]+)(?:&|$)/.exec(L.splitHash(location.hash).query) || [])[1];
    const pick = homeTabPick && homeTabPick.hash === location.hash ? homeTabPick.tab : null;
    return [pick, asked, rememberedHomeTab(), "repositories"].find((t) => t && shown.includes(t));
  }
  /** Shows one tab's panel (the others stay drawn, hidden: what's typed in them stays) and remembers it. */
  function chooseHomeTab(tab, focus = false) {
    const el = $(`#home-tab-${tab}`);
    if (!el || !homeTabOk(tab)) return;
    homeTabPick = { hash: location.hash, tab };
    for (const [t] of HOME_TABS) {
      const a = $(`#home-tab-${t}`), panel = $(`#home-panel-${t}`);
      if (!a || !panel) continue;
      const on = t === tab;
      a.className = on ? "active" : "";
      a.setAttribute("aria-selected", String(on));
      a.setAttribute("tabindex", on ? "0" : "-1");
      panel.hidden = !on;
    }
    if (focus && el.focus) el.focus();
    if (el.scrollIntoView) el.scrollIntoView({ block: "nearest", inline: "nearest" });
    if (homeTabSaved === tab || (!homeTabSaved && rememberedHomeTab() === tab)) return;
    if (model.mode === "live" && model.setPref) {
      homeTabSaved = tab;
      model.setPref("home-tab", tab).catch(() => {});
    } else try { localStorage.setItem(HOME_TAB_KEY, tab); } catch { /* no storage: this visit only */ }
  }
  /** The tablist's keys: Left and Right move to the next tab and open it, Home and End to the ends. */
  function homeTabKey(e, shown) {
    const at = shown.indexOf(e.target && e.target.dataset ? e.target.dataset.tab : "");
    if (at < 0) return;
    const to = { ArrowRight: at + 1, ArrowLeft: at - 1, Home: 0, End: shown.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    chooseHomeTab(shown[(to + shown.length) % shown.length], true);
  }
  /** A tab's count, once its read answered (nothing after a failed read). */
  function setHomeCount(tab, n) {
    const el = $(`#home-count-${tab}`);
    if (el) el.innerHTML = n == null ? "" : `<span class="count">${n}</span>`;
  }
  /** The Inbox tab's count: unread threads, and the mentions among them. */
  function inboxTabCount() {
    const st = model.inbox ? model.inbox() : null;
    if (!st || !st.items.length) return "";
    const mentions = st.items.filter((x) => x.mention).length;
    return `<span class="count">${st.items.length}</span>${mentions ? `<span class="count mention" title="${plural(mentions, "mention")}">@${mentions}</span>` : ""}`;
  }

  // ---- the inbox (HV-93): what's new in the repositories you watch ----------------

  let inboxBusy = false, inboxError = "";
  const onHome = () => /^#?\/?$/.test(L.splitHash(location.hash).route);
  /** "just now", "12 min ago", "3 h ago", then relTime's days. */
  function agoShort(unix) {
    const s = Date.now() / 1000 - unix;
    if (s < 90) return "just now";
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return relTime(unix);
  }
  const INBOX_VERBS = { comment: "commented", close: "closed it", reopen: "reopened it", merge: "merged it", issue: "opened it", pollen: "opened it" };

  function inboxRow(x) {
    const url = hiveUrl({ owner: x.owner, name: x.name }, tabOf(x.kind), x.id);
    const what = `${byHtml(x.by)} ${INBOX_VERBS[x.what] || "posted"}${x.count > 1 ? ` <span class="muted">(${x.count} new posts)</span>` : ""}`;
    return `<li class="inbox-item${x.mention ? " mention" : ""}" data-thread="${esc(x.id)}">
      <span class="pill kind">${x.kind === "pollen" ? "pull request" : "issue"}</span>
      <span class="inbox-what"><a href="${url}" class="wrap-any"><strong>${esc(x.title)}</strong></a>
        <span class="muted small" style="display:block">${personHtml(x.ownerKey, x.owner, IN_PATH)} / ${esc(x.name)} · ${what} · ${agoShort(x.time)}</span></span>
      ${x.mention ? '<span class="pill mention" title="Someone wrote @ and the start of your key, or your name">mentioned you</span>' : ""}
      <button class="btn small" data-action="inbox-read" data-owner="${esc(x.ownerKey)}" data-name="${esc(x.name)}" data-id="${esc(x.id)}" title="Mark read" aria-label="Mark read: ${esc(x.title)}">✓</button>
    </li>`;
  }

  /** The inbox card's insides, from what the model last read. */
  function inboxInner() {
    const st = model.inbox ? model.inbox() : null;
    const n = st ? st.items.length : 0;
    const mentions = st ? st.items.filter((x) => x.mention).length : 0;
    const status = inboxBusy ? "checking…" : st ? `checked ${agoShort(st.at / 1000)}` : "";
    const head = `<div class="card-head"><strong>Inbox</strong>${n ? ` <span class="count" id="inbox-count">${n}</span>` : ""}${mentions ? ` <span class="pill mention">${plural(mentions, "mention")}</span>` : ""}<span class="muted small">${status}</span><span class="spacer"></span>
      ${n ? '<button class="btn" data-action="inbox-read-all">Mark all read</button>' : ""}<button class="btn" data-action="inbox-refresh" ${inboxBusy ? "disabled" : ""}>Refresh</button></div>`;
    const watched = st ? `${st.watched} ${st.watched === 1 ? "repository" : "repositories"} you watch` : "";
    const more = st && st.more ? ` The first ${st.watched} were checked; ${st.more} more aren't. Stop watching some on their pages.` : "";
    const problems = st && st.problems.length ? `<div class="card-pad muted small">Couldn't read ${st.problems.map(esc).join("; ")}.</div>` : "";
    const err = inboxError ? `<div class="card-pad small" style="color:var(--sting)">${esc(inboxError)}</div>` : "";
    const body = !st ? `<div class="card-pad muted small">${inboxBusy ? "Checking the repositories you watch…" : "Your repositories and saved ones show here when someone opens an issue or a pull request, replies, or mentions you."}</div>`
      : !n ? `<div class="card-pad muted small">Nothing new in the ${watched}.${more}</div>`
      : `<ul class="list inbox" id="inbox-list">${st.items.map(inboxRow).join("")}</ul>${more ? `<div class="card-pad muted small">${more.trim()}</div>` : ""}`;
    return head + body + problems + err;
  }

  const inboxCard = () => (model.inbox ? `<div class="card" id="inbox-card">${inboxInner()}</div>` : "");
  function fillInbox() {
    if (!onHome()) return;
    const el = $("#inbox-card");
    if (el) el.innerHTML = inboxInner();
    const n = $("#home-count-inbox");
    if (n) n.innerHTML = inboxTabCount();
    const d = $("#decisions-card"); // HV-192: read with the inbox
    if (d) d.innerHTML = decisionsInner();
    const dn = $("#home-count-decisions");
    if (dn) dn.innerHTML = decisionsTabCount();
  }

  // ---- decisions (HV-192): the choices waiting for you, read with the inbox ------------

  /** The Decisions tab's count: decisions waiting for an answer. */
  function decisionsTabCount() {
    const st = model.inbox ? model.inbox() : null;
    return st && st.decisions && st.decisions.length ? `<span class="count">${st.decisions.length}</span>` : "";
  }

  function decisionRow(x) {
    const url = hiveUrl({ owner: x.owner, name: x.name }, "buzz", x.id);
    const rec = x.recommended !== null ? ` · recommended: <strong class="words">${esc(x.recommended)}</strong>` : "";
    const by = x.proposedBy ? ` · proposed by ${personHtml(x.proposedBy)}` : "";
    return `<li class="decision-item" data-thread="${esc(x.id)}">
      <span class="pill impact-${x.impact}">${x.impact}</span>
      <span class="inbox-what"><a href="${url}" class="wrap-any"><strong>${esc(x.title)}</strong></a>
        <span class="muted small" style="display:block">${personHtml(x.ownerKey, x.owner, IN_PATH)} / ${esc(x.name)} · ${plural(x.options.length, "option")}${rec}${by} · asked ${agoShort(x.time)}</span></span>
    </li>`;
  }

  /** The Decisions card's insides: the decisions in the repositories you keep, major first, then the oldest. */
  function decisionsInner() {
    const st = model.inbox ? model.inbox() : null;
    const list = st && st.decisions || [];
    const status = inboxBusy ? "checking…" : st ? `checked ${agoShort(st.at / 1000)}` : "";
    const head = `<div class="card-head"><strong>Decisions</strong>${list.length ? ` <span class="count">${list.length}</span>` : ""}<span class="muted small">${status}</span><span class="spacer"></span><button class="btn" data-action="inbox-refresh" ${inboxBusy ? "disabled" : ""}>Refresh</button></div>`;
    const note = '<div class="card-pad muted small">Issues that ask the owner or a maintainer to choose: yours and your agents\', and those you took up, in the repositories you keep and watch. Answer one on its page.</div>';
    const body = !st ? `<div class="card-pad muted small">${inboxBusy ? "Checking the repositories you watch…" : "Decisions waiting for you show here."}</div>`
      : !list.length ? `<div class="card-pad muted small">No decisions waiting for you.</div>`
      : `<ul class="list inbox" id="decision-list">${list.map(decisionRow).join("")}</ul>`;
    return head + body + (st ? note : "");
  }

  const decisionsCard = () => (model.inbox ? `<div class="card decisions-card" id="decisions-card">${decisionsInner()}</div>` : "");

  /**
   * Reads the inbox if the model may (HiveInbox: the first Home, then the
   * Refresh button or the tab coming back, at most once per 5 minutes), in
   * the background, and shows it when done.
   */
  async function startInbox(reason) {
    if (!model.refreshInbox || inboxBusy) return;
    const st = model.inbox();
    if (st && (reason === "load" || Date.now() < model.inboxNextAt())) return;
    inboxBusy = true;
    inboxError = "";
    fillInbox();
    try { await model.refreshInbox({ reason }); } catch (e) { inboxError = `The inbox couldn't be read: ${e.message}`; }
    inboxBusy = false;
    fillInbox();
  }

  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") { if (model.flushMarks) model.flushMarks().catch(() => {}); return; }
    if (onHome()) startInbox("visible");
  });

  // ---- devices (HV-79): a computer's git helper signs as you ---------------------

  function devicesCard() {
    return `<div class="home-split" id="devices-card">
      <div class="card"><div class="card-head"><strong>Devices</strong><span class="muted small">git on these pushes as you</span></div>
        <ul class="list" id="device-list"><li class="muted small">Loading…</li></ul></div>
      <div class="card card-pad">
        <strong class="card-title">Pair a computer</strong>
        <p class="small muted" style="margin:.4rem 0 0">Pair a computer with your key so git pushes from it as you. On that computer, run <code>git hive pair</code> and paste the key it prints. Your node asks you to confirm.</p>
        <form id="pair-form" class="stack" style="gap:.4rem;margin-top:.6rem">
          <input type="text" id="pair-key" placeholder="Device key (git hive pair)" spellcheck="false" autocomplete="off">
          <div class="row" style="flex-wrap:nowrap"><input type="text" id="pair-name" placeholder="Name, such as MacBook" maxlength="64" autocomplete="off"><button class="btn">Pair</button></div>
        </form>
        <div class="error small" id="pair-error" style="color:var(--sting);margin-top:.4rem"></div>
      </div>
    </div>`;
  }

  /** Fills the Devices card from the keeper, and sets up its form. */
  async function showDevices() {
    const form = $("#pair-form");
    if (form) form.onsubmit = async (e) => {
      e.preventDefault();
      const err = $("#pair-error");
      err.textContent = "";
      try {
        await model.pairDevice($("#pair-key").value, $("#pair-name").value);
        $("#pair-key").value = "";
        $("#pair-name").value = "";
        toast("Paired: git on that computer now pushes as you.");
        showDevices();
      } catch (ex) { err.textContent = /not approved/.test(ex.message) ? "Cancelled: nothing was paired." : ex.message; }
    };
    let devices;
    try { devices = await model.devices(); } catch (ex) { devices = null; }
    const list = $("#device-list");
    if (!list) return;
    setHomeCount("devices", devices === null ? null : devices.length);
    list.innerHTML = devices === null ? `<li class="muted small">Your node didn't say which devices are paired.</li>`
      : devices.length === 0 ? `<li class="muted small">None paired.</li>`
      : devices.map((d) => `<li data-device="${esc(d.key)}"><span><strong>${esc(d.label)}</strong><div class="mono muted small" title="${esc(d.id)}">${esc(shortKey(d.id))}</div>${d.signsCommits ? `<div class="small muted signs-commits">Signs commits as you (<code>git hive signing</code>)</div>` : ""}</span><span class="spacer"></span>${d.signsCommits ? `<button class="btn" data-action="revoke-signing" data-key="${esc(d.key)}" data-label="${esc(d.label)}" title="Git there asks again before it signs a commit">Stop signing</button>` : ""}<button class="btn" data-action="unpair-device" data-key="${esc(d.key)}" data-label="${esc(d.label)}">Remove</button></li>`).join("");
  }

  // ---- HV-130 step 4: your CI runners, linked both ways ----------------------------

  function runnersCard() {
    return `<div class="card card-pad" id="runners-card">
      <div class="row"><strong>My runners</strong><span class="spacer"></span><button class="btn" data-action="refresh-runners" title="Read the runners' cards again, after hive-runner wrote one">Refresh</button></div>
      <p class="small muted" style="margin:.4rem 0 0">CI runners you run (<code>hive-runner</code>, <a href="#/ci/runner">how to run one</a>). A runner is yours when its card names you and your profile lists it: on its machine run <code>hive-runner profile --owner ${esc(model.me.id)}</code>, then add its key here.</p>
      <ul class="list" id="runner-list"><li class="muted small">Loading…</li></ul>
      <form id="runner-form" class="row" style="flex-wrap:nowrap;margin-top:.5rem">
        <input type="text" id="runner-key" placeholder="Runner key (hive-runner key)" spellcheck="false" autocomplete="off"><button class="btn">Add</button>
      </form>
      <div class="error small" id="runner-error" style="color:var(--sting);margin-top:.4rem"></div>
    </div>`;
  }

  /** What a listed runner's link says, for its row in My runners. */
  function runnerLinkText(r) {
    const cmd = `<code>hive-runner profile --owner ${esc(model.me.id)}</code>`;
    switch (r.link) {
      case "linked": return '<span class="small" style="color:var(--pollen)">Linked both ways: its card names you.</span>';
      case "no-card": return `<span class="small muted">No card yet: on its machine run ${cmd}.</span>`;
      case "no-owner": return `<span class="small muted">Its card names nobody yet: on its machine run ${cmd}.</span>`;
      case "other-owner": return '<span class="small" style="color:var(--sting)">Its card names someone else, so it isn\'t linked to you.</span>';
      default: return '<span class="small muted">Not in your profile.</span>';
    }
  }

  /** Fills My runners from your profile and each runner's card (`fresh`: read again), and sets up its form. */
  async function showRunners(fresh = false) {
    const form = $("#runner-form");
    if (form) form.onsubmit = async (e) => {
      e.preventDefault();
      const err = $("#runner-error");
      err.textContent = "";
      try {
        await model.addRunner($("#runner-key").value);
        $("#runner-key").value = "";
        toast("Runner added to your profile.");
        showRunners();
      } catch (ex) { err.textContent = ex.message; }
    };
    let runners;
    try { runners = await model.myRunners({ fresh }); } catch { runners = null; }
    const list = $("#runner-list");
    if (!list) return;
    setHomeCount("runners", runners === null ? null : runners.length);
    list.innerHTML = runners === null ? '<li class="muted small">Your profile didn\'t come from the network: try again in a moment.</li>'
      : runners.length === 0 ? '<li class="muted small">None listed.</li>'
      : runners.map((r) => `<li data-runner="${esc(r.key)}"><span><strong>${esc(r.card && r.card.label ? r.card.label : "Runner")}</strong><div class="mono muted small" title="${esc(r.id)}">${esc(shortKey(r.id))}${r.card && r.card.platforms.length ? ` · ${esc(r.card.platforms.join(", "))}` : ""}</div><div>${runnerLinkText(r)}</div></span><span class="spacer"></span><button class="btn" data-action="remove-runner" data-key="${esc(r.key)}" data-label="${esc(r.card && r.card.label ? r.card.label : shortKey(r.id))}">Remove</button></li>`).join("");
  }

  // ---- kept online (HV-107): the repositories this node keeps for others --------

  function keptCard() {
    return `<div class="card card-pad" id="kept-card">
      <strong>Kept online</strong>
      <p class="small muted" style="margin:.4rem 0 0">From your second push to a repository, your node keeps it online for others, even with Hive closed: up to ${model.maxKeptRepositories}, the first ones you push to. The rest stay findable while someone reads or pushes them.</p>
      <ul class="list" id="kept-list"><li class="muted small">Loading…</li></ul>
    </div>`;
  }

  /** Fills the Kept online card from the keeper. */
  async function showKept() {
    let kept;
    try { kept = await model.keptRepositories(); } catch { kept = null; }
    const list = $("#kept-list");
    if (!list) return;
    setHomeCount("kept", kept === null ? null : kept.length);
    list.innerHTML = kept === null ? `<li class="muted small">Your node didn't say which repositories it keeps.</li>`
      : kept.length === 0 ? `<li class="muted small">None yet.</li>`
      : kept.map((k) => `<li><a href="${hiveUrl({ owner: k.owner, name: k.name })}">${esc(k.name)}</a><span class="muted small mono" title="${esc(k.owner)}">${esc(shortKey(k.owner))}</span><span class="spacer"></span><span class="muted small">${k.issues ? "with its issues" : ""}</span></li>`).join("")
        + (model.keptFull(kept) ? `<li class="muted small">Full: your node keeps no more for now. Once Freenet lets it let go of one (freenet-core #5600), you'll be able to choose.</li>` : "");
  }

  // ---- explore: the meadow (HV-16; the public one in shards, HV-77) -------------

  let exploreQuery = "";
  /**
   * HV-77: the public meadow's visit, kept while the page stays loaded: the
   * shards to walk (from a random one), those read, the shuffle's seed, how
   * many cards show, the honey read for cards seen. Searching reads every
   * shard; browsing reads on when the cards run out.
   */
  let exploreVisit = null;
  const PAGE = 30; // cards per "Show more"
  const LANES = 4; // shards read at a time (freenet.js's lanes)
  const slotKey = (s) => `${s.count}:${s.index}`;
  let namesRefreshed = false;
  /** HV-77 6: your listings' names, once per page load (only a mismatch signs anything). */
  function refreshNamesOnce() {
    if (namesRefreshed || !model.refreshMyListings || model.mode !== "live" || !model.myName()) return; // your profile first
    namesRefreshed = true;
    model.refreshMyListings().catch(() => {});
  }

  /** The query in Explore's address (`#/explore?q=…`), so a search can be linked and survives a reload. */
  function exploreQueryOf(hash) {
    const m = /(?:^|&)q=([^&]*)/.exec(L.splitHash(hash).query);
    if (!m) return null;
    try { return decodeURIComponent(m[1].replace(/\+/g, " ")); } catch { return null; }
  }
  function setExploreHash(curatorId, q) {
    const hash = `#/explore${curatorId ? "/" + encodeURIComponent(curatorId) : ""}${q ? "?q=" + encodeURIComponent(q) : ""}`;
    if (location.hash === hash) return;
    try { history.replaceState(null, "", hash); lastHash = hash; } catch { return; }
    if (typeof FreenetClient !== "undefined" && FreenetClient.shareHash) FreenetClient.shareHash();
  }

  /**
   * The public meadow (curator null; HV-63: moderated by its owner and their
   * mods; HV-77: in shards) or a curated one, with search, a meadow picker,
   * the curator's and the moderators' controls, and "Hide for me".
   */
  async function explore(token, curatorId) {
    if (curatorId === "ci-wanted") return wantedView(token); // HV-130 step 6b
    document.title = "Explore · Hive";
    loadingSoon(token, "Walking through the meadow…");
    exploreQuery = exploreQueryOf(location.hash) || ""; // the address says what's searched (HV-77: a search can be linked)
    const meadows = await model.meadows();
    let curator = null;
    if (curatorId) {
      try { curator = model.keyOf(curatorId); } catch { return notFound("That isn't a curator's key."); }
    }
    const mine = meadows.find((m) => m.mine);
    let visit = null;
    if (!curator) {
      visit = exploreVisit || (exploreVisit = { seed: Math.random().toString(36).slice(2), order: model.shardOrder(), shards: new Map(), loading: new Map(), shown: PAGE, honey: new Map(), honeySort: false, synced: false });
      visit.shards.clear(); // read again from the node (HV-108: not followed), in the same order
      visit.loading.clear();
    }
    const [, picked, myHides] = await Promise.all([
      visit ? loadSlots(visit, visit.order.slice(0, 1)) : Promise.resolve(),
      mine && !curator ? model.loadMeadow(model.me.key) : Promise.resolve(null), // to mark what's in your meadow
      model.myMeadowHides(),
    ]);
    const curatedItems = curator ? await model.loadMeadow(curator) : null;
    if (token !== renderToken) return;
    const hiddenForMe = (x) => myHides.hives.has(x.hive) || myHides.keys.has(x.ownerKey);
    const inMine = new Set((curator === model.me.key ? curatedItems : picked || []).map((x) => x.hive));
    const current = meadows.find((m) => m.curator === curator) || { curator, name: model.personName ? model.personName(curator) : curatorId };
    const options = [...meadows, ...(meadows.includes(current) ? [] : [current])];
    const picker = `<label class="row" style="margin:0">${icon("meadow")}<select data-action="meadow-pick" aria-label="Meadow" data-find="Find a meadow…">${options.map((m) => `<option value="${esc(m.curator ? (m.id || m.curator) : "")}" ${m === current ? "selected" : ""}>${esc(m.curator ? (m.mine ? "Your meadow" : `${m.name}'s meadow`) : "Public meadow")}</option>`).join("")}</select></label>`;
    const modOf = () => (visit ? model.shardModeration([...visit.shards.values()]) : null);
    const aboutOf = (mod) => (!curator ? `Owners list their own repositories here, with a few seconds of proof of work. Its moderators take out what doesn't belong${mod && mod.isOwner ? ": you own this meadow" : mod && mod.mayModerate ? ": you're one of them" : ""}. Curated meadows show only what their curator picks.`
      : curator === model.me.key ? "Your meadow: the repositories you picked from the public meadow, under your name. Share your key so others can add it."
      : `Picked by ${curator && model.personParts ? personHtml(curator) : esc(current.name)}. Only they can add or take out repositories here.`);
    const controls = (x) => {
      if (!mine) return "";
      if (curator === model.me.key) return `<button class="btn" data-action="meadow-exclude" data-hive="${esc(x.hive)}">Take out</button>`;
      if (curator) return "";
      return inMine.has(x.hive) ? `<button class="btn on" data-action="meadow-exclude" data-hive="${esc(x.hive)}" title="Take it out of your meadow">In your meadow</button>`
        : `<button class="btn" data-action="meadow-include" data-hive="${esc(x.hive)}">Add to your meadow</button>`;
    };
    // the moderators' buttons (public meadow), then hiding for yourself (any meadow)
    const moderating = (x, mod) => (mod && mod.mayModerate ? `<button class="btn sm" data-action="meadow-mod" data-kind="hide" data-target="${esc(x.hive)}" title="Take it out of the public meadow, for everyone">Hide</button>
          ${x.ownerKey !== mod.owner ? `<button class="btn sm" data-action="meadow-mod" data-kind="ban" data-target="${esc(x.ownerKey)}" title="Take every repository of this key out, now and later">Ban this key</button>` : ""}<span class="spacer"></span>` : "");
    const forMe = (x) => `<button class="btn sm" data-action="meadow-hide-me" data-kind="hive" data-value="${esc(x.hive)}" title="Only you stop seeing it">Hide for me</button>
          ${x.ownerKey !== model.me.key ? `<button class="btn sm" data-action="meadow-hide-me" data-kind="key" data-value="${esc(x.ownerKey)}" title="Only you stop seeing this key's repositories">Hide this owner for me</button>` : ""}`;
    // HV-77: honey on the cards seen (a hint, never the order), filled in when it comes
    const honeyOf = (x) => (visit && visit.honey.has(x.hive) ? visit.honey.get(x.hive) : x.honeyCount !== undefined && x.honeyCount !== null ? x.honeyCount : null);
    const honeySlot = (x) => { const n = honeyOf(x); return `<span class="card-honey" data-honey="${esc(x.hive)}" title="Honey: like a star. Anyone can make keys, so it's a hint, not a rank.">${n === null ? "" : `${icon("pot", "pot")} ${n}`}</span>`; };
    const card = (x, mod) => `<div class="hive-card card" data-hive="${esc(x.hive)}" data-owner="${esc(x.ownerKey)}" data-name="${esc(x.name)}">
        <div class="row" style="flex-wrap:nowrap">${avatar(x.ownerKey, x.ownerName, "sm")}<h3 class="hc-title"><a href="${hiveUrl(x)}" title="${esc(x.owner)} / ${esc(x.name)}"><span class="hc-owner muted">${personHtml(x.ownerKey, x.owner, IN_PATH)}</span><strong class="hc-name">${esc(x.name)}</strong></a></h3>${retiredPill(x)}<span class="spacer"></span>${controls(x)}</div>
        ${x.description ? `<p class="muted small wrap-any" style="margin:.4rem 0 0">${esc(x.description)}</p>` : ""}
        ${x.topics.length ? `<div class="row" style="gap:.35rem;margin-top:.5rem">${x.topics.map((t) => `<span class="pill" role="button" tabindex="0" style="cursor:pointer" data-action="explore-topic" data-topic="${esc(t)}" title="Search this topic">${esc(t)}</span>`).join("")}</div>` : ""}
        ${visit ? `<div class="hive-meta card-honey-row">${honeySlot(x)}</div>` : ""}
        <div class="row meadow-card-actions" style="gap:.4rem;margin-top:.6rem">${moderating(x, mod)}${forMe(x)}</div>
      </div>`;

    // the curated meadow: one contract, as before
    if (curator) {
      const items = curatedItems.filter((x) => !hiddenForMe(x));
      const list = () => {
        const found = activeFirst(S.search(items, exploreQuery));
        return found.length ? `<div class="hive-grid">${found.map((x) => card(x, null)).join("")}</div>`
          : `<div class="card">${items.length ? emptyState("Nothing matches", "Try fewer or other words.") : emptyState("An empty meadow", "Nothing picked here yet.")}</div>`;
      };
      app.innerHTML = exploreFrame(items.length === 1 ? "1 repository" : `${items.length} repositories`, picker, aboutOf(null), mine, curator, myHides) + `<div id="explore-list">${list()}</div></div>`;
      explore.items = curatedItems;
      explore.myHides = myHides;
      explore.moderation = null;
      const search = $("#explore-search");
      if (search) search.oninput = () => { exploreQuery = search.value; setExploreHash(curatorId, exploreQuery); $("#explore-list").innerHTML = list(); };
      return;
    }

    // the public meadow: shards read so far, in the visit's order, each shuffled for the visit
    const itemsNow = () => visit.order.filter((s) => visit.shards.has(slotKey(s))).flatMap((s) => S.shuffle(visit.shards.get(slotKey(s)).items, visit.seed)).filter((x) => !hiddenForMe(x));
    const progress = () => {
      const read = visit.shards.size, all = visit.order.length;
      return read >= all ? "" : exploreQuery.trim() ? `searched ${read} of ${all} parts…` : visit.loading.size ? `loading ${read + 1} of ${all} parts…` : "";
    };
    const countText = () => { const n = itemsNow().length; return `${n} ${n === 1 ? "repository" : "repositories"}${visit.shards.size < visit.order.length ? " so far" : ""}`; };
    const renderList = () => {
      const mod = modOf();
      const items = itemsNow();
      const searching = !!exploreQuery.trim();
      let found = searching ? S.search(items, exploreQuery) : items;
      let shown = found.slice(0, visit.shown);
      if (visit.honeySort) shown = [...shown].map((x, i) => ({ x, i })).sort((a, b) => (honeyOf(b.x) ?? -1) - (honeyOf(a.x) ?? -1) || a.i - b.i).map((o) => o.x);
      const more = found.length > visit.shown || (!searching && visit.shards.size < visit.order.length);
      const status = progress();
      const tools = `<div class="row small muted" style="gap:.6rem;margin:0 0 .6rem"><span id="explore-progress">${esc(status)}</span><span class="spacer"></span>${shown.length > 1 ? `<button class="btn sm${visit.honeySort ? " on" : ""}" data-action="explore-honey-sort" aria-pressed="${visit.honeySort}" title="Sort the cards shown by honey: a hint anyone can fake, never the meadow's order">Most honey</button>` : ""}</div>`;
      const body = shown.length ? `<div class="hive-grid">${shown.map((x) => card(x, mod)).join("")}</div>${more ? '<div class="row" style="justify-content:center;margin-top:.8rem"><button class="btn" data-action="explore-more">Show more</button></div>' : ""}`
        : `<div class="card">${items.length ? (status ? emptyState("Still looking…", esc(status), "", "fly") : emptyState("Nothing matches", "Try fewer or other words.")) : status ? emptyState("Walking through the meadow…", esc(status), "", "fly") : emptyState("An empty meadow", "No repository is listed yet. Owners list theirs from the repository's Settings.")}</div>`;
      const listEl = $("#explore-list");
      if (listEl) listEl.innerHTML = tools + body;
      const count = $("#explore-count");
      if (count) count.textContent = countText();
      const modEl = $("#meadow-moderation-slot");
      if (modEl) modEl.innerHTML = mod && mod.mayModerate ? moderationCard(mod) : "";
      explore.items = items;
      explore.moderation = mod;
      loadProfilesFor(shown);
      honeyForCards(shown);
    };
    // the names on the cards shown (a profile each, once): the cards again when they come
    const loadProfilesFor = (shown) => {
      if (!model.loadProfiles || model.mode !== "live") return;
      const want = [...new Set(shown.map((x) => x.ownerKey))].filter((k) => !model.personParts(k).name && !visit.profileAsked?.has(k));
      if (!want.length) return;
      visit.profileAsked = visit.profileAsked || new Set();
      for (const k of want) visit.profileAsked.add(k);
      model.loadProfiles(want).then(() => {
        if (token !== renderToken) return;
        for (const sh of visit.shards.values()) for (const x of sh.items) x.ownerName = model.personParts(x.ownerKey).name;
        renderList();
      }, () => {});
    };
    // honey for the cards shown, a few at a time, never putting someone else's honey contract
    const honeyForCards = (shown) => {
      if (model.mode !== "live" || !model.honeyOf) return;
      visit.honeyAsked = visit.honeyAsked || new Set();
      const queue = shown.filter((x) => !visit.honey.has(x.hive) && !visit.honeyAsked.has(x.hive));
      const fetchOne = (x) => {
        visit.honeyAsked.add(x.hive);
        return model.honeyOf(x.ownerKey, x.name).then((h) => {
          visit.honey.set(x.hive, h.exists ? h.count : null);
          const slot = document.querySelector && document.querySelector(`.card-honey[data-honey="${x.hive}"]`);
          if (slot && h.exists) slot.innerHTML = `${icon("pot", "pot")} ${Number(h.count)}`;
        }, () => {});
      };
      const run = async (xs) => { for (let i = 0; i < xs.length; i += 3) await Promise.all(xs.slice(i, i + 3).map(fetchOne)); };
      if (typeof IntersectionObserver === "function" && document.querySelectorAll) {
        const seen = [];
        let timer = null;
        const io = new IntersectionObserver((entries) => {
          for (const e of entries) if (e.isIntersecting) { io.unobserve(e.target); const x = queue.find((q) => q.hive === e.target.dataset.hive); if (x && !visit.honeyAsked.has(x.hive)) seen.push(x); }
          clearTimeout(timer);
          timer = setTimeout(() => run(seen.splice(0)), 50);
        });
        for (const el of document.querySelectorAll("#explore-list .hive-card[data-hive]")) io.observe(el);
      } else run(queue);
    };
    // read the next shards until `need` cards (or every shard), LANES at a time, the list redrawn as they come
    const fill = async (need) => {
      for (;;) {
        if (token !== renderToken) return;
        const left = visit.order.filter((s) => !visit.shards.has(slotKey(s)));
        if (!left.length || itemsNow().length >= need) break;
        await loadSlots(visit, left.slice(0, LANES), () => { if (token === renderToken) renderList(); });
      }
      if (token === renderToken) renderList();
    };
    const readAll = () => {
      const left = visit.order.filter((s) => !visit.shards.has(slotKey(s)));
      if (!left.length) return Promise.resolve();
      return loadSlots(visit, left, () => { if (token === renderToken) renderList(); }).then(() => {
        if (token === renderToken) renderList();
        if (!visit.synced && visit.shards.size === visit.order.length) { visit.synced = true; model.syncShardMods([...visit.shards.values()]); }
      });
    };
    explore.fill = fill;
    explore.readAll = readAll;
    explore.renderList = renderList;
    explore.myHides = myHides;
    const mod = modOf();
    app.innerHTML = exploreFrame(countText(), picker, aboutOf(mod), mine, null, myHides) + `<div id="explore-list"></div><div id="meadow-moderation-slot"></div></div>`;
    renderList();
    const search = $("#explore-search");
    if (search) search.oninput = () => {
      exploreQuery = search.value;
      setExploreHash(null, exploreQuery.trim() ? exploreQuery : "");
      visit.shown = PAGE;
      renderList();
      if (exploreQuery.trim()) viewLater(token, readAll()); // a search reads every shard, results as they come
    };
    viewLater(token, exploreQuery.trim() ? readAll() : fill(visit.shown));
    refreshNamesOnce();
  }

  /**
   * HV-130 step 6b: the CI wanted board under Explore: repositories asking
   * open runners for help, this period's and the last's. The 32 shards read
   * 4 at a time (gets, never followed), 30 cards and "Show more"; for the
   * cards shown, the public meadow's bans and hides (one get per key, 4 at a
   * time) and a maintainer's post checked against the hive (one get each).
   * Moderation for the meadow's owner and the board's moderators.
   */
  async function wantedView(token) {
    document.title = "CI wanted · Explore · Hive";
    if (model.mode !== "live" || !model.loadWanted || typeof HiveCIWanted === "undefined") {
      app.innerHTML = `<div class="card">${emptyState("CI wanted lives on Freenet", "Open Hive on your node to see which repositories ask open runners for help.", '<a class="btn" href="#/explore">Back to the meadow</a>')}</div>`;
      return;
    }
    const W = HiveCIWanted;
    const visit = { shards: [], shown: PAGE, blocks: { hives: new Set(), keys: new Set() }, signers: new Map(), asked: new Set(), meadowMods: null, done: false };
    explore.wanted = visit;
    const date = (d) => d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
    const [now] = model.wantedPeriods();
    app.innerHTML = `<div class="stack">
      <div class="card card-pad">
        <div class="row"><h2 style="margin:0">CI wanted</h2><span class="muted small" id="wanted-count"></span><span class="spacer"></span><a class="btn" href="#/explore">Back to the meadow</a></div>
        <p class="small muted" style="margin:.5rem 0 0">Repositories asking open runners to run their jobs: machines whose owners take strangers' jobs, each in a throwaway virtual machine with no network. A post lasts its period of 30 days (this one ends ${esc(date(model.wantedPeriodEnd(now)))}) and the next; owners and maintainers post from the repository's Settings. A stranger's result counts only as the repository's <code>.hive/ci</code> says (<code>open:</code>). The public meadow's moderators keep the board clean.</p>
      </div>
      <div id="wanted-list"></div><div id="wanted-moderation-slot"></div></div>`;
    const posts = () => model.wantedPosts(visit.shards, visit.blocks, visit.signers)
      .sort((a, b) => (a.current !== b.current ? (a.current ? -1 : 1) : a.name < b.name ? -1 : a.name > b.name ? 1 : a.ownerKey < b.ownerKey ? -1 : 1));
    const modOf = () => model.wantedModeration(visit.shards, visit.meadowMods);
    const card = (x, mod) => `<div class="hive-card card wanted-card" data-hive="${esc(x.hive)}">
        <div class="row" style="flex-wrap:nowrap">${avatar(x.ownerKey, model.personName ? model.personName(x.ownerKey) : "", "sm")}<h3 style="margin:0;min-width:0"><a href="${hiveUrl({ owner: x.ownerId, name: x.name })}"><span class="muted">${personHtml(x.ownerKey, x.ownerId, IN_PATH)} /</span> <strong>${esc(x.name)}</strong></a></h3><span class="spacer"></span>${x.current ? "" : '<span class="pill" title="Posted in the last period: it shows until this one ends">last period</span>'}</div>
        <div class="row" style="gap:.35rem;margin-top:.5rem">${x.platforms.map((p) => `<span class="pill">${esc(p)}</span>`).join("")}<span class="muted small">about ${x.need.toLocaleString()} CPU-minutes a day</span></div>
        ${x.about.image ? `<p class="small wrap-any" style="margin:.4rem 0 0"><span class="muted">Needs:</span> ${esc(x.about.image)}</p>` : ""}
        ${x.about.note ? `<p class="small muted wrap-any" style="margin:.3rem 0 0">${esc(x.about.note)}</p>` : ""}
        <p class="small muted" style="margin:.4rem 0 0">${x.own ? "Posted by its owner" : `Posted by ${personHtml(x.signer)}, ${x.signerChecked ? "a maintainer" : "checking that they maintain it…"}`}</p>
        ${mod.mayModerate ? `<div class="row meadow-card-actions" style="gap:.4rem;margin-top:.6rem"><button class="btn sm" data-action="wanted-mod" data-kind="hide" data-target="${esc(x.hive)}" title="Take its posts off the board, for everyone">Hide</button>${x.signer !== mod.owner ? `<button class="btn sm" data-action="wanted-mod" data-kind="ban" data-target="${esc(x.signer)}" title="Take every post this key signs or owns off CI wanted (the public meadow is moderated on its own)">Ban ${x.own ? "this owner" : "the poster"}</button>` : ""}</div>` : ""}
      </div>`;
    const render = () => {
      if (token !== renderToken) return;
      const mod = modOf();
      const all = posts();
      const shown = all.slice(0, visit.shown);
      const read = visit.shards.length, total = model.wantedPeriods().length * W.SHARDS;
      const count = $("#wanted-count");
      if (count) count.textContent = `${all.length} ${all.length === 1 ? "repository" : "repositories"}${read < total ? ` so far (${read} of ${total} parts read)` : ""}`;
      const list = $("#wanted-list");
      if (list) list.innerHTML = shown.length ? `<div class="hive-grid">${shown.map((x) => card(x, mod)).join("")}</div>${all.length > visit.shown ? '<div class="row" style="justify-content:center;margin-top:.8rem"><button class="btn" data-action="wanted-more">Show more</button></div>' : ""}`
        : `<div class="card">${read < total ? emptyState("Reading the board…", `${read} of ${total} parts read`, "", "fly") : emptyState("Nobody asks yet", "Owners and maintainers ask from a repository's Settings, once its .hive/ci has an open: section.")}</div>`;
      const slot = $("#wanted-moderation-slot");
      if (slot) slot.innerHTML = mod.mayModerate || mod.waiting ? wantedModerationCard(mod) : "";
      check(shown);
    };
    // for the cards shown: the public meadow's bans and hides of their keys, and maintainers' posts checked
    const check = (shown) => {
      const keys = [...new Set(shown.flatMap((x) => [x.ownerKey, x.signer]))].filter((k) => !visit.asked.has(k));
      const maint = shown.filter((x) => !x.own && !visit.signers.has(`${x.hive} ${x.signer}`) && !visit.asked.has(`${x.hive} ${x.signer}`));
      if (!keys.length && !maint.length) return;
      for (const k of keys) visit.asked.add(k);
      for (const x of maint) visit.asked.add(`${x.hive} ${x.signer}`);
      const blocks = keys.length ? model.meadowBlocks(keys).then((b) => { for (const h of b.hives) visit.blocks.hives.add(h); for (const k of b.keys) visit.blocks.keys.add(k); }) : Promise.resolve();
      const signers = (async () => { for (let i = 0; i < maint.length; i += 4) await Promise.all(maint.slice(i, i + 4).map(async (x) => visit.signers.set(`${x.hive} ${x.signer}`, await model.wantedSignerOk(x.hive, x.signer)))); })();
      Promise.all([blocks, signers]).then(render, () => {});
    };
    explore.wantedRender = render;
    render();
    model.shardsOfKey(HiveMeadow.PUBLIC_OWNER).then((sh) => { visit.meadowMods = model.shardModeration(sh).mods; render(); }, () => {});
    viewLater(token, model.loadWanted((shards) => { visit.shards = shards; render(); }).then((shards) => {
      visit.shards = shards;
      visit.done = true;
      render();
      model.syncWantedMods(shards);
    }));
  }

  /**
   * HV-139: the proof of work posts need, the owner's dial for a flood (20 bits
   * plus the mods record's extra); moderators see it once it's raised.
   */
  function wantedWorkRow(mod) {
    const W = HiveCIWanted;
    const bits = W.DIFFICULTY + (mod.extra || 0);
    if (!mod.isOwner) return mod.extra ? `<div class="card-pad small">Posts need ${bits} bits of proof of work: the owner raised it against a flood.</div>` : "";
    const options = Array.from({ length: W.MAX_EXTRA_WORK + 1 }, (_, e) =>
      `<option value="${e}"${e === (mod.extra || 0) ? " selected" : ""}>${W.DIFFICULTY + e} bits${e ? ` (${(2 ** e).toLocaleString()}× the work)` : " (as the board opened)"}</option>`).join("");
    return `<div class="row mod-add"><label class="small" for="wanted-work">Proof of work for posts</label><select id="wanted-work">${options}</select><button class="btn" data-action="wanted-work-set">Set</button><span class="muted small">Raise it during a flood: each bit doubles a post's work, and posts held with less work leave the board.</span></div>`;
  }

  /** The board's moderation (HV-130 step 6b), for the meadow's owner and the board's moderators. */
  function wantedModerationCard(mod) {
    const who = (k) => (model.personParts ? personHtml(k) : esc(k.slice(0, 8)));
    const named = mod.version ? (mod.mods.length ? `${plural(mod.mods.length, "moderator")}: ${mod.mods.map(who).join(", ")}` : "only the owner") : "none named yet";
    const hides = mod.hides.length ? mod.hides.map((x) => `<li><span><span class="muted">${who(x.ownerKey)} /</span> <strong>${esc(x.name)}</strong></span><span class="muted small">hidden by ${who(x.by)}</span><span class="spacer"></span><button class="btn sm" data-action="wanted-mod" data-kind="unhide" data-target="${esc(x.hive)}">Put back</button></li>`).join("")
      : '<li class="muted small">Nothing hidden.</li>';
    const bans = mod.bans.length ? mod.bans.map((x) => `<li><span>${who(x.key)}</span><span class="muted small">banned by ${who(x.by)}</span><span class="spacer"></span><button class="btn sm" data-action="wanted-mod" data-kind="unban" data-target="${esc(x.key)}">Lift the ban</button></li>`).join("")
      : '<li class="muted small">No key banned.</li>';
    return `<div class="card" id="wanted-moderation">
      <div class="card-head"><strong>Moderating CI wanted</strong><span class="muted small">the public meadow's moderators, ${esc(named)}</span></div>
      ${mod.waiting ? '<div class="card-pad small">You moderate the public meadow, and the board doesn\'t name you yet: its owner names the board\'s moderators from the meadow\'s.</div>' : ""}
      ${wantedWorkRow(mod)}
      ${mod.isOwner ? `<div class="row mod-add"><button class="btn${mod.behind || !mod.version ? " primary" : ""}" data-action="wanted-mods-set">${mod.version ? "Name the meadow's moderators here again" : "Name the board's moderators"}</button><span class="muted small">${mod.behind || !mod.version ? "The board's moderators aren't the meadow's yet. " : ""}One record serves every period; pages copy it into each new period's parts.</span></div>` : ""}
      <h3 class="mod-sub">Hidden repositories</h3>
      <ul class="list">${hides}</ul>
      <h3 class="mod-sub">Banned keys</h3>
      <ul class="list">${bans}</ul>
    </div>`;
  }

  /** Reads `slots` of the visit (each once), `each` after every one that comes. */
  function loadSlots(visit, slots, each = () => {}) {
    return Promise.all(slots.map((s) => {
      const k = slotKey(s);
      if (visit.shards.has(k)) return Promise.resolve();
      if (!visit.loading.has(k)) {
        visit.loading.set(k, model.loadShard(s.count, s.index).then((sh) => { visit.shards.set(k, sh); visit.loading.delete(k); each(); },
          (e) => { console.warn(`Hive: couldn't read part ${s.index + 1} of the meadow:`, e.message); visit.shards.set(k, { ...s, parts: [], items: [], failed: true }); visit.loading.delete(k); each(); }));
      }
      return visit.loading.get(k);
    }));
  }

  /** Explore's head card: title, count, the meadow picker, about, search, the meadow buttons. */
  function exploreFrame(count, picker, about, mine, curator, myHides) {
    const mineHidden = myHides.hives.size + myHides.keys.size;
    return `<div class="stack">
      <div class="card card-pad">
        <div class="row"><h2 style="margin:0">Explore</h2><span class="muted small" id="explore-count">${esc(count)}</span><span class="spacer"></span>${picker}</div>
        <p class="small muted" style="margin:.5rem 0 .8rem">${about}</p>
        <div class="row"><input type="text" id="explore-search" aria-label="Search the meadow" placeholder="Search names, owners, descriptions and topics (topic:zig, owner:name)" value="${esc(exploreQuery)}" autocomplete="off" style="flex:1 1 260px;min-width:0">
          <button class="btn" data-action="meadow-add">Add a meadow</button>
          ${model.mode === "live" && model.loadWanted ? '<a class="btn" href="#/explore/ci-wanted" title="Repositories asking open runners to run their jobs">CI wanted</a>' : ""}
          ${mine ? "" : '<button class="btn" data-action="meadow-own" title="Pick repositories from the public meadow under your name">Start your own</button>'}
          ${curator && curator !== model.me.key ? `<button class="btn" data-action="meadow-forget" data-curator="${esc(curator)}">Forget it</button>` : ""}</div>
        ${mineHidden ? `<p class="small muted" style="margin:.6rem 0 0">You hid ${mineHidden} ${mineHidden === 1 ? "repository or owner" : "repositories or owners"} for yourself. <a href="#" data-action="meadow-my-hides">See and undo</a></p>` : ""}
      </div>`;
  }

  /**
   * The public meadow's moderation (HV-63, HV-77), for its owner and mods,
   * over the shards read: moderators, hidden repositories, banned keys, how
   * full the fullest part is; for the owner, every part's fill with moving a
   * part to its next series, and opening the next generation.
   */
  function moderationCard(mod) {
    const who = (k) => (model.personParts ? personHtml(k) : esc(k.slice(0, 8)));
    const mods = mod.mods.length ? mod.mods.map((k) => `<li>${avatar(k, model.personName ? model.personName(k) : k, "sm")}<span>${who(k)}</span><span class="spacer"></span>${mod.isOwner ? `<button class="btn sm" data-action="meadow-mods-remove" data-key="${esc(k)}">Remove</button>` : ""}</li>`).join("")
      : '<li class="muted small">No moderators yet: only the owner.</li>';
    const hides = mod.hides.length ? mod.hides.map((x) => `<li><span><span class="muted">${who(x.ownerKey)} /</span> <strong>${esc(x.name)}</strong></span><span class="muted small">hidden by ${who(x.by)}</span><span class="spacer"></span><button class="btn sm" data-action="meadow-mod" data-kind="unhide" data-target="${esc(x.hive)}">Put back</button></li>`).join("")
      : '<li class="muted small">Nothing hidden.</li>';
    const bans = mod.bans.length ? mod.bans.map((x) => `<li><span>${who(x.key)}</span><span class="muted small">banned by ${who(x.by)}</span><span class="spacer"></span><button class="btn sm" data-action="meadow-mod" data-kind="unban" data-target="${esc(x.key)}">Lift the ban</button></li>`).join("")
      : '<li class="muted small">No key banned.</li>';
    const read = mod.parts.length;
    const all = exploreVisit ? exploreVisit.order.length : read;
    const parts = mod.parts.slice().sort((a, b) => a.count - b.count || a.index - b.index || a.series - b.series)
      .map((p) => `<li><span>Part ${p.index + 1} of ${p.count}${p.series ? `, series ${p.series}` : ""}</span><span class="muted small">${p.listings} listed · ${p.targets} of ${S.MAX_MODERATION} hides and bans${p.moved ? ` · moved on to series ${p.moved}` : ""}</span><span class="spacer"></span>${!p.moved ? `<button class="btn sm" data-action="meadow-move-part" data-count="${p.count}" data-index="${p.index}" data-series="${p.series}" title="Start this part again in its next series: for a part flooded with spam">Move to series ${p.series + 1}</button>` : ""}</li>`).join("");
    return `<div class="card" id="meadow-moderation">
      <div class="card-head"><strong>Moderating the public meadow</strong><span class="muted small">fullest part: ${mod.fullest} of ${S.MAX_MODERATION} hides and bans${read < all ? ` (${read} of ${all} parts read)` : ""}</span></div>
      <h3 class="mod-sub">Moderators</h3>
      <ul class="list">${mods}</ul>
      ${mod.isOwner ? '<div class="row mod-add"><button class="btn" data-action="meadow-mods-add">Add a moderator</button><span class="muted small">What a moderator hid or banned stays when you remove them; you can put any of it back.</span></div>' : ""}
      <h3 class="mod-sub">Hidden repositories</h3>
      <ul class="list">${hides}</ul>
      <h3 class="mod-sub">Banned keys</h3>
      <ul class="list">${bans}</ul>
      ${mod.isOwner ? `<h3 class="mod-sub">Parts of the meadow</h3>
      <ul class="list">${parts}</ul>
      <div class="row mod-add">${read < all ? '<button class="btn" data-action="explore-read-all">Read every part</button>' : ""}<button class="btn" data-action="meadow-open-generation" title="Every part's shards twice over: when the meadow is nearly full">Open the next generation</button><span class="muted small">Each part holds ${S.BUDGET} lines of listings and moderation; moving a part starts it empty, its listings staying readable.</span></div>` : ""}
    </div>`;
  }

  /**
   * HV-77 5c: the owner moves one part of the meadow to its next series. The
   * keeper signs it without asking and it can't be undone (the highest
   * series wins), so the page asks here, naming the part, and moves only to
   * the current series + 1.
   */
  async function moveMeadowPart(count, index, series) {
    const { label } = await dialog({
      title: `Move part ${index + 1} of ${count} to series ${series + 1}?`,
      body: `<p class="small">The part starts again, empty, in series ${series + 1}: new listings and moderation go there. Its listings now stay readable where they are, and their owners can move them. This can't be undone, and a part has 255 series at most.</p>`,
      labels: ["Cancel", `Move to series ${series + 1}`],
    });
    if (label !== `Move to series ${series + 1}`) return;
    await act(async () => { const to = await model.moveShard(count, index); route(); return to; }, `Part ${index + 1} of ${count} moved to series ${series + 1}.`);
  }

  // ---- hive views ----------------------------------------------------------

  /** A hive's tabs: [key, label, count]. */
  function hiveTabList(h) {
    const openOf = (items) => (items ? items.filter((p) => p.status === "open").length : 0);
    const tagTab = h.tags.length ? [["tags", "Tags", h.tags.length]] : [];
    // branches have no tab: the branch picker lists them, with who moved each
    return h.kind === "fgit" ? [["code", "Code"], ["commits", "Commits"], ...tagTab] : [
      ["code", "Code"],
      ["buzz", "Issues", openOf(h.buzz)],
      ["pollen", "Pull requests", openOf(h.pollen)],
      ["commits", "Commits"],
      ...tagTab,
      ...(h.isKeeper && !h.archived ? [["push", "Push"]] : []),
      ["settings", "Settings"],
    ];
  }

  function hiveHeader(h, tab) {
    const tabs = hiveTabList(h);
    // a renamed or retired hive (HV-20): its owner said so in its settings
    const movedName = h.movedTo ? `${h.movedTo.owner === h.ownerKey ? "" : `${personHtml(h.movedTo.owner, h.movedTo.owner, IN_PATH)}/`}${esc(h.movedTo.name)}` : "";
    const banner = h.movedTo
      ? `<div class="banner" id="hive-banner">${icon("branch")}<span><strong>This repository moved to <a href="${esc(hiveRefUrl(h.movedTo))}">${movedName}</a>.</strong> ${h.archived ? "This copy is archived: read-only." : "Its owner pushes there now."}</span><span class="spacer"></span><a class="btn primary" href="${esc(hiveRefUrl(h.movedTo))}">Go there</a></div>`
      : h.archived ? `<div class="banner" id="hive-banner"><span><strong>This repository is archived.</strong> It's read-only: no new pushes, issues or pull requests.${h.isOwner ? " You can unarchive it in Settings." : ""}</span></div>` : "";
    const parts = hiveHeadParts(h, tab, tabs);
    return `${parts.top}
      ${banner}
      ${parts.problems}
      ${compactNotice(h, tab)}
      ${refsNotice(h, tab)}
      ${h.olderVersion ? `<div class="card card-pad small row" style="margin-bottom:1rem"><span><strong>${h.olderVersion === "combs" ? "Some of this repository's pushes are" : "This repository is"} in an older version of Hive's contracts.</strong> Move ${h.olderVersion === "combs" ? "them" : "it"} to this version so ${h.olderVersion === "combs" ? "they stay" : "new pushes and settings reach it"}. Anyone can: the records keep their signatures.</span><span class="spacer"></span><button class="btn primary" data-action="move-hive">Move it</button></div>` : ""}
      ${parts.nav}`;
  }

  /**
   * The header's parts that buzz, honey and names change: HV-67 fills them in
   * where the view stands when those come after it (hiveFill).
   */
  function hiveHeadParts(h, tab, tabs) {
    const s = h.stats, honey = honeyCount(h);
    const count = (n) => (n === null ? "" : ` <span class="count">${n}</span>`);
    const swarmNote = h.swarmOf ? `<p class="small muted" style="margin:.1rem 0 0">forked from <a href="${esc(hiveRefUrl(h.swarmOf))}">${esc(h.swarmOf.name)}</a></p>` : "";
    const top = `<div class="hive-head" id="hive-head">
        ${avatar(h.ownerKey, h.ownerName, "md")}
        <div style="min-width:0">
          <h1>${h.kind === "fgit" ? `<span class="mono">${esc(h.prefix)}</span>` : `<a href="#/u/${encodeURIComponent(h.owner)}">${personHtml(h.ownerKey, h.owner, IN_PATH)}</a>`} / <strong>${esc(h.name)}</strong></h1>
          <p class="desc">${esc(h.description)}</p>${swarmNote}${h.kind === "fgit" ? `<p class="small muted" style="margin:.1rem 0 0">a <a href="https://github.com/freenet/freenet-git" target="_blank" rel="noopener">freenet-git</a> repository${h.mirrorMode === "snapshot" ? " (a snapshot: its newest commit only)" : ""}, read-only here</p>` : ""}
        </div>
        <span class="spacer"></span>
        <div class="row">
          <button class="btn save ${h.tended ? "on" : ""}" data-action="tend" aria-pressed="${h.tended ? "true" : "false"}" title="${h.tended ? "Saved on your Home page. Click to remove it." : "Keep this repository on your Home page"}">${icon("bookmark", "bookmark")}<span class="swap"><span class="${h.tended ? "off" : ""}">Save</span><span class="${h.tended ? "" : "off"}">Saved</span></span></button>
          ${h.kind === "fgit" || !model.setWatched ? "" : `<button class="btn ${h.watched ? "on" : ""}" data-action="watch" aria-pressed="${h.watched ? "true" : "false"}" title="${h.watched ? "New issues, pull requests and replies here show in your inbox on Home. Click to stop." : "Show new issues, pull requests and replies here in your inbox on Home"}">${icon("eye", "eye")}<span>${h.watched ? "Watching" : "Watch"}</span></button>`}
          <button class="btn" data-action="share" title="Copy a link to this repository, to send to someone: it opens on their own node">${icon("link", "link")}<span>Share</span></button>
          ${h.kind === "fgit" ? "" : `<button class="btn ${h.honeyed ? "on" : ""}" data-action="honey" title="Give this repository honey (like a star). Signed by your key; anyone can make keys, so the count is a hint, not a rank.">${icon("pot", "pot")}Honey${count(honey)}</button>
          <button class="btn" data-action="swarm" title="Fork into a new repository of your own">Fork${count(s ? s.swarms : null)}</button>`}
        </div>
      </div>`;
    const problems = `<div id="hive-problems">${h.problems.length ? `<div class="card card-pad small" style="margin-bottom:1rem;border-color:var(--sting)"><strong>Some of this repository couldn't be read.</strong> ${h.problems.map(esc).join("; ")}</div>` : ""}</div>`;
    const nav = `<nav class="tabs" id="hive-tabs">${tabs.map(([key, label, n, hint]) =>
        `<a href="${hiveUrl(h, key)}" class="${tab === key ? "active" : ""}" ${hint ? `title="${hint}"` : ""}>${label}${n ? ` <span class="count">${n}</span>` : ""}</a>`).join("")}</nav>`;
    return { top, problems, nav };
  }

  /** HV-113: the pushes stored in chunks whose list the page has read: each one's size and chunks. */
  function chunkedNote(h) {
    const list = h.chunkedPushes || [];
    if (!list.length) return "";
    const one = (c) => `${formatBytes(c.bytes)} in ${plural(c.chunks, "chunk")}${c.parity ? ` and ${plural(c.parity, "parity chunk")}` : ""}`;
    return `<p class="small muted" id="chunked-note" style="margin:.5rem 0 0">${list.length === 1 ? "One push is" : `${list.length} pushes are`} stored in chunks: ${list.map(one).join("; ")}. The page reads only the chunks a view needs.</p>`;
  }

  function hiveSidebar(h) {
    return `<aside class="stack">
      <div class="card card-pad about">
        <h3 class="section-title">About</h3>
        <p class="wrap-any">${esc(h.description) || '<span class="muted">No description.</span>'}</p>
        ${h.topics.length ? `<div class="row">${h.topics.map((t) => `<span class="pill topic">${esc(t)}</span>`).join("")}</div>` : ""}
      </div>
      ${h.kind === "fgit" ? cloneCard(h) : gitCard(h) + cloneCard(h)}
      <div class="card card-pad">
        <h3 class="section-title">${pushes(h.combs.length)}</h3>
        <div class="combs" title="Each push is stored on Freenet as a git bundle that never changes">${"<span></span>".repeat(Math.min(h.combs.length, 120))}</div>
        ${chunkedNote(h)}
      </div>
      ${h.kind === "fgit" ? "" : `<div class="card card-pad">
        <h3 class="section-title">Maintainers</h3>
        <div class="row">${h.keepers.map((k) => `<a href="#/u/${encodeURIComponent(k.id)}">${personAvatar(k, "")}</a>`).join("")}</div>
      </div>`}
    </aside>`;
  }

  /**
   * Cloning without the helper (HV-19): the whole repository as one bundle to
   * download, and, folded under it, a script for a POSIX shell (macOS, Linux,
   * Git Bash) or for PowerShell, the shown one picked from the browser's
   * system. Under the git card, which comes first; freenet-git repositories
   * have only this card, open.
   */
  function cloneCard(h) {
    const node = model.nodeUrl || "http://127.0.0.1:7509";
    const copyBtn = (copy) => `<button class="btn" id="clone-copy" data-action="copy" data-target="${copy}">Copy</button>`;
    if (h.kind === "fgit") {
      return `<div class="card card-pad clone"><div class="row" style="margin-bottom:.5rem"><h3 class="section-title" style="margin:0">Clone</h3><span class="spacer"></span>${copyBtn("clone-text")}</div><div class="clone-line"><pre id="clone-text">${esc(h.cloneScript(node))}</pre></div>
        <p class="small muted" style="margin:.5rem 0 0">Needs freenet-git's git helper: <a href="https://github.com/freenet/freenet-git" target="_blank" rel="noopener">how to install it</a></p></div>`;
    }
    if (!h.combs.length) return "";
    const win = isWindows();
    const tab = (key, label, on) => `<button type="button" class="${on ? "on" : ""}" data-action="clone-tab" data-tab="${key}">${label}</button>`;
    return `<div class="card card-pad clone">
        <h3 class="section-title">Without the helper</h3>
        <div class="row"><button class="btn" data-action="download-bundle">Download bundle</button><span class="small muted">then <code>git clone ${esc(h.name)}.bundle</code></span></div>
        <details class="clone-script">
          <summary>Or a script with git and curl</summary>
          <div class="row" style="margin:.5rem 0;flex-wrap:nowrap"><div class="seg" role="tablist" style="margin:0">${tab("sh", "macOS, Linux", !win)}${tab("ps", "Windows", win)}</div><span class="spacer"></span>${copyBtn(win ? "clone-ps" : "clone-text")}</div>
          <pre id="clone-text" ${win ? "hidden" : ""}>${esc(h.cloneScript(node))}</pre>
          <pre id="clone-ps" ${win ? "" : "hidden"}>${esc(h.cloneScriptPowerShell(node))}</pre>
          <p class="small muted" style="margin:.5rem 0 0" id="clone-note">${win ? "Paste it into PowerShell. Needs git." : "Your node serves each push as a git bundle. Plain git and curl, nothing to install. On Windows, this works in Git Bash too."}</p>
          ${h.cloneParts().unread.length ? `<div class="row small muted" style="margin-top:.5rem"><span>The page hasn't read ${pushes(h.cloneParts().unread.length)} yet. A push stored in chunks among them would stop the script, which says so.</span><span class="spacer"></span><button class="btn sm" data-action="load-history">Read every push</button></div>` : ""}
        </details>
      </div>`;
  }

  /**
   * The git helper's install command (HV-30, HV-40): install.sh for macOS and
   * Linux (WSL too), install.ps1 in PowerShell for Windows, the shown one
   * picked from the browser's system as the clone card picks its script.
   * `id` names the macOS/Linux block; `<id>-ps` the Windows one, `<id>-copy`
   * the Copy button that copies the shown one.
   */
  /**
   * The macOS/Linux install command. HV-120: curl's -S says why a download
   * failed (with -s alone a failed one piped nothing into sh, which ended
   * without a word), and --retry asks again when the node fails it while it
   * fetches the helper from the network.
   */
  function installCommand(tools) {
    return `curl -fsS --retry 3 ${tools}/install.sh | sh -s ${tools}`;
  }

  function installBlocks(tools, id, cls = "") {
    const win = isWindows();
    const tab = (key, label, on) => `<button type="button" class="${on ? "on" : ""}" data-action="install-tab" data-group="${id}" data-tab="${key}">${label}</button>`;
    return `<div class="seg" role="tablist">${tab("sh", "macOS, Linux", !win)}${tab("ps", "Windows", win)}</div>
        <div class="${cls}"><pre id="${id}" ${win ? "hidden" : ""}>${esc(installCommand(tools))}</pre>
        <pre id="${id}-ps" ${win ? "" : "hidden"}>${esc(`& ([scriptblock]::Create((irm ${tools}/install.ps1))) ${tools}`)}</pre></div>`;
  }

  function isWindows() {
    return /Windows/i.test((typeof navigator !== "undefined" && navigator.userAgent) || "");
  }

  /**
   * Pushing with git (HV-11, HV-30): the helper, this machine paired with
   * your key (HV-79) or its device key as a keeper (the owner adds it right
   * here), the remote and the push.
   */
  function gitPushCard(h) {
    const url = `hive://${h.owner}/${h.name}`;
    const tools = typeof HIVE_TOOLS !== "undefined" ? `${model.nodeUrl || "http://127.0.0.1:7509"}/v1/contract/web/${HIVE_TOOLS.key}` : null;
    const others = h.keepers.filter((k) => !k.isOwner);
    // a step's title, with a Copy button for its command if it has one
    const step = (n, title, body, copy = null) => `<div style="margin-top:1rem"><div class="row"><strong>${n}. ${title}</strong><span class="spacer"></span>${copy ? `<button class="btn" id="${copy}-copy" data-action="copy" data-target="${copy}">Copy</button>` : ""}</div>${body}</div>`;
    const block = (id, text) => `<div class="clone" style="margin-top:.4rem"><pre id="${id}">${esc(text)}</pre></div>`;
    return `<div class="card card-pad">
        <h2 style="margin-bottom:.2rem">Push with git</h2>
        <p class="muted small" style="margin:0">Plain <code>git push</code>, through your own node. Steps 1 and 2 once per machine.</p>
        ${tools ? step(1, "Install Hive's git helper", `<div style="margin-top:.4rem">${installBlocks(tools, "push-install-text", "clone")}</div>
          <p class="small muted" style="margin:.4rem 0 0">Or get it by hand from the <a href="${esc(tools)}/" target="_blank" rel="noopener">download page</a>.</p>`, isWindows() ? "push-install-text-ps" : "push-install-text") : ""}
        ${step(tools ? 2 : 1, "Let this machine push", `<p class="small muted" style="margin:.2rem 0 .4rem">Run <code>git hive pair</code> and paste the key it prints under <a href="#/?tab=devices">Devices</a> on Home: git on this machine then pushes as you, here and wherever you can push.</p>
          <p class="small muted" style="margin:0 0 .4rem">Or let the machine push with a key of its own: <code>git hive whoami</code> prints it (made on first use, in <code>${isWindows() ? "%APPDATA%\\hive\\device.key" : "~/.config/hive/device.key"}</code>). ${h.isOwner
          ? "Paste it here to make it a maintainer of this repository:"
          : "Ask the repository's owner to add it as a maintainer."}</p>
          ${h.isOwner ? `<div class="row" style="flex-wrap:nowrap"><input type="text" id="device-key" placeholder="Paste the key it printed" style="flex:1" spellcheck="false" autocomplete="off"><button class="btn primary" data-action="add-device-key">Add as maintainer</button></div>
          <div class="small muted" id="device-key-status" style="margin-top:.3rem">${others.length ? `Keys that can push here besides yours: ${others.map((k) => esc(shortKey(k.id))).join(", ")}. Manage them in <a href="${hiveUrl(h, "settings")}">Settings</a>.` : "Only your browser's key can push here so far."}</div>` : ""}`)}
        ${step(tools ? 3 : 2, "Push <span class=\"muted small\" style=\"font-weight:400\">from your repository</span>", `${block("push-git-text", `git remote add hive ${url}\ngit push hive HEAD`)}
          <p class="small muted" style="margin:.4rem 0 0">Pushes the branch you're on. Another branch: <code>git push hive &lt;branch&gt;</code>; under another name: <code>git push hive &lt;local&gt;:&lt;name&gt;</code>.</p>
          <p class="small muted" style="margin:.4rem 0 0">From a clone of this repository, just <code>git push</code>. A push over ${HiveModel.MAX_COMB >> 20} MiB is stored in chunks, whatever its size.</p>`, "push-git-text")}
      </div>`;
  }

  /**
   * Plain git for the hive (HV-11, HV-30): the clone command and a link to
   * the helper's guide (#/git), which has the install, pull, push and
   * maintainer steps. The card itself holds no instructions.
   */
  /** The git helper's version this site was published with (HV-102: toolsinfo.js), or "". */
  function helperVersion() {
    return typeof HIVE_TOOLS !== "undefined" && HIVE_TOOLS.version ? HIVE_TOOLS.version : "";
  }

  function gitCard(h) {
    const url = `hive://${h.owner}/${h.name}`;
    return `<div class="card card-pad clone">
        <div class="row" style="margin-bottom:.5rem"><h3 class="section-title" style="margin:0">Clone</h3><span class="spacer"></span><button class="btn" data-action="copy" data-target="git-clone-text">Copy</button></div>
        <div class="clone-line"><pre id="git-clone-text">git clone ${esc(url)}</pre></div>
        <p class="small muted" style="margin:.5rem 0 0">Needs Hive's git helper${helperVersion() ? ` <span id="git-helper-version">${esc(helperVersion())}</span>` : ""}: <a href="#/git">how to install it</a></p>
      </div>`;
  }

  /**
   * Hive's git helper, step by step (#/git): install it with the one-line
   * command for this node, check that git finds it, point it at this node,
   * clone, push. The tools contract's own page (src/build/mktools.zig) has the
   * downloads and the steps by hand; it runs no script, so it can't know this
   * node's address or its own for the one-line command.
   */
  function gitGuide() {
    document.title = "Git helper · Hive";
    const nodeUrl = model.nodeUrl || "http://127.0.0.1:7509";
    const tools = typeof HIVE_TOOLS !== "undefined" ? `${nodeUrl}/v1/contract/web/${HIVE_TOOLS.key}` : null;
    const node = nodeUrl.replace(/^\w+:\/\//, "").replace(/\/.*$/, "");
    const usual = /^(127\.0\.0\.1|localhost):7509$/.test(node);
    const win = isWindows();
    const os = (key, html) => `<div data-os="${key}" ${(key === "ps") === win ? "" : "hidden"}>${html}</div>`;
    const cmd = (id, text) => `<div class="guide-cmd clone"><pre id="${id}">${esc(text)}</pre><button class="btn" data-action="copy" data-target="${id}">Copy</button></div>`;
    const step = (title, body) => `<li><h3>${title}</h3>${body}</li>`;
    const tab = (key, label) => `<button type="button" class="${(key === "ps") === win ? "on" : ""}" data-action="guide-os" data-tab="${key}">${label}</button>`;
    app.innerHTML = `<div class="guide">
      <h1>Hive's git helper${helperVersion() ? ` <small class="muted" id="guide-helper-version" style="font-size:.5em;font-weight:500">${esc(helperVersion())}</small>` : ""}</h1>
      <p class="lead muted">Use plain git with Hive: <code>git clone</code>, <code>git pull</code> and <code>git push</code> for <code>hive://</code> addresses, through your own Freenet node.</p>
      <div class="row" style="margin:1.25rem 0 .25rem"><span class="small muted">Your computer:</span><div class="seg" role="tablist" style="margin:0">${tab("sh", "macOS, Linux")}${tab("ps", "Windows")}</div></div>
      <ol class="guide-steps">
        ${step("Install the helper", tools
          ? `${os("sh", `<p>Paste this into a terminal:</p>${cmd("guide-install", installCommand(tools))}
              <p class="small muted">It downloads the helper for your computer from your node, checks it, and puts it in <code>~/.local/bin</code>.</p>`)}
            ${os("ps", `<p>Paste this into PowerShell:</p>${cmd("guide-install-ps", `& ([scriptblock]::Create((irm ${tools}/install.ps1))) ${tools}`)}
              <p class="small muted">It downloads the helper for your computer from your node, checks it, puts it in <code>%LOCALAPPDATA%\\Programs\\hive</code> and adds that folder to your PATH.</p>`)}
            <p class="small muted">Rather do it by hand? <a href="${esc(tools)}/" target="_blank" rel="noopener">Downloads and manual steps</a>.</p>`
          : `<p class="muted">Open Hive through your Freenet node to see the install command.</p>`)}
        ${step("Check that git finds it", `<p>Open a new terminal and run:</p>${cmd("guide-whoami", "git hive whoami")}
          <p class="small muted">It prints a long key: this computer's own key (step 5 pairs it with yours).</p>
          ${os("sh", `<p class="small">Does git say <code>'hive' is not a git command</code>? Then <code>~/.local/bin</code> isn't on your PATH. Add it, then try again:</p>${cmd("guide-path", 'export PATH="$HOME/.local/bin:$PATH"')}
            <p class="small muted">To keep it, add that line to <code>~/.zshrc</code> (macOS) or <code>~/.bashrc</code> (Linux).</p>`)}
          ${os("ps", `<p class="small muted">In the PowerShell window you installed from, git finds it at once. Windows that were already open, and editors such as VS Code, see the new PATH only once reopened: does git say <code>'hive' is not a git command</code> (or <code>'remote-hive'</code>) there? Close it and open a new one.</p>`)}`)}
        ${step("Point it at your node", usual
          ? `<p>Nothing to do: your node is at <code>${esc(node)}</code>, where the helper looks by default.</p>
            <p class="small muted">If you move your node to another port later, tell git once:</p>${cmd("guide-node", "git config --global hive.node 127.0.0.1:<port>")}`
          : `<p>The helper looks for your node at <code>127.0.0.1:7509</code>. Yours is at <code>${esc(node)}</code>, so tell git once:</p>${cmd("guide-node", `git config --global hive.node ${node}`)}`)}
        ${step("Clone a repository", `${cmd("guide-clone", "git clone hive://<owner>/<name>")}
          <p class="small muted">Every repository's page shows its address under <strong>Clone</strong>. After that, <code>git pull</code> works as usual.</p>
          <p class="small muted" id="guide-lighter"><strong>A big repository, without all of it:</strong> git's own flags work and download only what they need. <code>git clone --depth 1 &lt;address&gt;</code> takes the newest commit and its files; <code>git clone --filter=blob:none &lt;address&gt;</code> takes all of history and a file's content when you open it. <code>git fetch --unshallow</code> takes the rest later. Needs the git helper ${COMPACT_HELPER} or later (<code>git hive version</code>): an earlier one clones everything.</p>`)}
        ${step("Push", `<p>Pair this computer with your Hive key, once, and git pushes as you, wherever you can push from this page:</p>
          <ol class="guide-sub">
            <li>Run:${cmd("guide-pair", "git hive pair")}</li>
            <li>On <a href="#/?tab=devices">Home</a>, under <strong>Devices</strong>, paste the key it printed, name this computer and choose <strong>Pair</strong>. Your node asks you to confirm.</li>
            <li>Then push as usual:</li>
          </ol>${cmd("guide-push", "git push")}
          <p class="small muted">Or push with this computer's own key: send the key from step 2 to the repository's owner, who adds it as a maintainer in the repository's <strong>Settings</strong>.</p>
          <p class="small muted">Not a maintainer? Push your commits as a pull request, no fork needed: <code>git push origin HEAD:refs/for/main</code> stores them and opens a pull request into <code>main</code> (it prints the link); push again to update it. <code>-o title=…</code> names it.</p>`)}
        ${step("Review a pull request locally", `<p>In a clone of the repository, fetch a pull request's commits as a branch of their own, to build and test them before merging:</p>${cmd("guide-pr", "git hive pr <id>")}
          <p class="small muted"><code>&lt;id&gt;</code> is the start of the pull request's id, as its page shows it (<code>#f882559</code>); every pull request's page has the command under <strong>Check out locally</strong>. It works for pull requests from a fork's branch and for those pushed with <code>refs/for</code>, puts the commits on branch <code>pr/&lt;id&gt;</code>, and only reads. <code>--rev 2</code> takes an earlier revision. Then <code>git switch pr/&lt;id&gt;</code>; <code>git switch main</code> takes you back (<code>git stash</code> first if testing changed files). Run <code>git hive pr &lt;id&gt;</code> again for a newer revision.</p>
          <p class="small muted"><strong>Pushing changes:</strong> <code>git push origin HEAD:refs/for/main</code> updates <em>your own</em> open pull request into <code>main</code> with the same topic, and opens a new one otherwise: nobody pushes into someone else's. As a reviewer, ask for changes with line comments, or open your own pull request and mention <code>#&lt;id&gt;</code> in it. As a maintainer, to add fixes and merge: commit on <code>pr/&lt;id&gt;</code>, then <code>git switch main &amp;&amp; git pull &amp;&amp; git merge pr/&lt;id&gt; &amp;&amp; git push</code>, then <strong>Mark merged</strong> on the pull request (the same when <code>main</code> has moved on and the page offers no Merge). Never <code>git push origin pr/&lt;id&gt;</code>: that makes a branch of that name for everyone. Done: <code>git branch -D pr/&lt;id&gt;</code>.</p>`)}
        ${step("Compact a repository's pushes (maintainers)", `<p>Every push is one more fetch for a clone. In a full clone of a repository you maintain, make one push of them:</p>${cmd("guide-compact", "git hive compact")}
          <p class="small muted">It packs what the repository's branches and tags reach from your clone, checks that pack on its own, stores it, and asks before the repository changes: your node if this computer is paired, else this terminal. Pushes of any size: a big push already stored in chunks stays where it is, and only what came after it is stored again. Commits no branch or tag reaches leave the repository with the pushes it replaces. <code>--dry-run</code> stores and changes nothing.</p>
          <p class="small muted" id="guide-compact-remote"><strong>Cloned from GitHub?</strong> When <code>origin</code> isn't the repository on Hive, it uses the clone's one Hive remote (a <code>hive://</code> address) and says so; with more than one, name it: <code>git hive compact &lt;remote&gt;</code>. <code>git remote -v</code> lists them.</p>
          <p class="small muted"><strong>Repair:</strong> if clones stop because a push isn't on the network any more, <code>git hive compact --full</code> stores everything again from your clone. Needs the git helper ${COMPACT_HELPER} or later (<code>git hive version</code>).</p>`)}
        ${step("Bring issues from GitHub (owners and moderators)", `<p>Moving a project here? In a clone of its Hive repository, paired (step 5) as its owner or a moderator, bring its issues and pull requests with their comments:</p>${cmd("guide-import", "git hive import github <owner>/<repo> --dry-run")}
          <p class="small muted">The dry run shows what it would post. Without <code>--dry-run</code> it asks, then posts each thread as you, with its original date and its author's name there; labels become the tags of the same name, and an open pull request comes with its branch, as one pushed with <code>refs/for</code>. Run it again later to bring only what's new. A private repository needs <code>--include-private</code>: posts are public and can't be deleted. Forgejo and Gitea: <code>git hive import forgejo https://&lt;server&gt;/&lt;owner&gt;/&lt;repo&gt;</code>. A token for more than GitHub's 60 reads an hour: <code>GITHUB_TOKEN</code>, or <code>gh auth login</code>.</p>`)}
        ${step("Run CI (maintainers)", `<p>A repository's tests can run on every branch and pull request, on runners its maintainers trust: a file <code>.hive/ci</code> lists the jobs, and <code>hive-runner</code> runs them in throwaway virtual machines (a Mac with Apple silicon, or Linux).</p>
          <p class="small muted" id="guide-ci">The <a href="#/ci">CI guide</a> gets a first runner going in seven steps, with pages on the job file, runners, results, trust, open runners and fixing problems.</p>`)}
        ${step("Keep it up to date", `<p>Now and then, run:</p>${cmd("guide-update", "git hive update")}
          <p class="small muted">It installs the newest published helper in place of yours, from your node, checked against its SHA-256. <code>git hive version</code> shows which one you have${helperVersion() ? `; this page was published with ${esc(helperVersion())}` : ""}. A helper installed before <code>git hive update</code> existed doesn't have it: install it once more with step 1.</p>`)}
        ${step("Use Hive from Claude (optional)", `<p>The helper is also an MCP server, so Claude, or any MCP client, can browse code, read issues and pull requests, and search Explore through your node. In Claude Code, run:</p>${cmd("guide-mcp", "claude mcp add hive -- git hive mcp")}
          <p class="small muted">Other clients: add a server whose command is <code>git</code> with the arguments <code>hive mcp</code>. Then ask about a repository by its address or its page link. It uses the same node as git (step 3). Once this computer is paired (step 5), it can also post as you: open issues and pull requests, comment, close, reopen and edit your posts. Posts are public and signed with your key, so it shows you each one first.</p>`)}
      </ol>
      <div class="card card-pad guide-help">
        <h2>If something goes wrong</h2>
        <dl>
          <dt>can't reach your Freenet node</dt><dd>Start Freenet. If it runs on another port, do step 3.</dd>
          <dt>git: 'hive' is not a git command</dt><dd>git can't find the helper on your PATH: see step 2.</dd>
          <dt id="guide-help-remote-hive">git: 'remote-hive' is not a git command</dt><dd>This terminal started before the helper was on your PATH: open a new terminal (in an editor such as VS Code, restart the editor). Still not? See where it is: <code>where.exe git-remote-hive</code> (Windows) or <code>command -v git-remote-hive</code> (macOS, Linux). Nothing printed means it isn't on your PATH: see step 2.</dd>
          <dt>… isn't a maintainer of this hive</dt><dd>Pair this computer (step 5), or the repository's owner hasn't made you, or this computer's key, a maintainer yet.</dd>
          <dt>A clone stopped halfway</dt><dd>Run it again: it takes up where it stopped. The chunks of a big push it read stay in Hive's cache folder until the push is unpacked (<code>~/Library/Caches/hive</code> on macOS, <code>~/.cache/hive</code> on Linux, <code>%LOCALAPPDATA%\\hive\\cache</code> on Windows); what's left there goes after 7 days.</dd>
          <dt>the hive's pushes don't hold all of its branches' commits</dt><dd>A push isn't on your node or the network. Try again in a minute. If it stays missing, whoever pushed it runs <code>git hive reseed</code>, or a maintainer runs <code>git hive compact --full</code> in a full clone.</dd>
          ${os("ps", `<dt>Windows won't run the helper</dt><dd>Smart App Control (Windows 11) blocks programs that aren't signed, and the helper isn't signed yet. WSL works: inside WSL, use the macOS, Linux steps.</dd>`)}
          <dt>Uninstall</dt><dd>${os("sh", cmd("guide-rm", "rm ~/.local/bin/git-remote-hive ~/.local/bin/git-hive"))}${os("ps", cmd("guide-rm-ps", 'Remove-Item -Recurse "$env:LOCALAPPDATA\\Programs\\hive"'))}</dd>
        </dl>
      </div>
    </div>`;
  }

  /**
   * The CI guide (HV-126, HV-188): docs/ci/, which build.zig puts in the page
   * as ciguide.js, one object of page name → text. `#/ci` is Getting started
   * (README.md), `#/ci/<page>` another page, with the pages listed beside it.
   * A page opened from its folder (the demo) has no ciguide.js.
   */
  const CI_GUIDE_HOME = "README";
  const ciGuideHref = (name) => (name === CI_GUIDE_HOME ? "#/ci" : `#/ci/${encodeURIComponent(name)}`);
  function ciGuide(page) {
    const pages = typeof HIVE_CI_GUIDE === "object" && HIVE_CI_GUIDE ? HIVE_CI_GUIDE : null;
    if (!pages) {
      document.title = "CI · Hive";
      app.innerHTML = `<div class="guide ci-guide"><h1>CI on Hive</h1><p class="lead muted">This guide comes with Hive's page as your node serves it. Opened from its folder, the page doesn't have it: it's <code>docs/ci/</code> in Hive's source.</p></div>`;
      return;
    }
    const has = (n) => Object.prototype.hasOwnProperty.call(pages, n);
    const name = page || CI_GUIDE_HOME;
    const titleOf = (n) => (n === CI_GUIDE_HOME ? "Getting started" : ((/^#\s+(.+)$/m.exec(pages[n]) || [])[1] || n));
    const nav = `<nav class="ci-guide-nav" aria-label="CI guide pages"><ul>${Object.keys(pages).map((n) =>
      `<li><a href="${ciGuideHref(n)}"${n === name ? ' aria-current="page"' : ""}>${esc(titleOf(n))}</a></li>`).join("")}</ul></nav>`;
    let body;
    if (!has(name)) {
      document.title = "CI · Hive";
      body = `<h1>No such page</h1><p class="lead muted">The CI guide has no page called <code>${esc(name)}</code>. Start at <a href="#/ci">Getting started</a>, or pick a page from the list.</p>`;
    } else {
      document.title = name === CI_GUIDE_HOME ? "CI · Hive" : `${titleOf(name)} · CI · Hive`;
      let text = pages[name];
      // HV-163: the guide's install line names the released tools on a node at 7509; the page
      // puts in its own node and tools (another port, a test build), as the git guide does
      if (typeof HIVE_TOOLS !== "undefined") {
        text = text.split(RELEASED_TOOLS_URL).join(`${model.nodeUrl || "http://127.0.0.1:7509"}/v1/contract/web/${HIVE_TOOLS.key}`);
      }
      // links between the guide's own files (job-file.md) open here, as #/ci/job-file
      text = text.replace(/\]\(([A-Za-z0-9-]+)\.md\)/g, (m, n) => (has(n) ? `](${ciGuideHref(n)})` : m));
      body = `<div class="markdown">${markdown(text)}</div>`;
    }
    app.innerHTML = `<div class="guide ci-guide">${nav}<div class="ci-guide-page">${body}</div></div>`;
  }

  /**
   * The branch picker. Each branch's second line (select.js data-sub) says
   * who moved it last and where it points: the branches tab's list, folded in.
   */
  function branchPicker(h, current, navigate = true) {
    // a view pinned to a commit (HV-57): its short id is the value, the branches below
    const pinned = navigate && current && !h.refs.some((r) => r.name === current)
      ? `<option value="${esc(current)}" selected data-sub="commit">${shortSha(current)}</option>` : "";
    return `<label style="margin:0" class="row">${icon("branch")}<select ${navigate ? 'data-action="branch"' : 'id="default-branch"'} aria-label="Branch" data-find="Find a branch…">${pinned}${h.branches.map((b) => {
      const sha = String(b.target ?? "").slice(0, 7);
      const sub = b.signerKey ? `moved by ${personSpoken(b.signerKey, b.signerName)}, ${sha}` : sha;
      const subHtml = `${b.signerKey ? `${avatar(b.signerKey, b.signerName, "sm")}<span>${byHtml(b.signerKey, b.signerName)}</span> · ` : ""}<span class="sha-text">${shortSha(b.target)}</span>`;
      return `<option value="${esc(b.name)}" ${b.name === current ? "selected" : ""}${b.name === h.defaultBranch ? ' data-hint="default"' : ""} data-sub="${esc(sub)}" data-sub-html="${esc(subHtml)}">${esc(b.name)}</option>`;
    }).join("")}</select></label>`;
  }

  /**
   * Who last moved a branch, beside the code view's branch picker: "moved by
   * Mira". The tooltip says how branches work here: each maintainer signs
   * their own slot, and the highest seq wins. Nothing when no key signed it.
   */
  function movedBy(h, b) {
    // HV-191 step 5: a guarded branch the owner's override put where it is
    const pol = b && model.policyCached ? model.policyCached(h) : null;
    const o = pol && pol.on ? overrideOf(pol.branches.get(b.name)) : null;
    if (o) return `<span class="small muted moved-by" title="${esc(`Readers take this commit as ${b.name} by ${overrideWords(o)}${o.when ? `, ${o.when.toLocaleString()}` : ""}`)}">accepted by the owner's override</span>`;
    // HV-191 step 3b: a guarded branch shown at its accepted tip, not where the contract has it
    if (b && b.rawTarget && b.rawTarget !== b.target) return `<span class="small muted moved-by" title="Readers show the newest commit that met the merge policy">accepted by the merge policy</span>`;
    if (!b || !b.signerKey) return "";
    const how = `Every maintainer has their own signed slot for each branch; a branch points where the highest seq says. ${b.name}: seq ${b.seq}, signed by ${model.mode === "live" && model.b58 ? model.b58(b.signerKey) : b.signerName}.`;
    return `<span class="small muted moved-by" title="${esc(how)}">moved by ${byHtml(b.signerKey, b.signerName)}</span>`;
  }

  function breadcrumb(h, branch, path) {
    const parts = path.split("/").filter(Boolean);
    return `<div class="breadcrumb"><a href="${hiveUrl(h)}">${esc(h.name)}</a>${parts.map((p, i) => ` / ${i === parts.length - 1
      ? `<strong>${esc(p)}</strong>` : `<a href="${pathUrl(h, "tree", branch.name, parts.slice(0, i + 1).join("/"))}">${esc(p)}</a>`}`).join("")}</div>`;
  }

  function noCombs(h) {
    if (h.kind === "fgit") return `<div class="card">${emptyState("This repository is quiet", "Nothing pushed yet: its owner pushes with freenet-git.")}</div>`;
    return `<div class="card">${emptyState("This hive is quiet", "Nothing pushed yet. Push the first commits with a git bundle.",
      h.isKeeper && !h.archived ? `<a class="btn primary" href="${hiveUrl(h, "push")}">Push your commits</a>` : "")}</div>`;
  }

  /**
   * A branch whose commit no push holds (HV-18): its push was dropped (say, a
   * maintainer was removed while pushing) or can't be fetched now. Says so,
   * instead of an empty tree. Only shown once every push has been read.
   */
  function missingTip(h, branch) {
    const failed = h.failed ? h.failed.size : 0;
    const why = failed
      ? `${pushes(failed)} of this repository can't be fetched from the network right now, and it may be in one of them. Try again later.`
      : "The push that brought it may have been dropped, for example when its maintainer was removed right after pushing. Anyone who has the commit can push it again.";
    return `<div class="card">
      <div class="card-head">${branchPicker(h, branch.name)}</div>
      ${emptyState("This branch lost its way", `<code>${esc(branch.name)}</code> points to commit <code>${shortSha(branch.target)}</code>, which isn't stored in any of this repository's pushes. ${why}`, "", "worried")}
    </div>`;
  }

  /**
   * HV-168: the Code view's history row, under the files while some lack their last change and
   * pushes are left: filling in by itself (the next push fetched after the view shows), or
   * stopped at what a visit fetches on its own (limits.autoHistoryBytes), with the rest a click away.
   */
  function historyRow(h, entries) {
    const left = h.unloaded.length;
    // HV-182: a chunked push's history being read for the folder: said while it runs
    const reading = !!(h.lastPending && h.lastPending.lazy);
    if ((!left && !h.lazyCut && !reading) || !entries.some((e) => !e.last && !e.older)) return "";
    const read = h.combs.length - left;
    if (reading) return `<div class="card-pad row small muted" id="history-row" style="border-top:1px solid var(--line)"><span id="history-note">Reading last changes from the push's chunks…</span><span class="spacer"></span>${left ? `<button class="btn" data-action="load-history">Load all history</button>` : ""}</div>`;
    // HV-178: the chunked push's own history stopped at that budget, no push left to read
    // (HV-182: or at a chunk that didn't come)
    const [text, button] = !left && h.lazyFailed
      ? ["Some of the history didn't come from the network, so some last changes are missing.", "Try again"]
      : !left
      ? [`Last changes come from the part of the history read so far: the page reads ${formatBytes(HiveModel.limits.autoHistoryBytes)} of it on its own.`, "Read the rest"]
      : h.lastPending && h.lastPending.auto
      ? [`Filling in last changes from the history (${pushes(read)} of ${h.combs.length} read)…`, "Load all history"]
      : h.autoStopped
        ? [`Last changes come from the history read so far (${pushes(read)} of ${h.combs.length}): the page reads ${formatBytes(HiveModel.limits.autoHistoryBytes)} of it on its own.`, `Load the rest (${pushes(left)})`]
        : [`Last changes come from the history read so far (${pushes(read)} of ${h.combs.length}).`, "Load all history"];
    return `<div class="card-pad row small muted" id="history-row" style="border-top:1px solid var(--line)"><span id="history-note">${esc(text)}</span><span class="spacer"></span><button class="btn" data-action="load-history">${esc(button)}</button></div>`;
  }

  /** Resolves once the page's tab is in view (at once when it is). */
  function whenSeen() {
    if (!document.hidden) return Promise.resolve();
    return new Promise((resolve) => {
      const seen = () => { if (document.hidden) return; document.removeEventListener("visibilitychange", seen); resolve(); };
      document.addEventListener("visibilitychange", seen);
    });
  }

  function codeTab(h, branchName, path) {
    const branch = h.resolveRef(branchName);
    if (!branch && h.refs.length) return unknownRef(h, branchName, "tree", path);
    if (!branch) return noCombs(h);
    const entries = h.listDir(branch, path);
    if (!entries && !h.store.commit(branch.target)) return branch.pinned ? unknownRef(h, branchName, "tree", path) : missingTip(h, branch);
    if (!entries) return `${pinnedNote(h, branch, "tree", path)}<div class="card">${emptyState("Not here", `Nothing at <code>${esc(path || "/")}</code> on ${esc(branch.pinned ? shortSha(branch.target) : branch.name)}.`)}</div>`;
    const tip = h.store.commit(branch.target);
    const olderThan = plural(HiveModel.limits.lazyLastCommits, "commit"); // HV-131
    const up = path ? `<li>${icon("dir", "dir")}<a href="${path.includes("/") ? pathUrl(h, "tree", branch.name, path.split("/").slice(0, -1).join("/")) : hiveUrl(h, "tree", branch.name)}">..</a></li>` : "";
    const readme = entries.find((e) => e.type === "blob" && /^readme(\.md|\.markdown|\.txt)?$/i.test(e.name));
    const readmeFile = readme && h.readFile(branch, (path ? path + "/" : "") + readme.name);
    return `${path ? breadcrumb(h, branch, path) : ""}${pinnedNote(h, branch, "tree", path)}${branch.pinned ? "" : policyBand(h, branch.name)}
      <div class="card tree-card">
        <div class="card-head">
          ${branchPicker(h, branch.name)}
          ${movedBy(h, branch)}
          <span class="spacer"></span>
          ${tip ? `<span class="head-tip">${commitAvatar(h, tip.author, { obj: tip })}<span class="small" style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${commitName(h, tip.author, { obj: tip })} ${esc(tip.title)}</span>
          ${ciMark(h, tip.id)}<a class="sha" href="${hiveUrl(h, "commit", tip.id)}">${shortSha(tip.id)}</a></span>` : ""}
          <a class="small" href="${path ? pathUrl(h, "history", branch.name, path) : hiveUrl(h, "commits", branch.name)}"${path ? ' title="The commits that changed this folder"' : ""}>${icon("commit")} History</a>
        </div>
        <div class="card-head code-tools">
          <a class="btn sm" href="${findUrl(h, branch.name)}" title="Go to file (T)" aria-keyshortcuts="T">${icon("file")}Go to file</a>
          <form class="code-search" data-form="code-search" data-ref="${esc(branch.name)}" role="search">${icon("search")}<input type="search" name="q" placeholder="Search code on ${esc(branch.pinned ? shortSha(branch.target) : branch.name)}" autocomplete="off" spellcheck="false" aria-label="Search this branch's code" maxlength="${Q.MAX_QUERY}"></form>
        </div>
        <ul class="list files">${up}${entries.map((e) => {
          const full = (path ? path + "/" : "") + e.name;
          const href = e.type === "tree" ? pathUrl(h, "tree", branch.name, full) : e.type === "blob" ? pathUrl(h, "blob", branch.name, full) : null;
          const name = href ? `<a class="name" href="${href}">${esc(e.name)}</a>` : `<span class="name">${esc(e.name)} <span class="muted small">(submodule)</span></span>`;
          // HV-131: in a chunked push, the newest commits only are looked in: older says so, and its history goes further
          const when = e.last ? relTime(e.last.committer.time) : e.older && href ? `<a href="${pathUrl(h, "history", branch.name, full)}" title="Not changed in the newest ${olderThan}: its history reads further back">over ${olderThan} ago</a>` : "";
          return `<li>${icon(e.type === "tree" ? "dir" : "file", e.type === "tree" ? "dir" : "")}${name}<span class="msg">${e.last ? esc(e.last.title) : ""}</span><span class="when">${when}</span></li>`;
        }).join("")}</ul>
        ${historyRow(h, entries)}
      </div>
      ${readmeFile && !readmeFile.binary ? `<div class="card readme-card" style="margin-top:1rem">${path ? "" : pip("pip", "perch")}<div class="card-head">${icon("file")} <strong>${esc(readme.name)}</strong></div>${/\.txt$/i.test(readme.name) ? `<div class="markdown"><pre>${esc(readmeFile.text)}</pre></div>` : markdownFile(readmeFile, undefined, repoImages(h, branch, path))}</div>` : ""}`;
  }

  /**
   * A view's ref no branch, tag or commit answers to (HV-57): said plainly,
   * with the same place on the default branch, instead of quietly showing the
   * default branch's file.
   */
  function unknownRef(h, ref, kind, path) {
    const def = h.branch();
    const there = def ? (path ? pathUrl(h, kind, def.name, path) : hiveUrl(h, kind === "commits" ? "commits" : "tree", def.name)) : hiveUrl(h);
    return `<div class="card">${emptyState("No such branch or commit", `No branch or commit <code>${esc(ref)}</code> in this repository.`,
      def ? `<a class="btn" href="${there}">Open it on ${esc(def.name)}</a>` : "")}</div>`;
  }

  /** A view pinned to a commit (a permanent link, HV-57): says so, with the way back to the default branch. */
  function pinnedNote(h, ref, kind, path) {
    if (!ref.pinned) return "";
    const def = h.branch();
    const latest = def && !def.pinned ? ` · <a href="${path ? pathUrl(h, kind, def.name, path) : hiveUrl(h, "tree", def.name)}">the latest on ${esc(def.name)}</a>` : "";
    return `<p class="small muted pinned-note">Viewing commit <a class="sha" href="${hiveUrl(h, "commit", ref.target)}">${shortSha(ref.target)}</a>${latest}</p>`;
  }

  /** The commit a ref's lines are pinned to: a branch's tip, a tag's commit, a pinned id. */
  function commitOf(h, ref) {
    if (ref.pinned) return ref.target;
    const p = h.store.peel(ref.target);
    return p && p.type === "commit" ? p.id : ref.target;
  }

  /**
   * A file. `q` is the address's query (HV-57): `lines` selects lines; a
   * markdown file shows its source when lines are asked for or `plain` is.
   */
  function blobTab(h, ref, path, q = { lines: null, plain: false }) {
    const branch = h.resolveRef(ref);
    if (!branch) return unknownRef(h, ref, "blob", path);
    const f = h.readFile(branch, path);
    if (!f && !h.store.commit(branch.target)) return branch.pinned ? unknownRef(h, ref, "blob", path) : missingTip(h, branch);
    if (!f) return `${pinnedNote(h, branch, "blob", path)}<div class="card">${emptyState("No such file", `Nothing at <code>${esc(path)}</code> ${branch.pinned ? `in commit <code>${shortSha(branch.target)}</code>` : "on this branch"}.`)}</div>`;
    const md = !f.binary && /\.(md|markdown)$/i.test(path);
    const big = md && f.data.length > MARKDOWN_MAX; // not formatted anyway: its numbered lines, always
    const source = md && (q.lines || q.plain);
    const count = f.binary ? 0 : fileLines(f.text).length;
    // a branch link whose lines are past the end: the last line, and a note
    let sel = f.binary ? null : q.lines, past = "";
    if (sel && count <= CODE_MAX_LINES && sel.b > count) {
      const verb = sel.a === sel.b ? "isn't" : sel.a > count ? "aren't" : "aren't all";
      past = `<div class="card-pad small muted past-end">${esc(L.label(sel))} ${verb} in this version (the file has ${plural(count, "line")}).${branch.pinned ? "" : ` This link follows <code>${esc(branch.name)}</code>; a permanent link doesn't move.`}</div>`;
      sel = { a: Math.min(sel.a, count), b: count };
    }
    lineState = !f.binary && (!md || source || big) ? { h, ref: branch, path, sel, anchor: sel ? sel.a : null, plain: !!(md && q.plain) } : null;
    const table = { links: true, sel };
    const body = f.binary ? `<div class="card-pad muted">Binary file, ${formatBytes(f.data.length)}.</div>`
      : big ? `${past}${markdownFile(f, table)}` : md && !source ? markdownFile(f, undefined, repoImages(h, branch, path.split("/").slice(0, -1).join("/"))) : `${past}${codeTable(f.text, table)}`;
    const lines = f.binary ? "" : `${plural(count, "line")} · `;
    const toggle = md && !big ? `<div class="seg md-toggle" role="group" aria-label="Show">${[["Preview", pathUrl(h, "blob", branch.name, path), !source], ["Source", pathUrl(h, "blob", branch.name, path) + "?plain", source]]
      .map(([label, href, on]) => `<a href="${href}" class="${on ? "on" : ""}"${on ? ' aria-current="true"' : ""}>${label}</a>`).join("")}</div>` : "";
    const pill = `<span class="pill sel-pill" id="line-pill"${sel ? "" : " hidden"}>${sel ? esc(L.label(sel)) : ""}</span>`;
    const goTo = lineState && count <= CODE_MAX_LINES ? `<button type="button" class="btn sm" data-action="goto-line" title="Go to a line or a range (L)" aria-keyshortcuts="L">Go to line</button>` : "";
    return `${breadcrumb(h, branch, path)}${pinnedNote(h, branch, "blob", path)}
      ${path === HiveCI.PATH && !f.binary ? ciCard(h, branch, HiveCI.parse(f.text)) : ""}
      ${path === HivePolicy.PATH ? policyCard(h, branch, HivePolicy.parse(f.binary ? "\0" : f.text)) : ""}
      <div class="card">
        <div class="card-head">${branchPicker(h, branch.name)}<span class="muted small">${lines}${formatBytes(f.data.length)}</span>${lineState ? pill : ""}${toggle}<span class="spacer"></span>${goTo}${fileViews(h, branch, path, "blob", { blame: !f.binary })}<span class="mono small muted">${shortSha(f.id)}</span></div>
        ${body}
      </div>`;
  }

  // ---- HV-122: CI's job file ----

  /**
   * What `.hive/ci` says, read as hive-runner reads it (web/ci.js): its jobs
   * and trusted runners, or its errors, each linked to its line. A file with
   * errors runs nothing and trusts nobody. Runners are trusted only from the
   * default branch's file.
   */
  function ciCard(h, branch, file) {
    const at = (n) => `${pathUrl(h, "blob", branch.name, HiveCI.PATH)}?${L.query({ lines: { a: n, b: n } })}`;
    const head = `<div class="card-head"><strong>CI job file</strong><span class="muted small">${branch.name === h.defaultBranch ? "on the default branch: its runners are the ones trusted" : `runners are trusted only from <code>${esc(h.defaultBranch)}</code>'s file`}</span><span class="spacer"></span><a class="small" id="ci-guide-link" href="#/ci/job-file">How to write this file</a></div>`;
    if (!file.valid) {
      return `<div class="card ci-card" id="ci-card">${head}
        <div class="card-pad small"><strong>${plural(file.problems.length, "error")}${file.problems.length >= 20 ? " (reading stopped there)" : ""}:</strong> nothing runs and no runner is trusted until ${file.problems.length === 1 ? "it's" : "they're"} fixed. <a id="ci-problems-link" href="#/ci/problems">Every error and its fix</a></div>
        <ul class="list">${file.problems.map((q) => `<li class="small">${q.line ? `<a href="${at(q.line)}">Line ${q.line}</a>` : "The file"}: ${esc(q.message)}</li>`).join("")}</ul></div>`;
    }
    const runner = (r) => `<li class="small">${r.label ? `<strong>${esc(r.label)}</strong>` : ""}<span class="mono muted" title="Key ${esc(r.key)}">${esc(model.b58 ? shortKey(model.b58(r.key)) : `${r.key.slice(0, 12)}…`)}</span></li>`;
    // HV-184: the dependencies the runner fetches for it, before the job runs with no network
    const job = (j) => `<li class="small"><a href="${at(j.line)}"><strong>${esc(j.name)}</strong></a><span class="muted">${esc(j.platforms.join(", "))} · ${plural(j.run.length, "command")} · ${j.timeout} min${j.deps && j.deps.length ? ` · deps: ${esc(j.deps.join(", "))}` : ""}</span></li>`;
    const listOf = (rs) => (rs.length ? `<ul class="list ci-runners">${rs.map(runner).join("")}</ul>` : "");
    return `<div class="card ci-card" id="ci-card">${head}
      ${file.jobs.length ? `<ul class="list">${file.jobs.map(job).join("")}</ul>` : '<div class="card-pad small muted">No jobs yet.</div>'}
      ${branch.name === h.defaultBranch ? `<div class="card-pad small muted ci-runners-head">${file.runners.length ? `Trusted runners: ${plural(file.runners.length, "key")}` : "No trusted runners: no run's result counts until one is listed under <code>runners:</code>."}</div>
      ${listOf(file.runners)}` : otherBranch()}
      ${file.open ? openPart(file.open) : ""}
    </div>`;
    /**
     * The owner's 5B: on another branch, the runners whose results count are
     * the default branch's (named first); what this branch's file adds is
     * said apart, with why it doesn't count yet.
     */
    function otherBranch() {
      const main = `<code>${esc(h.defaultBranch)}</code>`;
      const named = (rs) => rs.map((r) => `${r.label ? `<strong>${esc(r.label)}</strong> ` : ""}<span class="mono muted" title="Key ${esc(r.key)}">${esc(model.b58 ? shortKey(model.b58(r.key)) : `${r.key.slice(0, 12)}…`)}</span>`).join(", ");
      const d = defaultCiFile(h);
      const extra = d && d.valid ? file.runners.filter((r) => !HiveCI.trusts(d, r.key)) : file.runners;
      const one = extra.length === 1;
      const adds = (also) => (extra.length ? `<div class="card-pad small ci-runners-extra">This branch's file ${also ? "also " : ""}lists ${named(extra)}: ${one ? "its" : "their"} results don't count until ${main}'s file lists ${one ? "it" : "them"}.</div>` : "");
      if (!d) return `<div class="card-pad small muted ci-runners-head">The runners whose results count are listed in ${main}'s file, which isn't read here.</div>${adds(false)}`;
      if (!d.valid) return `<div class="card-pad small muted ci-runners-head">${main}'s file has errors: no runner's results count until they're fixed.</div>${adds(false)}`;
      return `<div class="card-pad small muted ci-runners-head">${d.runners.length ? `Runners whose results count, on every branch: ${main}'s, ${plural(d.runners.length, "key")}` : `No runner's results count: ${main}'s file lists none.`}</div>
        ${listOf(d.runners)}${adds(d.runners.length > 0)}`;
    }
    /** HV-130: `open:`, what the repository lets strangers' runners do. */
    function openPart(o) {
      const platforms = o.platforms.length ? `${esc(o.platforms.join(", "))}${o.platformsGiven ? "" : " (every platform the jobs name)"}` : "no platform yet (no job names one)";
      return `<div class="card-pad small" id="ci-open"><a href="${at(o.line)}"><strong>Open runners</strong></a> may run this repository: ${platforms}. A stranger's result counts once ${o.agree === 1 ? "1 stranger" : `${o.agree} strangers`} scoring at least ${o.score} agree, or a trusted runner does.${branch.name === h.defaultBranch ? "" : ` Only <code>${esc(h.defaultBranch)}</code>'s <code>open:</code> counts.`} <span class="muted">Open runners find it when it asks on CI wanted (Settings → CI wanted).</span></div>`;
    }
  }

  /**
   * HV-189: no `.hive/ci` yet: a ready first file to copy, with the runners
   * your profile lists (My runners), as `hive-runner init` prints it.
   */
  function ciStarterCard(h) {
    const prof = model.me && model.profileOf ? model.profileOf(model.me.key) : null;
    const keys = (prof && prof.runners) || [];
    const runners = keys.map((k) => {
      const p = model.profileOf ? model.profileOf(k) : null;
      return { key: model.b58 ? model.b58(k) : k, label: p && p.runner && p.runner.label, platforms: (p && p.runner && p.runner.platforms) || [] };
    });
    const platform = runners.flatMap((r) => r.platforms).find((x) => x.startsWith("linux-")) || "linux-arm64";
    const text = HiveCI.starter(runners, platform);
    const main = `<code>${esc(h.defaultBranch)}</code>`;
    return `<div class="card" id="ci-card"><div class="card-head"><strong>CI job file</strong></div>
      <div class="card-pad small muted">No <code>${HiveCI.PATH}</code> on ${main}. It lists the jobs to run and the runners whose results count: <a href="#/ci">how to write one</a>.</div>
      <div class="card-pad" id="ci-starter-card"><div class="row"><span class="small muted">${runners.length
        ? `A first file with your runners: commit it as <code>${HiveCI.PATH}</code> on ${main}, with your tests' command as the run line.`
        : `A first file: put your runner's key in it (<code>hive-runner init</code> prints it), your tests' command as the run line, and commit it as <code>${HiveCI.PATH}</code> on ${main}.`}</span><span class="spacer"></span><button class="btn" data-action="copy" data-target="ci-starter">Copy</button></div>
      <div class="guide-cmd"><pre id="ci-starter">${esc(text)}</pre></div></div></div>`;
  }

  /** Settings' CI card: the default branch's `.hive/ci`, when its commit is read. */
  function ciSettingsCard(h) {
    if (h.kind === "fgit") return "";
    const branch = h.resolveRef(h.defaultBranch);
    const tip = branch && h.store.commit(branch.target);
    if (!tip) return "";
    const e = h.store.lookup(tip.tree, HiveCI.PATH);
    if (!e) return ciStarterCard(h);
    const f = h.readFile(branch, HiveCI.PATH);
    return f && !f.binary ? ciCard(h, branch, HiveCI.parse(f.text)) : "";
  }

  /** The default branch's `.hive/ci`, read, or null when its commit or the file isn't here. */
  function defaultCiFile(h) {
    if (h.kind === "fgit") return null;
    const branch = h.resolveRef(h.defaultBranch);
    const tip = branch && h.store.commit(branch.target);
    if (!tip || !h.store.lookup(tip.tree, HiveCI.PATH)) return null;
    const f = h.readFile(branch, HiveCI.PATH);
    return f && !f.binary ? HiveCI.parse(f.text) : null;
  }

  // ---- HV-191: the merge policy ----

  /**
   * What `.hive/policy` says, read as the helper reads it (web/policy.js): the
   * branches it guards, each rule with what it needs, or its errors, each
   * linked to its line. Only the default branch's file counts; with errors,
   * every change needs the strictest rule Hive could read.
   */
  function policyCard(h, branch, file) {
    const P = HivePolicy;
    const at = (n) => `${pathUrl(h, "blob", branch.name, P.PATH)}?${L.query({ lines: { a: n, b: n } })}`;
    const lineLink = (n) => (n ? `<a href="${at(n)}">Line ${n}</a>` : "The file");
    const main = `<code>${esc(h.defaultBranch)}</code>`;
    const onDefault = branch.name === h.defaultBranch;
    const guarded = [h.defaultBranch, ...file.branches.map((g) => g.text).filter((t) => t !== h.defaultBranch)];
    const words = (n) => P.needWords(n).map(esc).join(" · ");
    const head = `<div class="card-head"><strong>Merge policy</strong><span class="muted small">${onDefault
      ? `guards ${guarded.map((b) => `<code>${esc(b)}</code>`).join(", ")}`
      : `only ${main}'s file counts`}</span><span class="spacer"></span><a class="small" id="policy-guide-link" href="#/ci/policy">How to write this file</a></div>`;
    const strictest = P.strictest(file);
    let top = "";
    if (file.unreadable) {
      top = `<div class="card-pad small"><strong>This file can't be read</strong> (${esc(file.problems[0].message)}): every change needs ${esc(P.needWords(strictest)[0])}.</div>`;
    } else if (!file.valid) {
      top = `<div class="card-pad small"><strong>${plural(file.problems.length, "error")}${file.problems.length >= 20 ? " (reading stopped there)" : ""}:</strong> until ${file.problems.length === 1 ? "it's" : "they're"} fixed, every change needs the strictest rule: ${words(strictest)}. <a id="policy-problems-link" href="#/ci/policy">Every error and its fix</a></div>
        <ul class="list">${file.problems.map((q) => `<li class="small">${lineLink(q.line)}: ${esc(q.message)}</li>`).join("")}</ul>`;
    }
    const rule = (r) => `<li class="small"><a href="${at(r.line)}">${r.globs.map((g) => `<code>${esc(g.text)}</code>`).join(" ")}</a><span class="muted">${words(r.need)}</span></li>`;
    const rules = file.unreadable || !file.rules.length ? "" : `<div class="card-pad small muted policy-rules-head">Each changed path takes the first rule that covers it; a change needs the strictest of them.</div><ul class="list" id="policy-rules">${file.rules.map(rule).join("")}</ul>`;
    const warnings = file.warnings.length ? `<ul class="list policy-warnings">${file.warnings.map((w) => `<li class="small muted">${lineLink(w.line)}: ${esc(w.message)}</li>`).join("")}</ul>` : "";
    const fixed = file.valid ? `<div class="card-pad small muted" id="policy-strictest">Changes under <code>.hive/</code>, paths no rule covers and history rewrites need the strictest rule: ${words(strictest)}.</div>` : "";
    return `<div class="card ci-card" id="policy-card">${head}${top}${rules}${warnings}${fixed}</div>`;
  }

  /** Settings' merge policy card: the default branch's `.hive/policy`, when its commit is read. */
  function policySettingsCard(h) {
    if (h.kind === "fgit") return "";
    const branch = h.resolveRef(h.defaultBranch);
    const tip = branch && h.store.commit(branch.target);
    if (!tip) return "";
    if (!h.store.lookup(tip.tree, HivePolicy.PATH)) {
      return `<div class="card" id="policy-card"><div class="card-head"><strong>Merge policy</strong></div>
        <div class="card-pad small muted">No <code>${HivePolicy.PATH}</code> on <code>${esc(h.defaultBranch)}</code>: a maintainer's push moves a branch at once. A policy asks for passes, reviews or more maintainers first, path by path: <a href="#/ci/policy">how to write one</a>.</div></div>`;
    }
    const f = h.readFile(branch, HivePolicy.PATH);
    return f ? policyCard(h, branch, HivePolicy.parse(f.binary ? "\0" : f.text)) : "";
  }

  /**
   * HV-130 step 6b: Settings' CI wanted card, for the owner and maintainers:
   * asking open runners to run this repository (a post on the board, for 30
   * days), what's posted now, taking it back. Filled in when the board comes
   * (h.wanted: model.wantedOf).
   */
  function wantedCard(h) {
    if (model.mode !== "live" || h.kind === "fgit" || !h.isKeeper || !model.wantedOf) return "";
    const w = h.wanted;
    const file = defaultCiFile(h);
    const open = file && file.valid ? file.open : null;
    const date = (d) => d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
    const head = '<div class="card-head"><strong>CI wanted</strong><span class="muted small">ask open runners, people\'s machines that take strangers\' jobs, to run this repository</span><span class="spacer"></span><a class="small" href="#/explore/ci-wanted">See the board</a></div>';
    const mine = w && w.mine;
    const state = w === undefined ? "Checking CI wanted…"
      : !w ? "CI wanted can't be read right now."
      : w.banned ? "Not posted: the moderators banned your key, or the owner's, from CI wanted or the public meadow."
      : w.hidden ? "Not posted: the moderators hid this repository from CI wanted or the public meadow."
      : w.evicted ? (w.full ? "Not kept: this part of the board is full. Try again later." : "Not kept: the board dropped your post. Post it again: there's room now.")
      : mine && w.mineOld ? `Your post is from the last period: it shows until ${date(w.ends)}. Post again to keep asking.`
      : mine ? `Posted until ${date(w.ends)}: ${esc(mine.platforms.join(", "))}, about ${mine.need.toLocaleString()} CPU-minutes a day${mine.about.image ? `, image: ${esc(mine.about.image)}` : ""}.`
      : "Not posted: open runners don't know this repository wants help.";
    const others = w ? w.posts.filter((x) => x.signer !== model.me.key) : [];
    const blocked = !w || w.banned || w.hidden;
    const form = !open ? `<p class="small muted" style="margin:0">Open runners run only a repository whose <code>.hive/ci</code> on <code>${esc(h.defaultBranch)}</code> has an <code>open:</code> section. <a href="#/ci/open-runners">Add one</a> first, then post here.</p>`
      : blocked ? "" : `<div class="stack" id="wanted-form">
          <div class="field"><label>Platforms</label><div class="row" style="gap:.8rem">${open.platforms.map((p) => `<label class="check small"><input type="checkbox" class="wanted-platform" value="${esc(p)}"${!mine || mine.platforms.includes(p) ? " checked" : ""}> ${esc(p)}</label>`).join("") || '<span class="small muted">No job names a platform yet.</span>'}</div></div>
          <div class="row" style="gap:.8rem;align-items:flex-end">
            <div class="field" style="flex:0 0 11rem;margin:0"><label for="wanted-need">CPU-minutes a day</label><input type="number" id="wanted-need" min="0" max="10000" step="1" value="${mine ? mine.need : 60}"></div>
            <div class="field" style="flex:1 1 14rem;margin:0"><label for="wanted-image">What the jobs need</label><input type="text" id="wanted-image" maxlength="80" placeholder="e.g. zig 0.15.1 on debian" value="${esc(mine && mine.about.image ? mine.about.image : "")}"></div>
          </div>
          <div class="field" style="margin:0"><label for="wanted-note">A note for runners <span class="muted">(optional)</span></label><input type="text" id="wanted-note" maxlength="160" value="${esc(mine && mine.about.note ? mine.about.note : "")}"></div>
        </div>`;
    const buttons = !w ? "" : `${open && !blocked && open.platforms.length ? `<button class="btn primary" data-action="wanted-post">${!mine ? "Post" : w.mineOld ? "Post again for this period" : "Update the post"}</button>` : ""}${mine ? '<button class="btn" data-action="wanted-unwant">Take it back</button>' : ""}`;
    return `<div class="card" id="wanted-card">${head}
      <div class="card-pad stack">
        <div class="row"><span class="small">${state}</span><span class="spacer"></span>${buttons}</div>
        ${w ? form : ""}
        ${others.length ? `<p class="small muted" style="margin:0">Also posted for it: ${others.map((x) => `${personHtml(x.signer)}${x.own ? " (the owner)" : ""}`).join(", ")}.</p>` : ""}
        <p class="small muted" style="margin:0">A post shows the repository, its platforms, about how many CPU-minutes a day it needs and what the jobs need, signed by your key, for this period of 30 days. Runners still run only what <code>open:</code> allows, and a stranger's pull request still waits for a maintainer's approval. Each post takes a few seconds of work in this page (a proof of work).</p>
        <span class="small muted" id="wanted-status"></span>
      </div>
    </div>`;
  }

  // ---- HV-125: CI checks: the trusted runners' results, a run's log, approving a run ----

  const CI = HiveCI;
  const CI_WORDS = { passed: "passed", failed: "failed", error: "error", running: "running", queued: "queued", cancelled: "cancelled", none: "no checks", disputed: "disputed", unconfirmed: "not confirmed", timedout: "timed out" };
  // HV-130: what an open runner's result is worth here (web/exchange.js confirm's roles)
  const ROLE_WORDS = {
    counted: "counted: confirmed by independent open runners", agrees: "agrees with what counted", outvoted: "outvoted: what counted says otherwise",
    disputes: "disputed: the results that count disagree", ineligible: "doesn't count: its score is below the file's, or it isn't independent",
    unconfirmed: "not confirmed yet", none: "",
  };
  /** The checks this view can show now (the model's last read), or null. */
  const ciNow = (h) => (h.kind !== "fgit" && model.ciCached ? model.ciCached(h) : null);
  /** Whether `ci` (a read) has checks to show: listed runners, or `open:` (HV-130). */
  const ciHas = (ci) => !!(ci && (ci.runners.length || ci.open));
  const ciIcon = (state) => (state === "passed" ? icon("check-circle") : state === "failed" || state === "error" || state === "timedout" || state === "cancelled" ? icon("x-circle") : '<span class="ci-dot" aria-hidden="true"></span>');
  /** A run's or a commit's state in a row: its mark, or Pip flying while it runs (HV-132). The inline marks beside commits keep the dot. */
  const ciMarkSpan = (state) => `<span class="ci-mark ${state}">${state === "running" ? pipFly("ci-pip", "Running") : ciIcon(state)}</span>`;
  /**
   * HV-130: a commit's runs as this page shows them (web/ci.js judge): the
   * listed runners' as in phase 1, open runners' worth what confirm says.
   * { rows, summary, groups }.
   */
  function ciView(h, commit) {
    const ci = ciNow(h);
    // a run still "running" long past its job's limit shows as timed out (its runner stopped)
    const list = ci ? CI.checks.settle(CI.checks.ofCommit(ci.runs, commit), ci.file, Math.floor(Date.now() / 1000), `refs/heads/${h.defaultBranch}`) : [];
    const ctx = model.ciContext ? model.ciContext(h) : {};
    const v = CI.checks.judge(ci ? ci.file : null, list, ctx);
    // HV-190: each run's attestation as this page last read it (`attState`), and what was reproduced
    v.rows = v.rows.map((r) => { const st = ciAttState(r); return { ...r, attState: st, att: st && st.status === "ok" ? st.att : null }; });
    v.reproduced = CI.attest.reproduced(v.rows, ctx.owners || new Map());
    return v;
  }
  /** HV-190: a run's attestation as the model last read it (undefined: not read, or the run has none). */
  function ciAttState(r) {
    const id = CI.runs.extOf(r).att;
    return id && model.ciAttCached ? model.ciAttCached(id, r.runner.key) : undefined;
  }
  /** HV-190: the most runners that made one of a run's outputs (1 when none was reproduced, 0 without outputs). */
  const ciMostReproduced = (r, reproduced) => (r.att ? Math.max(0, ...r.att.outputs.map((o) => reproduced.get(o.subject) || 0)) : 0);
  const sizeWords = (n) => (n < 1024 ? `${n} B` : n < 1 << 20 ? `${(n / 1024).toFixed(1)} KiB` : n < 1 << 30 ? `${(n / (1 << 20)).toFixed(1)} MiB` : `${(n / (1 << 30)).toFixed(2)} GiB`);
  /** A stranger's row shows its own state only once what it says counts (counted, agrees); else grey. */
  const ciShown = (r) => (!r.runner.stranger || r.role === "counted" || r.role === "agrees" || !HiveExchange.outcome(r.status) ? r.status : r.role === "disputes" ? "disputed" : "unconfirmed");
  /** An open runner's label: its card's (when this page read it), else its key's start. */
  function runnerName(key) {
    const p = model.profileOf ? model.profileOf(key) : null;
    return p && p.runner && p.runner.label ? p.runner.label : "";
  }
  const runnerHref = (key) => `#/runner/${encodeURIComponent(model.mode === "live" && model.b58 ? model.b58(key) : key)}`;
  /** A stranger's score badge (cached a day; "…" while it's computed). */
  function scoreBadge(key) {
    const s = model.scoreOf ? model.scoreOf(key) : null;
    return `<a class="pill ci-score${s === null ? " pending" : s >= 50 ? " high" : ""}" href="${runnerHref(key)}" title="Its global trust score (0–100): from its agreements with runners public repositories list. Select it for the evidence.">${s === null ? "score …" : `score ${s}`}</a>`;
  }
  /** A run's address: its log, under the commit's checks. */
  const ciRunUrl = (h, r) => hiveUrl(h, "checks", r.commit, r.job, r.platform, r.runner.key.slice(0, 16));
  const ciRunner = (r) => {
    const label = r.runner.label || (r.runner.stranger ? runnerName(r.runner.key) : "");
    const shown = label ? esc(label) : `<span class="mono">${esc(r.runner.key.slice(0, 12))}…</span>`;
    return r.runner.stranger ? `<a href="${runnerHref(r.runner.key)}">${shown}</a>` : shown;
  };
  function ciTook(r) {
    if (!r.started) return "";
    const s = (r.ended || Math.floor(Date.now() / 1000)) - r.started;
    const t = s < 60 ? `${s} s` : s < 3600 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`;
    return r.ended ? `in ${t}` : r.status === "timedout" ? `no result in ${t}` : `for ${t}`;
  }

  /**
   * A commit's check sticker (the owner's 1B): its runs' worst state and how
   * many are in it ("2 passed", "1 failed"), linking to its checks; hovering
   * says each job and platform. Nothing for a commit no trusted runner ran.
   * In a slot the view fills in when the checks come (ciFill).
   */
  function ciMark(h, commit) {
    const { rows, summary: s } = ciView(h, commit);
    const line = (r) => `${r.job} · ${r.platform}: ${CI_WORDS[r.status]}${r.runner.stranger ? ` by an open runner${ROLE_WORDS[r.role] ? ` (${ROLE_WORDS[r.role]})` : ""}${typeof model.scoreOf === "function" && model.scoreOf(r.runner.key) !== null ? `, score ${model.scoreOf(r.runner.key)}` : ""}` : ""}`;
    const inner = s.total ? `<a class="pill ci-state ci-pill ${s.state}" href="${hiveUrl(h, "checks", commit)}" title="${esc(`${CI.checks.describe(s)}\n${rows.map(line).join("\n")}`)}" aria-label="Checks: ${esc(CI.checks.describe(s))}"><span class="ci-mark ${s.state}">${ciIcon(s.state)}</span>${esc(CI.checks.short(s))}</a>` : "";
    return `<span class="ci-slot" data-ci="${esc(commit)}">${inner}</span>`;
  }

  /**
   * A commit's runs as rows: state, job and platform, runner, how long, the
   * log. HV-130: an open runner's row is grey until what it says counts, with
   * its role, its score and, for a maintainer, Accept this runner; listed
   * runners say so when strangers are beside them (`mixed`).
   */
  function ciRows(h, rows, mixed = false, reproduced = new Map()) {
    const may = model.mode === "live" && h.isKeeper && !h.archived;
    // HV-190: the job hash's start (what ran, exactly) and, when another runner made the same file, by how many
    const prov = (r) => {
      if (!r.att) return "";
      const n = ciMostReproduced(r, reproduced);
      return `<span class="muted mono ci-jobhash" title="Job hash ${esc(r.att.job)}: the commit, the job, the platform, the image and the packages it ran with">job ${esc(r.att.job.slice(0, 8))}</span>${n > 1 ? `<span class="pill ci-repro" title="Another runner whose results count here made the same output file, byte for byte">reproduced by ${n}</span>` : ""}`;
    };
    return `<ul class="list ci-runs">${rows.map((r) => { const st = ciShown(r); return `<li class="small${r.runner.stranger ? " ci-stranger" : ""}"${r.runner.stranger ? ` data-runner="${esc(r.runner.key)}"` : ""}>
        ${ciMarkSpan(st)}
        <a href="${ciRunUrl(h, r)}"><strong>${esc(r.job)}</strong></a><span class="muted">${esc(r.platform)}</span>
        <span class="pill ci-state ${st}">${CI_WORDS[r.status]}</span>
        ${r.runner.stranger ? `${ROLE_WORDS[r.role] ? `<span class="muted ci-role">${esc(ROLE_WORDS[r.role])}</span>` : ""}${scoreBadge(r.runner.key)}` : mixed ? '<span class="muted ci-role">listed by this repository</span>' : ""}
        ${prov(r)}
        <span class="spacer"></span><span class="muted">${r.runner.stranger ? "open runner " : ""}${ciRunner(r)}${ciTook(r) ? ` · ${ciTook(r)}` : ""}${r.ended ? ` · ${relTime(r.ended)}` : ""}</span>
        ${r.log ? `<a class="btn sm" href="${ciRunUrl(h, r)}">Log</a>` : ""}
        ${r.runner.stranger && may ? `<button class="btn sm" data-action="accept-runner" data-key="${esc(r.runner.key)}" title="List this runner in .hive/ci: its results then count on their own">Accept this runner</button>` : ""}
      </li>`; }).join("")}</ul>`;
  }

  /** HV-130: a disputed run's results side by side: each runner's outcome and its log. */
  function ciDisputes(h, v) {
    const rows = v.groups.filter((g) => g.state === "disputed").map((g) => {
      const said = v.rows.filter((r) => r.job === g.job && r.platform === g.platform && HiveExchange.outcome(r.status));
      return `<li class="small ci-dispute"><strong>${esc(g.job)}</strong><span class="muted">${esc(g.platform)}</span><span class="pill ci-state disputed">disputed</span>
        <span>${said.map((r) => `${ciRunner(r)} says <strong>${esc(r.status)}</strong>${r.log ? ` (<a href="${ciRunUrl(h, r)}">log</a>)` : ""}`).join(", ")}: neither counts until they agree.</span></li>`;
    });
    return rows.length ? `<ul class="list ci-disputes">${rows.join("")}</ul>` : "";
  }

  /** The commit page's card of its checks (empty when it has none). */
  function ciCommitCard(h, commit) {
    const v = ciView(h, commit);
    if (!v.rows.length) return `<div id="ci-commit-card" data-commit="${esc(commit)}"></div>`;
    const s = v.summary;
    const mixed = v.rows.some((r) => r.runner.stranger);
    // running: a row below shows Pip flying, so the head has no pulsing dot as well
    return `<div class="card ci-card" id="ci-commit-card" data-commit="${esc(commit)}" style="margin-bottom:1rem"><div class="card-head">${s.state === "running" ? "" : `<span class="ci-mark ${s.state}">${ciIcon(s.state)}</span>`}<strong>Checks</strong><span class="muted small">${esc(CI.checks.describe(s))}</span></div>${ciDisputes(h, v)}${ciRows(h, v.rows, mixed, v.reproduced)}${mixed ? '<div class="card-pad small muted ci-open-note">Open runners aren\'t listed in <code>.hive/ci</code>: their results count once a listed runner agrees, or enough independent open runners with a high enough score agree (the file\'s <code>open:</code>). Until then they\'re grey.</div>' : ""}</div>`;
  }

  /**
   * A pull request's checks at `tip`, a row of its summary card: its runs, or
   * "waiting for approval" (a stranger's commit no maintainer approved: no
   * trusted runner runs it until one does) with Approve run for maintainers.
   */
  function ciPullRow(h, th, tip) {
    const ci = ciNow(h);
    const slot = `id="ci-pull-row" data-thread="${th.id}" data-tip="${esc(tip || "")}"`;
    if (!ci || !tip || !ciHas(ci)) return `<div ${slot}></div>`;
    const v = ciView(h, tip);
    if (v.rows.length) {
      const s = v.summary;
      return `<div class="row pull-checks" ${slot}><span class="muted">Checks</span>${ciMarkSpan(s.state)}<span>${esc(CI.checks.describe(s))}</span><span class="spacer"></span><a class="btn sm" href="${hiveUrl(h, "checks", tip)}">Details</a></div>`;
    }
    const maintainer = (h.keepers || []).some((k) => k.key === th.author || k.id === th.author) || th.author === h.ownerKey;
    if (th.status !== "open" || !CI.checks.waits(maintainer, th.approvals, tip)) return `<div ${slot}></div>`;
    const may = model.mode === "live" && h.isKeeper && !h.archived;
    return `<div class="row pull-checks" ${slot}><span class="pill ci-state waiting"><span class="ci-mark queued"><span class="ci-dot" aria-hidden="true"></span></span>waiting for approval</span>
      <span class="muted">CI runs a pull request from someone who isn't a maintainer once a maintainer approves its commit <span class="sha">${shortSha(tip)}</span>.</span>
      <span class="spacer"></span>${may ? `<button class="btn sm" data-action="approve-run" data-id="${th.id}" data-tip="${esc(tip)}" title="Let the trusted runners run this commit">${icon("check-circle")}Approve run</button>` : ""}</div>`;
  }

  /** A pull request's tip as the view knows it: the branch's (read), else its newest revision's. */
  function pullTip(th, d) {
    if (d && !d.error && d.tip) return d.tip;
    const revs = th.revisions || [];
    return revs.length ? revs[revs.length - 1].tip : null;
  }

  /** The checks of a commit (`commit` set), or one run's log (`run` too): HV-125's own view. */
  function checksTab(h, commit, run, logText) {
    const ci = ciNow(h);
    const c = h.store.commit(commit);
    const head = `<div class="card card-pad" style="margin-bottom:1rem"><div class="row small">${icon("commit")}<a class="sha" href="${hiveUrl(h, "commit", commit)}">${shortSha(commit)}</a>${c ? `<strong style="min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(c.title)}</strong>` : ""}<span class="spacer"></span>${run ? `<a href="${hiveUrl(h, "checks", commit)}">All checks</a>` : ""}</div></div>`;
    if (!ciHas(ci)) {
      const why = !ci || !ci.file ? `No <code>${CI.PATH}</code> on <code>${esc(h.defaultBranch)}</code>: no runner's results count here.`
        : !ci.file.valid ? `<code>${CI.PATH}</code> on <code>${esc(h.defaultBranch)}</code> has errors: no runner is trusted until they're fixed.`
          : `<code>${CI.PATH}</code> on <code>${esc(h.defaultBranch)}</code> lists no runners: no run's result counts.`;
      return `${head}<div class="card">${emptyState("No checks", why)}</div>`;
    }
    const v = ciView(h, commit);
    if (!run) {
      if (!v.rows.length) {
        const who = ci.runners.length ? `None of the ${plural(ci.runners.length, "trusted runner")} has posted a run of this commit${ci.open ? ", nor has an open runner on its board" : ""}` : "No open runner on its board has posted a run of this commit yet";
        return `${head}<div class="card">${emptyState("No checks", `${who}${ci.missing.length ? ` (${plural(ci.missing.length, "runner")} didn't answer: try again in a moment)` : ""}.`)}</div>`;
      }
      return `${head}${ciCommitCard(h, commit)}`;
    }
    if (!run.r) return `${head}<div class="card">${emptyState("No such run", `No runner posted <strong>${esc(run.job)}</strong> on ${esc(run.platform)} for this commit.`)}</div>`;
    const r = v.rows.find((x) => x.job === run.r.job && x.platform === run.r.platform && x.runner.key === run.r.runner.key) || { ...run.r, role: "listed" };
    const st = ciShown(r);
    const runHead = `<div class="card-head">${ciMarkSpan(st)}<strong>${esc(r.job)}</strong><span class="muted small">${esc(r.platform)}</span><span class="pill ci-state ${st}">${CI_WORDS[r.status]}</span>${r.runner.stranger ? scoreBadge(r.runner.key) : ""}<span class="spacer"></span><span class="muted small">${r.runner.stranger ? "open runner " : ""}${ciRunner(r)}${ciTook(r) ? ` · ${ciTook(r)}` : ""}</span></div>${r.runner.stranger && ROLE_WORDS[r.role] ? `<div class="card-pad small muted">An open runner's result: ${esc(ROLE_WORDS[r.role])}.</div>` : ""}`;
    const ext = CI.runs.extOf(r);
    const where = ext.pr ? `<div class="card-pad small muted">Run for pull request <a href="${hiveUrl(h, "pollen", ext.pr)}">#${esc(ext.pr.slice(0, 7))}</a>.</div>`
      : ext.ref ? `<div class="card-pad small muted">Run for <code>${esc(HiveModel.shortRef(ext.ref))}</code>.</div>` : "";
    const note = ext.note ? `<div class="card-pad small">${esc(ext.note)}</div>` : "";
    const provenance = ciProvenance(r, ext, v.reproduced);
    let body;
    if (!r.log) body = `<div class="card-pad small muted">${r.status === "queued" || r.status === "running" ? "Its log comes when it's done." : r.status === "timedout" ? `Still marked running long after the job's time limit: its runner stopped without saying how the run ended, so there's no log.` : "This run has no log."}</div>`;
    else if (logText === null) body = `<div class="card-pad small muted">The log isn't on the network right now. Try again in a moment.</div>`;
    else {
      // the owner's 4B: the basic colours and bold, as the page's own inks (style.css .ansi-*)
      const t = CI.checks.tail(CI.checks.colourLog(logText), routeQuery.all ? Infinity : CI_LOG_LINES);
      const more = t.before ? `<div class="card-pad small muted ci-log-cut">${plural(t.before, "earlier line")} not shown. <a href="${ciRunUrl(h, r)}?all">Show the whole log</a></div>` : "";
      body = `${more}<pre class="ci-log" id="ci-log">${t.lines.map((l) => l.map(ansiSpan).join("")).join("\n")}</pre>`;
    }
    return `${head}<div class="card" id="ci-run">${runHead}${where}${note}${provenance}${body}</div>`;
  }

  /**
   * HV-190: what the run was and made, from its attestation: the job hash,
   * the image, whether the signatures were checked, the runner's limits, and
   * its output files (name, size, BLAKE3), each "reproduced by N" when other
   * runners whose results count made it too.
   */
  function ciProvenance(r, ext, reproduced) {
    if (!ext.att) return "";
    const st = r.attState;
    if (!st || st.status === "missing") return `<div class="card-pad small muted ci-provenance">Its attestation (what ran, exactly, and what it made) isn't on the network right now. Try again in a moment.</div>`;
    if (st.status === "invalid") return `<div class="card-pad small ci-provenance"><span class="pill ci-state failed">not valid</span> Its attestation doesn't check out (a signature, or a certificate of another run): nothing in it is shown.</div>`;
    const a = st.att;
    const short = (x, n = 16) => `<code title="${esc(x)}">${esc(x.length > n ? `${x.slice(0, n)}…` : x)}</code>`;
    const signed = a.signed === true ? "signed by its runner, checked" : a.signed === null ? "signed by its runner (this browser can't check Ed25519: the run's own signature covers it)" : "";
    const lim = a.limits ? ` · ${a.limits.cpus} CPU${a.limits.cpus === 1 ? "" : "s"}, ${sizeWords(a.limits.memory_mib * 1048576)} memory, ${sizeWords(a.limits.disk_mib * 1048576)} disk` : "";
    const image = a.image === "none" ? '<span class="muted">not known</span>' : short(a.image, 23);
    const outs = a.outputs.map((o) => { const n = reproduced.get(o.subject) || 0; return `<li class="small"><code>${esc(o.name)}</code><span class="muted">${sizeWords(o.size)}</span><span class="muted">BLAKE3</span>${short(o.subject)}${n > 1 ? `<span class="pill ci-repro">reproduced by ${n}</span>` : ""}</li>`; }).join("");
    const left = a.left ? `<div class="muted small">${plural(a.left, "more file")} in its out folder not listed (over ${CI.attest.MAX_OUTPUTS}, or a name with other than letters, digits, ".", "_" and "-").</div>` : "";
    return `<div class="card-pad small ci-provenance">
      <div class="row"><span class="muted">Job hash</span>${short(a.job)}<span class="muted">Image</span>${image}<span class="muted">${esc(signed)}${esc(lim)}</span></div>
      ${a.outputs.length ? `<div class="muted small" style="margin-top:.5rem">Outputs (the files it left in <code>$HIVE_CI_OUT</code>)</div><ul class="list ci-outputs">${outs}</ul>` : '<div class="muted small" style="margin-top:.5rem">No outputs: the job left no files in <code>$HIVE_CI_OUT</code>.</div>'}${left}
    </div>`;
  }
  const CI_LOG_LINES = 400; // a long log shows its tail first: the end is where it failed
  /** One piece of a log (web/ci.js colourLog): its text escaped, in a span when it has a colour (0–15) or is bold. */
  function ansiSpan(x) {
    const cls = `${Number.isInteger(x.fg) && x.fg >= 0 && x.fg < 16 ? `ansi-${x.fg}` : ""}${x.bold ? " ansi-b" : ""}`.trim();
    return cls ? `<span class="${cls}">${esc(x.text)}</span>` : esc(x.text);
  }

  /**
   * HV-130: "Accept this runner": listing a runner is a change to
   * `.hive/ci` on the default branch (only that file's `runners:` are
   * trusted), so it's a commit and a push: the page shows the line to add,
   * with its score and a link to its evidence, and copies it.
   */
  async function acceptRunner(h, key) {
    if (!/^[0-9a-f]{64}$/.test(key || "")) return;
    const id = model.mode === "live" && model.b58 ? model.b58(key) : key;
    const label = runnerName(key);
    const line = `  ${id}${label ? `  # ${label}` : ""}`;
    const sc = model.scoreOf ? model.scoreOf(key) : null;
    const branch = h ? h.defaultBranch : "the default branch";
    const { label: chose } = await dialog({
      title: "Accept this runner",
      body: `<p class="small">Its results then count on their own, as a runner you list does: no other runner has to agree. Look at <a href="${runnerHref(key)}">its score and evidence</a> first${sc === null ? "" : ` (score ${sc})`}: whoever runs it can report anything.</p>
        <p class="small">Add this line under <code>runners:</code> in <code>${CI.PATH}</code> on <code>${esc(branch)}</code>, commit and push. Only that branch's file says whose results count.</p>
        <pre class="code-block" id="accept-lines">runners:\n${esc(line)}</pre>`,
      labels: ["Close", "Copy the line"],
    });
    if (chose === "Copy the line") copy(line.trim());
  }

  /**
   * The checks came (or changed) after the view showed: its marks, the
   * commit's card and a pull request's row are drawn again in place, nothing
   * else (the view's own reads aren't repeated).
   */
  function ciFill(h) {
    for (const el of document.querySelectorAll("[data-ci]")) el.outerHTML = ciMark(h, el.dataset.ci);
    const card = document.querySelector("#ci-commit-card");
    if (card && card.dataset && card.dataset.commit) card.outerHTML = ciCommitCard(h, card.dataset.commit);
    const row = document.querySelector("#ci-pull-row");
    if (row && row.dataset && row.dataset.thread) {
      const th = h.thread(row.dataset.thread);
      if (th) row.outerHTML = ciPullRow(h, th, row.dataset.tip);
    }
  }

  /**
   * After a view with checks shows: they're read (each trusted runner's
   * contract, a get) and filled in when they differ from what it shows. Read
   * again every CI_MS while one is queued or running (20 times at most); and
   * 4 times at most while `want` (the view's own commit: a branch tip, a
   * pull request's) has none yet or a runner's contract didn't answer: a
   * runner takes a new commit on its next round, and a node can answer a get
   * that was out from before it posted with what it had then.
   */
  function ciLater(token, h, want = null, busyLeft = 20, waitLeft = 4, settled = 0) {
    if (!model.ciChecks || h.kind === "fgit") return;
    const before = JSON.stringify(ciNow(h));
    viewLater(token, model.ciChecks(h).then((ci) => {
      if (token !== renderToken) return;
      if (JSON.stringify(ci) !== before) ciFill(h);
      if (!ciHas(ci) || model.mode !== "live") return;
      // HV-130: the open runners' scores this view needs and the page doesn't have (in the background, 2 at a time).
      // HV-145: with the whole board read, only those with a result for the view's own commit, when it has one
      const need = want ? (ci.strangers || []).filter((k) => ci.runs.some((r) => r.commit === want && r.runner.key === k)) : (ci.strangers || []);
      if (need.length && model.needScores) {
        model.loadProfiles && model.loadProfiles(need, 0); // their cards' labels, when they come
        model.needScores(need).then(() => { if (token === renderToken) ciFill(h); }).catch(() => {});
      }
      const busy = ci.runs.some((r) => r.status === "queued" || r.status === "running");
      const waiting = ci.missing.length > 0 || (!!want && !ci.runs.some((r) => r.commit === want));
      if ((busy && busyLeft > 0) || (!busy && waiting && waitLeft > 0)) {
        setTimeout(() => { if (token === renderToken) ciLater(token, h, want, busyLeft - (busy ? 1 : 0), waitLeft - (busy ? 0 : 1), settled); }, HiveModel.CI_MS);
      } else if (ci.open && want && settled < HiveModel.CI_SETTLE_TRIES && ciSettling(h, want)) {
        // HV-130 step 8: the view's commit has a stranger's result that doesn't count yet (not confirmed, or
        // disputed): a second open runner may still post. Read again on a slow schedule (the same reads: the
        // board and its runners' contracts, gets), only while the page is shown, backing off.
        ciSettleLater(token, h, want, settled);
      }
    }).catch((e) => console.warn("Hive: couldn't read the CI checks:", e && e.message)));
  }
  /** Whether `commit`'s checks wait on open runners: a result shown "not confirmed" or "disputed". */
  function ciSettling(h, commit) {
    const c = ciView(h, commit).summary.counts;
    return !!(c.unconfirmed || c.disputed);
  }
  /** The next slow read of a settling commit's checks: CI_SETTLE_MS's `settled`th delay (its last repeats); none while the page is hidden. */
  function ciSettleLater(token, h, want, settled) {
    const ms = HiveModel.CI_SETTLE_MS[Math.min(settled, HiveModel.CI_SETTLE_MS.length - 1)];
    setTimeout(() => {
      if (token !== renderToken) return;
      if (typeof document !== "undefined" && document.visibilityState === "hidden") return ciSettleLater(token, h, want, settled); // not counted: read when it's shown again
      ciLater(token, h, want, 20, 0, settled + 1); // a second runner seen running is followed every CI_MS again
    }, ms);
  }

  // ---- HV-95: a file's history and blame ----

  /** The links between a file's views: the file, its history, its blame (the one shown is left out). */
  function fileViews(h, ref, path, shown, { blame = true } = {}) {
    const links = [["blob", "file", "File"], ["history", "commit", "History"], ...(blame ? [["blame", "blame", "Blame"]] : [])];
    return `<span class="file-views">${links.filter(([k]) => k !== shown)
      .map(([k, ic, label]) => `<a class="btn sm" href="${pathUrl(h, k, ref.name, path)}">${icon(ic)}${label}</a>`).join("")}</span>`;
  }

  /** Why a walk stopped before the first commit, said under its view; "" when it didn't. */
  function walkEndNote(h, walk, what) {
    const at = walk.owners ? (walk.owners.find((o) => o && o.older) || {}).older : null;
    const sha = at ? `<a class="sha" href="${hiveUrl(h, "commit", at.id)}">${shortSha(at.id)}</a>` : "";
    switch (walk.end) {
      case "missing": return `Older history isn't on the network${at ? `: lines marked “or older” were in ${sha}` : ""}.`;
      case "changes": return `Hive reads ${what} back through 500 changes: lines marked “or older” were in ${sha}, from it or before.`;
      case "limit": return `Hive reads 20,000 commits at a time${at ? `: lines marked “or older” were in ${sha}, from it or before` : ""}.`;
      case "diff": return `A change in ${sha} is too large to compare line by line: lines marked “or older” were in it, from it or before.`;
      default: return "";
    }
  }

  /**
   * A file's (or folder's) history (HV-95): the commits that changed it,
   * newest first, 200 a page; `walk` is the hive's history walk from the ref
   * (or from `?from=`, an older page's start).
   */
  function historyTab(h, ref, path, walk, from) {
    const branch = h.resolveRef(ref);
    if (!branch && h.refs.length) return unknownRef(h, ref, "history", path);
    if (!branch) return noCombs(h);
    if (!walk) return `<div class="card">${emptyState("No history", "This history couldn't be read.")}</div>`;
    const tip = h.store.commit(commitOf(h, branch));
    const here = tip && h.store.lookup(tip.tree, path);
    // a file or a folder: as the ref has it, else (deleted there) as the newest change left it
    const kept = !here && walk.changes.find((x) => x.kind !== "deleted");
    const was = here || (kept && h.store.lookup(kept.commit.tree, path));
    const isFile = !!was && was.type === "blob";
    if (!walk.changes.length && !from) {
      if (walk.end === "missing" && !tip) return branch.pinned ? unknownRef(h, ref, "history", path) : missingTip(h, branch);
      return `${breadcrumb(h, branch, path)}<div class="card">${emptyState("No changes", `No commit on ${esc(branch.pinned ? shortSha(branch.target) : branch.name)} changed <code>${esc(path || "/")}</code>.`)}</div>`;
    }
    const byDay = new Map();
    for (const x of walk.changes) {
      const day = new Date(x.commit.committer.time * 1000).toDateString();
      if (!byDay.has(day)) byDay.set(day, []);
      byDay.get(day).push(x);
    }
    const at = (c) => (isFile ? pathUrl(h, "blob", c.id, path) : pathUrl(h, "tree", c.id, path));
    const kindPill = (k) => (k === "added" ? '<span class="pill">added</span>' : k === "deleted" ? '<span class="pill">deleted</span>' : "");
    const last = walk.changes[walk.changes.length - 1];
    const notes = [
      walk.end === "root" || (last && last.kind === "added" && walk.end !== "page") ? (isFile ? "Renames aren't followed: the history starts where the file was added at this path." : "") : "",
      walk.end === "missing" ? "Older history isn't on the network." : "",
      walk.end === "limit" ? "Hive reads 20,000 commits at a time: Older goes on from there." : "",
      "First parents only: changes merged from another branch show as their merge.",
    ].filter(Boolean);
    const base = pathUrl(h, "history", branch.name, path);
    const pager = from || walk.next ? `<div class="row" style="margin-top:1rem;justify-content:center">
        ${from ? `<a class="btn" href="${base}">Newest</a>` : ""}
        ${walk.next ? `<a class="btn" href="${base}?from=${walk.next}">Older</a>` : ""}
      </div>` : "";
    return `${breadcrumb(h, branch, path)}${pinnedNote(h, branch, "history", path)}
      <div class="row history-head" style="margin-bottom:.5rem">${branchPicker(h, branch.name)}<span class="muted small">History of <code>${esc(path || "/")}</code> · ${plural(walk.changes.length, "commit")}${from ? ` from <span class="mono">${shortSha(from)}</span>` : ""}</span><span class="spacer"></span>${isFile && here ? fileViews(h, branch, path, "history", { blame: here.type === "blob" }) : ""}</div>
      <div class="timeline">${[...byDay].map(([day, xs]) => `
      <div class="day">Commits on ${esc(day)}</div>
      <div class="card"><ul class="list">${xs.map(({ commit: c, kind }) => `<li class="commit">
        ${commitAvatar(h, c.author, { obj: c })}
        <div style="min-width:0"><a class="title" href="${hiveUrl(h, "commit", c.id)}">${esc(c.title)}</a> ${kindPill(kind)}<div class="by">${commitName(h, c.author, { strong: false, obj: c })} committed ${relTime(c.committer.time)}</div></div>
        <span class="spacer"></span>
        ${kind !== "deleted" ? `<a class="btn sm" href="${at(c)}" title="${isFile ? "The file" : "The folder"} at this commit">${icon(isFile ? "file" : "dir")}</a>` : ""}
        <a class="sha" href="${hiveUrl(h, "commit", c.id)}">${shortSha(c.id)}</a>
      </li>`).join("")}</ul></div>`).join("")}
      </div>
      ${pager}
      <p class="small muted history-notes">${notes.join(" ")}</p>`;
  }

  /**
   * A file's blame (HV-95): each line with the commit that last changed it,
   * first parents only; consecutive lines of the same commit as one group,
   * like other code hosts. Line numbers link to the file's lines.
   */
  function blameTab(h, ref, path, walk) {
    const branch = h.resolveRef(ref);
    if (!branch && h.refs.length) return unknownRef(h, ref, "blame", path);
    if (!branch) return noCombs(h);
    const f = h.readFile(branch, path);
    if (!f && !h.store.commit(branch.target)) return branch.pinned ? unknownRef(h, ref, "blame", path) : missingTip(h, branch);
    if (!f) return `${pinnedNote(h, branch, "blame", path)}<div class="card">${emptyState("No such file", `Nothing at <code>${esc(path)}</code> ${branch.pinned ? `in commit <code>${shortSha(branch.target)}</code>` : "on this branch"}.`)}</div>`;
    const head = (extra = "") => `${breadcrumb(h, branch, path)}${pinnedNote(h, branch, "blame", path)}
      <div class="card"><div class="card-head">${branchPicker(h, branch.name)}<span class="muted small">Blame${extra}</span><span class="spacer"></span>${fileViews(h, branch, path, "blame", { blame: false })}</div>`;
    if (f.binary || (walk && walk.error === "binary")) return `${head()}<div class="card-pad muted">Binary file, ${formatBytes(f.data.length)}: nothing to blame.</div></div>`;
    const lines = fileLines(f.text);
    if (lines.length > CODE_MAX_LINES || (walk && walk.error === "big")) return `${head()}<div class="card-pad muted">This file has ${lines.length} lines; Hive blames up to 20,000.</div></div>`;
    if (!walk || walk.error) return `${head()}<div class="card-pad muted">${walk && walk.error === "missing" ? "This commit isn't on the network." : "This blame couldn't be read."}</div></div>`;
    const commits = new Set();
    let prev, odd = false;
    const now = Date.now() / 1000;
    const rows = (f.text === "" ? [] : lines).map((l, i) => {
      const o = walk.owners[i] || null;
      const c = o && (o.older || o);
      const key = o ? (o.older ? "older " : "") + c.id : "";
      const start = key !== prev;
      if (start) { odd = !odd; prev = key; }
      if (c && !o.older) commits.add(c.id);
      let info = "";
      if (start && c) {
        const age = Math.min(1, Math.max(0, (now - c.committer.time) / (2 * 365 * 86400)));
        info = o.older
          ? `<span class="blame-older">in <a class="sha" href="${hiveUrl(h, "commit", c.id)}">${shortSha(c.id)}</a> or older</span>`
          : `<a class="sha" href="${pathUrl(h, "blob", c.id, path)}" title="The file at this commit">${shortSha(c.id)}</a> <a class="blame-title" href="${hiveUrl(h, "commit", c.id)}" title="${esc(c.title)}">${esc(c.title)}</a><span class="blame-by">${commitName(h, c.author, { strong: false, compact: true, obj: c })} · ${relTime(c.author.time)}</span>`;
        info = `<div class="blame-info" style="--age:${age.toFixed(2)}">${info}</div>`;
      }
      const n = i + 1;
      return `<tr class="${start ? "bstart " : ""}${odd ? "bodd" : "beven"}"><td class="blame">${info}</td><td class="ln"><a href="${pathUrl(h, "blob", branch.name, path)}?L${n}" tabindex="-1">${n}</a></td><td>${highlight(l)}</td></tr>`;
    });
    const note = walkEndNote(h, walk, "a file's lines");
    return `${head(` · ${plural(rows.length, "line")} · ${plural(commits.size, "commit")}`)}
        <div class="code blame-table"><table>${rows.join("")}</table></div>
      </div>
      <p class="small muted history-notes">${note ? note + " " : ""}First parents only: lines merged from another branch show their merge. Renames aren't followed.</p>`;
  }

  // ---- HV-96: go to file, and search one branch's code ----

  const Q = HiveSearch;
  /**
   * The ref a repository's code view shows ("" for the default branch), or
   * null when the address isn't one of its code views (t, go to file).
   */
  function codeRef(hash) {
    const parts = L.splitHash(hash).route.replace(/^#\/?/, "").split("/").filter(Boolean);
    if ((parts[0] !== "h" && parts[0] !== "f") || parts.length < 3) return null;
    if (parts.length === 3 || parts[3] === "code") return "";
    if (!["tree", "blob", "commits", "history", "blame", "find", "search"].includes(parts[3])) return null;
    try { return parts[4] ? decodeURIComponent(parts[4]) : ""; } catch { return null; }
  }
  const findUrl = (h, ref, q = "") => hiveUrl(h, "find", ref) + (q ? `?q=${encodeURIComponent(q)}` : "");
  const searchUrl = (h, ref, q = "", { regex = false, caseSensitive = false } = {}) =>
    hiveUrl(h, "search", ref) + (q ? `?q=${encodeURIComponent(q)}${regex ? "&re" : ""}${caseSensitive ? "&case" : ""}` : "");

  /** The ref's commit and its files, or the view to show instead ({ view }). Trees missing are fetched (the view's `need`). */
  function refFiles(h, ref, kind) {
    const branch = h.resolveRef(ref);
    if (!branch && h.refs.length) return { view: unknownRef(h, ref, "tree", "") };
    if (!branch) return { view: noCombs(h) };
    const tip = h.store.commit(commitOf(h, branch));
    if (!tip) return { view: branch.pinned ? unknownRef(h, ref, kind, "") : missingTip(h, branch) };
    const st = h.store;
    const key = `${tip.id} ${st.loadedCombs ? st.loadedCombs.size : 0} ${st.loadedSnaps ? st.loadedSnaps.size : 0}`;
    if (!h.fileLists) h.fileLists = new Map();
    let list = h.fileLists.get(key);
    if (!list) {
      list = Q.listFiles(st, tip.tree, { fetch: true });
      if (!list.missingTrees) {
        if (h.fileLists.size >= 4) h.fileLists.delete(h.fileLists.keys().next().value);
        h.fileLists.set(key, list);
      }
    }
    return { branch, tip, list, key };
  }

  /** A path with its matched letters in bold. */
  function markedPath(path, hits) {
    const at = new Set(hits);
    let out = "", run = "", bold = false;
    const flush = () => { if (run) out += bold ? `<b>${esc(run)}</b>` : esc(run); run = ""; };
    for (let i = 0; i < path.length; i++) {
      const b = at.has(i);
      if (b !== bold) { flush(); bold = b; }
      run += path[i];
    }
    flush();
    return out;
  }

  let findState = null; // { h, ref, files, results, sel }: the go-to-file view's, for typing in it

  function findResultsHtml() {
    const { h, ref, files, q } = findState;
    if (!Q.findQuery(q)) return `<li class="find-hint muted small">Type part of a file's path: <code>hivezig</code> finds <code>src/hive.zig</code>. ↑ ↓ to choose, Enter to open.</li>`;
    findState.results = Q.fuzzyFind(q, files);
    if (!findState.results.length) return `<li class="find-hint muted small">No file on ${esc(ref.pinned ? shortSha(ref.target) : ref.name)} matches <code>${esc(q)}</code>.</li>`;
    findState.sel = Math.min(findState.sel, findState.results.length - 1);
    return findState.results.map((r, i) => `<li class="find-row${i === findState.sel ? " on" : ""}" role="option" aria-selected="${i === findState.sel}">${icon("file")}<a class="name" href="${pathUrl(h, "blob", ref.name, r.path)}">${markedPath(r.path, r.hits)}</a></li>`).join("");
  }

  /** Go to file (HV-96): the ref's paths, matched as you type. */
  function findTab(h, ref, q) {
    const r = refFiles(h, ref, "find");
    if (r.view) return r.view;
    findState = { h, ref: r.branch, files: r.list.files, q: q || "", sel: 0, results: [] };
    return `${pinnedNote(h, r.branch, "tree", "")}
      <div class="card find-card">
        <div class="card-head">${branchPicker(h, r.branch.name)}<input type="search" id="find-input" class="find-input" value="${esc(q || "")}" placeholder="Go to file" autocomplete="off" spellcheck="false" aria-label="Go to file: type part of a path" aria-controls="find-results"><span class="muted small">${plural(r.list.files.length, "file")}</span><a class="btn sm" href="${searchUrl(h, r.branch.name)}">${icon("search")}Search code</a></div>
        <ul class="list files find-list" id="find-results" role="listbox" aria-label="Files">${findResultsHtml()}</ul>
        ${r.list.capped ? `<div class="card-pad small muted">Only the first ${Q.MAX_PATHS.toLocaleString("en")} files are listed.</div>` : ""}
        ${r.list.missingTrees ? `<div class="card-pad small muted">Some folders aren't on the network right now: their files aren't listed.</div>` : ""}
      </div>`;
  }

  /** The address bar follows a view's query without a new view (go to file's, as you type). */
  function replaceHash(hash) {
    try { history.replaceState(null, "", hash); lastHash = hash; } catch { /* a sandbox may refuse: the view is right anyway */ }
  }

  function wireFind() {
    const input = $("#find-input");
    if (!input || !findState) return;
    const redraw = () => { const ul = $("#find-results"); if (ul) ul.innerHTML = findResultsHtml(); };
    input.addEventListener("input", () => {
      findState.q = input.value;
      findState.sel = 0;
      redraw();
      replaceHash(findUrl(findState.h, findState.ref.name, input.value.trim()));
    });
    input.addEventListener("keydown", (e) => {
      const n = findState.results.length;
      if ((e.key === "ArrowDown" || e.key === "ArrowUp") && n) {
        e.preventDefault();
        findState.sel = (findState.sel + (e.key === "ArrowDown" ? 1 : n - 1)) % n;
        redraw();
        const on = document.querySelector("#find-results .on");
        if (on && on.scrollIntoView) on.scrollIntoView({ block: "nearest" });
      } else if (e.key === "Enter" && n && Q.findQuery(findState.q)) {
        e.preventDefault();
        location.hash = pathUrl(findState.h, "blob", findState.ref.name, findState.results[findState.sel].path);
      }
    });
    if (typeof input.focus === "function") {
      input.focus();
      if (typeof input.setSelectionRange === "function") input.setSelectionRange(input.value.length, input.value.length);
    }
  }

  /** The search form: on the search view, with its options. */
  function searchForm(h, ref, q = "", { regex = false, caseSensitive = false } = {}) {
    return `<form class="search-form row" data-form="code-search" data-ref="${esc(ref.name)}" role="search">
      <input type="search" name="q" class="search-input" value="${esc(q)}" placeholder="Search this branch's code" autocomplete="off" spellcheck="false" aria-label="Search code" maxlength="${Q.MAX_QUERY}">
      <label class="check small"><input type="checkbox" name="re"${regex ? " checked" : ""}> Regex</label>
      <label class="check small"><input type="checkbox" name="case"${caseSensitive ? " checked" : ""}> Match case</label>
      <button class="btn primary sm" type="submit">${icon("search")}Search</button>
    </form>`;
  }

  // the search running now (the view's token) and the last one finished, kept for drawing again
  let searchPending = null, searchRun = null, searchDone = null;
  let searchFetched = null, searchFetchedNext = null; // HV-113: the search run after "Fetch them" (for files in a chunked push)

  /** A matching line, its matches marked; a long line shown around its first match. */
  function markedLine(hit) {
    const x = Q.excerpt(hit.text, hit.ranges);
    let out = x.before ? "…" : "", at = 0;
    for (const [s, e] of x.ranges) { out += esc(x.text.slice(at, s)) + `<mark>${esc(x.text.slice(s, e))}</mark>`; at = e; }
    out += esc(x.text.slice(at));
    return out + (x.after || hit.cut ? "…" : "");
  }

  const HITS_SHOWN = 20; // lines a file shows; the rest are a link to the file

  function searchResultsHtml(h, ref, job) {
    return job.results.map((r) => {
      const url = pathUrl(h, "blob", ref.name, r.path);
      let prev = 0;
      const rows = r.hits.slice(0, HITS_SHOWN).map((x) => {
        const gap = prev && x.n > prev + 1;
        prev = x.n;
        return `<tr${gap ? ' class="gap"' : ""}><td class="ln"><a href="${url}?L${x.n}">${x.n}</a></td><td>${markedLine(x)}</td></tr>`;
      }).join("");
      const more = r.hits.length > HITS_SHOWN ? `<div class="card-pad small"><a href="${url}">${plural(r.hits.length - HITS_SHOWN, "more matching line")} in this file</a></div>` : "";
      return `<div class="card search-file"><div class="card-head">${icon("file")}<a class="mono" href="${url}">${esc(r.path)}</a><span class="spacer"></span><span class="muted small">${plural(r.hits.length, "matching line")}</span></div>
        <div class="code search-hits"><table>${rows}</table></div>${more}</div>`;
    }).join("");
  }

  function searchStatusHtml(h, job) {
    const s = job.skipped;
    if (!job.done) return `<span>Searching ${job.pos.toLocaleString("en")} of ${plural(job.total, "file")}… ${plural(job.matches, "matching line")} so far.</span><span class="spacer"></span><button class="btn sm" type="button" data-action="search-cancel">Cancel</button>`;
    const parts = [job.matches ? `${plural(job.matches, "matching line")} in ${plural(job.results.length, "file")}` : "No matches", `${plural(job.searched, "file")} searched`];
    const skipped = [s.binary && plural(s.binary, "binary file"), s.big && `${plural(s.big, "file")} over ${formatBytes(Q.MAX_FILE)}`, s.links && plural(s.links, "symbolic link")].filter(Boolean);
    let out = `<span>${parts.join(" · ")}${skipped.length ? ` · skipped: ${skipped.join(", ")}` : ""}.</span>`;
    if (job.stopped) out += `<span>Stopped after ${job.pos.toLocaleString("en")} of ${plural(job.total, "file")}.</span>`;
    if (job.capped) out += `<span>Only the first ${job.matches >= Q.MAX_MATCHES ? `${Q.MAX_MATCHES} matching lines` : `${Q.MAX_FILES} files with matches`} are shown: more not shown. Narrow the search.</span>`;
    if (job.longLines) out += `<span>Lines over ${Q.MAX_LINE.toLocaleString("en")} characters are searched in their first ${Q.MAX_LINE.toLocaleString("en")}.</span>`;
    if (job.missing.length) {
      const left = h.unloaded.length;
      // HV-113: a push stored in chunks is read a chunk at a time: its files, once, when asked
      const lazy = !left && h.store.packs.some((p) => p.lazy) && !(searchFetched && searchFetched.h === h && searchFetched.job === job);
      out += left
        ? `<span>${plural(job.missing.length, "file")} ${job.missing.length === 1 ? "isn't" : "aren't"} loaded yet: ${job.missing.length === 1 ? "it's" : "they're"} in pushes not fetched (${left} of ${h.combs.length}).</span><button class="btn sm" type="button" data-action="search-fetch">Fetch ${job.missing.length === 1 ? "it" : "them"} and search again</button>`
        : lazy ? `<span>${plural(job.missing.length, "file")} ${job.missing.length === 1 ? "isn't" : "aren't"} read yet: ${job.missing.length === 1 ? "it's" : "they're"} in a push stored in chunks.</span><button class="btn sm" type="button" data-action="search-fetch">Fetch ${job.missing.length === 1 ? "it" : "them"} and search again</button>`
        : `<span>${plural(job.missing.length, "file")} ${job.missing.length === 1 ? "isn't" : "aren't"} on the network right now, so ${job.missing.length === 1 ? "it wasn't" : "they weren't"} searched.</span>`;
    }
    return out;
  }

  function drawSearch(h, ref, job) {
    const st = $("#search-status"), res = $("#search-results");
    if (st) st.innerHTML = searchStatusHtml(h, job);
    if (res) res.innerHTML = searchResultsHtml(h, ref, job);
  }

  /** Search code (HV-96): the ref's files, searched in slices after the view shows. */
  function searchTab(h, ref, rq) {
    const r = refFiles(h, ref, "search");
    if (r.view) return r.view;
    const q = rq.q || "", opts = { regex: !!rq.re, caseSensitive: !!rq.cs };
    searchPending = null;
    const head = `${pinnedNote(h, r.branch, "tree", "")}
      <div class="card search-card"><div class="card-head">${branchPicker(h, r.branch.name)}<span class="muted small">Search ${plural(r.list.files.length, "file")}</span><span class="spacer"></span><a class="btn sm" href="${findUrl(h, r.branch.name)}" title="Go to file (T)">${icon("file")}Go to file</a></div>
      <div class="card-pad">${searchForm(h, r.branch, q, opts)}</div>`;
    if (!q) return `${head}<div class="card-pad small muted" style="border-top:1px solid var(--border)">Plain text, or a regular expression with Regex. Case doesn't matter unless Match case is on. Binary files and files over ${formatBytes(Q.MAX_FILE)} aren't searched.</div></div>`;
    const matcher = Q.compile(q, opts);
    if (matcher.error) return `${head}<div class="card-pad error" role="alert" style="border-top:1px solid var(--border)">${esc(matcher.error)}</div></div>`;
    const key = `${r.key} ${opts.regex ? 1 : 0}${opts.caseSensitive ? 1 : 0} ${q}`;
    const done = searchDone && searchDone.key === key && searchDone.h === h ? searchDone.job : null;
    if (!done) searchPending = { key, h, ref: r.branch, files: r.list.files, matcher };
    return `${head}<div class="card-pad small muted search-status row" id="search-status" role="status" style="border-top:1px solid var(--border)">${done ? searchStatusHtml(h, done) : "Searching…"}</div></div>
      <div id="search-results" class="search-results">${done ? searchResultsHtml(h, r.branch, done) : ""}</div>`;
  }

  /** Runs the search the view asked for, in slices, drawing as it goes; leaving the view or Cancel stops it. */
  async function runSearch(token) {
    const p = searchPending;
    searchPending = null;
    if (!p) return;
    const job = Q.searchJob(p.h.store, p.files, p.matcher);
    searchRun = { token, job, h: p.h, ref: p.ref };
    for (;;) {
      const r = job.step(25);
      if (token !== renderToken) { job.stop(); return; }
      drawSearch(p.h, p.ref, job);
      if (r === "done" || job.done) break;
      await new Promise((res) => setTimeout(res, 0));
      if (token !== renderToken) { job.stop(); return; }
    }
    if (!job.stopped) searchDone = { key: p.key, h: p.h, job };
    // HV-113: the search after "Fetch them": what's still missing then isn't offered again
    if (searchFetchedNext === p.h) searchFetched = { h: p.h, job };
    searchFetchedNext = null;
    drawSearch(p.h, p.ref, job);
    searchRun = null;
  }

  /** "Fetch them": the pushes holding the files a search missed, newest first, then the search again. */
  async function searchFetch() {
    const done = searchDone && currentHive && searchDone.h === currentHive ? searchDone.job : null;
    if (!done || !done.missing.length) return;
    const h = currentHive, token = renderToken;
    const btn = document.querySelector('#app [data-action="search-fetch"]');
    if (btn) btn.disabled = true;
    try {
      await h.need(() => {
        for (const f of done.missing) {
          // HV-113: a file of a chunked push: its size first (a few bytes), so one too big to search isn't fetched
          const size = h.store.sizeOf(f.id);
          if (size === undefined || (size !== null && size > Q.MAX_FILE)) continue;
          h.store.blob(f.id);
        }
      }, (m) => token === renderToken && setProgress(m));
    } catch (e) { toast(`Couldn't fetch them: ${e.message}`); }
    searchDone = null; // searched again, with what's read now
    searchFetchedNext = h;
    if (token === renderToken) route();
  }

  const COMMITS_PAGE = 50;

  /** One page of a branch's commits; `after` is the last commit of the page before (HV-28). */
  function commitsTab(h, branchName, after = null) {
    const branch = h.resolveRef(branchName);
    if (!branch && h.refs.length) return unknownRef(h, branchName, "commits", "");
    if (!branch) return noCombs(h);
    const page = h.log(branch, COMMITS_PAGE + 1, after); // one more: is there an older page?
    const log = page.slice(0, COMMITS_PAGE);
    if (!log.length && !h.store.commit(branch.target)) return missingTip(h, branch);
    if (!log.length && after) return `<div class="card">${emptyState("No older commits", `Nothing on ${esc(branch.name)} after <code>${shortSha(after)}</code>.`, `<a class="btn" href="${hiveUrl(h, "commits", branch.name)}">Newest commits</a>`)}</div>`;
    const byDay = new Map();
    for (const c of log) {
      const day = new Date(c.committer.time * 1000).toDateString();
      if (!byDay.has(day)) byDay.set(day, []);
      byDay.get(day).push(c);
    }
    const pager = after || page.length > COMMITS_PAGE ? `<div class="row" style="margin-top:1rem;justify-content:center">
        ${after ? `<a class="btn" href="${hiveUrl(h, "commits", branch.name)}">Newest</a>` : ""}
        ${page.length > COMMITS_PAGE ? `<a class="btn" href="${hiveUrl(h, "commits", branch.name, log[log.length - 1].id)}">Older</a>` : ""}
      </div>` : "";
    return `<div class="row" style="margin-bottom:.5rem">${branchPicker(h, branch.name)}<span class="muted small">${plural(log.length, "commit")}${after ? ` older than <span class="mono">${shortSha(after)}</span>` : ""}</span></div>
      <div class="timeline">${[...byDay].map(([day, cs]) => `
      <div class="day">Commits on ${esc(day)}</div>
      <div class="card"><ul class="list">${cs.map((c) => `<li class="commit">
        ${commitAvatar(h, c.author, { obj: c })}
        <div style="min-width:0"><a class="title" href="${hiveUrl(h, "commit", c.id)}">${esc(c.title)}</a><div class="by">${commitName(h, c.author, { strong: false, obj: c })} committed ${relTime(c.committer.time)}</div></div>
        <span class="spacer"></span>${ciMark(h, c.id)}<a class="sha" href="${hiveUrl(h, "commit", c.id)}">${shortSha(c.id)}</a>
      </li>`).join("")}</ul></div>`).join("")}</div>${pager}`;
  }

  const PARENTS_SHOWN = 16; // a hostile commit can list thousands (HV-50)

  function commitTab(h, id) {
    const d = h.commitDetail(id);
    if (!d) return `<div class="card">${emptyState("No such commit", `<code>${esc(id)}</code> isn't in this repository's pushes.`)}</div>`;
    const c = d.commit;
    const body = c.message.split("\n").slice(1).join("\n").trim();
    return `<div class="card card-pad" style="margin-bottom:1rem">
        <h2 class="words">${esc(c.title)}</h2>
        ${body ? `<pre class="small" style="white-space:pre-wrap;margin:0 0 .8rem;font-family:var(--font)">${esc(body)}</pre>` : ""}
        <div class="row small">${commitAvatar(h, c.author, { obj: c })}${commitName(h, c.author, { obj: c })}<span class="muted">committed ${relTime(c.committer.time)}</span><span class="spacer"></span>
          ${c.parents.slice(0, PARENTS_SHOWN).map((p) => `<span class="muted">parent</span> <a class="sha" href="${hiveUrl(h, "commit", p)}">${shortSha(p)}</a>`).join(" ")}${c.parents.length > PARENTS_SHOWN ? ` <span class="muted">and ${plural(c.parents.length - PARENTS_SHOWN, "more parent")}</span>` : ""}
          <span class="sha">${esc(c.id)}</span></div>
      </div>
      ${ciCommitCard(h, c.id)}
      ${d.files ? filesDiff(d.files) : `<div class="card">${emptyState("This commit's files can't be read right now", h.problems.length || (h.failed && h.failed.size)
    ? "They're in a part of this repository that isn't on the network (above). Try again later."
    : "Its folders aren't stored in any of this repository's pushes.", "", "worried")}</div>`}`;
  }

  const DIFF_LINE_CHARS = 10_000; // a longer line (minified, base64) is cut: laying it out freezes the page (HV-48)

  /** One diff line, cut after DIFF_LINE_CHARS characters. */
  function diffText(text) {
    if (text.length <= DIFF_LINE_CHARS) return highlight(text);
    return `${esc(text.slice(0, DIFF_LINE_CHARS))}<span class="muted"> … ${(text.length - DIFF_LINE_CHARS).toLocaleString("en")} more characters</span>`;
  }

  /** Why a changed file shows no lines. */
  function noDiff(f) {
    if (f.skipped === "size") return `Too large to show (${formatBytes(f.size)}).`;
    if (f.skipped === "budget") return "Not shown: the files above are as much as one page shows.";
    return "Too many changes to show.";
  }

  /**
   * Changed files with their line diffs (a commit, a pollen). HV-92, on a
   * pull request's Files tab: `notes`, line comments to show under their
   * lines (Map of lineKey -> [html]; those on lines the diff doesn't show
   * go under the file), and `comment`, each line's gutter a button that
   * comments on it.
   */
  function filesDiff(files, { notes = null, comment = false } = {}) {
    const rows = (f) => {
      let a = 1, b = 1;
      const shown = new Set();
      const out = f.lines.map(([kind, text]) => {
        if (kind === "hunk") {
          const m = /^@@ -(\d+) \+(\d+) @@/.exec(text);
          if (m) { a = Number(m[1]); b = Number(m[2]); }
          return `<tr class="hunk"><td class="ln"></td><td>${esc(text)}</td></tr>`;
        }
        const side = kind === "del" ? "old" : "new", line = side === "old" ? a : b;
        if (kind !== "add") a++;
        if (kind !== "del") b++;
        const sign = kind === "add" ? "+" : kind === "del" ? "−" : "";
        const key = lineKey(f.path, side, line);
        const gutter = comment
          ? `<button type="button" class="ln-note" data-action="line-comment" data-path="${esc(f.path)}" data-side="${side}" data-line="${line}" title="Comment on ${side === "old" ? "removed " : ""}line ${line}" aria-label="Comment on ${side === "old" ? "removed " : ""}line ${line}">${sign || "&nbsp;"}</button>`
          : sign;
        const here = notes && notes.get(key);
        if (here) shown.add(key);
        return `<tr class="${kind}"><td class="ln">${gutter}</td><td>${diffText(text)}</td></tr>${here ? `<tr class="line-notes"><td class="ln"></td><td>${here.join("")}</td></tr>` : ""}`;
      }).join("");
      const rest = notes ? [...notes].filter(([k]) => k.startsWith(f.path + "\n") && !shown.has(k)) : [];
      return { rows: out, rest: rest.flatMap(([, list]) => list) };
    };
    return `<p class="muted small">${plural(files.length, "file")} changed</p>
      <div class="stack">${files.map((f) => {
        const r = f.lines ? rows(f) : null;
        return `<div class="card">
        <div class="card-head">${icon("file")}<strong class="mono">${esc(f.path)}</strong><span class="pill ${f.status === "added" ? "open" : f.status === "deleted" ? "closed" : ""}">${f.status}</span><span class="spacer"></span>
          ${f.binary ? '<span class="muted small">binary</span>' : f.lines ? `<span style="color:var(--pollen)">+${f.adds}</span> <span style="color:var(--sting)">−${f.dels}</span>` : ""}</div>
        ${r ? `<div class="code"><table>${r.rows}</table></div>${r.rest.length ? `<div class="card-pad line-notes-rest"><p class="small muted">On lines not shown here:</p>${r.rest.join("")}</div>` : ""}`
          : f.binary ? "" : `<div class="card-pad muted small">${noDiff(f)}</div>`}
      </div>`;
      }).join("")}</div>`;
  }

  /** A line of a file in a diff, as a review's line comments name it (HV-92). */
  const lineKey = (path, side, line) => `${path}\n${side}\n${line}`;

  /** Tags, newest first (HV-17): an annotated tag's message, tagger and date; a lightweight one's commit. */
  function tagsTab(h) {
    const tags = h.tagList();
    if (!tags.length) return `<div class="card">${emptyState("No tags yet", "Push one with a bundle: <code>git bundle create push.bundle v1.0</code>. An annotated tag (<code>git tag -a</code>) carries a message.")}</div>`;
    return `<p class="muted small">${plural(tags.length, "tag")}. A tag is a ref like a branch, signed by a maintainer; an annotated one also names who tagged it, when and why.</p>
      <div class="stack">${tags.map((t, i) => {
        const who = t.annotated && t.annotated.tagger;
        const commit = t.commit ? `<a class="sha" href="${hiveUrl(h, "commit", t.commit)}">${shortSha(t.commit)}</a>` : `<span class="sha muted">${shortSha(t.target)}</span>`;
        const body = t.annotated && t.annotated.message.split("\n").slice(1).join("\n").trim();
        return `<div class="card">
          <div class="card-head">${icon("tag")}<strong class="mono">${esc(t.tag)}</strong>
            ${t.annotated ? `<span class="pill">annotated</span>` : ""}${t.annotated && t.annotated.signed ? '<span class="pill">signed</span>' : ""}
            ${t.kind && t.kind !== "commit" ? `<span class="pill">${esc(t.kind)}</span>` : ""}
            <span class="spacer"></span>${commit}</div>
          <div class="card-pad">
            ${t.annotated ? `<div style="font-weight:600">${esc(t.annotated.title || t.tag)}</div>${body ? `<pre class="small" style="white-space:pre-wrap;margin:.4rem 0 0;font-family:var(--font)">${esc(body)}</pre>` : ""}`
              : t.commit ? `<div class="small"><span class="muted">on</span> ${esc(t.commitTitle)}</div>` : ""}
            <div class="row small muted" style="margin-top:.5rem">${who ? `${commitAvatar(h, who, { obj: t.annotated })}<span>${commitName(h, who, { obj: t.annotated })} tagged ${relTime(who.time)}</span>` : t.time ? `<span>committed ${relTime(t.time)}</span>` : ""}
              <span class="spacer"></span><span>signed by ${avatar(t.signerKey, t.signerName, "sm")} ${personHtml(t.signerKey, t.signerName)}</span></div>
            ${sourceBox(h, t, i)}
          </div>
        </div>`;
      }).join("")}</div>`;
  }

  // ---- HV-104: a tag's source archive, for zig fetch -----------------------------------------

  /** Made archives, by hive and tag: { key, file, size, files, submodules, put } (kept while the page is open). */
  const sources = new Map();
  const sourceKey = (h, tag) => `${h.ownerKey}/${h.name}/${tag}`;
  /** The archive's URL on Freenet's default port, as Hive's other links (HV-103): a node on another port reads it with its own. */
  const sourceUrl = (s) => `http://127.0.0.1:7509/v1/contract/web/${s.key}/${s.file}`;

  /** Under a tag: "Source archive", or once made, its URL and a zig fetch line. */
  function sourceBox(h, t, i) {
    if (t.kind !== "commit" && t.kind !== "tree") return "";
    const s = sources.get(sourceKey(h, t.tag));
    if (!s) return `<div class="row source-make" style="margin-top:.6rem">
        <button class="btn sm" type="button" data-action="source-archive" data-tag="${esc(t.tag)}">${icon("download")}Source archive</button>
        <span class="small muted">A .tar.xz of its files at a plain URL, for <code>zig fetch</code></span></div>`;
    const url = sourceUrl(s);
    const fetch = `zig fetch --save=${h.name} ${url}`;
    const port = model.mode === "live" && location.port && location.port !== "7509" ? ` The link names Freenet's default port, 7509; your node uses ${esc(location.port)}.` : "";
    return `<div class="source-out" style="margin-top:.6rem">
        <div class="small"><strong class="mono">${esc(s.file)}</strong> <span class="muted">· ${plural(s.files, "file")}, ${formatBytes(s.size)}${s.put ? " · put on your node" : " · on your node already"}</span></div>
        <div class="guide-cmd clone"><pre id="source-url-${i}">${esc(url)}</pre><button class="btn sm" data-action="copy" data-target="source-url-${i}">Copy</button></div>
        <div class="guide-cmd clone"><pre id="source-zig-${i}">${esc(fetch)}</pre><button class="btn sm" data-action="copy" data-target="source-zig-${i}">Copy</button></div>
        <p class="small muted" style="margin:.3rem 0 0">It never changes: a moved tag is a new archive at a new address, and Zig checks its hash.${s.submodules ? ` ${plural(s.submodules, "submodule")} left out: ${s.submodules === 1 ? "its" : "their"} files aren't in this repository.` : ""}${port} The same one comes from <code>git hive source ${esc(t.tag)}</code>.</p>
      </div>`;
  }

  /** The Source archive button: build it from the tag's files, put it unless the node has it, then show it. */
  async function makeSource(tag, btn) {
    const h = currentHive, token = renderToken;
    if (!h) return;
    if (model.mode !== "live" || !model.sourceArchive) { toast("Source archives are made on your Freenet node (this is the demo)."); return; }
    btn.disabled = true;
    try {
      const s = await model.sourceArchive(h, tag, (m) => token === renderToken && setProgress(m));
      sources.set(sourceKey(h, tag), s);
      setProgress("");
      if (token === renderToken) route();
    } catch (e) {
      setProgress("");
      btn.disabled = false;
      toast(`Couldn't make the source archive: ${e.message}`);
    }
  }

  // ---- buzz: issues and pollen (HV-08) ----------------------------------------

  const tabOf = (kind) => (kind === "pollen" ? "pollen" : "buzz");
  const personUrl = (key) => `#/u/${encodeURIComponent(model.mode === "live" ? FreenetClient.util.base58Encode(H.fromHex(key)) : key)}`;
  const personOf = (key) => ({ key, name: model.personName(key) });
  const shortId = (id) => id.slice(0, 7);

  // ---- tags (HV-72): the hive's set (its about, or the starter set), set on threads by posts ----
  const hiveTags = (h) => h.labels || HiveRecords.STARTER_LABELS;
  const tagOf = (h, id) => hiveTags(h).find((d) => d.id === id) || null;
  const tagNamed = (h, name) => hiveTags(h).find((d) => d.name.toLowerCase() === String(name).toLowerCase()) || null;
  /** A list of the threads with one tag: `?label=<name>` after the tab (HV-72). */
  const tagUrl = (h, kind, d) => `${hiveUrl(h, tabOf(kind))}?label=${encodeURIComponent(d.name)}`;
  /** A tag as a pill in its own color; a link to the threads with it when `kind` is given. */
  function tagPill(h, d, kind = null) {
    const style = `style="--tag-hue:${d.hue}"`;
    return kind ? `<a class="pill tag" ${style} href="${tagUrl(h, kind, d)}" title="${esc(`Show only those tagged ${d.name}`)}">${esc(d.name)}</a>` : `<span class="pill tag" ${style}>${esc(d.name)}</span>`;
  }
  const threadTags = (h, ids, kind = null) => ids.map((id) => tagOf(h, id)).filter(Boolean).map((d) => tagPill(h, d, kind)).join("");
  /** Toggle pills for picking tags; the ids go in the hidden input `field` (comma-separated). */
  function tagPicker(h, field, ids) {
    return `<input type="hidden" id="${field}" value="${ids.join(",")}"><div class="tag-picker" role="group" aria-label="Tags">${hiveTags(h).map((d) =>
      `<button type="button" class="pill tag tag-pick" style="--tag-hue:${d.hue}" data-action="pick-tag" data-for="${field}" data-id="${d.id}" aria-pressed="${ids.includes(d.id)}">${esc(d.name)}</button>`).join("")}</div>`;
  }
  const pickedTags = (field) => { const el = $(`#${field}`); return el && el.value ? el.value.split(",").map(Number).filter((n) => Number.isInteger(n) && n > 0) : []; };

  // HV-164: a list of issues or pull requests shows this many rows, then this many more per "Show more"
  const LIST_PAGE = 50;
  /**
   * The address of a list of issues or pull requests with `label` and `state` (open: the default,
   * not written). HV-178: only those two: a list has no other options, so nothing else from the
   * address is copied into it. Escape it (esc) where it goes into HTML.
   */
  function listUrl(h, kind, { label = routeQuery.label, state = routeQuery.state } = {}) {
    const query = [];
    if (label) query.push(`label=${encodeURIComponent(label)}`);
    if (state === "closed") query.push("state=closed");
    return hiveUrl(h, tabOf(kind)) + (query.length ? "?" + query.join("&") : "");
  }
  /** The rows a list shows (HV-164): kept per hive, list, state and tag, so a redraw keeps "Show more". */
  const listShownKey = (h, kind) => `${kind} ${routeQuery.state || "open"} ${routeQuery.label || ""}`;
  const listShown = (h, kind) => (h.listShown && h.listShown.get(listShownKey(h, kind))) || LIST_PAGE;

  function threadRow(h, i, kind) {
    return `<li>
        <span class="pill ${i.status}">${i.status}</span>${i.draft && i.status === "open" ? '<span class="pill draft">draft</span>' : ""}${i.decision && i.decision.accepted ? `<span class="pill decision">${i.decision.answer ? "decided" : "decision"}</span>` : ""}
        <div style="min-width:0"><a class="title" style="font-weight:600" href="${hiveUrl(h, tabOf(kind), i.id)}">${esc(i.title || "(untitled)")}</a>${(i.labels || []).length ? `<span class="tag-row">${threadTags(h, i.labels, kind)}</span>` : ""}
          <div class="small muted">#${shortId(i.id)} by ${personHtml(i.author)} · ${relTime(i.time)}${i.from && i.into ? ` · ${i.from.combs ? "" : "from "}${pollenFrom(i.from)} into <span class="mono">${esc(HiveModel.shortRef(i.into))}</span>` : i.fromLabel ? ` · from <span class="mono">${esc(i.fromLabel)}</span>` : ""}</div></div>
        <span class="spacer"></span>${i.comments ? `<span class="small muted comments" title="Comments">${icon("comment")}${i.comments}</span>` : ""}
      </li>`;
  }

  function threadList(h, items, kind) {
    const isPollen = kind === "pollen";
    const action = h.banned || h.archived ? "" : `<a class="btn primary" href="${hiveUrl(h, tabOf(kind), "new")}">${isPollen ? "New pull request" : "New issue"}</a>`;
    // HV-66: the network didn't answer for them in time; they may exist, so say so instead of "none"
    const late = h.buzzLate || h.indexLate ? `<p class="small muted" id="buzz-late" style="margin:.75rem 1.2rem">Issues and pull requests didn't arrive from the network in time. They'll show on a later visit if there are any.</p>` : "";
    // HV-164: the index's later parts are still coming; their rows join as they arrive
    const loading = h.indexMore ? `<p class="small muted" id="list-loading" style="margin:.75rem 1.2rem">${isPollen ? "Loading older pull requests…" : "Loading older issues…"}</p>` : "";
    const listAttrs = `id="thread-list" data-kind="${kind}" data-state="${routeQuery.state === "closed" ? "closed" : "open"}"`; // HV-164: which list this is (tests wait on it)
    if (!items.length) return `<div class="card" ${listAttrs}>${late || (loading || emptyState(isPollen ? "No pollen yet" : "All quiet", isPollen ? "A pull request brings a branch from a fork back to this repository." : "No buzz about this hive.", action))}${late || loading ? `<div class="row" style="margin:0 1.2rem 1rem">${action}</div>` : ""}</div>`;
    // HV-72: ?label=<name> keeps the threads with that tag
    const wanted = routeQuery.label || null;
    const tag = wanted ? tagNamed(h, wanted) : null;
    if (wanted) items = tag ? items.filter((i) => (i.labels || []).includes(tag.id)) : [];
    const tagsBtn = hiveTags(h).length ? `<button type="button" class="btn sm" data-action="tag-filter" data-kind="${kind}" aria-haspopup="menu" aria-expanded="false">${icon("tag")}Tags</button>` : "";
    const filterRow = !wanted ? "" : `<div class="row small tag-filter" id="tag-filter">${tag ? `<span class="muted">Tagged</span>${tagPill(h, tag)}` : `<span class="muted">This repository has no tag “${esc(wanted)}”.</span>`}<a href="${esc(listUrl(h, kind, { label: null }))}">Show all</a></div>`;
    // HV-164: ?state=closed lists the closed and merged ones, the default the open ones; the
    // counts are the whole list's (under the tag, if one is picked), newest first as the MCP's issues
    const closed = routeQuery.state === "closed";
    const openItems = items.filter((i) => i.status === "open"), doneItems = items.filter((i) => i.status !== "open");
    const list = closed ? doneItems : openItems;
    const n = Math.min(listShown(h, kind), list.length);
    const toggle = `<nav class="seg list-state" aria-label="Status" id="list-state">${[
      [false, `${openItems.length} open`, ""], [true, `${doneItems.length} closed`, isPollen ? ' title="Closed and merged"' : ""],
    ].map(([c, label, title]) => `<a href="${esc(listUrl(h, kind, { state: c ? "closed" : null }))}"${title}${c === closed ? ' class="on" aria-current="page"' : ""}>${label}</a>`).join("")}</nav>`;
    const none = wanted && !items.length ? "Nothing here has that tag."
      : !list.length ? (closed ? `Nothing closed yet${wanted ? " with that tag" : ""}.` : `Nothing open${wanted ? " with that tag" : ""}.`) : "";
    const more = list.length > n ? `<div class="row" style="justify-content:center;margin:.8rem 0"><button class="btn" data-action="list-more" data-kind="${kind}">Show more</button><span class="small muted">${n} of ${list.length}</span></div>` : "";
    return `<div class="card" ${listAttrs}>
      <div class="card-head">${toggle}<span class="spacer"></span>${tagsBtn}${action}</div>
      ${filterRow}
      ${none ? `<p class="small muted" id="list-none" style="margin:.9rem 1.2rem">${none}</p>` : ""}
      <ul class="list threads">${list.slice(0, n).map((i) => threadRow(h, i, kind)).join("")}</ul>${more}${loading}</div>`;
  }

  /** A new issue, or pollen: a branch of a swarm brought to a branch here. */
  function threadNew(h, kind) {
    if (h.archived) return `<div class="card">${emptyState("This repository is archived", "It takes no new issues or pull requests. Its threads stay readable.")}</div>`;
    if (h.banned) return `<div class="card">${emptyState("You can't post here", "The repository's owner has banned your key from its issues and pull requests.")}</div>`;
    const isPollen = kind === "pollen";
    const swarms = (h.mySwarms || []).map((x) => `${x.owner}/${x.name}`);
    const pollenFields = !isPollen ? "" : `
        <div class="grid-2" style="gap:1rem">
          <div class="field"><label for="pollen-from">From repository <span class="muted">(owner/name)</span></label>
            <input type="text" id="pollen-from" list="pollen-swarms" value="${esc(swarms[0] || `${h.owner}/${h.name}`)}" spellcheck="false">
            <datalist id="pollen-swarms">${swarms.map((x) => `<option value="${esc(x)}">`).join("")}</datalist>
            <div class="hint">Your fork of this repository, someone else's, or this repository itself.</div></div>
          <div class="field"><label for="pollen-branch">Branch</label><input type="text" id="pollen-branch" placeholder="feature" spellcheck="false"></div>
        </div>
        <div class="field"><label>Into</label>${h.branches.length ? branchPicker(h, h.defaultBranch, false).replace('id="default-branch"', 'id="pollen-into"') : `<input type="text" id="pollen-into" value="${esc(h.defaultBranch)}">`}</div>`;
    return `<div style="max-width:760px">
      <h2>${isPollen ? "New pull request" : "New issue"}</h2>
      <p class="muted small">${isPollen ? "A pull request asks the maintainers to take a branch: push it to your fork first, then open it here." : "An issue: a bug, a question, an idea."} Signed by your key and public for good, unless the owner or a maintainer hides it.</p>
      <form class="card card-pad" id="thread-form" novalidate>
        ${pip("pip-write", "perch")}
        ${pollenFields}
        <div class="field"><label for="thread-title">Title</label><input type="text" id="thread-title" autocomplete="off"></div>
        <div class="field"><label for="thread-body">${isPollen ? "What it does" : "Details"}</label>${HiveMarkdown.editor("thread-body", { rows: 8, submit: "#thread-go" })}</div>
        ${hiveTags(h).length ? `<div class="field"><span class="label">Tags <span class="muted">(optional; maintainers can change them later)</span></span>${tagPicker(h, "thread-labels", [])}</div>` : ""}
        <div class="row"><span class="small muted" id="thread-status"></span><span class="spacer"></span>${isPollen ? '<button class="btn" type="submit" id="thread-go-draft" title="Not ready for review yet: it isn\'t merged until you mark it ready">Open as a draft</button>' : ""}<button class="btn primary" type="submit" id="thread-go">${isPollen ? "Open pull request" : "Post issue"}</button></div>
      </form></div>`;
  }

  function wireThreadForm(h, kind) {
    const form = $("#thread-form");
    if (!form) return;
    form.onsubmit = async (e) => {
      e.preventDefault();
      const status = $("#thread-status"), go = $("#thread-go");
      const title = $("#thread-title").value.trim(), body = $("#thread-body").value, labels = HiveBuzz.knownLabels(hiveTags(h), pickedTags("thread-labels"));
      if (!title) { status.textContent = "Give it a title."; return; }
      go.disabled = true;
      status.style.color = "";
      const progress = (m) => { status.textContent = m; };
      try {
        const res = kind === "pollen"
          ? await model.bringPollen(h, { from: $("#pollen-from").value, branch: $("#pollen-branch").value.trim(), into: $("#pollen-into").value.trim(), title, body, labels, draft: !!(e.submitter && e.submitter.id === "thread-go-draft") }, progress)
          : await model.post(h, { type: "issue", text: { title, body, ...(labels.length ? { labels } : {}) } }, progress);
        toast(kind === "pollen" ? "🌼 Pull request opened." : "🐝 Issue posted.");
        location.hash = hiveUrl(h, tabOf(kind), res.id);
      } catch (err) {
        status.style.color = "var(--sting)";
        status.textContent = err.message;
        go.disabled = false;
      }
    };
  }

  // ---- imported threads (HV-101, `git hive import`) ---------------------------
  //
  // Posts the repository's owner or a moderator brought from another forge,
  // signed by them: shown under the name their author had there, linked to
  // the post there, with "imported by" whoever signed it. Their "#123" are
  // the forge's numbers: the thread imported from that number when the page
  // has read it (as backlinks, HV-99), else the forge's page.

  const forgeName = (im) => HiveBuzz.IMPORT_FORGES[im.from] || im.from;
  /** The forge's repository an imported post comes from: https://host/owner/repo. */
  const importBase = (url) => { const m = /^(https:\/\/[^/]+\/[^/]+\/[^/#?]+)/.exec(url); return m ? m[1] : null; };
  function importedNumber(h, im, n) {
    const base = importBase(im.url);
    if (!base) return null;
    const th = [...(h.buzz || []), ...(h.pollen || [])].find((t) => t.imported && t.imported.number === n && importBase(t.imported.url) === base);
    if (th) return { href: hiveUrl(h, tabOf(th.kind), th.id), label: `#${n}`, title: th.title || "(untitled)" };
    return { href: `${base}/issues/${n}`, label: `#${n}`, title: `#${n} on ${forgeName(im)}`, external: true };
  }
  const importedOpts = (h, im) => (im ? { numbers: (n) => importedNumber(h, im, n) } : null);
  /** Who wrote an imported post there: their name there, linked to the post. */
  const importedWho = (im) => `<a href="${esc(im.url)}" rel="noreferrer" title="On ${esc(forgeName(im))}"><strong>${esc(im.login || "someone")}</strong></a>`;
  const importedAvatar = (im) => avatar(`${im.from}:${im.login}`, im.login || "?", "sm", null);
  const importedTime = (im, time) => (im && Number.isInteger(im.time) ? im.time : time);

  /** An imported pull request without a branch here: what it was there. */
  function importedPullCard(h, th) {
    const im = th.imported, p = im.pull;
    const state = { open: "open", closed: "closed without merging", merged: "merged" }[p.state];
    const commit = p.state === "merged" && p.commit ? ` as <span class="sha">${shortSha(p.commit)}</span>` : "";
    const branch = p.head || p.base ? ` · <span class="mono">${esc(p.head || "?")}</span> into <span class="mono">${esc(p.base || "?")}</span>` : "";
    return `<div class="card card-pad small pull-summary imported-pull">Imported pull request, ${state} on ${esc(forgeName(im))}${commit}${branch} · <a href="${esc(im.url)}" rel="noreferrer">View it there</a>
      <div class="muted">Its branch isn't in this repository, so there's nothing to merge here.</div></div>`;
  }

  /** One post in a thread, with what the viewer may do to it. */
  function postCard(h, th, p, opener = false) {
    const mine = model.me && p.author === model.me.key;
    const im = p.imported; // HV-101
    // HV-92: a review says its verdict and revision; its body's first line says the same for older pages
    const verdict = !opener && p.review ? VERDICTS[p.review] : null;
    const rv = verdict && p.tip ? revisionAt(th, p.tip) : null;
    const said = opener ? "opened this" : !verdict ? "said" : `${verdict[0]} ${rv ? `<a href="${revUrl(h, th, rv.n)}">revision ${rv.n}</a>` : p.tip ? `<span class="sha">${shortSha(p.tip)}</span>` : ""}`;
    const body = verdict ? p.body.replace(HiveModel.REVIEW_HEAD, "") : p.body;
    const tools = [
      mine && !h.banned ? `<button class="btn" data-action="edit-post" data-id="${p.id}">Edit</button>` : "",
      h.canModerate ? `<button class="btn" data-action="hide-post" data-id="${p.id}" title="Drop it for good: its text leaves the network's copy">Hide</button>` : "",
      h.isOwner && p.author !== h.ownerKey && !(h.buzzMods && h.buzzMods.mods.includes(p.author)) ? `<button class="btn" data-action="ban-author" data-key="${p.author}" title="Drop every post of this key">Ban</button>` : "",
    ].join("");
    const isAuthor = im ? !!(th.imported && im.login && im.login === th.imported.login) : p.author === th.author;
    const who = im ? `${importedAvatar(im)}${importedWho(im)}` : `${avatar(p.author, model.personName(p.author), "sm")}<a href="${personUrl(p.author)}"><strong>${personHtml(p.author)}</strong></a>`;
    const where = im ? ` on ${esc(forgeName(im))}` : "";
    const by = im ? ` · imported by <a href="${personUrl(p.author)}">${personHtml(p.author)}</a>` : "";
    return `<div class="card${im ? " imported" : ""}">
      <div class="card-head">${who}
        <span class="muted small">${said}${where} ${relTime(importedTime(im, p.time))}${p.edited ? " · edited" : ""}${isAuthor && !opener ? " · author" : ""}${by}</span>
        ${verdict && p.review !== "comment" ? `<span class="pill verdict ${verdict[1]}">${p.review === "accept" ? "accepted" : "changes requested"}</span>` : ""}
        <span class="spacer"></span>${tools}</div>
      <div class="card-pad markdown">${body.trim() ? markdown(body, null, importedOpts(h, im)) : `<span class="muted small">${verdict ? "No summary." : "No description."}</span>`}</div>
    </div>`;
  }

  function eventLine(h, ev, th = null) {
    if (ev.type === "labels") { // HV-72
      const part = (verb, ids) => (ids.length ? `${verb} ${threadTags(h, ids)}` : "");
      const what = [part("added", ev.added), part("removed", ev.removed)].filter(Boolean).join(" and ");
      return `<div class="row small muted tag-event" style="padding:.2rem .6rem">${avatar(ev.author, model.personName(ev.author), "sm")}<strong>${personHtml(ev.author)}</strong> ${what} · ${relTime(ev.time)}</div>`;
    }
    if (ev.imported && ["close", "reopen", "merge"].includes(ev.type)) { // HV-101: its state there
      const verb = { close: "Closed", reopen: "Reopened", merge: "Merged" }[ev.type];
      const at = ev.commit ? ` at <span class="sha">${shortSha(ev.commit)}</span>` : "";
      return `<div class="row small muted imported-event" style="padding:.2rem .6rem">${avatar(ev.author, model.personName(ev.author), "sm")}<span>${verb} on ${esc(forgeName(ev.imported))}${at} · ${relTime(importedTime(ev.imported, ev.time))} · imported by <strong>${personHtml(ev.author)}</strong>${ev.body ? `: ${esc(ev.body)}` : ""}</span></div>`;
    }
    if (ev.type === "accepted" || ev.type === "decided") { // HV-192
      const d = th && th.decision;
      const chosen = ev.type === "accepted" ? "took this up as a decision to make"
        : ev.choice === "other" ? `${ev.replaced ? "changed the answer" : "decided"} otherwise${ev.body ? `: ${esc(ev.body)}` : ""}`
        : `${ev.replaced ? "changed the answer to" : "decided"} <strong>${esc(d && d.options[ev.choice] || `option ${ev.choice + 1}`)}</strong>`;
      return `<div class="row small muted decision-event" style="padding:.2rem .6rem">${avatar(ev.author, model.personName(ev.author), "sm")}<span><strong>${personHtml(ev.author)}</strong> ${chosen} · ${relTime(ev.time)}</span></div>`;
    }
    const what = { close: "closed this", reopen: "reopened this", merge: "merged this", draft: "marked this as a draft", ready: "marked this ready for review" }[ev.type];
    const body = ev.type === "draft" || ev.type === "ready" ? "" : ev.body; // HV-92: theirs is for older pages
    return `<div class="row small muted${ev.type === "draft" || ev.type === "ready" ? " draft-event" : ""}" style="padding:.2rem .6rem">${avatar(ev.author, model.personName(ev.author), "sm")}<strong>${personHtml(ev.author)}</strong> ${what}${ev.commit ? ` at <a class="sha" href="${hiveUrl(h, "commit", ev.commit)}">${shortSha(ev.commit)}</a>` : ""} · ${relTime(ev.time)}${body ? `: ${esc(body)}` : ""}</div>`;
  }

  /** HV-92: a comment that recorded a branch's new tip as a revision. */
  function revisionLine(h, th, p, r) {
    return `<div class="row small muted rev-event" style="padding:.2rem .6rem">${avatar(p.author, model.personName(p.author), "sm")}<strong>${personHtml(p.author)}</strong> recorded <a href="${revUrl(h, th, r.n)}">revision ${r.n}</a> at <span class="sha">${shortSha(r.tip)}</span> · ${relTime(p.time)}</div>`;
  }

  // ---- a pull request's tabs: Conversation, Commits, Files changed -----------

  /**
   * Where a pull request comes from: a branch (`fork:feature`), or what a
   * `git push … HEAD:refs/for/<branch>` stored (HV-91): "pushed <tip>", with
   * the push's topic.
   */
  function pollenFrom(from) {
    if (from.combs) return `pushed <span class="sha">${shortSha(from.tip)}</span>${from.topic ? ` (<span class="mono">${esc(from.topic)}</span>)` : ""}`;
    return `<span class="mono">${esc(from.name)}:${esc(HiveModel.shortRef(from.ref))}</span>`;
  }

  const PULL_TABS = ["", "commits", "files"];
  const pollenHead = (th) => `${pollenFrom(th.from)} into <span class="mono">${esc(HiveModel.shortRef(th.into))}</span>`;
  /** The branch's own commits (HV-60): those listed, plus how many more the walk saw past the list's 250. */
  const commitTotal = (d) => d.commits.length + (d.more || 0);
  const commitCount = (d) => commitTotal(d).toLocaleString("en");
  /** +adds −dels over the files, once their line diffs are read; "" before. */
  const lineCounts = (d) => {
    if (!d || !d.files) return "";
    const adds = d.files.reduce((n, f) => n + (f.adds || 0), 0), dels = d.files.reduce((n, f) => n + (f.dels || 0), 0);
    return `<span class="diffstat"><span class="add">+${adds.toLocaleString("en")}</span> <span class="del">−${dels.toLocaleString("en")}</span></span>`;
  };

  /** The sub-tabs under a pull request's title; counts once the detail is read. */
  function pullTabs(h, th, d, sub) {
    const ok = d && !d.error;
    const n = (x) => `<span class="n">${x}</span>`;
    const tabs = [
      ["", "Conversation", n(th.comments)],
      ["commits", "Commits", ok ? n(commitCount(d)) : ""],
      ["files", 'Files<span class="wide-only"> changed</span>', ok ? n(d.changed.length) : ""],
    ];
    return `<div class="row pull-tabs"><nav class="seg" aria-label="Pull request">${tabs.map(([key, label, count]) =>
      `<a href="${hiveUrl(h, "pollen", th.id, ...(key ? [key] : []))}"${key === sub ? ' class="on" aria-current="page"' : ""}>${label}${count}</a>`).join("")}</nav>
      <span class="spacer"></span>${sub === "files" ? lineCounts(d) : ""}</div>`;
  }

  // ---- HV-191 step 3b: the merge policy, as readers enforce it ----

  // pull requests' policy answers (model.policyForPull), by repository, thread and tip, as last read
  const pullPolicies = new Map();
  const pullPolicyKey = (h, th, tip) => `${h.ownerKey}/${h.name}:${th.id}:${tip || ""}`;
  /** Whether `th`'s target is a guarded branch, as this page knows now: true, false, or null when it doesn't know yet. */
  function guardedInto(h, th) {
    const st = model.policyCached ? model.policyCached(h) : undefined;
    if (!st) return st === null ? false : null;
    if (!st.on || !st.policy) return false;
    return HivePolicy.guards(st.policy, HiveModel.shortRef(th.into), h.defaultBranch);
  }
  /** The pull request's policy answer as last read (undefined before). */
  const pullPolicyOf = (h, th, d) => pullPolicies.get(pullPolicyKey(h, th, pullTip(th, d)));

  /** A verdict's items in words, met or not: [{ met, text }]. */
  function policyItems(v) {
    const n = v.need;
    return v.items.map((it) => {
      if (it.kind === "passes") return { met: it.met, text: it.noJobs ? "passes: the default branch's .hive/ci has no jobs" : `${it.have} of ${it.want} ${it.want === 1 ? "pass" : "passes"}${n.independent ? " from different runner owners" : ""}` };
      if (it.kind === "platform") return { met: it.met, text: `a pass on ${it.platform}` };
      if (it.kind === "reviews") return { met: false, text: `${it.have} of ${plural(it.want, "review")}${n.models ? ` by ${plural(n.models, "model")}` : ""} (no review runners yet)` };
      if (it.kind === "maintainers") return { met: it.met, text: `${it.have} of ${plural(it.want, "maintainer")}` };
      return { met: false, text: "the owner's override (the policy has nothing to go by)" };
    });
  }
  const policyList = (v) => `<ul class="policy-items">${policyItems(v).map((x) => `<li class="${x.met ? "met" : "missing"}">${icon(x.met ? "check-circle" : "x-circle")}${esc(x.text)}</li>`).join("")}</ul>`;
  /** Has this page's key approved `commit` for branch `name` (its standing approval)? */
  function iApproved(h, name, commit) {
    const st = model.policyCached ? model.policyCached(h) : null;
    if (!st || !model.me) return false;
    return (st.approvals.get(`refs/heads/${name}`) || []).some((a) => a.keeper === model.me.key && a.commit === commit);
  }
  const approveButton = (h, name, commit, v) =>
    h.isKeeper && !h.archived && v && v.items.some((it) => it.kind === "maintainers" && !it.met) && !iApproved(h, name, commit)
      ? `<button class="btn sm" data-action="approve-merge" data-branch="${esc(name)}" data-commit="${commit}" title="Your approval as a maintainer, in your seal contract">${icon("check-circle")}Approve</button>` : "";

  // ---- HV-191 step 5: the owner's override, and branches moved by earlier versions of Hive ----

  /** An override's reason (base64 of UTF-8) as text; "" when it has none or it doesn't decode. */
  function reasonText(r) {
    if (!r) return "";
    try { return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(atob(r), (c) => c.charCodeAt(0))); } catch { return ""; }
  }
  /** The time a seal record's seq stands for (pages and helpers write Unix ms), or null when it doesn't look like one. */
  const seqTime = (seq) => (seq > 1e12 && seq < Date.now() + 864e5 ? new Date(seq) : null);
  /** The owner's override that put branch `b` (HiveAccepted) where readers show it, while nothing came after it: { reason, when } or null. */
  function overrideOf(b) {
    if (!b || !b.start || b.start.by !== "override" || !b.start.rec || b.chain.length || !b.accepted || b.accepted !== b.start.commit) return null;
    return { reason: reasonText(b.start.rec.reason), when: seqTime(b.start.rec.seq) };
  }
  const overrideWords = (o) => `the owner's override${o.when ? ` (${relTime(o.when.getTime() / 1000)})` : ""}${o.reason ? `: “${o.reason}”` : ""}`;
  /**
   * The commit earlier versions of Hive show for `b` when someone moved the contract's branch
   * outside the policy (an earlier page or helper, or a key that went around it): "" when they
   * show what up-to-date readers do, or the branch only lags behind an unsealed step.
   */
  function movedDirectly(b) {
    if (!b || !b.raw || b.raw === b.accepted) return "";
    return b.candidates.some((c) => c.commit === b.raw && c.from.some((f) => f.kind === "direct")) ? b.raw : "";
  }
  /** The owner's Override… for a commit (a candidate in the band); the Settings card's rows read theirs from their field. */
  const overrideButton = (h, name, commit) =>
    h.isOwner && !h.archived && model.mode === "live"
      ? `<button class="btn sm" data-action="override-branch" data-branch="${esc(name)}"${commit ? ` data-commit="${commit}"` : ""} title="Accept it now without the evidence the policy asks for: the owner's override, with a reason everyone sees">Override…</button>` : "";

  /**
   * Settings' guarded branches card: where up-to-date readers show each branch the policy
   * guards and how it got there, a branch earlier versions of Hive show elsewhere, and for the
   * owner the override (a commit, or deleting the branch). Filled in when the policy is read.
   */
  function policyStateCard(h) {
    const slot = 'id="policy-state"';
    const st = model.policyCached ? model.policyCached(h) : null;
    if (h.kind === "fgit" || !st || !st.on || !st.branches.size) return `<div ${slot} hidden></div>`;
    const rows = [];
    for (const b of st.branches.values()) {
      // HV-199: where it is isn't known now: the tip this browser last read, or none
      if (b.unknown) {
        const r = h.refs.find((x) => x.ref === b.ref);
        rows.push(`<li data-branch="${esc(b.name)}"><div class="row"><code>${esc(b.name)}</code>${r ? `<a class="sha" href="${hiveUrl(h, "checks", r.target)}">${shortSha(r.target)}</a><span class="small muted">last read here</span>` : `<span class="small muted">not shown</span>`}</div><div class="small muted">Not known now: ${esc(b.why)}.</div></li>`);
        continue;
      }
      const o = overrideOf(b), raw = movedDirectly(b);
      const last = b.chain.length ? b.chain[b.chain.length - 1] : null;
      const how = !b.accepted ? (b.start && b.start.by === "override" ? "deleted by the owner's override" : "no such branch yet")
        : o ? `set by ${esc(overrideWords(o))}`
        : b.step && b.step.commit === b.accepted ? "met the policy, not sealed yet"
        : last ? `sealed by ${personHtml(last.keeper)}`
        : b.start && b.start.by === "owner" ? "sealed by the owner"
        : b.start && b.start.by === "quorum" ? "sealed by a quorum of maintainers"
        : "where it was when the policy came in";
      const warn = raw ? `<div class="small policy-old" data-branch="${esc(b.name)}"><strong>Moved directly</strong> to <a class="sha" href="${hiveUrl(h, "checks", raw)}">${shortSha(raw)}</a> by an earlier version of Hive or a key outside the policy: earlier versions show it there, up-to-date ones wait for its evidence.</div>` : "";
      const why = b.why && !o && b.accepted ? `<div class="small muted">Stops short: ${esc(b.why)}.</div>` : "";
      const controls = h.isOwner && !h.archived && model.mode === "live" && (b.accepted || (b.start && b.start.by === "override"))
        ? `<div class="row policy-override"><input type="text" class="override-commit" data-branch="${esc(b.name)}" placeholder="A commit id, or a branch" spellcheck="false" autocomplete="off">${overrideButton(h, b.name, "")}${b.accepted ? `<button class="btn sm" data-action="override-delete" data-branch="${esc(b.name)}" title="Delete the branch for every up-to-date reader: the owner's override">Delete…</button>` : ""}</div>` : "";
      rows.push(`<li data-branch="${esc(b.name)}"><div class="row"><code>${esc(b.name)}</code>${b.accepted ? `<a class="sha" href="${hiveUrl(h, "checks", b.accepted)}">${shortSha(b.accepted)}</a>` : ""}<span class="small muted">${how}</span></div>${warn}${why}${controls}</li>`);
    }
    const anyOld = [...st.branches.values()].some((b) => movedDirectly(b));
    return `<div ${slot} class="card"><div class="card-head"><strong>Guarded branches</strong><span class="muted small">where up-to-date readers show them</span><span class="spacer"></span><a class="small" href="#/ci/policy">How the merge policy works</a></div>
      <ul class="list policy-state">${rows.join("")}</ul>
      <div class="card-pad small muted">Earlier versions of Hive don't read the policy: they show each branch where the repository's contract has it, and their pushes move it there at once.${anyOld ? "" : " Up-to-date maintainers' pushes wait as candidates."} Ask your maintainers to update (<code>git hive update</code>, and Hive's page on their node).${h.isOwner ? " Your override accepts a commit, or deletes a branch, with nothing else needed: everyone sees it with your reason." : ""}</div></div>`;
  }

  /**
   * The band above a guarded branch's files: pushes waiting for evidence (what each misses, a
   * maintainer's Approve, the owner's Override…), a step met but not sealed, the owner's
   * override that put the branch there, or why the branch stays where it is.
   */
  function policyBand(h, name) {
    const st = model.policyCached ? model.policyCached(h) : null;
    const b = st && st.on && st.branches.get(name);
    const slot = `id="policy-band" data-branch="${esc(name)}"`;
    // HV-199: where the branch is isn't known now (its seals couldn't be read): it shows as last read here
    const ref = st && st.on && h.refs.find((x) => x.name === name);
    if (ref && ref.stale) return `<div ${slot} class="card card-pad small policy-band"><div class="row">${icon("branch")}<span><strong>${esc(name)}</strong> shows <span class="sha">${shortSha(ref.target)}</span>, where this browser last read it: where the merge policy has it now isn't known (${esc(ref.stale)}). <a href="#/ci/policy">How the merge policy works</a></span></div></div>`;
    if (!b) return `<div ${slot} hidden></div>`;
    const rows = [];
    for (const c of b.candidates) {
      if (c.commit === b.accepted) continue;
      const direct = c.from.some((f) => f.kind === "direct") && !c.from.some((f) => f.kind === "next");
      const who = [...new Set(c.from.map((f) => f.signer).filter(Boolean))].map((k) => personHtml(k)).join(", ");
      const what = c.why ? esc(`can't be judged: ${c.why}`) : c.met ? "meets the policy" : `waiting for ${esc(c.words.join(", "))}`;
      rows.push(`<li><a class="sha" href="${hiveUrl(h, "checks", c.commit)}">${shortSha(c.commit)}</a> ${direct ? "moved directly (an earlier version of Hive, or a key outside the policy)" : "pushed"}${who ? ` by ${who}` : ""}: ${what}${c.rewrite ? " (it doesn't build on the accepted tip: the strictest rule)" : ""}
        <span class="spacer"></span>${c.verdict ? approveButton(h, name, c.commit, c.verdict) : ""}${c.why ? "" : overrideButton(h, name, c.commit)}</li>`);
    }
    const sealable = b.step && h.isKeeper && !h.archived && b.step.rewrite
      ? `<button class="btn sm" data-action="seal-step" data-branch="${esc(name)}" title="Moves the branch back in the contract: your node asks">Seal</button>` : "";
    const raw = movedDirectly(b), o = overrideOf(b);
    const old = raw ? ` Earlier versions of Hive show <span class="sha">${shortSha(raw)}</span>: it was moved there directly.` : "";
    const head = rows.length
      ? `<strong>${esc(name)}</strong> has ${rows.length === 1 ? "a newer push" : `${rows.length} newer pushes`} waiting for evidence. It shows <span class="sha">${shortSha(b.accepted || "")}</span>, the newest commit that met the merge policy.${old}`
      : b.step ? `<strong>${esc(name)}</strong> moved to <span class="sha">${shortSha(b.step.commit)}</span>: it met the merge policy.${b.step.rewrite ? " It doesn't build on the commit before, so a maintainer seals it." : ""}`
        : b.why ? `<strong>${esc(name)}</strong> stays at <span class="sha">${shortSha(b.accepted || "")}</span>: ${esc(b.why)}.`
          : o ? `<strong>${esc(name)}</strong> is at <span class="sha">${shortSha(b.accepted)}</span> by ${esc(overrideWords(o))}.` : "";
    if (!head) return `<div ${slot} hidden></div>`;
    return `<div ${slot} class="card card-pad small policy-band"><div class="row">${icon("branch")}<span>${head} <a href="#/ci/policy">How the merge policy works</a></span><span class="spacer"></span>${sealable}</div>${rows.length ? `<ul class="policy-waiting">${rows.join("")}</ul>` : ""}</div>`;
  }

  /** A pull request into a guarded branch: what its tip has and lacks under the merge policy. */
  function policyPull(h, th, d, pol) {
    const slot = `id="policy-pull" data-thread="${th.id}"`;
    if (!pol) return `<div ${slot} hidden></div>`;
    const into = esc(pol.name);
    if (pol.merged) return `<div ${slot} class="policy-pull small">${icon("check-circle")}<span><strong>${into}</strong>'s accepted tip has it.</span></div>`;
    if (!pol.verdict) return `<div ${slot} class="policy-pull small muted">Merge policy of <strong>${into}</strong>: can't be judged yet: ${esc(pol.why)}.</div>`;
    const tip = pullTip(th, d);
    const state = pol.waiting ? `<strong>Merging:</strong> ${pol.verdict.met ? "met, waiting for a maintainer's page to seal it" : `waiting for ${esc(pol.words.join(", "))}`}.`
      : pol.verdict.met ? `It meets <strong>${into}</strong>'s merge policy.` : `<strong>${into}</strong>'s merge policy asks for more before it takes this.`;
    return `<div ${slot} class="policy-pull small"><div class="row"><span>${icon("branch")}${state}${pol.rewrite ? " It doesn't build on the accepted tip, so the strictest rule applies." : ""} <a href="#/ci/policy">Merge policy</a></span><span class="spacer"></span>${approveButton(h, pol.name, tip, pol.verdict)}</div>${policyList(pol.verdict)}</div>`;
  }

  /**
   * After a view that shows branches or a pull request: the policy is read (a get per keeper's seal
   * contract, the listed runners' results); when a guarded branch's tip changed the view is drawn
   * again, else the band and the pull request's card fill in.
   */
  function policyLater(token, h, th, d) {
    if (model.mode !== "live" || !model.policyOf || h.kind) return;
    const shown = () => JSON.stringify(h.refs.map((r) => [r.ref, r.target]));
    const before = shown();
    viewLater(token, model.policyOf(h).then(async (st) => {
      if (token !== renderToken || !st || !st.on) return;
      if (shown() !== before) { await redrawKeepingDrafts(); return; }
      const band = document.querySelector("#policy-band");
      if (band && band.dataset) band.outerHTML = policyBand(h, band.dataset.branch);
      const guarded = document.querySelector("#policy-state"); // Settings (HV-191 step 5)
      if (guarded) guarded.outerHTML = policyStateCard(h);
      if (!th || th.kind !== "pollen" || th.status !== "open" || !document.querySelector("#policy-pull")) return;
      const tip = pullTip(th, d);
      const pol = await model.policyForPull(h, th, tip).catch(() => null);
      if (token !== renderToken) return;
      const had = pullPolicies.get(pullPolicyKey(h, th, tip));
      pullPolicies.set(pullPolicyKey(h, th, tip), pol);
      if (had === undefined && pol && d && !d.ff && !pol.merged) { await redrawKeepingDrafts(); return; } // Mark merged isn't offered after all
      const el = document.querySelector("#policy-pull");
      if (el) el.outerHTML = policyPull(h, th, d, pol);
      const btns = document.querySelector("#merge-buttons");
      if (btns) btns.outerHTML = mergeButtons(h, th, d);
    }).catch((e) => console.warn("Hive: couldn't read the merge policy:", e && e.message)));
  }

  /** Where the pull request goes, and whether this page can merge it. */
  function mergeNote(th, d) {
    const into = esc(HiveModel.shortRef(th.into));
    return d.upToDate ? `${into} already points at it.`
      : d.ff ? `Merging moves ${into} to <span class="sha">${shortSha(d.tip)}</span> (a fast-forward).`
        : `${into} has moved on since: merge it with git, push, then mark it merged. <a href="#" data-action="open-checkout">How</a>`;
  }

  /**
   * HV-110: "Check out locally": `git hive pr <id>` brings any pull request's
   * commits into a clone as branch pr/<id> (a refs/for one's too, which plain
   * git can't fetch); a branch's also with plain git; and, when Merge isn't
   * offered because the target moved on, the merge by hand.
   */
  function checkoutBox(h, th, d) {
    if (th.status !== "open" || !th.from) return "";
    const id7 = th.id.slice(0, 7), branch = `pr/${id7}`;
    const into = HiveModel.shortRef(th.into);
    const line = (id, text) => `<div class="pull-co-line"><pre id="${id}">${esc(text)}</pre><button class="btn sm" data-action="copy" data-target="${id}">Copy</button></div>`;
    const owner = th.from.combs ? null : model.mode === "live" ? FreenetClient.util.base58Encode(H.fromHex(th.from.owner)) : th.from.owner;
    const fetch = owner ? `<p class="small muted">Or with plain git:</p>${line("pull-co-fetch", `git fetch hive://${owner}/${th.from.name} ${HiveModel.shortRef(th.from.ref)}:${branch}`)}` : "";
    const merge = d && !d.error && !d.ff && !d.upToDate
      ? `<p class="small muted">${esc(into)} has moved on, so Merge isn't offered: merge it with git, then choose <strong>Mark merged</strong> here.</p>${line("pull-co-merge", `git switch ${into} && git pull && git merge ${branch} && git push`)}` : "";
    const version = helperVersion();
    return `<details class="clone clone-script pull-checkout" id="pull-checkout"${merge && h.isKeeper ? " open" : ""}>
        <summary>${icon("branch")}Check out locally</summary>
        <p class="small muted">In a clone of this repository, with Hive's git helper${version ? ` ${esc(version)} or later` : ""} (<a href="#/git">install</a>, or <code>git hive update</code>):</p>
        ${line("pull-co-cmd", `git hive pr ${id7}`)}
        <p class="small muted">It fetches the pull request as branch <code>${branch}</code>, then <code>git switch ${branch}</code> to build and test it. An earlier revision: <code>--rev &lt;n&gt;</code>.</p>
        ${fetch}${merge}
      </details>`;
  }

  /**
   * The merge, in the summary card next to the merge note it acts on: Merge
   * (a fast-forward) as the card's main button, or Mark merged once the target
   * has moved on (merged with git). Comment stays the one bright button by the
   * editor. Neither takes the comment box's text (`data-via="card"`).
   */
  function mergeButtons(h, th, d) {
    const slot = (html) => `<span id="merge-buttons">${html}</span>`;
    if (model.mode !== "live" || !d || d.error) return slot("");
    if (!(th.kind === "pollen" && th.status === "open" && h.isKeeper && !h.archived)) return slot("");
    if (th.draft) return slot(""); // HV-92: its author marks it ready first
    // HV-191 step 3b: into a guarded branch, Merge puts the tip up as a candidate (it merges once the
    // policy is met), and Mark merged waits until the accepted tip has it
    const pol = pullPolicyOf(h, th, d);
    const guarded = guardedInto(h, th);
    if (guarded && !d.ff && !(pol && pol.merged)) return slot("");
    const ready = guarded && !(pol && pol.verdict && pol.verdict.met);
    return slot(d.ff
      ? `<button class="btn sm primary" data-action="merge-pollen" data-id="${th.id}" data-via="card"${ready ? ' title="Puts it up as the branch\'s candidate: it merges once the merge policy is met"' : ""}>${ready ? "Merge when ready" : "Merge"}</button>`
      : `<button class="btn sm" data-action="mark-merged" data-id="${th.id}" data-via="card" title="When you merged it with git">${icon("merge")}Mark merged</button>`);
  }

  // ---- HV-92: revisions, reviews and drafts ----

  /** May the viewer mark this pull request a draft or ready, or record a revision: its author and the maintainers. */
  const mayShape = (h, th) => model.mode === "live" && th.kind === "pollen" && th.status === "open" && !h.archived && !h.banned && !!model.me && (th.author === model.me.key || h.isKeeper);
  /** May the viewer review it: anyone who may post. */
  const mayReview = (h, th) => model.mode === "live" && th.kind === "pollen" && !h.archived && !h.banned && !!model.me;

  /**
   * A pull request's revisions as a view shows them: `revs` (B.threads), the
   * one `shown` (the newest when the view names none), and `unrecorded`, a
   * branch's tip nobody recorded as a revision yet (it moved since).
   */
  function revisionsOf(th, d) {
    const revs = th.revisions || [];
    const tip = d && !d.error ? d.tip : null;
    if (d && d.rev) return { revs, shown: d.rev, unrecorded: null };
    const shown = [...revs].reverse().find((r) => r.tip === tip) || null;
    return { revs, shown, unrecorded: tip && !shown ? tip : null };
  }
  /** The Files tab at revision `n` (null: the branch as it is now), `since` another: what changed between them. */
  const revUrl = (h, th, n, since = null) => {
    const q = [n ? `rev=${n}` : "", since ? `since=${since}` : ""].filter(Boolean).join("&");
    return hiveUrl(h, "pollen", th.id, "files") + (q ? `?${q}` : "");
  };
  /** Which revision a commit is, if it's one; the newest wins (a branch can come back to a tip). */
  const revisionAt = (th, tip) => [...(th.revisions || [])].reverse().find((r) => r.tip === tip) || null;

  /** A review's verdict: what the timeline says, and its pill's class. */
  const VERDICTS = { accept: ["accepted", "accept"], changes: ["requested changes", "changes"], comment: ["reviewed", "comment"] };
  /** Who reviewed it, by their newest verdict (comments only don't count). */
  function reviewVerdicts(th) {
    const last = new Map();
    for (const p of th.posts) if (p.review && p.review !== "comment") last.set(p.author, p);
    return [...last.values()];
  }

  /** The Conversation's card rows for drafts, revisions and reviews. */
  function pollenShape(h, th, d) {
    const { revs, shown, unrecorded } = revisionsOf(th, d);
    const rows = [];
    if (th.draft && th.status === "open") {
      rows.push(`<div class="row pull-draft"><span class="pill draft">draft</span><span class="muted">Not ready for review yet: it isn't merged as a draft.</span><span class="spacer"></span>${mayShape(h, th) ? `<button class="btn sm" data-action="ready-pollen" data-id="${th.id}">Ready for review</button>` : ""}</div>`);
    }
    if (revs.length > 1 || unrecorded) {
      const links = revs.map((r) => `<a class="rev${shown && shown.n === r.n ? " on" : ""}" href="${revUrl(h, th, r.n)}" title="${esc(`${shortSha(r.tip)}, ${relTime(r.time)}`)}">${r.n}</a>`).join("");
      const latest = shown || revs[revs.length - 1];
      const since = shown && shown.n > 1 ? `<a href="${revUrl(h, th, shown.n, shown.n - 1)}">Changes since revision ${shown.n - 1}</a>` : "";
      rows.push(`<div class="row pull-revisions"><span class="muted">Revisions</span><span class="revs">${links}</span>${since ? `<span class="muted">·</span>${since}` : ""}</div>`);
      if (unrecorded) {
        rows.push(`<div class="row pull-moved"><span class="muted">The branch moved to <span class="sha">${shortSha(unrecorded)}</span> since revision ${latest ? latest.n : 1}.${latest ? ` <a href="${revUrl(h, th, null, latest.n)}">See what changed</a>` : ""}</span><span class="spacer"></span>${mayShape(h, th) ? `<button class="btn sm" data-action="record-revision" data-id="${th.id}" data-tip="${unrecorded}">Record revision ${revs.length + 1}</button>` : ""}</div>`);
      }
    }
    const verdicts = reviewVerdicts(th);
    if (verdicts.length) rows.push(`<div class="row pull-reviews"><span class="muted">Reviews</span>${verdicts.map((p) => `<span>${personHtml(p.author)} <span class="pill verdict ${VERDICTS[p.review][1]}">${VERDICTS[p.review][0]}</span></span>`).join("")}</div>`);
    return rows.join("");
  }

  /** The Conversation tab's card for what a pull request brings: its branches, the merge, the counts, links to the other tabs. */
  function pollenSummary(h, th, d) {
    if (!d || d.error) return `<div class="card card-pad small pull-summary">${pollenHead(th)}<div class="muted">${esc(d ? d.error : "Not read yet.")}</div>${d ? pollenShape(h, th, null) : ""}${ciPullRow(h, th, pullTip(th, d))}${d ? checkoutBox(h, th, d) : ""}</div>`;
    const files = d.changed.length;
    return `<div class="card pull-summary">
        <div class="card-head">${icon("branch")}${pollenHead(th)}</div>
        <div class="card-pad small stack-sm">
          ${pollenShape(h, th, d)}
          ${ciPullRow(h, th, pullTip(th, d))}
          ${th.status === "open" ? policyPull(h, th, d, pullPolicyOf(h, th, d)) : ""}
          ${th.status === "open" && d.ff && !d.upToDate ? `<div class="merge-ok">${pip("logo-pip", "merge-pip")}<div>${mergeNote(th, d)}</div></div>` : `<div>${mergeNote(th, d)}</div>`}
          ${checkoutBox(h, th, d)}
          <div class="row pull-counts"><a href="${hiveUrl(h, "pollen", th.id, "commits")}">${plural(commitTotal(d), "commit")}</a><span class="muted">·</span>
            <span>${plural(files, "file")} changed</span>${lineCounts(d)}<span class="spacer"></span>
            ${files ? `<a class="btn sm" href="${hiveUrl(h, "pollen", th.id, "files")}">${icon("file")}View changes</a>` : ""}${mergeButtons(h, th, d)}</div>
        </div>
      </div>`;
  }

  /**
   * The Commits tab: the branch's commits since it left the target, newest
   * first. A commit the target already has under another id (cherry-picked or
   * rebased, HV-61) says so; what couldn't be checked is said too, never
   * shown as "not in main".
   */
  function pollenCommits(h, th, d) {
    if (!d || d.error) return `<div class="card card-pad small">${pollenHead(th)}<div class="muted">${esc(d ? d.error : "Not read yet.")}</div></div>`;
    const into = esc(HiveModel.shortRef(th.into));
    if (!d.commits.length) return `<div class="card">${emptyState("No commits", `${into} already has everything this branch has.`)}</div>`;
    const cp = d.copies;
    const copyOf = (c) => {
      const m = cp && cp.copies.get(c.id);
      return m ? ` · <a class="copy-of" href="${hiveUrl(h, "commit", m)}" title="The same change under another id (cherry-picked or rebased)">in ${into} as ${shortSha(m)}</a>` : "";
    };
    const notes = !cp ? [] : [
      cp.unchecked.length ? `${plural(cp.unchecked.length, "commit")} ${cp.unchecked.length === 1 ? "wasn't" : "weren't"} checked for a copy in ${into}: too large to compare, or not all on the network.` : "",
      cp.intoCut ? `Checked against ${into}'s newest ${HiveModel.COPY_LIMITS.maxInto === 1 ? "commit" : `${HiveModel.COPY_LIMITS.maxInto.toLocaleString("en")} commits`} since this branch left it; older ones weren't.` : "",
      cp.missing ? `Part of the history isn't on the network: copies in it may be missed.` : "",
    ].filter(Boolean);
    return `<div class="card">
        <div class="card-head">${icon("branch")}${pollenHead(th)}<span class="spacer"></span><span class="small muted">${plural(commitTotal(d), "commit")}</span></div>
        <ul class="list">${d.commits.map((c) => `<li class="commit">${commitAvatar(h, c.author, { obj: c, extra: [th.author], also: d.src && d.src.kind !== "pushed" ? [d.src] : [] })}<div style="min-width:0"><span class="title">${esc(c.title)}</span><div class="by">${commitName(h, c.author, { strong: false, obj: c, extra: [th.author], also: d.src && d.src.kind !== "pushed" ? [d.src] : [] })} committed ${relTime(c.committer.time)}${copyOf(c)}</div></div><span class="spacer"></span>${d.src.kind === "pushed" ? `<span class="sha" title="Pushed with refs/for: in the repository once merged">${shortSha(c.id)}</span>` : `<a class="sha" href="${hiveUrl(d.src, "commit", c.id)}">${shortSha(c.id)}</a>`}</li>`).join("")}${d.more ? `<li class="small muted pull-more">and ${plural(d.more, "more commit")}</li>` : ""}${notes.map((n) => `<li class="small muted pull-more copy-note">${n}</li>`).join("")}</ul>
      </div>`;
  }

  /**
   * The Files changed tab: the revision shown (HV-92) and the merge, then the
   * diffs (HV-48 limits) with the reviews' line comments under their lines;
   * or, with ?since=, what changed between two revisions.
   */
  function pollenFiles(h, th, d) {
    if (!d || d.error) return `<div class="card card-pad small">${pollenHead(th)}<div class="muted">${esc(d ? d.error : "Not read yet.")}</div></div>`;
    const bar = revisionBar(h, th, d);
    if (d.interdiff) {
      if (d.interdiff.error) return `${bar}<div class="card card-pad small muted">${esc(d.interdiff.error)}</div>`;
      return `${bar}${d.interdiff.files.length ? filesDiff(d.interdiff.files) : `<div class="card">${emptyState("No changes", "The two revisions have the same files.")}</div>`}`;
    }
    if (!d.files || !d.files.length) return `${bar}<div class="card">${emptyState("No changes", "The branch's files are the same as where it started.")}</div>`;
    const revs = th.revisions || [];
    const note = d.rev && !(th.from.combs && d.rev.n === revs.length) ? `Revision ${d.rev.n} of ${revs.length}, <span class="sha">${shortSha(d.tip)}</span>: a merge takes the newest.` : mergeNote(th, d);
    return `${bar}${reviewBar(h, th, d)}<p class="small muted pull-merge">${pollenHead(th)} · ${note}</p>${filesDiff(d.files, { notes: lineNotes(h, th, d), comment: mayReview(h, th) })}`;
  }

  /** The Files tab's revisions (HV-92): which one is shown, the others, and the comparison. */
  function revisionBar(h, th, d) {
    const { revs, shown, unrecorded } = revisionsOf(th, d);
    if (revs.length < 2 && !unrecorded && !d.rev && !d.interdiff) return "";
    const now = unrecorded ? `<a class="rev${!d.rev ? " on" : ""}" href="${revUrl(h, th, null)}" title="The branch as it is now">now</a>` : "";
    const links = revs.map((r) => `<a class="rev${shown && shown.n === r.n ? " on" : ""}" href="${revUrl(h, th, r.n)}" title="${esc(`${shortSha(r.tip)}, ${relTime(r.time)}`)}">${r.n}</a>`).join("") + now;
    const which = shown ? `Revision <strong>${shown.n}</strong> of ${revs.length}` : `The branch now, <span class="sha">${shortSha(d.tip)}</span>: newer than revision ${revs.length}`;
    const here = shown ? shown.n : null;
    let compare = "";
    if (d.interdiff) compare = `Showing what changed since revision ${d.interdiff.since.n} <a href="${revUrl(h, th, d.rev ? d.rev.n : null)}">Show all changes</a>`;
    else if (here && here > 1) compare = `<a href="${revUrl(h, th, d.rev ? here : null, here - 1)}">Changes since revision ${here - 1}</a>`;
    else if (!here && revs.length) compare = `<a href="${revUrl(h, th, null, revs.length)}">Changes since revision ${revs.length}</a>`;
    const others = th.posts.filter((p) => p.review && p.lineComments.length && p.tip !== d.tip).reduce((n, p) => n + p.lineComments.length, 0);
    return `<div class="row small rev-bar" id="rev-bar"><span>${which}</span><span class="revs">${links}</span>${compare ? `<span class="muted">·</span><span>${compare}</span>` : ""}${others && !d.interdiff ? `<span class="spacer"></span><span class="muted">${plural(others, "line comment")} on other revisions</span>` : ""}</div>`;
  }

  // HV-92: line comments not posted yet: one review in progress, for one pull request at one tip
  let pendingReview = null;
  const reviewKey = (h, th, tip) => `${h.ownerKey || h.owner}/${h.name}/${th.id}/${tip}`;
  const pendingFor = (h, th, tip) => (pendingReview && pendingReview.key === reviewKey(h, th, tip) ? pendingReview.comments : []);

  /** The reviews' line comments on the revision shown (and the viewer's pending ones), by line. */
  function lineNotes(h, th, d) {
    const notes = new Map();
    const add = (c, html) => { const k = lineKey(c.path, c.side, c.line); if (!notes.has(k)) notes.set(k, []); notes.get(k).push(html); };
    for (const p of th.posts) {
      if (!p.review || p.tip !== d.tip) continue;
      for (const c of p.lineComments) {
        add(c, `<div class="line-note">${avatar(p.author, model.personName(p.author), "sm")}<div class="line-note-body"><div class="small"><strong>${personHtml(p.author)}</strong> <span class="muted">${relTime(p.time)}</span>${p.review !== "comment" ? ` <span class="pill verdict ${VERDICTS[p.review][1]}">${VERDICTS[p.review][0]}</span>` : ""}</div><div class="markdown">${markdown(c.text)}</div></div></div>`);
      }
    }
    pendingFor(h, th, d.tip).forEach((c, i) => add(c, `<div class="line-note pending"><span class="pill">pending</span><div class="line-note-body"><div class="markdown">${markdown(c.text)}</div></div><button type="button" class="btn sm" data-action="drop-line-comment" data-i="${i}">Remove</button></div>`));
    return notes;
  }

  /** On the Files tab, for those who may review: the review being written, and the button that posts it. */
  function reviewBar(h, th, d) {
    if (!mayReview(h, th)) return "";
    const pending = pendingFor(h, th, d.tip);
    const say = pending.length ? `${plural(pending.length, "line comment")} in your review, not posted yet.` : "Press a line's gutter to comment on it. Your comments post together, as a review.";
    return `<div class="row small review-bar" id="review-bar"><span class="muted">${say}</span><span class="spacer"></span><button class="btn sm primary" data-action="finish-review" data-id="${th.id}" data-tip="${d.tip}">${pending.length ? "Finish review" : "Review"}</button></div>`;
  }

  /**
   * What the viewer may do to a thread's status (close, reopen, mark merged):
   * the buttons under the comment box and the menu on the title's pill share it.
   */
  function threadMoves(h, th, detail) {
    const isAuthor = model.me && th.author === model.me.key;
    const mayClose = !h.banned && (isAuthor || h.isKeeper || h.canModerate);
    const noun = th.kind === "pollen" ? "pull request" : "issue";
    const mergeable = th.kind === "pollen" && th.status === "open" && h.isKeeper && !h.archived;
    const shape = th.kind === "pollen" && th.from && mayShape(h, th); // HV-92
    return [
      shape && th.draft ? { action: "ready-pollen", label: "Ready for review", icon: "check-circle" } : null,
      shape && !th.draft ? { action: "draft-pollen", label: "Convert to draft", icon: "branch" } : null,
      mayClose && th.status === "open" ? { action: "close-thread", label: `Close ${noun}`, withComment: "Close with comment", icon: th.kind === "pollen" ? "x-circle" : "check-circle" } : null,
      mayClose && th.status !== "open" ? { action: "reopen-thread", label: `Reopen ${noun}`, withComment: "Reopen with comment", icon: "reopen" } : null,
      // HV-191 step 3b: into a guarded branch, only once its accepted tip has the pull request
      mergeable && (!detail || detail.error || !detail.ff) && (guardedInto(h, th) !== true || ((pullPolicyOf(h, th, detail) || {}).merged)) ? { action: "mark-merged", label: "Mark merged", icon: "merge", title: "When you merged it with git" } : null,
    ].filter(Boolean);
  }

  /** A status button's label: "Close issue", or "Close with comment" while the comment box has text. */
  const moveLabel = (m, typed) => (typed && m.withComment ? m.withComment : m.label);

  // the pollen detail the open thread was drawn with (its Merge / Mark merged choice), for the title's menu
  let shownDetail = null;
  const lastPollenDetail = (th) => (shownDetail && shownDetail.id === th.id ? shownDetail.detail : null);

  /** Keeps the close/reopen button's label in step with the comment box (no re-render: the editor keeps its text and cursor). */
  function syncMoveLabels() {
    const box = document.querySelector("#comment-body");
    const typed = !!(box && box.value.trim());
    for (const b of document.querySelectorAll("#app [data-with-comment]")) {
      const label = typed ? b.dataset.withComment : b.dataset.label;
      const span = b.querySelector(".btn-label");
      if (span && span.textContent !== label) span.textContent = label;
    }
  }
  document.addEventListener("input", (e) => { if (e.target && e.target.id === "comment-body") syncMoveLabels(); });

  /**
   * A post holds 8 KiB of base64 text (HV-58): from 90% on, the editor's footer
   * counts the characters left, and how many are too many past it. The post
   * itself is refused before signing (HiveBuzz.encodeText).
   */
  const POST_EDITORS = ["comment-body", "thread-body", "thread-title", "dialog-input"];
  function syncRoom(ta) {
    const area = ta.id === "thread-title" ? document.querySelector("#thread-body") : ta;
    const foot = area && area.closest(".mde") && area.closest(".mde").querySelector(".mde-count");
    if (!foot) return;
    const title = area.id === "thread-body" && document.querySelector("#thread-title") ? document.querySelector("#thread-title").value : "";
    const r = HiveBuzz.room(title ? { title, body: area.value } : { body: area.value });
    const near = r.size >= 0.9 * HiveBuzz.MAX_TEXT;
    foot.hidden = !near;
    foot.classList.toggle("over", r.left < 0);
    foot.textContent = !near ? "" : r.left >= 0 ? `${r.left.toLocaleString("en")} characters left` : `${(-r.left).toLocaleString("en")} characters too many`;
  }
  document.addEventListener("input", (e) => { if (e.target && POST_EDITORS.includes(e.target.id)) syncRoom(e.target); });

  /** Settings' Tags card (HV-72): a tag's pill follows its name and color as the owner types. */
  function syncTagRow(e) {
    const li = e.target && e.target.closest && e.target.closest(".tag-edit");
    if (!li) return;
    const pill = li.querySelector(".pill.tag");
    pill.textContent = li.querySelector(".tag-name").value.trim() || "…";
    pill.style.setProperty("--tag-hue", li.querySelector(".tag-hue").value);
  }
  document.addEventListener("input", syncTagRow);
  document.addEventListener("change", syncTagRow);

  /** A thread's tags under its title, and for maintainers the button that changes them (HV-72). */
  function threadTagRow(h, th) {
    const may = model.mode === "live" && h.isKeeper && !h.archived && !h.banned && hiveTags(h).length;
    if (!th.labels.length && !may) return "";
    return `<div class="row small tag-row thread-tags" id="thread-tags">${threadTags(h, th.labels, th.kind)}${may ? `<button type="button" class="btn sm" data-action="edit-tags" data-id="${th.id}">${icon("tag")}${th.labels.length ? "Edit tags" : "Add tags"}</button>` : ""}</div>`;
  }

  /**
   * An issue, or a pull request on one of its tabs (`sub`: "" Conversation,
   * "commits", "files"). Only the Conversation has the timeline and the
   * comment box; the title, its status menu and the tabs are on all three.
   */
  function threadView(h, kind, id, detail, sub = "") {
    const th = h.thread(id);
    if (!th || tabOf(th.kind) !== tabOf(kind)) return `<div class="card">${emptyState("No such thread", "It may have been hidden by the repository's owner or a maintainer.")}</div>`;
    if (model.markThreadRead) model.markThreadRead(h, th.id); // HV-93: read, if the inbox had it
    const isPull = th.kind === "pollen" && th.from && th.into;
    if (sub && !(isPull && PULL_TABS.includes(sub))) return null;
    // HV-92: a comment that recorded a branch's revision shows as an event (a review that did, as the review)
    const recorded = new Map((th.revisions || []).filter((r) => r.id !== th.id).map((r) => [r.id, r]));
    const timeline = [...th.posts.map((p) => ({ x: p, html: () => (recorded.has(p.id) && !p.review ? revisionLine(h, th, p, recorded.get(p.id)) : postCard(h, th, p)) })), ...th.events.map((e) => ({ x: e, html: () => eventLine(h, e, th) }))]
      .sort((a, b) => HiveBuzz.order(a.x, b.x)).map((x) => x.html()).join(""); // HV-59: time, author, id
    const live = model.mode === "live";
    const moves = live ? threadMoves(h, th, detail) : [];
    const buttons = [
      ...moves.filter((m) => !["mark-merged", "ready-pollen", "draft-pollen"].includes(m.action)).map((m) => `<button class="btn" data-action="${m.action}" data-id="${th.id}" data-label="${esc(m.label)}"${m.withComment ? ` data-with-comment="${esc(m.withComment)}"` : ""}${m.title ? ` title="${esc(m.title)}"` : ""}>${icon(m.icon)}<span class="btn-label">${esc(moveLabel(m, false))}</span></button>`),
      !h.banned && !h.archived ? `<button class="btn primary" data-action="comment" data-id="${th.id}">Comment</button>` : "",
    ].join("");
    // the status pill: a menu of the same moves for those who may make them, a plain pill for everyone else
    const pill = moves.length
      ? `<button type="button" class="pill ${th.status} pill-menu" data-action="status-menu" data-id="${th.id}" aria-haspopup="menu" aria-expanded="false" aria-label="Status: ${th.status}. Change it">${th.status}<svg class="dd-chev" viewBox="0 0 10 10" aria-hidden="true"><path d="M2 3.5l3 3 3-3" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg></button>`
      : `<span class="pill ${th.status}">${th.status}</span>`;
    // HV-180: the owner or a mod retitles any thread with an entry of its author's in the list; a keeper's own thread by an edit
    const mayRetitle = live && h.canModerate && !h.banned && !h.archived && model.me
      && (th.author === model.me.key ? !th.indexOnly : !th.old && (h.opens && h.opens.get(th.id) || []).some((o) => o.author === th.author));
    const retitled = th.retitledBy ? ` · <span${th.ownTitle ? ` title="${esc(`The author's title: ${th.ownTitle}`)}"` : ""}>retitled by ${personHtml(th.retitledBy)}</span>` : "";
    const head = `<div class="thread-head"><h2 class="words" style="margin-bottom:.3rem">${esc(th.title || "(untitled)")} <span class="muted">#${shortId(th.id)}</span></h2>
        <div class="row small">${pill}${th.draft && th.status === "open" ? '<span class="pill draft">draft</span>' : ""}<span class="muted">${th.imported ? `${importedWho(th.imported)} opened this on ${esc(forgeName(th.imported))} ${relTime(importedTime(th.imported, th.time))} · imported by ${personHtml(th.author)}` : `${personHtml(th.author)} opened this ${relTime(th.time)}`} · ${plural(th.comments, "comment")}${retitled}</span>${mayRetitle ? `<button type="button" class="btn sm" data-action="edit-title" data-id="${th.id}">Edit title</button>` : ""}</div>
        ${threadTagRow(h, th)}</div>
      ${isPull ? pullTabs(h, th, detail, sub) : ""}`;
    if (sub === "commits") return `<div class="thread">${head}${pollenCommits(h, th, detail)}</div>`;
    if (sub === "files") return `<div class="thread thread-wide">${head}${pollenFiles(h, th, detail)}</div>`;
    return `<div class="thread">
      ${head}
      ${claimsNote(h, th)}
      ${backlinksCard(h, th)}
      ${isPull ? pollenSummary(h, th, detail) : th.kind === "pollen" && th.imported && th.imported.pull ? importedPullCard(h, th) : th.fromLabel ? `<div class="card card-pad small pull-summary stack-sm"><div>from <span class="mono">${esc(th.fromLabel)}</span></div>${ciPullRow(h, th, pullTip(th, null))}</div>` : ""}
      ${th.decision ? decisionCard(h, th) : ""}
      <div class="stack">${th.indexOnly ? `<div class="card card-pad small muted" id="thread-missing">${th.missing ? "This thread isn't on the network right now: the repository's list has its title and status, but nobody who keeps its posts answered. Try again later." : "This thread's posts didn't arrive in time. Try again in a moment."}</div>` : postCard(h, th, th, true)}${timeline}</div>
      ${live ? `<div class="comment-form">
        ${h.archived || h.banned ? "" : pip("pip-write", "perch")}
        ${h.archived ? '<p class="small muted" style="margin:0">This repository is archived: its threads are read-only.</p>' : h.banned ? '<p class="small muted" style="margin:0">The repository\'s owner has banned your key from its issues and pull requests.</p>' : HiveMarkdown.editor("comment-body", { rows: 5, placeholder: "Leave a comment", label: "Comment", compact: true, submit: '[data-action="comment"]' })}
        <div class="row thread-actions"><span class="small muted" id="thread-status"></span><span class="spacer"></span><div class="thread-buttons">${buttons}</div></div>
      </div>` : '<p class="small muted" style="margin-top:1rem">Open Hive on a Freenet node to comment.</p>'}
    </div>`;
  }

  /**
   * HV-192: a decision's card: its options (the opening post's: edits don't change them), the
   * recommended one, the answer that counts and who gave it. The owner and the maintainers
   * answer with a button (or in their own words), which posts the answer and closes it; a
   * later answer replaces it. Anyone else's decision is proposed until one of them takes it up.
   */
  function decisionCard(h, th) {
    const d = th.decision;
    const may = model.mode === "live" && h.isKeeper && !h.banned && !h.archived;
    const a = d.answer;
    const chosen = a ? (a.choice === "other" ? "otherwise" : d.options[a.choice]) : null;
    const answering = may && d.accepted;
    const options = d.options.map((o, i) => {
      const tags = [i === d.recommended ? '<span class="pill recommended">recommended</span>' : "", a && a.choice === i ? '<span class="pill chosen">chosen</span>' : ""].join("");
      return answering
        ? `<button type="button" class="btn decision-option${i === d.recommended ? " primary" : ""}" data-action="decide" data-id="${th.id}" data-choice="${i}"><span class="words">${esc(o)}</span>${tags}</button>`
        : `<li class="decision-option"><span class="words">${esc(o)}</span>${tags}</li>`;
    }).join("");
    const state = !d.accepted
      ? `<p class="small muted" style="margin:0">Proposed by ${personHtml(th.author)}: it's an ordinary issue until the owner or a maintainer takes it up as a decision to make.</p>`
      : a ? `<p class="small" style="margin:0">Decided${a.choice === "other" ? " otherwise" : `: <strong>${esc(chosen)}</strong>`} by ${personHtml(a.author)} ${relTime(a.time)}${a.choice === "other" && a.body ? `<span class="muted">: ${esc(a.body)}</span>` : ""}.${may ? " Answer again to change it." : ""}</p>`
      : `<p class="small muted" style="margin:0">Waiting for the owner or a maintainer to decide.</p>`;
    return `<div class="card card-pad stack-sm decision-card" id="decision">
      <div class="row small"><span class="pill decision">decision</span><span class="pill impact-${d.impact}">${d.impact} impact</span><span class="spacer"></span>${may && !d.accepted ? `<button type="button" class="btn sm" data-action="accept-decision" data-id="${th.id}">Take up as a decision</button>` : ""}</div>
      ${state}
      ${answering ? `<div class="decision-options">${options}</div>
        <div class="row decision-other"><input type="text" id="decision-other" maxlength="500" placeholder="Or decide otherwise: say what" aria-label="Decide otherwise"><button type="button" class="btn" data-action="decide-other" data-id="${th.id}">Decide otherwise</button></div>
        <p class="small muted" style="margin:0">Your answer is a comment, signed by your key: public, for good. It closes the issue and does nothing more.</p>`
      : `<ul class="decision-options plain">${options}</ul>`}
      <span class="small muted" id="decision-status"></span>
    </div>`;
  }

  /** HV-192: answers a decision (an option, or "other" in the box's words), or takes one up. */
  async function decisionMove(h, action, id, el) {
    const th = h.thread(id);
    if (!th || !th.decision) return;
    const status = $("#decision-status");
    const progress = (m) => { if (status) status.textContent = m; };
    const box = $("#decision-other");
    if (action === "decide-other" && !(box && box.value.trim())) { progress("Say what you decided first."); return; }
    if (el) el.disabled = true;
    try {
      if (action === "accept-decision") await model.acceptDecision(h, th, progress);
      else await model.answerDecision(h, th, action === "decide-other" ? "other" : Number(el.dataset.choice), action === "decide-other" ? box.value : "", progress);
      toast(action === "accept-decision" ? "Taken up: it's in Decisions now." : "Decided.");
      await redrawKeepingDrafts();
    } catch (err) {
      toast(err.message, "bad");
      if (el) el.disabled = false;
      progress("");
    }
  }

  /**
   * HV-73: opens in the repository's list that name this thread but aren't
   * by its author (anyone can sign one): they don't change its status, and a
   * maintainer can hide them.
   */
  function claimsNote(h, th) {
    if (!th.claims || !th.claims.length) return "";
    const who = [...new Set(th.claims.map((o) => o.author))].map((k) => personHtml(k)).join(", ");
    const hide = h.canModerate && model.mode === "live" ? th.claims.map((o) => `<button class="btn sm" data-action="hide-claim" data-id="${esc(o.id)}">Hide ${personHtml(o.author)}'s entry</button>`).join("") : "";
    return `<div class="card card-pad small row" id="thread-claims"><span class="muted">The repository's list also has an entry for this thread by ${who}, who didn't open it. The thread's status comes from its own record.</span><span class="spacer"></span>${hide}</div>`;
  }

  /**
   * Comment on a thread, or change its status. From the buttons under the
   * comment box, Close and Reopen take the box's text along: one update to the
   * buzz contract carries the comment and then the close (or reopen). From the
   * title's menu or the pull request's summary card (`fromMenu`: Merge, Mark
   * merged) they leave the box alone.
   */
  async function threadMove(h, action, id, el, fromMenu = false) {
    const th = h.thread(id);
    if (!th) return;
    if (action === "ready-pollen" || action === "draft-pollen") return draftMove(h, th, action === "draft-pollen", el);
    const status = $("#thread-status"), box = $("#comment-body");
    const body = box ? box.value : "";
    const type = { comment: "comment", "close-thread": "close", "reopen-thread": "reopen", "mark-merged": "merge", "merge-pollen": "merge" }[action];
    if (type === "comment" && !body.trim()) { status.textContent = "Write something first."; return; }
    const withComment = !fromMenu && (type === "close" || type === "reopen") && !!body.trim();
    const noun = th.kind === "pollen" ? "Pull request" : "Issue";
    if (el) el.disabled = true;
    status.style.color = "";
    const progress = (m) => { status.textContent = m; };
    try {
      let waiting = false;
      if (action === "merge-pollen") waiting = !!((await model.mergePollen(h, th, progress)) || {}).waiting;
      else if (withComment) await model.postAll(h, [{ type: "comment", thread: th.id, text: { body } }, { type, thread: th.id }], progress);
      else if (type === "comment" || type === "merge") await model.post(h, { type, thread: th.id, text: body.trim() && !fromMenu ? { body } : null }, progress);
      else await model.post(h, { type, thread: th.id }, progress);
      toast(waiting ? "Put up for merging: it merges once it meets the merge policy." : withComment ? (type === "close" ? "Commented and closed." : "Commented and reopened.")
        : { comment: "Commented.", close: `${noun} closed.`, reopen: `${noun} reopened.`, merge: "🌼 Merged." }[type]);
      await route();
      // from the menu the box's text wasn't posted: it stays a draft in the new view
      const again = fromMenu && body && $("#comment-body");
      if (again) { again.value = body; syncMoveLabels(); }
    } catch (err) {
      status.style.color = "var(--sting)";
      status.textContent = err.message;
      if (fromMenu) toast(err.message, "bad");
      if (el) el.disabled = false;
    }
  }

  /** HV-92: a pull request marked a draft, or ready for review. */
  async function draftMove(h, th, draft, el) {
    if (el) el.disabled = true;
    try {
      await model.setDraft(h, th, draft);
      toast(draft ? "Marked as a draft." : "Ready for review.");
      await redrawKeepingDrafts();
    } catch (err) {
      toast(err.message, "bad");
      if (el) el.disabled = false;
    }
  }

  /**
   * HV-92: posts the review in progress: its line comments, a summary and a
   * verdict. A branch's tip nobody recorded yet is recorded with it, when
   * the reviewer may (the author or a maintainer).
   */
  async function finishReview(h, th, tip) {
    const pending = pendingFor(h, th, tip);
    const keeperish = model.me && (th.author === model.me.key || h.isKeeper);
    const { label, value } = await dialog({
      title: "Finish your review",
      body: `<p class="small muted">${pending.length ? `${plural(pending.length, "line comment")}, ` : ""}posted as one comment, signed by your key: public, for good.</p>`,
      labels: ["Cancel", "Comment", "Request changes", "Accept"], textarea: "", markdown: true,
    });
    const verdict = { Comment: "comment", "Request changes": "changes", Accept: "accept" }[label];
    if (!verdict) return;
    const { revs, unrecorded } = revisionsOf(th, { tip });
    const revision = keeperish && unrecorded === tip && th.from && !th.from.combs ? revs.length + 1 : null;
    try {
      await model.review(h, th, { verdict, summary: value, comments: pending, tip, revision });
      if (pendingReview && pendingReview.key === reviewKey(h, th, tip)) pendingReview = null;
      toast(verdict === "accept" ? "Accepted." : verdict === "changes" ? "Changes requested." : "Review posted.");
      await route();
    } catch (err) { toast(err.message, "bad"); }
  }

  function pushTab(h) {
    const def = h.branch();
    const cmd = def ? `git bundle create push.bundle ${def.name} ^${def.target}` : `git bundle create push.bundle ${h.defaultBranch}`;
    return `<div class="grid-2"><div class="stack">
      ${gitPushCard(h)}
      <h2 class="section-title" style="margin:1.75rem 0 0">Or push a bundle: nothing to install</h2>
      <div class="card card-pad" style="margin-top:.6rem">
        <div class="row"><h2 style="margin:0">1. Bundle your commits</h2><span class="spacer"></span><button class="btn" data-action="copy" data-target="push-cmd">Copy</button></div>
        <p class="muted small" style="margin:.4rem 0 .6rem">${def ? `Only what the repository doesn't have yet: everything after its <code>${esc(def.name)}</code>. Name every branch or tag to push; add more like <code>feature ^${shortSha(def.target)}</code>.` : "The whole history of the branches to push."}</p>
        <div class="clone"><pre id="push-cmd">${esc(cmd)}</pre></div>
      </div>
      <div class="card card-pad">
        <h2>2. Drop the bundle</h2>
        <label class="dropzone" id="drop">
          <svg aria-hidden="true"><use href="#logo-lg"/></svg>
          <strong>Drop <code>push.bundle</code> here</strong>
          <span class="muted small">or click to pick it. It's stored as one push, signed on your node. Over ${HiveModel.MAX_COMB >> 20} MiB it goes in chunks, up to ${formatBytes(HiveModel.limits.maxPagePush)}; a bigger push goes with git.</span>
          <input type="file" id="bundle-file" multiple hidden>
        </label>
        <div id="bundle-result" style="margin-top:1rem"></div>
      </div>
    </div>
    <aside class="card card-pad small">
      <h3 class="section-title">What happens</h3>
      <ol style="padding-left:1.1rem;margin:0" class="stack">
        <li>The page (or the git helper) reads the commits and checks what they build on is already in this repository.</li>
        <li>The bundle is stored on Freenet as a new push, addressed by its hash, so nobody can change it.</li>
        <li><strong>Your node</strong> signs the push and each branch with a higher <code>seq</code>. With git, this machine's device key signs them.</li>
        <li>Peers merge the records. Same result in any order.</li>
      </ol>
      <p class="muted" style="margin-top:1rem">Anything pushed to Freenet can't be recalled. Don't push secrets.</p>
    </aside></div>`;
  }

  function wirePush(h) {
    const drop = $("#drop"), input = $("#bundle-file"), out = $("#bundle-result");
    if (!drop) return;
    const M = HiveModel, max = M.limits.maxPagePush, comb = M.limits.maxComb;
    const take = async (fileList) => {
      const files = [...(fileList || [])];
      if (!files.length) return;
      const items = [];
      for (const file of files) {
        const bytes = new Uint8Array(await file.arrayBuffer());
        try { items.push({ file, bytes, b: G.parseBundle(bytes) }); }
        catch (e) { out.innerHTML = `<div class="card card-pad error">${esc(file.name)}: ${esc(e.message)}</div>`; return; }
      }
      // several bundles (HV-12): pushed one by one, each after the ones whose tips it needs
      const has = (id) => h.store.has(id) || h.branches.some((br) => br.target === id);
      const { order, unplaced } = M.orderBundles(items.map((x) => x.b), has);
      const seq = [...order, ...unplaced].map((i) => items[i]);
      const tips = new Set(seq.flatMap((x) => x.b.refs.map((r) => r.target)));
      const big = seq.filter((x) => x.bytes.length > max);
      const noRefs = seq.filter((x) => !x.b.refs.some((r) => H.validRefName(r.name)));
      // a commit neither in the hive nor a part's tip may be inside an earlier part (checked when pushing), never the first's
      const unknown = (x) => x.b.prerequisites.filter((p) => !has(p.id) && !tips.has(p.id));
      const missing = unknown(seq[0]);
      // HV-113: over a comb's size it's stored in chunks; over what the page can check in memory, the git helper pushes it
      const blocker = big.length ? `${big.length === 1 && seq.length === 1 ? "The bundle is" : `${plural(big.length, "bundle")} ${big.length === 1 ? "is" : "are"}`} over ${formatBytes(max)}, the most the page pushes (it checks every object in memory). Push with git and Hive's git helper (above): it stores a push of any size.`
        : unplaced.length ? `${items[unplaced[0]].file.name} and the bundles it needs wait for each other: they can't be pushed in any order.`
        : missing.length ? `${seq[0].file.name} needs ${plural(missing.length, "commit")} this repository doesn't have (${shortSha(missing[0].id)}). Bundle from an older commit${seq.length > 1 ? ", or add the part before it" : ""}.`
        : noRefs.length ? `No branches or tags in ${noRefs[0].file.name}. Name one: git bundle create push.bundle main` : "";
      const head = seq.length === 1 ? `Ready to become push #${h.combs.length + 1}.` : `Ready: ${seq.length} parts, pushed in this order (pushes #${h.combs.length + 1} to #${h.combs.length + seq.length}).`;
      out.innerHTML = `<div class="card">
        ${seq.map((x, n) => `<div class="card-head"><strong>${seq.length > 1 ? `${n + 1}. ` : ""}${esc(x.file.name)}</strong><span class="muted small">v${x.b.version} · ${x.b.format} · ${plural(x.b.objects, "object")} · ${formatBytes(x.bytes.length)}${x.bytes.length > max ? ' · <span style="color:var(--sting)">too big</span>' : x.bytes.length > comb ? ` · stored in chunks` : ""}</span></div>
        <ul class="list">${x.b.refs.map((r) => `<li>${icon("branch")}<strong>${esc(HiveModel.shortRef(r.name))}</strong>${H.validRefName(r.name) ? "" : '<span class="muted small">skipped</span>'}<span class="spacer"></span><span class="sha">${shortSha(r.target)}</span></li>`).join("")}
          ${x.b.prerequisites.map((p) => `<li class="small">needs <span class="sha">${shortSha(p.id)}</span> ${has(p.id) ? '<span class="pill open">already here</span>' : tips.has(p.id) ? '<span class="pill open">in a part before</span>' : n > 0 ? '<span class="pill" title="Checked when pushing">inside a part before?</span>' : '<span class="pill closed">missing</span>'}<span class="muted">${esc(p.note)}</span></li>`).join("")}</ul>`).join("")}
        <div class="card-pad row">
          <span class="pip-slot" id="push-pip"></span><span id="push-status" style="color:${blocker ? "var(--sting)" : "var(--pollen)"}">${esc(blocker || head)}</span>
          <span class="spacer"></span><button class="btn primary" id="push-go" ${blocker ? "disabled" : ""}>Push</button>
        </div></div>`;
      $("#push-go").onclick = async () => {
        const btn = $("#push-go"), status = $("#push-status"), slot = $("#push-pip");
        btn.disabled = true;
        const progress = (msg) => { status.style.color = "var(--muted)"; status.textContent = msg; };
        slot.innerHTML = pipFly("", "Pushing"); // HV-132: Pip flies while the push goes up
        try {
          const res = seq.length === 1 ? await model.push(h, seq[0].bytes, progress) : await model.pushMany(h, seq.map((x) => x.bytes), progress);
          slot.innerHTML = "";
          toast(`Pushed ${seq.length > 1 ? `${seq.length} parts: ` : ""}${res.refs.join(", ")}`, "done");
          location.hash = hiveUrl(h);
        } catch (e) {
          slot.innerHTML = pip("pip-worried");
          status.style.color = "var(--sting)";
          status.textContent = e.message;
          btn.disabled = false;
        }
      };
    };
    input.onchange = () => take(input.files);
    drop.ondragover = (e) => { e.preventDefault(); drop.classList.add("over"); };
    drop.ondragleave = () => drop.classList.remove("over");
    drop.ondrop = (e) => { e.preventDefault(); drop.classList.remove("over"); take(e.dataTransfer.files); };
  }

  function settingsTab(h) {
    const owner = h.isOwner;
    return `<div class="stack" style="max-width:720px">
      ${owner ? "" : '<div class="card card-pad small muted">Only the owner can change these settings.</div>'}
      <div class="card card-pad">
        <div class="field"><label for="set-desc">Description</label><input type="text" id="set-desc" value="${esc(h.description)}" ${owner ? "" : "disabled"}></div>
        <div class="field"><label>Default branch</label>${h.branches.length ? branchPicker(h, h.defaultBranch, false) : `<input type="text" id="default-branch" value="${esc(h.defaultBranch)}" ${owner ? "" : "disabled"}>`}</div>
      </div>
      <div class="card">
        <div class="card-head"><strong>Maintainers</strong><span class="muted small">keys that may push and move branches</span></div>
        <ul class="list" id="keeper-list">${h.keepers.map((k) => `<li data-key="${esc(k.key)}">${personAvatar(k)}<strong>${personHtml(k.key, k.name, { long: true })}</strong>${model.personParts ? "" : `<span class="mono small muted">${esc(shortKey(k.id))}</span>`}<span class="spacer"></span>${k.isOwner ? '<span class="pill">owner</span>' : owner ? '<button class="btn" data-action="remove-keeper">Remove</button>' : ""}</li>`).join("")}</ul>
        ${owner ? '<div class="card-pad row"><input type="text" id="new-keeper" placeholder="Their key, from their Hive home page" style="flex:1" spellcheck="false"><button class="btn" data-action="add-keeper">Add</button></div>' : ""}
      </div>
      ${h.kind === "fgit" ? "" : tagsCard(h)}
      ${owner ? '<div class="row"><span class="small muted" id="settings-status">Settings are one record signed by you; the newest version wins on every peer.</span><span class="spacer"></span><button class="btn primary" data-action="save-settings">Save</button></div>' : ""}
      ${ciSettingsCard(h)}
      ${policySettingsCard(h)}
      ${policyStateCard(h)}
      ${wantedCard(h)}
      ${roomCard(h)}
      ${h.isKeeper && !h.archived ? compactCard(h) : ""}
      ${owner && h.kind !== "fgit" ? meadowCard(h) : ""}
      ${owner && h.kind !== "fgit" ? retireCard(h) : ""}
    </div>`;
  }

  /**
   * The hive's tags (HV-72): the owner names and colors them; Save signs them
   * with the other settings. Until a first save the starter set shows, with
   * the ids every page gives it. A new tag takes an id never used here.
   */
  function tagsCard(h) {
    const owner = h.isOwner;
    const tags = hiveTags(h);
    nextTagId = Math.max(5, ...tags.map((d) => d.id), ...usedTagIds(h)) + 1;
    const rows = tags.map((d) => tagRow(d, owner)).join("");
    return `<div class="card" id="tags-card">
        <div class="card-head"><strong>Tags</strong><span class="muted small">sort issues and pull requests: the author picks them when opening one, maintainers change them later</span></div>
        <ul class="list" id="tag-list">${rows || '<li class="muted small" id="no-tags">No tags.</li>'}</ul>
        ${owner ? `<div class="card-pad row"><input type="text" id="new-tag" placeholder="A new tag" maxlength="24" style="flex:1" spellcheck="false" autocomplete="off"><button class="btn" data-action="add-tag">Add</button></div>` : ""}
        ${owner && !h.labelsSet ? '<p class="small muted" style="margin:0 1.2rem 1rem">These are the starter tags. Saving the settings keeps them with your changes.</p>' : ""}
      </div>`;
  }

  /** One tag in Settings: its pill, and for the owner its name, color and Remove. */
  function tagRow(d, owner) {
    const hues = SWATCHES.some(([x]) => x === d.hue) ? SWATCHES : [...SWATCHES, [d.hue, `Hue ${d.hue}`]];
    const pill = `<span class="pill tag" style="--tag-hue:${d.hue}">${esc(d.name)}</span>`;
    if (!owner) return `<li data-id="${d.id}">${pill}</li>`;
    return `<li data-id="${d.id}" class="tag-edit">${pill}
      <input type="text" class="tag-name" value="${esc(d.name)}" maxlength="24" aria-label="Tag name" spellcheck="false" autocomplete="off">
      <select class="tag-hue" aria-label="Color">${hues.map(([x, label]) => `<option value="${x}"${x === d.hue ? " selected" : ""}>${esc(label)}</option>`).join("")}</select>
      <span class="spacer"></span><button class="btn" data-action="remove-tag">Remove</button></li>`;
  }

  let nextTagId = 6;
  /** Tag ids the hive's posts name (a removed tag's included), so a new tag never takes one. */
  function usedTagIds(h) {
    const ids = [];
    for (const r of h.buzzRecords || []) if (r.kind === "post" && r.text) for (const id of HiveBuzz.decodeText(r.text).labels || []) ids.push(id);
    // HV-73: and the index's opens and heads (threads past the buzz)
    for (const p of h.indexParts || []) for (const r of p.records) if (r.tags) ids.push(...r.tags);
    return ids;
  }

  /** The Tags card's rows as the owner left them; null when the card isn't there (Save keeps the hive's tags). */
  function tagsFromForm() {
    const list = document.querySelector("#tag-list");
    if (!list || !list.querySelectorAll) return null;
    return [...list.querySelectorAll("li[data-id]")].map((li) => ({ id: Number(li.dataset.id), name: li.querySelector(".tag-name").value.trim(), hue: Number(li.querySelector(".tag-hue").value) }));
  }

  /** The owner: list this hive in the public meadow, update the listing, or take it out (HV-16, HV-63; HV-77: in its shard). */
  function meadowCard(h) {
    const l = h.listing;
    const state = l === undefined ? "Checking the meadow…" // HV-67: it fills in after the view shows
      : !l ? "The meadow can't be read right now."
      : l.banned ? "Not listed: the public meadow's moderators banned your key, so your repositories don't show there."
      : l.hidden ? "Not listed: the public meadow's moderators hid this repository."
      : l.evicted ? (l.full ? "Not kept: that part of the meadow is full. Try listing it again later." : "Not kept: the meadow dropped your listing. List it again: there's room now.")
      : !l.listed ? "Not listed: people find this repository only by its link."
      : l.older ? "Listed in an older part of the meadow, which moved on: list it again to move it."
      : l.current ? "Listed: anyone can find it in Explore."
      : "Listed, with an older description or name: update it to show the current one.";
    const buttons = !l || l.banned || l.hidden ? "" : l.evicted ? `<button class="btn primary" data-action="meadow-list"${l.full ? " disabled" : ""}>List it again</button>`
      : !l.listed ? '<button class="btn primary" data-action="meadow-list">List it</button>'
      : `${l.current ? "" : `<button class="btn primary" data-action="meadow-list">${l.older ? "Move the listing" : "Update the listing"}</button>`}<button class="btn" data-action="meadow-unlist">Take it out</button>`;
    return `<div class="card" id="meadow-card">
      <div class="card-head"><strong>The meadow</strong><span class="muted small">the public directory where repositories can be found, kept clean by its moderators</span></div>
      <div class="card-pad stack">
        <div class="row"><span class="small">${state}</span><span class="spacer"></span>${buttons}</div>
        <p class="small muted" style="margin:0">The listing shows the name, description, topics and your name, signed by your key. Your node asks before listing. To keep spam out, each change takes a few seconds of work in this page (a proof of work).</p>
        <span class="small muted" id="meadow-status"></span>
      </div>
    </div>`;
  }

  /**
   * The owner: rename (a copy under a new name, the old one saying it moved),
   * point at another hive, archive (HV-20). Nothing on Freenet is deleted, so
   * these are notes in the settings that every page shows.
   */
  function retireCard(h) {
    const moved = h.movedTo ? `${model.mode === "live" ? model.b58(h.movedTo.owner) : h.movedTo.owner}/${h.movedTo.name}` : "";
    return `<div class="card">
      <div class="card-head"><strong>Rename, move or archive</strong><span class="muted small">nothing on Freenet can be deleted: these are notes everyone sees</span></div>
      <div class="card-pad stack">
        <div>
          <div class="field" style="margin-bottom:.4rem"><label for="rename-name">Copy to a new name</label>
            <div class="row" style="flex-wrap:nowrap"><input type="text" id="rename-name" placeholder="new-name" spellcheck="false" autocomplete="off" style="flex:1"><button class="btn" data-action="rename-hive">Copy</button></div></div>
          <p class="small muted" style="margin:0">A new repository of yours with the same pushes, branches, tags and maintainers (nothing is uploaded again). Then this one can say it moved there. Issues and pull requests stay here.</p>
        </div>
        <div>
          <div class="field" style="margin-bottom:.4rem"><label for="moved-to">Moved to</label>
            <div class="row" style="flex-wrap:nowrap"><input type="text" id="moved-to" value="${esc(moved)}" placeholder="owner/name" spellcheck="false" autocomplete="off" style="flex:1"><button class="btn" data-action="set-moved">${h.movedTo ? "Change" : "Set"}</button>${h.movedTo ? '<button class="btn" data-action="clear-moved">Clear</button>' : ""}</div></div>
          <p class="small muted" style="margin:0">Every page of this repository then links to that one.</p>
        </div>
        <div class="row"><span class="small muted">${h.archived ? "Archived: read-only, no pushes, issues or pull requests." : "Archiving makes it read-only: no pushes, issues or pull requests."}</span><span class="spacer"></span><button class="btn" data-action="archive-hive">${h.archived ? "Unarchive" : "Archive"}</button></div>
        <span class="small muted" id="retire-status"></span>
      </div>
    </div>`;
  }

  /** HV-86: keepers of a repository with many pushes are pointed at "Compact pushes" (not on Settings, which shows it). */
  function compactNotice(h, tab) {
    const n = h.combs ? h.combs.length : 0;
    // HV-116: a push stored in chunks (known once its list is read): only the command compacts here
    const big = !!h.combs && h.combs.some((c) => c.chunked);
    if (!h.isKeeper || h.archived || h.kind === "fgit" || tab === "settings" || n < (big ? COMPACT_HINT_BIG_AT : COMPACT_HINT_AT)) return "";
    const what = n >= COMPACT_URGENT_AT
      ? `<strong>This repository has ${n} of the ${MAX_PUSHES} pushes it can list.</strong> Compact them soon, or new pushes stop fitting.`
      : `<strong>This repository has ${pushes(n)}.</strong> Compacting them into one makes it faster to clone and open.`;
    // HV-136: the page compacts around a push stored in chunks too (Settings says when it can't)
    if (big) return `<div class="card card-pad small row" id="compact-notice" style="margin-bottom:1rem"><span>${what} ${compactCommand("compact-notice-command")}</span><span class="spacer"></span><a class="btn" href="${hiveUrl(h, "settings")}">Compact pushes</a></div>`;
    return `<div class="card card-pad small row" id="compact-notice" style="margin-bottom:1rem"><span>${what}</span><span class="spacer"></span><a class="btn" href="${hiveUrl(h, "settings")}">Compact pushes</a></div>`;
  }

  /** HV-185: keepers of a repository near its branches and tags limit (not on Settings, which shows the count). */
  function refsNotice(h, tab) {
    if (!h.isKeeper || h.archived || h.kind === "fgit" || tab === "settings" || !h.records) return "";
    const room = H.refRoom(h.records);
    const say = (what) => `<div class="card card-pad small" id="refs-notice" style="margin-bottom:1rem"><strong>${what}</strong> A deleted one still counts, so past that, new ones don't fit.</div>`;
    if (room.entries >= REFS_URGENT_AT) return say(`This repository has ${room.entries} of the ${H.MAX_REF_ENTRIES} branches and tags it can hold.`);
    if (room.bytes >= REF_BYTES_URGENT_AT) return say(`This repository's branches and tags take ${Math.ceil(room.bytes / 1024)} of the ${H.MAX_REF_BYTES / 1024} KiB it holds for them.`);
    if (room.records >= REF_RECORDS_URGENT_AT) return `<div class="card card-pad small" id="refs-notice" style="margin-bottom:1rem"><strong>This repository's branches and tags are in ${room.records} of the ${H.MAX_REFS} signed records it can hold.</strong> Each maintainer folds theirs into one with <code>git hive compact</code>; a push near the limit folds the pusher's own.</div>`;
    return "";
  }

  /** HV-185: what a repository holds of its limits (Settings). */
  function roomCard(h) {
    if (h.kind === "fgit" || !h.records) return "";
    const room = H.refRoom(h.records), combs = h.records.filter((r) => r.kind === "comb").length;
    return `<div class="card card-pad small" id="hive-room"><strong>Room</strong>: ${room.entries} of the ${H.MAX_REF_ENTRIES} branches and tags a repository can hold (${Math.ceil(room.bytes / 1024)} of ${H.MAX_REF_BYTES / 1024} KiB, in ${room.records} of ${H.MAX_REFS} signed records), and ${combs} of the ${MAX_PUSHES} pushes. A deleted branch or tag still counts. Compacting makes room for pushes.</div>`;
  }

  /** HV-135: the command, ready to copy, where only it can compact; and how it finds the repository from a GitHub clone (HV-134). */
  const compactHere = () => `<div id="compact-command" style="margin-bottom:.6rem">
          <p class="small" style="margin:0 0 .3rem">In a full clone of this repository:</p>
          <div class="guide-cmd clone"><pre id="compact-cmd">git hive compact</pre><button class="btn" data-action="copy" data-target="compact-cmd">Copy</button></div>
          <p class="small muted" style="margin:.3rem 0 0">A clone whose origin is somewhere else (GitHub, say) uses its one Hive remote; with more than one, name it: <code>git hive compact &lt;remote&gt;</code>. <code>--dry-run</code> first shows what it would do. Hive's git helper ${COMPACT_HELPER} or later: <a href="#/git">how</a>.</p>
        </div>`;

  /** Keepers: many pushes into one (HV-07). A hive holds at most 512, and each is one fetch. */
  function compactCard(h) {
    const plan = model.compactionPlan ? model.compactionPlan(h) : { error: "The demo can't compact." };
    if (plan.inPlace) return compactInPlaceCard(plan);
    // HV-113: pushes stored in chunks are left out, and the ones a compaction couldn't take without covering one
    const out = (plan.chunked || 0) + (plan.held || 0);
    // HV-135: chunked pushes hold every other back: say so plainly, then the command that can, ready to copy
    const byChunks = plan.reason === "chunked";
    const what = plan.error ? esc(plan.error).replace(/git hive compact/g, "<code>git hive compact</code>")
      : `${pushes(plan.take.length)}${plan.take.length < plan.total ? ` of ${plan.total} (${plan.take.length < plan.total - out ? "the oldest: all of them would be over 20 MiB" : "the rest are left out, below"})` : ""} → 1${plan.size === null ? " (it fetches them all first)" : `, about ${formatBytes(plan.size)}`}.`;
    const leftOut = plan.chunked && !plan.error ? `<p class="small muted" style="margin:0" id="compact-chunked">${plan.chunked === 1 ? "One push is" : `${plan.chunked} pushes are`} stored in chunks and left out: ${plan.chunked === 1 ? "it's" : "they're"} too big for one push.${plan.held ? ` ${plan.held === 1 ? "One push" : `${plan.held} pushes`} made after ${plan.chunked === 1 ? "it" : "them"} with the same key ${plan.held === 1 ? "stays" : "stay"} too: compacting ${plan.held === 1 ? "it" : "them"} would drop the chunked push from the repository.` : ""}</p>` : "";
    return `<div class="card">
        <div class="card-head"><strong>Compact pushes</strong><span class="muted small">one push holding many: faster to open, room for more</span></div>
        <div class="card-pad stack">
          <p class="small" style="margin:0">${what}</p>
          ${leftOut}
          ${byChunks ? compactHere() : plan.chunked || (plan.error && /20 MiB/.test(plan.error)) ? `<p class="small muted" style="margin:0">${compactCommand("compact-command")}</p>` : ""}
          <p class="small muted" style="margin:0">The new push is checked object by object before your node signs it. Pushes made meanwhile are kept.</p>
          <div class="row"><span class="small muted" id="compact-status"></span><span class="spacer"></span><button class="btn" data-action="compact" ${plan.error ? "disabled" : ""}>Compact</button></div>
        </div>
      </div>`;
  }

  /**
   * HV-136: the Compact card when a push stored in chunks stays in place: which
   * one (by its id's start, as the keeper's question and `git hive compact`
   * name it), what the rest become, and what's read whole first (4B).
   */
  function compactInPlaceCard(plan) {
    const big = `push ${esc(plan.keep.id.slice(0, 12))}…`;
    const beside = plan.replaced === 1 ? "the push beside it" : `the ${plan.replaced} pushes beside it`;
    const what = plan.only.length
      ? `${big} (${formatBytes(plan.keep.bytes)}, stored in chunks) stays in place; ${beside} ${plan.replaced === 1 ? "becomes" : "become"} one, about ${formatBytes(plan.size)}. ${pushes(plan.total)} → ${plan.after}.`
      : `${big} (${formatBytes(plan.keep.bytes)}, stored in chunks) stays in place and takes over ${beside}: ${plan.replaced === 1 ? "it adds" : "they add"} nothing it doesn't hold. ${pushes(plan.total)} → ${plan.after}.`;
    const read = plan.whole.reduce((n, w) => n + w.bytes, 0);
    const whole = !plan.whole.length ? ""
      : `<p class="small" style="margin:0" id="compact-whole">${plan.whole.length === 1 ? `Push ${esc(plan.whole[0].id.slice(0, 12))}… is stored in chunks too: it's` : `${plan.whole.length} more pushes are stored in chunks: they're`} read whole first, ${formatBytes(read)} from the network.</p>`;
    return `<div class="card">
        <div class="card-head"><strong>Compact pushes</strong><span class="muted small">one push holding many: faster to open, room for more</span></div>
        <div class="card-pad stack">
          <p class="small" style="margin:0" id="compact-in-place">${what}</p>
          ${whole}
          <p class="small muted" style="margin:0">The big push's chunks aren't stored again. The new push is checked object by object before your node signs it. Pushes made meanwhile are kept.</p>
          <div class="row"><span class="small muted" id="compact-status"></span><span class="spacer"></span><button class="btn" data-action="compact">Compact</button></div>
        </div>
      </div>`;
  }

  let currentHive = null;
  let shownHead = null; // the hive header on screen: { h, tab, token } (HV-67)

  /**
   * HV-67: a hive's buzz, honey or names came after its view showed: the
   * header's counts, honey and names change where they stand, and nothing
   * else, so a form being filled in stays as it is.
   */
  function hiveFill(hive) {
    const shown = shownHead;
    if (!shown || shown.h !== hive || shown.token !== renderToken) return;
    const parts = hiveHeadParts(hive, shown.tab, hiveTabList(hive));
    for (const [sel, html] of [["#hive-head", parts.top], ["#hive-problems", parts.problems], ["#hive-tabs", parts.nav]]) {
      const el = document.querySelector(sel);
      if (el) el.outerHTML = html;
    }
  }
  // the file view's line selection (HV-57): { h, ref, path, sel, anchor, plain }, or null off a file
  let lineState = null;

  /** A hive or a freenet-git repository: `load(progress)` fetches it, `missing` says it isn't there. */
  /**
   * HV-108: the view drawn again because something it showed changed on the
   * node (a followed contract's change, or one read again after it was
   * shown): text typed meanwhile into its boxes (a comment, a new thread's
   * title and body) stays.
   */
  async function redrawKeepingDrafts() {
    const ids = ["comment-body", "thread-title", "thread-body"];
    const typed = new Map(ids.map((id) => [id, $(`#${id}`)]).filter(([, el]) => el && el.value).map(([id, el]) => [id, el.value]));
    await route();
    for (const [id, value] of typed) {
      const el = $(`#${id}`);
      if (el && !el.value) el.value = value;
    }
    if (typed.has("comment-body")) syncMoveLabels();
  }

  async function hiveView(token, load, missing, tab, rest) {
    loadingSoon(token, "Fetching the repository…");
    let h;
    const builds = model.hiveBuilds; // HV-108: a copy built for this view now isn't read again
    try {
      h = await load((m) => token === renderToken && setProgress(m));
    } catch (e) {
      if (token === renderToken) notFound(e.message);
      return;
    }
    if (token !== renderToken) return;
    if (!h) return notFound(missing);
    if (h.kind === "fgit" && !["code", "tree", "blob", "commits", "commit", "tags", "history", "blame", "find", "search"].includes(tab)) return notFound();
    // HV-108: shown again from the page's copy, what the page doesn't follow is read again: a
    // short wait for it, else the copy now and the view again once it says something changed
    if (model.reread && model.hiveBuilds === builds) {
      const changed = model.reread(h, (tab === "pollen" || tab === "buzz") && rest[0] && rest[0] !== "new" ? rest[0] : null);
      const said = await Promise.race([changed, new Promise((r) => setTimeout(() => r(null), REREAD_WAIT_MS))]);
      if (token !== renderToken) return;
      if (said === true) {
        try { h = (await load((m) => token === renderToken && setProgress(m))) || h; } catch { /* the copy, then */ }
        if (token !== renderToken) return;
      } else if (said === null) changed.then((yes) => { if (yes && token === renderToken) redrawKeepingDrafts(); }).catch(() => {});
    }
    currentHive = h;
    let r0 = rest[0]; const path = rest.slice(1).join("/");
    // issues and pull requests are the view itself: their buzz first, however long it takes (HV-67)
    // HV-164: a list (no thread named) shows once the buzz and the index's part 0 are in; later parts draw it again
    if ((tab === "pollen" || tab === "buzz") && h.filled) {
      await (!rest[0] && h.listReady ? h.listReady : h.filled);
      if (token !== renderToken) return;
      if (!rest[0] && h.indexMore && h.indexStep) h.indexStep.then(() => { if (token === renderToken) redrawKeepingDrafts(); });
    }
    // HV-99: a thread named by its id start, or under the other tab: its own address
    if ((tab === "pollen" || tab === "buzz") && rest[0] && rest[0] !== "new") {
      const th = resolveThreadRoute(h, tab, rest[0]);
      if (th) {
        tab = tabOf(th.kind);
        rest[0] = r0 = th.id;
        const { query } = L.splitHash(location.hash);
        const hash = hiveUrl(h, tab, ...rest) + (query ? "?" + query : "");
        try { history.replaceState(null, "", hash); lastHash = hash; } catch { /* a sandbox may refuse: the thread shows anyway */ }
        if (typeof FreenetClient !== "undefined" && FreenetClient.shareHash) FreenetClient.shareHash();
      }
    }
    // HV-73: a thread past the buzz is its own contract (one per part): read it before the view
    if ((tab === "pollen" || tab === "buzz") && r0 && r0 !== "new" && model.loadThread) {
      await model.loadThread(h, r0).catch((e) => h.problems.push(`this thread: ${e.message}`));
      if (token !== renderToken) return;
    }
    // a pollen thread shows the branch it brings, from its own hive (HV-08)
    let detail = null;
    const thread = (tab === "pollen" || tab === "buzz") && r0 && r0 !== "new" ? h.thread(r0) : null;
    if (thread && thread.kind === "pollen" && thread.from && model.pollenDetail) {
      try {
        // the line diffs only for the Files changed tab: the rest needs the commits and the changed paths
        const prog = (m) => token === renderToken && setProgress(m);
        const opts = { files: tab === "pollen" && rest[1] === "files", copies: tab === "pollen" && rest[1] === "commits" };
        // HV-92: ?rev=<n> on Files and Commits shows that revision; ?since=<n> on Files, what changed since another
        const revs = thread.revisions || [];
        const rev = tab === "pollen" && rest[1] && routeQuery.rev ? revs.find((r) => r.n === routeQuery.rev) || null : null;
        detail = rev ? await model.pollenAt(h, thread, rev, prog, opts) : await model.pollenDetail(h, thread, prog, opts);
        if (detail && !detail.error && rev) detail.rev = rev;
        const since = detail && !detail.error && opts.files && routeQuery.since ? revs.find((r) => r.n === routeQuery.since) || null : null;
        if (since && since.tip !== detail.tip) {
          const now = rev || { tip: detail.tip, from: thread.from.combs ? thread.from : null };
          detail.interdiff = { since, ...(await model.interdiff(h, thread, since, now, prog)) };
        }
      } catch (e) { detail = { error: e.message }; }
      if (token !== renderToken) return;
    }
    shownDetail = thread ? { id: thread.id, detail } : null;
    // a branch other than the default one: its snapshot (code, recent commits) before any push (HV-28)
    if (["tree", "blob", "commits", "history", "blame", "find", "search"].includes(tab) && r0 && model.loadBranchSnapshot) {
      try { await model.loadBranchSnapshot(h, r0, (m) => token === renderToken && setProgress(m)); } catch { /* the pushes will do */ }
      if (token !== renderToken) return;
    }
    // HV-95: a file's history or blame, walked back (old pushes fetched as it goes) before the view
    let walked = null;
    if ((tab === "history" || tab === "blame") && r0 && h.walkPath) {
      const ref = h.resolveRef(r0);
      if (ref) {
        const prog = (m) => token === renderToken && setProgress(m);
        try {
          // the ref's commit first: a tag peels to it, a branch's tip may be in a push not read yet
          const commit = await h.need(() => commitOf(h, ref), prog);
          if (token !== renderToken) return;
          walked = await h.walkPath(tab, commit, path, { from: tab === "history" ? routeQuery.from : null, progress: prog, cancelled: () => token !== renderToken });
        } catch (e) { h.problems && h.problems.push(`${tab}: ${e.message}`); }
        if (token !== renderToken) return;
      }
    }
    if (tab === "settings" && h.isKeeper && h.kind !== "fgit" && model.mode === "live" && model.wantedOf) {
      // HV-130 step 6b: CI wanted, filled in when the board comes (two gets and the meadow's moderation of the owner)
      viewLater(token, model.wantedOf(h).catch(() => null).then((w) => {
        h.wanted = w;
        if (token !== renderToken) return;
        const card = document.querySelector("#wanted-card");
        if (card) card.outerHTML = wantedCard(h);
      }));
    }
    if (tab === "settings" && h.isOwner && h.kind !== "fgit" && model.listingOf) {
      // the meadow (HV-16): HV-67, the view shows at once, with what the meadow said last time (or
      // "checking" the first time), and the card fills in when the meadow comes
      viewLater(token, model.listingOf(h).catch(() => null).then((l) => {
        h.listing = l;
        if (token !== renderToken) return;
        const card = document.querySelector("#meadow-card");
        if (card) card.outerHTML = meadowCard(h);
      }));
    }
    if (tab === "pollen" && r0 === "new") {
      // the user's swarms of this hive, to bring pollen from
      const mine = await model.myHives().catch(() => []);
      h.mySwarms = mine.filter((x) => x.swarmOf && x.swarmOf.owner === h.ownerKey && x.swarmOf.name === h.name);
      if (token !== renderToken) return;
    }
    // HV-125: a commit's checks are the view: read before it (a get per trusted runner), and a run's log
    let ciRun = null, ciLogText = null;
    if (tab === "checks" && model.ciChecks) {
      if (h.kind === "fgit") return notFound();
      const ci = await model.ciChecks(h).catch(() => null);
      if (token !== renderToken) return;
      // HV-190: the attestations of the commit's runs (a get each, read once)
      if (ci && model.ciAttestations) await model.ciAttestations(CI.checks.ofCommit(ci.runs, r0)).catch(() => {});
      if (token !== renderToken) return;
      if (ci && rest.length === 4) {
        const [, job, platform, who] = rest;
        ciRun = { job, platform, r: CI.checks.ofCommit(ci.runs, r0).find((r) => r.job === job && r.platform === platform && r.runner.key.startsWith(who)) || null };
        if (ciRun.r && ciRun.r.log) {
          setProgress("Fetching the log…");
          ciLogText = await model.ciLog(ciRun.r.log).catch(() => null);
          if (token !== renderToken) return;
        }
      }
    }
    const build = () => {
      switch (tab) {
        case "code": return `<div class="grid-2"><div>${codeTab(h, null, "")}</div>${hiveSidebar(h)}</div>`;
        case "tree": return `<div class="grid-2"><div>${codeTab(h, r0, path)}</div>${hiveSidebar(h)}</div>`;
        case "blob": return blobTab(h, r0, path, routeQuery);
        case "commits": return commitsTab(h, r0, rest[1] || null);
        case "history": return path || r0 ? historyTab(h, r0, path, walked, routeQuery.from) : null;
        case "blame": return path ? blameTab(h, r0, path, walked) : null;
        case "find": return rest.length > 1 ? null : findTab(h, r0, routeQuery.q);
        case "search": return rest.length > 1 ? null : searchTab(h, r0, routeQuery);
        case "commit": return commitTab(h, r0);
        case "checks": return r0 && /^[0-9a-f]{40}([0-9a-f]{24})?$/.test(r0) && (rest.length === 1 || rest.length === 4) ? checksTab(h, r0, ciRun, ciLogText) : null;
        case "tags": return tagsTab(h);
        case "pollen": case "buzz":
          if (r0 === "new" && rest.length > 1) return null;
          return !r0 ? threadList(h, (tab === "pollen" ? h.pollen : h.buzz) || [], tab) : r0 === "new" ? threadNew(h, tab) : rest.length > 2 ? null : threadView(h, tab, r0, detail, rest[1] || "");
        case "push": return h.archived ? `<div class="card">${emptyState("This repository is archived", h.isOwner ? "Unarchive it in Settings to push again." : "It takes no new pushes.")}</div>` : h.isKeeper ? pushTab(h) : `<div class="card">${emptyState("You're not a maintainer here", "Fork it to push to your own copy.")}</div>`;
        case "settings": return settingsTab(h);
        default: return null;
      }
    };
    // the view fetches the pushes it needs, newest first (HV-09)
    h.lastPending = null;
    let body;
    const activeTab = { tree: "code", blob: "code", history: "code", blame: "code", find: "code", search: "code", commit: "commits", checks: "commits" }[tab] || tab;
    try {
      body = await h.need(build, (m) => token === renderToken && setProgress(m));
    } catch (e) {
      if (token !== renderToken) return;
      // the view read something that can't be had (a push, or a chunk of one, isn't on the network):
      // the header says which, and the repository's other views still work
      if (e.unread && h.problems.length) {
        app.innerHTML = hiveHeader(h, activeTab) + `<div class="card">${emptyState("This can't be shown right now", "It needs a part of this repository that isn't on the network (above). Try again later.", "", "worried")}</div>`;
        shownHead = { h, tab: activeTab, token };
        document.title = `${h.name} · Hive`;
        return;
      }
      notFound(e.message);
      return;
    }
    if (token !== renderToken) return;
    if (body === null) return notFound();
    if (tab !== "blob") lineState = null;
    app.innerHTML = hiveHeader(h, activeTab) + body;
    shownHead = { h, tab: activeTab, token };
    // buzz, honey or names still on their way: the header fills in when they come (HV-67)
    if (h.filled && model.mode === "live") viewLater(token, h.filled.catch(() => {}));
    document.title = `${h.name} · Hive`;
    if (tab === "blob" && lineState && lineState.sel && scrollToLines) showLines();
    scrollToLines = false;
    if (tab === "push") wirePush(h);
    // HV-125: checks fill in, and are read again while the view's commit waits for its runs
    if (["code", "tree", "commits"].includes(tab)) ciLater(token, h, (h.resolveRef(r0 || null) || {}).target || null);
    // HV-130 step 9: a commit's checks too: its open runners' scores (and owners) come only from here
    else if (tab === "commit" || tab === "checks") ciLater(token, h, r0);
    else if (thread && thread.kind === "pollen" && tab === "pollen") ciLater(token, h, thread.status === "open" ? pullTip(thread, detail) : null);
    // HV-191 step 3b: guarded branches at their accepted tips, the band and a pull request's policy fill in
    if (["code", "tree", "blob", "commits", "settings"].includes(tab)) policyLater(token, h);
    else if (thread && thread.kind === "pollen" && tab === "pollen") policyLater(token, h, thread, detail);
    if (tab === "find") wireFind();
    if (tab === "search") runSearch(token);
    if ((tab === "pollen" || tab === "buzz") && r0 === "new") wireThreadForm(h, tab);
    // last changes past the first 300 commits: walked in slices once the view shows, then shown (HV-17);
    // HV-168: or the next push fetched for them, while this view is the one shown and the tab is seen
    const pending = h.lastPending;
    h.lastPending = null;
    const live = () => token === renderToken;
    const note = (m) => { const el = live() && $("#history-note"); if (el) el.textContent = m; };
    // HV-182: a chunked push's read says what it fetches in the row; a step that fails is said, not swallowed
    if (pending) (pending.auto ? whenSeen().then(() => pending.finish({ live, progress: note })) : pending.finish(pending.lazy ? { progress: note } : undefined))
      .then(() => { if (live()) route(); }, (e) => console.warn("Hive: filling in last changes failed:", e && e.message));
  }

  // ---- new hive, profile ---------------------------------------------------

  function newHive(enter = false) {
    // HV-129: a repository belongs to a key: a node with none is asked for an account first
    if (!model.me.key) {
      app.innerHTML = `<div class="card" style="max-width:640px;margin:0 auto" id="new-needs-account">${emptyState("An account first", "A repository's address comes from its owner's key, and this node has no account yet.", `<button class="btn primary" data-action="account">Set up an account</button>`)}</div>`;
      if (enter) model.needKey().then(() => { if (/^#\/new\b/.test(location.hash)) route(); }, () => {});
      return;
    }
    app.innerHTML = `<div style="max-width:640px;margin:0 auto">
      <h1>Create a new repository</h1>
      <p class="muted">A repository's address comes from your key and its name, so nobody can take the name, and it can't be renamed later.</p>
      <form class="card card-pad" id="new-form" novalidate>
        <div class="field">
          <label for="hive-name">Name</label>
          <div class="row" style="flex-wrap:nowrap">${personAvatar(model.me)}<span class="muted" style="white-space:nowrap">${personHtml(model.me.key, model.me.name, IN_PATH)} /</span><input type="text" id="hive-name" placeholder="my-hive" autocomplete="off" spellcheck="false"></div>
          <div class="hint">${esc(H.NAME_RULE)}.</div>
        </div>
        <div class="field"><label for="hive-desc">Description <span class="muted">(optional)</span></label><input type="text" id="hive-desc" placeholder="What's buzzing in here?"></div>
        <div class="field"><label for="hive-branch">Default branch</label><input type="text" id="hive-branch" value="main" spellcheck="false"></div>
        <div class="error" id="new-error" style="margin-bottom:.6rem"></div>
        <div class="row"><span class="small muted">Public, and it can't be deleted. It stays online while people open it.</span><span class="spacer"></span><button class="btn primary" type="submit" id="new-go">Create repository</button></div>
      </form>
    </div>`;
    document.title = "New repository · Hive";
    $("#new-form").onsubmit = async (e) => {
      e.preventDefault();
      const name = $("#hive-name").value.trim(), branch = $("#hive-branch").value.trim() || "main";
      if (!H.validName(name)) { $("#new-error").textContent = H.NAME_RULE; return; }
      if (!H.validRefName(`refs/heads/${branch}`)) { $("#new-error").textContent = "That isn't a valid branch name."; return; }
      $("#new-go").disabled = true;
      $("#new-error").textContent = "";
      try {
        const made = await model.createHive({ name, description: $("#hive-desc").value.trim(), defaultBranch: branch });
        toast(model.mode === "demo" ? "Demo: the repository exists in this tab only." : "🐝 Repository created. Push its first commits.");
        location.hash = hiveUrl(made, "push");
      } catch (err) {
        $("#new-error").textContent = err.message;
        $("#new-go").disabled = false;
      }
    };
  }

  // ---- HV-130: a runner's page: its card, its global score and the evidence for it ----

  /** "<owner base58>/<name>" (runner cards' and web/exchange.js's) as a link to that repository, `tail` its view. */
  function servedLink(id, tail = "") {
    const i = id.indexOf("/");
    const owner = id.slice(0, i), name = id.slice(i + 1);
    let shown = owner.slice(0, 6) + "…";
    try { if (model.mode === "live") shown = model.personName(model.keyOf(owner)); } catch { /* not a key */ }
    return `<a href="#/h/${encodeURIComponent(owner)}/${encodeURIComponent(name)}${tail}">${esc(shown)} / <strong>${esc(name)}</strong></a>`;
  }

  async function runnerView(token, id) {
    let key;
    try { key = model.mode === "live" ? model.keyOf(id) : id; } catch (e) { return notFound(e.message); }
    if (!/^[0-9a-f]{64}$/.test(key || "")) return notFound("That isn't a runner's key.");
    const shown = model.mode === "live" && model.b58 ? model.b58(key) : key;
    const fresh = !!routeQuery.fresh;
    app.innerHTML = `<div class="stack" id="runner-page"><div class="card card-pad"><h1 style="margin:0">Runner <span class="mono small muted">${esc(shortKey(shown))}</span></h1>
      <p class="small muted" id="runner-progress" style="margin:.6rem 0 0">Reading the runner's card…</p></div></div>`;
    let r = null, err = "";
    try {
      r = await model.runnerScore(key, { fresh, progress: (t) => { const el = document.querySelector("#runner-progress"); if (el && token === renderToken) el.textContent = t; } });
    } catch (e) { err = e && e.message ? e.message : String(e); }
    if (token !== renderToken) return;
    if (!r) { app.innerHTML = `<div class="card">${emptyState("Couldn't read this runner", esc(err), "", "worried")}</div>`; return; }
    const card = r.card, ev = r.evidence;
    const label = card && card.label ? card.label : "";
    const days = r.firstSeen ? Math.max(0, Math.floor((Date.now() / 1000 - r.firstSeen) / 86400)) : 0;
    const owner = r.owner
      ? `<a href="#/u/${encodeURIComponent(model.mode === "live" ? model.b58(r.owner) : r.owner)}">${model.mode === "live" ? personHtml(r.owner) : esc(r.owner.slice(0, 8))}</a>, linked both ways (its card names them, their profile lists it)`
      : card && card.owner ? `Its card names <span class="mono">${esc(shortKey(model.mode === "live" ? model.b58(card.owner) : card.owner))}</span>, whose profile doesn't list it: not linked, so it has no owner here.`
        : "Nobody: its card names no one. Runners without an owner count as one voice together, and earn no minutes.";
    const comps = ev ? ev.comparisons.map((c) => `<li class="small"><span class="pill ci-state ${c.agree ? "passed" : "disputed"}">${c.agree ? "agreed" : "disagreed"}</span>
        <span>with ${c.anchor ? "listed runner" : "runner"} <a class="mono" href="${runnerHref(c.other)}">${esc(shortKey(model.mode === "live" ? model.b58(c.other) : c.other))}</a>${c.otherScore === null || c.otherScore === undefined ? "" : ` <span class="pill ci-score${c.otherScore >= 50 ? " high" : ""}">score ${c.otherScore}</span>`}</span>
        <span class="muted">${esc(c.job)} · ${esc(c.platform)} in</span> ${servedLink(c.hive, `/checks/${encodeURIComponent(c.commit)}`)} <span class="sha">${esc(c.commit.slice(0, 7))}</span></li>`).join("") : "";
    const facts = ev ? [
      ["Runs seen", `${ev.runs} with a result`],
      ["Agreements counted", `${ev.agreements} (at most 10 per repository owner)`],
      ["Disagreements", String(ev.disagreements)],
      ["Seen for", `${days ? `${days} day${days === 1 ? "" : "s"}` : "less than a day"}, by the times of runners it agreed with (its own alone don't count)`],
      ["Platforms", card && card.platforms.length ? card.platforms.join(", ") : "none on its card"],
    ] : [];
    app.innerHTML = `<div class="grid-meadow" id="runner-page">
      <aside class="stack">
        <div class="card card-pad"><div class="muted small">Global trust score</div><div class="score-big" id="runner-score">${r.score}</div>
          <p class="small muted" style="margin:.5rem 0 0">0–100, the same on every node: from this runner's agreements with runners that public repositories list in their <code>.hive/ci</code>, two steps out. Runners that agree only with each other score about 0.</p>
          <p class="small muted" style="margin:.5rem 0 0">${ev && !ev.demo ? `Read ${ev.read.length} ${ev.read.length === 1 ? "repository" : "repositories"} with ${ev.gets} gets${ev.profiles ? `, ${plural(ev.profiles, "profile")}` : ""}${ev.shards ? `, the meadow shards of ${plural(ev.shards, "owner")}` : ""}. ` : ""}Kept a day.</p>
          ${model.mode === "live" ? `<a class="btn sm" style="margin-top:.6rem" href="${runnerHref(key)}?fresh" id="runner-rescore">Compute again</a>` : ""}</div>
        <div class="card card-pad small"><strong>${label ? esc(label) : "Runner"}</strong><div class="mono muted" style="word-break:break-all;margin:.3rem 0">${esc(shown)}</div>
          <div><span class="muted">Owner:</span> ${owner}</div>
          <button class="btn sm" style="margin-top:.6rem" data-action="copy-text" data-text="${esc(shown)}">Copy key</button></div>
        ${ev && ev.personal && ev.personal.yours ? `<div class="card card-pad small" id="runner-personal"><strong>Your note</strong><p style="margin:.3rem 0 0">${ev.personal.listedByYours ? "One of your repositories lists this runner. " : ""}${plural(ev.personal.agreements, "agreement")} with runners your repositories list (of the ones this page has open). Not part of the score: the score is the same for everyone.</p></div>` : ""}
      </aside>
      <section class="stack">
        ${!card ? `<div class="card card-pad small">This key has no runner card: <code>hive-runner profile</code> on its machine writes one. With no card there's nothing to read for a score.</div>` : ""}
        ${facts.length ? `<div class="card"><div class="card-head"><strong>What it rests on</strong></div><ul class="list runner-facts">${facts.map(([k, v]) => `<li class="small"><span class="muted">${esc(k)}</span><span class="spacer"></span><span>${esc(v)}</span></li>`).join("")}</ul></div>` : ""}
        ${ev ? `<div class="card"><div class="card-head"><strong>Listed by public repositories</strong></div>${ev.listedBy.length ? `<ul class="list">${ev.listedBy.map((x) => `<li class="small">${servedLink(x)}</li>`).join("")}</ul>` : '<div class="card-pad small muted">None of the repositories read lists it in <code>.hive/ci</code>.</div>'}</div>` : ""}
        ${ev ? `<div class="card"><div class="card-head"><strong>Agreements and disagreements</strong><span class="muted small">with runners public repositories list, and the runners it agreed with most (${ev.compared} in all${ev.compared > ev.comparisons.length ? `, the first ${ev.comparisons.length} shown` : ""})</span></div>${comps ? `<ul class="list runner-evidence">${comps}</ul>` : '<div class="card-pad small muted">No run it shares with them.</div>'}</div>` : ""}
        ${ev && ev.left.length ? `<div class="card"><div class="card-head"><strong>Left out</strong><span class="muted small">not counted in the score</span></div><ul class="list">${ev.left.map((x) => `<li class="small">${servedLink(x.hive)}<span class="spacer"></span><span class="muted">${esc(x.why)}</span></li>`).join("")}</ul></div>` : ""}
        <div class="card card-pad small" id="runner-accept"><strong>Accept this runner</strong><p style="margin:.3rem 0 .6rem">To have its results count on their own in a repository you maintain, list it in that repository's <code>.hive/ci</code>, on the default branch.</p>
          <button class="btn sm" data-action="accept-runner" data-key="${esc(key)}">Show the line to add</button></div>
      </section>
    </div>`;
  }

  async function profile(token, id) {
    const isMe = id === model.me.id;
    let key, name, bio = "", hiveBio = "", held = false;
    if (model.mode === "demo") {
      const u = model.D.users[id];
      if (!u) return notFound("No such beekeeper.");
      ({ key, name, bio } = u);
    } else {
      try { key = model.keyOf(id); } catch (e) { return notFound(e.message); }
      const p = await model.loadProfile(key);
      if (token !== renderToken) return;
      if (p && p.runner) return runnerView(token, id); // HV-130: a runner's key: its card, score and evidence
      // HV-129 step 5: an account held with Viso shows its persona too, read now
      held = !!(p && p.viso) || (isMe && !!model.account && model.account.kind === "viso");
      name = model.personName(key);
      hiveBio = p && p.bio ? p.bio : "";
      // HV-162: a profile with neither name nor bio (one holding only a Viso certificate, say) isn't "no profile"
      bio = p && p.bio ? p.bio : isMe ? "This is you. Add a name and a bio below: they're signed by your key." : !p ? "No profile: this person is their key." : p.name ? "No bio yet." : "No name or bio yet: this person is their key.";
    }
    // HV-119: the key's repositories this node knows of (yours, saved, watched, opened) at once; someone
    // else's listings in the public meadow come after, from their shard (it mustn't hold up the page)
    const known = isMe ? await model.myHives() : await model.knownHivesOf(key);
    if (token !== renderToken) return;
    const theirs = known.filter((h, i) => h.ownerKey === key && known.findIndex((x) => x.name === h.name) === i);
    const meadowToo = model.mode === "live" && !isMe;
    const head = { key, id, name, bio, hiveBio, held };
    app.innerHTML = `<div class="grid-meadow">
      <aside class="stack">
        <div id="profile-head" class="stack" data-key="${esc(key)}">${profileHead(head)}</div>
        <button class="btn" data-action="copy-text" data-text="${esc(model.mode === "live" ? id : key)}">Copy key</button>
        ${model.mode === "live" && isMe && model.me.key && !(model.account && model.account.kind === "viso") && !held ? `<div id="profile-switch-viso"><p class="small muted" style="margin:0 0 .5rem">If this node's data is lost, so is your key. Hold the account with Viso and your Viso seed brings it back on any node.</p>${switchVisoButton()}</div>` : ""}
        ${model.mode === "live" ? '<p class="small muted">Names are claims: anyone can call themselves anything. The key is who someone is, so Hive shows a name only next to its key.</p>' : ""}
        ${model.mode === "live" && isMe && model.me.key ? '<p class="small muted" id="profile-runners">Your CI runners and paired devices are on Home: <a href="#/?tab=runners">Runners</a>, <a href="#/?tab=devices">Devices</a>.</p>' : ""}
      </aside>
      <section class="stack">
        ${model.mode === "live" && isMe ? profileForm(model.profileOf(key)) + emailsCard() : ""}
        ${model.mode === "demo" ? honeycomb(key, (n) => `${n} contributions in the last year`) : ""}
        <h2 class="section-title" style="margin-top:1rem">${isMe ? "Your repositories" : "Repositories by this key that you know of"}</h2>
        ${meadowToo ? '<p class="small muted" style="margin:0">The ones listed in the public meadow, and the ones you\'ve opened or saved. A repository never listed or opened can\'t be found from a key: its address comes from its name.</p>' : ""}
        <div id="profile-hives">${profileHives(theirs, isMe, meadowToo ? "reading" : "")}</div>
      </section>
    </div>`;
    document.title = `${model.mode === "live" ? model.personName(key, { markYou: false }) : name} · Hive`;
    wireProfileForm();
    if (held) viewLater(token, showVisoHead("#profile-head", key, () => profileHead(head)).catch(() => {}));
    if (!meadowToo) return;
    const draw = (hives, note) => { const box = $("#profile-hives"); if (box) box.innerHTML = profileHives(hives, isMe, note); };
    viewLater(token, model.meadowHivesOf(key).then((listed) => {
      if (token !== renderToken) return;
      // one card each; a known one the network didn't answer for shows its listing's description
      const unread = (h) => /^\(.*\)$/.test(h.description || "");
      const mine = theirs.map((h) => { const l = listed.find((x) => x.name === h.name); return l && unread(h) ? { ...h, description: l.description } : h; });
      draw([...mine, ...listed.filter((x) => !theirs.some((h) => h.name === x.name))], "");
    }, (e) => { if (token === renderToken) draw(theirs, `The public meadow couldn't be read (${e.message}): only the repositories you've opened or saved show.`); }).catch(() => {}));
  }

  /**
   * HV-119: a profile's repository cards, or why there are none. `note`:
   * "reading" while someone else's meadow shard is read, else a line to show
   * under them (the shard couldn't be read).
   */
  function profileHives(hives, isMe, note) {
    const reading = note === "reading";
    const cards = hives.length ? `<div class="hive-grid">${hives.map(hiveCard).join("")}</div>`
      : reading ? '<div class="card card-pad muted small">Looking in the public meadow…</div>'
      : `<div class="card">${emptyState("None here", isMe ? "Create one!" : model.mode === "live" ? "None listed in the public meadow, and none you've opened or saved." : "None in the demo.")}</div>`;
    const line = reading ? (hives.length ? "Looking in the public meadow for more…" : "") : note;
    return cards + (line ? `<p class="small muted" style="margin:.5rem 0 0">${esc(line)}</p>` : "");
  }

  /**
   * HV-165: the emails you commit with. Your profile lists their hashes, so
   * your commits show under your Hive name in repositories you're tied to;
   * the addresses themselves stay on this node (its keeper's prefs).
   */
  function emailsCard() {
    return `<div class="card card-pad" id="emails-card">
      <h3 class="section-title" style="margin-top:0">Emails you commit with</h3>
      <p class="small muted" style="margin:.2rem 0 0">Commits by these emails show under your name in repositories you own, maintain or push to. The page can't see your git settings: type the email <code>git config user.email</code> prints. Your profile keeps only a hash of each, so it doesn't show the address, but anyone who already knows an address can tell it's in your profile. Anyone can list any email: Hive counts it only for people tied to the repository, and says it's their claim.</p>
      <ul class="list" id="email-list"><li class="muted small">Loading…</li></ul>
      <form id="email-form" class="row" style="flex-wrap:nowrap;margin-top:.5rem">
        <input type="text" inputmode="email" id="email-address" placeholder="you@example.com" spellcheck="false" autocomplete="email" aria-label="An email you commit with"><button class="btn">Add</button>
      </form>
      <div class="error small" id="email-error" style="color:var(--sting);margin-top:.4rem"></div>
    </div>`;
  }

  /** Fills the emails card from your profile (`fresh`: read again) and sets up its form. */
  async function showEmails(fresh = false) {
    const form = $("#email-form");
    if (!form) return;
    form.onsubmit = async (e) => {
      e.preventDefault();
      const err = $("#email-error"), go = form.querySelector("button");
      err.textContent = "";
      go.disabled = true;
      try {
        await model.addEmail($("#email-address").value);
        $("#email-address").value = "";
        toast("Email added to your profile.");
        await showEmails();
        showBioRoom();
      } catch (ex) { err.textContent = ex.message; } finally { go.disabled = false; }
    };
    let emails;
    try { emails = await model.myEmails({ fresh }); } catch { emails = null; }
    const list = $("#email-list");
    if (!list) return;
    list.innerHTML = emails === null ? '<li class="muted small">Your profile didn\'t come from the network: try again in a moment.</li>'
      : emails.length === 0 ? '<li class="muted small">None listed.</li>'
      : emails.map((x) => `<li data-email="${esc(x.hash)}"><span>${x.email ? `<strong>${esc(x.email)}</strong>` : '<span class="muted">An email added on another node</span>'}<div class="mono muted small" title="Its hash in your profile">${esc(x.hash.slice(0, 12))}…</div></span><span class="spacer"></span><button class="btn" data-action="remove-email" data-hash="${esc(x.hash)}" data-label="${esc(x.email || `${x.hash.slice(0, 12)}…`)}">Remove</button></li>`).join("");
  }

  /** Your profile (HV-10): a name, a bio and an avatar hue, signed by your key. */
  function profileForm(p) {
    const P = HiveProfile;
    return `<form class="card card-pad profile-form" id="profile-form" novalidate>
      <h3 class="section-title" style="margin-top:0">Your profile</h3>
      <div class="profile-grid">
        <div class="field wide"><label for="profile-name">Name</label><input type="text" id="profile-name" maxlength="${P.MAX_NAME}" value="${esc(p ? p.name : "")}" autocomplete="off"></div>
        <div class="field wide"><label for="profile-bio">Bio</label><textarea id="profile-bio" rows="3">${esc(p ? p.bio : "")}</textarea>
          <div class="hint" id="bio-room" aria-live="polite"></div></div>
        <div class="field wide"><span class="label" id="profile-hue-label">Avatar color</span>
          <input type="hidden" id="profile-hue" value="${p && p.hue !== null ? p.hue : ""}">
          <div class="swatches" role="group" aria-labelledby="profile-hue-label">${hueSwatches(p && p.hue !== null ? p.hue : null)}</div>
          <div class="hint">The rainbow one: a color from your key. A picture below covers the color.</div></div>
        <div class="field wide"><label for="profile-avatar">Avatar picture <span class="muted">(optional)</span></label>
          <div class="row" style="flex-wrap:nowrap">
            <span id="avatar-preview">${avatar(model.me.key, model.me.name, "", p ? p.avatar : null, p ? p.hue : undefined)}</span>
            <input type="text" id="profile-avatar" placeholder="Pixie's Raw image link" value="${p && p.avatar ? esc(avatarSrc(p.avatar)) : ""}" spellcheck="false" autocomplete="off" style="flex:1;min-width:0">
            <button class="btn" type="button" data-action="upload-avatar">Upload avatar</button>
          </div>
          <div class="hint">A picture you share with Pixie, Freenet's image app. Everyone sees it through their own node. Leave empty for the colored hexagon.</div>
          <div class="error" id="avatar-error"></div></div>
      </div>
      <div class="row"><span class="small muted" id="profile-status">Public, signed by your key.</span><span class="spacer"></span><button class="btn primary" type="submit" id="profile-go">Save</button></div>
    </form>`;
  }


  /** The profile form's avatar preview follows the pasted link; a link that isn't one says why. */
  function showAvatarPreview() {
    const field = $("#profile-avatar"), err = $("#avatar-error");
    let pic = null;
    try { pic = HiveProfile.parseAvatarLink(field.value) || null; err.textContent = ""; } catch (e) { err.textContent = e.message; }
    const hue = $("#profile-hue").value;
    $("#avatar-preview").innerHTML = avatar(model.me.key, model.me.name, "", pic, hue === "" ? null : Number(hue));
  }

  /**
   * Room left for the bio (HV-76): a bio fills what the profile record holds
   * (with the name and avatar), so the count is shown, never cut.
   */
  function showBioRoom() {
    const out = $("#bio-room");
    if (!out) return;
    const { left } = HiveProfile.room({ name: $("#profile-name").value, bio: $("#profile-bio").value, hue: $("#profile-hue").value.trim(), avatar: $("#profile-avatar").value,
      viso: model.profileCert ? model.profileCert() : null, // HV-129: the certificate (and a switched account's copy) takes room too
      runners: ((model.profileOf && model.profileOf(model.me.key)) || {}).runners || [], // HV-130: and the runners you list
      emails: ((model.profileOf && model.profileOf(model.me.key)) || {}).emails || [] }); // HV-165: and the emails
    const n = (x) => x.toLocaleString("en-US");
    out.textContent = left >= 0 ? `About ${n(left)} characters left.` : `About ${n(-left)} characters too many: shorten the bio.`;
    out.style.color = left >= 0 ? "" : "var(--sting)";
  }

  function wireProfileForm() {
    const form = $("#profile-form");
    if (!form) return;
    $("#profile-avatar").oninput = () => { showAvatarPreview(); showBioRoom(); };
    $("#profile-bio").oninput = showBioRoom;
    $("#profile-name").oninput = showBioRoom;
    showBioRoom();
    showEmails(); // HV-165
    form.onsubmit = async (e) => {
      e.preventDefault();
      const status = $("#profile-status"), go = $("#profile-go");
      go.disabled = true;
      status.style.color = "";
      status.textContent = "Signing on your node…";
      try {
        await model.saveProfile({ name: $("#profile-name").value, bio: $("#profile-bio").value, hue: $("#profile-hue").value.trim(), avatar: $("#profile-avatar").value });
        toast("Profile saved.");
        showMe();
        route();
        if (model.refreshMyListings) model.refreshMyListings().catch(() => {}); // HV-77 6: your listings carry your new name
      } catch (err) {
        status.style.color = "var(--sting)";
        status.textContent = err.message;
        go.disabled = false;
      }
    };
  }

  // The page that failed because the node's connection was down: shown again
  // once the client reconnects (see onStatus below).
  let offlineHash = null;
  const connectionLost = /^(not connected|connection closed)$/;

  function notFound(msg = "Nothing here but a sleepy bee.") {
    offlineHash = connectionLost.test(msg) ? location.hash : null;
    if (offlineHash !== null) msg = "Your node's connection dropped. This page loads again once it's back.";
    // HV-154: one request the node didn't answer in time isn't a dropped connection (the status
    // still says On Freenet, and nothing would load the page again): say what it was
    else if (msg === "timed out waiting for the node") msg = "Your node didn't answer in time: what this page needs may still be on its way from the network. Try again in a moment.";
    app.innerHTML = `<div class="card">${emptyState("Lost in the meadow", esc(msg), `<a class="btn primary" href="#/">Back home</a>`)}</div>`;
  }

  // ---- router and actions ---------------------------------------------------

  // enter: play the views' entrance animations (style.css, "motion"); only on
  // navigation, not when live data or an action re-renders the same view.
  // Between tabs (or folders, files) of one repository it's the quieter
  // "switch": the header and tabs stay put, the content fades in.
  let lastHash = "";
  let routeQuery = { lines: null, plain: false, label: null }; // the address's ?… (HV-57)
  /** `label=<name>` in a query (HV-72), or null. */
  const queryLabel = (query) => {
    const m = /(?:^|&)label=([^&]*)/.exec(query || "");
    try { return m && m[1] ? decodeURIComponent(m[1]).slice(0, 64) : null; } catch { return null; }
  };
  const queryNumber = (query, name) => {
    const m = new RegExp(`(?:^|&)${name}=([1-9][0-9]{0,5})(?:&|$)`).exec(query || "");
    return m ? Number(m[1]) : null;
  };
  /** `<name>=<text>` in a query (HV-96: a search), decoded; "" when it's not there or doesn't decode. */
  const queryText = (query, name) => {
    const m = new RegExp(`(?:^|&)${name}=([^&]*)`).exec(query || "");
    try { return m ? decodeURIComponent(m[1].replace(/\+/g, "%20")).slice(0, HiveSearch.MAX_QUERY) : ""; } catch { return ""; }
  };
  let scrollToLines = false; // a navigation (not a re-render) scrolls a link's lines into view
  const repoOf = (hash) => (/^#\/[hf]\/[^/]+\/[^/]+/.exec(hash) || [""])[0];
  /**
   * HV-67: one timing line per view when the log is on (HiveModel.timing):
   * how long until it showed, and until the parts that fill in later came.
   */
  const viewTime = { token: 0, name: "", t0: 0, first: null, pending: 0 };
  const T = HiveModel.timing;
  function viewStart(token, name) { Object.assign(viewTime, { token, name, t0: T.now(), first: null, pending: 0 }); }
  function viewShown(token) {
    if (token !== viewTime.token || viewTime.first !== null) return;
    viewTime.first = T.now() - viewTime.t0;
    if (!viewTime.pending) viewDone(token);
  }
  function viewDone(token) {
    if (!T.on || token !== viewTime.token) return;
    const all = T.now() - viewTime.t0;
    console.log(`hive timing  VIEW      ${viewTime.name}: shown in ${Math.round(viewTime.first)} ms${all - viewTime.first > 1 ? `, filled in by ${Math.round(all)} ms` : ""}`);
  }
  /** A part of the view that fills in after it shows. */
  function viewLater(token, promise) {
    if (token === viewTime.token) viewTime.pending++;
    return promise.finally(() => {
      if (token !== viewTime.token) return;
      viewTime.pending--;
      if (!viewTime.pending && viewTime.first !== null) viewDone(token);
    });
  }
  /** In the console: hiveTiming() turns the log on (kept in your node, for reloads), hiveTiming(false) off. */
  globalThis.hiveTiming = async (on = true) => {
    T.on = !!on;
    if (model.setPref) await model.setPref("timing", on ? "on" : null);
    return on ? "Hive's timing log is on: reload, open the views, and copy the lines that start with \"hive timing\"." : "Hive's timing log is off.";
  };

  async function route(enter = false) {
    const token = ++renderToken;
    showKeyBanner(); // 7B: the account may have changed (switched to Viso, another key restored)
    const repo = repoOf(location.hash);
    enterClass = repo && repo === repoOf(lastHash) ? "switch" : "enter";
    lastHash = location.hash;
    app.classList.remove("enter", "switch");
    if (enter && !watching) app.classList.add(enterClass); // with an observer, on the first content (above)
    enterToken = enter ? token : 0;
    scrollToLines = enter;
    offlineHash = null;
    // a view's options come after a raw "?" (HV-57: ?L10-L20 selects lines in a file)
    const { route: path, query } = L.splitHash(location.hash);
    routeQuery = L.parseQuery(query);
    routeQuery.label = queryLabel(query); // HV-72: ?label=<tag> on Issues and Pull requests
    routeQuery.rev = queryNumber(query, "rev"); // HV-92: a pull request's revision, and another to compare it with
    routeQuery.since = queryNumber(query, "since");
    routeQuery.from = (/(?:^|&)from=([0-9a-f]{40}(?:[0-9a-f]{24})?)(?:&|$)/.exec(query) || [])[1] || null; // HV-95: an older page of a history
    routeQuery.q = queryText(query, "q"); // HV-96: go to file's and search's text, and search's options
    routeQuery.re = /(?:^|&)re(?:&|$)/.test(query);
    routeQuery.cs = /(?:^|&)case(?:&|$)/.test(query);
    routeQuery.all = /(?:^|&)all(?:&|$)/.test(query); // HV-125: a run's whole log
    routeQuery.fresh = /(?:^|&)fresh(?:&|$)/.test(query); // HV-130: a runner's score computed again
    routeQuery.state = /(?:^|&)state=closed(?:&|$)/.test(query) ? "closed" : null; // HV-164: a list's closed ones (open: the default)
    lineState = null;
    const parts = path.replace(/^#\/?/, "").split("/").filter((p) => p !== "").map(decodeURIComponent);
    const [first, ...rest] = parts;
    // the branches tab is gone (the branch picker lists them): its old links open the code
    if ((first === "h" || first === "f") && rest.length >= 3 && rest[2] === "branches") {
      rest.length = 2;
      const code = "#/" + [first, ...rest].map(encodeURIComponent).join("/");
      try { history.replaceState(null, "", code); lastHash = code; } catch { /* a sandbox may refuse: the code shows anyway */ }
      if (typeof FreenetClient !== "undefined") FreenetClient.shareHash(); // no hashchange: tell the shell's address
    }
    document.title = "Hive · open source that stays open";
    currentHive = null;
    if (/[?&]timing(?:=1)?(?:&|$)/.test(location.hash)) T.on = true;
    viewStart(token, !first ? "home" : first === "h" || first === "f" ? `repository ${rest[2] || "code"}` : first);
    try {
      if (!first) await meadow(token);
      else if (first === "new") newHive(enter);
      else if (first === "git") gitGuide();
      else if (first === "ci") ciGuide(rest[0] || "");
      else if (first === "explore") await explore(token, rest[0] || null);
      else if (first === "u") await profile(token, rest[0]);
      else if (first === "runner" && rest[0]) await runnerView(token, rest[0]); // HV-130
      // HV-119: a repository opened here is kept as opened, for its owner's profile
      else if (first === "h" && rest.length >= 2) await hiveView(token, (progress) => model.loadHive(rest[0], rest[1], { progress }).then((h) => { if (h && model.noteVisited) model.noteVisited(h); return h; }), `No repository called ${rest[1]} by that owner on the network (yet).`, rest[2] || "code", rest.slice(3));
      else if (first === "f" && rest.length >= 2 && new RegExp(`^${F.PREFIX}$`).test(rest[0])) await hiveView(token, (progress) => model.loadRepo(rest[0], F.validLabel(rest[1]) ? rest[1] : "", { progress }), `No freenet-git repository at freenet:${rest[0]} on the network (yet).`, rest[2] || "code", rest.slice(3));
      else notFound();
    } catch (e) {
      if (token === renderToken) notFound(e.message);
    }
    if (token === renderToken) dropImageUrls(token);
    viewShown(token);
  }


  // ---- line links (HV-57) -----------------------------------------------------

  /** A pasted Hive link, whole (any node, any port) or just its #/h/… part: the view's hash, or null. */
  function hiveLink(text) {
    const link = L.routeOf(text);
    if (!link || !/[\/#]/.test(text)) return null;
    const [, kind, a, b] = /^#\/([hf])\/([^/?]+)\/([^/?]+)/.exec(link);
    let owner, name;
    try { owner = decodeURIComponent(a); name = decodeURIComponent(b); } catch { return null; }
    if (kind === "f") return new RegExp(`^${F.PREFIX}$`).test(owner) ? link : null;
    return /^([1-9A-HJ-NP-Za-km-z]{32,50}|[0-9a-f]{64}|[a-z]{2,16})$/.test(owner) && H.validName(name) ? link : null;
  }

  /** The file view's numbered table, if it shows one. */
  const linesTable = () => document.querySelector("#app .code.lines table");

  /** The first selected line, about a third of the way down the window (instant: no motion to reduce). */
  function showLines() {
    const t = linesTable(), sel = lineState && lineState.sel;
    const row = t && sel && t.rows && t.rows[sel.a - 1];
    if (!row || !row.getBoundingClientRect) return;
    const top = row.getBoundingClientRect().top + window.scrollY - window.innerHeight / 3;
    window.scrollTo({ top: Math.max(0, top), behavior: "auto" });
  }

  /** Says a selection to screen readers. */
  function announce(text) {
    const live = $("#sr-status");
    if (!live) return;
    live.textContent = "";
    setTimeout(() => { live.textContent = text; }, 30);
  }

  /**
   * Selects lines (`sel` { a, b }, or null for none) where the view stands: the
   * rows, the chip, the pill and the address change; nothing re-renders and no
   * history entry is added, so Back leaves the file, not the last click.
   */
  function selectLines(sel, { say = true } = {}) {
    if (!lineState) return;
    closeMenu(false);
    const t = linesTable();
    if (t && sel) {
      const n = t.rows.length;
      sel = { a: Math.min(sel.a, n), b: Math.min(sel.b, n) };
    }
    const old = lineState.sel;
    lineState.sel = sel;
    routeQuery = { lines: sel, plain: lineState.plain };
    if (t) {
      if (old) for (let i = old.a; i <= old.b; i++) {
        const r = t.rows[i - 1];
        if (!r) continue;
        r.classList.remove("sel", "first", "last");
        for (const x of r.cells[0].querySelectorAll(".line-chip, .vh")) x.remove();
      }
      if (sel) for (let i = sel.a; i <= sel.b; i++) {
        const r = t.rows[i - 1];
        if (!r) continue;
        r.classList.add("sel");
        if (i === sel.a) { r.classList.add("first"); r.cells[0].insertAdjacentHTML("afterbegin", lineChip(sel)); }
        if (i === sel.b) r.classList.add("last");
        r.cells[0].insertAdjacentHTML("beforeend", '<span class="vh"> selected</span>');
      }
    }
    const pill = $("#line-pill");
    if (pill) { pill.textContent = sel ? L.label(sel) : ""; pill.hidden = !sel; }
    for (const x of document.querySelectorAll("#app .past-end")) x.remove();
    const q = L.query({ lines: sel, plain: lineState.plain });
    const hash = L.splitHash(location.hash).route + (q ? "?" + q : "");
    if (hash !== location.hash) {
      try { history.replaceState(null, "", hash); } catch { /* a sandbox may refuse: the selection shows anyway */ }
      lastHash = location.hash;
      if (typeof FreenetClient !== "undefined") FreenetClient.shareHash(); // no hashchange: tell the shell's address
    }
    if (say) announce(sel ? `${L.spoken(sel)} selected` : "Selection cleared");
  }

  // The numbers are user-select: none, but a mousedown on them still moves the
  // browser's selection anchor, and shift+mousedown extends a text selection
  // across the code. So a press on a number (not its chip) starts no native
  // selection and clears one left over; dragging over the code still selects.
  document.addEventListener("mousedown", (e) => {
    if (e.button !== 0 || !lineState || !e.target.closest) return;
    const td = e.target.closest(".code.lines td.ln");
    if (!td || e.target.closest(".line-chip")) return;
    e.preventDefault();
    const s = window.getSelection && window.getSelection();
    if (s && s.rangeCount) s.removeAllRanges();
  });

  // a click on a line number selects it; shift extends; the only selected line again clears
  document.addEventListener("click", (e) => {
    const td = e.target.closest && e.target.closest(".code.lines td.ln");
    if (!td || !lineState || e.target.closest(".line-chip")) return;
    const n = td.parentElement.rowIndex + 1, sel = lineState.sel;
    if (e.shiftKey && lineState.anchor) {
      const a = lineState.anchor;
      selectLines(a <= n ? { a, b: n } : { a: n, b: a });
      return;
    }
    lineState.anchor = n;
    selectLines(sel && sel.a === n && sel.b === n ? null : { a: n, b: n });
  });

  /** This page's own path on a node ("/v1/contract/web/<site key>/"), or null when it isn't on one. */
  function sitePath() {
    try {
      const m = /^\/v[12]\/contract\/web\/[1-9A-HJ-NP-Za-km-z]{32,44}\//.exec(location.pathname);
      return m ? m[0] : null;
    } catch { return null; }
  }

  /**
   * A whole link to a view (`hash`, "#/…"): on this node as the address bar has
   * it, or with `onDefault` (HV-103) on Freenet's default port, 7509, whatever
   * this node's port is, so it opens on most people's nodes. Only the hash when
   * the page isn't on a node (the demo, a sandbox): Hive's search box takes it.
   */
  function pageLink(hash, onDefault = false) {
    if (!/^https?:$/.test(location.protocol)) return hash;
    if (!onDefault) return `${location.protocol}//${location.host}${location.pathname}${hash}`;
    const site = sitePath();
    return site ? `http://127.0.0.1:7509${site}${hash}` : hash;
  }

  /** A link to the selected lines: pinned to the commit, or following the branch. The whole URL, node and all. */
  function lineLink(permanent) {
    const { h, ref, path, sel, plain } = lineState;
    const q = L.query({ lines: sel, plain });
    return pageLink(pathUrl(h, "blob", permanent ? commitOf(h, ref) : ref.name, path) + (q ? "?" + q : ""));
  }

  /** HV-103: Share copies a link to the repository that opens on other nodes (port 7509). */
  async function shareRepo() {
    const h = currentHive;
    if (!h) return;
    const link = pageLink(hiveUrl(h), true);
    const whole = !link.startsWith("#");
    try {
      await navigator.clipboard.writeText(link);
      toast(whole ? "Link copied. If your node isn't on port 7509, paste it into Hive's search box." : "Link copied: paste it into Hive's search box to open the repository.");
    } catch {
      await dialog({ title: "Share", body: `<p class="small muted">Copying isn't allowed here. Send this link${whole ? "; if their node isn't on port 7509, they paste it into Hive's search box" : ", to paste into Hive's search box"}:</p><pre class="share-link">${esc(link)}</pre>`, labels: ["Close"] });
    }
  }

  async function copyLineLink(permanent) {
    if (!lineState || !lineState.sel) return;
    const port = location.port;
    try {
      await navigator.clipboard.writeText(lineLink(permanent));
      toast(port && port !== "7509" ? `Link copied. It names your node's port, ${port}: on a node with another port, paste it into Hive's search box.` : "Link copied.");
    } catch { toast("Copying isn't allowed here: the address bar has the link."); }
  }

  /** "Go to line": a line or a range, typed (the keyboard's and phones' way to a range). */
  async function goToLine() {
    const t = linesTable();
    if (!lineState || !t) return;
    const { label, value } = await dialog({ title: "Go to line", body: `<p class="small muted">A line, like <code>12</code>, or a range, like <code>12-16</code>. This file has ${plural(t.rows.length, "line")}.</p>`, input: "12 or 12-16", labels: ["Cancel", "Go"] });
    if (label !== "Go") return;
    const sel = L.parseTyped(value);
    if (!sel) { toast("That isn't a line or a range: try 12 or 12-16."); return; }
    lineState.anchor = sel.a;
    selectLines(sel);
    showLines();
    const chip = t.querySelector(".line-chip");
    if (chip) chip.focus({ preventScroll: true });
  }

  // a small action menu under a button: the line chip's (HV-57) and a thread's status pill
  let menuOpen = null; // { pop, trigger }

  /** items: [{ key, html }]; onPick(key) runs after the menu closes (focus back on the trigger unless onPick moves it). */
  function openMenu(trigger, items, { label, className = "", minWidth = 230, onPick }) {
    if (menuOpen) { const same = menuOpen.trigger === trigger; closeMenu(true); if (same) return; }
    if (!items.length) return;
    const pop = document.createElement("div");
    pop.className = `dd-pop action-menu ${className}`;
    pop.innerHTML = `<div class="dd-list" role="menu" aria-label="${esc(label)}">${items.map((it) => `<button type="button" class="dd-opt" role="menuitem" tabindex="-1" data-menu-item="${esc(it.key)}">${it.html}</button>`).join("")}</div>`;
    document.body.append(pop);
    const r = trigger.getBoundingClientRect();
    const spot = HiveSelect.place({ left: r.left, right: r.right, top: r.top, bottom: r.bottom, width: r.width }, window.innerWidth, window.innerHeight, pop.offsetHeight, minWidth);
    Object.assign(pop.style, { left: spot.left + "px", width: spot.width + "px", maxHeight: spot.maxH + "px" }, spot.up ? { bottom: spot.bottom + "px" } : { top: spot.top + "px" });
    if (spot.up) pop.classList.add("up");
    trigger.setAttribute("aria-expanded", "true");
    menuOpen = { pop, trigger };
    const rows = [...pop.querySelectorAll("[role=menuitem]")];
    rows[0].focus();
    pop.addEventListener("click", (e) => {
      const b = e.target.closest("[data-menu-item]");
      if (b) onPick(b.dataset.menuItem);
    });
    pop.addEventListener("keydown", (e) => {
      const i = rows.indexOf(document.activeElement);
      const to = { ArrowDown: (i + 1) % rows.length, ArrowUp: (i - 1 + rows.length) % rows.length, Home: 0, End: rows.length - 1 }[e.key];
      if (to !== undefined) { e.preventDefault(); rows[to].focus(); }
      else if (e.key === "Escape") { e.preventDefault(); closeMenu(true); }
      else if (e.key === "Tab") closeMenu(false);
    });
  }

  function closeMenu(focusTrigger) {
    if (!menuOpen) return;
    const { pop, trigger } = menuOpen;
    menuOpen = null;
    pop.remove();
    if (trigger.isConnected) {
      trigger.setAttribute("aria-expanded", "false");
      if (focusTrigger) trigger.focus({ preventScroll: true });
    }
  }

  // the chip's menu: Copy link (permanent), Copy link to <branch>, Clear selection
  function lineMenu(chip) {
    if (!lineState || !lineState.sel) return;
    const { ref } = lineState;
    const items = [
      { key: "permanent", html: `${icon("link")}<span class="dd-text">Copy link</span><span class="dd-hint">permanent</span>` },
      ...(ref.pinned ? [] : [{ key: "branch", html: `${icon(ref.name.startsWith("tags/") ? "tag" : "branch")}<span class="dd-text">Copy link to <b>${esc(ref.name.replace(/^tags\//, ""))}</b></span>` }]),
      { key: "clear", html: `<span class="dd-text muted line-menu-pad">Clear selection</span>` },
    ];
    openMenu(chip, items, { label: L.spoken(lineState.sel), className: "line-menu", onPick: lineItem });
  }

  function lineItem(key) {
    if (key === "clear") {
      closeMenu(false);
      selectLines(null);
      const go = document.querySelector('#app [data-action="goto-line"]');
      if (go) go.focus({ preventScroll: true });
      return;
    }
    closeMenu(true);
    copyLineLink(key === "permanent");
  }

  // a click elsewhere, a scroll or a new view closes the menu
  document.addEventListener("mousedown", (e) => { if (menuOpen && !menuOpen.pop.contains(e.target) && !menuOpen.trigger.contains(e.target)) closeMenu(false); }, true);
  window.addEventListener("resize", () => closeMenu(false));
  window.addEventListener("scroll", () => { if (menuOpen && !menuOpen.pop.contains(document.activeElement)) closeMenu(false); }, true);

  async function copy(text) {
    try { await navigator.clipboard.writeText(text); toast("Copied"); }
    catch { toast("Copying isn't allowed here: select the text instead."); }
  }

  /**
   * HV-191 step 5: the owner's override of a guarded branch, asked in a dialog with the reason
   * everyone sees: the band's candidate (its data-commit), the Settings row's commit or branch
   * name, or deleting the branch.
   */
  async function overrideMove(h, del, el) {
    const name = el.dataset.branch;
    let commit = null;
    if (!del) {
      const field = el.dataset.commit ? null : el.closest("li") && el.closest("li").querySelector(".override-commit");
      const text = el.dataset.commit || (field ? field.value.trim() : "");
      if (!text) { toast("Which commit? Give its id, or a branch's name."); return; }
      const ref = h.resolveRef(text); // a branch or tag, a full id, or the start of one the page knows
      commit = ref ? ref.target : "";
      if (!/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(commit)) { toast(`Can't tell which commit "${text}" is: give its full id, or a branch's name.`); return; }
    }
    const what = del ? `<p>Up-to-date readers won't show <strong>${esc(name)}</strong> any more, and it's deleted in the repository's contract for earlier ones. It comes back only by another override of yours (Override… with a commit).</p>`
      : `<p>Every up-to-date reader shows <strong>${esc(name)}</strong> at <span class="sha">${shortSha(commit)}</span> without the evidence the merge policy asks for, and the repository's contract moves there for earlier ones. The next push builds on it as usual.</p>`;
    const { label, value } = await dialog({
      title: del ? `Delete ${name}?` : `Override the merge policy for ${name}?`,
      body: `${what}<p class="small muted">Your override is signed with your key and kept in your seal contract. Everyone sees it with its time and the reason you give here (at most 288 bytes).</p>`,
      input: "Why (everyone sees this)",
      labels: ["Cancel", del ? "Delete" : "Override"],
    });
    if (!label || label === "Cancel") return;
    el.disabled = true;
    await act(async () => { await model.overrideBranch(h, name, commit, value, (t) => toast(t)); await redrawKeepingDrafts(); }, del ? `Deleted ${name}: the owner's override.` : `${name} is at ${commit.slice(0, 7)}: the owner's override.`);
    el.disabled = false;
  }

  async function act(fn, done, mood) {
    try { await fn(); if (done) toast(done, mood); } catch (e) { toast(e.message, "bad"); }
  }

  function keepersFromForm() {
    return [...document.querySelectorAll("#keeper-list li[data-key]")].map((li) => li.dataset.key);
  }

  document.addEventListener("click", async (e) => {
    const el = e.target.closest("[data-action]");
    if (!el || el.tagName === "SELECT") return;
    if (HiveMarkdown.click(el)) return; // the markdown editor's toolbar and tabs
    const h = currentHive;
    switch (el.dataset.action) {
      case "home-tab": e.preventDefault(); chooseHomeTab(el.dataset.tab, true); return; // HV-147
      case "line-menu": lineMenu(el); return;
      case "goto-line": goToLine(); return;
      case "search-cancel": if (searchRun) { searchRun.job.stop(); drawSearch(searchRun.h, searchRun.ref, searchRun.job); } return;
      case "search-fetch": searchFetch(); return;
      case "stop-links": if (model.stopLinks) model.stopLinks(); return; // HV-175
      case "tend": {
        const on = !h.tended;
        // "tended" is the saved list (the keeper's list keeps its old name so saved lists carry over)
        await act(() => model.setTended(h, on), on ? "Saved to your Home page." : "Removed from your Home page.");
        // a freenet-git repository isn't kept by the page (loadRepo reads it again): only its header changes (HV-71)
        if (h.kind === "fgit" && shownHead && shownHead.h === h) hiveFill(h); else route();
        break;
      }
      case "watch": {
        const on = !h.watched;
        await act(() => model.setWatched(h, on), on ? "Watching: its new threads and replies show in your inbox on Home." : "Not watching: it no longer shows in your inbox.");
        route(); break;
      }
      case "inbox-read": model.markRead(el.dataset.owner, el.dataset.name, el.dataset.id); fillInbox(); break;
      case "inbox-read-all": await act(() => model.markAllRead(), null); fillInbox(); break;
      case "inbox-refresh": {
        const next = model.inboxNextAt();
        if (Date.now() < next) { toast(`Checked ${agoShort(model.inbox().at / 1000)}. Hive checks again from ${new Date(next).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}, so many watched repositories don't add up to a load on the network.`); break; }
        await startInbox("refresh"); break;
      }
      case "honey": {
        const on = !h.honeyed;
        await act(() => model.setHoney(h, on), on ? "Sweet!" : null, "done");
        route(); break;
      }
      case "swarm":
        el.disabled = true;
        await act(async () => { const made = await model.swarm(h); location.hash = hiveUrl(made); }, "🐝 Forked: this copy is yours.");
        el.disabled = false; break;
      case "copy": copy($("#" + el.dataset.target).textContent); break;
      case "open-checkout": { // HV-110: the merge note's How opens the pull request's checkout box
        e.preventDefault();
        const box = $("#pull-checkout");
        if (box) { box.open = true; box.scrollIntoView({ block: "nearest" }); }
        break;
      }
      case "copy-text": copy(el.dataset.text); break;
      case "share": shareRepo(); break;
      case "source-archive": makeSource(el.dataset.tag, el); break; // HV-104
      case "guide-os": { // #/git: show one system's steps
        for (const d of document.querySelectorAll("#app [data-os]")) d.hidden = d.dataset.os !== el.dataset.tab;
        for (const b of el.parentElement.querySelectorAll("button")) b.classList.toggle("on", b === el);
        break;
      }
      case "install-tab": {
        const id = el.dataset.group, ps = el.dataset.tab === "ps";
        $("#" + id).hidden = ps;
        $(`#${id}-ps`).hidden = !ps;
        $(`#${id}-copy`).dataset.target = ps ? `${id}-ps` : id;
        for (const b of el.parentElement.querySelectorAll("button")) b.classList.toggle("on", b === el);
        break;
      }
      case "clone-tab": {
        const ps = el.dataset.tab === "ps";
        $("#clone-text").hidden = !!ps;
        $("#clone-ps").hidden = !ps;
        $("#clone-copy").dataset.target = ps ? "clone-ps" : "clone-text";
        $("#clone-note").textContent = ps ? "Paste it into PowerShell. Needs git." : "Your node serves each push as a git bundle. Plain git and curl, nothing to install. On Windows, this works in Git Bash too.";
        for (const b of el.parentElement.querySelectorAll("button")) b.classList.toggle("on", b === el);
        break;
      }
      case "download-bundle": {
        const label = el.textContent;
        el.disabled = true;
        try {
          const bundle = await model.wholeBundle(h, (m) => { el.textContent = m; });
          saveFile(`${h.name}.bundle`, bundle);
          toast(`Downloaded ${h.name}.bundle (${formatBytes(bundle.length)}).`);
        } catch (err) { toast(err.message, "bad"); }
        el.textContent = label;
        el.disabled = false;
        break;
      }
      case "pick-hue": {
        $("#profile-hue").value = el.dataset.hue;
        for (const b of document.querySelectorAll(".swatch")) b.setAttribute("aria-pressed", String(b.dataset.hue === el.dataset.hue));
        showAvatarPreview();
        showBioRoom();
        break;
      }
      case "upload-avatar": {
        const { label, value } = await dialog({
          title: "Upload an avatar",
          body: `<p class="small">Hive keeps your picture with Pixie, the image-sharing app on Freenet. Pictures shared there can't be changed or taken down, so pick one you're happy to keep public.</p>
            <ol class="small steps">
              <li><a href="${pixieUrl()}" target="_blank" rel="noopener"><strong>Open Pixie</strong></a> (a new tab). A square picture looks best.</li>
              <li>Drop your picture on it, leave <strong>Encrypt</strong> off, and press <strong>Share</strong>.</li>
              <li>Under your picture in Pixie's list, press <strong>Raw</strong>: it copies the image link.</li>
              <li>Paste that link here, then press <strong>Save</strong> on your profile.</li>
            </ol>`,
          input: "http://127.0.0.1:7509/v1/contract/web/…/image.webp",
          labels: ["Cancel", "Use this picture"],
        });
        if (label !== "Use this picture") break;
        try {
          const pic = HiveProfile.parseAvatarLink(value);
          if (!pic) break;
          $("#profile-avatar").value = avatarSrc(pic);
          showAvatarPreview();
          $("#profile-status").textContent = "Press Save to show your new avatar to everyone.";
        } catch (err) { toast(err.message, "bad"); }
        break;
      }
      case "move-hive":
        el.disabled = true;
        await act(() => model.moveHive(h), "Moved: the repository lives in this version now.");
        route(); break;
      case "move-all": { // HV-197: Home's checklist: each of your repositories still in an earlier release's contracts
        el.disabled = true;
        const older = (await model.myHives()).filter((x) => x.olderVersion);
        let moved = 0;
        const failed = [];
        for (const x of older) {
          toast(`Moving ${x.name} (${moved + failed.length + 1} of ${older.length})…`);
          try { await model.moveHive(await model.loadHive(x.owner, x.name)); moved++; } catch (err) { failed.push(`${x.name} (${err.message})`); }
        }
        toast(failed.length ? `Couldn't move ${failed.join(", ")}. Moved ${moved}: open the others and choose Move it.` : `Moved ${moved === 1 ? "1 repository" : `${moved} repositories`}: they live in this version now.`, failed.length ? "bad" : "done");
        route(); break;
      }
      case "account": // HV-129: "Sign in" in the header, "Set up an account" on Home: a node with no key
        e.preventDefault();
        await model.needKey().then(() => route(), () => {}); // "Not now" is an answer, not an error to show
        break;
      case "switch-viso": // HV-129 step 4: an account made on a node, held with Viso from now on
        await switchToViso();
        break;
      case "bring-held": // HV-140: the account a persona holds, brought to the node that took the persona's own
        el.disabled = true;
        await act(async () => { await model.bringHeldAccount(); showMe(); route(); }, "Your account is back on this node.");
        break;
      case "key-banner-later":
        keyBannerLater = true;
        showKeyBanner();
        break;
      case "key-banner-backup":
      case "backup-key":
        await act(async () => {
          const backup = await model.backupKey();
          showKeyBanner(); // shown: the new-key banner's done
          const { label } = await dialog({
            title: "Your key backup",
            body: `<p class="small">Keep this somewhere safe, such as a password manager. With it you can restore your Hive key on any node. Whoever has it can sign as you in every repository, so never share it.</p>
              <p class="mono small" style="word-break:break-all;user-select:all;background:var(--surface-2);padding:.6rem;border-radius:.4rem">${esc(backup)}</p>`,
            labels: ["Done", "Copy"],
          });
          if (label === "Copy") await copy(backup);
        });
        break;
      case "refresh-runners":
        await showRunners(true);
        break;
      case "remove-email": { // HV-165
        const { label } = await dialog({
          title: "Remove this email?",
          body: `<p class="small">Commits by “${esc(el.dataset.label)}” stop showing under your name. They stay as they are.</p>`,
          labels: ["Cancel", "Remove"],
        });
        if (label === "Remove") await act(async () => { await model.removeEmail(el.dataset.hash); await showEmails(); showBioRoom(); }, "Removed.");
        break;
      }
      case "remove-runner": {
        const { label } = await dialog({
          title: "Remove this runner?",
          body: `<p class="small">“${esc(el.dataset.label)}” stops counting as yours: its results stay, signed by its own key.</p>`,
          labels: ["Cancel", "Remove"],
        });
        if (label === "Remove") await act(async () => { await model.removeRunner(el.dataset.key); await showRunners(); }, "Removed.");
        break;
      }
      case "revoke-signing": { // HV-166
        const { label } = await dialog({
          title: "Stop this device signing commits?",
          body: `<p class="small">Git on “${esc(el.dataset.label)}” can't sign commits as you any more without asking you first. It still pushes as you; commits it signed before stay Verified.</p>`,
          labels: ["Cancel", "Stop signing"],
        });
        if (label === "Stop signing") await act(async () => { await model.revokeCommitSigning(el.dataset.key); await showDevices(); }, "It asks again before it signs.");
        break;
      }
      case "unpair-device": {
        const { label } = await dialog({
          title: "Remove this device?",
          body: `<p class="small">Git on “${esc(el.dataset.label)}” stops signing as you. What it pushed stays.</p>`,
          labels: ["Cancel", "Remove"],
        });
        if (label === "Remove") await act(async () => { await model.unpairDevice(el.dataset.key); await showDevices(); }, "Removed.");
        break;
      }
      case "restore-key": {
        const { label, value } = await dialog({
          title: "Restore a key",
          body: `<p class="small">Paste a key backup. It becomes this node's Hive key: you can push to its repositories and change their settings. If this node already has another key, your node asks before replacing it.</p>`,
          labels: ["Cancel", "Restore"], input: "hive-key-…",
        });
        if (label === "Restore") await act(async () => { await model.restoreKey(value); showMe(); route(); }, "Key restored.");
        break;
      }
      case "comment": case "close-thread": case "reopen-thread": case "mark-merged": case "merge-pollen":
        await threadMove(h, el.dataset.action, el.dataset.id, el, el.dataset.via === "menu" || el.dataset.via === "card");
        break;
      case "ready-pollen": case "draft-pollen": { // HV-92
        const th = h.thread(el.dataset.id);
        if (th) await draftMove(h, th, el.dataset.action === "draft-pollen", el);
        break;
      }
      case "accept-runner": { // HV-130: the lines a maintainer adds to .hive/ci to list an open runner
        await acceptRunner(h, el.dataset.key);
        break;
      }
      case "decide": case "decide-other": case "accept-decision": // HV-192
        await decisionMove(h, el.dataset.action, el.dataset.id, el);
        break;
      case "approve-merge": { // HV-191 step 3b: a maintainer's approval, in their seal contract
        el.disabled = true;
        await act(async () => { await model.approveMerge(h, el.dataset.branch, el.dataset.commit); await redrawKeepingDrafts(); }, "Approved. It counts toward the merge policy's maintainers.");
        el.disabled = false;
        break;
      }
      case "override-branch": case "override-delete": { // HV-191 step 5: the owner's override
        await overrideMove(h, el.dataset.action === "override-delete", el);
        break;
      }
      case "seal-step": { // HV-191 step 3b: a met step that isn't a fast-forward
        el.disabled = true;
        await act(async () => { await model.sealNow(h, el.dataset.branch); await redrawKeepingDrafts(); }, "Sealed.");
        el.disabled = false;
        break;
      }
      case "approve-run": { // HV-125
        const th = h.thread(el.dataset.id);
        if (!th) break;
        el.disabled = true;
        await act(async () => { await model.approveRun(h, th, el.dataset.tip); await redrawKeepingDrafts(); }, "Approved: the trusted runners run it on their next round.");
        el.disabled = false;
        break;
      }
      case "record-revision": {
        const th = h.thread(el.dataset.id);
        if (!th) break;
        el.disabled = true;
        await act(async () => { await model.recordRevision(h, th, el.dataset.tip); await redrawKeepingDrafts(); }, "Revision recorded.");
        el.disabled = false;
        break;
      }
      case "line-comment": {
        const th = h && shownDetail && h.thread(shownDetail.id);
        const d = th && shownDetail.detail;
        if (!d || d.error) break;
        const line = Number(el.dataset.line), side = el.dataset.side, path = el.dataset.path;
        const { label, value } = await dialog({ title: `${path}, ${side === "old" ? "removed line" : "line"} ${line}`, body: '<p class="small muted">Added to your review: it posts with the others when you finish it.</p>', labels: ["Cancel", "Add to review"], textarea: "", markdown: true });
        if (label !== "Add to review" || !value.trim()) break;
        const key = reviewKey(h, th, d.tip);
        if (!pendingReview || pendingReview.key !== key) pendingReview = { key, comments: [] };
        if (pendingReview.comments.length >= HiveBuzz.MAX_LINE_COMMENTS) { toast(`A review holds ${HiveBuzz.MAX_LINE_COMMENTS} line comments at most: finish this one first.`); break; }
        pendingReview.comments.push({ path, line, side, text: value.trim() });
        await route();
        break;
      }
      case "drop-line-comment": {
        if (pendingReview) pendingReview.comments.splice(Number(el.dataset.i), 1);
        await route();
        break;
      }
      case "finish-review": {
        const th = h.thread(el.dataset.id);
        if (th) await finishReview(h, th, el.dataset.tip);
        break;
      }
      case "status-menu": {
        const th = h.thread(el.dataset.id);
        if (!th) break;
        const moves = threadMoves(h, th, lastPollenDetail(th));
        openMenu(el, moves.map((m) => ({ key: m.action, html: `${icon(m.icon)}<span class="dd-text">${esc(m.label)}</span>` })), {
          label: `${th.kind === "pollen" ? "Pull request" : "Issue"} status`,
          className: "status-menu",
          minWidth: 200,
          onPick: (action) => { closeMenu(true); threadMove(h, action, th.id, null, true); },
        });
        break;
      }
      case "edit-post": {
        const thId = location.hash.split("/").pop();
        const th = h.thread(thId);
        const p = th && (th.id === el.dataset.id ? th : th.posts.find((x) => x.id === el.dataset.id));
        if (!p) break;
        const opening = p === th, ownTitle = th.ownTitle != null ? th.ownTitle : th.title;
        const pinned = opening && th.retitledBy && !(h.canModerate && th.author === model.me.key)
          ? `<p class="small muted">Lists show the title ${personHtml(th.retitledBy)} gave this thread. Yours stays in its history.</p>` : "";
        const { label, value, title } = await dialog({ title: "Edit", body: `<p class="small muted">The new text replaces the old one in the page. The old text isn't erased: it stays in the repository's record.</p>${pinned}`, labels: ["Cancel", "Save"], titleField: opening ? ownTitle : null, textarea: p.body, markdown: true });
        if (label !== "Save") break;
        const newTitle = opening ? (title || "").replace(/\s+/g, " ").trim() : "";
        if (opening && !newTitle) { toast("A title can't be empty."); break; }
        await act(async () => {
          if (opening) await model.editOpening(h, th.id, { title: newTitle, body: value }); // HV-180
          else await model.post(h, { type: "edit", thread: th.id, target: p.id, text: { body: value } });
          route();
        }, "Edited.");
        break;
      }
      case "hide-post": {
        const { label } = await dialog({
          title: "Hide this post?",
          body: '<p class="small">Hidden posts are dropped for good: their text leaves the network\'s copy, and replies and edits go with them. Pick why (shown to nobody but kept with the hide).</p>',
          labels: ["Cancel", "Other", "Off-topic", "Abuse", "Spam"],
        });
        if (!label || label === "Cancel") break;
        await act(async () => { await model.hide(h, [el.dataset.id], label.toLowerCase()); route(); }, "Hidden.");
        break;
      }
      case "hide-claim": { // HV-73: an open by someone who didn't open the thread
        const { label } = await dialog({
          title: "Hide this entry?",
          body: "<p class=\"small\">It's dropped from the repository's list for good. The thread itself stays, with its real author's entry.</p>",
          labels: ["Cancel", "Hide"],
        });
        if (label !== "Hide") break;
        await act(async () => { await model.hide(h, [el.dataset.id], "spam"); route(); }, "Hidden.");
        break;
      }
      case "ban-author": {
        const { label } = await dialog({
          title: `Ban ${model.personName(el.dataset.key)}?`,
          body: "<p class=\"small\">Every post of this key is dropped from the repository's issues and pull requests, now and later. You can unban later, but their posts don't come back by themselves.</p>",
          labels: ["Cancel", "Ban"],
        });
        if (label !== "Ban") break;
        await act(async () => { await model.ban(h, el.dataset.key); route(); }, "Banned.");
        break;
      }
      case "remove-keeper": el.closest("li").remove(); toast("Save to sign the change."); break;
      // ---- tags (HV-72) ----
      case "pick-tag": {
        const field = $(`#${el.dataset.for}`);
        if (!field) break;
        const id = Number(el.dataset.id);
        const ids = pickedTags(el.dataset.for);
        const on = !ids.includes(id);
        field.value = (on ? [...ids, id] : ids.filter((x) => x !== id)).join(",");
        el.setAttribute("aria-pressed", String(on));
        break;
      }
      case "edit-title": { // HV-180
        const th = h.thread(el.dataset.id);
        if (!th) break;
        const others = th.author !== model.me.key;
        const { label, value } = await dialog({
          title: "Edit title",
          body: others ? `<p class="small muted">Lists and the thread show your title, marked as retitled by you. ${personHtml(th.author)}'s own title stays in the thread's history, and their later edits don't change it.</p>` : "",
          labels: ["Cancel", "Save"], input: "Title", inputValue: th.title || "",
        });
        if (label !== "Save") break;
        const words = value.replace(/\s+/g, " ").trim();
        if (!words) { toast("A title can't be empty."); break; }
        if (words === th.title) break;
        await act(async () => { await model.retitle(h, th.id, words); route(); }, "Retitled.");
        break;
      }
      case "edit-tags": {
        const th = h && h.thread(el.dataset.id);
        if (!th) break;
        const { label, value } = await dialog({
          title: `Tags of ${th.kind === "pollen" ? "this pull request" : "this issue"}`,
          body: `<p class="small muted">Pick its tags. They're posted to the thread, signed by your key: everyone sees them.</p>${tagPicker(h, "dialog-input", th.labels)}`,
          labels: ["Cancel", "Save"],
        });
        if (label !== "Save") break;
        const ids = HiveBuzz.knownLabels(hiveTags(h), value ? value.split(",").map(Number) : []);
        if (ids.join(",") === th.labels.join(",")) break;
        await act(async () => { await model.setLabels(h, th, ids); route(); }, "Tags saved.");
        break;
      }
      case "tag-filter": {
        const kind = el.dataset.kind;
        const now = routeQuery.label ? tagNamed(h, routeQuery.label) : null;
        const items = [...(now ? [{ key: "", html: '<span class="dd-text">All</span>' }] : []), ...hiveTags(h).map((d) => ({ key: String(d.id), html: `<span class="dd-text">${tagPill(h, d)}</span>` }))];
        openMenu(el, items, {
          label: "Show only those tagged",
          className: "tag-menu",
          minWidth: 200,
          onPick: (key) => { closeMenu(false); const d = key ? tagOf(h, Number(key)) : null; location.hash = listUrl(h, kind, { label: d ? d.name : null }); },
        });
        break;
      }
      case "add-tag": {
        const input = $("#new-tag");
        const name = input.value.trim();
        if (!H.validLabelName(name)) { toast(H.LABEL_RULE); break; }
        const list = $("#tag-list");
        const rows = tagsFromForm() || [];
        if (rows.some((d) => d.name.toLowerCase() === name.toLowerCase())) { toast("There's a tag with that name already."); break; }
        if (rows.length >= H.MAX_LABELS) { toast(`At most ${H.MAX_LABELS} tags.`); break; }
        const empty = document.querySelector("#no-tags");
        if (empty && empty.remove) empty.remove();
        const li = document.createElement("li");
        li.dataset.id = String(nextTagId);
        li.className = "tag-edit";
        const hue = SWATCHES[(nextTagId * 5) % SWATCHES.length][0];
        li.innerHTML = tagRow({ id: nextTagId, name, hue }, true).replace(/^<li[^>]*>/, "").replace(/<\/li>$/, "");
        nextTagId++;
        list.append(li);
        input.value = "";
        toast("Save to sign the change.");
        break;
      }
      case "remove-tag": el.closest("li").remove(); toast("Save to sign the change. Threads keep the tag's id; it no longer shows."); break;
      case "add-device-key": {
        // a machine's git device key as a keeper (HV-11): a settings change, so the keeper asks first
        const status = $("#device-key-status");
        let key;
        try { key = model.keyOf($("#device-key").value.trim()); } catch { status.style.color = "var(--sting)"; status.textContent = "That isn't a key: paste the line git hive whoami printed."; break; }
        if (h.keepers.some((k) => k.key === key)) { status.style.color = ""; status.textContent = "That key is already a maintainer: git push works from that machine."; break; }
        el.disabled = true;
        status.style.color = "";
        status.textContent = "Signing on your node…";
        try {
          await model.saveSettings(h, { description: h.description, defaultBranch: h.defaultBranch, keepers: [...h.keepers.map((k) => k.key), key] });
          toast("That machine can push with git now.");
          route();
        } catch (err) {
          status.style.color = "var(--sting)";
          status.textContent = err.message;
          el.disabled = false;
        }
        break;
      }
      case "add-keeper": {
        const v = $("#new-keeper").value.trim();
        let key;
        try { key = model.keyOf(v); } catch { toast("That isn't a key. Ask them for the key on their Hive home page."); break; }
        if (keepersFromForm().includes(key)) { toast("Already a maintainer."); break; }
        const li = document.createElement("li");
        li.dataset.key = key;
        li.innerHTML = `${avatar(key, model.personName(key), "sm")}<strong>${personHtml(key, undefined, { long: true })}</strong><span class="spacer"></span><button class="btn" data-action="remove-keeper">Remove</button>`;
        $("#keeper-list").append(li);
        $("#new-keeper").value = "";
        toast("Save to sign the change.");
        break;
      }
      case "load-history": {
        el.disabled = true;
        h.releaseAuto(); // HV-178: asked for: no longer on what the page reads on its own
        await act(() => h.loadAll((m) => { el.textContent = m; }));
        route();
        break;
      }
      case "compact": {
        const status = $("#compact-status");
        el.disabled = true;
        try {
          const res = await model.compact(h, (m) => { status.textContent = m; });
          // HV-136: around a push stored in chunks, which stayed where it is
          toast(!res.kept ? `Compacted: ${pushes(res.took)} → 1 (${formatBytes(res.size)}). The repository has ${pushes(res.after)} now.`
            : res.small ? `Compacted: ${pushes(res.took)} → 1 (${formatBytes(res.size)}) beside push ${res.kept.id.slice(0, 12)}…, which stayed in place. The repository has ${pushes(res.after)} now.`
            : `Push ${res.kept.id.slice(0, 12)}… took over ${pushes(res.took)} and stayed in place. The repository has ${pushes(res.after)} now.`);
          route();
        } catch (err) {
          status.style.color = "var(--sting)";
          status.textContent = err.message;
          el.disabled = false;
        }
        break;
      }
      case "meadow-list": case "meadow-unlist": {
        const on = el.dataset.action === "meadow-list";
        const status = $("#meadow-status");
        for (const b of document.querySelectorAll("#meadow-card button")) b.disabled = true;
        status.style.color = "";
        try {
          await model.setListing(h, on, (m) => { status.textContent = m; });
          toast(on ? "Listed in the meadow." : "Taken out of the meadow.");
          h.listing = undefined; // read again
          route();
        } catch (err) {
          status.style.color = "var(--sting)";
          status.textContent = err.message;
          for (const b of document.querySelectorAll("#meadow-card button")) b.disabled = false;
        }
        break;
      }
      case "wanted-post": { // HV-130 step 6b: ask open runners (the keeper signs posts unasked: the page asks here)
        const platforms = [...document.querySelectorAll(".wanted-platform")].filter((x) => x.checked).map((x) => x.value);
        const need = Number(($("#wanted-need") || {}).value || 0);
        const image = (($("#wanted-image") || {}).value || "").trim(), note = (($("#wanted-note") || {}).value || "").trim();
        const status = $("#wanted-status");
        if (!platforms.length) { status.style.color = "var(--sting)"; status.textContent = "Pick at least one platform."; break; }
        const ends = model.wantedPeriodEnd(model.wantedPeriods()[0]).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
        const { label } = await dialog({
          title: "Ask open runners to run this repository's jobs?",
          body: `<p class="small">This posts publicly, under your key, on CI wanted until ${esc(ends)} (and through the next period): the repository, ${esc(platforms.join(", "))}, about ${Math.round(need).toLocaleString()} CPU-minutes a day${image ? `, and “${esc(image)}”` : ""}${note ? ` with your note` : ""}.</p>
            <p class="small">It can't be deleted: you can take it back, and the public meadow's moderators can hide it. Open runners run only what <code>.hive/ci</code>'s <code>open:</code> allows, and a stranger's pull request still waits for a maintainer's approval.</p>`,
          labels: ["Cancel", "Post"],
        });
        if (label !== "Post") break;
        for (const b of document.querySelectorAll("#wanted-card button")) b.disabled = true;
        status.style.color = "";
        try {
          await model.postWanted(h, { platforms, need, image, note }, (m) => { status.textContent = m; });
          toast("Posted on CI wanted.");
          h.wanted = undefined;
          route();
        } catch (err) {
          status.style.color = "var(--sting)";
          status.textContent = err.message;
          for (const b of document.querySelectorAll("#wanted-card button")) b.disabled = false;
        }
        break;
      }
      case "wanted-unwant": {
        const { label } = await dialog({ title: "Take the post back?", body: '<p class="small">Open runners stop finding this repository on CI wanted. You can post again later.</p>', labels: ["Cancel", "Take it back"] });
        if (label !== "Take it back") break;
        const status = $("#wanted-status");
        for (const b of document.querySelectorAll("#wanted-card button")) b.disabled = true;
        status.style.color = "";
        try {
          await model.unwant(h, (m) => { status.textContent = m; });
          toast("Taken back from CI wanted.");
          h.wanted = undefined;
          route();
        } catch (err) {
          status.style.color = "var(--sting)";
          status.textContent = err.message;
          for (const b of document.querySelectorAll("#wanted-card button")) b.disabled = false;
        }
        break;
      }
      case "wanted-more": {
        if (explore.wanted) { explore.wanted.shown += PAGE; explore.wantedRender(); }
        break;
      }
      case "wanted-mod": { // hide, unhide, ban, unban on the board (signed as meadow: the keeper asks)
        const kind = el.dataset.kind, target = el.dataset.target;
        const v = explore.wanted;
        if (!v) break;
        if (kind === "ban") {
          const { label } = await dialog({
            title: "Ban this key?",
            body: `<p class="small">Every post ${model.personParts ? personHtml(target) : esc(target.slice(0, 8))} signs, and every post for repositories it owns, leaves CI wanted for everyone. The public meadow isn't touched: ban it there on its own if it's warranted. You or another moderator can lift the ban.</p>`,
            labels: ["Cancel", "Ban"],
          });
          if (label !== "Ban") break;
        }
        el.disabled = true;
        try {
          await model.moderateWanted(kind, target, v.shards);
          toast({ hide: "Hidden from CI wanted.", unhide: "Put back on CI wanted.", ban: "Key banned from CI wanted.", unban: "Ban lifted on CI wanted." }[kind]);
          route();
        } catch (err) { toast(err.message, "bad"); }
        el.disabled = false;
        break;
      }
      case "wanted-mods-set": {
        const v = explore.wanted;
        if (!v) break;
        el.disabled = true;
        await act(async () => { const n = await model.setWantedMods(v.shards); route(); return n; }, "The board's moderators are the meadow's now.");
        el.disabled = false;
        break;
      }
      case "wanted-work-set": { // HV-139: the owner's dial for a flood
        const v = explore.wanted;
        const pick = document.getElementById("wanted-work");
        if (!v || !pick) break;
        const extra = Number(pick.value);
        el.disabled = true;
        await act(async () => { const n = await model.setWantedMods(v.shards, extra); route(); return n; },
          `Posts on CI wanted need ${HiveCIWanted.DIFFICULTY + extra} bits of proof of work now.`);
        el.disabled = false;
        break;
      }
      case "meadow-include": case "meadow-exclude": {
        const item = (explore.items || []).find((x) => x.hive === el.dataset.hive);
        if (!item) break;
        el.disabled = true;
        await act(async () => { await model.setIncluded(item, el.dataset.action === "meadow-include"); route(); },
          el.dataset.action === "meadow-include" ? "Added to your meadow." : "Taken out of your meadow.");
        el.disabled = false;
        break;
      }
      case "meadow-own": {
        await act(async () => { await model.needKey(); await model.setMeadow(model.me.key, true); route(); }, "Your meadow is ready: add repositories from the public meadow.");
        break;
      }
      case "meadow-add": {
        const { label, value } = await dialog({
          title: "Add a meadow",
          body: '<p class="small">A curated meadow shows the repositories one person picked. Paste the curator\'s key (from their Hive home page).</p>',
          input: "Their key",
          labels: ["Cancel", "Add"],
        });
        if (label !== "Add" || !value.trim()) break;
        await act(async () => {
          const key = model.keyOf(value.trim());
          await model.setMeadow(key, true);
          location.hash = `#/explore/${encodeURIComponent(model.mode === "live" ? model.b58(key) : key)}`;
        }, "Meadow added.");
        break;
      }
      case "meadow-forget": {
        await act(async () => { await model.setMeadow(el.dataset.curator, false); location.hash = "#/explore"; }, "Meadow forgotten.");
        break;
      }
      case "meadow-mod": { // HV-63: hide, unhide, ban, unban in the public meadow (HV-77: in the target's shard)
        const kind = el.dataset.kind, target = el.dataset.target;
        if (kind === "ban") {
          const { label } = await dialog({
            title: "Ban this key?",
            body: `<p class="small">Every repository of ${model.personParts ? personHtml(target) : esc(target.slice(0, 8))} leaves the public meadow, for everyone, and its new listings won't show. You or another moderator can lift the ban later.</p>`,
            labels: ["Cancel", "Ban"],
          });
          if (label !== "Ban") break;
        }
        el.disabled = true;
        try {
          await model.moderate(kind, target);
          toast({ hide: "Hidden from the meadow.", unhide: "Put back: its owner can list it again.", ban: "Key banned from the meadow.", unban: "Ban lifted: the key can list again." }[kind]);
          route();
        } catch (err) {
          // HV-77 5c: a part at its most hides and bans: the owner can move it to its next series
          const mod = explore.moderation;
          if (err.full && mod && mod.isOwner) {
            const { label } = await dialog({ title: "This part of the meadow is full", body: `<p class="small">${esc(err.message)}</p>`, labels: ["Cancel", "Move it…"] });
            if (label === "Move it…") await moveMeadowPart(err.full.count, err.full.index, err.full.series);
          } else toast(err.message, "bad");
        }
        el.disabled = false;
        break;
      }
      case "meadow-mods-add": case "meadow-mods-remove": {
        const mod = explore.moderation;
        if (!mod) break;
        let keys = mod.mods;
        if (el.dataset.action === "meadow-mods-add") {
          const { label, value } = await dialog({
            title: "Add a moderator",
            body: '<p class="small">A moderator can hide repositories and ban keys in the public meadow, and put them back. Paste their key (from their Hive home page).</p>',
            input: "Their key",
            labels: ["Cancel", "Add"],
          });
          if (label !== "Add" || !value.trim()) break;
          try { keys = [...keys, model.keyOf(value.trim())]; } catch (err) { toast(err.message, "bad"); break; }
        } else keys = keys.filter((k) => k !== el.dataset.key);
        try {
          // HV-77 5c: a generation's `kept` holds 512 ids; past that, a removed moderator's records lapse
          const plan = await model.planMods(keys);
          let resign = false;
          if (plan.lapsed) {
            const { label } = await dialog({
              title: "Some of their hides and bans would lapse",
              body: `<p class="small">The meadow keeps ${S.MAX_KEPT} of a former moderator's hides and bans per generation. ${plan.lapsed} of them would stop counting, and what they took out would show again. You can sign those again as yours (your node asks for each).</p>`,
              labels: ["Cancel", "Let them lapse", "Sign them as mine"],
            });
            if (label !== "Let them lapse" && label !== "Sign them as mine") break;
            resign = label === "Sign them as mine";
          }
          await model.setMods(keys, { plan, resign });
          toast(el.dataset.action === "meadow-mods-add" ? "Moderator added." : "Moderator removed; what they did stays.");
          route();
        } catch (err) { toast(err.message, "bad"); }
        break;
      }
      case "meadow-move-part": {
        await moveMeadowPart(Number(el.dataset.count), Number(el.dataset.index), Number(el.dataset.series));
        break;
      }
      case "meadow-open-generation": {
        const next = S.GENERATIONS[S.GENERATIONS.length - 1] * 2;
        const { label } = await dialog({
          title: `Open a generation of ${next} parts?`,
          body: `<p class="small">Every part of it is put now, with your moderators (your node asks once). Pages read it once a release of Hive adds ${next} to the meadow's generations (web/shards.js); new listings then go there, and nothing listed now moves.</p>`,
          labels: ["Cancel", "Open it"],
        });
        if (label !== "Open it") break;
        await act(async () => { const count = await model.openGeneration(); toast(`A generation of ${count} parts is open: add ${count} to GENERATIONS in the next release.`); }, null);
        break;
      }
      case "list-more": { // HV-164: 50 more rows of a list of issues or pull requests, drawn in place
        const h = currentHive, kind = el.dataset.kind;
        const card = $("#thread-list");
        if (!h || !card) break;
        h.listShown ??= new Map();
        h.listShown.set(listShownKey(h, kind), listShown(h, kind) + LIST_PAGE);
        card.outerHTML = threadList(h, (kind === "pollen" ? h.pollen : h.buzz) || [], kind);
        break;
      }
      case "explore-more": {
        if (!exploreVisit || !explore.fill) break;
        exploreVisit.shown += PAGE;
        explore.renderList();
        await explore.fill(exploreVisit.shown);
        break;
      }
      case "explore-honey-sort": {
        if (!exploreVisit || !explore.renderList) break;
        exploreVisit.honeySort = !exploreVisit.honeySort;
        explore.renderList();
        break;
      }
      case "explore-read-all": {
        if (explore.readAll) await explore.readAll();
        break;
      }
      case "explore-topic": {
        const input = $("#explore-search");
        if (!input || !input.oninput) break;
        const t = el.dataset.topic || "";
        input.value = /\s/.test(t) ? t : `topic:${t.toLowerCase()}`;
        input.oninput();
        break;
      }
      case "meadow-hide-me": {
        await act(async () => { await model.setMyMeadowHide(el.dataset.kind, el.dataset.value, true); route(); }, el.dataset.kind === "hive" ? "Hidden for you." : "This owner's repositories are hidden for you.");
        break;
      }
      case "meadow-my-hides": {
        const mine = explore.myHides || { hives: new Set(), keys: new Set() };
        const name = (hex) => { try { const p = HiveRecords.parseParams(HiveRecords.fromHex(hex)); return `${model.personParts ? personHtml(p.owner) : ""} / <strong>${esc(p.name)}</strong>`; } catch { return esc(hex.slice(0, 12)); } };
        const rows = [...[...mine.hives].map((h) => `<li><span>${name(h)}</span><span class="spacer"></span><button class="btn sm" data-action="meadow-unhide-me" data-kind="hive" data-value="${esc(h)}">Show again</button></li>`),
          ...[...mine.keys].map((k) => `<li><span>${model.personParts ? personHtml(k) : esc(k.slice(0, 8))}</span><span class="muted small">every repository</span><span class="spacer"></span><button class="btn sm" data-action="meadow-unhide-me" data-kind="key" data-value="${esc(k)}">Show again</button></li>`)];
        await dialog({ title: "Hidden for you", body: `<p class="small muted">Only you stop seeing these, in every meadow.</p><ul class="list stack" style="gap:.4rem">${rows.join("") || '<li class="muted small">Nothing.</li>'}</ul>`, labels: ["Done"] });
        route();
        break;
      }
      case "meadow-unhide-me": {
        await act(async () => {
          await model.setMyMeadowHide(el.dataset.kind, el.dataset.value, false);
          const li = el.closest ? el.closest("li") : null;
          if (li) li.remove();
        }, "Shown again.");
        break;
      }
      case "rename-hive": {
        const status = $("#retire-status"), name = $("#rename-name").value.trim();
        if (!H.validName(name)) { status.textContent = H.NAME_RULE; break; }
        if (name === h.name) { status.textContent = "That's its name already."; break; }
        const { label } = await dialog({
          title: `Copy to ${name}?`,
          body: `<p class="small">A new repository, <strong>${esc(name)}</strong>, with this one's pushes, branches, tags and maintainers. Nothing is uploaded again.</p>
            <p class="small muted">This one isn't deleted (nothing on Freenet can be). It can say it moved, so everyone who opens it finds the new one. Issues and pull requests stay here.</p>`,
          labels: ["Cancel", "Copy only", "Copy and mark this one moved"],
        });
        if (label !== "Copy only" && label !== "Copy and mark this one moved") break;
        el.disabled = true;
        status.style.color = "";
        status.textContent = "Signing on your node…";
        try {
          const made = await model.rename(h, name, { markMoved: label !== "Copy only" });
          toast(`Copied to ${name}.`);
          location.hash = hiveUrl(made);
        } catch (err) {
          status.style.color = "var(--sting)";
          status.textContent = err.message;
          el.disabled = false;
        }
        break;
      }
      case "set-moved": case "clear-moved": case "archive-hive": {
        const status = $("#retire-status");
        const base = { description: h.description, defaultBranch: h.defaultBranch, keepers: h.keepers.map((k) => k.key) };
        let change;
        if (el.dataset.action === "archive-hive") change = { archived: !h.archived };
        else if (el.dataset.action === "clear-moved") change = { movedTo: null };
        else {
          const m = /(?:#\/h\/)?([1-9A-HJ-NP-Za-km-z]{32,50}|[0-9a-f]{64})\/([a-z0-9][a-z0-9._-]{0,63})\s*$/.exec($("#moved-to").value.trim());
          let owner = null;
          try { owner = m && model.keyOf(m[1]); } catch { /* not a key */ }
          if (!owner) { status.textContent = "That doesn't look like owner/name (the owner's key, as in the repository's link)."; break; }
          if (owner === h.ownerKey && m[2] === h.name) { status.textContent = "That's this repository."; break; }
          change = { movedTo: { owner, name: m[2] } };
        }
        el.disabled = true;
        status.style.color = "";
        status.textContent = "Signing on your node…";
        try {
          await model.saveSettings(h, { ...base, ...change });
          toast(change.archived === true ? "Archived." : change.archived === false ? "Unarchived." : change.movedTo ? "It says where it moved." : "It no longer says it moved.");
          route();
        } catch (err) {
          status.style.color = "var(--sting)";
          status.textContent = err.message;
          el.disabled = false;
        }
        break;
      }
      case "save-settings": {
        const status = $("#settings-status");
        const tags = tagsFromForm();
        const fields = { description: $("#set-desc").value.trim(), defaultBranch: $("#default-branch").value.trim(), keepers: keepersFromForm(), ...(tags ? { labels: tags } : {}) };
        el.disabled = true;
        try {
          // a maintainer removed right after pushing (HV-18): their pushes so far stay, one in flight may not
          status.textContent = "Checking the repository…";
          const late = model.removals ? (await model.removals(h, fields.keepers)).filter((r) => r.unseen > 0) : [];
          if (late.length) {
            const { label } = await dialog({
              title: "Remove a maintainer who just pushed?",
              body: `<p class="small">${late.map((r) => `<strong>${personHtml(r.key, r.name)}</strong> pushed ${r.unseen === 1 ? "once" : `${r.unseen} times`}`).join(", ")} since this page loaded the repository. Those pushes stay.</p>
                <p class="small muted">If they're pushing right now, that push can still be lost. A branch that then points at a missing commit says so on the repository page.</p>`,
              labels: ["Cancel", "Remove anyway"],
            });
            if (label !== "Remove anyway") { status.textContent = ""; el.disabled = false; break; }
          }
          status.textContent = "Signing on your node…";
          await model.saveSettings(h, fields);
          toast("Saved.");
          route();
        } catch (err) {
          status.textContent = err.message;
          el.disabled = false;
        }
        break;
      }
    }
  });

  document.addEventListener("change", (e) => {
    const el = e.target;
    if (el.dataset.action === "meadow-pick") {
      location.hash = el.value ? `#/explore/${encodeURIComponent(el.value)}` : "#/explore";
      return;
    }
    if (el.dataset.action === "branch" && currentHive) {
      // the same folder or file on the branch picked (HV-57: a pinned view's way back); lines don't carry over
      const { route: at, query } = L.splitHash(location.hash);
      const m = /^#\/[hf]\/[^/]+\/[^/]+\/(tree|blob|commits|history|blame|find|search)\/[^/]+((?:\/[^/]+)*)$/.exec(at)
        || /^#\/[hf]\/[^/]+\/[^/]+\/(find|search)()$/.exec(at); // HV-96: go to file and search keep their text
      const tab = m ? m[1] : /\/(commits)(\/|$)/.test(location.hash) ? "commits" : "tree";
      location.hash = hiveUrl(currentHive, tab, el.value) + (m && tab !== "commits" ? m[2] : "") + (m && (tab === "find" || tab === "search") && query ? "?" + query : "");
    }
  });

  /**
   * Where what was typed or pasted in the header's box goes: a whole link, from any node (HV-57),
   * a freenet-git repository, a key's owner/name anywhere in the text (as Home's own box read it
   * before HV-147), else a plain owner/name at the end (the demo's names); null when none.
   */
  function openedHash(v) {
    const link = hiveLink(v);
    if (link) return link;
    const repo = fgitHash(v);
    if (repo) return repo;
    const k = /(?:#\/h\/)?([1-9A-HJ-NP-Za-km-z]{32,50}|[0-9a-f]{64})\/([a-z0-9][a-z0-9._-]{0,63})/.exec(v);
    if (k) return "#/h/" + k[1] + "/" + k[2];
    const m = /(?:#\/h\/)?([^/\s]+)\/([a-z0-9][a-z0-9._-]{0,63})$/.exec(v);
    return m ? `#/h/${m[1]}/${m[2]}` : null;
  }
  $("#search").addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    const to = openedHash(e.target.value.trim());
    if (to) location.hash = to;
    else toast("Type a repository as owner/name, or a freenet-git repository as freenet:<prefix>/<name> (there's no search across the network yet).");
  });

  // an avatar picture that can't be loaded (not on the network, or not an image) leaves the colored hexagon;
  // a picture in markdown (HV-75) leaves its alt text
  document.addEventListener("error", (e) => {
    const t = e.target;
    if (t && t.classList && t.classList.contains("md-img")) {
      const alt = document.createElement("span");
      alt.className = "md-img-alt";
      alt.textContent = t.getAttribute("alt") || "picture";
      alt.title = "This picture couldn't be loaded";
      t.replaceWith(alt);
      return;
    }
    if (!(t && t.classList && t.classList.contains("hex-img"))) return;
    // a kept copy that won't show: back to the node's URL, for good
    if (t.dataset.src && t.getAttribute("src") !== t.dataset.src) { avatarBlobs.set(t.dataset.src, t.dataset.src); t.src = t.dataset.src; return; }
    t.remove();
  }, true);

  // the markdown editor's shortcuts, lists and links (HV-41)
  document.addEventListener("paste", (e) => { HiveMarkdown.onPaste(e); });

  // HV-96: a code search form (the code view's box, the search view's form) goes to the search's address
  document.addEventListener("submit", (e) => {
    const f = e.target;
    if (!f || !f.dataset || f.dataset.form !== "code-search" || !currentHive) return;
    e.preventDefault();
    const field = (name) => f.querySelector(`[name="${name}"]`);
    const q = (field("q") || {}).value || "";
    const re = field("re"), cs = field("case");
    location.hash = searchUrl(currentHive, f.dataset.ref || "", q.trim() ? q : "", { regex: !!(re && re.checked), caseSensitive: !!(cs && cs.checked) });
  });

  // "/" focuses the search, unless the user is typing somewhere
  document.addEventListener("keydown", (e) => {
    if (HiveMarkdown.key(e)) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    const t = e.target;
    if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName || ""))) return;
    if (document.querySelector(".overlay")) return; // a dialog is open
    if (e.key === "/") { e.preventDefault(); $("#search").focus(); return; }
    // HV-96: t goes to file, from a repository's code
    if ((e.key === "t" || e.key === "T") && currentHive) {
      const at = codeRef(location.hash);
      if (at !== null) { e.preventDefault(); location.hash = findUrl(currentHive, at || (currentHive.branch() || {}).name || ""); return; }
    }
    // a file's lines (HV-57): L goes to a line, y copies the selection's permanent link
    if (!lineState || !linesTable()) return;
    if (e.key === "l" || e.key === "L") { e.preventDefault(); goToLine(); }
    else if (e.key === "y" && lineState.sel) { e.preventDefault(); copyLineLink(true); }
  });

  function showMe() {
    const link = $("#me-link");
    // HV-129: a node with no key: the header offers an account instead of a profile
    if (!model.me.key) {
      link.innerHTML = "Sign in";
      link.href = "#/";
      link.title = "Make an account on this node, or bring yours back";
      link.dataset.action = "account";
      return;
    }
    delete link.dataset.action;
    link.title = "Your profile";
    link.innerHTML = `<span class="row" style="gap:.4rem">${personAvatar(model.me)}${esc(myName())}</span>`;
    link.href = `#/u/${encodeURIComponent(model.me.id)}`;
    showKeyBanner();
  }

  /**
   * HV-129, the owner's 7B: a Hive key this page made is only on this node
   * until it's backed up, so a banner above every view says so, with the
   * backup one click away, until the backup string was shown (model.backupKey)
   * or the account is held with Viso. "Later" hides it until the next load.
   */
  let keyBannerLater = false;
  function showKeyBanner() {
    const slot = $("#key-banner");
    if (!slot) return;
    // HV-140: this node holds a persona's own account while that persona holds an account moved to it
    if (model.mode === "live" && model.heldHere && model.me.key) {
      slot.hidden = false;
      slot.innerHTML = `<div class="banner key-banner" id="held-banner" role="status">${pip("pip")}
        <div class="key-banner-text"><strong>Your Viso persona holds another account: ${personHtml(model.heldHere.key)}.</strong>
        <div class="small">You moved it to this persona before. This node has the persona's own account instead, because the persona's record didn't come from the network in time. Bring the account here: your node asks to export this key, then to replace it.</div></div>
        <div class="row" style="gap:.4rem"><button class="btn primary" data-action="bring-held">Bring it here</button></div></div>`;
      return;
    }
    const show = model.mode === "live" && !!model.me.key && model.unsavedKey === model.me.key && !(model.account && model.account.kind === "viso") && !keyBannerLater;
    slot.hidden = !show;
    slot.innerHTML = show ? `<div class="banner key-banner" role="status">${pip("pip")}
      <div class="key-banner-text"><strong>Your new Hive key is only on this node.</strong>
      <div class="small">If this node's data is lost, so is the account and every repository it owns. Save its backup string somewhere safe, or hold the account with Viso.</div></div>
      <div class="row" style="gap:.4rem"><button class="btn" data-action="key-banner-later">Later</button><button class="btn primary" data-action="key-banner-backup">Back up your key</button></div></div>` : "";
  }

  window.addEventListener("hashchange", () => { route(true); window.scrollTo(0, 0); });

  // ---- an account for a node that has none (HV-129) ------------------------------

  /**
   * Asked when something needs a key on a node with none (the model's
   * `needKey`): a new Hive key, a Hive key restored from its backup string, or
   * Viso (after reading what Viso will ask, and what it costs). Resolves to
   * { way: "hive" | "restore" | "viso" | "" } ("" for "Not now"), with the
   * `backup` string for a restore. `notice`: what came of the way just tried.
   */
  async function chooseAccount(live, notice) {
    for (;;) {
      const { label } = await dialog({
        title: "An account for this node",
        body: `${notice ? `<p class="small" id="account-notice" style="color:var(--sting)">${esc(notice)}</p>` : ""}
          <p>Hive signs what you do (repositories, pushes, comments, honey) with a key of your own, and this node has none yet. Make an account, or bring yours back:</p>
          <p class="small"><strong>A new Hive key</strong> is made on this node and stays on it. You back it up yourself, as one string.</p>
          <p class="small"><strong>Restore a Hive key</strong> if you have an account already: paste its backup string.</p>
          <p class="small"><strong>Viso</strong> makes the key from your Viso seed, so one backup covers every Freenet app you use with Viso. Signing in again brings back an account you hold with Viso.</p>`,
        labels: ["Not now", "Sign in with Viso", "Restore a Hive key", "New Hive key"],
        layout: "ways", // the owner's order: Viso | New Hive key, then Restore, then Not now
      });
      notice = "";
      if (label === "New Hive key") return { way: "hive" };
      if (label === "Restore a Hive key") {
        const got = await dialog({
          title: "Restore a Hive key",
          body: `<p class="small">Paste your key's backup string (it starts with <code>hive-key-</code>). It becomes this node's Hive key: your repositories, issues and maintainer rights are yours here again.</p>`,
          labels: ["Back", "Restore"], input: "hive-key-…",
        });
        if (got.label === "Restore") return { way: "restore", backup: got.value };
        continue;
      }
      if (label !== "Sign in with Viso") return { way: "" }; // "Not now", or closed
      const no = live.visoUnusable();
      if (no) {
        await dialog({ title: "Sign in with Viso", body: `<p class="small">${esc(no)}</p>`, labels: ["Back"] });
        continue;
      }
      const node = `${location.protocol}//${location.host}`;
      const go = await dialog({
        title: "Sign in with Viso",
        body: `<p class="small">Next comes Viso's page, on your own node. It will say “${esc(node)} wants to know who you are”: that names your node, not Hive, but coming from here it is Hive asking. Pick the persona to use: the one you used before brings that account back, another one is a new account. If you have no persona yet, Viso has you set one up first: then come back here and sign in again.</p>
          <ul class="small" style="padding-left:1.1rem">
            <li>Your Hive key is made from that persona. Your Viso seed brings it back on any node and is its only backup: Hive shows no backup string for this account.</li>
            <li>Whoever has your Viso seed has this account. Viso's page handles the seed, and Viso's author can update that page.</li>
            <li>Your Hive profile will name the persona, for everyone to see.</li>
            <li>You come back to the page you are on now. What you have typed into it isn't kept: copy it first.</li>
          </ul>`,
        labels: ["Back", "Go to Viso"],
      });
      if (go.label !== "Go to Viso") continue;
      toast("Going to Viso…");
      return { way: "viso" };
    }
  }

  /**
   * Step 4: "Hold this account with Viso", from Home's account card or your own profile: what it
   * does and costs, then Viso's page. The answer comes back with the next page
   * load (`finishSwitchNow`).
   */
  async function switchToViso() {
    const no = model.visoUnusable();
    if (no) { await dialog({ title: "Hold this account with Viso", body: `<p class="small">${esc(no)}</p>`, labels: ["Back"] }); return; }
    const node = `${location.protocol}//${location.host}`;
    // HV-162: held with a persona since destroyed in Viso: moved to another one
    const again = !!(model.account && model.account.kind === "viso");
    const go = await dialog({
      title: again ? "Hold with another persona" : "Hold this account with Viso",
      body: `${again ? '<p class="small">Your persona was destroyed in Viso, so its seed no longer brings this account back. Another persona can: the account moves to it, and your profile names it in place of the destroyed one.</p>' : ""}<p class="small">Your Viso seed can bring this account back on any node, in place of a backup string. Next comes Viso's page, on your own node. It will say “${esc(node)} wants to know who you are”: that names your node, not Hive, but coming from here it is Hive asking. Pick a persona that holds no Hive account yet (Viso can make a new one).</p>
        <ul class="small" style="padding-left:1.1rem">
          <li>Your key stays the same: your repositories, issues, maintainer rights and devices don't change.</li>
          <li>Back here, your node asks to export your key. Hive encrypts it with a key only that persona gives this page, and keeps the encrypted copy on the network, in a record of the persona's and in your profile. Signing in with Viso on another node finds it there. A copy once published can't be taken back.</li>
          <li>Whoever has your Viso seed has this account. Viso's page handles the seed, and Viso's author can update that page.</li>
          <li>Your Hive profile will name the persona, for everyone to see.</li>
          ${again ? "" : "<li>Hive stops offering “Back up your key”. A backup string you saved before still works: keep it safe, or destroy it.</li>"}
        </ul>`,
      labels: ["Back", "Go to Viso"],
    });
    if (go.label !== "Go to Viso") return;
    toast("Going to Viso…");
    try { await model.startSwitch(); } catch (e) { toast(e.message, "bad"); }
  }

  /** Step 4: Viso answered "Hold this account with Viso": finished now that the page is up (the keeper asks to export the key). */
  async function finishSwitchNow() {
    toast("Viso answered: holding this account with Viso…");
    try {
      const said = await model.finishSwitch();
      showMe();
      route();
      await dialog({ title: "Held with Viso", body: `<p class="small" id="switch-done">${esc(said)}</p>`, labels: ["Done"] });
    } catch (e) {
      route();
      await dialog({ title: "Not held with Viso", body: `<p class="small" id="switch-failed" style="color:var(--sting)">${esc(e.message)}</p>`, labels: ["Done"] });
    }
  }

  /**
   * Signed in with Viso on a node with no key, and no account moved to that
   * persona was found: the persona's own account, or a link that names the
   * account moved to it (the model's `findAccount`).
   */
  async function findAccount(notice) {
    const { label, value } = await dialog({
      title: "Which account?",
      body: `${notice ? `<p class="small" id="find-notice" style="color:var(--sting)">${esc(notice)}</p>` : ""}
        <p class="small">Hive found no account moved to this persona. If you moved an account you had to Viso (“Hold with Viso”), paste a link to your profile or to one of your repositories: its profile has the copy of its key.</p>
        <p class="small">Otherwise, this persona's own account is used: a new one, if it never had one.</p>`,
      labels: ["Cancel", "Use this persona's account", "Find my account"], input: "a link to your profile or one of your repositories",
    });
    if (label === "Find my account") return { way: "link", text: value || "" };
    if (label === "Use this persona's account") return { way: "new" };
    return { way: "" };
  }

  /**
   * HV-140: Viso answered with a persona: is it the one the user just picked?
   * Anyone who saw the sign-in's address can send an answer, so nothing is
   * made from it (a new account imported, a key exported) until the user says
   * so (the model's `confirmPersona`). The persona is shown from its own
   * record: picture, name and its key's first characters.
   */
  async function confirmPersona(live, { purpose, pk, persona }) {
    toast("Reading the persona Viso answered with…");
    const v = await persona;
    // asked while the page starts: `model` isn't the live one yet, so the key's characters come from `live`
    const chip = personaChip(pk, live.b58), f = v && v.status === "ok" ? v.face : null;
    const badges = f ? personaBadges(f) : "";
    const face = f
      ? `<div class="persona" data-persona="${esc(pk)}"><div class="persona-head">${personaPic(f)}<div class="persona-who"><span class="persona-label">Viso persona</span><strong>${f.name ? esc(f.name) : '<span class="muted">No name</span>'}${chip}</strong></div></div>
          ${f.bio ? `<p class="small persona-bio">${esc(f.bio)}</p>` : ""}${badges ? `<div class="persona-badges">${badges}</div>` : ""}</div>`
      : `<div class="persona" data-persona="${esc(pk)}"><div class="persona-head"><span class="persona-pic" aria-hidden="true">V</span><div class="persona-who"><span class="persona-label">Viso persona</span><strong><span class="muted">${v && v.status === "destroyed" ? "Destroyed in Viso" : "Name not read"}</span>${chip}</strong></div></div>
          <p class="small muted persona-note">${v && v.status === "destroyed" ? "This persona was destroyed in Viso." : "Its record didn't come from the network, so only its key is shown."}</p></div>`;
    const switching = purpose === "switch";
    const { label } = await dialog({
      title: "Is this your persona?",
      body: `<div class="card card-pad" id="persona-confirm" data-persona="${esc(pk)}">${face}</div>
        <p class="small">${switching
          ? "Viso answered with this persona. Go on only if it's the one you just picked in Viso: next your node asks to export your key, and the copy is made for this persona."
          : "Viso signed you in as this persona. Go on only if it's the one you just picked in Viso."}</p>
        <p class="small muted">Anyone who saw the address of your sign-in can send an answer. If this isn't your persona, or you didn't just sign in with Viso, choose “Not my persona”: nothing is ${switching ? "exported" : "made"}.</p>`,
      labels: ["Not my persona", switching ? "Yes, hold it with this persona" : "Yes, that's me"],
    });
    return label === "Yes, hold it with this persona" || label === "Yes, that's me";
  }

  // ---- start: the node if there is one, the demo otherwise ---------------------

  (async () => {
    motionWatch(); // HV-132: reduced motion turned on stops a flying Pip
    // Hive's version (HV-68): versions.js has it from build.zig.zon, "-dev" in a test build
    if (typeof HIVE_APP_VERSION === "string" && HIVE_APP_VERSION) {
      const v = $("#app-version");
      v.textContent = `v${HIVE_APP_VERSION}`;
      v.hidden = false;
    }
    const pill = $("#status");
    $("#search").placeholder = "Open a repository: owner/name";
    if (typeof FreenetClient === "undefined") {
      pill.title = "Opened without a Freenet node: everything here is demo data.";
      HiveTheme.ready();
      showMe();
      route(true);
      return;
    }
    // HV-129: back from Viso's page? Its answer is in this page's query and fragment. The
    // fragment (the key, sealed) leaves the address bar before anything else happens.
    const visoBack = HiveViso.parseReturn(location.search, location.hash);
    if (HiveViso.hasSealed(location.hash)) {
      if (typeof history !== "undefined" && history.replaceState) history.replaceState(null, "", "#/");
      else location.hash = "#/";
    }
    // the view's #/… goes into the address bar, so a reload or a copied link opens it again
    FreenetClient.syncHash();
    pill.textContent = "Connecting…";
    $("#me-link").hidden = true; // nobody yet: the node says who (or that there is no key, HV-129)
    try {
      const client = await FreenetClient.connect({
        // HV-90: no Hive contract's state is ever zero bytes (each empty state is its header
        // line): zero bytes is a contract nobody put a state of its own into yet, "not there"
        emptyIsMissing: true,
        onStatus: (s) => {
          pill.classList.toggle("live", s === "open");
          pill.textContent = s === "open" ? "On Freenet" : s === "connecting" ? "Connecting…" : "Reconnecting…";
          if (s === "open" && offlineHash !== null && offlineHash === location.hash) route();
        },
      });
      const live = new HiveModel.LiveModel(client);
      // a node in local mode hands the keeper's questions to the page
      live.confirm = async (message, labels) => (await dialog({
        title: "Your node asks",
        body: `<p>${esc(message)}</p><p class="muted small">Your node can't show this question itself (it runs in local mode), so this page asks for it.</p>`,
        labels,
      })).label;
      // the light/dark choice lives in the keeper (theme.js): the sandboxed page has no storage
      live.onPrefs = (prefs) => {
        HiveTheme.restore(prefs.theme || null);
        if (homeTabOk(prefs["home-tab"])) homeTabSaved = prefs["home-tab"]; // HV-147: Home's last tab
      };
      HiveTheme.onSave = (theme) => { live.setPref("theme", theme).catch(() => toast("Couldn't save the theme on your node: it lasts until you reload.")); };
      // HV-129: a node with no key reads without one; what needs a key asks how the account is to be held
      live.visoReturn = visoBack;
      live.chooseAccount = (notice) => chooseAccount(live, notice);
      live.findAccount = (notice) => findAccount(notice);
      live.confirmPersona = (asked) => confirmPersona(live, asked);
      live.onAccount = (how) => {
        showMe();
        toast(how === "restored" ? "Your key is back on this node." : "This node has a Hive key now. Back it up from Home.");
      };
      // HV-197: the key in an earlier version of Hive on the node is carried over at the start:
      // a network node asks "Export my key" in its own window, for 60 s
      live.onTakeover = () => {
        pill.textContent = "Moving your key…";
        pill.title = "Your Hive key is in an earlier version of Hive on this node: this version takes it over.";
        toast("Your Hive key is in an earlier version of Hive on this node. Confirm “Export my key” in your node's question within 60 s.");
      };
      model = await initRetrying(live);
      $("#me-link").hidden = false;
      // back from Viso: the view the user left from
      if (model.startPlace && model.startPlace !== location.hash) {
        try { history.replaceState(null, "", model.startPlace); FreenetClient.shareHash(); } catch { location.hash = model.startPlace; }
      }
      if (model.startNotice) toast(model.startNotice);
      model.onNotice = (msg) => toast(msg); // HV-77: background work done (a listing's name refreshed)
      model.onChange = (hive) => { if (currentHive && currentHive.ownerKey === hive.ownerKey && currentHive.name === hive.name) redrawKeepingDrafts(); };
      model.onFill = hiveFill;
      model.onLinks = drawLinksNote; // HV-175
      model.onMe = () => { showMe(); if (!repoOf(location.hash)) route(); }; // Home shows your name too
      pill.classList.add("live");
      pill.textContent = "On Freenet";
      pill.title = "Connected to your node. Repositories are real.";
    } catch (err) {
      $("#me-link").hidden = false;
      HiveTheme.ready();
      HiveTheme.onSave = null;
      pill.textContent = "Demo mode";
      pill.title = `Couldn't reach the node (${err.message}); showing demo data.`;
      toast(`Couldn't reach your node: ${err.message}. Showing demo data.`);
    }
    showMe();
    route(true);
    // HV-129: a sign-in with Viso that came back without a key: asked again, saying why
    if (model.startAsk) model.needKey(model.startAsk).then(() => route(), () => {});
    // HV-129 step 4: back from Viso with "Hold this account with Viso"
    if (model.switchBack) finishSwitchNow();
  })();
})();
