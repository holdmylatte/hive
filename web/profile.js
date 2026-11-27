// Profiles in the browser (HV-10): a person's name, bio, avatar hue and avatar
// picture (an image shared with Pixie, as "<its key>/image.<ext>"), one
// record signed by their key (src/contracts/profile.zig). Names are claims: anyone can
// call themselves "Mira", so the page never shows a name without its key.
// Defines one global, HiveProfile. Needs hive.js (HiveRecords.int, readLines).
"use strict";

const HiveProfile = (() => {
  const HEADER = "hive-profile-v1";
  const SIG_HEX = 128;
  const MAX_ABOUT = 2048; // src/contracts/profile.zig max_about
  const MAX_NAME = 50;
  // A bio has no count of its own (HV-76): it may fill what the record has
  // room for, 2048 base64 characters = 1536 bytes of JSON with the name, hue
  // and avatar. Older pages (1.0.1 and before) cut a bio at 300 characters when showing
  // it; they read the rest of the profile as before.
  const MAX_JSON = MAX_ABOUT / 4 * 3;
  const emptyState = HEADER + "\n";
  // An avatar picture: a public Pixie image, by its contract key and file. The
  // page shows it from the viewer's own node (/v1/contract/web/<key>/<file>),
  // never from a web address, so a profile can't point people's browsers
  // anywhere else.
  const AVATAR = /^[1-9A-HJ-NP-Za-km-z]{32,44}\/image\.[a-z0-9]{2,5}$/;

  /** What someone pasted (Pixie's Raw link, or just "<key>/image.webp") -> "<key>/image.<ext>"; "" for none. Throws a message for people. */
  function parseAvatarLink(text) {
    const t = String(text || "").trim();
    if (!t) return "";
    if (/#k=/.test(t)) throw new Error("That's an encrypted image, which only people with its link can see. Share the picture again in Pixie with Encrypt off.");
    const m = /^(?:[a-z]+:\/\/[^/\s]+)?(?:\/v[12]\/contract\/web\/)?([1-9A-HJ-NP-Za-km-z]{32,44})\/(image\.[a-z0-9]{2,5})(?:[?#].*)?$/i.exec(t);
    if (m) return `${m[1]}/${m[2].toLowerCase()}`;
    if (/\/contract\/web\/[1-9A-HJ-NP-Za-km-z]{32,44}\/?(?:[?#].*)?$/.test(t)) throw new Error("That's the picture's page link. In Pixie, press Raw instead: that link ends in /image.webp.");
    throw new Error("That isn't a Pixie image link. In Pixie, press Raw under your picture and paste what it copies.");
  }

  /** The unsigned part of a record; byte-identical to profile.zig formatBody. */
  const formatBody = ({ version, about }) => `profile ${version} ${about || "-"}`;

  /**
   * A profile state -> { version, about, line } or null (none). The node only
   * stores checked states; a record this page can't read counts as none
   * (HiveRecords.readLines: logged; `strict` throws).
   */
  function parseState(text, strict = false) {
    if (!text || text === emptyState) return null;
    if (!text.startsWith(emptyState)) throw new Error("not a profile");
    const [r = null] = HiveRecords.readLines([text.slice(emptyState.length).replace(/\n$/, "")], parseLine, "profile", strict);
    return r;
  }

  function parseLine(line) {
    const f = line.split(" ");
    if (f.length !== 4 || f[0] !== "profile" || f[3].length !== SIG_HEX) throw new Error("malformed profile");
    const r = { version: HiveRecords.int(f[1]), about: f[2] === "-" ? "" : f[2], line };
    if (formatBody(r) + " " + f[3] !== line) throw new Error("malformed profile");
    return r;
  }

  // Control characters and line breaks out; runs of spaces collapsed (names), lines kept (bios).
  // A name also loses what the page puts next to names (HV-52): the "·" before
  // a key fragment (and dots that look like it), the "…" after one, and "(you)";
  // a name that is just "you" goes too. So "mira · 7Hq3vX…" can't pass for a key.
  const SEPARATORS = /[··᛫•‧∙⋅⸱・･…⋯]|[(（]\s*you\s*[)）]/giu;
  const squeeze = (s) => s.replace(/[\p{C}\s]+/gu, " ").trim();
  const cleanName = (s) => {
    const n = squeeze(squeeze(s).replace(SEPARATORS, " "));
    return /^you$/i.test(n) ? "" : n;
  };
  const cleanBio = (s) => s.replace(/\r\n?/g, "\n").replace(/[^\P{C}\n]/gu, "").trim();
  const chars = (s) => [...s].length;

  const utf8 = (s) => new TextEncoder().encode(s);

  // HV-129: an account held with Viso carries its certificate in its profile:
  // the Viso persona `pk` signed, at `ts`, for the Hive key this profile is
  // of and the nonce `n` (web/viso.js; `base` only when the signature is over
  // another address than Hive's canonical one). A claim like the rest: the
  // page checks the signature before showing anything of it.
  // An account switched to Viso (step 4) adds `app` (the key the persona signed
  // for), `link` (that key's signature over this profile's key) and `copy` (this
  // key's seed, encrypted for it: web/viso.js sealCopy), all three or none.
  const hexOf = (v, n) => typeof v === "string" && v.length === n && /^[0-9a-f]+$/.test(v);
  const COPY = /^c1\.[0-9a-f]{24}\.[0-9a-f]{96}$/;
  const SITE_ADDRESS = /^https?:\/\/[\x21-\x2e\x30-\x3e\x40-\x7e]+\/v1\/contract\/web\/[1-9A-HJ-NP-Za-km-z]{32,50}\/$/;
  const switchedOf = (v) => (hexOf(v.app, 64) && hexOf(v.link, 128) && typeof v.copy === "string" && COPY.test(v.copy) ? { app: v.app, link: v.link, copy: v.copy } : null);
  function cleanViso(v) {
    if (!v || typeof v !== "object" || !hexOf(v.pk, 64) || !hexOf(v.n, 64) || !hexOf(v.sig, 128)) return null;
    if (!Number.isSafeInteger(v.ts) || v.ts <= 0) return null;
    // HV-140: an address a persona signed is a Freenet site's (any node); which site, the page checks (HiveViso.checkCert)
    const base = typeof v.base === "string" && v.base.length <= 200 && SITE_ADDRESS.test(v.base) ? v.base : "";
    const out = { pk: v.pk, nonce: v.n, ts: v.ts, sig: v.sig, base };
    if (v.app !== undefined) { const sw = switchedOf(v); if (!sw) return null; Object.assign(out, sw); }
    return out;
  }
  /** A certificate as the record's JSON keeps it. */
  function visoField(cert) {
    const c = cert && cleanViso({ pk: cert.pk, n: cert.nonce, ts: cert.ts, sig: cert.sig, base: cert.base, ...(cert.app ? { app: cert.app, link: cert.link, copy: cert.copy } : {}) });
    if (!c) return null;
    const out = { pk: c.pk, n: c.nonce, ts: c.ts, sig: c.sig };
    if (c.base) out.base = c.base;
    if (c.app) Object.assign(out, { app: c.app, link: c.link, copy: c.copy });
    return out;
  }
  // HV-129 step 4: the record Viso's app key of a switched account keeps in its
  // own profile: { key (the account it holds), link, copy }. Nothing else is in it.
  // HV-130 step 4: CI runners. A person's profile lists the runners they run
  // (`runners`: their keys, hex); a runner's own profile is its card
  // (`runner`: { owner, label, platforms, open, served }, written and signed by
  // hive-runner with the runner's key, src/runner/card.zig). A runner belongs to
  // a person only when both say so (`runnerLink`): either side alone is a claim.
  const MAX_RUNNERS = 8;
  const MAX_SERVED = 20;
  const PLATFORM = /^[a-z][a-z0-9_-]{0,31}$/;
  const SERVED = /^[1-9A-HJ-NP-Za-km-z]{32,44}\/[a-z0-9][a-z0-9._-]{0,63}$/; // <owner key, base58>/<name>
  const LABEL = /^[\x20-\x21\x23-\x5b\x5d-\x7e]{1,60}$/; // printable ASCII without " and \\
  function cleanRunners(v) {
    if (!Array.isArray(v)) return [];
    const out = [];
    for (const k of v) if (hexOf(k, 64) && !out.includes(k) && out.length < MAX_RUNNERS) out.push(k);
    return out;
  }
  // HV-165: the emails a person commits with, as hashes (never the address: the profile publishes
  // nothing the commits don't). `emailKey` is the hash: the address trimmed of ASCII spaces and its
  // ASCII letters lowercased (git keeps emails as typed), BLAKE3 of "hive-v1 commit-email\n" and it,
  // the first 16 bytes in hex. src/shared/views.zig emailKey matches it byte for byte. A listed
  // email is the person's own claim: the page shows it only for keys tied to a repository.
  const MAX_EMAILS = 8;
  const MAX_EMAIL = 254;
  const EMAIL_KEY = /^[0-9a-f]{32}$/;
  const normEmail = (e) => String(e || "").replace(/^[ \t\r\n]+|[ \t\r\n]+$/g, "").replace(/[A-Z]/g, (c) => c.toLowerCase());
  function emailKey(email) {
    const e = normEmail(email);
    if (!e || e.length > MAX_EMAIL) return "";
    const h = FreenetClient.util.blake3(utf8(`hive-v1 commit-email\n${e}`)).subarray(0, 16);
    let out = "";
    for (const b of h) out += b.toString(16).padStart(2, "0");
    return out;
  }
  function cleanEmails(v) {
    if (!Array.isArray(v)) return [];
    const out = [];
    for (const k of v) if (typeof k === "string" && EMAIL_KEY.test(k) && !out.includes(k) && out.length < MAX_EMAILS) out.push(k);
    return out;
  }
  const uniq = (xs, re, n) => {
    const out = [];
    if (Array.isArray(xs)) for (const x of xs) if (typeof x === "string" && re.test(x) && !out.includes(x) && out.length < n) out.push(x);
    return out;
  };
  // HV-130 step 7: an open runner's limits (hive-runner serve --open): open
  // repositories at a time, vCPU-minutes a day, a job's longest timeout (minutes)
  const LIMITS = { repos: 64, minutes: 100000, timeout: 1440 };
  function cleanLimits(v) {
    if (!v || typeof v !== "object" || Array.isArray(v)) return null;
    const out = {};
    for (const [k, max] of Object.entries(LIMITS)) {
      if (!Number.isInteger(v[k]) || v[k] < 1 || v[k] > max) return null;
      out[k] = v[k];
    }
    return out;
  }
  /** A runner's card as its JSON has it -> { owner (hex or ""), label, platforms, open, limits (or null), served } or null. */
  function cleanCard(v) {
    if (!v || typeof v !== "object" || Array.isArray(v)) return null;
    const open = v.open === true;
    return {
      owner: hexOf(v.owner, 64) ? v.owner : "",
      label: typeof v.label === "string" && LABEL.test(v.label) ? v.label : "",
      platforms: uniq(v.platforms, PLATFORM, 8),
      open,
      limits: open ? cleanLimits(v.limits) : null,
      served: uniq(v.served, SERVED, MAX_SERVED),
    };
  }
  /**
   * Whether a runner is a person's (HV-130): "linked" when the runner's card
   * names the person and the person's profile lists the runner; else why not:
   * "unlisted" (the person's profile doesn't list it), "no-card" (the runner
   * has no card), "no-owner" (its card names nobody), "other-owner" (its card
   * names someone else). Profiles as `decode` gives them, or null.
   */
  function runnerLink(runnerKey, runnerProfile, personKey, personProfile) {
    const listed = !!(personProfile && (personProfile.runners || []).includes(runnerKey));
    const card = runnerProfile && runnerProfile.runner;
    if (!card) return listed ? "no-card" : "unlisted";
    if (!card.owner) return listed ? "no-owner" : "unlisted";
    if (card.owner !== personKey) return listed ? "other-owner" : "unlisted";
    return listed ? "linked" : "unlisted";
  }
  /** The runner's owner when the link holds both ways, else "". `ownerProfile` is the profile of the key its card names. */
  function ownerOfRunner(runnerKey, runnerProfile, ownerProfile) {
    const card = runnerProfile && runnerProfile.runner;
    return card && card.owner && runnerLink(runnerKey, runnerProfile, card.owner, ownerProfile) === "linked" ? card.owner : "";
  }

  function cleanHeld(v) {
    if (!v || typeof v !== "object" || !hexOf(v.key, 64)) return null;
    const sw = switchedOf({ app: "0".repeat(64), link: v.link, copy: v.copy });
    return sw ? { key: v.key, link: sw.link, copy: sw.copy } : null;
  }

  /**
   * Room left in the record for the bio, as the form shows it under the
   * textarea: { used, left } in bytes of the record's JSON (a plain letter
   * is one, an emoji up to four, a line break two), `left` below zero when
   * it's over. Never throws: a field that isn't valid yet counts as written.
   */
  function room({ name = "", bio = "", hue = null, avatar = "", viso = null, runners = [], emails = [] }) {
    // the fields as encode writes them (an empty one isn't written)
    const obj = {}, n = cleanName(name), b = cleanBio(bio);
    if (n) obj.name = n;
    if (b) obj.bio = b;
    if (hue !== null && hue !== "") obj.hue = Number(hue) || 0;
    let pic = "";
    try { pic = parseAvatarLink(avatar); } catch { /* shown by the avatar field */ }
    if (pic) obj.avatar = pic;
    if (visoField(viso)) obj.viso = visoField(viso);
    if (cleanRunners(runners).length) obj.runners = cleanRunners(runners);
    if (cleanEmails(emails).length) obj.emails = cleanEmails(emails);
    const used = utf8(JSON.stringify(obj)).length;
    return { used, left: MAX_JSON - used };
  }

  /** Form fields (and, for an account held with Viso, its certificate) -> base64 for the record; throws a message for people. */
  function encode({ name = "", bio = "", hue = null, avatar = "", viso = null, held = null, runners = [], emails = [], runner = null }) {
    const obj = {};
    if (runner) { // HV-130: a runner's card, alone (hive-runner writes these; the page only for tests)
      const c = cleanCard(runner);
      if (!c) throw new Error("not a runner's card");
      const out = {};
      if (c.owner) out.owner = c.owner;
      if (c.label) out.label = c.label;
      out.platforms = c.platforms;
      out.open = c.open;
      if (c.limits) out.limits = c.limits;
      out.served = c.served;
      return btoa(JSON.stringify({ runner: out }));
    }
    if (held) { // HV-129 step 4: a Viso app key's record of the account it holds, alone
      const h = cleanHeld(held);
      if (!h) throw new Error("not an account's copy");
      return btoa(JSON.stringify({ held: h }));
    }
    const n = cleanName(name), b = cleanBio(bio);
    if (n !== squeeze(name)) throw new Error("A name can't have “·”, “…” or “(you)” in it, or be just “you”: Hive puts those next to names.");
    if (chars(n) > MAX_NAME) throw new Error(`A name has at most ${MAX_NAME} characters.`);
    if (n) obj.name = n;
    if (b) obj.bio = b;
    if (hue !== null && hue !== "") {
      const h = Number(hue);
      if (!Number.isInteger(h) || h < 0 || h > 359) throw new Error("The hue is a whole number from 0 to 359.");
      obj.hue = h;
    }
    const pic = parseAvatarLink(avatar);
    if (pic) obj.avatar = pic;
    if (visoField(viso)) obj.viso = visoField(viso);
    if (runners && runners.length) {
      const rs = cleanRunners(runners);
      if (rs.length !== runners.length) throw new Error(runners.length > MAX_RUNNERS ? `A profile lists at most ${MAX_RUNNERS} runners.` : "That isn't a list of runner keys.");
      obj.runners = rs;
    }
    if (emails && emails.length) { // HV-165
      const es = cleanEmails(emails);
      if (es.length !== emails.length) throw new Error(emails.length > MAX_EMAILS ? `A profile lists at most ${MAX_EMAILS} emails.` : "That isn't a list of email hashes.");
      obj.emails = es;
    }
    if (!Object.keys(obj).length) return "";
    const bytes = utf8(JSON.stringify(obj));
    // never cut: a bio that doesn't fit is refused with how much is over
    const over = bytes.length - MAX_JSON;
    if (over > 0) throw new Error(`Your profile is ${over} character${over === 1 ? "" : "s"} too long: shorten the bio${obj.runners ? ", or list fewer runners" : ""}${obj.emails ? ", or list fewer emails" : ""}.`);
    let bin = "";
    for (const x of bytes) bin += String.fromCharCode(x);
    return btoa(bin);
  }

  /** base64 -> { name, bio, hue, avatar }, `runners` (HV-130: the runner keys a person lists), `emails` (HV-165: hashes of the emails they commit with) and `runner` (a runner's card) if it has them, and `viso` (HV-129: the account's Viso certificate, unchecked) and `held` (a Viso app key's copy of a switched account, unchecked) if it has them. Never throws: a profile is whatever its key signed; fields are cleaned as on input. */
  function decode(b64) {
    const none = { name: "", bio: "", hue: null, avatar: null };
    if (!b64) return none;
    try {
      const obj = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))));
      const str = (v) => (typeof v === "string" ? v : "");
      const out = {
        name: [...cleanName(str(obj.name))].slice(0, MAX_NAME).join(""),
        bio: cleanBio(str(obj.bio)), // as long as the record (MAX_ABOUT) allows
        hue: Number.isInteger(obj.hue) && obj.hue >= 0 && obj.hue <= 359 ? obj.hue : null,
        avatar: typeof obj.avatar === "string" && AVATAR.test(obj.avatar) ? obj.avatar : null,
      };
      const viso = cleanViso(obj.viso);
      if (viso) out.viso = viso;
      const held = cleanHeld(obj.held);
      if (held) out.held = held;
      const runners = cleanRunners(obj.runners);
      if (runners.length) out.runners = runners;
      const emails = cleanEmails(obj.emails); // HV-165
      if (emails.length) out.emails = emails;
      const card = cleanCard(obj.runner);
      if (card) out.runner = card;
      return out;
    } catch {
      return none;
    }
  }

  return { HEADER, emptyState, MAX_NAME, MAX_JSON, MAX_RUNNERS, MAX_SERVED, MAX_EMAILS, MAX_EMAIL, emailKey, normEmail, cleanEmails, AVATAR, formatBody, parseState, parseAvatarLink, cleanName, cleanBio, room, encode, decode, runnerLink, ownerOfRunner };
})();
