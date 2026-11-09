// Profiles in the browser (HV-10): a person's name, bio, avatar hue and avatar
// picture (an image shared with Pixie, as "<its key>/image.<ext>"), one
// record signed by their key (src/profile.zig). Names are claims: anyone can
// call themselves "Mira", so the page never shows a name without its key.
// Defines one global, HiveProfile. Needs hive.js (HiveRecords.int, readLines).
"use strict";

const HiveProfile = (() => {
  const HEADER = "hive-profile-v1";
  const SIG_HEX = 128;
  const MAX_ABOUT = 2048; // src/profile.zig max_about
  const MAX_NAME = 50, MAX_BIO = 300;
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

  /** Form fields -> base64 for the record; throws a message for people. */
  function encode({ name = "", bio = "", hue = null, avatar = "" }) {
    const obj = {};
    const n = cleanName(name), b = cleanBio(bio);
    if (n !== squeeze(name)) throw new Error("A name can't have “·”, “…” or “(you)” in it, or be just “you”: Hive puts those next to names.");
    if (chars(n) > MAX_NAME) throw new Error(`A name has at most ${MAX_NAME} characters.`);
    if (chars(b) > MAX_BIO) throw new Error(`A bio has at most ${MAX_BIO} characters.`);
    if (n) obj.name = n;
    if (b) obj.bio = b;
    if (hue !== null && hue !== "") {
      const h = Number(hue);
      if (!Number.isInteger(h) || h < 0 || h > 359) throw new Error("The hue is a whole number from 0 to 359.");
      obj.hue = h;
    }
    const pic = parseAvatarLink(avatar);
    if (pic) obj.avatar = pic;
    if (!Object.keys(obj).length) return "";
    const bytes = new TextEncoder().encode(JSON.stringify(obj));
    let bin = "";
    for (const x of bytes) bin += String.fromCharCode(x);
    const b64 = btoa(bin);
    if (b64.length > MAX_ABOUT) throw new Error("That's too long.");
    return b64;
  }

  /** base64 -> { name, bio, hue, avatar }. Never throws: a profile is whatever its key signed; fields are cleaned as on input. */
  function decode(b64) {
    const none = { name: "", bio: "", hue: null, avatar: null };
    if (!b64) return none;
    try {
      const obj = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))));
      const str = (v) => (typeof v === "string" ? v : "");
      return {
        name: [...cleanName(str(obj.name))].slice(0, MAX_NAME).join(""),
        bio: [...cleanBio(str(obj.bio))].slice(0, MAX_BIO).join(""),
        hue: Number.isInteger(obj.hue) && obj.hue >= 0 && obj.hue <= 359 ? obj.hue : null,
        avatar: typeof obj.avatar === "string" && AVATAR.test(obj.avatar) ? obj.avatar : null,
      };
    } catch {
      return none;
    }
  }

  return { HEADER, emptyState, MAX_NAME, MAX_BIO, AVATAR, formatBody, parseState, parseAvatarLink, cleanName, encode, decode };
})();
