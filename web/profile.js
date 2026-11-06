// Profiles in the browser (BH-10): a person's name, bio and avatar hue, one
// record signed by their key (src/profile.zig). Names are claims: anyone can
// call themselves "Mira", so the page never shows a name without its key.
// Defines one global, BeehiveProfile.
"use strict";

const BeehiveProfile = (() => {
  const HEADER = "beehive-profile-v1";
  const SIG_HEX = 128;
  const MAX_ABOUT = 2048; // src/profile.zig max_about
  const MAX_NAME = 50, MAX_BIO = 300;
  const emptyState = HEADER + "\n";

  /** The unsigned part of a record; byte-identical to profile.zig formatBody. */
  const formatBody = ({ version, about }) => `profile ${version} ${about || "-"}`;

  /** A profile state -> { version, about, line } or null (none). The node only stores checked states. */
  function parseState(text) {
    if (!text || text === emptyState) return null;
    if (!text.startsWith(emptyState)) throw new Error("not a profile");
    const line = text.slice(emptyState.length).replace(/\n$/, "");
    const f = line.split(" ");
    if (f.length !== 4 || f[0] !== "profile" || f[3].length !== SIG_HEX) throw new Error("malformed profile");
    const r = { version: Number(f[1]), about: f[2] === "-" ? "" : f[2], line };
    if (formatBody(r) + " " + f[3] !== line) throw new Error("malformed profile");
    return r;
  }

  // Control characters and line breaks out; runs of spaces collapsed (names), lines kept (bios).
  const cleanName = (s) => s.replace(/[\p{C}\s]+/gu, " ").trim();
  const cleanBio = (s) => s.replace(/\r\n?/g, "\n").replace(/[^\P{C}\n]/gu, "").trim();
  const chars = (s) => [...s].length;

  /** Form fields -> base64 for the record; throws a message for people. */
  function encode({ name = "", bio = "", hue = null }) {
    const obj = {};
    const n = cleanName(name), b = cleanBio(bio);
    if (chars(n) > MAX_NAME) throw new Error(`A name has at most ${MAX_NAME} characters.`);
    if (chars(b) > MAX_BIO) throw new Error(`A bio has at most ${MAX_BIO} characters.`);
    if (n) obj.name = n;
    if (b) obj.bio = b;
    if (hue !== null && hue !== "") {
      const h = Number(hue);
      if (!Number.isInteger(h) || h < 0 || h > 359) throw new Error("The hue is a whole number from 0 to 359.");
      obj.hue = h;
    }
    if (!Object.keys(obj).length) return "";
    const bytes = new TextEncoder().encode(JSON.stringify(obj));
    let bin = "";
    for (const x of bytes) bin += String.fromCharCode(x);
    const b64 = btoa(bin);
    if (b64.length > MAX_ABOUT) throw new Error("That's too long.");
    return b64;
  }

  /** base64 -> { name, bio, hue }. Never throws: a profile is whatever its key signed; fields are cleaned as on input. */
  function decode(b64) {
    const none = { name: "", bio: "", hue: null };
    if (!b64) return none;
    try {
      const obj = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))));
      const str = (v) => (typeof v === "string" ? v : "");
      return {
        name: [...cleanName(str(obj.name))].slice(0, MAX_NAME).join(""),
        bio: [...cleanBio(str(obj.bio))].slice(0, MAX_BIO).join(""),
        hue: Number.isInteger(obj.hue) && obj.hue >= 0 && obj.hue <= 359 ? obj.hue : null,
      };
    } catch {
      return none;
    }
  }

  return { HEADER, emptyState, MAX_NAME, MAX_BIO, formatBody, parseState, encode, decode };
})();
