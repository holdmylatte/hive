// Accounts held with Viso (HV-129): a Hive key made from a Viso persona
// (github.com/scobru/viso) instead of on this node. Hive's page sends the
// user to Viso's page on their own node with `connect=v1&key=v1&epk=…`; Viso
// asks which persona to share, derives a secret for this app from it, and
// comes back with the persona's signature in the query and the secret sealed
// to a one-time key of this page in the fragment (`#esk=…`). That secret is
// the Hive key's seed.
// Formats are Viso's (docs/dapp-integration.md, common/src/connect.rs, as
// published in its release 1794929076). The cryptography is the browser's
// own (WebCrypto: Ed25519, X25519, HKDF, AES-GCM); functions that need it
// take `subtle`, so the rest runs anywhere.
// Defines one global, HiveViso. Needs hive.js (HiveRecords: hex).
"use strict";

const HiveViso = (() => {
  const H = HiveRecords;
  const enc = new TextEncoder();

  // Pinned: Viso's site on the network, and the code of a persona's contract
  // (BLAKE3 of ui/contracts/identity_contract.wasm, as Freenet hashes code).
  const SITE = "GzHy3jnEtj26EoGqMsBpoawcY378hK9kp91rTcNYiAac";
  const IDENTITY_CODE = "20ec0599f4b7c9f2e2d0034e26b8195eb2d02b8ccb791643f5751e75e2477a89";
  // What a signature is made over, whatever node the user is on: a persona's
  // answer names the app by address, and a node's host and port aren't part
  // of who signed in.
  const CANONICAL_NODE = "http://127.0.0.1:7509";
  // Keeper lists: a sign-in on its way (the challenge and the one-time private
  // key, while this page is away at Viso's), and which accounts are Viso's.
  const PENDING_LIST = "viso-pending", ACCOUNT_LIST = "account";
  // How long an answer is waited for: Viso may first have the user make a
  // seed and a persona. The one-time key is removed when the answer is read,
  // and never used after this.
  const PENDING_MS = 15 * 60 * 1000;
  const CLOCK_SLACK_MS = 60 * 1000; // Viso's `ts` is this machine's clock too

  const hex64 = (s) => H.isHex(s, 64);
  const SITE_PATH = /^\/v1\/contract\/web\/[1-9A-HJ-NP-Za-km-z]{32,50}\/$/;

  /** `a=b&c=d` (a query without its `?`, a fragment without its `#`) -> Map; a part that isn't URL-encoded text is left out. */
  function fields(text) {
    const out = new Map();
    for (const part of String(text || "").split("&")) {
      const i = part.indexOf("=");
      if (i <= 0) continue;
      try { out.set(decodeURIComponent(part.slice(0, i)), decodeURIComponent(part.slice(i + 1).replace(/\+/g, " "))); } catch { /* not ours */ }
    }
    return out;
  }

  /**
   * What Viso sent back, from the page's own `location.search` and
   * `location.hash`: null (this isn't a return from Viso), { viso: "denied" },
   * { viso: "bad" } (an answer that isn't in Viso's form), or
   * { viso: "ok", pk, sig, challenge, named, nonce, ts, esk }: the persona's
   * key and signature, the challenge it signed (`wd1.<named>.<nonce>`: the
   * app key Viso derived, and our nonce), when, and the sealed secret.
   */
  function parseReturn(search, hash) {
    const q = fields(String(search || "").replace(/^\?/, ""));
    const viso = q.get("viso");
    if (viso === "denied") return { viso: "denied" };
    if (viso !== "ok") return null;
    const pk = q.get("pk"), sig = q.get("sig"), challenge = q.get("challenge") || "", ts = q.get("ts") || "";
    const esk = fields(String(hash || "").replace(/^#/, "")).get("esk") || "";
    const c = /^wd1\.([0-9a-f]{64})\.([0-9a-f]{64})$/.exec(challenge);
    // the box: Viso's one-time X25519 key, then 32 bytes and AES-GCM's 16-byte tag
    if (!hex64(pk) || !H.isHex(sig, 128) || !c || !/^[1-9]\d{0,15}$/.test(ts) || !/^[0-9a-f]{64}\.[0-9a-f]{96}$/.test(esk)) return { viso: "bad", sealed: !!esk };
    return { viso: "ok", pk, sig, challenge, named: c[1], nonce: c[2], ts: Number(ts), esk };
  }

  /** Whether the page's fragment carries a sealed secret (to be taken out of the address bar at once). */
  const hasSealed = (hash) => fields(String(hash || "").replace(/^#/, "")).has("esk");

  // ---- a sign-in on its way: one item of the keeper's `viso-pending` list ----

  // Where the user was (the page's `#/…`), to come back to: URL-encoded with its dots too, so it
  // is one field of the item; one too long to keep (the item has 512 characters) is left out.
  const MAX_PLACE = 300;
  function encodePlace(place) {
    if (typeof place !== "string" || !place.startsWith("#/") || place === "#/") return "";
    let out;
    try { out = encodeURIComponent(place).replace(/\./g, "%2E"); } catch { return ""; } // a lone surrogate
    return out.length <= MAX_PLACE ? out : "";
  }
  function decodePlace(text) {
    if (!text) return "";
    let place;
    try { place = decodeURIComponent(text); } catch { return ""; }
    return place.startsWith("#/") ? place : "";
  }

  /**
   * `purpose` ("new": an account for a node that has none), `time` (unix
   * seconds), `epk` and `priv`: the one-time X25519 pair (raw public key,
   * PKCS8 private key, hex); `place`: the view the user left from (`#/…`), if any.
   */
  function pendingItem({ purpose, time, epk, priv, place = "" }) {
    const at = encodePlace(place);
    return `v1.${purpose}.${time}.${epk}.${priv}${at ? "." + at : ""}`;
  }

  function parsePending(item) {
    const m = /^v1\.([a-z]{1,16})\.(\d{1,12})\.([0-9a-f]{64})\.([0-9a-f]{96})(?:\.([A-Za-z0-9_!~*'()%-]{1,300}))?$/.exec(item);
    return m ? { item, purpose: m[1], time: Number(m[2]), epk: m[3], priv: m[4], place: decodePlace(m[5]) } : null;
  }

  /**
   * The list's text sorted out: `waiting`, the fresh item made for `nonce` (or
   * null; `late` if it is there but too old), and `drop`, what to remove now:
   * everything too old or unreadable.
   */
  function sortPending(text, nonce, nowMs) {
    let waiting = null, late = false;
    const drop = [];
    for (const item of String(text || "").split("\n").filter(Boolean)) {
      const p = parsePending(item);
      if (!p || nowMs - p.time * 1000 > PENDING_MS || p.time * 1000 > nowMs + CLOCK_SLACK_MS) {
        drop.push(item);
        if (p && nonce && p.epk === nonce) late = true;
      } else if (nonce && p.epk === nonce) waiting = p;
    }
    return { waiting, late, drop };
  }

  /** The canonical address of the site at `pathname` (`/v1/contract/web/<id>/`), or null if this page isn't served as one. */
  const canonicalBase = (pathname) => (SITE_PATH.test(pathname) ? CANONICAL_NODE + pathname : null);

  /** Viso's page, asked to sign in: `back` is this page's own address (origin and path), `base` what the persona signs instead. */
  function requestHref({ epk, back, base = null, site = SITE }) {
    const q = [["connect", "v1"], ["key", "v1"], ["epk", epk], ["challenge", epk], ["return", back]];
    if (base) q.push(["base", base]);
    return `/v1/contract/web/${site}/?${q.map(([k, v]) => `${k}=${encodeURIComponent(v)}`).join("&")}`;
  }

  // ---- what a persona signs ----

  const u32le = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b; };
  function u64le(n) {
    const b = new Uint8Array(8), v = new DataView(b.buffer);
    v.setUint32(0, n % 0x100000000, true);
    v.setUint32(4, Math.floor(n / 0x100000000), true);
    return b;
  }
  function cat(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
  }

  /** "whoiam-connect-v1" ‖ pk ‖ u32le len ‖ base ‖ u32le len ‖ challenge ‖ u64le ts (Viso's common/src/connect.rs). */
  function connectMessage(pkHex, base, challenge, ts) {
    const b = enc.encode(base), c = enc.encode(challenge);
    return cat(enc.encode("whoiam-connect-v1"), H.fromHex(pkHex), u32le(b.length), b, u32le(c.length), c, u64le(ts));
  }

  /**
   * What can be told without cryptography: throws a message for people unless
   * `back` (parseReturn's "ok") answers `pending` (parsePending's) in time.
   */
  function checkReturn(back, pending, nowMs) {
    if (!pending || back.nonce !== pending.epk) throw new Error("That answer from Viso isn't for a sign-in this node is waiting for. Start again.");
    if (nowMs - pending.time * 1000 > PENDING_MS) throw new Error("That answer from Viso came too late. Start again.");
    if (back.ts < pending.time * 1000 - CLOCK_SLACK_MS || back.ts > nowMs + CLOCK_SLACK_MS) throw new Error("That answer from Viso wasn't made for this sign-in (its time is off). Start again.");
  }

  // ---- the certificate: the persona's signature, kept so anyone can check it ----
  // { pk, nonce, ts, sig, base }: persona `pk` signed, at `ts`, the challenge
  // `wd1.<the Hive key>.<nonce>` for Hive's canonical address (`base` is "",
  // or the address signed instead by a Viso that doesn't take `base`).

  /** The keeper's `account` item for the Hive key `key`: no spaces, at most 512 characters. */
  function accountItem(key, cert) {
    const item = `viso.${key}.${cert.pk}.${cert.nonce}.${cert.ts}.${cert.sig}.${cert.base || "-"}`;
    if (item.length > 512 || /[^\x21-\x7e]/.test(item)) throw new Error("This node's address is too long to keep with the account.");
    return item;
  }

  /** The certificate kept for `key` in the list's text, or null: the account is a Hive key's. */
  function parseAccount(text, key) {
    for (const item of String(text || "").split("\n")) {
      const m = /^viso\.([0-9a-f]{64})\.([0-9a-f]{64})\.([0-9a-f]{64})\.([1-9]\d{0,15})\.([0-9a-f]{128})\.(-|[\x21-\x7e]{1,200})$/.exec(item);
      if (m && m[1] === key) return { pk: m[2], nonce: m[3], ts: Number(m[4]), sig: m[5], base: m[6] === "-" ? "" : m[6] };
    }
    return null;
  }

  const sameCert = (a, b) => !!a && !!b && a.pk === b.pk && a.nonce === b.nonce && a.ts === b.ts && a.sig === b.sig && (a.base || "") === (b.base || "");

  /** Whether two certificates are of one persona (each sign-in makes a new certificate: another nonce, time and signature). */
  const samePersona = (a, b) => !!a && !!b && a.pk === b.pk;

  /** The bytes a certificate's signature is over, for the Hive key `key` at the site whose canonical address is `canonical`. */
  const certMessage = (key, cert, canonical) => connectMessage(cert.pk, cert.base || canonical, `wd1.${key}.${cert.nonce}`, cert.ts);

  // ---- WebCrypto ----

  const PKCS8_ED25519 = "302e020100300506032b657004220420"; // RFC 8410 PrivateKeyInfo around a 32-byte seed
  const bytesOf = async (p) => new Uint8Array(await p);

  /** Why this page can't sign in with Viso, for people; "" if it can try. */
  function unusable(subtle, host) {
    return subtle ? "" : `Signing in with Viso needs this page opened at your node's own address (http://127.0.0.1:7509/…). At ${host || "this address"} the browser gives a page no cryptography.`;
  }

  /** A one-time X25519 pair: { epk, priv } (hex: the raw public key, the PKCS8 private key). */
  async function makePair(subtle) {
    let pair;
    try { pair = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]); } catch { throw new Error("This browser can't do what Viso's sign-in needs (X25519). Update it, or use a Hive key."); }
    return { epk: H.toHex(await bytesOf(subtle.exportKey("raw", pair.publicKey))), priv: H.toHex(await bytesOf(subtle.exportKey("pkcs8", pair.privateKey))) };
  }

  /** The Ed25519 public key (hex) of a seed (hex). */
  async function publicOf(subtle, seedHex) {
    const priv = await subtle.importKey("pkcs8", H.fromHex(PKCS8_ED25519 + seedHex), { name: "Ed25519" }, true, ["sign"]);
    const x = (await subtle.exportKey("jwk", priv)).x.replace(/-/g, "+").replace(/_/g, "/");
    return H.toHex(Uint8Array.from(atob(x), (c) => c.charCodeAt(0)));
  }

  async function verify(subtle, pkHex, sigHex, message) {
    try {
      const key = await subtle.importKey("raw", H.fromHex(pkHex), { name: "Ed25519" }, false, ["verify"]);
      return await subtle.verify("Ed25519", key, H.fromHex(sigHex), message);
    } catch { return false; } // not a key
  }

  /** The key of the box: HKDF-SHA256(ikm = shared, salt = Viso's one-time key ‖ ours, info = "viso connect v1 app secret"). */
  async function sealKey(subtle, shared, visoEpk, ourEpk) {
    const ikm = await subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
    return bytesOf(subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: cat(visoEpk, ourEpk), info: enc.encode("viso connect v1 app secret") }, ikm, 256));
  }

  /**
   * Opens `esk` (`<Viso's one-time X25519 key>.<ciphertext>`, hex) with our
   * one-time private key: X25519, then AES-256-GCM with twelve zero bytes as
   * the nonce (the key is used once) and the signed challenge as additional
   * data, so a box opens only for the sign-in it was made for. Throws if it
   * doesn't.
   */
  async function open(subtle, esk, privHex, epkHex, challenge) {
    const [theirs, box] = esk.split(".");
    const visoEpk = H.fromHex(theirs);
    const priv = await subtle.importKey("pkcs8", H.fromHex(privHex), { name: "X25519" }, false, ["deriveBits"]);
    const pub = await subtle.importKey("raw", visoEpk, { name: "X25519" }, false, []);
    const shared = await bytesOf(subtle.deriveBits({ name: "X25519", public: pub }, priv, 256));
    const aes = await subtle.importKey("raw", await sealKey(subtle, shared, visoEpk, H.fromHex(epkHex)), "AES-GCM", false, ["decrypt"]);
    return bytesOf(subtle.decrypt({ name: "AES-GCM", iv: new Uint8Array(12), additionalData: enc.encode(challenge) }, aes, H.fromHex(box)));
  }

  /**
   * Reads Viso's answer `back` to `pending`: checks that it is the answer to
   * our request, that the persona signed it (for `canonical`, else for
   * `returned`, this page's own address: a Viso that doesn't take `base`),
   * opens the box, and checks the secret is the key the persona named.
   * -> { seed, key, cert }: the Hive key's seed and public key (hex), and the
   * certificate. Throws a message for people.
   */
  async function finish(subtle, back, pending, { canonical, returned, now = Date.now() }) {
    checkReturn(back, pending, now);
    let base = null;
    for (const b of [canonical, returned]) {
      if (b && base === null && await verify(subtle, back.pk, back.sig, connectMessage(back.pk, b, back.challenge, back.ts))) base = b;
    }
    if (base === null) throw new Error("Viso's answer isn't signed by the persona it names, for this page. Nothing was made.");
    let seed;
    try { seed = H.toHex(await open(subtle, back.esk, pending.priv, pending.epk, back.challenge)); } catch { throw new Error("The key Viso sent couldn't be opened: it wasn't sealed for this sign-in. Nothing was made."); }
    let key = "";
    try { if (hex64(seed)) key = await publicOf(subtle, seed); } catch { /* not a seed */ }
    if (key !== back.named) throw new Error("The key Viso sent isn't the one its persona signed for. Nothing was made.");
    return { seed, key, cert: { pk: back.pk, nonce: back.nonce, ts: back.ts, sig: back.sig, base: base === canonical ? "" : base } };
  }

  /** Whether `cert` is a persona's signature naming the Hive key `key`, for the site at `canonical`. */
  const checkCert = (subtle, key, cert, canonical) => verify(subtle, cert.pk, cert.sig, certMessage(key, cert, canonical));

  return {
    SITE, IDENTITY_CODE, CANONICAL_NODE, PENDING_LIST, ACCOUNT_LIST, PENDING_MS,
    parseReturn, hasSealed, pendingItem, parsePending, sortPending, canonicalBase, requestHref,
    connectMessage, checkReturn, accountItem, parseAccount, sameCert, samePersona, certMessage,
    unusable, makePair, publicOf, verify, sealKey, open, finish, checkCert,
  };
})();
