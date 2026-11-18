// A repository's board of open runners (HV-130 step 2): the `ci-board`
// contract's records, src/shared/ciboard.zig's twin. Both run the vectors in
// src/shared/testdata/ci_board_vectors.json (tests/ciboard_test.js).
//
//   params   the hive's params (owner key ‖ name), as its `hive` contract's
//   runner <key> <seq> <platforms> <nonce> <sig>
//   leave <key> <seq> <nonce> <sig>
//
// Per key the highest seq wins, then `leave`, then the smaller line. The
// `runner` winners with the lowest work hashes stay (BLAKE3 of the params ‖
// the unsigned part; 20 zero bits needed), at most 64; `leave` winners fill
// the room left. Signed by the runner's key over "hive-v1 ci-board <params
// hex>\n" ‖ the unsigned part. The contract checks signatures and work; the
// page reads what the node holds (as shards.js), and `hasWork` checks a
// line's work when it matters. Needs freenet.js for BLAKE3.
"use strict";

const HiveCIBoard = (() => {
  const KIND = "ci-board"; // the Freenet module, and the signature domain's type
  const HEADER = "hive-ci-board-v1";
  const EMPTY = HEADER + "\n";
  const MAX_RUNNERS = 64, DIFFICULTY = 20, MAX_PLATFORMS = 8, MAX_PLATFORM = 32;
  const MAX_INT = Number.MAX_SAFE_INTEGER;
  const enc = new TextEncoder();
  const isHex = (s, n) => typeof s === "string" && s.length === n && /^[0-9a-f]*$/.test(s);
  const toHex = (bytes) => Array.from(bytes, (x) => x.toString(16).padStart(2, "0")).join("");
  const fromHex = (s) => Uint8Array.from(s.match(/../g) || [], (h) => parseInt(h, 16));
  const validPlatform = (s) => /^[a-z][a-z0-9_-]{0,31}$/.test(s);
  /** A number field: decimal, no leading zeros, at most 2^53 − 1; null if not. */
  const int = (s) => (/^(0|[1-9][0-9]{0,15})$/.test(s) && Number(s) <= MAX_INT ? Number(s) : null);
  const bytesOf = (params) => (typeof params === "string" ? fromHex(params) : Uint8Array.from(params));

  /** The unsigned part of a record (ciboard.zig formatBody). */
  const formatBody = (b) => (b.kind === "leave" ? `leave ${b.key} ${b.seq} ${b.nonce || 0}` : `runner ${b.key} ${b.seq} ${b.platforms.join(",")} ${b.nonce || 0}`);

  /** The work hash (hex) of an unsigned part on board `params` (bytes or hex). */
  const workId = (params, unsigned) => toHex(FreenetClient.util.blake3(FreenetClient.util.concatBytes(bytesOf(params), enc.encode(unsigned))));

  /** Leading zero bits of a hash (hex). */
  function work(idHex) {
    let n = 0;
    for (let i = 0; i < idHex.length; i += 2) {
      const x = parseInt(idHex.slice(i, i + 2), 16);
      if (x !== 0) return n + Math.clz32(x) - 24;
      n += 8;
    }
    return n;
  }

  /** One line of board `params` -> { kind, key, seq, platforms, nonce, sig, line, rank }; throws if it isn't a canonical record. */
  function parseLine(params, line) {
    const bad = () => { throw new Error("malformed ci-board record"); };
    const f = line.split(" ");
    const kind = f[0];
    if ((kind === "runner" && f.length !== 6) || (kind === "leave" && f.length !== 5) || (kind !== "runner" && kind !== "leave")) bad();
    const sig = f[f.length - 1], key = f[1], seq = int(f[2]), nonce = int(f[f.length - 2]);
    if (!isHex(sig, 128) || !isHex(key, 64) || !seq || nonce === null) bad();
    let platforms = [];
    if (kind === "runner") {
      platforms = f[3].split(",");
      if (platforms.length > MAX_PLATFORMS || !platforms.every(validPlatform)) bad();
      for (let i = 1; i < platforms.length; i++) if (!(platforms[i - 1] < platforms[i])) bad();
    }
    const body = { kind, key, seq, platforms, nonce };
    const unsigned = formatBody(body);
    if (unsigned + " " + sig !== line) bad();
    return { ...body, sig, line, rank: workId(params, unsigned) };
  }

  /** A state's records; an empty or missing state has none. A line this page can't read is skipped, unless `strict`. */
  function parseState(params, text, strict = false) {
    if (!text) return [];
    if (!text.startsWith(EMPTY)) throw new Error("not a ci-board state");
    const out = [];
    for (const l of text.slice(EMPTY.length).split("\n")) {
      if (l === "") continue;
      try { out.push(parseLine(params, l)); } catch (e) { if (strict) throw e; }
    }
    return out;
  }

  /** The line has the board's proof of work. */
  const hasWork = (rec, bits = DIFFICULTY) => work(rec.rank) >= bits;

  const lessLine = (a, b) => (a.line < b.line ? -1 : a.line > b.line ? 1 : 0);
  /** Of two records of one key, which wins: the higher seq, then `leave`, then the smaller line. */
  const wins = (a, b) => (a.seq !== b.seq ? a.seq > b.seq : a.kind !== b.kind ? a.kind === "leave" : a.line < b.line);
  const byRank = (a, b) => (a.rank < b.rank ? -1 : a.rank > b.rank ? 1 : lessLine(a, b));

  /** The contract's merge (ciboard.zig normalize), without signatures or work: per key the winner, runners by rank first, at most `cap`; leaves in the room left; sorted by line. */
  function normalize(records, cap = MAX_RUNNERS) {
    const best = new Map();
    for (const r of records) {
      const b = best.get(r.key);
      if (!b || wins(r, b)) best.set(r.key, r);
    }
    const winners = [...best.values()];
    const live = winners.filter((r) => r.kind === "runner").sort(byRank).slice(0, cap);
    const gone = winners.filter((r) => r.kind === "leave").sort(byRank).slice(0, cap - live.length);
    return [...live, ...gone].sort(lessLine);
  }

  /** A state with `add` (lines) merged in, as the contract would: for fakes and tests. */
  function merge(params, text, add) {
    return EMPTY + normalize([...parseState(params, text, true), ...parseState(params, EMPTY + add, true)]).map((r) => r.line + "\n").join("");
  }

  /** The runners on the board: { key, platforms, seq } for each `runner` winner (leaves aren't runners). */
  const runners = (records) => records.filter((r) => r.kind === "runner").map((r) => ({ key: r.key, platforms: r.platforms, seq: r.seq }));

  /** What a runner signs: "hive-v1 ci-board <params hex>\n" ‖ the unsigned part. */
  const signedMessage = (params, unsigned) => `hive-v1 ${KIND} ${toHex(bytesOf(params))}\n${unsigned}`;

  /** `body` stamped with the board's proof of work (a few seconds, in slices; for tests and fakes: runners stamp natively). */
  async function stamp(params, body, bits = DIFFICULTY) {
    const SLICE = 4000;
    const p = bytesOf(params);
    for (let from = 0; ; from += SLICE) {
      const b = { ...body };
      for (b.nonce = from; b.nonce < from + SLICE; b.nonce++) if (work(workId(p, formatBody(b))) >= bits) return b;
      await new Promise((r) => setTimeout(r, 0));
    }
  }

  return { KIND, HEADER, EMPTY, MAX_RUNNERS, DIFFICULTY, MAX_PLATFORMS, MAX_PLATFORM, formatBody, workId, work, parseLine, parseState, hasWork, normalize, merge, runners, signedMessage, stamp };
})();
