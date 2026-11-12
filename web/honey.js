// Honey, Hive's star (HV-15): the honey contract's records (src/contracts/honey.zig).
//
// State: "hive-honey-v1\n", then one line per key, sorted by key:
//   vote <key> <seq> <sig>     unvote <key> <seq> <sig>
// Per key the highest seq wins; at the same seq the unvote; then the smaller
// line. The contract keeps the HONEY_MAX lowest keys (unvotes included), so
// the page shows "N+" once it's full. The count is a hint: anyone can make keys.
// Needs hive.js (HiveRecords.readLines).
"use strict";

const HiveHoney = (() => {
  const HEADER = "hive-honey-v1";
  const MAX = 1000; // src/contracts/honey.zig max_voters
  const SIG_HEX = 128;
  const emptyState = HEADER + "\n";

  /** One line -> { on, key, seq, line }; throws if it isn't a canonical record. */
  function parseLine(line) {
    const f = line.split(" ");
    if (f.length !== 4 || (f[0] !== "vote" && f[0] !== "unvote") || !/^[0-9a-f]{64}$/.test(f[1]) || !/^[1-9][0-9]{0,15}$/.test(f[2]) || !Number.isSafeInteger(Number(f[2])) || !/^[0-9a-f]{128}$/.test(f[3])) throw new Error("malformed honey record");
    return { on: f[0] === "vote", key: f[1], seq: Number(f[2]), line };
  }

  /** A state's records (one per key); an empty or missing state has none. A line this page can't read is skipped (HiveRecords.readLines). */
  function parseState(text, strict = false) {
    if (!text) return [];
    if (!text.startsWith(emptyState)) throw new Error("not a honey state");
    return HiveRecords.readLines(text.slice(emptyState.length).split("\n").filter((l) => l !== ""), parseLine, "honey", strict);
  }

  /** The unsigned part of a vote (on) or an unvote. */
  const formatBody = ({ on, key, seq }) => `${on ? "vote" : "unvote"} ${key} ${seq}`;

  const wins = (a, b) => (a.seq !== b.seq ? a.seq > b.seq : a.on !== b.on ? !a.on : a.line < b.line);

  /** The contract's merge (src/contracts/honey.zig normalize), without signatures: for fakes and tests. */
  function merge(text, add) {
    const best = new Map();
    for (const r of [...parseState(text, true), ...parseState(emptyState + add, true)]) {
      const old = best.get(r.key);
      if (!old || wins(r, old)) best.set(r.key, r);
    }
    const keep = [...best.values()].sort((a, b) => (a.key < b.key ? -1 : 1)).slice(0, MAX);
    return emptyState + keep.map((r) => r.line + "\n").join("");
  }

  /** { count, full, mine }: how many keys give honey, whether the state is full, `me`'s record or null. */
  function summary(records, me) {
    return { count: records.filter((r) => r.on).length, full: records.length >= MAX, mine: records.find((r) => r.key === me) || null };
  }

  return { HEADER, MAX, SIG_HEX, emptyState, parseLine, parseState, formatBody, merge, summary };
})();
