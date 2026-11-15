// Parity chunks (HV-115): the maths of src/shared/parity.zig, byte for byte.
// A chunked push (HV-112) needs every chunk, and a node drops what nobody
// reads, so each group of up to 8 data chunks gets 2 parity chunks, and any
// 2 of a group's chunks can be rebuilt from the rest. A parity chunk's id
// (BLAKE3 of its state) stands in the push's manifest, so this and the Zig
// must make the same bytes: tests/parity_test.js and parity.zig's tests pin
// the same vectors.
//
// The groups (src/shared/chunks.zig): the manifest's `chunk` then `ichunk`
// lines, n data chunks, are cut into ceil(n / 8) groups, as even as possible:
// every group has floor(n / groups) chunks and the first n mod groups have
// one more.
//
// The maths: RAID-6's P and Q over GF(2^8) with the polynomial 0x11d and the
// generator 2. For a group's chunks d0, d1, …, byte by byte:
//
//   P = d0 ^ d1 ^ …            Q = d0 ^ 2·d1 ^ 4·d2 ^ … (2^i·d_i)
//
// A shorter chunk counts as padded with zeros; P and Q are as long as the
// group's longest chunk.
//
// Pure functions on Uint8Arrays. The page uses them (HV-113, web/model.js) to
// rebuild a chunk the network lost and to make a chunked push's parity.
"use strict";

const HiveParity = (() => {
  /** Data chunks in a group at most, and parity chunks per group. */
  const GROUP_DATA = 8, GROUP_PARITY = 2;

  // exp[i] = 2^i (twice over, so two logarithms add without a modulo); log[2^i] = i
  const EXP = new Uint8Array(510), LOG = new Uint8Array(256);
  for (let i = 0, x = 1; i < 510; i++) {
    EXP[i] = x;
    if (i < 255) LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }

  /** a·b in the field. */
  const mul = (a, b) => (a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]]);
  /** 1/a; a isn't 0. */
  const inv = (a) => EXP[255 - LOG[a]];
  /** 2^i: the weight of a group's chunk i in Q. */
  const weight = (i) => EXP[i % 255];
  /** c·x for every byte x. */
  const mulTable = (c) => Uint8Array.from({ length: 256 }, (_, x) => mul(c, x));

  /** How many groups n data chunks are cut into. */
  const groupCount = (n) => Math.ceil(n / GROUP_DATA);

  /** Group g of n data chunks: { first, len }, counting data chunks from 0. */
  function group(n, g) {
    const count = groupCount(n), base = Math.floor(n / count), extra = n % count;
    return { first: g * base + Math.min(g, extra), len: base + (g < extra ? 1 : 0) };
  }

  /** The group data chunk i of n is in. */
  function groupOf(n, i) {
    const count = groupCount(n), base = Math.floor(n / count), extra = n % count;
    const big = extra * (base + 1);
    return i < big ? Math.floor(i / (base + 1)) : extra + Math.floor((i - big) / base);
  }

  /**
   * The two running sums over a group, for chunks of `len` bytes at most.
   * To make parity: add(place, bytes) each data chunk; then p and q are P and
   * Q. To rebuild: add the data chunks still there, addP and addQ if they
   * are, then solve.
   */
  class Acc {
    constructor(len) {
      this.p = new Uint8Array(len);
      this.q = new Uint8Array(len);
    }

    /** The group's data chunk at `place` (0 to 7). */
    add(place, bytes) {
      if (place < 0 || place >= GROUP_DATA || bytes.length > this.p.length) throw new Error("not a chunk of this group");
      const p = this.p, q = this.q, n = bytes.length;
      for (let j = 0; j < n; j++) p[j] ^= bytes[j];
      if (place === 0) for (let j = 0; j < n; j++) q[j] ^= bytes[j];
      else {
        const t = mulTable(weight(place));
        for (let j = 0; j < n; j++) q[j] ^= t[bytes[j]];
      }
    }

    /** The group's P chunk, when rebuilding. */
    addP(bytes) {
      for (let j = 0; j < bytes.length; j++) this.p[j] ^= bytes[j];
    }

    /** The group's Q chunk, when rebuilding. */
    addQ(bytes) {
      for (let j = 0; j < bytes.length; j++) this.q[j] ^= bytes[j];
    }

    /**
     * What's lost, from what was added: the data chunks at places `lost`
     * (ascending, 2 at most), and P and Q when they weren't there.
     * → { data: [bytes…] in the order of `lost`, p, q (null unless lost) };
     * each as long as the group's longest chunk (a data chunk, then zeros:
     * cut it to its length). The results are this object's own two buffers.
     * Throws when more than 2 of the group are lost.
     */
    solve(lost, haveP, haveQ) {
      if (lost.length + (haveP ? 0 : 1) + (haveQ ? 0 : 1) > GROUP_PARITY) throw new Error("more than 2 chunks of the group are lost: parity can't rebuild them");
      const p = this.p, q = this.q, n = p.length;
      if (lost.length === 0) return { data: [], p: haveP ? null : p, q: haveQ ? null : q };
      if (lost.length === 1) {
        const x = lost[0];
        if (haveP) {
          if (haveQ) return { data: [p], p: null, q: null };
          const t = mulTable(weight(x));
          for (let j = 0; j < n; j++) q[j] ^= t[p[j]];
          return { data: [p], p: null, q };
        }
        const t = mulTable(inv(weight(x)));
        for (let j = 0; j < n; j++) {
          q[j] = t[q[j]];
          p[j] ^= q[j];
        }
        return { data: [q], p, q: null };
      }
      const [x, y] = lost;
      if (!(x < y)) throw new Error("the lost chunks' places must ascend");
      const c = inv(weight(x) ^ weight(y));
      const tq = mulTable(c), tp = mulTable(mul(c, weight(y)));
      for (let j = 0; j < n; j++) {
        const dx = tq[q[j]] ^ tp[p[j]];
        q[j] = dx;
        p[j] ^= dx;
      }
      return { data: [q, p], p: null, q: null };
    }
  }

  /** P and Q of a group's data chunks (8 at most): { p, q }, as long as the longest. */
  function make(chunks) {
    const acc = new Acc(chunks.reduce((m, c) => Math.max(m, c.length), 0));
    chunks.forEach((c, i) => acc.add(i, c));
    return { p: acc.p, q: acc.q };
  }

  /**
   * A group made whole: `chunks` are its data chunks in order, null where one
   * is lost; `lens` their lengths (the manifest's); `p` and `q` its parity
   * chunks, null when lost. → { chunks, p, q, rebuilt } with everything
   * there; `rebuilt` lists what was made: places 0 to len - 1 for data
   * chunks, len for P, len + 1 for Q. The caller checks each rebuilt chunk
   * against its id before using it. Throws when more than 2 are lost.
   */
  function rebuild(chunks, lens, p, q) {
    const k = chunks.length;
    const acc = new Acc(lens.reduce((m, n) => Math.max(m, n), 0));
    const lost = [];
    chunks.forEach((c, i) => (c ? acc.add(i, c) : lost.push(i)));
    if (p) acc.addP(p);
    if (q) acc.addQ(q);
    const s = acc.solve(lost, !!p, !!q);
    const out = chunks.slice();
    lost.forEach((place, n) => (out[place] = s.data[n].slice(0, lens[place])));
    const rebuilt = lost.slice();
    if (!p) rebuilt.push(k);
    if (!q) rebuilt.push(k + 1);
    return { chunks: out, p: p || s.p, q: q || s.q, rebuilt };
  }

  return { GROUP_DATA, GROUP_PARITY, mul, weight, groupCount, group, groupOf, Acc, make, rebuild };
})();
