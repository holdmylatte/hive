//! Parity chunks (HV-115): a chunked push (chunks.zig) needs every chunk, and
//! a node drops what nobody reads, so each group of up to 8 data chunks gets
//! 2 parity chunks, and any 2 of the group's chunks can be rebuilt from the
//! rest. The manifest's `parity` lines and the group rule: chunks.zig. Here:
//! the maths, and rebuilding a group's lost chunks from the ones still there.
//! web/parity.js is the maths' twin: both must make the same bytes, because a
//! parity chunk's id (BLAKE3 of its state) stands in the manifest.
//!
//! **The maths** is RAID-6's P and Q (H. P. Anvin, "The mathematics of
//! RAID-6"): bytes are elements of GF(2^8) with the polynomial
//! x^8 + x^4 + x^3 + x^2 + 1 (0x11d) and the generator 2. For a group's data
//! chunks d0, d1, … d(k-1), k ≤ 8, byte by byte:
//!
//!     P = d0 ⊕ d1 ⊕ … ⊕ d(k-1)
//!     Q = 2^0·d0 ⊕ 2^1·d1 ⊕ … ⊕ 2^(k-1)·d(k-1)
//!
//! A chunk shorter than the group's longest counts as padded with zeros; P
//! and Q are as long as the longest. Frozen with the manifest's format.
//!
//! **Rebuilding**, when the lost chunks are known (each chunk is checked
//! against its id, so this is erasure decoding). With A the ⊕ of the data
//! chunks still there and B the same with Q's weights:
//!
//!   - one data chunk x, P there:        dx = P ⊕ A
//!   - one data chunk x, only Q there:   dx = (Q ⊕ B) / 2^x
//!   - two data chunks x < y, P and Q:   dx = ((Q ⊕ B) ⊕ 2^y·(P ⊕ A)) / (2^x ⊕ 2^y),
//!                                       dy = (P ⊕ A) ⊕ dx
//!   - a lost P or Q is computed again from the data, once that's whole.
//!
//! Three or more of a group lost can't be rebuilt.
//!
//! Memory: two buffers of the group's longest chunk (`Acc`), and one chunk
//! at a time passing through them: never a whole group.

const std = @import("std");
const freenet = @import("freenet");
const chunks = @import("chunks");

const Allocator = std.mem.Allocator;

// ---- GF(2^8), polynomial 0x11d, generator 2 ------------------------------------------

/// exp[i] = 2^i, for i up to 509 so two logarithms add without a modulo.
const exp_table: [510]u8 = blk: {
    @setEvalBranchQuota(10_000);
    var t: [510]u8 = undefined;
    var x: u16 = 1;
    for (0..510) |i| {
        t[i] = @intCast(x);
        x <<= 1;
        if (x & 0x100 != 0) x ^= 0x11d;
    }
    break :blk t;
};

/// log[2^i] = i, for 1 to 255 (log[0] is unused).
const log_table: [256]u8 = blk: {
    var t: [256]u8 = @splat(0);
    for (0..255) |i| t[exp_table[i]] = @intCast(i);
    break :blk t;
};

/// a·b in the field.
pub fn mul(a: u8, b: u8) u8 {
    if (a == 0 or b == 0) return 0;
    return exp_table[@as(usize, log_table[a]) + log_table[b]];
}

/// 1/a; a isn't 0.
fn inv(a: u8) u8 {
    std.debug.assert(a != 0);
    return exp_table[255 - @as(usize, log_table[a])];
}

/// 2^i: the weight of a group's chunk `i` in Q.
pub fn weight(i: usize) u8 {
    return exp_table[i % 255];
}

/// c·x for every byte x.
fn mulTable(c: u8) [256]u8 {
    var t: [256]u8 = undefined;
    for (&t, 0..) |*o, x| o.* = mul(c, @intCast(x));
    return t;
}

// ---- P and Q, a chunk at a time ---------------------------------------------------------

pub const Solved = struct {
    /// the lost data chunks, in the order given, each as long as the buffers
    /// (the chunk, then zeros: cut it to its length)
    data: [2]?[]u8 = .{ null, null },
    /// P and Q, when they were lost
    p: ?[]u8 = null,
    q: ?[]u8 = null,
};

/// The two running sums over a group. To make parity: `add` each data chunk;
/// then `p` and `q` are P and Q. To rebuild: `add` the data chunks still
/// there, `addP` and `addQ` if they are, then `solve`.
pub const Acc = struct {
    p: []u8,
    q: []u8,

    /// For chunks of `len` bytes at most.
    pub fn init(gpa: Allocator, len: usize) Allocator.Error!Acc {
        const p = try gpa.alloc(u8, len);
        errdefer gpa.free(p);
        const q = try gpa.alloc(u8, len);
        @memset(p, 0);
        @memset(q, 0);
        return .{ .p = p, .q = q };
    }

    pub fn deinit(acc: Acc, gpa: Allocator) void {
        gpa.free(acc.p);
        gpa.free(acc.q);
    }

    /// For the next group.
    pub fn reset(acc: Acc) void {
        @memset(acc.p, 0);
        @memset(acc.q, 0);
    }

    /// The group's data chunk `place` (0 to 7): its bytes into both sums.
    pub fn add(acc: Acc, place: usize, bytes: []const u8) void {
        std.debug.assert(place < chunks.group_data and bytes.len <= acc.p.len);
        for (acc.p[0..bytes.len], bytes) |*o, b| o.* ^= b;
        if (place == 0) {
            for (acc.q[0..bytes.len], bytes) |*o, b| o.* ^= b;
        } else {
            const t = mulTable(weight(place));
            for (acc.q[0..bytes.len], bytes) |*o, b| o.* ^= t[b];
        }
    }

    /// The group's P chunk, when rebuilding.
    pub fn addP(acc: Acc, bytes: []const u8) void {
        std.debug.assert(bytes.len <= acc.p.len);
        for (acc.p[0..bytes.len], bytes) |*o, b| o.* ^= b;
    }

    /// The group's Q chunk, when rebuilding.
    pub fn addQ(acc: Acc, bytes: []const u8) void {
        std.debug.assert(bytes.len <= acc.q.len);
        for (acc.q[0..bytes.len], bytes) |*o, b| o.* ^= b;
    }

    /// What's lost, from what was added: the data chunks at places `lost`
    /// (ascending), and P and Q when they weren't there (`have_p`, `have_q`).
    /// The results are the two buffers themselves. error.TooManyLost when
    /// more than 2 of the group are lost.
    pub fn solve(acc: Acc, lost: []const usize, have_p: bool, have_q: bool) error{TooManyLost}!Solved {
        if (lost.len + @intFromBool(!have_p) + @intFromBool(!have_q) > chunks.group_parity) return error.TooManyLost;
        switch (lost.len) {
            // the sums are P and Q themselves
            0 => return .{ .p = if (have_p) null else acc.p, .q = if (have_q) null else acc.q },
            1 => {
                const x = lost[0];
                if (have_p) {
                    // p is the chunk; a lost Q is the data's sum plus the chunk's share
                    if (have_q) return .{ .data = .{ acc.p, null } };
                    const t = mulTable(weight(x));
                    for (acc.q, acc.p) |*o, d| o.* ^= t[d];
                    return .{ .data = .{ acc.p, null }, .q = acc.q };
                }
                // q is 2^x times the chunk; the lost P is the data's sum plus the chunk
                const t = mulTable(inv(weight(x)));
                for (acc.q, acc.p) |*o, *p| {
                    o.* = t[o.*];
                    p.* ^= o.*;
                }
                return .{ .data = .{ acc.q, null }, .p = acc.p };
            },
            2 => {
                const x = lost[0];
                const y = lost[1];
                std.debug.assert(x < y);
                const c = inv(weight(x) ^ weight(y));
                const tq = mulTable(c);
                const tp = mulTable(mul(c, weight(y)));
                for (acc.q, acc.p) |*o, *p| {
                    const dx = tq[o.*] ^ tp[p.*];
                    o.* = dx;
                    p.* ^= dx;
                }
                return .{ .data = .{ acc.q, acc.p } };
            },
            else => unreachable,
        }
    }
};

// ---- rebuilding a group's lost chunks -----------------------------------------------

/// How a group's chunks are read: the helper's fetch, `git hive reseed`, a test.
pub const Reader = struct {
    ptr: *anyopaque,
    /// The bytes of chunk `piece`, already checked against its id and length;
    /// null when it isn't there. Allocated from `a`, which is freed before
    /// the next read.
    readFn: *const fn (ptr: *anyopaque, a: Allocator, piece: chunks.Piece) anyerror!?[]const u8,
};

/// One chunk of a group, by its place: 0 to len - 1 a data chunk, len the
/// group's P, len + 1 its Q.
pub const Rebuilt = struct {
    place: usize,
    piece: chunks.Piece,
    /// the chunk's bytes: they make the state that hashes to `piece.id`
    bytes: []const u8,
};

pub const Outcome = union(enum) {
    /// every lost chunk of the group (none, when nothing was lost), from memory `keep` gave
    rebuilt: []const Rebuilt,
    /// more than 2 are lost: the places of the first 3 found missing
    lost: []const usize,
    /// a rebuilt chunk doesn't hash to its id: the parity listed isn't this data's
    mismatch,
};

/// Reads group `g` of manifest `m` (which lists parity) a chunk at a time and
/// rebuilds what's lost. Every rebuilt chunk is checked against its id.
/// `keep` holds two buffers of the group's longest chunk, which the results
/// point into; `scratch` one chunk and its state, and is reset here.
pub fn repairGroup(keep: Allocator, scratch: *std.heap.ArenaAllocator, m: chunks.Manifest, g: usize, reader: Reader) !Outcome {
    std.debug.assert(m.parity.len > 0);
    const gr = chunks.group(m.dataCount(), g);
    const acc: Acc = try .init(keep, @intCast(m.groupLen(g)));
    var lost: std.ArrayList(usize) = .empty;
    for (0..gr.len + chunks.group_parity) |place| {
        _ = scratch.reset(.free_all);
        const bytes = try reader.readFn(reader.ptr, scratch.allocator(), pieceAt(m, g, place)) orelse {
            try lost.append(keep, place);
            if (lost.items.len > chunks.group_parity) return .{ .lost = lost.items };
            continue;
        };
        if (place < gr.len) acc.add(place, bytes) else if (place == gr.len) acc.addP(bytes) else acc.addQ(bytes);
    }
    var data_lost: usize = 0;
    for (lost.items) |place| data_lost += @intFromBool(place < gr.len);
    const have_p = std.mem.indexOfScalar(usize, lost.items, gr.len) == null;
    const have_q = std.mem.indexOfScalar(usize, lost.items, gr.len + 1) == null;
    const solved = acc.solve(lost.items[0..data_lost], have_p, have_q) catch unreachable; // 2 lost at most, by the loop above
    var out: std.ArrayList(Rebuilt) = .empty;
    for (lost.items, 0..) |place, i| {
        const piece = pieceAt(m, g, place);
        const buf = if (place < gr.len) solved.data[i].? else if (place == gr.len) solved.p.? else solved.q.?;
        const bytes = buf[0..@intCast(piece.len)];
        _ = scratch.reset(.free_all);
        const state = try chunks.buildState(scratch.allocator(), bytes);
        if (!std.mem.eql(u8, &freenet.types.blake3(&.{state}), &piece.id)) return .mismatch;
        try out.append(keep, .{ .place = place, .piece = piece, .bytes = bytes });
    }
    _ = scratch.reset(.free_all);
    return .{ .rebuilt = out.items };
}

/// The chunk at `place` of group `g`: see `Rebuilt`.
pub fn pieceAt(m: chunks.Manifest, g: usize, place: usize) chunks.Piece {
    const gr = chunks.group(m.dataCount(), g);
    return if (place < gr.len) m.data(gr.first + place) else m.parity[g * chunks.group_parity + (place - gr.len)];
}

/// What a person calls the chunk at `place` of group `g`: "chunk 7 of 53"
/// (the bundle's, as a fetch counts them), "index chunk 1 of 2", "parity
/// chunk 3 of 14".
pub fn nameAt(gpa: Allocator, m: chunks.Manifest, g: usize, place: usize) Allocator.Error![]const u8 {
    const gr = chunks.group(m.dataCount(), g);
    if (place >= gr.len) return std.fmt.allocPrint(gpa, "parity chunk {d} of {d}", .{ g * chunks.group_parity + (place - gr.len) + 1, m.parity.len });
    const i = gr.first + place;
    if (i < m.chunks.len) return std.fmt.allocPrint(gpa, "chunk {d} of {d}", .{ i + 1, m.chunks.len });
    return std.fmt.allocPrint(gpa, "index chunk {d} of {d}", .{ i - m.chunks.len + 1, m.ichunks.len });
}

// ---- tests ------------------------------------------------------------------------------

const testing = std.testing;

/// A bundle header as git writes one (HV-141: readers check it line by line).
const test_header = "# v2 git bundle\n563842c21154856dbef8b0b1f08f5c4dbc168695 x\n\n";

test "the field: 0x11d with generator 2" {
    try testing.expectEqual(@as(u8, 1), exp_table[0]);
    try testing.expectEqual(@as(u8, 2), exp_table[1]);
    try testing.expectEqual(@as(u8, 0x1d), exp_table[8]); // x^8 = x^4 + x^3 + x^2 + 1
    try testing.expectEqual(@as(u8, 0x8e), exp_table[254]); // 1/2
    try testing.expectEqual(@as(u8, 1), exp_table[255]); // 2 generates all 255
    var seen: [256]bool = @splat(false);
    for (0..255) |i| {
        try testing.expect(!seen[exp_table[i]]);
        seen[exp_table[i]] = true;
    }
    try testing.expect(!seen[0]);
    try testing.expectEqual(@as(u8, 0), mul(0, 0x53));
    try testing.expectEqual(@as(u8, 0x53), mul(1, 0x53));
    try testing.expectEqual(@as(u8, 0x1d), mul(0x80, 2));
    try testing.expectEqual(@as(u8, 0x01), mul(0x8e, 2));
    try testing.expectEqual(@as(u8, 0x8f), mul(0x53, 0xca)); // pinned: web/parity.js gives the same
    for (1..256) |a| try testing.expectEqual(@as(u8, 1), mul(@intCast(a), inv(@intCast(a))));
    for (0..8) |i| try testing.expectEqual(@as(u8, 1) << @intCast(i), weight(i));
}

/// The pinned group's chunk `i` (web/parity.js's test makes the same): `len` bytes.
fn testChunk(gpa: Allocator, i: usize, len: usize) ![]u8 {
    const out = try gpa.alloc(u8, len);
    for (out, 0..) |*o, j| o.* = @truncate(i * 31 + j * 7 + (j >> 3) * (i + 1) + 1);
    return out;
}

/// The pinned group's chunk lengths: 8 chunks, the longest not first, a short last one.
const test_lens = [_]usize{ 1000, 1000, 1024, 1000, 1, 1000, 999, 37 };

fn sha256Hex(bytes: []const u8) [64]u8 {
    var sum: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &sum, .{});
    return std.fmt.bytesToHex(sum, .lower);
}

test "P and Q of the pinned groups (web/parity.js makes the same bytes)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // by hand: three chunks, "hive", 00 ff 80 01 1d and 8e
    {
        const acc: Acc = try .init(a, 5);
        acc.add(0, "hive");
        acc.add(1, &.{ 0x00, 0xff, 0x80, 0x01, 0x1d });
        acc.add(2, &.{0x8e});
        try testing.expectEqualStrings("e696f6641d", &std.fmt.bytesToHex(acc.p[0..5].*, .lower));
        try testing.expectEqualStrings("6a8a6b673a", &std.fmt.bytesToHex(acc.q[0..5].*, .lower));
    }
    // 8 chunks of unequal length
    const acc: Acc = try .init(a, 1024);
    for (test_lens, 0..) |len, i| acc.add(i, try testChunk(a, i, len));
    try testing.expectEqualStrings("2c133efbc686c792cd1740392dd524526658795ac08df3ef7f7ece0bc1c0ba92", &sha256Hex(acc.p));
    try testing.expectEqualStrings("c0444f3da2651eec068a97db0bd37a901b6cffd5c7b626c72b6cd20c54756e0a", &sha256Hex(acc.q));
}

test "every loss of one or two of a group's ten is rebuilt; three aren't" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_]usize{ 8, 5, 2, 1 }) |k| {
        var data: [8][]u8 = undefined;
        var longest: usize = 0;
        for (0..k) |i| {
            data[i] = try testChunk(a, i, test_lens[i]);
            longest = @max(longest, test_lens[i]);
        }
        const whole: Acc = try .init(a, longest);
        for (0..k) |i| whole.add(i, data[i]);
        // every set of 1 or 2 of the k + 2 places
        for (0..k + 2) |first| for (first..k + 2) |second| {
            const acc: Acc = try .init(a, longest);
            var lost: std.ArrayList(usize) = .empty;
            for (0..k) |i| {
                if (i == first or i == second) try lost.append(a, i) else acc.add(i, data[i]);
            }
            const have_p = first != k and second != k;
            const have_q = first != k + 1 and second != k + 1;
            if (have_p) acc.addP(whole.p);
            if (have_q) acc.addQ(whole.q);
            const s = try acc.solve(lost.items, have_p, have_q);
            for (lost.items, 0..) |i, n| {
                try testing.expectEqualSlices(u8, data[i], s.data[n].?[0..data[i].len]);
                for (s.data[n].?[data[i].len..]) |pad| try testing.expectEqual(@as(u8, 0), pad);
            }
            try testing.expectEqual(lost.items.len < 2, s.data[1] == null);
            try testing.expectEqual(have_p, s.p == null);
            try testing.expectEqual(have_q, s.q == null);
            if (s.p) |p| try testing.expectEqualSlices(u8, whole.p, p);
            if (s.q) |q| try testing.expectEqualSlices(u8, whole.q, q);
        };
        const acc: Acc = try .init(a, longest);
        try testing.expectError(error.TooManyLost, acc.solve(&.{0}, false, false));
        if (k >= 2) try testing.expectError(error.TooManyLost, acc.solve(&.{ 0, 1 }, true, false));
        if (k >= 3) try testing.expectError(error.TooManyLost, acc.solve(&.{ 0, 1, 2 }, true, true));
    }
}

/// A test's chunks by id: `repairGroup`'s reader.
const TestStore = struct {
    map: std.AutoHashMapUnmanaged([32]u8, []const u8) = .empty,
    reads: usize = 0,

    fn read(ptr: *anyopaque, a: Allocator, piece: chunks.Piece) anyerror!?[]const u8 {
        const s: *TestStore = @ptrCast(@alignCast(ptr));
        s.reads += 1;
        const bytes = s.map.get(piece.id) orelse return null;
        return try a.dupe(u8, bytes);
    }

    fn reader(s: *TestStore) Reader {
        return .{ .ptr = s, .readFn = read };
    }
};

test "a group's lost chunks rebuilt from a manifest: checked against their ids, named" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    // 9 bundle chunks and 2 of the index: groups of 6 and 5 (the second: 3 of the bundle's, the index's 2)
    var store: TestStore = .{};
    var pieces: std.ArrayList(chunks.Piece) = .empty;
    var bytes_of: std.ArrayList([]const u8) = .empty;
    const lens = [_]usize{ 64, 64, 64, 64, 64, 64, 64, 64, 9, 64, 20 };
    var bundle_len: u64 = 0;
    for (lens, 0..) |len, i| {
        const bytes = try testChunk(a, i + 3, len);
        if (i == 0) @memcpy(bytes[0 .. test_header.len + 1], test_header ++ "P"); // the bundle starts with its header
        const id = freenet.types.blake3(&.{try chunks.buildState(a, bytes)});
        try pieces.append(a, .{ .id = id, .len = len });
        try bytes_of.append(a, bytes);
        try store.map.put(a, id, bytes);
        if (i < 9) bundle_len += len;
    }
    var parity: std.ArrayList(chunks.Piece) = .empty;
    var parity_bytes: std.ArrayList([]const u8) = .empty;
    for (0..2) |g| {
        const gr = chunks.group(lens.len, g);
        const acc: Acc = try .init(a, 64);
        for (0..gr.len) |place| acc.add(place, bytes_of.items[gr.first + place]);
        for ([_][]u8{ acc.p, acc.q }) |buf| {
            const id = freenet.types.blake3(&.{try chunks.buildState(a, buf)});
            try parity.append(a, .{ .id = id, .len = 64 });
            try parity_bytes.append(a, buf);
            try store.map.put(a, id, buf);
        }
    }
    const m = try chunks.parse(a, try chunks.write(a, .{
        .bundle_len = bundle_len,
        .bundle_hash = @splat(1),
        .index_len = 84,
        .index_hash = @splat(2),
        .chunks = pieces.items[0..9],
        .ichunks = pieces.items[9..],
        .parity = parity.items,
        .header = test_header,
    }));
    try testing.expectEqualStrings("chunk 9 of 9", try nameAt(a, m, 1, 2));
    try testing.expectEqualStrings("index chunk 2 of 2", try nameAt(a, m, 1, 4));
    try testing.expectEqualStrings("parity chunk 3 of 4", try nameAt(a, m, 1, 5));
    try testing.expectEqualStrings("parity chunk 2 of 4", try nameAt(a, m, 0, 7));

    // nothing lost: nothing rebuilt, every chunk of the group read once
    var got = try repairGroup(a, &scratch, m, 1, store.reader());
    try testing.expectEqual(@as(usize, 0), got.rebuilt.len);
    try testing.expectEqual(@as(usize, 7), store.reads);

    // the short last bundle chunk and the second index chunk of group 1
    _ = store.map.remove(pieces.items[8].id);
    _ = store.map.remove(pieces.items[10].id);
    got = try repairGroup(a, &scratch, m, 1, store.reader());
    try testing.expectEqual(@as(usize, 2), got.rebuilt.len);
    try testing.expectEqual(@as(usize, 2), got.rebuilt[0].place);
    try testing.expectEqualSlices(u8, bytes_of.items[8], got.rebuilt[0].bytes);
    try testing.expectEqual(pieces.items[8].id, got.rebuilt[0].piece.id);
    try testing.expectEqual(@as(usize, 4), got.rebuilt[1].place);
    try testing.expectEqualSlices(u8, bytes_of.items[10], got.rebuilt[1].bytes);
    // one more of the group: can't, and the first three missing are named
    _ = store.map.remove(parity.items[2].id);
    got = try repairGroup(a, &scratch, m, 1, store.reader());
    try testing.expectEqualSlices(usize, &.{ 2, 4, 5 }, got.lost);
    // the other group doesn't mind; a data chunk and its Q
    _ = store.map.remove(pieces.items[0].id);
    _ = store.map.remove(parity.items[1].id);
    got = try repairGroup(a, &scratch, m, 0, store.reader());
    try testing.expectEqual(@as(usize, 2), got.rebuilt.len);
    try testing.expectEqualSlices(u8, bytes_of.items[0], got.rebuilt[0].bytes);
    try testing.expectEqual(@as(usize, 7), got.rebuilt[1].place);
    try testing.expectEqualSlices(u8, parity_bytes.items[1], got.rebuilt[1].bytes);
    // parity that isn't this data's: the rebuilt chunk doesn't hash to its id
    try store.map.put(a, parity.items[1].id, parity_bytes.items[1]);
    const wrong = try a.dupe(u8, parity_bytes.items[0]);
    wrong[5] ^= 1;
    try store.map.put(a, parity.items[0].id, wrong);
    got = try repairGroup(a, &scratch, m, 0, store.reader());
    try testing.expect(got == .mismatch);
}

test "chunks with the same bytes are one contract: gone together, two of a group are rebuilt, three aren't" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var scratch: std.heap.ArenaAllocator = .init(testing.allocator);
    defer scratch.deinit();
    // a bundle of 5 chunks and an index of 1: one group. `same` says which chunks hold chunk 1's bytes
    for ([_][]const usize{ &.{ 1, 2 }, &.{ 1, 2, 4 } }) |same| {
        var store: TestStore = .{};
        var pieces: std.ArrayList(chunks.Piece) = .empty;
        var bytes_of: std.ArrayList([]const u8) = .empty;
        const acc: Acc = try .init(a, 64);
        for (0..6) |i| {
            const twin = std.mem.indexOfScalar(usize, same, i) != null;
            const bytes = try testChunk(a, if (twin) 1 else i + 3, 64);
            if (i == 0) @memcpy(bytes[0..18], "# v2 git bundle\n\nP");
            const id = freenet.types.blake3(&.{try chunks.buildState(a, bytes)});
            try pieces.append(a, .{ .id = id, .len = 64 });
            try bytes_of.append(a, bytes);
            try store.map.put(a, id, bytes);
            acc.add(i, bytes);
        }
        try testing.expectEqual(pieces.items[1].id, pieces.items[2].id);
        var parity: [2]chunks.Piece = undefined;
        for ([_][]u8{ acc.p, acc.q }, 0..) |buf, k| {
            parity[k] = .{ .id = freenet.types.blake3(&.{try chunks.buildState(a, buf)}), .len = 64 };
            try store.map.put(a, parity[k].id, buf);
        }
        const m = try chunks.parse(a, try chunks.write(a, .{
            .bundle_len = 5 * 64,
            .bundle_hash = @splat(1),
            .index_len = 64,
            .index_hash = @splat(2),
            .chunks = pieces.items[0..5],
            .ichunks = pieces.items[5..],
            .parity = &parity,
            .header = test_header,
        }));
        // the one contract goes: every chunk with those bytes is lost at once
        _ = store.map.remove(pieces.items[1].id);
        const got = try repairGroup(a, &scratch, m, 0, store.reader());
        if (same.len == 2) {
            try testing.expectEqual(@as(usize, 2), got.rebuilt.len);
            for (got.rebuilt, same) |r, place| {
                try testing.expectEqual(place, r.place);
                try testing.expectEqualSlices(u8, bytes_of.items[1], r.bytes);
            }
        } else try testing.expectEqualSlices(usize, same, got.lost);
    }
}
