//! Pack indexes for combs: git's .idx version 2
//! (https://git-scm.com/docs/gitformat-pack), so the page can find one object
//! in a push without inflating everything before it (BH-05).
//!
//!     "\xfftOc" ‖ u32 2 ‖ fanout: 256 × u32 (objects whose id's first byte is <= i)
//!     ‖ ids, sorted ‖ CRC32 of each entry's raw bytes ‖ 31-bit offsets
//!     ‖ pack checksum ‖ checksum of everything before it
//!
//! Numbers are big-endian; ids and checksums are the repository's hash (SHA-1
//! or SHA-256). The 64-bit offset table is never used: combs are far below
//! 2 GiB. git writes the same bytes for a self-contained pack.
//!
//! A bundle's pack may be thin: deltas against objects in earlier pushes. The
//! index lists the objects in the pack only; finding their ids needs those
//! earlier objects (`Objects`), which the page has when it pushes and mkcomb
//! gets from earlier bundles.
//!
//! `check` is the comb contract's: structure only, no inflating. A wrong index
//! (ids that don't match the objects) only breaks browsing of that push: the
//! page checks every object's hash when it reads it.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;

pub const ObjectFormat = enum {
    sha1,
    sha256,

    pub fn hexLen(f: ObjectFormat) usize {
        return 2 * f.hashLen();
    }

    pub fn hashLen(f: ObjectFormat) usize {
        return switch (f) {
            .sha1 => 20,
            .sha256 => 32,
        };
    }

    /// The format's hash of the concatenation of `parts`, in the first hashLen() bytes.
    pub fn hash(f: ObjectFormat, parts: []const []const u8) [32]u8 {
        var out: [32]u8 = @splat(0);
        switch (f) {
            .sha1 => {
                var h = std.crypto.hash.Sha1.init(.{});
                for (parts) |p| h.update(p);
                h.final(out[0..20]);
            },
            .sha256 => {
                var h = std.crypto.hash.sha2.Sha256.init(.{});
                for (parts) |p| h.update(p);
                h.final(&out);
            },
        }
        return out;
    }
};

pub const magic = "\xfftOc";
const header_len = 8 + 256 * 4;

/// The size of an index of `n` objects.
pub fn indexLen(format: ObjectFormat, n: usize) usize {
    return header_len + n * (format.hashLen() + 8) + 2 * format.hashLen();
}

// ---- the contract's check ---------------------------------------------------------

/// Checks the structure of `idx` for `pack` (a whole pack, with its trailer)
/// holding `objects` objects: version 2, the right size, a fanout that counts
/// the ids, ids strictly sorted, offsets inside the pack, the pack's checksum,
/// and the index's own checksum.
pub fn check(idx: []const u8, pack: []const u8, objects: u32, format: ObjectFormat) error{InvalidIndex}!void {
    const hl = format.hashLen();
    const n: usize = objects;
    if (idx.len != indexLen(format, n)) return error.InvalidIndex;
    if (!std.mem.eql(u8, idx[0..4], magic) or std.mem.readInt(u32, idx[4..8], .big) != 2) return error.InvalidIndex;
    if (pack.len < 12 + hl) return error.InvalidIndex;

    var fanout: [256]u32 = undefined;
    var prev: u32 = 0;
    for (&fanout, 0..) |*f, b| {
        f.* = std.mem.readInt(u32, idx[8 + 4 * b ..][0..4], .big);
        if (f.* < prev) return error.InvalidIndex;
        prev = f.*;
    }
    if (prev != n) return error.InvalidIndex;

    const names = idx[header_len..][0 .. n * hl];
    const offsets = idx[header_len + n * (hl + 4) ..][0 .. n * 4];
    const objects_end = pack.len - hl;
    for (0..n) |i| {
        const id = names[i * hl ..][0..hl];
        if (i > 0 and std.mem.order(u8, names[(i - 1) * hl ..][0..hl], id) != .lt) return error.InvalidIndex;
        // in its fanout bucket: the ids before it are those with a smaller first byte
        const b = id[0];
        const lo: u32 = if (b == 0) 0 else fanout[b - 1];
        if (i < lo or i >= fanout[b]) return error.InvalidIndex;
        const off = std.mem.readInt(u32, offsets[i * 4 ..][0..4], .big);
        if (off & 0x8000_0000 != 0 or off < 12 or off >= objects_end) return error.InvalidIndex;
    }

    const tail = idx.len - 2 * hl;
    if (!std.mem.eql(u8, idx[tail..][0..hl], pack[objects_end..])) return error.InvalidIndex;
    const sum = format.hash(&.{idx[0 .. idx.len - hl]});
    if (!std.mem.eql(u8, idx[idx.len - hl ..], sum[0..hl])) return error.InvalidIndex;
}

// ---- writing (mkcomb) ----------------------------------------------------------------

pub const Kind = enum(u3) { commit = 1, tree = 2, blob = 3, tag = 4 };
pub const Object = struct { kind: Kind, data: []const u8 };

/// Objects by id (zero-padded to 32 bytes), for delta bases across packs.
pub const Objects = std.AutoHashMapUnmanaged([32]u8, Object);

pub const IndexError = error{ InvalidPack, MissingBase, OutOfMemory };

/// The id of an object: the format's hash of "<kind> <size>\0" ‖ data.
pub fn objectId(format: ObjectFormat, obj: Object) [32]u8 {
    var buf: [32]u8 = undefined;
    const head = std.fmt.bufPrint(&buf, "{t} {d}\x00", .{ obj.kind, obj.data.len }) catch unreachable;
    return format.hash(&.{ head, obj.data });
}

const Entry = struct { id: [32]u8, crc: u32, offset: u32 };

/// Reads every object of `pack` (resolving deltas against itself and `known`),
/// adds them to `known`, and returns the pack's index.
pub fn indexPack(gpa: Allocator, format: ObjectFormat, pack: []const u8, known: *Objects) IndexError![]u8 {
    const hl = format.hashLen();
    if (pack.len < 12 + hl or !std.mem.eql(u8, pack[0..4], "PACK")) return error.InvalidPack;
    const count = std.mem.readInt(u32, pack[8..12], .big);
    const objects_end = pack.len - hl;

    const Pending = struct { offset: u32, crc: u32, base_offset: ?u32, base_id: ?[32]u8, delta: []const u8 };
    var by_offset: std.AutoHashMapUnmanaged(u32, Object) = .empty;
    var pending: std.ArrayList(Pending) = .empty;
    var entries: std.ArrayList(Entry) = .empty;

    var pos: usize = 12;
    for (0..count) |_| {
        if (pos >= objects_end) return error.InvalidPack;
        const start = pos;
        var c = pack[pos];
        pos += 1;
        const kind_num: u3 = @truncate(c >> 4);
        var size: u64 = c & 15;
        var shift: u6 = 4;
        while (c & 0x80 != 0) {
            if (pos >= objects_end or shift > 57) return error.InvalidPack;
            c = pack[pos];
            pos += 1;
            size |= @as(u64, c & 0x7f) << shift;
            shift += 7;
        }
        var base_offset: ?u32 = null;
        var base_id: ?[32]u8 = null;
        switch (kind_num) {
            1...4 => {},
            6 => {
                if (pos >= objects_end) return error.InvalidPack;
                c = pack[pos];
                pos += 1;
                var off: u64 = c & 0x7f;
                while (c & 0x80 != 0) {
                    if (pos >= objects_end or off > (1 << 40)) return error.InvalidPack;
                    c = pack[pos];
                    pos += 1;
                    off = ((off + 1) << 7) | (c & 0x7f);
                }
                if (off > start - 12) return error.InvalidPack;
                base_offset = @intCast(start - off);
            },
            7 => {
                if (pos + hl > objects_end) return error.InvalidPack;
                var id: [32]u8 = @splat(0);
                @memcpy(id[0..hl], pack[pos..][0..hl]);
                base_id = id;
                pos += hl;
            },
            else => return error.InvalidPack,
        }

        var in: Io.Reader = .fixed(pack[pos..objects_end]);
        var zlib: std.compress.flate.Decompress = .init(&in, .zlib, &.{});
        const data = zlib.reader.allocRemaining(gpa, .limited(size + 1)) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidPack,
        };
        if (data.len != size) return error.InvalidPack;
        pos += in.seek;

        const offset: u32 = std.math.cast(u32, start) orelse return error.InvalidPack;
        if (offset & 0x8000_0000 != 0) return error.InvalidPack;
        const crc = std.hash.Crc32.hash(pack[start..pos]);
        if (base_offset != null or base_id != null) {
            try pending.append(gpa, .{ .offset = offset, .crc = crc, .base_offset = base_offset, .base_id = base_id, .delta = data });
        } else {
            const obj: Object = .{ .kind = @enumFromInt(kind_num), .data = data };
            try by_offset.put(gpa, offset, obj);
            try entries.append(gpa, .{ .id = objectId(format, obj), .crc = crc, .offset = offset });
            try known.put(gpa, entries.getLast().id, obj);
        }
    }
    if (pos != objects_end) return error.InvalidPack;

    // deltas, until nothing more resolves (a base may be a delta, or later in the pack)
    var progress = true;
    while (pending.items.len > 0 and progress) {
        progress = false;
        var i: usize = 0;
        while (i < pending.items.len) {
            const p = pending.items[i];
            const base = if (p.base_offset) |o| by_offset.get(o) else known.get(p.base_id.?);
            if (base) |b| {
                const obj: Object = .{ .kind = b.kind, .data = try applyDelta(gpa, b.data, p.delta) };
                try by_offset.put(gpa, p.offset, obj);
                try entries.append(gpa, .{ .id = objectId(format, obj), .crc = p.crc, .offset = p.offset });
                try known.put(gpa, entries.getLast().id, obj);
                _ = pending.swapRemove(i);
                progress = true;
            } else i += 1;
        }
    }
    if (pending.items.len > 0) return error.MissingBase;

    return writeIndex(gpa, format, entries.items, pack[objects_end..]);
}

fn writeIndex(gpa: Allocator, format: ObjectFormat, entries: []Entry, pack_checksum: []const u8) Allocator.Error![]u8 {
    const hl = format.hashLen();
    const n = entries.len;
    std.mem.sort(Entry, entries, {}, struct {
        fn lt(_: void, a: Entry, b: Entry) bool {
            return std.mem.order(u8, &a.id, &b.id) == .lt;
        }
    }.lt);
    const out = try gpa.alloc(u8, indexLen(format, n));
    @memcpy(out[0..4], magic);
    std.mem.writeInt(u32, out[4..8], 2, .big);
    var k: usize = 0;
    for (0..256) |b| {
        while (k < n and entries[k].id[0] == b) k += 1;
        std.mem.writeInt(u32, out[8 + 4 * b ..][0..4], @intCast(k), .big);
    }
    const names = header_len;
    const crcs = names + n * hl;
    const offsets = crcs + n * 4;
    const tail = offsets + n * 4;
    for (entries, 0..) |e, i| {
        @memcpy(out[names + i * hl ..][0..hl], e.id[0..hl]);
        std.mem.writeInt(u32, out[crcs + 4 * i ..][0..4], e.crc, .big);
        std.mem.writeInt(u32, out[offsets + 4 * i ..][0..4], e.offset, .big);
    }
    @memcpy(out[tail..][0..hl], pack_checksum);
    const sum = format.hash(&.{out[0 .. tail + hl]});
    @memcpy(out[tail + hl ..][0..hl], sum[0..hl]);
    return out;
}

/// git's delta format: base size, result size, then copy and insert ops.
pub fn applyDelta(gpa: Allocator, base: []const u8, delta: []const u8) IndexError![]u8 {
    var i: usize = 0;
    const varint = struct {
        fn f(d: []const u8, at: *usize) IndexError!u64 {
            var v: u64 = 0;
            var shift: u6 = 0;
            while (true) {
                if (at.* >= d.len or shift > 63) return error.InvalidPack;
                const c = d[at.*];
                at.* += 1;
                v |= @as(u64, c & 0x7f) << shift;
                if (c & 0x80 == 0) return v;
                shift +|= 7;
            }
        }
    }.f;
    if (try varint(delta, &i) != base.len) return error.InvalidPack;
    const out_len = try varint(delta, &i);
    const out = try gpa.alloc(u8, std.math.cast(usize, out_len) orelse return error.InvalidPack);
    var o: usize = 0;
    while (i < delta.len) {
        const op = delta[i];
        i += 1;
        if (op & 0x80 != 0) {
            var off: u64 = 0;
            var n: u64 = 0;
            for (0..4) |b| if (op & (@as(u8, 1) << @intCast(b)) != 0) {
                if (i >= delta.len) return error.InvalidPack;
                off |= @as(u64, delta[i]) << @intCast(8 * b);
                i += 1;
            };
            for (0..3) |b| if (op & (@as(u8, 0x10) << @intCast(b)) != 0) {
                if (i >= delta.len) return error.InvalidPack;
                n |= @as(u64, delta[i]) << @intCast(8 * b);
                i += 1;
            };
            if (n == 0) n = 0x10000;
            if (off + n > base.len or o + n > out.len) return error.InvalidPack;
            @memcpy(out[o..][0..n], base[off..][0..n]);
            o += n;
        } else if (op != 0) {
            if (i + op > delta.len or o + op > out.len) return error.InvalidPack;
            @memcpy(out[o..][0..op], delta[i..][0..op]);
            o += op;
            i += op;
        } else return error.InvalidPack;
    }
    if (o != out.len) return error.InvalidPack;
    return out;
}

// ---- tests ------------------------------------------------------------------------

const testing = std.testing;

/// The pack inside a bundle (after the header's blank line).
fn packOf(bundle: []const u8) []const u8 {
    return bundle[std.mem.indexOf(u8, bundle, "\n\nPACK").? + 2 ..];
}

// .idx files written by `git index-pack` for the packs of the bundles in testdata.
test "indexes are byte-identical to git's" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cases = .{
        .{ @embedFile("testdata/sha1.bundle"), @embedFile("testdata/sha1.idx"), ObjectFormat.sha1 },
        .{ @embedFile("testdata/sha1-inc.bundle"), @embedFile("testdata/sha1-inc.idx"), ObjectFormat.sha1 },
        .{ @embedFile("testdata/sha256.bundle"), @embedFile("testdata/sha256.idx"), ObjectFormat.sha256 },
    };
    inline for (cases) |case| {
        var known: Objects = .empty;
        const pack = packOf(case[0]);
        const idx = try indexPack(a, case[2], pack, &known);
        try testing.expectEqualSlices(u8, case[1], idx);
        const count = std.mem.readInt(u32, pack[8..12], .big);
        try check(idx, pack, count, case[2]);
    }
}

test "check refuses broken indexes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pack = packOf(@embedFile("testdata/sha1.bundle"));
    const good = @embedFile("testdata/sha1.idx");
    const n = 6;
    try check(good, pack, n, .sha1);

    const names = header_len;
    const offsets = names + n * (20 + 4);
    // Each case breaks one rule; the index checksum is recomputed (except in
    // its own case), so it's that rule that refuses it.
    const Edit = struct { at: usize, xor: u8, resum: bool = true };
    for ([_]Edit{
        .{ .at = 0, .xor = 1 }, // magic
        .{ .at = 7, .xor = 1 }, // version
        .{ .at = 8 + 4 * 0x80 + 3, .xor = 0xff }, // fanout: not monotonic, or not counting the ids
        .{ .at = names, .xor = 0xff }, // the first id moves out of its fanout bucket and order
        .{ .at = offsets, .xor = 0x80 }, // 64-bit offset flag
        .{ .at = offsets + 2, .xor = 0x40 }, // offset past the pack
        .{ .at = good.len - 40 + 5, .xor = 1 }, // pack checksum
        .{ .at = good.len - 1, .xor = 1, .resum = false }, // index checksum
    }) |e| {
        const bad = try a.dupe(u8, good);
        bad[e.at] ^= e.xor;
        if (e.resum) resum(bad);
        try testing.expectError(error.InvalidIndex, check(bad, pack, n, .sha1));
    }

    // unsorted ids: swap the first two
    const swapped = try a.dupe(u8, good);
    var tmp: [20]u8 = undefined;
    @memcpy(&tmp, swapped[names..][0..20]);
    @memcpy(swapped[names..][0..20], swapped[names + 20 ..][0..20]);
    @memcpy(swapped[names + 20 ..][0..20], &tmp);
    resum(swapped);
    try testing.expectError(error.InvalidIndex, check(swapped, pack, n, .sha1));

    // a missing entry, an index for another object count
    try testing.expectError(error.InvalidIndex, check(good[0 .. good.len - 1], pack, n, .sha1));
    try testing.expectError(error.InvalidIndex, check(good, pack, n + 1, .sha1));
    try testing.expectError(error.InvalidIndex, check("", pack, n, .sha1));
}

/// Recomputes a SHA-1 index's own checksum.
fn resum(idx: []u8) void {
    const sum = ObjectFormat.sha1.hash(&.{idx[0 .. idx.len - 20]});
    @memcpy(idx[idx.len - 20 ..], sum[0..20]);
}

// thin.bundle (testdata) is the second commit of a two-commit history whose
// first is thin-base.bundle; its changed file is a REF_DELTA against the
// first's, so git can't index it alone. thin.ids is `git rev-list --objects`
// for it.
test "a thin pack is indexed with its bases" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pack = packOf(@embedFile("testdata/thin.bundle"));

    var alone: Objects = .empty;
    try testing.expectError(error.MissingBase, indexPack(a, .sha1, pack, &alone));

    var known: Objects = .empty;
    _ = try indexPack(a, .sha1, packOf(@embedFile("testdata/thin-base.bundle")), &known);
    const idx = try indexPack(a, .sha1, pack, &known);
    try check(idx, pack, 3, .sha1);

    // the ids are git's
    var want = std.mem.tokenizeScalar(u8, @embedFile("testdata/thin.ids"), '\n');
    for (0..3) |i| {
        var id: [20]u8 = undefined;
        _ = try std.fmt.hexToBytes(&id, want.next().?);
        try testing.expectEqualSlices(u8, &id, idx[header_len + i * 20 ..][0..20]);
    }
    try testing.expectEqual(@as(?[]const u8, null), want.next());
}

test "deltas" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = "hello, honeycomb world";
    const delta = [_]u8{ base.len, 16, 0x91, 0, 7, 3, 'b', 'e', 'e', 0x91, 16, 6 };
    try testing.expectEqualStrings("hello, bee world", try applyDelta(a, base, &delta));
    try testing.expectError(error.InvalidPack, applyDelta(a, base, &.{ 5, 1, 1, 'A' }));
    try testing.expectError(error.InvalidPack, applyDelta(a, base, &.{ base.len, 4, 0x91, 30, 4 })); // copy past the base
}
