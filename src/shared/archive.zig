//! The archive inside a comb's web-app state, read strictly.
//!
//! Adapted from Pixie's `src/archive.zig` (../pixie), unchanged apart from
//! these comments: only a tar of plain ustar entries inside an .xz that stores
//! the tar uncompressed (LZMA2 "uncompressed" chunks, as freenet-zig's
//! `webapp.xzStore` and Hive's page write it).
//!
//! Why so strict: the node's gateway unpacks the same archive with a different
//! tar implementation. Tar has several ways to name a file (GNU long names, pax
//! headers, the ustar prefix), and two readers can resolve them differently. An
//! archive the contract reads as "push.bundle = the checked bundle" could then
//! be served by the gateway with other bytes. With none of those features
//! allowed, there is only one way to read an archive. And with no real
//! decompression, there is no decompression bomb either.

const std = @import("std");
const Crc32 = std.hash.Crc32;

/// A file in an archive. `name` and `data` point into the unpacked tar.
pub const File = struct { name: []const u8, data: []const u8 };

pub const Error = error{ InvalidArchive, OutOfMemory };

/// Most files an archive may hold (a comb uses three).
const max_files = 8;

/// The files in `archive`, a stored .xz around a strict ustar tar. `max_total`
/// bounds the tar's size.
pub fn unpack(gpa: std.mem.Allocator, archive: []const u8, max_total: usize) Error![]const File {
    return readTar(gpa, try readStoredXz(gpa, archive, max_total), max_files);
}

/// `unpack` for an archive of up to `limit` files (the tools contract's:
/// two scripts, a page and a binary per platform). Comptime, so `unpack`,
/// which combs use, compiles as before: their code hash doesn't move.
pub fn unpackUpTo(gpa: std.mem.Allocator, archive: []const u8, max_total: usize, comptime limit: usize) Error![]const File {
    return readTar(gpa, try readStoredXz(gpa, archive, max_total), limit);
}

/// The data inside a stored .xz, every check verified (HV-104: a source
/// archive's inner .tar.xz). Combs never call it, so their code is as before.
pub fn storedXz(gpa: std.mem.Allocator, xz: []const u8, max_total: usize) Error![]u8 {
    return readStoredXz(gpa, xz, max_total);
}

/// The file called `name`, if present.
pub fn find(files: []const File, name: []const u8) ?File {
    for (files) |f| {
        if (std.mem.eql(u8, f.name, name)) return f;
    }
    return null;
}

// ---- xz: one stream, one block, uncompressed chunks only ---------------------
// https://tukaani.org/xz/xz-file-format.txt

const stream_flags = [2]u8{ 0x00, 0x01 }; // check type 1 = CRC32
/// Header size 12 (byte 2 = 12/4 - 1), no flags, one filter: LZMA2 with
/// dictionary property 0, no padding. Exactly what xzStore writes.
const block_header = [8]u8{ 0x02, 0x00, 0x21, 0x01, 0x00, 0x00, 0x00, 0x00 };

const Cursor = struct {
    bytes: []const u8,
    pos: usize = 0,

    fn take(c: *Cursor, n: usize) error{InvalidArchive}![]const u8 {
        if (c.bytes.len - c.pos < n) return error.InvalidArchive;
        const s = c.bytes[c.pos..][0..n];
        c.pos += n;
        return s;
    }

    fn byte(c: *Cursor) error{InvalidArchive}!u8 {
        return (try c.take(1))[0];
    }

    fn u16Big(c: *Cursor) error{InvalidArchive}!u16 {
        return std.mem.readInt(u16, (try c.take(2))[0..2], .big);
    }

    fn u32Little(c: *Cursor) error{InvalidArchive}!u32 {
        return std.mem.readInt(u32, (try c.take(4))[0..4], .little);
    }

    /// xz variable-length integer, shortest form only (as liblzma requires).
    fn varint(c: *Cursor) error{InvalidArchive}!u64 {
        var value: u64 = 0;
        var shift: u6 = 0;
        while (true) {
            const b = try c.byte();
            if (b == 0 and shift > 0) return error.InvalidArchive; // not the shortest form
            value |= @as(u64, b & 0x7f) << shift;
            if ((b & 0x80) == 0) return value;
            if (shift >= 56) return error.InvalidArchive;
            shift += 7;
        }
    }

    fn zeros(c: *Cursor, n: usize) error{InvalidArchive}!void {
        if (!std.mem.allEqual(u8, try c.take(n), 0)) return error.InvalidArchive;
    }
};

/// The data inside a stored .xz, with every check verified: stream header,
/// block header, chunk structure, padding, the data's CRC32, the index and the
/// footer. Nothing may follow the stream.
fn readStoredXz(gpa: std.mem.Allocator, xz: []const u8, max_total: usize) Error![]u8 {
    var c: Cursor = .{ .bytes = xz };
    if (!std.mem.eql(u8, try c.take(6), &.{ 0xFD, '7', 'z', 'X', 'Z', 0x00 })) return error.InvalidArchive;
    if (!std.mem.eql(u8, try c.take(2), &stream_flags)) return error.InvalidArchive;
    if (try c.u32Little() != Crc32.hash(&stream_flags)) return error.InvalidArchive;

    const block_start = c.pos;
    if (!std.mem.eql(u8, try c.take(block_header.len), &block_header)) return error.InvalidArchive;
    if (try c.u32Little() != Crc32.hash(&block_header)) return error.InvalidArchive;

    // LZMA2 chunks: 0x01 (dictionary reset, first) or 0x02, then size - 1 as
    // u16 BE, then the bytes; 0x00 ends the data. Anything else is a
    // compressed chunk, which Hive never writes.
    var data: std.ArrayList(u8) = .empty;
    while (true) {
        const control = try c.byte();
        if (control == 0x00) break;
        const allowed = if (data.items.len == 0) control == 0x01 else (control == 0x01 or control == 0x02);
        if (!allowed) return error.InvalidArchive;
        const n = @as(usize, try c.u16Big()) + 1;
        if (n > max_total - data.items.len) return error.InvalidArchive;
        try data.appendSlice(gpa, try c.take(n));
    }
    if (data.items.len == 0) return error.InvalidArchive;
    const unpadded_size = c.pos - block_start + 4; // block header + chunks + check
    try c.zeros((4 - (c.pos - block_start) % 4) % 4); // block padding
    if (try c.u32Little() != Crc32.hash(data.items)) return error.InvalidArchive;

    // index: one record (unpadded size, uncompressed size)
    const index_start = c.pos;
    if (try c.byte() != 0x00) return error.InvalidArchive;
    if (try c.varint() != 1) return error.InvalidArchive;
    if (try c.varint() != unpadded_size) return error.InvalidArchive;
    if (try c.varint() != data.items.len) return error.InvalidArchive;
    try c.zeros((4 - (c.pos - index_start) % 4) % 4);
    const index_crc = Crc32.hash(xz[index_start..c.pos]);
    if (try c.u32Little() != index_crc) return error.InvalidArchive;
    const index_size = c.pos - index_start;

    // footer: CRC32 of (backward size, flags), backward size, flags, "YZ"
    const footer_crc = try c.u32Little();
    const tail = try c.take(6);
    if (footer_crc != Crc32.hash(tail)) return error.InvalidArchive;
    if (std.mem.readInt(u32, tail[0..4], .little) != index_size / 4 - 1) return error.InvalidArchive;
    if (!std.mem.eql(u8, tail[4..6], &stream_flags)) return error.InvalidArchive;
    if (!std.mem.eql(u8, try c.take(2), "YZ")) return error.InvalidArchive;
    if (c.pos != xz.len) return error.InvalidArchive; // no stream padding, no second stream
    return data.items;
}

// ---- tar: plain ustar entries only -----------------------------------------
// Header fields (offset..end): name 0..100, mode 100..108, uid 108..116,
// gid 116..124, size 124..136, mtime 136..148, checksum 148..156, type 156,
// linkname 157..257, magic 257..263, version 263..265, uname 265..297,
// gname 297..329, devmajor 329..337, devminor 337..345, prefix 345..500.

/// Regular files with plain names: no GNU long names, no pax headers, no
/// prefix, no links, no directories. Ends with zero blocks only.
fn readTar(gpa: std.mem.Allocator, tar_bytes: []const u8, comptime limit: usize) Error![]const File {
    if (tar_bytes.len % 512 != 0) return error.InvalidArchive;
    var files: std.ArrayList(File) = .empty;
    var pos: usize = 0;
    while (pos < tar_bytes.len) {
        const header = tar_bytes[pos..][0..512];
        if (std.mem.allEqual(u8, header, 0)) {
            // end of archive: at least two zero blocks, and nothing else after
            if (tar_bytes.len - pos < 1024 or !std.mem.allEqual(u8, tar_bytes[pos..], 0)) return error.InvalidArchive;
            return files.items;
        }
        const name = try entryName(header[0..100]);
        if (header[156] != '0') return error.InvalidArchive; // regular file
        if (!std.mem.eql(u8, header[257..263], "ustar\x00") or !std.mem.eql(u8, header[263..265], "00")) return error.InvalidArchive;
        if (!std.mem.allEqual(u8, header[157..257], 0)) return error.InvalidArchive; // linkname
        if (!std.mem.allEqual(u8, header[345..500], 0)) return error.InvalidArchive; // prefix
        if (try octal(header[148..156]) != checksum(header)) return error.InvalidArchive;
        const size = try octal(header[124..136]);
        if (size > tar_bytes.len - pos - 512) return error.InvalidArchive;
        if (find(files.items, name) != null or files.items.len == limit) return error.InvalidArchive;

        const data_start = pos + 512;
        const padded: usize = @intCast((size + 511) / 512 * 512);
        const padding = tar_bytes[data_start + @as(usize, @intCast(size)) .. data_start + padded];
        if (!std.mem.allEqual(u8, padding, 0)) return error.InvalidArchive;
        try files.append(gpa, .{ .name = name, .data = tar_bytes[data_start..][0..@intCast(size)] });
        pos = data_start + padded;
    }
    return error.InvalidArchive; // no end-of-archive blocks
}

/// The name field: a plain file name (letters, digits, `.`, `_`, `-`, not
/// starting with `.`), NUL-padded.
fn entryName(field: *const [100]u8) error{InvalidArchive}![]const u8 {
    const len = std.mem.indexOfScalar(u8, field, 0) orelse field.len;
    if (len == 0 or !std.mem.allEqual(u8, field[len..], 0)) return error.InvalidArchive;
    const name = field[0..len];
    if (name[0] == '.') return error.InvalidArchive;
    for (name) |ch| switch (ch) {
        'a'...'z', 'A'...'Z', '0'...'9', '.', '_', '-' => {},
        else => return error.InvalidArchive,
    };
    return name;
}

/// A numeric field: optional leading spaces, octal digits, then only NULs or
/// spaces. (No base-256 form.)
fn octal(field: []const u8) error{InvalidArchive}!u64 {
    var i: usize = 0;
    while (i < field.len and field[i] == ' ') i += 1;
    const digits_start = i;
    var value: u64 = 0;
    while (i < field.len and field[i] >= '0' and field[i] <= '7') : (i += 1) value = value * 8 + (field[i] - '0');
    if (i == digits_start) return error.InvalidArchive;
    for (field[i..]) |ch| if (ch != 0 and ch != ' ') return error.InvalidArchive;
    return value;
}

/// The header checksum: the sum of all bytes, counting the checksum field as spaces.
fn checksum(header: *const [512]u8) u64 {
    var sum: u64 = 0;
    for (header, 0..) |b, i| sum += if (i >= 148 and i < 156) ' ' else b;
    return sum;
}

// ---- writing (tests; the page has the same writer in JS) ---------------------

/// A tar in exactly the form `unpack` accepts and the page writes: mode
/// 0644, owner 0, mtime 0, then two zero blocks.
pub fn tar(gpa: std.mem.Allocator, files: []const File) std.mem.Allocator.Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    for (files) |f| {
        std.debug.assert(f.name.len <= 100);
        var header: [512]u8 = @splat(0);
        @memcpy(header[0..f.name.len], f.name);
        writeOctal(header[100..108], 0o644);
        writeOctal(header[108..116], 0);
        writeOctal(header[116..124], 0);
        writeOctal(header[124..136], f.data.len);
        writeOctal(header[136..148], 0);
        @memset(header[148..156], ' ');
        header[156] = '0';
        @memcpy(header[257..263], "ustar\x00");
        @memcpy(header[263..265], "00");
        writeOctal(header[148..155], checksum(&header)); // 6 digits, NUL, then the space stays
        try out.appendSlice(gpa, &header);
        try out.appendSlice(gpa, f.data);
        try out.appendNTimes(gpa, 0, (512 - f.data.len % 512) % 512);
    }
    try out.appendNTimes(gpa, 0, 1024);
    return out.toOwnedSlice(gpa);
}

/// Zero-padded octal digits, then a NUL.
fn writeOctal(field: []u8, value: u64) void {
    var v = value;
    var i = field.len - 1;
    field[i] = 0;
    while (i > 0) {
        i -= 1;
        field[i] = '0' + @as(u8, @intCast(v % 8));
        v /= 8;
    }
}

/// `tar` wrapped in a stored .xz: a complete archive.
pub fn pack(gpa: std.mem.Allocator, files: []const File) std.mem.Allocator.Error![]u8 {
    return @import("freenet").webapp.xzStore(gpa, try tar(gpa, files));
}

// ---- tests ----------------------------------------------------------------

const testing = std.testing;
const xzStore = @import("freenet").webapp.xzStore;

const sample = [_]File{
    .{ .name = "index.html", .data = "<p>hi</p>" },
    .{ .name = "image.png", .data = "png bytes" },
};

/// Recomputes a header's checksum after a test changed it.
fn fixChecksum(header: *[512]u8) void {
    @memset(header[148..156], ' ');
    writeOctal(header[148..155], checksum(header));
}

fn expectInvalidTar(gpa: std.mem.Allocator, tar_bytes: []const u8) !void {
    try testing.expectError(error.InvalidArchive, unpack(gpa, try xzStore(gpa, tar_bytes), 1 << 20));
}

test "unpack returns what pack wrote" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const files = try unpack(a, try pack(a, &sample), 1 << 20);
    try testing.expectEqual(@as(usize, 2), files.len);
    try testing.expectEqualStrings("index.html", files[0].name);
    try testing.expectEqualStrings("png bytes", find(files, "image.png").?.data);
    try testing.expect(find(files, "nope") == null);

    // sizes around the 64 KiB chunk boundary and the 512-byte block boundary
    for ([_]usize{ 1, 511, 512, 513, 65_535, 65_536, 65_537, 200_000 }) |len| {
        const data = try a.alloc(u8, len);
        for (data, 0..) |*b, i| b.* = @truncate(i *% 7);
        const back = try unpack(a, try pack(a, &.{.{ .name = "f.bin", .data = data }}), 1 << 20);
        try testing.expectEqualSlices(u8, data, back[0].data);
    }
}

test "tar: anything but plain ustar entries is rejected" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const good = try tar(a, &sample);

    // pax header, GNU long name, GNU long link, directory, symlink, old-style regular file
    for ("xLK52\x00") |kind| {
        const t = try a.dupe(u8, good);
        t[156] = kind;
        fixChecksum(t[0..512]);
        try expectInvalidTar(a, t);
    }
    // the ustar prefix (gateway would read "evil/index.html" or similar)
    const prefixed = try a.dupe(u8, good);
    @memcpy(prefixed[345..349], "evil");
    fixChecksum(prefixed[0..512]);
    try expectInvalidTar(a, prefixed);
    // a link name
    const linked = try a.dupe(u8, good);
    @memcpy(linked[157..160], "abc");
    fixChecksum(linked[0..512]);
    try expectInvalidTar(a, linked);
    // GNU magic instead of ustar
    const gnu = try a.dupe(u8, good);
    @memcpy(gnu[257..265], "ustar  \x00");
    fixChecksum(gnu[0..512]);
    try expectInvalidTar(a, gnu);
    // a wrong checksum
    const bad_sum = try a.dupe(u8, good);
    bad_sum[0] = 'J'; // name changed, checksum not
    try expectInvalidTar(a, bad_sum);
    // garbage after the name's NUL, and names that aren't plain
    const hidden = try a.dupe(u8, good);
    hidden[50] = 'x';
    fixChecksum(hidden[0..512]);
    try expectInvalidTar(a, hidden);
    for ([_][]const u8{ "../index.html", "dir/index.html", ".hidden", "a b" }) |bad_name| {
        try expectInvalidTar(a, try tar(a, &.{.{ .name = bad_name, .data = "x" }}));
    }
    // duplicates, a missing end, trailing junk
    try expectInvalidTar(a, try tar(a, &.{ sample[0], sample[0] }));
    try expectInvalidTar(a, good[0 .. good.len - 1024]);
    const junk = try a.dupe(u8, good);
    junk[junk.len - 1] = 1;
    try expectInvalidTar(a, junk);
    // a size larger than the archive
    const big = try a.dupe(u8, good);
    writeOctal(big[124..136], 1 << 30);
    fixChecksum(big[0..512]);
    try expectInvalidTar(a, big);
}

test "xz: only the stored form, every check verified, nothing after it" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const xz = try pack(a, &sample);
    _ = try unpack(a, xz, 1 << 20);

    // stream header (12) + block header (12): the first chunk's control byte is at 24
    const compressed = try a.dupe(u8, xz);
    compressed[24] = 0xe0; // an LZMA chunk
    try testing.expectError(error.InvalidArchive, unpack(a, compressed, 1 << 20));
    const not_first = try a.dupe(u8, xz);
    not_first[24] = 0x02; // must reset the dictionary first
    try testing.expectError(error.InvalidArchive, unpack(a, not_first, 1 << 20));
    const flipped = try a.dupe(u8, xz);
    flipped[30] ^= 1; // tar data changed: the block's CRC32 no longer matches
    try testing.expectError(error.InvalidArchive, unpack(a, flipped, 1 << 20));
    const trailing = try std.mem.concat(a, u8, &.{ xz, &.{ 0, 0, 0, 0 } }); // stream padding
    try testing.expectError(error.InvalidArchive, unpack(a, trailing, 1 << 20));
    try testing.expectError(error.InvalidArchive, unpack(a, xz[0 .. xz.len - 1], 1 << 20));
    try testing.expectError(error.InvalidArchive, unpack(a, "not xz at all", 1 << 20));
    try testing.expectError(error.InvalidArchive, unpack(a, "", 1 << 20));
    // over the size limit
    try testing.expectError(error.InvalidArchive, unpack(a, xz, 1024));
}
