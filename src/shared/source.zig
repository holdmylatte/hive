//! A tag's source archive (HV-104): the files of a tag's tree as a `.tar.xz`
//! at a plain URL, so `zig fetch` (or anything that downloads an archive) can
//! use a Hive repository:
//!
//!     zig fetch --save=<name> http://127.0.0.1:7509/v1/contract/web/<source key>/<name>-<tag>.tar.xz
//!
//! Built the same way by the page (web/git.js sourceState) and by
//! `git hive source` (src/helper/source.zig), byte for byte: the source
//! contract's params are BLAKE3 of the state, so the same tag tree always has
//! the same address, and anyone can put it again.
//!
//! The state is freenet-zig's web-app layout, like a comb's:
//!
//!     [u64 BE 0: no metadata][u64 BE archive length][archive]
//!     archive = stored .xz around a strict ustar tar (archive.zig) of exactly
//!               index.html         `page(file)`: a download page, no scripts
//!               <base>.tar.xz      the source: a stored .xz around a tar of
//!                                  the tree under one folder `<base>/`
//!
//! The inner tar (`innerTar`): paths sorted bytewise, regular files 0644 or
//! 0755 (git's executable bit), symbolic links (type 2) with their target,
//! owner 0, mtime 0, no directory entries (extractors make them). A path over
//! the ustar name field goes in the prefix field when it splits at a `/`, else
//! in a pax header (`path=`), as does a link target over 100 bytes
//! (`linkpath=`). Submodules (gitlinks) have no files here: they're left out.
//! The .xz stores the tar uncompressed (LZMA2 "uncompressed" chunks, like
//! every Hive archive), so its size is the tree's.

const std = @import("std");
const freenet = @import("freenet");
const archive = @import("archive");

const Allocator = std.mem.Allocator;

/// The inner .tar.xz at most: the tools archive's cap, well under the node's 50 MiB per state.
pub const max_archive = 32 * 1024 * 1024;
/// `<base>` at most: with ".tar.xz" it fits a plain tar name (100 bytes).
pub const max_base = 100 - ".tar.xz".len;

pub const Kind = enum { file, executable, symlink };

/// One file of the tree: `path` relative to the tree's root (no leading `/`),
/// `data` the blob's bytes, or a symbolic link's target.
pub const Entry = struct { path: []const u8, kind: Kind, data: []const u8 };

pub const Error = error{ InvalidState, InvalidArchive, InvalidSource, TooLarge, OutOfMemory };

/// `<name>-<tag>`, the archive's file name without `.tar.xz` and its top
/// folder: bytes other than letters, digits, `.`, `_` and `-` become `-` (a
/// tag `release/1.0` gives `-release-1.0`), a leading `.` becomes `-`, cut to
/// `max_base` bytes.
pub fn baseName(gpa: Allocator, name: []const u8, tag: []const u8) Allocator.Error![]u8 {
    const joined = try std.mem.concat(gpa, u8, &.{ name, "-", tag });
    const out = joined[0..@min(joined.len, max_base)];
    for (out) |*ch| switch (ch.*) {
        'a'...'z', 'A'...'Z', '0'...'9', '.', '_', '-' => {},
        else => ch.* = '-',
    };
    if (out[0] == '.') out[0] = '-';
    return out;
}

/// The archive's file name: `<base>.tar.xz`.
pub fn fileName(gpa: Allocator, base: []const u8) Allocator.Error![]u8 {
    return std.mem.concat(gpa, u8, &.{ base, ".tar.xz" });
}

/// The download page every source archive holds: this text with the file's
/// name in place of each `{file}` (a plain name, see `baseName`: nothing to escape).
pub const page_template = @embedFile("source.html");

pub fn page(gpa: Allocator, file: []const u8) Allocator.Error![]u8 {
    return std.mem.replaceOwned(u8, gpa, page_template, "{file}", file);
}

fn lessPath(_: void, a: Entry, b: Entry) bool {
    return std.mem.order(u8, a.path, b.path) == .lt;
}

/// The tar of `entries` under `<base>/`, in path order (sorted here).
pub fn innerTar(gpa: Allocator, base: []const u8, entries: []const Entry) Allocator.Error![]u8 {
    const sorted = try gpa.dupe(Entry, entries);
    std.mem.sort(Entry, sorted, {}, lessPath);
    var out: std.ArrayList(u8) = .empty;
    for (sorted) |e| {
        const path = try std.mem.concat(gpa, u8, &.{ base, "/", e.path });
        const split = ustarSplit(path);
        const long_link = e.kind == .symlink and e.data.len > 100;
        if (split == null or long_link) {
            // a pax header first: the path and/or the link target that don't fit
            var pax: std.ArrayList(u8) = .empty;
            if (split == null) try paxRecord(gpa, &pax, "path", path);
            if (long_link) try paxRecord(gpa, &pax, "linkpath", e.data);
            try appendHeader(gpa, &out, .{ .name = "PaxHeader", .prefix = "", .mode = 0o644, .size = pax.items.len, .kind = 'x', .link = "" });
            try appendData(gpa, &out, pax.items);
        }
        const name_prefix: [2][]const u8 = if (split) |s| s else .{ path[0..@min(path.len, 100)], "" };
        const link = if (e.kind == .symlink) (if (long_link) e.data[0..100] else e.data) else "";
        try appendHeader(gpa, &out, .{
            .name = name_prefix[0],
            .prefix = name_prefix[1],
            .mode = switch (e.kind) {
                .file => 0o644,
                .executable => 0o755,
                .symlink => 0o777,
            },
            .size = if (e.kind == .symlink) 0 else e.data.len,
            .kind = if (e.kind == .symlink) '2' else '0',
            .link = link,
        });
        if (e.kind != .symlink) try appendData(gpa, &out, e.data);
    }
    try out.appendNTimes(gpa, 0, 1024);
    return out.toOwnedSlice(gpa);
}

/// `path` as ustar's (name, prefix): whole when it fits the name field, else
/// split at the first `/` whose rest fits it, with a prefix of at most 155;
/// null when neither works (then a pax header holds it).
fn ustarSplit(path: []const u8) ?[2][]const u8 {
    if (path.len <= 100) return .{ path, "" };
    for (path, 0..) |ch, i| {
        if (ch != '/') continue;
        if (i > 155) return null;
        const rest = path[i + 1 ..];
        if (rest.len == 0) return null;
        if (rest.len <= 100) return .{ rest, path[0..i] };
    }
    return null;
}

/// A pax record: "<length> <key>=<value>\n", the length counting itself.
fn paxRecord(gpa: Allocator, out: *std.ArrayList(u8), key: []const u8, value: []const u8) Allocator.Error!void {
    const body = key.len + value.len + 3; // " ", "=", "\n"
    var digits: usize = 1;
    while (true) {
        const total = body + digits;
        const d = std.fmt.count("{d}", .{total});
        if (d == digits) break;
        digits = d;
    }
    try out.print(gpa, "{d} {s}={s}\n", .{ body + digits, key, value });
}

const Header = struct { name: []const u8, prefix: []const u8, mode: u32, size: u64, kind: u8, link: []const u8 };

fn appendHeader(gpa: Allocator, out: *std.ArrayList(u8), h: Header) Allocator.Error!void {
    var header: [512]u8 = @splat(0);
    @memcpy(header[0..h.name.len], h.name);
    writeOctal(header[100..108], h.mode);
    writeOctal(header[108..116], 0);
    writeOctal(header[116..124], 0);
    writeOctal(header[124..136], h.size);
    writeOctal(header[136..148], 0);
    @memset(header[148..156], ' ');
    header[156] = h.kind;
    @memcpy(header[157..][0..h.link.len], h.link);
    @memcpy(header[257..263], "ustar\x00");
    @memcpy(header[263..265], "00");
    @memcpy(header[345..][0..h.prefix.len], h.prefix);
    writeOctal(header[148..155], checksum(&header)); // 6 digits, NUL, then the space stays
    try out.appendSlice(gpa, &header);
}

fn appendData(gpa: Allocator, out: *std.ArrayList(u8), data: []const u8) Allocator.Error!void {
    try out.appendSlice(gpa, data);
    try out.appendNTimes(gpa, 0, (512 - data.len % 512) % 512);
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

fn checksum(header: *const [512]u8) u64 {
    var sum: u64 = 0;
    for (header, 0..) |b, i| sum += if (i >= 148 and i < 156) ' ' else b;
    return sum;
}

/// What `build` makes: the state (its source id is BLAKE3 of it), the file's
/// name, and the inner archive's size.
pub const Built = struct { state: []u8, file: []u8, size: usize };

/// The source state for `entries` named `<name>-<tag>`; error.TooLarge past `max_archive`.
pub fn build(gpa: Allocator, name: []const u8, tag: []const u8, entries: []const Entry) Error!Built {
    const base = try baseName(gpa, name, tag);
    const file = try fileName(gpa, base);
    var total: usize = 0;
    for (entries) |e| total += 1024 + e.data.len + e.path.len; // headers, data, a pax header at most
    if (total > max_archive) return error.TooLarge;
    const inner = try freenet.webapp.xzStore(gpa, try innerTar(gpa, base, entries));
    if (inner.len > max_archive) return error.TooLarge;
    const outer = try archive.pack(gpa, &.{
        .{ .name = "index.html", .data = try page(gpa, file) },
        .{ .name = file, .data = inner },
    });
    return .{ .state = try freenet.webapp.buildState(gpa, "", outer), .file = file, .size = inner.len };
}

// ---- checking (the contract) ----------------------------------------------------------------

/// The checked parts of a source state.
pub const Checked = struct { file: []const u8, base: []const u8, entries: usize };

/// A source state as `build` makes it, checked: the web-app layout without
/// metadata; an archive of exactly the page and one `<base>.tar.xz`; the page
/// is `page(file)`; the inner file is a stored .xz (every check of archive.zig's)
/// around a tar whose every entry is a regular file, a symbolic link or a pax
/// header, under `<base>/`, with no `..` part, checksums and padding right,
/// then only zero blocks. Bytes beyond those rules (a mode, an mtime) aren't
/// checked: `zig fetch` and tar read them as they are, and the id commits to them.
pub fn check(gpa: Allocator, state: []const u8) Error!Checked {
    const parsed = freenet.webapp.parseState(state) catch return error.InvalidState;
    if (parsed.metadata.len != 0) return error.InvalidState;
    const files = archive.unpackUpTo(gpa, parsed.archive, max_archive + 64 * 1024, 2) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidArchive,
    };
    if (files.len != 2) return error.InvalidArchive;
    const index = archive.find(files, "index.html") orelse return error.InvalidArchive;
    const src = if (std.mem.eql(u8, files[0].name, "index.html")) files[1] else files[0];
    if (!std.mem.endsWith(u8, src.name, ".tar.xz")) return error.InvalidArchive;
    const base = src.name[0 .. src.name.len - ".tar.xz".len];
    if (base.len == 0) return error.InvalidArchive;
    if (!std.mem.eql(u8, index.data, try page(gpa, src.name))) return error.InvalidArchive;
    if (src.data.len > max_archive) return error.TooLarge;
    const tar_bytes = archive.storedXz(gpa, src.data, max_archive) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidSource,
    };
    return .{ .file = src.name, .base = base, .entries = try checkTar(tar_bytes, base) };
}

/// The inner tar's rules (see `check`). Returns the number of files and links.
fn checkTar(t: []const u8, base: []const u8) Error!usize {
    if (t.len % 512 != 0) return error.InvalidSource;
    var pos: usize = 0;
    var entries: usize = 0;
    var after_pax = false; // the entry after a pax header
    var pax_path = false; // it takes its path from the pax header
    while (pos < t.len) {
        const h = t[pos..][0..512];
        if (std.mem.allEqual(u8, h, 0)) {
            if (after_pax or t.len - pos < 1024 or !std.mem.allEqual(u8, t[pos..], 0)) return error.InvalidSource;
            return entries;
        }
        if (!std.mem.eql(u8, h[257..263], "ustar\x00") or !std.mem.eql(u8, h[263..265], "00")) return error.InvalidSource;
        if (try octal(h[148..156]) != checksum(h)) return error.InvalidSource;
        const size = try octal(h[124..136]);
        if (size > t.len - pos - 512) return error.InvalidSource;
        const n: usize = @intCast(size);
        const data = t[pos + 512 ..][0..n];
        const padded = (n + 511) / 512 * 512;
        if (!std.mem.allEqual(u8, t[pos + 512 + n .. pos + 512 + padded], 0)) return error.InvalidSource;
        switch (h[156]) {
            'x' => {
                if (after_pax) return error.InvalidSource; // one pax header per entry
                pax_path = try checkPax(data, base);
                after_pax = true;
            },
            '0', '2' => {
                if (h[156] == '2' and size != 0) return error.InvalidSource;
                if (!pax_path) try checkFieldPath(h, base);
                after_pax = false;
                pax_path = false;
                entries += 1;
            },
            else => return error.InvalidSource,
        }
        pos += 512 + padded;
    }
    return error.InvalidSource; // no end-of-archive blocks
}

/// A ustar entry's path (prefix + "/" + name, or name), checked.
fn checkFieldPath(h: *const [512]u8, base: []const u8) Error!void {
    const name = cstr(h[0..100]);
    const prefix = cstr(h[345..500]);
    if (name.len == 0) return error.InvalidSource;
    if (prefix.len == 0) return checkPath(name, base);
    var buf: [256]u8 = undefined;
    @memcpy(buf[0..prefix.len], prefix);
    buf[prefix.len] = '/';
    @memcpy(buf[prefix.len + 1 ..][0..name.len], name);
    return checkPath(buf[0 .. prefix.len + 1 + name.len], base);
}

fn cstr(field: []const u8) []const u8 {
    return field[0 .. std.mem.indexOfScalar(u8, field, 0) orelse field.len];
}

/// Under `<base>/`, something after it, no empty, `.` or `..` part, no NUL.
fn checkPath(path: []const u8, base: []const u8) Error!void {
    if (path.len <= base.len + 1 or !std.mem.startsWith(u8, path, base) or path[base.len] != '/') return error.InvalidSource;
    var parts = std.mem.splitScalar(u8, path[base.len + 1 ..], '/');
    while (parts.next()) |p| {
        if (p.len == 0 or std.mem.eql(u8, p, ".") or std.mem.eql(u8, p, "..")) return error.InvalidSource;
        if (std.mem.indexOfScalar(u8, p, 0) != null) return error.InvalidSource;
    }
}

/// A pax header's records, each "<length> <key>=<value>\n" with the right
/// length; only `path` and `linkpath`. Returns whether it names the path (checked).
fn checkPax(data: []const u8, base: []const u8) Error!bool {
    var rest = data;
    var has_path = false;
    if (rest.len == 0) return error.InvalidSource;
    while (rest.len > 0) {
        const space = std.mem.indexOfScalar(u8, rest, ' ') orelse return error.InvalidSource;
        const len = std.fmt.parseInt(usize, rest[0..space], 10) catch return error.InvalidSource;
        if (len > rest.len or len < space + 3 or rest[len - 1] != '\n') return error.InvalidSource;
        const kv = rest[space + 1 .. len - 1];
        const eq = std.mem.indexOfScalar(u8, kv, '=') orelse return error.InvalidSource;
        const key = kv[0..eq];
        if (std.mem.eql(u8, key, "path")) {
            if (has_path) return error.InvalidSource;
            try checkPath(kv[eq + 1 ..], base);
            has_path = true;
        } else if (!std.mem.eql(u8, key, "linkpath")) return error.InvalidSource;
        rest = rest[len..];
    }
    return has_path;
}

fn octal(field: []const u8) Error!u64 {
    var i: usize = 0;
    while (i < field.len and field[i] == ' ') i += 1;
    const start = i;
    var value: u64 = 0;
    while (i < field.len and field[i] >= '0' and field[i] <= '7') : (i += 1) value = value * 8 + (field[i] - '0');
    if (i == start) return error.InvalidSource;
    for (field[i..]) |ch| if (ch != 0 and ch != ' ') return error.InvalidSource;
    return value;
}

// ---- tests ------------------------------------------------------------------------------------

const testing = std.testing;

/// `s` repeated `n` times at compile time (Zig 0.17 has no `**`; records.zig has the same).
inline fn repeat(comptime s: []const u8, comptime n: usize) *const [s.len * n]u8 {
    return &struct {
        const value: [s.len * n]u8 = blk: {
            var out: [s.len * n]u8 = undefined;
            for (0..n) |i| @memcpy(out[i * s.len ..][0..s.len], s);
            break :blk out;
        };
    }.value;
}

/// A small tree: nested paths, an executable, a link, a path past 100 bytes
/// that splits, and one that doesn't (a pax header).
pub fn testTree(a: Allocator) ![]const Entry {
    const long_split = "deep/" ++ repeat("d", 60) ++ "/" ++ repeat("f", 90) ++ ".txt";
    const long_pax = "x/" ++ repeat("p", 120) ++ ".txt";
    _ = a;
    return &.{
        .{ .path = "src/main.zig", .kind = .file, .data = "pub fn main() void {}\n" },
        .{ .path = "build.zig.zon", .kind = .file, .data = ".{ .name = .demo, .version = \"0.1.0\", .paths = .{\"\"} }\n" },
        .{ .path = "build.zig", .kind = .file, .data = "const std = @import(\"std\");\npub fn build(_: *std.Build) void {}\n" },
        .{ .path = "tools/run.sh", .kind = .executable, .data = "#!/bin/sh\necho hi\n" },
        .{ .path = "README", .kind = .symlink, .data = "src/main.zig" },
        .{ .path = long_split, .kind = .file, .data = "split\n" },
        .{ .path = long_pax, .kind = .file, .data = "pax\n" },
    };
}

test "baseName: plain names, cut to fit" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("freenet-zig-v0.3.1", try baseName(a, "freenet-zig", "v0.3.1"));
    try testing.expectEqualStrings("hive-release-1.0-rc-1", try baseName(a, "hive", "release/1.0+rc 1"));
    try testing.expectEqualStrings("-x-y", try baseName(a, ".x", "y"));
    try testing.expectEqual(max_base, (try baseName(a, repeat("n", 80), repeat("t", 80))).len);
    try testing.expectEqualStrings("hive-v1.tar.xz", try fileName(a, "hive-v1"));
}

test "build: a state the check accepts, the same bytes every time" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const tree = try testTree(a);
    const one = try build(a, "demo", "v1", tree);
    // another order of the same entries: the same state
    const reversed = try a.dupe(Entry, tree);
    std.mem.reverse(Entry, reversed);
    const two = try build(a, "demo", "v1", reversed);
    try testing.expectEqualSlices(u8, one.state, two.state);
    try testing.expectEqualStrings("demo-v1.tar.xz", one.file);
    const c = try check(a, one.state);
    try testing.expectEqualStrings("demo-v1.tar.xz", c.file);
    try testing.expectEqual(tree.len, c.entries);
    // pinned: web/git.js sourceState makes the same (tests/web_test.js has this id)
    const id = freenet.types.blake3(&.{one.state});
    try testing.expectEqualStrings("9c6331a301425ddc93c19240b8ea08b1e1eb9d0a11817f81f1bfec2528bcbe1f", &std.fmt.bytesToHex(id, .lower));
}

test "the inner tar reads back with std.tar: paths, modes, links" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const tree = try testTree(a);
    const t = try innerTar(a, "demo-v1", tree);
    var reader: std.Io.Reader = .fixed(t);
    var file_name: [std.fs.max_path_bytes]u8 = undefined;
    var link_name: [std.fs.max_path_bytes]u8 = undefined;
    var it: std.tar.Iterator = .init(&reader, .{ .file_name_buffer = &file_name, .link_name_buffer = &link_name });
    var seen: usize = 0;
    while (try it.next()) |f| {
        seen += 1;
        try testing.expect(std.mem.startsWith(u8, f.name, "demo-v1/"));
        const rel = f.name["demo-v1/".len..];
        const want = for (tree) |e| {
            if (std.mem.eql(u8, e.path, rel)) break e;
        } else return error.TestUnexpectedResult;
        switch (want.kind) {
            .symlink => {
                try testing.expectEqual(std.tar.FileKind.sym_link, f.kind);
                try testing.expectEqualStrings(want.data, f.link_name);
            },
            else => {
                try testing.expectEqual(std.tar.FileKind.file, f.kind);
                try testing.expectEqual(@as(u32, if (want.kind == .executable) 0o755 else 0o644), f.mode);
                var got: std.Io.Writer.Allocating = .init(a);
                try it.streamRemaining(f, &got.writer);
                try testing.expectEqualStrings(want.data, got.written());
            },
        }
    }
    try testing.expectEqual(tree.len, seen);
}

test "check refuses what isn't a source state" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const tree = try testTree(a);
    const inner = try freenet.webapp.xzStore(a, try innerTar(a, "demo-v1", tree));
    const good_page = try page(a, "demo-v1.tar.xz");
    const wrap = struct {
        fn state(al: Allocator, files: []const archive.File) ![]u8 {
            return freenet.webapp.buildState(al, "", try archive.pack(al, files));
        }
    }.state;
    _ = try check(a, try wrap(a, &.{ .{ .name = "index.html", .data = good_page }, .{ .name = "demo-v1.tar.xz", .data = inner } }));

    // another page, an extra file, no page, a name that isn't .tar.xz, a page naming another file
    try testing.expectError(error.InvalidArchive, check(a, try wrap(a, &.{ .{ .name = "index.html", .data = "<script>x</script>" }, .{ .name = "demo-v1.tar.xz", .data = inner } })));
    try testing.expectError(error.InvalidArchive, check(a, try wrap(a, &.{ .{ .name = "index.html", .data = good_page }, .{ .name = "demo-v1.tar.xz", .data = inner }, .{ .name = "x.js", .data = "1" } })));
    try testing.expectError(error.InvalidArchive, check(a, try wrap(a, &.{.{ .name = "demo-v1.tar.xz", .data = inner }})));
    try testing.expectError(error.InvalidArchive, check(a, try wrap(a, &.{ .{ .name = "index.html", .data = try page(a, "demo-v1.zip") }, .{ .name = "demo-v1.zip", .data = inner } })));
    try testing.expectError(error.InvalidArchive, check(a, try wrap(a, &.{ .{ .name = "index.html", .data = try page(a, "other.tar.xz") }, .{ .name = "demo-v1.tar.xz", .data = inner } })));
    // metadata, not an archive
    try testing.expectError(error.InvalidState, check(a, try freenet.webapp.buildState(a, "meta", try archive.pack(a, &.{.{ .name = "index.html", .data = good_page }}))));
    try testing.expectError(error.InvalidState, check(a, "junk"));

    const bad = struct {
        fn source(al: Allocator, tar_bytes: []const u8, pg: []const u8) ![]u8 {
            return freenet.webapp.buildState(al, "", try archive.pack(al, &.{ .{ .name = "index.html", .data = pg }, .{ .name = "demo-v1.tar.xz", .data = try freenet.webapp.xzStore(al, tar_bytes) } }));
        }
    }.source;
    // the inner tar under another folder, escaping it, a directory entry, a hard link, a flipped byte
    try testing.expectError(error.InvalidSource, check(a, try bad(a, try innerTar(a, "other", tree), good_page)));
    try testing.expectError(error.InvalidSource, check(a, try bad(a, try innerTar(a, "demo-v1", &.{.{ .path = "../evil", .kind = .file, .data = "x" }}), good_page)));
    try testing.expectError(error.InvalidSource, check(a, try bad(a, try innerTar(a, "demo-v1", &.{.{ .path = "a//b", .kind = .file, .data = "x" }}), good_page)));
    for ("51") |kind| {
        const t = try innerTar(a, "demo-v1", &.{.{ .path = "a", .kind = .file, .data = "" }});
        t[156] = kind;
        @memset(t[148..156], ' ');
        writeOctal(t[148..155], checksum(t[0..512]));
        try testing.expectError(error.InvalidSource, check(a, try bad(a, t, good_page)));
    }
    const flipped = try innerTar(a, "demo-v1", tree);
    flipped[10] ^= 1; // a name byte: the checksum no longer matches
    try testing.expectError(error.InvalidSource, check(a, try bad(a, flipped, good_page)));
    // not a stored xz: a real tar.xz from elsewhere
    try testing.expectError(error.InvalidSource, check(a, try wrap(a, &.{ .{ .name = "index.html", .data = good_page }, .{ .name = "demo-v1.tar.xz", .data = "\xfd7zXZ\x00junk" } })));
}

test "build refuses a tree over the cap" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const big = try a.alloc(u8, max_archive);
    @memset(big, 'x');
    try testing.expectError(error.TooLarge, build(a, "demo", "v1", &.{.{ .path = "big", .kind = .file, .data = big }}));
}
