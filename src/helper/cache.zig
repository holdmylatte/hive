//! The user's cache folder (HV-121): where the helper keeps what outlives a
//! repository, the MCP's mirrors (mcp.zig) and the chunks a fetch has read.
//!
//! The folder is the system's own for caches:
//!
//!     any OS             HIVE_CACHE_DIR, when set
//!     macOS              ~/Library/Caches/hive
//!     Linux and others   $XDG_CACHE_HOME/hive, else ~/.cache/hive
//!     Windows            %LOCALAPPDATA%\hive\cache
//!
//! Until HV-121 macOS used the Linux folder; the MCP's mirrors are moved from
//! there once (`moveMirrors`).
//!
//! **Chunks** (`<root>/chunks/<id hex>`): every chunk of a chunked push
//! (HV-112) a fetch reads from the node, parity and rebuilt chunks too, is
//! kept here as its contract state, so a clone that stops halfway (git
//! deletes the folder it made, and the repository's own cache with it)
//! takes them from here when it runs again instead of from the network. A
//! chunk's id is the hash of its state: one read from here is checked
//! against it again, and one that doesn't match is deleted and read from
//! the node. A push's chunks go once it's unbundled (or, in a shallow or
//! partial fetch, once the objects taken are in), so the folder only holds
//! what fetches that stopped left; at the start of a fetch, what's older
//! than 7 days goes, then the oldest until the folder is under 1 GiB. A
//! folder that can't be made or written leaves the cache off for the run:
//! one line says so, and the fetch goes on as before.

const std = @import("std");
const builtin = @import("builtin");
const freenet = @import("freenet");
const chunks = @import("chunks");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const sep = std.fs.path.sep_str;

/// What a fetch leaves at most, past which the oldest go: a few clones' worth
/// of freenet-core (206 MiB) stopped halfway.
pub const max_bytes: u64 = 1 << 30;
/// What a fetch that stopped left is kept this long.
pub const max_age_ns: i96 = 7 * std.time.ns_per_day;

/// The cache folder: HIVE_CACHE_DIR, else the system's (above). Null when
/// there's no home folder to put one in.
pub fn root(gpa: Allocator, env: *const std.process.Environ.Map) !?[]const u8 {
    return rootFor(gpa, env, builtin.os.tag);
}

pub fn rootFor(gpa: Allocator, env: *const std.process.Environ.Map, os: std.Target.Os.Tag) !?[]const u8 {
    if (env.get("HIVE_CACHE_DIR")) |d| if (d.len > 0) return d;
    switch (os) {
        .windows => {
            const l = env.get("LOCALAPPDATA") orelse return null;
            if (l.len == 0) return null;
            return try std.fmt.allocPrint(gpa, "{s}\\hive\\cache", .{l});
        },
        .macos => {
            const home = env.get("HOME") orelse return null;
            if (home.len == 0) return null;
            return try std.fmt.allocPrint(gpa, "{s}/Library/Caches/hive", .{home});
        },
        else => return try xdgRoot(gpa, env),
    }
}

/// $XDG_CACHE_HOME/hive, else ~/.cache/hive: Linux's, and macOS's before HV-121.
fn xdgRoot(gpa: Allocator, env: *const std.process.Environ.Map) !?[]const u8 {
    if (env.get("XDG_CACHE_HOME")) |x| if (x.len > 0) return try std.fmt.allocPrint(gpa, "{s}/hive", .{x});
    const home = env.get("HOME") orelse return null;
    if (home.len == 0) return null;
    return try std.fmt.allocPrint(gpa, "{s}/.cache/hive", .{home});
}

/// macOS, once: the MCP's mirrors move from the folder used before HV-121
/// (`~/.cache/hive/mirrors`, or under $XDG_CACHE_HOME) to the new one, by a
/// rename, when the new one has none yet. Nothing else there is touched. If
/// the rename fails they stay, and the MCP makes them again as it needs
/// them. Whether they moved.
pub fn moveMirrors(gpa: Allocator, io: Io, env: *const std.process.Environ.Map) bool {
    return moveMirrorsFor(gpa, io, env, builtin.os.tag);
}

pub fn moveMirrorsFor(gpa: Allocator, io: Io, env: *const std.process.Environ.Map, os: std.Target.Os.Tag) bool {
    if (os != .macos) return false;
    if (env.get("HIVE_CACHE_DIR")) |d| if (d.len > 0) return false;
    const new = (rootFor(gpa, env, os) catch return false) orelse return false;
    const old = (xdgRoot(gpa, env) catch return false) orelse return false;
    if (std.mem.eql(u8, old, new)) return false;
    const cwd = Io.Dir.cwd();
    const from = std.fmt.allocPrint(gpa, "{s}/mirrors", .{old}) catch return false;
    const to = std.fmt.allocPrint(gpa, "{s}/mirrors", .{new}) catch return false;
    if (cwd.statFile(io, to, .{})) |_| return false else |_| {}
    const st = cwd.statFile(io, from, .{}) catch return false;
    if (st.kind != .directory) return false;
    cwd.createDirPath(io, new) catch return false;
    cwd.rename(from, cwd, to, io) catch return false;
    return true;
}

// ---- chunks ------------------------------------------------------------------------------

/// `<root>/chunks` while the cache is on for this run; null when it's off
/// (never opened, no folder, or a write failed).
var chunk_dir: ?[]const u8 = null;

/// The start of a fetch: the chunk cache is on from here, after pruning
/// (`prune`). Off, with one line, when the folder can't be made.
pub fn openChunks(gpa: Allocator, io: Io, env: *const std.process.Environ.Map) void {
    if (chunk_dir != null) return;
    const r = (root(gpa, env) catch return) orelse {
        say("there's no home folder for a cache", .{});
        return;
    };
    openChunksAt(gpa, io, std.fmt.allocPrint(gpa, "{s}" ++ sep ++ "chunks", .{r}) catch return);
}

pub fn openChunksAt(gpa: Allocator, io: Io, dir: []const u8) void {
    Io.Dir.cwd().createDirPath(io, dir) catch |err| {
        say("{s} can't be made ({t})", .{ dir, err });
        return;
    };
    chunk_dir = dir;
    prune(gpa, io, dir, Io.Timestamp.now(io, .real), max_age_ns, max_bytes) catch {};
}

/// Off again (tests).
pub fn closeChunks() void {
    chunk_dir = null;
}

pub fn on() bool {
    return chunk_dir != null;
}

fn say(comptime fmt: []const u8, args: anytype) void {
    if (builtin.is_test) return;
    std.debug.print("hive: the chunk cache is off: " ++ fmt ++ ". A clone that stops will start over\n", args);
}

fn pathOf(a: Allocator, dir: []const u8, id: [32]u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}" ++ sep ++ "{x}", .{ dir, &id });
}

/// Chunk `piece`'s bytes if the cache has it, checked against its id and
/// length; one that doesn't match is deleted. `a`'s.
pub fn get(a: Allocator, io: Io, piece: chunks.Piece) ?[]const u8 {
    const dir = chunk_dir orelse return null;
    const path = pathOf(a, dir, piece.id) catch return null;
    const cwd = Io.Dir.cwd();
    const state = cwd.readFileAlloc(io, path, a, .limited(chunks.max_chunk + (1 << 20))) catch return null;
    const ok = std.mem.eql(u8, &freenet.types.blake3(&.{state}), &piece.id);
    const bytes = if (ok) chunks.checkState(a, state) catch null else null;
    if (bytes == null or bytes.?.len != piece.len) {
        cwd.deleteFile(io, path) catch {};
        return null;
    }
    return bytes.?;
}

/// HV-179: whether the cache holds a file for chunk `piece` (not checked: `get` checks it).
pub fn has(io: Io, piece: chunks.Piece) bool {
    const dir = chunk_dir orelse return false;
    var buf: [1024]u8 = undefined;
    const path = std.fmt.bufPrint(&buf, "{s}" ++ sep ++ "{x}", .{ dir, &piece.id }) catch return false;
    Io.Dir.cwd().access(io, path, .{}) catch return false;
    return true;
}

/// Keeps chunk `id`'s `state` (already checked against `id`): to a
/// temporary name, then renamed, so a run killed meanwhile leaves no half
/// chunk under its id. A failure turns the cache off for the run.
pub fn put(io: Io, id: [32]u8, state: []const u8) void {
    if (keep(io, id, state)) |err| turnOff(err);
}

/// HV-179: `put` for a fetch's reading threads: the cache stays as it is (only the main thread
/// turns it off, with `turnOff`); the error, if the chunk couldn't be kept.
pub fn keep(io: Io, id: [32]u8, state: []const u8) ?anyerror {
    const dir = chunk_dir orelse return error.CacheOff;
    var rnd: [6]u8 = undefined;
    io.random(&rnd);
    var buf: [1024]u8 = undefined;
    const final = std.fmt.bufPrint(&buf, "{s}" ++ sep ++ "{x}", .{ dir, &id }) catch return error.NameTooLong;
    var tbuf: [1024]u8 = undefined;
    const tmp = std.fmt.bufPrint(&tbuf, "{s}.tmp-{x}", .{ final, &rnd }) catch return error.NameTooLong;
    const cwd = Io.Dir.cwd();
    cwd.writeFile(io, .{ .sub_path = tmp, .data = state }) catch |err| {
        cwd.deleteFile(io, tmp) catch {};
        return err;
    };
    cwd.rename(tmp, cwd, final, io) catch |err| {
        cwd.deleteFile(io, tmp) catch {};
        return err;
    };
    return null;
}

/// A write failed (`keep`): the cache is off for the rest of the run, with one line.
pub fn turnOff(err: anyerror) void {
    const dir = chunk_dir orelse return;
    if (err == error.CacheOff) return;
    say("{s} can't be written ({t})", .{ dir, err });
    chunk_dir = null;
}

/// Deletes the chunks of `pieces` (a push's, once its objects are in).
pub fn drop(io: Io, pieces: []const chunks.Piece) void {
    const dir = chunk_dir orelse return;
    var buf: [1024]u8 = undefined;
    for (pieces) |p| {
        const path = std.fmt.bufPrint(&buf, "{s}" ++ sep ++ "{x}", .{ dir, &p.id }) catch return;
        Io.Dir.cwd().deleteFile(io, path) catch {};
    }
}

/// A chunked push's every piece: its bundle's, its index's and its parity chunks.
pub fn piecesOf(gpa: Allocator, m: chunks.Manifest) ![]const chunks.Piece {
    return std.mem.concat(gpa, chunks.Piece, &.{ m.chunks, m.ichunks, m.parity });
}

/// Of `dir`'s chunks (and temporary files): those older than `age_ns` at
/// `now` go, then the oldest until the rest come to `limit` bytes or less.
/// Names that aren't a chunk's are left alone.
pub fn prune(gpa: Allocator, io: Io, dir: []const u8, now: Io.Timestamp, age_ns: i96, limit: u64) !void {
    var d = Io.Dir.cwd().openDir(io, dir, .{ .iterate = true }) catch return;
    defer d.close(io);
    const Entry = struct { name: []const u8, mtime: i96, size: u64 };
    var kept: std.ArrayList(Entry) = .empty;
    defer {
        for (kept.items) |e| gpa.free(e.name);
        kept.deinit(gpa);
    }
    var total: u64 = 0;
    var it = d.iterate();
    while (try it.next(io)) |e| {
        if (e.kind != .file or !isChunkName(e.name)) continue;
        const st = d.statFile(io, e.name, .{ .follow_symlinks = false }) catch continue;
        if (now.nanoseconds - st.mtime.nanoseconds > age_ns) {
            d.deleteFile(io, e.name) catch {};
            continue;
        }
        try kept.append(gpa, .{ .name = try gpa.dupe(u8, e.name), .mtime = st.mtime.nanoseconds, .size = st.size });
        total += st.size;
    }
    if (total <= limit) return;
    std.mem.sort(Entry, kept.items, {}, struct {
        fn older(_: void, x: Entry, y: Entry) bool {
            return x.mtime < y.mtime or (x.mtime == y.mtime and std.mem.order(u8, x.name, y.name) == .lt);
        }
    }.older);
    for (kept.items) |e| {
        if (total <= limit) break;
        d.deleteFile(io, e.name) catch continue;
        total -= e.size;
    }
}

/// A chunk's name (64 hex digits), or a temporary one (`<64 hex>.tmp-…`).
fn isChunkName(name: []const u8) bool {
    if (name.len < 64) return false;
    for (name[0..64]) |c| if (!std.ascii.isHex(c)) return false;
    return name.len == 64 or std.mem.startsWith(u8, name[64..], ".tmp-");
}

// ---- tests -------------------------------------------------------------------------------

const testing = std.testing;

test "HV-121: the cache folder on each OS; HIVE_CACHE_DIR first" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env: std.process.Environ.Map = .init(a);
    try env.put("HOME", "/Users/bee");
    try testing.expectEqualStrings("/Users/bee/Library/Caches/hive", (try rootFor(a, &env, .macos)).?);
    try testing.expectEqualStrings("/Users/bee/.cache/hive", (try rootFor(a, &env, .linux)).?);
    try testing.expect(try rootFor(a, &env, .windows) == null);
    try env.put("XDG_CACHE_HOME", "/xdg");
    try testing.expectEqualStrings("/xdg/hive", (try rootFor(a, &env, .linux)).?);
    try testing.expectEqualStrings("/xdg/hive", (try rootFor(a, &env, .freebsd)).?);
    try testing.expectEqualStrings("/Users/bee/Library/Caches/hive", (try rootFor(a, &env, .macos)).?); // native, XDG or not
    try env.put("LOCALAPPDATA", "C:\\Users\\bee\\AppData\\Local");
    try testing.expectEqualStrings("C:\\Users\\bee\\AppData\\Local\\hive\\cache", (try rootFor(a, &env, .windows)).?);
    try env.put("HIVE_CACHE_DIR", "/elsewhere");
    for ([_]std.Target.Os.Tag{ .macos, .linux, .windows }) |os| try testing.expectEqualStrings("/elsewhere", (try rootFor(a, &env, os)).?);
    var bare: std.process.Environ.Map = .init(a);
    try testing.expect(try rootFor(a, &bare, .macos) == null);
    try testing.expect(try rootFor(a, &bare, .linux) == null);
}

test "HV-121: macOS moves the mirrors once, from ~/.cache/hive or $XDG_CACHE_HOME" {
    const io = testing.io;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const home = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
    var env: std.process.Environ.Map = .init(a);
    try env.put("HOME", home);

    // not on Linux, and nothing to move
    try testing.expect(!moveMirrorsFor(a, io, &env, .linux));
    try testing.expect(!moveMirrorsFor(a, io, &env, .macos));

    try tmp.dir.createDirPath(io, ".cache/hive/mirrors/ab/x/full.git");
    try tmp.dir.writeFile(io, .{ .sub_path = ".cache/hive/mirrors/ab/x/full.git/HEAD", .data = "ref: refs/heads/main\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = ".cache/hive/other", .data = "left alone" });
    try testing.expect(!moveMirrorsFor(a, io, &env, .linux));
    try testing.expect(moveMirrorsFor(a, io, &env, .macos));
    const moved = try tmp.dir.readFileAlloc(io, "Library/Caches/hive/mirrors/ab/x/full.git/HEAD", a, .limited(64));
    try testing.expectEqualStrings("ref: refs/heads/main\n", moved);
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, ".cache/hive/mirrors", .{}));
    try testing.expectEqualStrings("left alone", try tmp.dir.readFileAlloc(io, ".cache/hive/other", a, .limited(64)));
    try testing.expect(!moveMirrorsFor(a, io, &env, .macos)); // once

    // the new folder has mirrors already: the old ones stay
    try tmp.dir.createDirPath(io, ".cache/hive/mirrors/cd");
    try testing.expect(!moveMirrorsFor(a, io, &env, .macos));
    _ = try tmp.dir.statFile(io, ".cache/hive/mirrors/cd", .{});

    // $XDG_CACHE_HOME was the folder before
    try tmp.dir.deleteTree(io, "Library");
    try tmp.dir.createDirPath(io, "xdg/hive/mirrors/ef");
    try env.put("XDG_CACHE_HOME", try std.fmt.allocPrint(a, "{s}/xdg", .{home}));
    try testing.expect(moveMirrorsFor(a, io, &env, .macos));
    _ = try tmp.dir.statFile(io, "Library/Caches/hive/mirrors/ef", .{});

    // HIVE_CACHE_DIR: nothing moves
    try tmp.dir.deleteTree(io, "Library");
    try tmp.dir.createDirPath(io, "xdg/hive/mirrors/gh");
    try env.put("HIVE_CACHE_DIR", try std.fmt.allocPrint(a, "{s}/mine", .{home}));
    try testing.expect(!moveMirrorsFor(a, io, &env, .macos));
}

fn testChunk(a: Allocator, fill: u8, len: usize) !struct { piece: chunks.Piece, state: []u8 } {
    const bytes = try a.alloc(u8, len);
    @memset(bytes, fill);
    const state = try chunks.buildState(a, bytes);
    return .{ .piece = .{ .id = freenet.types.blake3(&.{state}), .len = len }, .state = state };
}

test "HV-121: a chunk kept, read back checked; a corrupt one is deleted, not used; dropped" {
    const io = testing.io;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    defer closeChunks();
    const one = try testChunk(a, 'x', 3000);
    const two = try testChunk(a, 'y', 5000);

    // off: nothing kept, nothing found
    put(io, one.piece.id, one.state);
    try testing.expect(get(a, io, one.piece) == null);

    openChunksAt(a, io, try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/chunks", .{&tmp.sub_path}));
    try testing.expect(on());
    put(io, one.piece.id, one.state);
    put(io, two.piece.id, two.state);
    const got = get(a, io, one.piece) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, 3000), got.len);
    try testing.expect(got[0] == 'x' and got[2999] == 'x');

    // a corrupt one (a flipped byte): not used, and gone
    const name = try std.fmt.allocPrint(a, "chunks/{x}", .{&two.piece.id});
    const bad = try a.dupe(u8, two.state);
    bad[bad.len / 2] ^= 0xff;
    try tmp.dir.writeFile(io, .{ .sub_path = name, .data = bad });
    try testing.expect(get(a, io, two.piece) == null);
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, name, .{}));
    // the right state under another chunk's id, or a wrong length: not used
    try tmp.dir.writeFile(io, .{ .sub_path = name, .data = one.state });
    try testing.expect(get(a, io, two.piece) == null);
    put(io, one.piece.id, one.state);
    try testing.expect(get(a, io, .{ .id = one.piece.id, .len = 2999 }) == null);

    put(io, one.piece.id, one.state);
    put(io, two.piece.id, two.state);
    drop(io, &.{ one.piece, two.piece });
    try testing.expect(get(a, io, one.piece) == null);
    try testing.expect(get(a, io, two.piece) == null);
    var d = try tmp.dir.openDir(io, "chunks", .{ .iterate = true });
    defer d.close(io);
    var it = d.iterate();
    try testing.expect(try it.next(io) == null); // no temporary files left either
}

test "HV-121: pruning by age, then the oldest past the size limit; other names left alone" {
    const io = testing.io;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}", .{&tmp.sub_path});
    const now = Io.Timestamp.now(io, .real);
    const day: i96 = std.time.ns_per_day;
    const names = [_][]const u8{ "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee.tmp-0102", "notes.txt" };
    const ages = [_]i96{ 9 * day, 3 * day, 2 * day, 1 * day, 8 * day, 30 * day };
    for (names, ages) |n, age| {
        try tmp.dir.writeFile(io, .{ .sub_path = n, .data = "0123456789" });
        try tmp.dir.setTimestamps(io, n, .{ .modify_timestamp = .{ .new = .fromNanoseconds(now.nanoseconds - age) } });
    }
    // by age: a (9 days) and the temporary e (8 days) go; notes.txt isn't a chunk's
    try prune(a, io, dir, now, max_age_ns, max_bytes);
    for (names, [_]bool{ false, true, true, true, false, true }) |n, there|
        try testing.expectEqual(there, if (tmp.dir.statFile(io, n, .{})) |_| true else |_| false);
    // by size: 30 bytes left, 15 allowed: b and c, the oldest, go
    try prune(a, io, dir, now, max_age_ns, 15);
    for (names, [_]bool{ false, false, false, true, false, true }) |n, there|
        try testing.expectEqual(there, if (tmp.dir.statFile(io, n, .{})) |_| true else |_| false);
    // a folder that isn't there: nothing to do
    try prune(a, io, try std.fmt.allocPrint(a, "{s}/none", .{dir}), now, max_age_ns, max_bytes);
}

test "HV-121: a folder that can't be made leaves the cache off" {
    const io = testing.io;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    defer closeChunks();
    try tmp.dir.writeFile(io, .{ .sub_path = "file", .data = "a file, not a folder" });
    openChunksAt(a, io, try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/file/chunks", .{&tmp.sub_path}));
    try testing.expect(!on());
}
