//! HV-190: a job's outputs: the regular files it left at the top of its
//! `out/` folder (`$HIVE_CI_OUT`, next to the checkout), each named, sized and
//! hashed (BLAKE3) by the runner, outside the job's VM, after the job ended.
//! The files themselves aren't uploaded (the owner's call, 2026-12-15:
//! hashes only; files with releases, HV-97).
//!
//! The folder lives on the job's own disk (its volume, its ext4), never a
//! host folder: nothing the job does there reaches the host. After the job,
//! a second, short sandbox step (`collect_script`, root, no network: Apple's
//! container runs it in a VM of its own on the same volume; Firecracker's
//! hive-init runs it once it has stopped every process of the job) writes
//! the count of regular files, then a tar of the first `max_files` by name.
//! The runner reads that stream strictly (`Reader`): regular files only,
//! names checked (attest.validName), no more than the job's disk in all, in a
//! set time; anything else is left out and counted. A symlink, a FIFO or a
//! folder in out/ is never followed or read: find's `-type f` doesn't list it.

const std = @import("std");
const attest = @import("attest");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Blake3 = std.crypto.hash.Blake3;

pub const max_files = attest.max_outputs;
/// The sandbox step's time.
pub const timeout_s: u32 = 300;

/// The sandbox step, as root in the job's VM or a VM on its disk, from the
/// folder holding `out/` (the job's folder: /job). Its standard output: 8
/// digits (how many regular files out/ has), then a tar of the first
/// `max_files` by name. Nothing on standard error reaches it.
pub const collect_script =
    "cd /job/out 2>/dev/null || { printf '%08d' 0; exit 0; }; " ++
    "n=$(find . -maxdepth 1 -type f | wc -l); printf '%08d' \"$((n))\"; " ++
    "find . -maxdepth 1 -type f | LC_ALL=C sort | head -n " ++ std.fmt.comptimePrint("{d}", .{max_files}) ++ " | tar -cf - -T - 2>/dev/null; exit 0";

pub const Collected = struct {
    files: []const attest.Output = &.{},
    /// regular files of out/ not listed: past `max_files`, or a name attest.validName refuses
    left: u32 = 0,
    /// why the outputs weren't read (said in the run's log), null when they were (or out/ was empty)
    problem: ?[]const u8 = null,
};

/// Reads `collect_script`'s output as it comes (`feed`), then `finish`.
pub const Reader = struct {
    gpa: Allocator,
    /// the most bytes taken in all (the job's disk): past it, the rest is refused
    max_total: u64,
    total: u64 = 0,
    count_buf: [8]u8 = undefined,
    count_len: u8 = 0,
    count: ?u32 = null,
    header: [512]u8 = undefined,
    header_len: u16 = 0,
    state: union(enum) {
        count,
        header,
        /// a regular file's bytes
        file: struct { remaining: u64, pad: u16, hasher: Blake3, name: ?[]const u8, size: u64 },
        /// bytes skipped: a GNU long name's (kept in `long_name`), or anything not a regular file
        skip: struct { remaining: u64, pad: u16, long_name: bool },
        done,
        failed: []const u8,
    } = .count,
    /// a GNU 'L' entry's name, for the entry after it
    long_name: std.ArrayList(u8) = .empty,
    /// the entry after a pax header: its name can't be trusted, so it's left out
    next_left_out: bool = false,
    files: std.ArrayList(attest.Output) = .empty,
    left_out: u32 = 0,

    pub fn feed(r: *Reader, bytes_in: []const u8) Allocator.Error!void {
        var bytes = bytes_in;
        r.total += bytes.len;
        if (r.total > r.max_total + 64 * 1024) {
            if (r.state != .done and r.state != .failed) r.state = .{ .failed = "the job's outputs came to more than its disk" };
            return;
        }
        while (bytes.len > 0 or r.complete()) switch (r.state) {
            .done, .failed => return,
            .count => {
                const n = @min(bytes.len, 8 - r.count_len);
                @memcpy(r.count_buf[r.count_len..][0..n], bytes[0..n]);
                r.count_len += @intCast(n);
                bytes = bytes[n..];
                if (r.count_len < 8) continue;
                r.count = std.fmt.parseInt(u32, &r.count_buf, 10) catch {
                    r.state = .{ .failed = "the sandbox didn't say what the job's out/ folder holds (a Firecracker root file system made before HV-190: run hive-runner setup again)" };
                    return;
                };
                r.state = .header;
            },
            .header => {
                const n = @min(bytes.len, 512 - r.header_len);
                @memcpy(r.header[r.header_len..][0..n], bytes[0..n]);
                r.header_len += @intCast(n);
                bytes = bytes[n..];
                if (r.header_len < 512) continue;
                r.header_len = 0;
                try r.onHeader();
            },
            .file => |*f| {
                if (f.remaining > 0) {
                    const n: usize = @intCast(@min(@as(u64, bytes.len), f.remaining));
                    f.hasher.update(bytes[0..n]);
                    f.remaining -= n;
                    bytes = bytes[n..];
                    if (f.remaining > 0) continue;
                }
                if (f.pad > 0) {
                    const n: u16 = @intCast(@min(bytes.len, f.pad));
                    f.pad -= n;
                    bytes = bytes[n..];
                    if (f.pad > 0) continue;
                }
                if (f.name) |name| {
                    var h: [32]u8 = undefined;
                    f.hasher.final(&h);
                    try r.files.append(r.gpa, .{ .name = name, .size = f.size, .hash = h });
                }
                r.state = .header;
            },
            .skip => |*s| {
                const total = s.remaining + s.pad;
                const n: usize = @intCast(@min(@as(u64, bytes.len), total));
                if (s.long_name) {
                    const content = bytes[0..@intCast(@min(@as(u64, n), s.remaining))];
                    if (r.long_name.items.len + content.len <= 1024) try r.long_name.appendSlice(r.gpa, content);
                }
                if (n <= s.remaining) s.remaining -= n else {
                    s.pad -= @intCast(n - s.remaining);
                    s.remaining = 0;
                }
                bytes = bytes[n..];
                if (s.remaining + s.pad == 0) r.state = .header;
            },
        };
    }

    /// A file or skipped entry with no bytes left to come: `feed` ends it now.
    fn complete(r: *Reader) bool {
        return switch (r.state) {
            .file => |f| f.remaining == 0 and f.pad == 0,
            .skip => |k| k.remaining == 0 and k.pad == 0,
            else => false,
        };
    }

    fn onHeader(r: *Reader) Allocator.Error!void {
        const h = &r.header;
        if (std.mem.allEqual(u8, h, 0)) {
            r.state = .done;
            return;
        }
        const size = parseSize(h[124..136]) orelse {
            r.state = .{ .failed = "the job's outputs weren't a tar this runner reads" };
            return;
        };
        const pad: u16 = @intCast((512 - size % 512) % 512);
        const flag = h[156];
        switch (flag) {
            'L' => { // GNU: the next entry's long name
                r.long_name.clearRetainingCapacity();
                r.state = .{ .skip = .{ .remaining = size, .pad = pad, .long_name = true } };
                return;
            },
            'x', 'g' => { // pax: the next entry's real name is in here; not read, so it's left out
                if (flag == 'x') r.next_left_out = true;
                r.state = .{ .skip = .{ .remaining = size, .pad = pad, .long_name = false } };
                return;
            },
            else => {},
        }
        // the entry's name: a long name before it, else ustar's prefix/name
        var name_buf: [256]u8 = undefined;
        const name: []const u8 = if (r.long_name.items.len > 0) std.mem.sliceTo(r.long_name.items, 0) else blk: {
            const base = std.mem.sliceTo(h[0..100], 0);
            const prefix = if (std.mem.eql(u8, h[257..263], "ustar\x00")) std.mem.sliceTo(h[345..500], 0) else "";
            if (prefix.len == 0) break :blk base;
            break :blk std.fmt.bufPrint(&name_buf, "{s}/{s}", .{ prefix, base }) catch "";
        };
        const left_out = r.next_left_out;
        r.next_left_out = false;
        defer r.long_name.clearRetainingCapacity();
        const regular = flag == '0' or flag == 0 or flag == '7';
        if (!regular) { // find listed regular files only: anything else is skipped
            r.state = .{ .skip = .{ .remaining = size, .pad = pad, .long_name = false } };
            return;
        }
        const plain = if (std.mem.startsWith(u8, name, "./")) name[2..] else name;
        const keep = !left_out and attest.validName(plain) and r.files.items.len < max_files and !r.has(plain);
        if (!keep) r.left_out += 1;
        r.state = .{ .file = .{ .remaining = size, .pad = pad, .hasher = .init(.{}), .name = if (keep) try r.gpa.dupe(u8, plain) else null, .size = size } };
    }

    fn has(r: *Reader, name: []const u8) bool {
        for (r.files.items) |f| if (std.mem.eql(u8, f.name, name)) return true;
        return false;
    }

    /// What was read. `ended_early`: the stream stopped (EOF, a timeout) where it did.
    pub fn finish(r: *Reader) Collected {
        switch (r.state) {
            .failed => |why| return .{ .problem = why },
            .count => return if (r.count_len == 0) .{ .problem = "the sandbox said nothing of the job's out/ folder" } else .{ .problem = "the job's outputs were cut short" },
            // a tar without its end blocks (an empty list, or GNU's) ends at a header: complete
            .done, .header => if (r.state == .header and r.header_len != 0) return .{ .problem = "the job's outputs were cut short" },
            .file, .skip => return .{ .problem = "the job's outputs were cut short" },
        }
        const count = r.count orelse 0;
        const listed: u32 = @intCast(r.files.items.len);
        std.mem.sort(attest.Output, r.files.items, {}, struct {
            fn lt(_: void, a: attest.Output, b: attest.Output) bool {
                return std.mem.order(u8, a.name, b.name) == .lt;
            }
        }.lt);
        return .{ .files = r.files.items, .left = @max(count, listed + r.left_out) - listed };
    }
};

/// A tar header's size field: octal (NUL or space ended), or GNU's base-256.
fn parseSize(field: []const u8) ?u64 {
    if (field[0] & 0x80 != 0) {
        var n: u64 = 0;
        for (field[1..]) |b| {
            if (n >> 56 != 0) return null;
            n = (n << 8) | b;
        }
        return if (field[0] == 0x80) n else null;
    }
    const t = std.mem.trim(u8, std.mem.sliceTo(field, 0), " ");
    if (t.len == 0) return 0;
    return std.fmt.parseInt(u64, t, 8) catch null;
}

/// The fake sandbox's (tests only, no isolation): `out_dir` on the host, read
/// directly: regular files only (a symlink isn't followed), by name.
pub fn fromDir(gpa: Allocator, io: Io, out_dir: []const u8) !Collected {
    var dir = Io.Dir.cwd().openDir(io, out_dir, .{ .iterate = true }) catch return .{};
    defer dir.close(io);
    var names: std.ArrayList([]const u8) = .empty;
    var count: u32 = 0;
    var it = dir.iterate();
    while (try it.next(io)) |e| {
        if (e.kind != .file) continue;
        count += 1;
        if (attest.validName(e.name)) try names.append(gpa, try gpa.dupe(u8, e.name));
    }
    std.mem.sort([]const u8, names.items, {}, struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.lt);
    var files: std.ArrayList(attest.Output) = .empty;
    for (names.items[0..@min(names.items.len, max_files)]) |name| {
        var f = dir.openFile(io, name, .{}) catch continue;
        defer f.close(io);
        var h: Blake3 = .init(.{});
        var buf: [64 * 1024]u8 = undefined;
        var fr = f.reader(io, &buf);
        var size: u64 = 0;
        while (true) {
            const got = fr.interface.peekGreedy(1) catch |err| switch (err) {
                error.EndOfStream => break,
                error.ReadFailed => return error.ReadFailed,
            };
            h.update(got);
            size += got.len;
            fr.interface.toss(got.len);
        }
        var hash: [32]u8 = undefined;
        h.final(&hash);
        try files.append(gpa, .{ .name = name, .size = size, .hash = hash });
    }
    return .{ .files = files.items, .left = count - @as(u32, @intCast(files.items.len)) };
}

// ---- tests -------------------------------------------------------------------------------------

const testing = std.testing;

/// A ustar entry, as GNU tar writes one.
fn entry(a: Allocator, out: *std.ArrayList(u8), name: []const u8, flag: u8, data: []const u8) !void {
    var h: [512]u8 = @splat(0);
    @memcpy(h[0..name.len], name);
    _ = try std.fmt.bufPrint(h[100..108], "0000644\x00", .{});
    _ = try std.fmt.bufPrint(h[124..136], "{o:0>11}\x00", .{data.len});
    h[156] = flag;
    @memcpy(h[257..263], "ustar ");
    try out.appendSlice(a, &h);
    try out.appendSlice(a, data);
    try out.appendNTimes(a, 0, (512 - data.len % 512) % 512);
}

fn hashOf(data: []const u8) [32]u8 {
    var h: [32]u8 = undefined;
    Blake3.hash(data, &h, .{});
    return h;
}

test "the outputs' stream: regular files hashed, by name; links, bad names and pax entries left out" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var s: std.ArrayList(u8) = .empty;
    try s.appendSlice(a, "00000006");
    try entry(a, &s, "./report.txt", '0', "hello\n");
    try entry(a, &s, "./app.bin", '0', &@as([1000]u8, @splat('x')));
    try entry(a, &s, "./link", '2', "");
    try entry(a, &s, "./.hidden", '0', "secret");
    // a GNU long name (over 100 characters)
    const long: [120]u8 = @splat('l');
    try entry(a, &s, "././@LongLink", 'L', "./" ++ long ++ "\x00");
    try entry(a, &s, long[0..100], '0', "long one");
    try entry(a, &s, "./PaxHeaders/x", 'x', "30 path=./some/other/name\n");
    try entry(a, &s, "./x", '0', "pax'd");
    try s.appendNTimes(a, 0, 1024);
    // fed a byte at a time and all at once: the same
    for ([_]usize{ 1, 7, 512, s.items.len }) |step| {
        var r: Reader = .{ .gpa = a, .max_total = 1 << 20 };
        var i: usize = 0;
        while (i < s.items.len) : (i += step) try r.feed(s.items[i..@min(s.items.len, i + step)]);
        const got = r.finish();
        try testing.expect(got.problem == null);
        try testing.expectEqual(@as(usize, 3), got.files.len);
        try testing.expectEqualStrings("app.bin", got.files[0].name);
        try testing.expectEqual(@as(u64, 1000), got.files[0].size);
        try testing.expectEqualSlices(u8, &hashOf(&@as([1000]u8, @splat('x'))), &got.files[0].hash);
        try testing.expectEqualStrings(&long, got.files[1].name);
        try testing.expectEqualStrings("report.txt", got.files[2].name);
        try testing.expectEqualSlices(u8, &hashOf("hello\n"), &got.files[2].hash);
        // .hidden and the pax'd one; the link isn't a regular file (find wouldn't count it either)
        try testing.expectEqual(@as(u32, 3), got.left);
    }
}

test "the outputs' stream: empty, cut short, too big, not from HV-190's sandbox" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var r: Reader = .{ .gpa = a, .max_total = 1 << 20 };
    try r.feed("00000000");
    const none = r.finish();
    try testing.expect(none.problem == null and none.files.len == 0 and none.left == 0);
    // 100 files, 64 listed: the count says how many more
    var s: std.ArrayList(u8) = .empty;
    try s.appendSlice(a, "00000100");
    for (0..max_files) |i| try entry(a, &s, try std.fmt.allocPrint(a, "./f{d:0>3}", .{i}), '0', "");
    r = .{ .gpa = a, .max_total = 1 << 20 };
    try r.feed(s.items);
    const capped = r.finish();
    try testing.expectEqual(@as(usize, max_files), capped.files.len);
    try testing.expectEqual(@as(u32, 100 - max_files), capped.left);
    // cut in the middle of a file
    s.clearRetainingCapacity();
    try s.appendSlice(a, "00000001");
    try entry(a, &s, "./big", '0', &@as([2000]u8, @splat('y')));
    r = .{ .gpa = a, .max_total = 1 << 20 };
    try r.feed(s.items[0..1500]);
    try testing.expect(r.finish().problem != null);
    // more than the disk
    r = .{ .gpa = a, .max_total = 100 };
    try r.feed(s.items);
    try r.feed(&@as([64 * 1024]u8, @splat(0)));
    try testing.expect(r.finish().problem != null);
    // an old hive-init: its out disk stays zeros
    r = .{ .gpa = a, .max_total = 1 << 20 };
    try r.feed(&@as([4096]u8, @splat(0)));
    try testing.expect(r.finish().problem != null);
    // nothing at all
    r = .{ .gpa = a, .max_total = 1 << 20 };
    try testing.expect(r.finish().problem != null);
}

test "the fake sandbox's out/: regular files only, a symlink not followed" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "out/sub");
    try tmp.dir.writeFile(io, .{ .sub_path = "out/b.txt", .data = "bee" });
    try tmp.dir.writeFile(io, .{ .sub_path = "out/a.txt", .data = "" });
    try tmp.dir.writeFile(io, .{ .sub_path = "secret", .data = "host file" });
    try tmp.dir.symLink(io, "../secret", "out/link", .{});
    const dir = try tmp.dir.realPathFileAlloc(io, "out", a);
    const got = try fromDir(a, io, dir);
    try testing.expectEqual(@as(usize, 2), got.files.len);
    try testing.expectEqualStrings("a.txt", got.files[0].name);
    try testing.expectEqualSlices(u8, &hashOf("bee"), &got.files[1].hash);
    try testing.expectEqual(@as(u32, 0), got.left);
    // no out/ at all: nothing
    const none = try fromDir(a, io, try std.fs.path.join(a, &.{ dir, "missing" }));
    try testing.expectEqual(@as(usize, 0), none.files.len);
}
