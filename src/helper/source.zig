//! `git hive source` (HV-104): a tag's source archive, for `zig fetch` and
//! anything else that downloads a `.tar.xz`.
//!
//!     git hive source <tag> [<remote>]
//!
//! The tag is the repository's, as `git ls-remote <remote>` lists it (the
//! hive's signed records, not a local tag of the same name): its commit is
//! fetched if this clone doesn't have it. Its tree's files become a source
//! archive (src/shared/source.zig: the same bytes as the page's Source
//! archive button, so the same address), which is put on your node unless
//! it's there already. Then the URL and a `zig fetch --save` line. Made on
//! request only, never on a tag push: each archive is one more put of the
//! whole tree. Submodules have no files here: they're left out, and said so.
//!
//! The URL names port 7509, Freenet's default, like Hive's other links
//! (HV-103): a node on another port reads it with its own port.

const std = @import("std");
const programs = @import("programs.zig"); // HV-173: programs started by absolute path
const builtin = @import("builtin");
const freenet = @import("freenet");
const source = @import("source");
const remote = @import("remote.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Client = freenet.client.Client;


pub const usage = "usage: git hive source <tag> [<remote>]";

pub const Args = struct { tag: []const u8, remote: ?[]const u8 = null };

pub fn parseArgs(args: []const []const u8) error{ Usage, Help }!Args {
    var out: ?Args = null;
    for (args) |arg| {
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) return error.Help;
        if (arg.len > 1 and arg[0] == '-') return error.Usage;
        if (out == null) {
            out = .{ .tag = if (std.mem.startsWith(u8, arg, "refs/tags/")) arg["refs/tags/".len..] else arg };
        } else if (out.?.remote == null) {
            out.?.remote = arg;
        } else return error.Usage;
    }
    const a = out orelse return error.Usage;
    if (a.tag.len == 0) return error.Usage;
    return a;
}

/// One line of `git ls-tree -r -l -z`: "<mode> <type> <id> <size>\t<path>".
pub const TreeLine = struct { mode: []const u8, id: []const u8, size: ?u64, path: []const u8 };

pub fn parseTreeLine(line: []const u8) ?TreeLine {
    const tab = std.mem.indexOfScalar(u8, line, '\t') orelse return null;
    var words = std.mem.tokenizeScalar(u8, line[0..tab], ' ');
    const mode = words.next() orelse return null;
    _ = words.next() orelse return null; // type
    const id = words.next() orelse return null;
    const size_text = words.next() orelse return null;
    return .{ .mode = mode, .id = id, .size = std.fmt.parseInt(u64, size_text, 10) catch null, .path = line[tab + 1 ..] };
}

/// A path the page reads the same: valid UTF-8, without U+FFFD (the page
/// decodes names, and an invalid byte would become that).
pub fn plainPath(path: []const u8) bool {
    return std.unicode.utf8ValidateSlice(path) and std.mem.indexOf(u8, path, "\u{FFFD}") == null;
}

/// `git hive source …`: `args` after "source".
pub fn command(gpa: Allocator, io: Io, env: *std.process.Environ.Map, args: []const []const u8) !void {
    const a = parseArgs(args) catch |err| switch (err) {
        error.Help => {
            std.debug.print("{s}\nMakes a tag's source archive (a .tar.xz at a plain URL on your node, for zig fetch), the same one the\nrepository's Tags tab makes. The remote is the current branch's, else origin, else the only hive:// remote.\n", .{usage});
            return;
        },
        error.Usage => fatal("{s}", .{usage}),
    };
    var g: Git = .{ .gpa = gpa, .io = io, .env = try childEnv(gpa, io, env) };
    if (!try g.ok(&.{ "rev-parse", "--git-dir" })) fatal("run it in a clone of the repository (git clone hive://<owner>/<name>)", .{});
    const r = try pickRemote(&g, a.remote);
    var b58: [64]u8 = undefined;
    const label = try std.fmt.allocPrint(gpa, "hive://{s}/{s}", .{ freenet.types.encodeBase58(&b58, &r.where.owner), r.where.name });

    // the tag as the hive has it (its records, through this same helper's `list`)
    const ref = try std.fmt.allocPrint(gpa, "refs/tags/{s}", .{a.tag});
    const listed = try g.out(&.{ "ls-remote", r.name, ref }) orelse fatal("couldn't read {s}'s tags (git ls-remote {s} failed: see above)", .{ label, r.name });
    const target = blk: {
        var lines = std.mem.tokenizeAny(u8, listed, "\r\n");
        while (lines.next()) |line| {
            const tab = std.mem.indexOfScalar(u8, line, '\t') orelse continue;
            if (std.mem.eql(u8, line[tab + 1 ..], ref)) break :blk line[0..tab];
        }
        fatal("{s} has no tag {s} (git ls-remote --tags {s} lists its tags)", .{ label, a.tag, r.name });
    };
    if (!try g.ok(&.{ "cat-file", "-e", target })) {
        std.debug.print("hive: fetching {s}…\n", .{a.tag});
        if (!try g.inherit(&.{ "fetch", "--no-tags", r.name, ref }) or !try g.ok(&.{ "cat-file", "-e", target }))
            fatal("couldn't fetch the tag {s} from {s}", .{ a.tag, r.name });
    }
    const tree = trimLine(try g.out(&.{ "rev-parse", try std.fmt.allocPrint(gpa, "{s}^{{tree}}", .{target}) }) orelse fatal("{s} doesn't point to a commit or tree", .{a.tag}));

    // its files: modes and sizes first (the cap before reading anything), then the blobs
    const listing = try g.out(&.{ "ls-tree", "-r", "-l", "-z", "--full-tree", tree }) orelse fatal("git ls-tree {s} failed", .{tree});
    var lines: std.ArrayList(TreeLine) = .empty;
    var submodules: usize = 0;
    var total: u64 = 0;
    var it = std.mem.tokenizeScalar(u8, listing, 0);
    while (it.next()) |raw| {
        const l = parseTreeLine(raw) orelse fatal("git ls-tree: can't read {s}", .{raw});
        if (std.mem.eql(u8, l.mode, "160000")) {
            submodules += 1;
            continue;
        }
        if (!plainPath(l.path)) fatal("{s} has a path that isn't UTF-8 ({x}): Hive's page can't name it the same way, so neither makes an archive of this tag", .{ a.tag, l.path });
        total += 1024 + (l.size orelse 0) + l.path.len;
        if (total > source.max_archive) fatal("{s}'s files are over {d} MiB: a source archive holds {d} MiB at most", .{ a.tag, source.max_archive >> 20, source.max_archive >> 20 });
        try lines.append(gpa, l);
    }
    const blobs = try catBlobs(&g, lines.items);
    var entries: std.ArrayList(source.Entry) = .empty;
    for (lines.items, blobs) |l, data| {
        const kind: source.Kind = if (std.mem.eql(u8, l.mode, "120000")) .symlink else if (std.mem.eql(u8, l.mode, "100755")) .executable else .file;
        try entries.append(gpa, .{ .path = l.path, .kind = kind, .data = data });
    }

    const built = source.build(gpa, r.where.name, a.tag, entries.items) catch |err| switch (err) {
        error.TooLarge => fatal("{s}'s files are over {d} MiB: a source archive holds {d} MiB at most", .{ a.tag, source.max_archive >> 20, source.max_archive >> 20 }),
        else => |e| return e,
    };
    const params = freenet.types.blake3(&.{built.state});
    const id = freenet.types.contractInstanceId(remote.embedded.source.get(), &params);
    var key_buf: [64]u8 = undefined;
    const key = freenet.types.encodeBase58(&key_buf, &id);
    std.debug.print("hive: {s} {s}: {s}, {d} file{s}, {s}{s}\n", .{
        label,                                                                   a.tag,  built.file, entries.items.len, if (entries.items.len == 1) "" else "s",
        try sizeText(gpa, built.size), if (submodules > 0) try std.fmt.allocPrint(gpa, " ({d} submodule{s} left out: their files aren't in this repository)", .{ submodules, if (submodules == 1) "" else "s" }) else "",
    });

    // on your node: read first, put only if it isn't there (one more put of the whole tree otherwise)
    const addr = try remote.gitConfig(gpa, io, "hive.node") orelse "127.0.0.1:7509";
    const timeout_s = try remote.timeoutSeconds(gpa, io, env);
    var client = connect(gpa, io, addr, timeout_s);
    defer client.close();
    client.timeout = .fromSeconds(@min(8, timeout_s));
    const have = if (client.get(gpa, id)) |st| st != null else |_| blk: {
        client.close();
        client = connect(gpa, io, addr, timeout_s);
        break :blk false;
    };
    if (have) {
        std.debug.print("hive: your node has it already\n", .{});
    } else {
        std.debug.print("hive: putting it on your node…\n", .{});
        client.timeout = .fromSeconds(timeout_s);
        client.put(gpa, remote.embedded.source.get(), &params, built.state) catch |err| {
            fatal("your node refused the source archive ({t}): {s}", .{ err, client.lastError() });
        };
    }

    const url = try std.fmt.allocPrint(gpa, "http://127.0.0.1:7509/v1/contract/web/{s}/{s}", .{ key, built.file });
    var buf: [1024]u8 = undefined;
    var stdout = Io.File.stdout().writerStreaming(io, &buf);
    const o = &stdout.interface;
    try o.print("{s}\n", .{url});
    try o.flush();
    std.debug.print("\nFor a Zig project:\n  zig fetch --save={s} {s}\n", .{ r.where.name, url });
    const colon = std.mem.lastIndexOfScalar(u8, addr, ':');
    if (colon) |c| if (!std.mem.eql(u8, addr[c + 1 ..], "7509"))
        std.debug.print("(The link names Freenet's default port, 7509; your node is at {s}: there, use its port.)\n", .{addr});
    std.debug.print("It never changes: a moved tag is a new archive at a new address. Zig checks its hash.\n", .{});
}

fn sizeText(gpa: Allocator, n: usize) ![]const u8 {
    if (n < 1024) return std.fmt.allocPrint(gpa, "{d} B", .{n});
    if (n < 1024 * 1024) return std.fmt.allocPrint(gpa, "{d:.1} KiB", .{@as(f64, @floatFromInt(n)) / 1024});
    return std.fmt.allocPrint(gpa, "{d:.1} MiB", .{@as(f64, @floatFromInt(n)) / (1024 * 1024)});
}

fn connect(gpa: Allocator, io: Io, addr: []const u8, timeout_s: i64) Client {
    const colon = std.mem.lastIndexOfScalar(u8, addr, ':') orelse fatal("hive.node is host:port, not {s}", .{addr});
    const port = std.fmt.parseInt(u16, addr[colon + 1 ..], 10) catch fatal("hive.node is host:port, not {s}", .{addr});
    return Client.connectWith(gpa, io, addr[0..colon], port, .{ .timeout = .fromSeconds(timeout_s), .empty_is_missing = true }) catch |err| switch (err) {
        error.Timeout => fatal("the Freenet node at {s} didn't answer in {d} s. Is it running? (git config hive.timeout <seconds> waits longer)", .{ addr, timeout_s }),
        else => fatal("can't reach your Freenet node at {s} ({t}). Is it running? (git config hive.node <host:port> to use another)", .{ addr, err }),
    };
}

/// The blobs of `lines`, in order, from one `git cat-file --batch` (its
/// input from a file in the git dir, so it can't fill a pipe both ways).
fn catBlobs(g: *Git, lines: []const TreeLine) ![]const []const u8 {
    const gpa = g.gpa;
    const io = g.io;
    if (lines.len == 0) return &.{};
    var input: std.ArrayList(u8) = .empty;
    for (lines) |l| try input.print(gpa, "{s}\n", .{l.id});
    const git_dir = trimLine(try g.out(&.{ "rev-parse", "--absolute-git-dir" }) orelse fatal("no git dir", .{}));
    const dir = try std.fmt.allocPrint(gpa, "{s}/hive", .{git_dir});
    const cwd = Io.Dir.cwd();
    try cwd.createDirPath(io, dir);
    const path = try std.fmt.allocPrint(gpa, "{s}/source-stdin", .{dir});
    try cwd.writeFile(io, .{ .sub_path = path, .data = input.items });
    defer cwd.deleteFile(io, path) catch {};
    const f = try cwd.openFile(io, path, .{});
    defer f.close(io);
    var child = try programs.spawn(io, .{ .argv = &.{ "git", "cat-file", "--batch" }, .environ_map = &g.env, .stdin = .{ .file = f }, .stdout = .pipe, .stderr = .inherit });
    defer child.kill(io);
    var buf: [64 * 1024]u8 = undefined;
    var rd = child.stdout.?.readerStreaming(io, &buf);
    const data = try rd.interface.allocRemaining(gpa, .unlimited);
    if (!(try child.wait(io)).success()) fatal("git cat-file --batch failed", .{});
    return parseBatch(gpa, data, lines.len) catch fatal("git cat-file --batch: an object is missing or not a blob", .{});
}

/// `git cat-file --batch` output ("<id> <type> <size>\n<data>\n" each): the blobs' data.
pub fn parseBatch(gpa: Allocator, data: []const u8, count: usize) ![]const []const u8 {
    const out = try gpa.alloc([]const u8, count);
    var pos: usize = 0;
    for (out) |*o| {
        const nl = std.mem.indexOfScalarPos(u8, data, pos, '\n') orelse return error.BadBatch;
        var words = std.mem.tokenizeScalar(u8, data[pos..nl], ' ');
        _ = words.next() orelse return error.BadBatch;
        const kind = words.next() orelse return error.BadBatch;
        if (!std.mem.eql(u8, kind, "blob")) return error.BadBatch;
        const size = std.fmt.parseInt(usize, words.next() orelse return error.BadBatch, 10) catch return error.BadBatch;
        const start = nl + 1;
        if (data.len < start + size + 1 or data[start + size] != '\n') return error.BadBatch;
        o.* = data[start..][0..size];
        pos = start + size + 1;
    }
    return out;
}

// ---- remotes and git (as `git hive pr`, src/helper/pr.zig) -----------------------------------

const Remote = struct { name: []const u8, where: remote.Where };

fn pickRemote(g: *Git, given: ?[]const u8) !Remote {
    if (given) |name| {
        if (std.mem.startsWith(u8, name, "hive://")) fatal("name a remote, not an address: git remote add <name> {s}, then git hive source <tag> <name>", .{name});
        return try hiveRemote(g, name) orelse fatal("{s} isn't a remote of this clone with a hive:// address (git remote -v lists them)", .{name});
    }
    if (try g.out(&.{ "symbolic-ref", "-q", "--short", "HEAD" })) |b| {
        if (try g.config(try std.fmt.allocPrint(g.gpa, "branch.{s}.remote", .{trimLine(b)}))) |name|
            if (try hiveRemote(g, name)) |r| return r;
    }
    if (try hiveRemote(g, "origin")) |r| return r;
    var found: ?Remote = null;
    var n: usize = 0;
    var names = std.mem.tokenizeAny(u8, try g.out(&.{"remote"}) orelse "", "\r\n");
    while (names.next()) |name| if (try hiveRemote(g, name)) |r| {
        found = r;
        n += 1;
    };
    if (n == 1) return found.?;
    if (n == 0) fatal("this clone has no hive:// remote: run it in a clone of the repository (git clone hive://<owner>/<name>)", .{});
    fatal("this clone has {d} hive:// remotes: name one (git hive source <tag> <remote>)", .{n});
}

fn hiveRemote(g: *Git, name: []const u8) !?Remote {
    const url = try g.config(try std.fmt.allocPrint(g.gpa, "remote.{s}.url", .{name})) orelse return null;
    const where = remote.parseUrl(url) catch return null;
    return .{ .name = name, .where = where };
}

const Git = struct {
    gpa: Allocator,
    io: Io,
    env: std.process.Environ.Map,

    fn argv(g: *Git, args: []const []const u8) ![]const []const u8 {
        return std.mem.concat(g.gpa, []const u8, &.{ &.{"git"}, args });
    }

    fn out(g: *Git, args: []const []const u8) !?[]const u8 {
        const r = try programs.run(g.gpa, g.io, .{ .argv = try g.argv(args), .environ_map = &g.env });
        return if (r.term.success()) r.stdout else null;
    }

    fn ok(g: *Git, args: []const []const u8) !bool {
        return (try g.out(args)) != null;
    }

    fn inherit(g: *Git, args: []const []const u8) !bool {
        var child = try programs.spawn(g.io, .{ .argv = try g.argv(args), .environ_map = &g.env, .stdin = .ignore, .stdout = .inherit, .stderr = .inherit });
        return (try child.wait(g.io)).success();
    }

    fn config(g: *Git, key: []const u8) !?[]const u8 {
        const v = trimLine(try g.out(&.{ "config", "--get", key }) orelse return null);
        return if (v.len > 0) v else null;
    }
};

/// This program's folder first on PATH, so git finds git-remote-hive (this program).
fn childEnv(gpa: Allocator, io: Io, env: *std.process.Environ.Map) !std.process.Environ.Map {
    var e = try env.clone(gpa);
    if (std.process.executableDirPathAlloc(io, gpa)) |dir| {
        const sep = if (builtin.os.tag == .windows) ";" else ":";
        const path = env.get("PATH") orelse env.get("Path") orelse "";
        try e.put("PATH", if (path.len > 0) try std.mem.concat(gpa, u8, &.{ dir, sep, path }) else dir);
    } else |_| {}
    return e;
}

fn trimLine(text: []const u8) []const u8 {
    return std.mem.trim(u8, text, " \r\n");
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("fatal: hive: " ++ fmt ++ "\n", args);
    std.process.exit(128);
}

// ---- tests ---------------------------------------------------------------------------

test "HV-104: git hive source's arguments" {
    const t = std.testing;
    const x = try parseArgs(&.{"v1.0"});
    try t.expectEqualStrings("v1.0", x.tag);
    try t.expect(x.remote == null);
    const y = try parseArgs(&.{ "refs/tags/v2", "upstream" });
    try t.expectEqualStrings("v2", y.tag);
    try t.expectEqualStrings("upstream", y.remote.?);
    try t.expectError(error.Usage, parseArgs(&.{}));
    try t.expectError(error.Usage, parseArgs(&.{ "v1", "origin", "more" }));
    try t.expectError(error.Usage, parseArgs(&.{ "v1", "--put" }));
    try t.expectError(error.Help, parseArgs(&.{"--help"}));
}

test "HV-104: ls-tree lines, cat-file batches, plain paths" {
    const t = std.testing;
    var arena: std.heap.ArenaAllocator = .init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const l = parseTreeLine("100755 blob 0123456789abcdef0123456789abcdef01234567      18\ttools/run.sh").?;
    try t.expectEqualStrings("100755", l.mode);
    try t.expectEqual(@as(?u64, 18), l.size);
    try t.expectEqualStrings("tools/run.sh", l.path);
    try t.expectEqual(@as(?u64, null), parseTreeLine("160000 commit 0123456789abcdef0123456789abcdef01234567       -\tsub").?.size);
    try t.expect(parseTreeLine("no tab here") == null);
    const blobs = try parseBatch(a, "aa blob 3\nabc\nbb blob 0\n\n", 2);
    try t.expectEqualStrings("abc", blobs[0]);
    try t.expectEqualStrings("", blobs[1]);
    try t.expectError(error.BadBatch, parseBatch(a, "aa missing\n", 1));
    try t.expectError(error.BadBatch, parseBatch(a, "aa tree 3\nabc\n", 1));
    try t.expect(plainPath("src/main.zig"));
    try t.expect(plainPath("docs/café.md"));
    try t.expect(!plainPath("bad\xff.txt"));
    try t.expect(!plainPath("odd\u{FFFD}.txt"));
}
