//! git-remote-beehive: plain git for Beehive hives (BH-11).
//!
//!     git clone beehive://<owner>/<hive>        owner: base58 (as in the page's links) or 64 hex
//!     git pull
//!     git push                                  with a device key the owner made a keeper
//!     git beehive whoami                        this machine's device key (the same program as git-beehive)
//!
//! git runs this as `git-remote-beehive <remote> <url>` and talks to it on
//! stdin/stdout (https://git-scm.com/docs/gitremote-helpers):
//!
//! - `list`: the hive's branches and tags, from its signed records (the
//!   effective refs, as the page computes them), and HEAD as its default
//!   branch. Not from the pushes' bundles: a bundle names the refs it had when
//!   it was pushed, and a pollen merge moves `main` to a commit whose bundle
//!   calls it `feature`.
//! - `fetch`: the hive's pushes, each a git bundle inside a comb contract,
//!   unbundled into the repository (`git bundle unbundle`, which completes
//!   thin packs) in prerequisite order. Pushes already unbundled are listed
//!   in `$GIT_DIR/beehive/<remote>/combs` and not fetched again.
//! - `push`: the commits the hive doesn't have, as a self-contained pack
//!   (`git pack-objects` without thin deltas, so this program indexes it
//!   itself) in a bundle, stored as a comb; then comb and ref records signed
//!   with the device key, sent as one update, and checked against the hive
//!   read back (a hive drops records of keys that aren't keepers, silently).
//!   Fast-forwards only, unless forced (`git push --force`: a higher seq).
//!   Over 20 MiB, one branch's commits are split into several combs. Deleting
//!   a ref signs its slot to all zeros. No quick-browse snapshot (BH-09): the
//!   page reads a branch pushed from git from its pushes.
//!
//! The device key: a native program can't use the keeper delegate (it
//! answers only Beehive's page), so this machine has its own Ed25519 key in
//! $XDG_CONFIG_HOME/beehive/device.key (~/.config/...; BEEHIVE_DEVICE_KEY
//! names another file), made on first use. `git beehive whoami` prints it:
//! the hive's owner adds it as a keeper in the hive's Settings.
//!
//! The node: `git config beehive.node` (host:port), default 127.0.0.1:7509.
//! Contracts are addressed with the hive and comb code this build embeds.
//! BEEHIVE_STATES_DIR (tests only) reads states from files named by
//! contract id (hex) instead of a node.

const std = @import("std");
const freenet = @import("freenet");
const records = @import("records.zig");
const hive = @import("hive.zig");
const archive = @import("archive.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;

const Client = freenet.client.Client;

const hive_wasm = @embedFile("hive.wasm");
const comb_wasm = @embedFile("comb.wasm");
const comb_page = @embedFile("comb.html"); // every comb's index.html (comb.zig)
const packindex = @import("packindex.zig");
const Ed25519 = std.crypto.sign.Ed25519;
const max_bundle = 20 * 1024 * 1024; // comb.zig max_bundle

/// Where contract states come from.
const Source = union(enum) {
    dir: Io.Dir,
    node: *Client,

    fn get(s: Source, gpa: Allocator, io: Io, id: [32]u8) !?[]u8 {
        switch (s) {
            .dir => |d| {
                const name = std.fmt.bytesToHex(id, .lower);
                return d.readFileAlloc(io, &name, gpa, .limited(64 << 20)) catch |err| switch (err) {
                    error.FileNotFound => null,
                    else => |e| e,
                };
            },
            .node => |c| return c.get(gpa, id) catch |err| switch (err) {
                error.NodeError => fatal("your node refused to read a contract: {s}", .{c.lastError()}),
                else => |e| e,
            },
        }
    }
};

const Ctx = struct {
    gpa: Allocator,
    io: Io,
    env: *std.process.Environ.Map,
    remote: []const u8,
    params: []const u8,
    owner: records.Key,
    source: Source,
    /// The hive's records, read once per run.
    recs: ?[]const records.Record = null,
    object_format: bool = false,

    fn putComb(ctx: *Ctx, id: *const [32]u8, state: []const u8) !void {
        switch (ctx.source) {
            .dir => |d| try d.writeFile(ctx.io, .{ .sub_path = &std.fmt.bytesToHex(freenet.types.contractInstanceId(comb_wasm, id), .lower), .data = state }),
            .node => |c| c.put(ctx.gpa, comb_wasm, id, state) catch |err| switch (err) {
                error.NodeError => fatal("your node refused the push: {s}", .{c.lastError()}),
                else => |e| return e,
            },
        }
    }

    fn updateHive(ctx: *Ctx, delta: []const u8) !void {
        switch (ctx.source) {
            .dir => fatal("BEEHIVE_STATES_DIR is read-only", .{}),
            .node => |c| _ = c.update(ctx.gpa, freenet.types.contractInstanceId(hive_wasm, ctx.params), freenet.types.codeHash(hive_wasm), delta) catch |err| switch (err) {
                error.NodeError => fatal("your node refused the hive update: {s}", .{c.lastError()}),
                else => |e| return e,
            },
        }
    }
};

pub fn main(init: std.process.Init) !void {
    const gpa = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(gpa);
    if (std.mem.endsWith(u8, args[0], "git-beehive")) return beehiveCommand(gpa, io, init.environ_map, args[1..]);
    if (args.len != 3) fatal("usage: git-remote-beehive <remote> beehive://<owner>/<hive> (git runs this for beehive:// URLs)", .{});

    const where = parseUrl(args[2]) catch fatal("{s} isn't a hive address: use beehive://<owner key>/<hive name>", .{args[2]});
    const params = records.hiveParams(gpa, where.owner, where.name) catch fatal("{s}: hive names are 1 to 64 of a-z, 0-9, . _ -", .{args[2]});

    var client: Client = undefined;
    const source: Source = if (init.environ_map.get("BEEHIVE_STATES_DIR")) |dir|
        .{ .dir = Io.Dir.cwd().openDir(io, dir, .{}) catch |err| fatal("BEEHIVE_STATES_DIR {s}: {t}", .{ dir, err }) }
    else blk: {
        const node = try gitConfig(gpa, io, "beehive.node") orelse "127.0.0.1:7509";
        const colon = std.mem.lastIndexOfScalar(u8, node, ':') orelse fatal("beehive.node is host:port, not {s}", .{node});
        const port = std.fmt.parseInt(u16, node[colon + 1 ..], 10) catch fatal("beehive.node is host:port, not {s}", .{node});
        client = Client.connect(gpa, io, node[0..colon], port) catch |err|
            fatal("can't reach your Freenet node at {s} ({t}). Is it running? (git config beehive.node <host:port> to use another)", .{ node, err });
        break :blk .{ .node = &client };
    };

    var ctx: Ctx = .{ .gpa = gpa, .io = io, .env = init.environ_map, .remote = args[1], .params = params, .owner = where.owner, .source = source };

    var in_buf: [4096]u8 = undefined;
    var out_buf: [4096]u8 = undefined;
    var stdin = Io.File.stdin().readerStreaming(io, &in_buf);
    var stdout = Io.File.stdout().writerStreaming(io, &out_buf);
    const in = &stdin.interface;
    const out = &stdout.interface;

    var wanted: std.ArrayList([]const u8) = .empty;
    var pushes: std.ArrayList(Update) = .empty;
    while (try in.takeDelimiter('\n')) |raw| {
        const line = std.mem.trimEnd(u8, raw, "\r");
        if (std.mem.eql(u8, line, "capabilities")) {
            try out.writeAll("fetch\npush\noption\nobject-format\n\n");
        } else if (std.mem.startsWith(u8, line, "option ")) {
            if (std.mem.eql(u8, line, "option object-format true")) {
                ctx.object_format = true;
                try out.writeAll("ok\n");
            } else try out.writeAll("unsupported\n");
        } else if (std.mem.eql(u8, line, "list") or std.mem.eql(u8, line, "list for-push")) {
            try list(&ctx, out);
        } else if (std.mem.startsWith(u8, line, "fetch ")) {
            var words = std.mem.splitScalar(u8, line["fetch ".len..], ' ');
            try wanted.append(gpa, try gpa.dupe(u8, words.next().?));
        } else if (std.mem.startsWith(u8, line, "push ")) {
            try pushes.append(gpa, try parsePush(gpa, line["push ".len..]));
        } else if (line.len == 0) {
            if (wanted.items.len > 0) {
                try fetch(&ctx, wanted.items);
                wanted.clearRetainingCapacity();
                try out.writeAll("\n");
            } else if (pushes.items.len > 0) {
                try push(&ctx, pushes.items, out);
                pushes.clearRetainingCapacity();
                try out.writeAll("\n");
            } else break; // end of the commands
        } else fatal("unknown command from git: {s}", .{line});
        try out.flush();
    }
    try out.flush();
}

// ---- list ---------------------------------------------------------------------------

fn hiveRecords(ctx: *Ctx) ![]const records.Record {
    if (ctx.recs) |r| return r;
    const id = freenet.types.contractInstanceId(hive_wasm, ctx.params);
    const state = try ctx.source.get(ctx.gpa, ctx.io, id) orelse
        fatal("no hive {s} by that owner on your node or the network (yet)", .{ctx.params[32..]});
    ctx.recs = hive.parseState(ctx.gpa, state) catch fatal("the hive's state doesn't parse: is this build older than the hive's contract?", .{});
    return ctx.recs.?;
}

fn list(ctx: *Ctx, out: *Io.Writer) !void {
    const recs = try hiveRecords(ctx);
    const refs = try hive.effectiveRefs(ctx.gpa, recs);
    if (ctx.object_format) {
        const sha256 = refs.len > 0 and refs[0].target.len == 64;
        try out.print(":object-format {s}\n", .{if (sha256) "sha256" else "sha1"});
    }
    const head = try defaultBranch(ctx.gpa, recs);
    for (refs) |r| if (std.mem.eql(u8, r.name, head)) try out.print("@{s} HEAD\n", .{r.name});
    for (refs) |r| try out.print("{s} {s}\n", .{ r.target, r.name });
    try out.writeAll("\n");
}

/// refs/heads/<the meta's default branch>, or refs/heads/main.
fn defaultBranch(gpa: Allocator, recs: []const records.Record) ![]const u8 {
    for (recs) |r| if (r.body == .meta and r.body.meta.about.len > 0) {
        const about = r.body.meta.about;
        const json = try gpa.alloc(u8, std.base64.standard.Decoder.calcSizeForSlice(about) catch break);
        std.base64.standard.Decoder.decode(json, about) catch break;
        const About = struct { default_branch: ?[]const u8 = null };
        const parsed = std.json.parseFromSliceLeaky(About, gpa, json, .{ .ignore_unknown_fields = true }) catch break;
        const name = parsed.default_branch orelse break;
        const ref = try std.fmt.allocPrint(gpa, "refs/heads/{s}", .{name});
        if (records.validRefName(ref)) return ref;
    };
    return "refs/heads/main";
}

// ---- fetch ---------------------------------------------------------------------------

const Pending = struct { id: [32]u8, path: []const u8, prerequisites: []const []const u8 };

fn fetch(ctx: *Ctx, wanted: []const []const u8) !void {
    const gpa = ctx.gpa;
    const io = ctx.io;
    if (try missingObjects(ctx, wanted) == 0) return;

    const git_dir = ctx.env.get("GIT_DIR") orelse fatal("GIT_DIR isn't set: git runs this helper, not people", .{});
    const cache = try std.fmt.allocPrint(gpa, "{s}/beehive/{s}", .{ git_dir, ctx.remote });
    const cwd = Io.Dir.cwd();
    try cwd.createDirPath(io, cache);
    const done_path = try std.fmt.allocPrint(gpa, "{s}/combs", .{cache});
    const done_text = cwd.readFileAlloc(io, done_path, gpa, .limited(1 << 20)) catch |err| switch (err) {
        error.FileNotFound => "",
        else => |e| return e,
    };
    var done: std.ArrayList(u8) = .empty;
    try done.appendSlice(gpa, done_text);

    // the hive's pushes not unbundled yet
    var todo: std.ArrayList([32]u8) = .empty;
    for (try hiveRecords(ctx)) |r| if (r.body == .comb) {
        const hex = std.fmt.bytesToHex(r.body.comb.id, .lower);
        if (std.mem.indexOf(u8, done_text, &hex) == null) try todo.append(gpa, r.body.comb.id);
    };

    var pending: std.ArrayList(Pending) = .empty;
    for (todo.items, 1..) |id, n| {
        progress("beehive: fetching push {d} of {d}…", .{ n, todo.items.len });
        const state = try ctx.source.get(gpa, io, freenet.types.contractInstanceId(comb_wasm, &id)) orelse {
            warn("push {x} isn't on your node or the network: skipped", .{id[0..6]});
            continue;
        };
        const bundle = bundleOf(gpa, state) catch |err| {
            warn("push {x} doesn't read as a comb ({t}): skipped", .{ id[0..6], err });
            continue;
        };
        const path = try std.fmt.allocPrint(gpa, "{s}/{x}.bundle", .{ cache, &id });
        try cwd.writeFile(io, .{ .sub_path = path, .data = bundle });
        try pending.append(gpa, .{ .id = id, .path = path, .prerequisites = try prerequisitesOf(gpa, bundle) });
    }

    // unbundle each once its prerequisites are in the repository
    var grew = true;
    while (grew and pending.items.len > 0) {
        grew = false;
        var i: usize = 0;
        while (i < pending.items.len) {
            const p = pending.items[i];
            if (try missingObjects(ctx, p.prerequisites) > 0) {
                i += 1;
                continue;
            }
            try git(ctx, &.{ "bundle", "unbundle", p.path });
            cwd.deleteFile(io, p.path) catch {};
            try done.print(gpa, "{x}\n", .{&p.id});
            try cwd.writeFile(io, .{ .sub_path = done_path, .data = done.items });
            _ = pending.orderedRemove(i);
            grew = true;
        }
    }
    for (pending.items) |p| cwd.deleteFile(io, p.path) catch {};
    if (try missingObjects(ctx, wanted) > 0)
        fatal("the hive's pushes don't hold all of its branches' commits ({d} pushes couldn't be read in order): some pushes may not be on the network", .{pending.items.len});
}

/// The push.bundle inside a comb state (a web container: index.html, push.bundle, push.idx).
fn bundleOf(gpa: Allocator, state: []const u8) ![]const u8 {
    const parsed = freenet.webapp.parseState(state) catch return error.InvalidComb;
    const files = try archive.unpack(gpa, parsed.archive, 64 << 20);
    const bundle = archive.find(files, "push.bundle") orelse return error.InvalidComb;
    return bundle.data;
}

/// A bundle's prerequisite object ids ("-<id>" header lines).
fn prerequisitesOf(gpa: Allocator, bundle: []const u8) ![]const []const u8 {
    const end = std.mem.indexOf(u8, bundle[0..@min(bundle.len, 1 << 20)], "\n\n") orelse return error.InvalidBundle;
    var out: std.ArrayList([]const u8) = .empty;
    var lines = std.mem.splitScalar(u8, bundle[0..end], '\n');
    while (lines.next()) |line| if (line.len > 1 and line[0] == '-') {
        const sp = std.mem.indexOfScalar(u8, line, ' ') orelse line.len;
        try out.append(gpa, line[1..sp]);
    };
    return out.items;
}

/// How many of `ids` the repository lacks.
fn missingObjects(ctx: *Ctx, ids: []const []const u8) !usize {
    var n: usize = 0;
    for (ids) |id| {
        const r = try std.process.run(ctx.gpa, ctx.io, .{ .argv = &.{ "git", "cat-file", "-e", id }, .environ_map = ctx.env });
        if (!r.term.success()) n += 1;
    }
    return n;
}

/// git's stdout; fails on an error exit.
fn gitOut(ctx: *Ctx, argv: []const []const u8) ![]const u8 {
    const full = try std.mem.concat(ctx.gpa, []const u8, &.{ &.{"git"}, argv });
    const r = try std.process.run(ctx.gpa, ctx.io, .{ .argv = full, .environ_map = ctx.env });
    if (!r.term.success()) fatal("git {s} failed: {s}", .{ argv[0], std.mem.trim(u8, r.stderr, "\n") });
    return r.stdout;
}

/// Whether git exits 0.
fn gitOk(ctx: *Ctx, argv: []const []const u8) !bool {
    const full = try std.mem.concat(ctx.gpa, []const u8, &.{ &.{"git"}, argv });
    return (try std.process.run(ctx.gpa, ctx.io, .{ .argv = full, .environ_map = ctx.env })).term.success();
}

/// git with `input` on stdin; its stdout.
fn gitPipe(ctx: *Ctx, argv: []const []const u8, input: []const u8) ![]const u8 {
    const full = try std.mem.concat(ctx.gpa, []const u8, &.{ &.{"git"}, argv });
    var child = try std.process.spawn(ctx.io, .{ .argv = full, .environ_map = ctx.env, .stdin = .pipe, .stdout = .pipe, .stderr = .inherit });
    defer child.kill(ctx.io);
    try child.stdin.?.writeStreamingAll(ctx.io, input);
    child.stdin.?.close(ctx.io);
    child.stdin = null;
    var buf: [64 * 1024]u8 = undefined;
    var r = child.stdout.?.readerStreaming(ctx.io, &buf);
    const data = try r.interface.allocRemaining(ctx.gpa, .unlimited);
    if (!(try child.wait(ctx.io)).success()) fatal("git {s} failed", .{argv[0]});
    return data;
}

fn git(ctx: *Ctx, argv: []const []const u8) !void {
    const full = try std.mem.concat(ctx.gpa, []const u8, &.{ &.{"git"}, argv });
    const r = try std.process.run(ctx.gpa, ctx.io, .{ .argv = full, .environ_map = ctx.env });
    if (!r.term.success()) fatal("git {s} failed: {s}", .{ argv[0], std.mem.trim(u8, r.stderr, "\n") });
}

fn gitConfig(gpa: Allocator, io: Io, key: []const u8) !?[]const u8 {
    const r = try std.process.run(gpa, io, .{ .argv = &.{ "git", "config", "--get", key } });
    const v = std.mem.trim(u8, r.stdout, " \n");
    return if (r.term.success() and v.len > 0) v else null;
}

// ---- addresses ------------------------------------------------------------------------

const Where = struct { owner: records.Key, name: []const u8 };

/// beehive://<owner>/<name>, owner in base58 or 64 hex.
pub fn parseUrl(url: []const u8) !Where {
    const prefix = "beehive://";
    if (!std.mem.startsWith(u8, url, prefix)) return error.InvalidUrl;
    const rest = std.mem.trimEnd(u8, url[prefix.len..], "/");
    const slash = std.mem.indexOfScalar(u8, rest, '/') orelse return error.InvalidUrl;
    const owner_text = rest[0..slash];
    const name = rest[slash + 1 ..];
    if (name.len == 0 or std.mem.indexOfScalar(u8, name, '/') != null) return error.InvalidUrl;
    var owner: records.Key = undefined;
    if (owner_text.len == 64) {
        _ = std.fmt.hexToBytes(&owner, owner_text) catch return error.InvalidUrl;
    } else owner = try base58Key(owner_text);
    return .{ .owner = owner, .name = name };
}

const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Base58 (Bitcoin alphabet) of exactly 32 bytes.
pub fn base58Key(text: []const u8) error{InvalidUrl}!records.Key {
    if (text.len == 0 or text.len > 50) return error.InvalidUrl;
    var n: [40]u8 = @splat(0); // big-endian, with room to spot overflow
    for (text) |ch| {
        var carry: u32 = @intCast(std.mem.indexOfScalar(u8, alphabet, ch) orelse return error.InvalidUrl);
        var i: usize = n.len;
        while (i > 0) {
            i -= 1;
            carry += @as(u32, n[i]) * 58;
            n[i] = @truncate(carry);
            carry >>= 8;
        }
        if (carry != 0) return error.InvalidUrl;
    }
    var zeros: usize = 0; // leading '1's are leading zero bytes
    while (zeros < text.len and text[zeros] == '1') zeros += 1;
    var first: usize = 0;
    while (first < n.len and n[first] == 0) first += 1;
    if (n.len - first + zeros != 32) return error.InvalidUrl;
    var out: records.Key = @splat(0);
    @memcpy(out[zeros..], n[first..]);
    return out;
}

fn progress(comptime fmt: []const u8, args: anytype) void {
    std.debug.print(fmt ++ "\n", args);
}

fn warn(comptime fmt: []const u8, args: anytype) void {
    std.debug.print("beehive: " ++ fmt ++ "\n", args);
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("fatal: beehive: " ++ fmt ++ "\n", args);
    std.process.exit(128);
}

test "addresses: base58 or hex owners" {
    const key: records.Key = .{ 0x8a, 0x88, 0xe3, 0xdd, 0x74, 0x09, 0xf1, 0x95, 0xfd, 0x52, 0xdb, 0x2d, 0x3c, 0xba, 0x5d, 0x72, 0xca, 0x67, 0x09, 0xbf, 0x1d, 0x94, 0x12, 0x1b, 0xf3, 0x74, 0x88, 0x01, 0xb4, 0x0f, 0x6f, 0x5c };
    var b58: [64]u8 = undefined;
    const enc = freenet.types.encodeBase58(&b58, &key);
    const url = try std.fmt.allocPrint(std.testing.allocator, "beehive://{s}/bee-hive/", .{enc});
    defer std.testing.allocator.free(url);
    const w = try parseUrl(url);
    try std.testing.expectEqual(key, w.owner);
    try std.testing.expectEqualStrings("bee-hive", w.name);
    try std.testing.expectEqual(key, (try parseUrl("beehive://8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c/x")).owner);
    // a leading zero byte is a leading '1'
    var zero: records.Key = key;
    zero[0] = 0;
    try std.testing.expectEqual(zero, try base58Key(freenet.types.encodeBase58(&b58, &zero)));
    for ([_][]const u8{ "http://x/y", "beehive://x", "beehive://0OIl/y", "beehive://abc/y/z", "beehive://abc/" }) |bad|
        try std.testing.expectError(error.InvalidUrl, parseUrl(bad));
}

test "a bundle's prerequisites" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const b = "# v2 git bundle\n-8fcd742f2ef96c4ebc389edbdc3b47fe43abfa60 Plant the hive\n-" ++ records.repeat("ab", 20) ++ "\n563842c21154856dbef8b0b1f08f5c4dbc168695 refs/heads/main\n\nPACK...";
    const got = try prerequisitesOf(a, b);
    try std.testing.expectEqual(@as(usize, 2), got.len);
    try std.testing.expectEqualStrings("8fcd742f2ef96c4ebc389edbdc3b47fe43abfa60", got[0]);
    try std.testing.expectEqualStrings(records.repeat("ab", 20), got[1]);
    try std.testing.expectError(error.InvalidBundle, prerequisitesOf(a, "# v2 git bundle\nno end"));
}

test "HEAD is the meta's default branch" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = records.testKeyPair(1);
    const params = try records.hiveParams(a, owner.public_key.toBytes(), "x");
    const meta = try records.parseLine(a, try records.sign(a, owner, params, .{ .meta = .{ .version = 1, .about = "eyJkZWZhdWx0X2JyYW5jaCI6ImRldiJ9" } })); // {"default_branch":"dev"}
    try std.testing.expectEqualStrings("refs/heads/dev", try defaultBranch(a, &.{meta}));
    try std.testing.expectEqualStrings("refs/heads/main", try defaultBranch(a, &.{}));
}


// ---- push -----------------------------------------------------------------------------

const Update = struct {
    force: bool,
    /// The local side: a ref, an id, or "" to delete.
    src: []const u8,
    dst: []const u8,
    // filled in by push
    new: []const u8 = "",
    err: ?[]const u8 = null,
};

/// "[+]<src>:<dst>"
fn parsePush(gpa: Allocator, spec: []const u8) !Update {
    const force = spec.len > 0 and spec[0] == '+';
    const rest = if (force) spec[1..] else spec;
    const colon = std.mem.indexOfScalar(u8, rest, ':') orelse fatal("git sent a push without a destination: {s}", .{spec});
    return .{ .force = force, .src = try gpa.dupe(u8, rest[0..colon]), .dst = try gpa.dupe(u8, rest[colon + 1 ..]) };
}

fn push(ctx: *Ctx, updates: []Update, out: *Io.Writer) !void {
    const gpa = ctx.gpa;
    const kp = try deviceKey(gpa, ctx.io, ctx.env);
    const me = kp.public_key.toBytes();
    ctx.recs = null; // read the hive as it is now
    const recs = try hiveRecords(ctx);
    const refs = try hive.effectiveRefs(gpa, recs);
    const keepers = try keepersOf(gpa, recs, ctx.owner);
    const is_keeper = for (keepers) |k| {
        if (std.mem.eql(u8, &k, &me)) break true;
    } else false;
    if (!is_keeper) {
        var b58: [64]u8 = undefined;
        warn("your device key {s} isn't a keeper of this hive. The owner adds it in the hive's Settings (git beehive whoami prints it).", .{freenet.types.encodeBase58(&b58, &me)});
        for (updates) |u| try out.print("error {s} your device key isn't a keeper of this hive\n", .{u.dst});
        return;
    }
    const zeros = if (refs.len > 0 and refs[0].target.len == 64) records.repeat("0", 64) else records.repeat("0", 40);

    // what each ref becomes, and whether that's allowed
    for (updates) |*u| {
        if (!records.validRefName(u.dst)) {
            u.err = "Beehive keeps refs/heads/* and refs/tags/* in git's safe subset only";
            continue;
        }
        if (u.src.len == 0) {
            u.new = zeros;
            continue;
        }
        u.new = std.mem.trim(u8, try gitOut(ctx, &.{ "rev-parse", "--verify", try std.fmt.allocPrint(gpa, "{s}^{{commit}}", .{u.src}) }), "\n");
        const old = for (refs) |r| {
            if (std.mem.eql(u8, r.name, u.dst)) break r.target;
        } else null;
        if (old) |o| {
            if (std.mem.eql(u8, o, u.new)) {
                u.err = ""; // nothing to do: ok
                continue;
            }
            if (!u.force and !(try gitOk(ctx, &.{ "merge-base", "--is-ancestor", o, u.new }))) u.err = "non-fast-forward";
        }
    }

    // the objects: everything the pushed commits reach that the hive's refs don't
    var tips: std.ArrayList([]const u8) = .empty;
    for (updates) |u| if (u.err == null and u.src.len > 0) try tips.append(gpa, u.new);
    var have: std.ArrayList([]const u8) = .empty;
    for (refs) |r| if (try missingObjects(ctx, &.{r.target}) == 0) try have.append(gpa, r.target);

    var lines: std.ArrayList(u8) = .empty;
    var n = nextN(recs, me);
    if (tips.items.len > 0 and try newCommits(ctx, tips.items, have.items) > 0) {
        const parts = try packParts(ctx, updates, tips.items, have.items);
        for (parts, 1..) |part, i| {
            if (parts.len > 1) progress("beehive: storing part {d} of {d} ({d} KiB)…", .{ i, parts.len, part.len >> 10 }) else progress("beehive: storing the push ({d} KiB)…", .{part.len >> 10});
            const state = try combState(gpa, part);
            const id = freenet.types.blake3(&.{state});
            try ctx.putComb(&id, state);
            try lines.print(gpa, "{s}\n", .{try records.sign(gpa, kp, ctx.params, .{ .comb = .{ .signer = me, .n = n, .id = id } })});
            n += 1;
        }
    }
    for (updates) |u| if (u.err == null)
        try lines.print(gpa, "{s}\n", .{try records.sign(gpa, kp, ctx.params, .{ .ref = .{ .name = u.dst, .signer = me, .seq = nextSeq(recs, u.dst), .target = u.new } })});

    if (lines.items.len > 0) {
        progress("beehive: updating the hive…", .{});
        try ctx.updateHive(lines.items);
        ctx.recs = null;
        const now = try hiveRecords(ctx);
        var kept = true;
        var it = std.mem.splitScalar(u8, std.mem.trimEnd(u8, lines.items, "\n"), '\n');
        while (it.next()) |l| {
            if (for (now) |r| {
                if (std.mem.eql(u8, r.line, l)) break true;
            } else false) continue;
            kept = false;
        }
        if (!kept) {
            for (updates) |u| if (u.err == null) try out.print("error {s} the hive didn't keep the push: is your device key still a keeper?\n", .{u.dst});
            for (updates) |u| if (u.err) |e| try reply(out, u.dst, e);
            return;
        }
    }
    for (updates) |u| try reply(out, u.dst, u.err orelse "");
}

fn reply(out: *Io.Writer, dst: []const u8, err: []const u8) !void {
    if (err.len == 0) try out.print("ok {s}\n", .{dst}) else try out.print("error {s} {s}\n", .{ dst, err });
}

/// The owner and the meta's keepers.
fn keepersOf(gpa: Allocator, recs: []const records.Record, owner: records.Key) ![]const records.Key {
    var out: std.ArrayList(records.Key) = .empty;
    try out.append(gpa, owner);
    for (recs) |r| if (r.body == .meta) try out.appendSlice(gpa, r.body.meta.keepers);
    return out.items;
}

/// The next comb number for `signer`: above their own and anything covering them (web/hive.js nextN).
fn nextN(recs: []const records.Record, signer: records.Key) u64 {
    var n: u64 = 0;
    for (recs) |r| if (r.body == .comb) {
        const c = r.body.comb;
        if (std.mem.eql(u8, &c.signer, &signer)) n = @max(n, c.n);
        n = @max(n, c.coverOf(signer));
    };
    return n + 1;
}

/// The seq a new record for `name` needs to win (web/hive.js nextSeq).
fn nextSeq(recs: []const records.Record, name: []const u8) u64 {
    var seq: u64 = 0;
    for (recs) |r| if (r.body == .ref and std.mem.eql(u8, r.body.ref.name, name)) {
        seq = @max(seq, r.body.ref.seq);
    };
    return seq + 1;
}

fn newCommits(ctx: *Ctx, tips: []const []const u8, have: []const []const u8) !usize {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(ctx.gpa, &.{ "rev-list", "--count" });
    try argv.appendSlice(ctx.gpa, tips);
    for (have) |h| try argv.append(ctx.gpa, try std.fmt.allocPrint(ctx.gpa, "^{s}", .{h}));
    return std.fmt.parseInt(usize, std.mem.trim(u8, try gitOut(ctx, argv.items), "\n"), 10);
}

/// Bundles of the new commits, each at most 20 MiB: one if it fits, else
/// (one branch only) its first-parent history cut into parts.
fn packParts(ctx: *Ctx, updates: []const Update, tips: []const []const u8, have: []const []const u8) ![]const []const u8 {
    const gpa = ctx.gpa;
    const named = try bundleRefs(gpa, updates);
    const whole = try makeBundle(ctx, tips, have, named);
    if (whole.len <= max_bundle) return try gpa.dupe([]const u8, &.{whole});
    if (tips.len != 1) fatal("the push is over {d} MiB: push one branch at a time, so it can be split", .{max_bundle >> 20});

    var list_argv: std.ArrayList([]const u8) = .empty;
    try list_argv.appendSlice(gpa, &.{ "rev-list", "--reverse", "--first-parent", tips[0] });
    for (have) |h| try list_argv.append(gpa, try std.fmt.allocPrint(gpa, "^{s}", .{h}));
    var commits: std.ArrayList([]const u8) = .empty;
    var it = std.mem.tokenizeScalar(u8, try gitOut(ctx, list_argv.items), '\n');
    while (it.next()) |c| try commits.append(gpa, c);

    var k: usize = whole.len / (max_bundle * 3 / 4) + 1;
    while (k <= commits.items.len) : (k = @min(k * 2, commits.items.len + 1)) {
        var parts: std.ArrayList([]const u8) = .empty;
        var base: std.ArrayList([]const u8) = .empty;
        try base.appendSlice(gpa, have);
        const step = (commits.items.len + k - 1) / k;
        var i: usize = step;
        const fits = while (true) : (i += step) {
            const cut = commits.items[@min(i, commits.items.len) - 1];
            // every part names the branch at its cut, as the page's split script does
            const part = try makeBundle(ctx, &.{cut}, base.items, &.{.{ .name = named[0].name, .target = cut }});
            if (part.len > max_bundle) break false;
            try parts.append(gpa, part);
            try base.append(gpa, cut);
            if (i >= commits.items.len) break true;
        };
        if (fits) return parts.items;
        if (k == commits.items.len) break;
    }
    fatal("one commit of the push is over {d} MiB (a large file?): Beehive can't store it", .{max_bundle >> 20});
}

const BundleRef = struct { name: []const u8, target: []const u8 };

fn bundleRefs(gpa: Allocator, updates: []const Update) ![]const BundleRef {
    var out: std.ArrayList(BundleRef) = .empty;
    for (updates) |u| if (u.err == null and u.src.len > 0) try out.append(gpa, .{ .name = u.dst, .target = u.new });
    return out.items;
}

/// A git bundle (v2, or v3 for sha256) of `tips` minus `have`, its pack
/// self-contained (no deltas against objects outside it).
fn makeBundle(ctx: *Ctx, tips: []const []const u8, have: []const []const u8, refs: []const BundleRef) ![]const u8 {
    const gpa = ctx.gpa;
    var revs: std.ArrayList(u8) = .empty;
    for (tips) |t| try revs.print(gpa, "{s}\n", .{t});
    for (have) |h| try revs.print(gpa, "^{s}\n", .{h});
    const pack = try gitPipe(ctx, &.{ "pack-objects", "--revs", "--stdout", "--delta-base-offset", "-q" }, revs.items);

    var rl: std.ArrayList([]const u8) = .empty;
    try rl.appendSlice(gpa, &.{ "rev-list", "--boundary" });
    try rl.appendSlice(gpa, tips);
    for (have) |h| try rl.append(gpa, try std.fmt.allocPrint(gpa, "^{s}", .{h}));
    var head: std.ArrayList(u8) = .empty;
    const sha256 = tips[0].len == 64;
    try head.appendSlice(gpa, if (sha256) "# v3 git bundle\n@object-format=sha256\n" else "# v2 git bundle\n");
    var lines = std.mem.tokenizeScalar(u8, try gitOut(ctx, rl.items), '\n');
    while (lines.next()) |l| if (l[0] == '-') try head.print(gpa, "{s}\n", .{l});
    for (refs) |r| try head.print(gpa, "{s} {s}\n", .{ r.target, r.name });
    try head.appendSlice(gpa, "\n");
    try head.appendSlice(gpa, pack);
    return head.items;
}

/// A comb's state for `bundle_bytes` (comb.zig buildState), with its pack index.
fn combState(gpa: Allocator, bundle_bytes: []const u8) ![]u8 {
    const end = std.mem.indexOf(u8, bundle_bytes, "\n\n").?;
    const format: packindex.ObjectFormat = if (std.mem.startsWith(u8, bundle_bytes, "# v3")) .sha256 else .sha1;
    const pack = bundle_bytes[end + 2 ..];
    var known: packindex.Objects = .empty;
    const idx = packindex.indexPack(gpa, format, pack, &known) catch |err|
        fatal("internal error: git's pack doesn't index on its own ({t})", .{err});
    const xz = try archive.pack(gpa, &.{
        .{ .name = "index.html", .data = comb_page },
        .{ .name = "push.bundle", .data = bundle_bytes },
        .{ .name = "push.idx", .data = idx },
    });
    return freenet.webapp.buildState(gpa, "", xz);
}

// ---- the device key ------------------------------------------------------------------------

fn deviceKeyPath(gpa: Allocator, env: *std.process.Environ.Map) ![]const u8 {
    if (env.get("BEEHIVE_DEVICE_KEY")) |p| return p;
    if (env.get("XDG_CONFIG_HOME")) |x| if (x.len > 0) return std.fmt.allocPrint(gpa, "{s}/beehive/device.key", .{x});
    const home = env.get("HOME") orelse fatal("HOME isn't set: set BEEHIVE_DEVICE_KEY to where the device key lives", .{});
    return std.fmt.allocPrint(gpa, "{s}/.config/beehive/device.key", .{home});
}

/// This machine's key: read, or made on first use (64 hex of the seed, readable by its owner only).
fn deviceKey(gpa: Allocator, io: Io, env: *std.process.Environ.Map) !Ed25519.KeyPair {
    const path = try deviceKeyPath(gpa, env);
    const cwd = Io.Dir.cwd();
    var seed: [32]u8 = undefined;
    if (cwd.readFileAlloc(io, path, gpa, .limited(1024))) |text| {
        const hex = std.mem.trim(u8, text, " \n\r");
        if (hex.len != 64) fatal("{s} isn't a device key (64 hex characters)", .{path});
        _ = std.fmt.hexToBytes(&seed, hex) catch fatal("{s} isn't a device key (64 hex characters)", .{path});
    } else |err| switch (err) {
        error.FileNotFound => {
            io.random(&seed);
            if (std.fs.path.dirname(path)) |dir| try cwd.createDirPath(io, dir);
            const f = try cwd.createFile(io, path, .{ .exclusive = true, .permissions = @enumFromInt(0o600) });
            defer f.close(io);
            try f.writeStreamingAll(io, &(std.fmt.bytesToHex(seed, .lower) ++ "\n".*));
            warn("made a device key for this machine in {s}: back it up, keep it private", .{path});
        },
        else => |e| return e,
    }
    return Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
}

/// `git beehive <command>`: whoami.
fn beehiveCommand(gpa: Allocator, io: Io, env: *std.process.Environ.Map, args: []const []const u8) !void {
    if (args.len == 1 and std.mem.eql(u8, args[0], "whoami")) {
        const pk = (try deviceKey(gpa, io, env)).public_key.toBytes();
        var b58: [64]u8 = undefined;
        var buf: [256]u8 = undefined;
        var w = Io.File.stdout().writerStreaming(io, &buf);
        try w.interface.print("{s}\n", .{freenet.types.encodeBase58(&b58, &pk)});
        try w.interface.flush();
        std.debug.print("This machine's Beehive device key ({s}). To push to a hive with git, its owner adds the key above as a keeper in the hive's Settings.\n", .{try deviceKeyPath(gpa, env)});
        return;
    }
    fatal("usage: git beehive whoami", .{});
}

test "push specs, and the numbers new records need" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const u = try parsePush(a, "+refs/heads/x:refs/heads/main");
    try std.testing.expect(u.force);
    try std.testing.expectEqualStrings("refs/heads/x", u.src);
    try std.testing.expectEqualStrings("refs/heads/main", u.dst);
    const del = try parsePush(a, ":refs/heads/old");
    try std.testing.expect(!del.force and del.src.len == 0);

    const owner = records.testKeyPair(1);
    const other = records.testKeyPair(2);
    const opk = owner.public_key.toBytes();
    const params = try records.hiveParams(a, opk, "x");
    const lines = [_][]const u8{
        try records.sign(a, owner, params, .{ .ref = .{ .name = "refs/heads/main", .signer = opk, .seq = 4, .target = records.repeat("a", 40) } }),
        try records.sign(a, other, params, .{ .ref = .{ .name = "refs/heads/main", .signer = other.public_key.toBytes(), .seq = 7, .target = records.repeat("b", 40) } }),
        try records.sign(a, owner, params, .{ .comb = .{ .signer = opk, .n = 2, .id = @splat(1) } }),
        try records.sign(a, other, params, .{ .comb = .{ .signer = other.public_key.toBytes(), .n = 9, .id = @splat(2), .covers = &.{.{ .key = opk, .n = 5 }} } }),
    };
    var recs: [lines.len]records.Record = undefined;
    for (lines, &recs) |l, *r| r.* = try records.parseLine(a, l);
    try std.testing.expectEqual(@as(u64, 8), nextSeq(&recs, "refs/heads/main"));
    try std.testing.expectEqual(@as(u64, 1), nextSeq(&recs, "refs/heads/new"));
    try std.testing.expectEqual(@as(u64, 6), nextN(&recs, opk)); // above the 5 a compaction covers
}
