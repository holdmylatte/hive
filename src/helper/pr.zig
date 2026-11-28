//! `git hive pr` (HV-110): a pull request's commits into this clone, to
//! review and test them before merging.
//!
//!     git hive pr <id> [<remote>] [--rev <n>] [--force]
//!
//! `<id>` is the pull request's id or its start (6 hex at least, `#` allowed),
//! as the page and HV-99 links show it (`#f882559`). The remote is the current
//! branch's upstream remote, else `origin`, else the clone's only hive://
//! remote. It reads the pull request from your node (MCP's thread reading,
//! src/helper/mcp.zig readPull), runs `git fetch <remote>` for its target
//! branch, then brings in the pull request's commits:
//!
//! - one from a branch (`from: { owner, name, ref }`, a fork's or the
//!   repository's own): `git fetch hive://<owner>/<name> <ref>`, the branch
//!   as it is now (a plain fetch through this same helper);
//! - one pushed with refs/for (HV-91, `from: { combs, tip, topic }`): the
//!   pushes it names, unbundled as a fetch unbundles a hive's
//!   (remote.zig fetchPushed): nothing lists them, so `git fetch` can't.
//!
//! `--rev <n>` takes revision n (HV-92) instead of the newest: a refs/for
//! revision's own pushes, or a branch revision's recorded tip if the branch's
//! pushes still hold it. The tip goes to `refs/remotes/<remote>/pr/<id7>` and
//! to a local branch `pr/<id7>`: made, or moved forward; one with commits the
//! new tip doesn't have is left alone unless `--force`, and the checked-out
//! branch is never moved (it says how). Only reads: no subscription, no
//! signing, no pairing needed.

const std = @import("std");
const programs = @import("programs.zig"); // HV-173: programs started by absolute path
const builtin = @import("builtin");
const freenet = @import("freenet");
const records = @import("records");
const views = @import("views");
const remote = @import("remote.zig");
const mcp = @import("mcp.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const usage = "usage: git hive pr <id> [<remote>] [--rev <n>] [--force]";

pub const Args = struct {
    /// The id's hex, lowercase, without `#`.
    id: []const u8,
    remote: ?[]const u8 = null,
    rev: ?u32 = null,
    force: bool = false,
};

pub const ArgsError = error{ Usage, Help, BadId, BadRev };

/// `git hive pr`'s arguments, in any order.
pub fn parseArgs(gpa: Allocator, args: []const []const u8) (ArgsError || Allocator.Error)!Args {
    var id: ?[]const u8 = null;
    var out: Args = .{ .id = "" };
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) return error.Help;
        if (std.mem.eql(u8, arg, "--force") or std.mem.eql(u8, arg, "-f")) {
            out.force = true;
        } else if (std.mem.eql(u8, arg, "--rev") or std.mem.startsWith(u8, arg, "--rev=")) {
            const text = if (arg.len > "--rev".len) arg["--rev=".len..] else blk: {
                i += 1;
                if (i == args.len) return error.BadRev;
                break :blk args[i];
            };
            const n = std.fmt.parseInt(u32, text, 10) catch return error.BadRev;
            if (n == 0) return error.BadRev;
            out.rev = n;
        } else if (arg.len > 1 and arg[0] == '-') {
            return error.Usage;
        } else if (id == null) {
            id = try idText(gpa, arg);
        } else if (out.remote == null) {
            out.remote = arg;
        } else return error.Usage;
    }
    out.id = id orelse return error.Usage;
    return out;
}

/// A thread id's start as people write it: `#f882559`, `F882559`, or all 64.
pub fn idText(gpa: Allocator, text: []const u8) (error{BadId} || Allocator.Error)![]const u8 {
    const t = if (text.len > 0 and text[0] == '#') text[1..] else text;
    if (t.len < 6 or t.len > 64) return error.BadId;
    for (t) |ch| if (!std.ascii.isHex(ch)) return error.BadId;
    return std.ascii.allocLowerString(gpa, t);
}

/// The local branch a pull request goes to: `pr/` and its id's first 7 hex.
pub fn branchName(buf: *[10]u8, id: views.Id) []const u8 {
    const hex = std.fmt.bytesToHex(id, .lower);
    return std.fmt.bufPrint(buf, "pr/{s}", .{hex[0..7]}) catch unreachable;
}

/// What happens to the local branch.
pub const Move = enum { create, same, forward, reset, keep_diverged, keep_checked_out };

/// The local branch's fate: `have` its tip (null: there's none), `ahead` whether
/// the new tip has every commit of it, `checked_out` whether it's HEAD.
pub fn moveFor(have: ?[]const u8, tip: []const u8, contains: bool, checked_out: bool, force: bool) Move {
    const h = have orelse return .create;
    if (std.mem.eql(u8, h, tip)) return .same;
    if (checked_out) return .keep_checked_out;
    if (contains) return .forward;
    return if (force) .reset else .keep_diverged;
}

pub fn command(gpa: Allocator, io: Io, env: *std.process.Environ.Map, argv: []const []const u8) !void {
    const args = parseArgs(gpa, argv) catch |err| switch (err) {
        error.Help => {
            std.debug.print(
                \\{s}
                \\Brings a pull request's commits into this clone as branch pr/<id>, to review and test before merging.
                \\<id> is the pull request's id or its start (#f882559, as Hive's page shows it). The remote defaults to
                \\the current branch's, else origin. --rev <n> takes revision n instead of the newest; --force resets a
                \\pr/<id> branch that has commits of its own. It only reads: nothing is posted, signed or kept.
                \\
            , .{usage});
            return;
        },
        error.BadId => fatal("give the pull request's id or at least its first 6 characters (#f882559, as Hive's page shows it). {s}", .{usage}),
        error.BadRev => fatal("--rev takes a revision number from 1 (Hive's page lists them). {s}", .{usage}),
        error.Usage => fatal("{s}", .{usage}),
        error.OutOfMemory => return error.OutOfMemory,
    };

    var g: Git = .{ .gpa = gpa, .io = io, .env = try childEnv(gpa, io, env) };
    const git_dir = trimLine(try g.out(&.{ "rev-parse", "--absolute-git-dir" }) orelse
        fatal("not in a git repository: run it in a clone of the repository (git clone hive://<owner>/<name>)", .{}));

    const r = try pickRemote(&g, args.remote);
    var b58: [64]u8 = undefined;
    std.debug.print("hive: reading pull request #{s} of hive://{s}/{s}…\n", .{ args.id, freenet.types.encodeBase58(&b58, &r.where.owner), r.where.name });
    const pull = switch (try mcp.readPull(gpa, io, env, .{ .owner = r.where.owner, .name = r.where.name }, args.id)) {
        .found => |p| p,
        .failed => |why| fatal("{s}", .{why}),
    };
    const t = pull.thread;
    const hex = std.fmt.bytesToHex(t.id, .lower);
    if (t.kind != .pollen) fatal("#{s} is an issue, not a pull request", .{hex[0..7]});
    if (t.index_only) fatal("only the list's entry of #{s} is known: its posts aren't on your node or the network (yet). Try again in a minute", .{hex[0..7]});
    const into = t.text.into orelse fatal("pull request #{s} doesn't name the branch it goes into", .{hex[0..7]});
    if (t.text.from == null and t.text.pushed == null) fatal("pull request #{s} names no branch or pushes to check out", .{hex[0..7]});

    const revs = t.revisions;
    const rev: ?views.Revision = if (args.rev) |n| blk: {
        if (revs.len == 0) fatal("pull request #{s} has no revisions recorded: leave out --rev", .{hex[0..7]});
        if (n > revs.len) fatal("pull request #{s} has revision{s} 1{s}{d}", .{ hex[0..7], if (revs.len == 1) "" else "s", if (revs.len == 1) "" else " to ", revs.len });
        break :blk revs[n - 1];
    } else null;

    // the branch it goes into, as the remote has it now
    std.debug.print("hive: git fetch {s}…\n", .{r.name});
    if (!try g.inherit(&.{ "fetch", r.name })) fatal("git fetch {s} failed (above)", .{r.name});

    var tip: []const u8 = undefined;
    var source: []const u8 = undefined;
    if (t.text.pushed) |latest| {
        const pu = if (rev) |x| x.pushed orelse latest else latest;
        tip = pu.tip;
        source = if (pu.topic.len > 0) try std.fmt.allocPrint(gpa, "pushed with refs/for (topic {s})", .{pu.topic}) else "pushed with refs/for";
        if (pu.combs.len > 0) std.debug.print("hive: fetching the pull request's {d} push{s}…\n", .{ pu.combs.len, if (pu.combs.len == 1) "" else "es" });
        var genv = try g.env.clone(gpa);
        try genv.put("GIT_DIR", git_dir);
        try remote.fetchPushed(gpa, io, &genv, r.name, r.where, pu.combs, tip);
    } else {
        const f = t.text.from.?;
        var owner: records.Key = undefined;
        _ = std.fmt.hexToBytes(&owner, f.owner) catch unreachable;
        const same = std.mem.eql(u8, &owner, &r.where.owner) and std.mem.eql(u8, f.name, r.where.name);
        const url = if (same) r.name else try std.fmt.allocPrint(gpa, "hive://{s}/{s}", .{ freenet.types.encodeBase58(&b58, &owner), f.name });
        source = if (same) try std.fmt.allocPrint(gpa, "from branch {s}", .{shortRef(f.ref)}) else try std.fmt.allocPrint(gpa, "from {s} branch {s}", .{ url, shortRef(f.ref) });
        std.debug.print("hive: git fetch {s} {s}…\n", .{ url, shortRef(f.ref) });
        if (!try g.inherit(&.{ "fetch", url, f.ref })) fatal("couldn't fetch {s} {s} (above): the branch may be gone", .{ url, shortRef(f.ref) });
        const now = trimLine(try g.out(&.{ "rev-parse", "FETCH_HEAD" }) orelse fatal("git fetch left no FETCH_HEAD", .{}));
        if (rev) |x| {
            if (!try g.ok(&.{ "cat-file", "-e", try std.fmt.allocPrint(gpa, "{s}^{{commit}}", .{x.tip}) }))
                fatal("revision {d} ({s}) isn't in {s}'s pushes any more: the branch was force-pushed since, and its old pushes are gone", .{ x.n, x.tip[0..7], shortRef(f.ref) });
            tip = x.tip;
        } else tip = now;
    }

    // refs/remotes/<remote>/pr/<id7>, and the local branch pr/<id7>
    var nb: [10]u8 = undefined;
    const branch = branchName(&nb, t.id);
    const remote_ref = try std.fmt.allocPrint(gpa, "refs/remotes/{s}/{s}", .{ r.name, branch });
    const remote_ok = try g.ok(&.{ "update-ref", "-m", "git hive pr", remote_ref, tip });
    if (!remote_ok) warn("couldn't write {s} (a branch named pr on {s}?): the local branch still has it", .{ remote_ref, r.name });
    const local_ref = try std.fmt.allocPrint(gpa, "refs/heads/{s}", .{branch});
    const have: ?[]const u8 = if (try g.out(&.{ "rev-parse", "-q", "--verify", local_ref })) |x| trimLine(x) else null;
    const head = if (try g.out(&.{ "symbolic-ref", "-q", "HEAD" })) |x| trimLine(x) else "";
    const checked_out = std.mem.eql(u8, head, local_ref);
    const contains = if (have) |h| try g.ok(&.{ "merge-base", "--is-ancestor", h, tip }) else false;
    const move = moveFor(have, tip, contains, checked_out, args.force);
    switch (move) {
        .create, .forward, .reset => if (!try g.ok(&.{ "update-ref", "-m", "git hive pr", local_ref, tip })) fatal("couldn't write branch {s}", .{branch}),
        .same, .keep_diverged, .keep_checked_out => {},
    }

    // what it brings: commits since the branch it goes into, as the remote has it
    const into_short = shortRef(into);
    const into_ref = try std.fmt.allocPrint(gpa, "refs/remotes/{s}/{s}", .{ r.name, into_short });
    const into_name = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ r.name, into_short });
    const has_into = try g.ok(&.{ "rev-parse", "-q", "--verify", into_ref });
    const ahead: ?[]const u8 = if (has_into) if (try g.out(&.{ "rev-list", "--count", try std.fmt.allocPrint(gpa, "{s}..{s}", .{ into_ref, tip }) })) |x| trimLine(x) else null else null;

    var buf: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writerStreaming(io, &buf);
    const o = &stdout.interface;
    try o.print("Pull request #{s} “{s}” by {s}\n", .{ hex[0..7], oneLine(t.text.title), pull.author });
    try o.print("  {s}", .{@tagName(t.status)});
    if (t.status != .open) if (pull.status_by) |by| try o.print(" by {s}", .{by});
    if (t.draft and t.status == .open) try o.print(" (a draft)", .{});
    try o.print(" · into {s} · {s}\n", .{ into_short, source });
    try o.print("  ", .{});
    if (rev) |x| {
        try o.print("revision {d} of {d}, ", .{ x.n, revs.len });
    } else if (revs.len > 0 and std.mem.eql(u8, revs[revs.len - 1].tip, tip)) {
        if (revs.len > 1) try o.print("revision {d} of {d}, ", .{ revs.len, revs.len });
    } else if (revs.len > 0) try o.print("newer than revision {d}, ", .{revs.len});
    try o.print("tip {s}", .{tip[0..7]});
    if (ahead) |n| try o.print(" · {s} commit{s} ahead of {s}", .{ n, if (std.mem.eql(u8, n, "1")) "" else "s", into_name });
    try o.print("\n", .{});
    const short_have = if (have) |h| h[0..@min(7, h.len)] else "";
    switch (move) {
        .create => try o.print("Branch {s} made at {s}", .{ branch, tip[0..7] }),
        .same => try o.print("Branch {s} is at {s} already", .{ branch, tip[0..7] }),
        .forward => try o.print("Branch {s} moved forward: {s} → {s}", .{ branch, short_have, tip[0..7] }),
        .reset => try o.print("Branch {s} reset: {s} → {s} (--force)", .{ branch, short_have, tip[0..7] }),
        .keep_diverged => try o.print("Branch {s} left at {s}: it has commits {s} doesn't (git hive pr {s} --force resets it)", .{ branch, short_have, tip[0..7], hex[0..7] }),
        .keep_checked_out => try o.print("Branch {s} is checked out, so it's left at {s}: git merge --ff-only {s}/{s} brings it to {s}", .{ branch, short_have, r.name, branch, tip[0..7] }),
    }
    if (remote_ok) try o.print("; also {s}/{s}", .{ r.name, branch });
    try o.print(".\n", .{});
    if (t.status == .open) {
        try o.print("\nNext:\n", .{});
        if (!checked_out) try o.print("  git switch {s}                 then build and test it\n", .{branch});
        if (has_into) {
            try o.print("  git log --oneline {s}..{s}\n", .{ into_name, branch });
            try o.print("  git diff {s}...{s}\n", .{ into_name, branch });
        }
        try o.print("To merge it yourself when Hive's page offers no Merge ({s} has moved on):\n", .{into_short});
        try o.print("  git switch {s} && git pull && git merge {s} && git push\n", .{ into_short, branch });
        try o.print("  then choose Mark merged on the pull request in Hive's page.\n", .{});
    }
    // back to the branch you were on (or the target, from pr/<id> itself or a detached HEAD), and the cleanup
    const back = if (!checked_out and std.mem.startsWith(u8, head, "refs/heads/")) head["refs/heads/".len..] else into_short;
    try o.print("Back:      git switch {s}   (changed files in the way: git stash, or git restore .)\n", .{back});
    try o.print("Clean up:  git branch -D {s} && git update-ref -d refs/remotes/{s}/{s}\n", .{ branch, r.name, branch });
    try o.print("Your own changes to it: see \"Review a pull request locally\" in Hive's git guide.\n", .{});
    try o.flush();
}

const Remote = struct { name: []const u8, where: remote.Where };

/// The remote to read: as given, else the current branch's upstream remote,
/// else origin, else the clone's only hive:// remote.
fn pickRemote(g: *Git, given: ?[]const u8) !Remote {
    if (given) |name| {
        if (std.mem.startsWith(u8, name, "hive://")) fatal("name a remote, not an address: git remote add <name> {s}, then git hive pr <id> <name>", .{name});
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
    fatal("this clone has {d} hive:// remotes: name one (git hive pr <id> <remote>)", .{n});
}

fn hiveRemote(g: *Git, name: []const u8) !?Remote {
    const url = try g.config(try std.fmt.allocPrint(g.gpa, "remote.{s}.url", .{name})) orelse return null;
    const where = remote.parseUrl(url) catch return null;
    return .{ .name = name, .where = where };
}

/// git in this clone, with this program's folder first on PATH (git-remote-hive).
pub const Git = struct {
    gpa: Allocator,
    io: Io,
    env: std.process.Environ.Map,

    fn argv(g: *Git, args: []const []const u8) ![]const []const u8 {
        return std.mem.concat(g.gpa, []const u8, &.{ &.{"git"}, args });
    }

    /// stdout, or null on an error exit.
    pub fn out(g: *Git, args: []const []const u8) !?[]const u8 {
        const r = try programs.run(g.gpa, g.io, .{ .argv = try g.argv(args), .environ_map = &g.env });
        return if (r.term.success()) r.stdout else null;
    }

    pub fn ok(g: *Git, args: []const []const u8) !bool {
        return (try g.out(args)) != null;
    }

    /// git with its output shown (a fetch's progress); whether it succeeded.
    pub fn inherit(g: *Git, args: []const []const u8) !bool {
        var child = try programs.spawn(g.io, .{ .argv = try g.argv(args), .environ_map = &g.env, .stdin = .ignore, .stdout = .inherit, .stderr = .inherit });
        return (try child.wait(g.io)).success();
    }

    pub fn config(g: *Git, key: []const u8) !?[]const u8 {
        const v = trimLine(try g.out(&.{ "config", "--get", key }) orelse return null);
        return if (v.len > 0) v else null;
    }
};

pub fn childEnv(gpa: Allocator, io: Io, env: *std.process.Environ.Map) !std.process.Environ.Map {
    var e = try env.clone(gpa);
    if (std.process.executableDirPathAlloc(io, gpa)) |dir| {
        const sep = if (builtin.os.tag == .windows) ";" else ":";
        const path = env.get("PATH") orelse env.get("Path") orelse "";
        try e.put("PATH", if (path.len > 0) try std.mem.concat(gpa, u8, &.{ dir, sep, path }) else dir);
    } else |_| {}
    return e;
}

fn shortRef(name: []const u8) []const u8 {
    inline for (.{ "refs/heads/", "refs/tags/" }) |p| if (std.mem.startsWith(u8, name, p)) return name[p.len..];
    return name;
}

fn oneLine(s: []const u8) []const u8 {
    const end = std.mem.indexOfAny(u8, s, "\r\n") orelse s.len;
    return if (end == 0) "(no title)" else s[0..end];
}

fn trimLine(text: []const u8) []const u8 {
    return std.mem.trim(u8, text, " \r\n");
}

fn warn(comptime fmt: []const u8, args: anytype) void {
    std.debug.print("hive: " ++ fmt ++ "\n", args);
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("fatal: hive: " ++ fmt ++ "\n", args);
    std.process.exit(128);
}

// ---- tests ---------------------------------------------------------------------------

test "HV-110: git hive pr's arguments" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const t = std.testing;
    const x = try parseArgs(a, &.{"#F882559"});
    try t.expectEqualStrings("f882559", x.id);
    try t.expect(x.remote == null and x.rev == null and !x.force);
    const y = try parseArgs(a, &.{ "--rev", "2", "f88255", "upstream", "--force" });
    try t.expectEqualStrings("f88255", y.id);
    try t.expectEqualStrings("upstream", y.remote.?);
    try t.expectEqual(@as(?u32, 2), y.rev);
    try t.expect(y.force);
    try t.expectEqual(@as(?u32, 3), (try parseArgs(a, &.{ "f882559", "--rev=3" })).rev);
    try t.expectError(error.Usage, parseArgs(a, &.{}));
    try t.expectError(error.Usage, parseArgs(a, &.{ "f882559", "origin", "extra" }));
    try t.expectError(error.Usage, parseArgs(a, &.{ "f882559", "--merge" }));
    try t.expectError(error.Help, parseArgs(a, &.{ "f882559", "-h" }));
    try t.expectError(error.BadId, parseArgs(a, &.{"f8825"})); // too short
    try t.expectError(error.BadId, parseArgs(a, &.{"#zz82559"}));
    try t.expectError(error.BadId, parseArgs(a, &.{records.repeat("f", 65)}));
    try t.expectError(error.BadRev, parseArgs(a, &.{ "f882559", "--rev", "0" }));
    try t.expectError(error.BadRev, parseArgs(a, &.{ "f882559", "--rev" }));
    try t.expectError(error.BadRev, parseArgs(a, &.{ "f882559", "--rev=two" }));
    try t.expectEqualStrings(records.repeat("a", 64), (try parseArgs(a, &.{records.repeat("A", 64)})).id);
}

test "HV-110: the branch's name, and when it moves" {
    const t = std.testing;
    var id: views.Id = @splat(0);
    id[0] = 0xf8;
    id[1] = 0x82;
    id[2] = 0x55;
    id[3] = 0x9a;
    var buf: [10]u8 = undefined;
    try t.expectEqualStrings("pr/f882559", branchName(&buf, id));
    const tip = records.repeat("b", 40);
    try t.expectEqual(Move.create, moveFor(null, tip, false, false, false));
    try t.expectEqual(Move.same, moveFor(tip, tip, true, true, false));
    try t.expectEqual(Move.forward, moveFor(records.repeat("a", 40), tip, true, false, false));
    try t.expectEqual(Move.keep_diverged, moveFor(records.repeat("a", 40), tip, false, false, false));
    try t.expectEqual(Move.reset, moveFor(records.repeat("a", 40), tip, false, false, true));
    // the checked-out branch never moves, even with --force: its working tree is the user's
    try t.expectEqual(Move.keep_checked_out, moveFor(records.repeat("a", 40), tip, true, true, true));
}
