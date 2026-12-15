//! `git hive compact` (HV-116): a maintainer's full clone makes one push of a
//! repository's pushes, of any size, and covers the ones it replaces.
//!
//!     git hive compact [--dry-run] [--full] [<remote>]
//!
//! The remote: as named; else origin when it's a hive address; else the
//! clone's only hive:// remote, said so (a GitHub clone with the hive added as
//! a second remote, HV-134).
//!
//! Three things in one act:
//!
//! - **repair**: a push the network lost (past what parity rebuilds, HV-115)
//!   can't be put back by `git hive reseed`, which only puts what a node still
//!   has, and git never makes the same pack bytes twice. A full clone holds
//!   every object, so it stores them again as a new push;
//! - **compaction of any size**: the page's Compact pushes stops at one
//!   push's 20 MiB and leaves pushes stored in chunks alone (HV-113);
//! - parity for pushes made before HV-115.
//!
//! **What the clone must hold.** Not shallow, not a partial clone, and every
//! target of the hive's branches and tags. It packs the hive's targets, never
//! the local branches: a clone that is ahead is fine, one that is behind is
//! told to fetch. The new pack is then checked on its own in an empty scratch
//! repository before anything is put (`checkAlone`), so a clone with a hole
//! stores nothing.
//!
//! **What the new push holds** (the owner's call, 2026-11-15): what the
//! hive's branches and tags reach, nothing else. Commits no branch or tag
//! reaches (a force-pushed or deleted branch's; the older revisions of a pull
//! request whose branch here was force-pushed) leave the repository with the
//! pushes it replaces: a clone can't be counted on to have them. Pull
//! requests pushed with refs/for (HV-91) are pushes nothing lists: untouched.
//!
//! **Which pushes it covers.** Every listed push the contract lets a
//! compaction cover (its signer and every key in its covers are the owner, a
//! maintainer or a retired one: `plan`), of every key, up to the number that
//! key had when the hive was read: pushes stored in chunks and earlier
//! compactions included. What stays: a push made while this runs (its number
//! is past the covers), and a compaction whose covers name a key removed
//! outright, which nothing can ever cover.
//!
//! **Two ways to run.**
//!
//! - *Everything again* (`--full`, and whenever the other way doesn't
//!   apply): one bundle of everything the refs reach, stored in chunks with
//!   parity when it's over 20 MiB, else as a plain push, signed with covers
//!   over the rest. The hive then lists that one push.
//! - *The big push stays in place* (the default when it can): the first
//!   listed push that is stored in chunks with parity, stands alone (no
//!   prerequisites) and names tips this clone has is kept as it is. What the
//!   refs reach beyond its tips goes into one new small push, signed as an
//!   ordinary push; then the big push's id is signed again, with the next
//!   number and covers over everything before the small one. The contract
//!   drops the big push's old record and the small pushes, the big push's
//!   chunks aren't stored again, and a clone that has it fetches only the
//!   small push. It applies while the small push is at most a quarter of the
//!   big one (`staysInPlace`): past that the command stores everything
//!   again, so the cost of a run stays in proportion to the repository. The
//!   big push is not read (only its list of chunks): if clones can't read
//!   it, `--full` is the repair.
//!
//! **The question.** A compaction always asks (HV-44): the keeper when this
//! machine is paired (a network node in its own window, for 60 s: the helper
//! says where and how long first, and asks again when nobody answered,
//! HV-197; a local node hands the question back and it's asked on the
//! terminal), the helper itself on the terminal when the device key signs
//! (`remote.signCompaction`). It comes after the upload, because the record
//! names the new push's id. "Cancel" leaves the stored contracts unlisted;
//! they fade.
//!
//! **Order, and a failure halfway.** Read the hive; plan; check the clone;
//! pack; check the pack on its own (`--dry-run` ends here); put the chunks
//! and the push; read the hive again for the number; sign; update the hive
//! with one delta (one line, or two when the big push stays); read it back
//! (a record lost to another compaction made at the same time is signed
//! again with the next number, twice at most). Nothing lists the new push
//! until that update, so a failure before it changes nothing anyone reads.
//! Snapshots and refs are records covers don't touch.
//!
//! **Branches and tags** (HV-185): first, when the user's refs are in more
//! than one signed record (`ref` lines, `refs` batches), they're folded into
//! one batch of every slot of theirs, as it is (`remote.refsCompaction`):
//! the hive then drops their other ref records. Nothing changes where a
//! branch or tag points, so the keeper asks nothing for it. A push does the
//! same on its own near the hive's 512 records (remote.zig, "refs").

const std = @import("std");
const programs = @import("programs.zig"); // HV-173: programs started by absolute path
const builtin = @import("builtin");
const freenet = @import("freenet");
const records = @import("records");
const hive = @import("hive");
const chunks = @import("chunks");
const remote = @import("remote.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ctx = remote.Ctx;

pub const usage = "usage: git hive compact [--dry-run] [--full] [<remote>]";

const help =
    \\Makes one push of the repository's pushes from this clone, whatever their size, and replaces them in the hive.
    \\Run it in a full clone, as a maintainer. It stores what the hive's branches and tags reach; your node (or this
    \\terminal) asks before the hive changes. A big push already stored in chunks stays in place when it can, and
    \\only what came after it is stored again. --full stores everything again: the repair when clones can't read a
    \\push. --dry-run packs and checks, and stores, signs and changes nothing.
    \\The remote: the one you name; else origin when it's a hive:// address; else this clone's only hive:// remote
    \\(a clone from GitHub with the hive added as another remote). With several, name one: git hive compact <remote>.
    \\
;

pub const Args = struct { remote: ?[]const u8 = null, dry_run: bool = false, full: bool = false };

pub const ArgsError = error{ Usage, Help };

/// `git hive compact`'s arguments, in any order.
pub fn parseArgs(args: []const []const u8) ArgsError!Args {
    var out: Args = .{};
    for (args) |arg| {
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) return error.Help;
        if (std.mem.eql(u8, arg, "--dry-run") or std.mem.eql(u8, arg, "-n")) {
            out.dry_run = true;
        } else if (std.mem.eql(u8, arg, "--full")) {
            out.full = true;
        } else if (arg.len == 0 or arg[0] == '-' or out.remote != null) {
            return error.Usage;
        } else out.remote = arg;
    }
    return out;
}

// ---- the remote: pure, over the clone's remotes ----------------------------------------

/// A remote of the clone and its (first) url.
pub const RemoteUrl = struct { name: []const u8, url: []const u8 };

/// Which remote compact (and reseed, HV-137) uses, or why none.
pub const Pick = union(enum) {
    /// the remote named, or origin: a hive address
    use: []const u8,
    /// no remote named and origin isn't a hive: the clone's only hive remote
    picked: []const u8,
    /// the error to show (after "fatal: hive: ")
    refuse: []const u8,
};

fn isHive(url: []const u8) bool {
    _ = remote.parseUrl(url) catch return false;
    return true;
}

pub fn urlOf(remotes: []const RemoteUrl, name: []const u8) ?[]const u8 {
    for (remotes) |r| if (std.mem.eql(u8, r.name, name)) return r.url;
    return null;
}

/// What a refusal says after "not a hive address: ", and when there's no
/// hive remote at all.
pub const Words = struct {
    name_it: []const u8 = "name the hive's remote, git hive compact <remote>",
    none: []const u8 = " (this clone has no hive:// remote: git remote add hive hive://<owner key>/<hive name>, then git fetch hive)",
};

/// " (hive remotes here: hive, test)", or how to add one when there's none.
fn hiveList(gpa: Allocator, remotes: []const RemoteUrl, words: Words) ![]const u8 {
    var names: std.ArrayList(u8) = .empty;
    for (remotes) |r| if (isHive(r.url)) {
        if (names.items.len > 0) try names.appendSlice(gpa, ", ");
        try names.appendSlice(gpa, r.name);
    };
    if (names.items.len == 0) return words.none;
    return std.fmt.allocPrint(gpa, " (hive remotes here: {s})", .{names.items});
}

/// The remote as named; else origin when it's a hive address; else the
/// clone's only hive:// remote (HV-134).
pub fn pickRemote(gpa: Allocator, remotes: []const RemoteUrl, given: ?[]const u8) !Pick {
    return pickRemoteFor(gpa, remotes, given, .{});
}

/// pickRemote with another command's words in a refusal (HV-137: `git hive
/// reseed` shares it).
pub fn pickRemoteFor(gpa: Allocator, remotes: []const RemoteUrl, given: ?[]const u8, words: Words) !Pick {
    const name = given orelse "origin";
    if (std.mem.startsWith(u8, name, "hive://"))
        return .{ .refuse = try std.fmt.allocPrint(gpa, "name a remote of this clone, not an address: the command packs this clone's objects{s}", .{try hiveList(gpa, remotes, words)}) };
    const url = urlOf(remotes, name);
    if (url) |u| if (isHive(u)) return .{ .use = name };
    if (given == null) {
        var only: ?[]const u8 = null;
        var n: usize = 0;
        for (remotes) |r| if (isHive(r.url)) {
            only = r.name;
            n += 1;
        };
        if (n == 1) return .{ .picked = only.? };
    }
    const list = try hiveList(gpa, remotes, words);
    if (url) |u| return .{ .refuse = try std.fmt.allocPrint(gpa, "remote {s} is {s}, not a hive address: {s}{s}", .{ name, u, words.name_it, list }) };
    return .{ .refuse = try std.fmt.allocPrint(gpa, "there's no remote {s} here: {s}{s}", .{ name, words.name_it, list }) };
}

/// The clone's remotes and their urls, from git config.
pub fn listRemotes(gpa: Allocator, io: Io, genv: *std.process.Environ.Map) ![]const RemoteUrl {
    const r = try programs.run(gpa, io, .{ .argv = &.{ "git", "config", "--get-regexp", "^remote\\..*\\.url$" }, .environ_map = genv });
    var out: std.ArrayList(RemoteUrl) = .empty;
    if (!r.term.success()) return out.items;
    var lines = std.mem.tokenizeAny(u8, r.stdout, "\r\n");
    while (lines.next()) |line| {
        const sp = std.mem.indexOfScalar(u8, line, ' ') orelse continue;
        const key = line[0..sp];
        if (key.len <= "remote.".len + ".url".len) continue;
        const name = key["remote.".len .. key.len - ".url".len];
        if (urlOf(out.items, name) != null) continue; // git fetches from the first url
        try out.append(gpa, .{ .name = name, .url = std.mem.trim(u8, line[sp + 1 ..], " ") });
    }
    return out.items;
}

// ---- the plan: pure, over the hive's records --------------------------------------------

/// What a compaction of a hive covers.
pub const Plan = struct {
    /// the pushes the hive lists (a push with two records counts once)
    listed: usize,
    /// the records a compaction covers: every coverable one
    cover: []const records.Comb,
    /// the records nothing can cover: their signer or a key in their covers
    /// is no longer known to the hive (removed outright, not retired)
    stays: []const records.Comb,
    /// the covers vector over `cover`, sorted by key
    vector: []const records.Cover,
};

/// The keys whose pushes a compaction can cover: the owner, the meta's
/// keepers and its retired keepers (hive.zig, web/hive.js knownKeys).
pub fn knownKeys(gpa: Allocator, recs: []const records.Record, owner: records.Key) ![]const records.Key {
    var out: std.ArrayList(records.Key) = .empty;
    try out.append(gpa, owner);
    for (recs) |r| if (r.body == .meta) {
        try out.appendSlice(gpa, r.body.meta.keepers);
        for (r.body.meta.retired) |x| try out.append(gpa, x.key);
    };
    return out.items;
}

fn isKnown(known: []const records.Key, key: records.Key) bool {
    for (known) |k| if (std.mem.eql(u8, &k, &key)) return true;
    return false;
}

/// The covers vector a record needs to cover all of `combs`: per key the
/// highest number it holds (a push's own, or a cover naming the key), sorted
/// by key as a record lists them (web/hive.js coversFor).
pub fn coversFor(gpa: Allocator, combs: []const records.Comb) ![]const records.Cover {
    var out: std.ArrayList(records.Cover) = .empty;
    const raise = struct {
        fn f(a: Allocator, list: *std.ArrayList(records.Cover), key: records.Key, n: u64) !void {
            for (list.items) |*e| if (std.mem.eql(u8, &e.key, &key)) {
                e.n = @max(e.n, n);
                return;
            };
            try list.append(a, .{ .key = key, .n = n });
        }
    }.f;
    for (combs) |c| {
        try raise(gpa, &out, c.signer, c.n);
        for (c.covers) |e| try raise(gpa, &out, e.key, e.n);
    }
    std.mem.sort(records.Cover, out.items, {}, struct {
        fn lt(_: void, l: records.Cover, r: records.Cover) bool {
            return records.lessKey(l.key, r.key);
        }
    }.lt);
    return out.items;
}

/// The plan for a hive's records as read (`recs`: normalized, as a state
/// lists them). A record is coverable when its signer and every key in its
/// covers are known: the contract's rule, so the vector covers exactly
/// `cover`, and every number in it is one its key reached in `recs` (the
/// keeper refuses covers past the pushes made, HV-44).
pub fn plan(gpa: Allocator, recs: []const records.Record, owner: records.Key) !Plan {
    const known = try knownKeys(gpa, recs, owner);
    var cover: std.ArrayList(records.Comb) = .empty;
    var stays: std.ArrayList(records.Comb) = .empty;
    var ids: std.ArrayList([32]u8) = .empty;
    for (recs) |r| if (r.body == .comb) {
        const c = r.body.comb;
        if (for (ids.items) |id| {
            if (std.mem.eql(u8, &id, &c.id)) break false;
        } else true) try ids.append(gpa, c.id);
        const coverable = isKnown(known, c.signer) and for (c.covers) |e| {
            if (!isKnown(known, e.key)) break false;
        } else true;
        try (if (coverable) &cover else &stays).append(gpa, c);
    };
    return .{ .listed = ids.items.len, .cover = cover.items, .stays = stays.items, .vector = try coversFor(gpa, cover.items) };
}

/// The order in which `cover`'s pushes are read to find one that can stay
/// in place: compactions first (after a first run, the big push is one),
/// then by number (a repository's first push is the likeliest big one),
/// then by key. Each push once.
pub fn candidates(gpa: Allocator, cover: []const records.Comb) ![]const records.Comb {
    var out: std.ArrayList(records.Comb) = .empty;
    for (cover) |c| if (for (out.items) |x| {
        if (std.mem.eql(u8, &x.id, &c.id)) break false;
    } else true) try out.append(gpa, c);
    std.mem.sort(records.Comb, out.items, {}, struct {
        fn lt(_: void, l: records.Comb, r: records.Comb) bool {
            if ((l.covers.len > 0) != (r.covers.len > 0)) return l.covers.len > 0;
            if (l.n != r.n) return l.n < r.n;
            return records.lessKey(l.signer, r.signer);
        }
    }.lt);
    return out.items;
}

/// HV-141: whether push `id` may stay in place: one of its records in
/// `cover` is signed by a current keeper (the owner or a maintainer, not a
/// retired one). A kept push isn't read: its header and index are taken at
/// their word, and a key that isn't a maintainer any more could have planted
/// one that names objects its pack lacks. A current maintainer can push
/// anything and compact the hive anyway, so trusting their push adds nothing.
/// A former maintainer's push is still covered: stored again with the rest.
pub fn mayStay(gpa: Allocator, recs: []const records.Record, owner: records.Key, cover: []const records.Comb, id: [32]u8) bool {
    for (cover) |c| if (std.mem.eql(u8, &c.id, &id) and remote.isKeeper(gpa, recs, owner, c.signer)) return true;
    return false;
}

/// HV-141: `list` with the pushes this clone unbundled first (`done`: the
/// remote's `combs` list in its cache folder, hex ids), each part in its
/// order: git read every object of those when it unbundled them.
pub fn doneFirst(gpa: Allocator, list: []const records.Comb, done: []const u8) ![]const records.Comb {
    var out: std.ArrayList(records.Comb) = .empty;
    for ([_]bool{ true, false }) |want| for (list) |c| {
        const hex = std.fmt.bytesToHex(c.id, .lower);
        if ((std.mem.indexOf(u8, done, &hex) != null) == want) try out.append(gpa, c);
    };
    return out.items;
}

/// Whether a big push of `big` bytes stays in place when what came after it
/// packs to `small` bytes: while that's at most a quarter of it. Past that
/// everything is stored again, so what a run uploads stays in proportion to
/// the repository (each run otherwise stores again all that came after the
/// big push, a little more every time).
pub fn staysInPlace(small: u64, big: u64) bool {
    return small <= big / 4;
}

/// How many pushes other than `id` `cover`'s records are: each id once (a
/// push can have two records, HV-116), as the keeper counts them (HV-136).
fn othersThan(cover: []const records.Comb, id: ?[32]u8) usize {
    var n: usize = 0;
    for (cover, 0..) |c, i| {
        if (id) |k| if (std.mem.eql(u8, &c.id, &k)) continue;
        const again = for (cover[0..i]) |x| {
            if (std.mem.eql(u8, &x.id, &c.id)) break true;
        } else false;
        n += @intFromBool(!again);
    }
    return n;
}

/// The question a compaction gets, as the keeper asks it (keeper.zig
/// compactQuestion): asked here when the device key signs. HV-136: a big
/// push kept in place is named, and not counted among the pushes replaced.
pub fn question(gpa: Allocator, name: []const u8, replaced: usize, kept: ?[32]u8) ![]const u8 {
    const what = if (replaced == 0) "earlier pushes" else if (replaced == 1) "1 push" else try std.fmt.allocPrint(gpa, "{d} pushes", .{replaced});
    if (kept) |id| return std.fmt.allocPrint(gpa, "Replace {s} in the repository “{s}”{s}, keeping push {x}… in place? The pushes it replaces are removed from the repository.", .{ what, name, if (replaced > 0) " with one combined push" else "", id[0..6] });
    return std.fmt.allocPrint(gpa, "Replace {s} in the repository “{s}” with one combined push? The pushes it replaces are removed from the repository.", .{ what, name });
}

// ---- the command ------------------------------------------------------------------------

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("fatal: hive: " ++ fmt ++ "\n", args);
    std.process.exit(128);
}

/// The line saying which remote was picked when origin isn't a hive.
pub fn sayPicked(remotes: []const RemoteUrl, n: []const u8) void {
    if (urlOf(remotes, "origin")) |o|
        say("origin is {s}; using remote {s}, this clone's only hive remote", .{ o, n })
    else
        say("using remote {s}, this clone's only hive remote", .{n});
}

fn say(comptime fmt: []const u8, args: anytype) void {
    std.debug.print("hive: " ++ fmt ++ "\n", args);
}

fn plural(n: usize) []const u8 {
    return if (n == 1) "" else "es";
}

/// "512 B", "2.1 KiB", "19.8 MiB", "1.3 GiB".
fn fmtSize(buf: *[16]u8, n: u64) []const u8 {
    if (n < 1024) return std.fmt.bufPrint(buf, "{d} B", .{n}) catch unreachable;
    const kib = @as(f64, @floatFromInt(n)) / 1024;
    if (kib < 1024) return std.fmt.bufPrint(buf, "{d:.1} KiB", .{kib}) catch unreachable;
    if (kib < 1024 * 1024) return std.fmt.bufPrint(buf, "{d:.1} MiB", .{kib / 1024}) catch unreachable;
    return std.fmt.bufPrint(buf, "{d:.1} GiB", .{kib / 1024 / 1024}) catch unreachable;
}

/// A big push that stays in place: its record, its list of chunks, and the
/// tips it names that this clone has.
const Kept = struct {
    rec: records.Comb,
    m: chunks.Manifest,
    have: []const []const u8,
};

/// How a pack is checked on its own.
const Check = union(enum) {
    /// everything `tips` reach is in the pack
    whole: []const []const u8,
    /// every one of these objects is in the pack (the big push holds the rest)
    objects: []const u8,
};

pub fn command(gpa: Allocator, io: Io, env: *std.process.Environ.Map, argv: []const []const u8) !void {
    const args = parseArgs(argv) catch |err| switch (err) {
        error.Help => {
            std.debug.print("{s}\n{s}", .{ usage, help });
            return;
        },
        error.Usage => fatal("{s}", .{usage}),
    };
    if (env.get("HIVE_STATES_DIR") != null) fatal("HIVE_STATES_DIR is read-only: git hive compact needs your node", .{});

    // this clone, and the remote in it
    var genv = try env.clone(gpa);
    const git_dir = blk: {
        const r = try programs.run(gpa, io, .{ .argv = &.{ "git", "rev-parse", "--absolute-git-dir" }, .environ_map = &genv });
        if (!r.term.success()) fatal("not in a git repository: run it in a full clone of the repository (git clone hive://<owner>/<name>)", .{});
        break :blk std.mem.trim(u8, r.stdout, " \r\n");
    };
    try genv.put("GIT_DIR", git_dir);
    const remotes = try listRemotes(gpa, io, &genv);
    const name = switch (try pickRemote(gpa, remotes, args.remote)) {
        .use => |n| n,
        .picked => |n| blk: {
            sayPicked(remotes, n);
            break :blk n;
        },
        .refuse => |why| fatal("{s}", .{why}),
    };
    const url = urlOf(remotes, name).?;
    const where = remote.parseUrl(url) catch unreachable; // pickRemote checked it
    const params = records.hiveParams(gpa, where.owner, where.name) catch fatal("{s}: hive names are 1 to 64 of a-z, 0-9, . _ -, starting with a letter or digit", .{url});
    var b58: [64]u8 = undefined;
    const address = try std.fmt.allocPrint(gpa, "hive://{s}/{s}", .{ freenet.types.encodeBase58(&b58, &where.owner), where.name });

    var client = try remote.connectNode(gpa, io, &genv);
    var ctx: Ctx = .{ .gpa = gpa, .io = io, .env = &genv, .remote = name, .params = params, .owner = where.owner, .name = where.name, .source = .{ .node = &client }, .patient = true };
    var scratch: remote.Scratch = .init(&ctx);
    defer scratch.deinit();

    // 1. the hive as it is, and what a compaction would cover
    var recs = try remote.hiveRecords(&ctx);
    if ((try remote.aboutOf(gpa, recs)).archived) fatal("this hive is archived: it's read-only. Its owner can unarchive it in the hive's Settings.", .{});
    const signer = try remote.chooseSigner(&ctx, recs, args.dry_run) orelse fatal("only a maintainer of the hive compacts it", .{});
    // HV-197: an unmoved hive is moved first (no key needed), as a push does
    if (ctx.older_hive != null) {
        if (args.dry_run) fatal("the hive is in an earlier release's contract: a compaction (or a push) moves it to this version first; a dry run doesn't", .{});
        if (!try remote.moveOlderHive(&ctx)) fatal("the hive is in an earlier release's contract and couldn't be moved: open it in Hive's page and choose Move it", .{});
        recs = try remote.hiveRecords(&ctx);
    }
    const refs = try hive.effectiveRefs(gpa, recs);
    if (refs.len == 0) fatal("the hive has no branch or tag: there's nothing to pack", .{});
    // HV-185: your branches and tags folded into one signed record, when they're in several
    if (try remote.refsCompaction(gpa, recs, signer.me)) |batch| {
        const n = remote.refRecordsOf(recs, signer.me);
        if (args.dry_run) {
            say("would fold your {d} records of branches and tags into one", .{n});
        } else {
            say("folding your {d} records of branches and tags into one…", .{n});
            try ctx.updateHive(try std.fmt.allocPrint(gpa, "{s}\n", .{try signer.signRefs(&ctx, batch, &.{})}));
            ctx.recs = null;
            const left = remote.refRecordsOf(try remote.hiveRecords(&ctx), signer.me);
            if (left == 1) say("your branches and tags are in one record now", .{}) else say("your branches and tags are in {d} records now: another push with your key came in at the same time", .{left});
        }
    }
    const pl = try plan(gpa, recs, where.owner);
    say("{s} lists {d} push{s}", .{ address, pl.listed, plural(pl.listed) });
    if (pl.cover.len == 0) {
        if (pl.stays.len > 0) say("none can be replaced: {s} a key that is no longer a maintainer (removed, not retired), which the hive lets nothing cover", .{if (pl.stays.len == 1) "it names" else "they name"});
        say("there's nothing to replace", .{});
        return;
    }

    // 2. this clone: whole, and holding every target of the hive's refs
    if (std.mem.eql(u8, std.mem.trim(u8, (try remote.gitTry(&ctx, &.{ "rev-parse", "--is-shallow-repository" })) orelse "", " \r\n"), "true"))
        fatal("this clone is shallow: git fetch --unshallow {s}, then again", .{name});
    if (try remote.partialClone(&ctx)) fatal("this is a partial clone (git fetches some of its files only when they're needed): run it in a full clone", .{});
    var tips: std.ArrayList([]const u8) = .empty;
    for (refs) |r| if (for (tips.items) |t| {
        if (std.mem.eql(u8, t, r.target)) break false;
    } else true) try tips.append(gpa, r.target);
    {
        var input: std.ArrayList(u8) = .empty;
        for (tips.items) |t| try input.print(gpa, "{s}\n", .{t});
        const got = try remote.gitTryPipe(&ctx, &.{ "cat-file", "--batch-check" }, input.items) orelse fatal("git cat-file failed in this clone", .{});
        var lines = std.mem.tokenizeAny(u8, got, "\r\n");
        while (lines.next()) |l| if (std.mem.endsWith(u8, l, " missing")) {
            const id = l[0 .. l.len - " missing".len];
            const ref = for (refs) |r| {
                if (std.mem.eql(u8, r.target, id)) break r.name;
            } else "a ref";
            fatal("this clone doesn't have {s} as the hive has it ({s}): git fetch {s} first", .{ ref, id[0..@min(id.len, 7)], name });
        };
    }
    const sha256 = tips.items[0].len == 64;

    // 3. a big push that can stay in place, unless everything is stored again
    var kept: ?Kept = null;
    if (!args.full) {
        kept = try findKept(&ctx, &scratch, recs, pl, sha256);
        if (kept == null and pl.listed == 1 and pl.stays.len == 0 and try readsWhole(&scratch, pl.cover[0].id)) {
            say("it's one push already: there's nothing to replace. (git hive compact --full stores it again from this clone: the repair when clones can't read it)", .{});
            return;
        }
    }

    const cwd = Io.Dir.cwd();
    var size_buf: [16]u8 = undefined;
    var size_buf2: [16]u8 = undefined;
    var pk: ?remote.Packed = null; // the new push: everything, or what came after the big one
    var idx_len: u64 = 0;
    var branches: usize = 0;
    for (refs) |r| branches += @intFromBool(std.mem.startsWith(u8, r.name, "refs/heads/"));
    const reach = try std.fmt.allocPrint(gpa, "{d} branch{s} and {d} tag{s}", .{ branches, plural(branches), refs.len - branches, if (refs.len - branches == 1) "" else "s" });

    if (kept) |k| small: {
        // what the refs reach beyond the big push's tips
        var input: std.ArrayList(u8) = .empty;
        for (tips.items) |t| try input.print(gpa, "{s}\n", .{t});
        try input.appendSlice(gpa, "--not\n");
        for (k.have) |h| try input.print(gpa, "{s}\n", .{h});
        const objects = try remote.gitTryPipe(&ctx, &.{ "rev-list", "--objects", "--stdin" }, input.items) orelse
            fatal("this clone doesn't hold every object the hive's {s} reach (git fsck says what's missing): run it in a full clone. Nothing was stored", .{reach});
        var ids: std.StringHashMapUnmanaged(void) = .empty;
        var list: std.ArrayList(u8) = .empty;
        var lines = std.mem.tokenizeAny(u8, objects, "\r\n");
        while (lines.next()) |l| {
            const id = l[0 .. std.mem.indexOfScalar(u8, l, ' ') orelse l.len];
            try ids.put(gpa, id, {});
            try list.print(gpa, "{s}\n", .{id});
        }
        if (ids.count() == 0) {
            if (othersThan(pl.cover, k.rec.id) == 0) {
                say("push {x}… ({s}) holds everything the {s} reach, and nothing else is listed to replace: nothing to do. (--full stores it again from this clone)", .{ k.rec.id[0..6], fmtSize(&size_buf, k.m.bundle_len), reach });
                return;
            }
            break :small; // the big push alone takes over: nothing new to store
        }
        // the refs whose targets are new, as the new push's tips and names
        var new_tips: std.ArrayList([]const u8) = .empty;
        var new_refs: std.ArrayList(remote.BundleRef) = .empty;
        for (refs) |r| if (ids.contains(r.target)) {
            if (for (new_tips.items) |t| {
                if (std.mem.eql(u8, t, r.target)) break false;
            } else true) try new_tips.append(gpa, r.target);
            try new_refs.append(gpa, .{ .name = r.name, .target = r.target });
        };
        say("packing what came after push {x}…: {d} objects…", .{ k.rec.id[0..6], ids.count() });
        const made = try remote.packInto(&ctx, "compact.pack", new_tips.items, k.have, try headerRefs(gpa, new_refs.items));
        if (!staysInPlace(made.len(), k.m.bundle_len)) {
            say("what came after push {x}… is {s}, over a quarter of its {s}: everything is stored again as one push", .{ k.rec.id[0..6], fmtSize(&size_buf, made.len()), fmtSize(&size_buf2, k.m.bundle_len) });
            cwd.deleteFile(io, made.pack_path) catch {};
            kept = null;
            break :small;
        }
        say("checking the new push on its own…", .{});
        idx_len = try checkAlone(&ctx, made, sha256, .{ .objects = list.items });
        say("every object the {s} reach beyond push {x}… is in it", .{ reach, k.rec.id[0..6] });
        pk = made;
    }
    if (kept == null) {
        var all_refs: std.ArrayList(remote.BundleRef) = .empty;
        for (refs) |r| try all_refs.append(gpa, .{ .name = r.name, .target = r.target });
        say("packing everything its {s} reach…", .{reach});
        const made = try remote.packInto(&ctx, "compact.pack", tips.items, &.{}, try headerRefs(gpa, all_refs.items));
        say("checking the new push ({s}) on its own…", .{fmtSize(&size_buf, made.len())});
        idx_len = try checkAlone(&ctx, made, sha256, .{ .whole = tips.items });
        say("every commit, folder and file is there", .{});
        pk = made;
    }
    defer if (pk) |p| cwd.deleteFile(io, p.pack_path) catch {};

    // what happens, said before anything is stored
    const replaced = othersThan(pl.cover, if (kept) |k| k.rec.id else null);
    const stored_as = if (pk) |p| try storedAs(gpa, &ctx, p, idx_len) else "";
    if (kept) |k| {
        say("push {x}… ({s} in {d} chunks) stays in place: it isn't stored again, and it wasn't read (if clones can't read it, --full stores everything again)", .{ k.rec.id[0..6], fmtSize(&size_buf, k.m.bundle_len), k.m.chunks.len + k.m.ichunks.len });
        if (pk) |p|
            say("{s} {d} push{s} after it with one push of what they added ({s}{s})", .{ if (args.dry_run) "would replace the" else "replacing the", replaced, plural(replaced), fmtSize(&size_buf, p.len()), stored_as })
        else
            say("the {d} push{s} listed beside it add{s} nothing the {s} reach: {s} without a new push", .{ replaced, plural(replaced), if (replaced == 1) "s" else "", reach, if (args.dry_run) "it would take them over" else "it takes them over" });
    } else say("{s} {d} push{s} with one push of everything the {s} reach ({s}{s})", .{ if (args.dry_run) "would replace" else "replacing", replaced, plural(replaced), reach, fmtSize(&size_buf, pk.?.len()), stored_as });
    if (pl.stays.len > 0) say("{d} push{s} stay{s}: {s} a key that is no longer a maintainer (removed, not retired), and the hive lets nothing cover {s}", .{
        pl.stays.len,                            plural(pl.stays.len),
        if (pl.stays.len == 1) "s" else "",      if (pl.stays.len == 1) "it names" else "they name",
        if (pl.stays.len == 1) "it" else "them",
    });
    say("commits no branch or tag reaches (a force-pushed or deleted branch's, older revisions of a pull request from a branch here) leave the repository with the pushes replaced", .{});
    if (args.dry_run) {
        var out_buf: [512]u8 = undefined;
        var out = Io.File.stdout().writerStreaming(io, &out_buf);
        try out.interface.print("would replace {d} push{s}; nothing was stored (--dry-run)\n", .{ replaced, plural(replaced) });
        try out.interface.flush();
        return;
    }

    // 4. store: the chunks, each group's parity, the push last. Nothing lists them yet.
    var stored: ?remote.StoredPush = null;
    if (pk) |p| stored = try remote.storePushed(&ctx, &scratch, p);
    // the hive may list exactly this already: the command run twice in a row, or git
    // making the very pack again that a lost push held (the put then brought it back)
    if (stored) |s| {
        var others: usize = 0;
        for (pl.cover) |c| {
            if (kept) |k| if (std.mem.eql(u8, &c.id, &k.rec.id)) continue;
            others += @intFromBool(!std.mem.eql(u8, &c.id, &s.id));
        }
        if (others == 0) {
            say("the hive already lists exactly {s}: nothing to replace, and nothing was signed. It was put again, which refreshes it on the network", .{if (kept != null) "the big push and this one" else "this push"});
            return;
        }
    }

    // 5. the hive again: still a maintainer, and the number
    const me = signer.me;
    const asked = try question(gpa, where.name, replaced, if (kept) |k| k.rec.id else null);
    var lines: []const u8 = "";
    var attempt: usize = 0;
    var listed_now: usize = 0;
    while (true) : (attempt += 1) {
        ctx.recs = null;
        const now = try remote.hiveRecords(&ctx);
        if (!remote.isKeeper(gpa, now, where.owner, me)) {
            if (pk) |p| cwd.deleteFile(io, p.pack_path) catch {};
            fatal("{s} is no longer a maintainer of this hive: nothing was signed. The new push is stored but nothing lists it", .{if (signer.keeper != null) "your Hive key" else "this machine's device key"});
        }
        const n = remote.nextN(now, me);
        var text: std.ArrayList(u8) = .empty;
        var big: records.Comb = undefined;
        if (kept) |k| {
            // the small push first, as an ordinary push; then the big one's id again, above it,
            // covering everything read before: the small push's number is past those covers
            if (stored) |s| try text.print(gpa, "{s}\n", .{try signer.sign(&ctx, .{ .comb = .{ .signer = me, .n = n, .id = s.id } }, null)});
            big = .{ .signer = me, .n = if (stored != null) n + 1 else n, .id = k.rec.id, .covers = pl.vector };
        } else big = .{ .signer = me, .n = n, .id = stored.?.id, .covers = pl.vector };
        const signed = try remote.signCompaction(signer, &ctx, .{ .comb = big }, asked);
        const line = switch (signed) {
            .line => |l| l,
            .declined, .unanswered => {
                // HV-197: a question the node closed unanswered isn't a "no": said as such
                if (signed == .unanswered) say("{s}. The hive is as it was; what was stored isn't listed anywhere, and fades", .{try remote.unansweredLine(gpa, "confirm the compaction")}) else say("cancelled: nothing was signed and the hive is as it was. What was stored isn't listed anywhere, and fades", .{});
                if (pk) |p| cwd.deleteFile(io, p.pack_path) catch {};
                std.process.exit(1);
            },
        };
        try text.print(gpa, "{s}\n", .{line});
        lines = text.items;
        if (attempt == 0) say("updating the hive…", .{}) else say("another compaction came in at the same time: signed again", .{});
        try ctx.updateHive(lines);
        ctx.recs = null;
        const after = try remote.hiveRecords(&ctx);
        listed_now = (try plan(gpa, after, where.owner)).listed;
        const there = for (after) |r| {
            if (r.body == .comb and std.mem.eql(u8, &r.body.comb.id, &big.id) and std.mem.eql(u8, &r.body.comb.signer, &me) and r.body.comb.n == big.n) break true;
        } else false;
        if (there) break;
        if (!remote.isKeeper(gpa, after, where.owner, me) or attempt >= 2) {
            if (pk) |p| cwd.deleteFile(io, p.pack_path) catch {};
            if (attempt >= 2) fatal("the hive didn't keep the compaction: another compaction covers it each time. Wait for it to finish, then run it again", .{});
            fatal("the hive didn't keep the compaction: is {s} still a maintainer?", .{if (signer.keeper != null) "your Hive key" else "this machine's device key"});
        }
    }

    // 6. this clone has every object of the new push (and of the big one, when all its tips are here)
    try noteFetched(&ctx, if (stored) |s| s.id else null, if (kept) |k| (if (try allHere(&ctx, k)) k.rec.id else null) else null);

    var out_buf: [1024]u8 = undefined;
    var out = Io.File.stdout().writerStreaming(io, &out_buf);
    if (kept) |k| {
        if (pk) |p|
            try out.interface.print("replaced {d} push{s} with one ({s}{s}) beside push {x}…, which stayed in place ({s}, not stored again); the hive lists {d} push{s} now\n", .{ replaced, plural(replaced), fmtSize(&size_buf, p.len()), stored_as, k.rec.id[0..6], fmtSize(&size_buf2, k.m.bundle_len), listed_now, plural(listed_now) })
        else
            try out.interface.print("push {x}… ({s}, not stored again) took over {d} push{s}; the hive lists {d} push{s} now\n", .{ k.rec.id[0..6], fmtSize(&size_buf2, k.m.bundle_len), replaced, plural(replaced), listed_now, plural(listed_now) });
    } else try out.interface.print("replaced {d} push{s} with one ({s}{s}); the hive lists {d} push{s} now\n", .{ replaced, plural(replaced), fmtSize(&size_buf, pk.?.len()), stored_as, listed_now, plural(listed_now) });
    try out.interface.flush();
}

/// ", 53 chunks and 14 parity chunks" for a pack that goes in chunks (its
/// bundle `pk`, its index `idx_len` bytes), "" for one that fits a push.
fn storedAs(gpa: Allocator, ctx: *Ctx, pk: remote.Packed, idx_len: u64) ![]const u8 {
    if (pk.len() <= remote.max_bundle) return "";
    if (ctx.env.get("HIVE_TEST_NO_PARITY") != null or ctx.env.get("HIVE_TEST_FIXED_CUT") != null) return ", in chunks";
    const c = chunks.cut(pk.len(), idx_len, remote.chunkSize(ctx)) orelse return ", in chunks";
    return std.fmt.allocPrint(gpa, ", {d} chunks and {d} parity chunks", .{ c.count(), chunks.group_parity * chunks.groupCount(c.count()) });
}

/// The refs a bundle's header names: all of `refs` while the header stays
/// well under `chunks.max_header`; past that the rest are left out of the
/// header, never their objects (readers go by the hive's ref records).
fn headerRefs(gpa: Allocator, refs: []const remote.BundleRef) ![]const remote.BundleRef {
    _ = gpa;
    var bytes: usize = 0;
    for (refs, 0..) |r, i| {
        bytes += r.target.len + r.name.len + 2;
        if (bytes > chunks.max_header - 64 * 1024) return refs[0..i];
    }
    return refs;
}

/// The first of the plan's pushes that can stay in place: listed and
/// coverable, stored in chunks with parity, standing alone (no
/// prerequisites), of the repository's object format, naming at least one
/// tip this clone has, and signed by a current maintainer (HV-141:
/// `mayStay`). Pushes this clone unbundled are tried first (`doneFirst`).
/// Reads each candidate's comb, a chunked push's being a
/// few KiB; none of a push's chunks. Null without reading anything when this
/// clone is smaller than a push holds: then nothing it has is in chunks.
fn findKept(ctx: *Ctx, scratch: *remote.Scratch, recs: []const records.Record, pl: Plan, sha256: bool) !?Kept {
    const gpa = ctx.gpa;
    if (try remote.repositoryBytes(ctx) <= remote.max_bundle) return null;
    const done_path = try std.fmt.allocPrint(gpa, "{s}/combs", .{try remote.cacheDir(ctx)});
    const done = Io.Dir.cwd().readFileAlloc(ctx.io, done_path, gpa, .limited(1 << 20)) catch |err| switch (err) {
        error.FileNotFound => "",
        else => |e| return e,
    };
    const list = try doneFirst(gpa, try candidates(gpa, pl.cover), done);
    var size_buf: [16]u8 = undefined;
    for (list, 1..) |c, i| {
        std.debug.print("hive: looking for a big push that can stay in place ({d} of {d})…\n", .{ i, list.len });
        const sub = scratch.fresh();
        const found = try remote.stateOf(sub, "comb", remote.embedded.comb.get(), &c.id) orelse continue;
        if (found.code != null) continue; // an earlier release's contract holds it
        const bundle = remote.bundleOf(sub.gpa, found.state) catch continue;
        const text = (chunks.manifestOf(sub.gpa, bundle) catch continue) orelse continue;
        const m = chunks.parse(gpa, try gpa.dupe(u8, text)) catch {
            if (!chunks.newer(text)) say("push {x}… lists its chunks in a way Hive doesn't write (its bundle header names something other than object ids, or worse): it doesn't stay in place", .{c.id[0..6]});
            continue;
        };
        if (m.parity.len == 0) continue; // a push from before HV-115: storing it again gives it parity
        if ((try m.prerequisites(gpa)).len > 0) continue;
        if (std.mem.startsWith(u8, m.header, "# v3") != sha256) continue;
        if (!mayStay(gpa, recs, ctx.owner, pl.cover, c.id)) {
            say("push {x}… ({s} in chunks) was made by a former maintainer: it doesn't stay in place, it's stored again with the rest", .{ c.id[0..6], fmtSize(&size_buf, m.bundle_len) });
            continue;
        }
        var input: std.ArrayList(u8) = .empty;
        const named = try remote.headerTips(gpa, m.header);
        for (named) |t| try input.print(gpa, "{s}\n", .{t});
        const got = try remote.gitTryPipe(ctx, &.{ "cat-file", "--batch-check" }, input.items) orelse continue;
        var have: std.ArrayList([]const u8) = .empty;
        var lines = std.mem.tokenizeAny(u8, got, "\r\n");
        while (lines.next()) |l| if (!std.mem.endsWith(u8, l, " missing")) try have.append(gpa, l[0 .. std.mem.indexOfScalar(u8, l, ' ') orelse l.len]);
        if (have.items.len == 0) continue;
        return .{ .rec = c, .m = m, .have = have.items };
    }
    return null;
}

/// Whether this clone has every tip the kept push names (then it has every
/// object of it, and needn't ever download it).
fn allHere(ctx: *Ctx, k: Kept) !bool {
    return (try remote.headerTips(ctx.gpa, k.m.header)).len == k.have.len;
}

/// Whether push `id` is on the node and reads: a plain push, or one stored
/// in chunks with parity whose list reads (its chunks aren't read).
fn readsWhole(scratch: *remote.Scratch, id: [32]u8) !bool {
    const sub = scratch.fresh();
    const found = try remote.stateOf(sub, "comb", remote.embedded.comb.get(), &id) orelse return false;
    const bundle = remote.bundleOf(sub.gpa, found.state) catch return false;
    const text = (chunks.manifestOf(sub.gpa, bundle) catch return false) orelse return true;
    const m = chunks.parse(sub.gpa, text) catch return false;
    return m.parity.len > 0;
}

/// The new push's pack checked on its own, before anything is put: indexed
/// by git (every object hashed, every delta resolved inside it), then, as
/// the only pack of an empty scratch repository, asked for what it must
/// hold. The index's length. Ends the program, the pack deleted, when the
/// pack falls short: this clone has a hole, and nothing was stored.
fn checkAlone(ctx: *Ctx, pk: remote.Packed, sha256: bool, check: Check) !u64 {
    const gpa = ctx.gpa;
    const io = ctx.io;
    const cwd = Io.Dir.cwd();
    const dir = try std.fmt.allocPrint(gpa, "{s}/compact.git", .{try remote.cacheDir(ctx)});
    cwd.deleteTree(io, dir) catch {};
    // a repository of its own: nothing of this clone's is reachable from it
    var senv = try ctx.env.clone(gpa);
    for ([_][]const u8{ "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE" }) |key| _ = senv.orderedRemove(key);
    const init = try programs.run(gpa, io, .{ .argv = &.{ "git", "init", "-q", "--bare", if (sha256) "--object-format=sha256" else "--object-format=sha1", dir }, .environ_map = &senv });
    if (!init.term.success()) {
        cwd.deleteFile(io, pk.pack_path) catch {};
        fatal("couldn't make a scratch repository to check the new push in: {s}", .{std.mem.trim(u8, init.stderr, "\n")});
    }
    try senv.put("GIT_DIR", dir);
    var sctx = ctx.*;
    sctx.env = &senv;
    const inside = try std.fmt.allocPrint(gpa, "{s}/objects/pack/pack-compact.pack", .{dir});
    const index = try std.fmt.allocPrint(gpa, "{s}/objects/pack/pack-compact.idx", .{dir});
    try cwd.createDirPath(io, try std.fmt.allocPrint(gpa, "{s}/objects/pack", .{dir}));
    try cwd.rename(pk.pack_path, cwd, inside, io);
    var ok = false;
    defer if (!ok) cwd.deleteTree(io, dir) catch {};
    const indexed = try programs.run(gpa, io, .{ .argv = &.{ "git", "-c", "pack.writeReverseIndex=false", "index-pack", inside }, .environ_map = &senv });
    if (!indexed.term.success()) {
        cwd.deleteTree(io, dir) catch {};
        fatal("the new push doesn't hold up on its own ({s}): this clone's objects are damaged (git fsck says where). Nothing was stored", .{std.mem.trim(u8, indexed.stderr, "\n")});
    }
    switch (check) {
        .whole => |tips| {
            var input: std.ArrayList(u8) = .empty;
            for (tips) |t| try input.print(gpa, "{s}\n", .{t});
            if (try remote.gitTryPipe(&sctx, &.{ "rev-list", "--quiet", "--objects", "--stdin" }, input.items) == null) {
                cwd.deleteTree(io, dir) catch {};
                fatal("the new push doesn't hold everything the hive's branches and tags reach: this clone lacks some of it (git fsck says what; a fresh clone doesn't). Nothing was stored", .{});
            }
        },
        .objects => |ids| {
            const got = try remote.gitTryPipe(&sctx, &.{ "cat-file", "--batch-check" }, ids) orelse "x missing";
            if (std.mem.indexOf(u8, got, " missing") != null) {
                cwd.deleteTree(io, dir) catch {};
                fatal("the new push doesn't hold every object it should: this clone lacks some of them (git fsck says what). Nothing was stored", .{});
            }
        },
    }
    const idx_len = blk: {
        const f = try cwd.openFile(io, index, .{});
        defer f.close(io);
        break :blk try f.length(io);
    };
    try cwd.rename(inside, cwd, pk.pack_path, io);
    ok = true;
    cwd.deleteTree(io, dir) catch {};
    return idx_len;
}

/// Adds pushes this clone has every object of to its list of fetched pushes
/// ($GIT_DIR/hive/<remote>/combs), so a later fetch doesn't download them.
fn noteFetched(ctx: *Ctx, a: ?[32]u8, b: ?[32]u8) !void {
    const gpa = ctx.gpa;
    const cwd = Io.Dir.cwd();
    const path = try std.fmt.allocPrint(gpa, "{s}/combs", .{try remote.cacheDir(ctx)});
    var text: std.ArrayList(u8) = .empty;
    try text.appendSlice(gpa, cwd.readFileAlloc(ctx.io, path, gpa, .limited(1 << 20)) catch |err| switch (err) {
        error.FileNotFound => "",
        else => |e| return e,
    });
    for ([_]?[32]u8{ a, b }) |maybe| if (maybe) |id| {
        const hex = std.fmt.bytesToHex(id, .lower);
        if (std.mem.indexOf(u8, text.items, &hex) == null) try text.print(gpa, "{s}\n", .{&hex});
    };
    try cwd.writeFile(ctx.io, .{ .sub_path = path, .data = text.items });
}

// ---- tests ------------------------------------------------------------------------------

const testing = std.testing;

test "arguments: --dry-run, --full and a remote, in any order" {
    try testing.expectEqualDeep(Args{}, try parseArgs(&.{}));
    try testing.expectEqualDeep(Args{ .dry_run = true, .full = true, .remote = "upstream" }, try parseArgs(&.{ "--full", "upstream", "-n" }));
    try testing.expectEqualDeep(Args{ .dry_run = true }, try parseArgs(&.{"--dry-run"}));
    try testing.expectError(error.Usage, parseArgs(&.{ "origin", "other" }));
    try testing.expectError(error.Usage, parseArgs(&.{"--yes"}));
    try testing.expectError(error.Help, parseArgs(&.{ "--full", "-h" }));
}

test "the remote: as named, else a hive origin, else the clone's only hive remote (HV-134)" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const hv = "hive://7J1fJevnSjgovwroYUD2HVz132QHJ3UfyC7fm2nQRd2v/freenet-core";
    const gh = "https://github.com/freenet/freenet-core.git";
    // origin a hive: origin, even with another hive remote
    try testing.expectEqualDeep(Pick{ .use = "origin" }, try pickRemote(a, &.{ .{ .name = "origin", .url = hv }, .{ .name = "test", .url = hv } }, null));
    // origin GitHub and one hive remote: that one, said so
    try testing.expectEqualDeep(Pick{ .picked = "hive" }, try pickRemote(a, &.{ .{ .name = "origin", .url = gh }, .{ .name = "hive", .url = hv } }, null));
    // no origin at all and one hive remote: that one
    try testing.expectEqualDeep(Pick{ .picked = "hive" }, try pickRemote(a, &.{.{ .name = "hive", .url = hv }}, null));
    // a named remote is used as named, and a named GitHub one isn't swapped for the hive
    try testing.expectEqualDeep(Pick{ .use = "hive" }, try pickRemote(a, &.{ .{ .name = "origin", .url = gh }, .{ .name = "hive", .url = hv } }, "hive"));
    const named = (try pickRemote(a, &.{ .{ .name = "origin", .url = gh }, .{ .name = "hive", .url = hv } }, "origin")).refuse;
    try testing.expectEqualStrings("remote origin is " ++ gh ++ ", not a hive address: name the hive's remote, git hive compact <remote> (hive remotes here: hive)", named);
    // two hive remotes: the error lists both
    const two = (try pickRemote(a, &.{ .{ .name = "origin", .url = gh }, .{ .name = "hive", .url = hv }, .{ .name = "test", .url = hv } }, null)).refuse;
    try testing.expectEqualStrings("remote origin is " ++ gh ++ ", not a hive address: name the hive's remote, git hive compact <remote> (hive remotes here: hive, test)", two);
    // none: the usage, and how to add one
    const none = (try pickRemote(a, &.{.{ .name = "origin", .url = gh }}, null)).refuse;
    try testing.expect(std.mem.indexOf(u8, none, "git hive compact <remote>") != null);
    try testing.expect(std.mem.indexOf(u8, none, "this clone has no hive:// remote: git remote add hive") != null);
    // no remotes at all, or a missing named one
    try testing.expect(std.mem.startsWith(u8, (try pickRemote(a, &.{}, null)).refuse, "there's no remote origin here"));
    try testing.expect(std.mem.startsWith(u8, (try pickRemote(a, &.{.{ .name = "hive", .url = hv }}, "upstream")).refuse, "there's no remote upstream here: name the hive's remote"));
    // an address instead of a remote
    try testing.expect(std.mem.startsWith(u8, (try pickRemote(a, &.{.{ .name = "hive", .url = hv }}, hv)).refuse, "name a remote of this clone, not an address"));
}

test "a big push stays in place while what came after is at most a quarter of it" {
    try testing.expect(staysInPlace(0, 100));
    try testing.expect(staysInPlace(25, 100));
    try testing.expect(!staysInPlace(26, 100));
    try testing.expect(!staysInPlace(1, 3));
}

/// A hive's records for the tests: signed by test keys, normalized by the
/// contract's own rule after every change.
const Fixture = struct {
    a: Allocator,
    owner: std.crypto.sign.Ed25519.KeyPair,
    theo: std.crypto.sign.Ed25519.KeyPair,
    juno: std.crypto.sign.Ed25519.KeyPair,
    recs: []const records.Record = &.{},

    fn init(a: Allocator) Fixture {
        return .{ .a = a, .owner = records.testKeyPair(1), .theo = records.testKeyPair(2), .juno = records.testKeyPair(3) };
    }

    fn pk(kp: std.crypto.sign.Ed25519.KeyPair) records.Key {
        return kp.public_key.toBytes();
    }

    fn add(f: *Fixture, kp: std.crypto.sign.Ed25519.KeyPair, body: records.Body) !void {
        const params = try records.hiveParams(f.a, pk(f.owner), "x");
        const rec = try records.parseLine(f.a, try records.sign(f.a, kp, params, body));
        f.recs = try hive.normalize(f.a, pk(f.owner), try std.mem.concat(f.a, records.Record, &.{ f.recs, &.{rec} }));
    }

    fn meta(f: *Fixture, version: u64, keepers: []const records.Key, retired: []const records.Retired) !void {
        const sorted = try f.a.dupe(records.Key, keepers);
        std.mem.sort(records.Key, sorted, {}, struct {
            fn lt(_: void, l: records.Key, r: records.Key) bool {
                return records.lessKey(l, r);
            }
        }.lt);
        try f.add(f.owner, .{ .meta = .{ .version = version, .keepers = sorted, .retired = retired } });
    }

    fn push(f: *Fixture, kp: std.crypto.sign.Ed25519.KeyPair, n: u64, id: u8, covers: []const records.Cover) !void {
        try f.add(kp, .{ .comb = .{ .signer = pk(kp), .n = n, .id = @splat(id), .covers = covers } });
    }

    /// the ids the hive lists, sorted
    fn ids(f: *Fixture) ![]const u8 {
        var out: std.ArrayList(u8) = .empty;
        for (f.recs) |r| if (r.body == .comb) try out.append(f.a, r.body.comb.id[0]);
        std.mem.sort(u8, out.items, {}, std.sort.asc(u8));
        return out.items;
    }
};

fn nextN(recs: []const records.Record, signer: records.Key) u64 {
    return remote.nextN(recs, signer);
}

test "the plan: every coverable push of every key, and a vector the contract takes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f: Fixture = .init(a);
    const owner = Fixture.pk(f.owner);
    const theo = Fixture.pk(f.theo);

    // none
    var pl = try plan(a, f.recs, owner);
    try testing.expectEqual(@as(usize, 0), pl.listed);
    try testing.expectEqual(@as(usize, 0), pl.cover.len);
    try testing.expectEqual(@as(usize, 0), pl.vector.len);

    // one
    try f.push(f.owner, 1, 0x01, &.{});
    pl = try plan(a, f.recs, owner);
    try testing.expectEqual(@as(usize, 1), pl.cover.len);
    try testing.expectEqualDeep(@as([]const records.Cover, &.{.{ .key = owner, .n = 1 }}), pl.vector);

    // several keys, and a push made after the hive was read
    try f.meta(1, &.{theo}, &.{});
    try f.push(f.owner, 2, 0x02, &.{});
    try f.push(f.theo, 1, 0x03, &.{});
    try f.push(f.theo, 2, 0x04, &.{});
    pl = try plan(a, f.recs, owner);
    try testing.expectEqual(@as(usize, 4), pl.listed);
    try testing.expectEqual(@as(usize, 4), pl.cover.len);
    try testing.expectEqual(@as(usize, 0), pl.stays.len);
    try testing.expectEqual(@as(usize, 2), pl.vector.len);
    for (pl.vector) |e| try testing.expectEqual(@as(u64, 2), e.n);
    try testing.expect(records.lessKey(pl.vector[0].key, pl.vector[1].key));
    try f.push(f.theo, 3, 0x05, &.{}); // made meanwhile: its number is past the vector
    try f.push(f.owner, nextN(f.recs, owner), 0x10, pl.vector); // everything again, as one push
    try testing.expectEqualSlices(u8, &.{ 0x05, 0x10 }, try f.ids());

    // a compaction among them is covered too, with what it covered
    pl = try plan(a, f.recs, owner);
    try testing.expectEqual(@as(usize, 2), pl.cover.len);
    try testing.expectEqual(@as(u64, 3), for (pl.vector) |e| {
        if (std.mem.eql(u8, &e.key, &theo)) break e.n;
    } else 0);
    try testing.expectEqual(@as(u64, 3), for (pl.vector) |e| {
        if (std.mem.eql(u8, &e.key, &owner)) break e.n;
    } else 0);
    try f.push(f.theo, nextN(f.recs, theo), 0x20, pl.vector);
    try testing.expectEqualSlices(u8, &.{0x20}, try f.ids());
}

test "the plan: a retired key's pushes are covered; a compaction naming a key removed outright stays" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f: Fixture = .init(a);
    const owner = Fixture.pk(f.owner);
    const theo = Fixture.pk(f.theo);
    const juno = Fixture.pk(f.juno);
    try f.meta(1, &.{ theo, juno }, &.{});
    try f.push(f.owner, 1, 0x01, &.{});
    try f.push(f.theo, 1, 0x02, &.{});
    try f.push(f.juno, 1, 0x03, &.{});
    var pl = try plan(a, f.recs, owner);
    try f.push(f.owner, 2, 0x10, pl.vector); // a compaction naming all three
    try testing.expectEqualSlices(u8, &.{0x10}, try f.ids());

    // theo retired: still known, so 0x10 is coverable and so are his pushes up to his cap
    try f.meta(2, &.{juno}, &.{.{ .key = theo, .cap = 1 }});
    try f.push(f.juno, 2, 0x04, &.{});
    pl = try plan(a, f.recs, owner);
    try testing.expectEqual(@as(usize, 2), pl.cover.len);
    try testing.expectEqual(@as(usize, 0), pl.stays.len);
    try testing.expectEqual(@as(usize, 3), pl.vector.len);

    // juno removed outright: 0x10 names her, so nothing covers it, and her own push went with her key
    try f.meta(3, &.{}, &.{.{ .key = theo, .cap = 1 }});
    try f.push(f.owner, 3, 0x05, &.{});
    pl = try plan(a, f.recs, owner);
    try testing.expectEqual(@as(usize, 2), pl.listed);
    try testing.expectEqual(@as(usize, 1), pl.cover.len);
    try testing.expectEqual(@as(u8, 0x05), pl.cover[0].id[0]);
    try testing.expectEqual(@as(usize, 1), pl.stays.len);
    try testing.expectEqual(@as(u8, 0x10), pl.stays[0].id[0]);
    for (pl.vector) |e| try testing.expect(!std.mem.eql(u8, &e.key, &juno));
    try f.push(f.owner, nextN(f.recs, owner), 0x30, pl.vector);
    try testing.expectEqualSlices(u8, &.{ 0x10, 0x30 }, try f.ids()); // it stays, beside the new push
}

test "HV-141: a push stays in place only when a current maintainer signed it; this clone's own pushes first" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f: Fixture = .init(a);
    const owner = Fixture.pk(f.owner);
    const theo = Fixture.pk(f.theo);
    const juno = Fixture.pk(f.juno);
    try f.meta(1, &.{ theo, juno }, &.{});
    try f.push(f.theo, 1, 0xb1, &.{}); // theo's big push
    try f.push(f.juno, 1, 0xb2, &.{}); // juno's
    try f.push(f.owner, 1, 0x03, &.{});
    var pl = try plan(a, f.recs, owner);
    // all three maintainers current: each push may stay (an honest chunked push is still kept)
    for ([_]u8{ 0xb1, 0xb2, 0x03 }) |id| try testing.expect(mayStay(a, f.recs, owner, pl.cover, @splat(id)));

    // theo retired: his push is still covered, but it doesn't stay in place
    try f.meta(2, &.{juno}, &.{.{ .key = theo, .cap = 1 }});
    pl = try plan(a, f.recs, owner);
    try testing.expectEqual(@as(usize, 3), pl.cover.len);
    try testing.expect(!mayStay(a, f.recs, owner, pl.cover, @splat(0xb1)));
    try testing.expect(mayStay(a, f.recs, owner, pl.cover, @splat(0xb2)));
    try testing.expect(mayStay(a, f.recs, owner, pl.cover, @splat(0x03)));
    try testing.expect(!mayStay(a, f.recs, owner, pl.cover, @splat(0x77))); // not listed at all

    // a current maintainer signed theo's push again (a compaction that kept it): it may stay
    try f.push(f.juno, nextN(f.recs, juno), 0xb1, pl.vector);
    pl = try plan(a, f.recs, owner);
    try testing.expect(mayStay(a, f.recs, owner, pl.cover, @splat(0xb1)));

    // this clone's unbundled pushes first, each part in its order
    const list = [_]records.Comb{
        .{ .signer = owner, .n = 1, .id = @splat(0x01) },
        .{ .signer = owner, .n = 2, .id = @splat(0x02) },
        .{ .signer = owner, .n = 3, .id = @splat(0x03) },
    };
    const done = try std.fmt.allocPrint(a, "{s}\n{s}\n", .{ std.fmt.bytesToHex(@as([32]u8, @splat(0x03)), .lower), std.fmt.bytesToHex(@as([32]u8, @splat(0x02)), .lower) });
    const order = try doneFirst(a, &list, done);
    try testing.expectEqual(@as(usize, 3), order.len);
    try testing.expectEqual(@as(u8, 0x02), order[0].id[0]);
    try testing.expectEqual(@as(u8, 0x03), order[1].id[0]);
    try testing.expectEqual(@as(u8, 0x01), order[2].id[0]);
    try testing.expectEqualDeep(@as([]const records.Comb, &list), try doneFirst(a, &list, ""));
}

test "the big push stays in place: a small push, then its id signed again above it" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var f: Fixture = .init(a);
    const owner = Fixture.pk(f.owner);
    const theo = Fixture.pk(f.theo);
    try f.meta(1, &.{theo}, &.{});
    try f.push(f.owner, 1, 0xb1, &.{}); // the big push
    try f.push(f.owner, 2, 0x02, &.{});
    try f.push(f.theo, 1, 0x03, &.{});
    try f.push(f.theo, 2, 0x04, &.{});

    // theo runs it: the small push with his next number, then the big push's id above it
    var pl = try plan(a, f.recs, owner);
    // no compaction yet: by number (two keys' first pushes, then their second ones)
    {
        const order = try candidates(a, pl.cover);
        try testing.expectEqual(@as(usize, 4), order.len);
        for (order[0..2]) |c| try testing.expectEqual(@as(u64, 1), c.n);
        for (order[2..]) |c| try testing.expectEqual(@as(u64, 2), c.n);
    }
    try testing.expectEqual(@as(usize, 3), othersThan(pl.cover, @splat(0xb1)));
    var n = nextN(f.recs, theo);
    try f.push(f.owner, 3, 0x05, &.{}); // a push made meanwhile
    try f.push(f.theo, n, 0x51, &.{});
    try f.push(f.theo, n + 1, 0xb1, pl.vector);
    // the big push once (its old record is covered), the small push, and the one made meanwhile
    try testing.expectEqualSlices(u8, &.{ 0x05, 0x51, 0xb1 }, try f.ids());
    try testing.expectEqual(@as(usize, 3), (try plan(a, f.recs, owner)).listed);

    // again, by the owner: the big push's record is a compaction now, so it's looked at first
    pl = try plan(a, f.recs, owner);
    try testing.expectEqual(@as(u8, 0xb1), (try candidates(a, pl.cover))[0].id[0]);
    try testing.expectEqual(@as(usize, 2), othersThan(pl.cover, @splat(0xb1)));
    n = nextN(f.recs, owner);
    try f.push(f.owner, n, 0x52, &.{});
    try f.push(f.owner, n + 1, 0xb1, pl.vector);
    try testing.expectEqualSlices(u8, &.{ 0x52, 0xb1 }, try f.ids());

    // nothing new beyond it: its id alone, signed again, takes over what's listed beside it
    try f.push(f.theo, nextN(f.recs, theo), 0x06, &.{});
    pl = try plan(a, f.recs, owner);
    try f.push(f.owner, nextN(f.recs, owner), 0xb1, pl.vector);
    try testing.expectEqualSlices(u8, &.{0xb1}, try f.ids());

    // two maintainers at once, from the same reading: both records of the big push stay
    // (neither covers the other), and readers take a push once
    try f.push(f.owner, nextN(f.recs, owner), 0x07, &.{});
    pl = try plan(a, f.recs, owner);
    const no = nextN(f.recs, owner);
    const nt = nextN(f.recs, theo);
    try f.push(f.owner, no, 0x53, &.{});
    try f.push(f.owner, no + 1, 0xb1, pl.vector);
    try f.push(f.theo, nt, 0x54, &.{});
    try f.push(f.theo, nt + 1, 0xb1, pl.vector);
    try testing.expectEqualSlices(u8, &.{ 0x53, 0x54, 0xb1, 0xb1 }, try f.ids());
    pl = try plan(a, f.recs, owner);
    try testing.expectEqual(@as(usize, 3), pl.listed);
    try testing.expectEqual(@as(usize, 3), (try candidates(a, pl.cover)).len);
    // the next run covers both
    try f.push(f.owner, nextN(f.recs, owner), 0xb1, pl.vector);
    try testing.expectEqualSlices(u8, &.{0xb1}, try f.ids());
}

test "the question, as the keeper asks it" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("Replace 4 pushes in the repository “hive” with one combined push? The pushes it replaces are removed from the repository.", try question(a, "hive", 4, null));
    try testing.expectEqualStrings("Replace 1 push in the repository “hive” with one combined push? The pushes it replaces are removed from the repository.", try question(a, "hive", 1, null));
    // HV-136: the big push that stays is named, and not counted
    try testing.expectEqualStrings("Replace 16 pushes in the repository “hive” with one combined push, keeping push b1b1b1b1b1b1… in place? The pushes it replaces are removed from the repository.", try question(a, "hive", 16, @splat(0xb1)));
    try testing.expectEqualStrings("Replace earlier pushes in the repository “hive”, keeping push b1b1b1b1b1b1… in place? The pushes it replaces are removed from the repository.", try question(a, "hive", 0, @splat(0xb1)));
}

test "sizes" {
    var buf: [16]u8 = undefined;
    try testing.expectEqualStrings("512 B", fmtSize(&buf, 512));
    try testing.expectEqualStrings("1.5 KiB", fmtSize(&buf, 1536));
    try testing.expectEqualStrings("206.0 MiB", fmtSize(&buf, 206 << 20));
    try testing.expectEqualStrings("1.5 GiB", fmtSize(&buf, 3 << 29));
}
