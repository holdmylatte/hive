//! Open serving (HV-130 step 7; HV-118 phase 2): `hive-runner serve --open`
//! runs the jobs of repositories that don't list it, found on the CI wanted
//! board (src/shared/ciwanted.zig), within its owner's limits. This file is
//! the pure part (what to read when, which posts to serve, the board's lines,
//! which commits want a second result, the day's minutes, what the runner
//! keeps between serves); main.zig does the reading and running.
//!
//! **Reading CI wanted.** This period's 16 shards and the last one's, 32 gets
//! at most an hour (`Budget`), spread over it (one every `spacing` seconds;
//! `--once` reads what the hour still allows at once), never a subscription.
//! The contract has already dropped what its moderators hid or banned; a
//! reader also leaves out what the public meadow bans or hides (`Blocks`, one
//! read of each key's meadow shard, kept a day) and a post by anyone but the
//! repository's owner or a maintainer (main.zig checks the hive).
//!
//! **Choosing** (`candidates`): one per repository, its platforms this runner
//! serves (and none it skips), `--open-favor` first, then by the poster's
//! balance (minutes earned − spent, exchange.balance over what this runner has
//! read), then this period's before the last's, then the post's work hash.
//! Before running anything main.zig reads the repository's real default-branch
//! `.hive/ci`: `open:` must name a platform this runner serves.
//!
//! **The board** (src/shared/ciboard.zig): a `runner` line with 20 bits of
//! work before the first result, again when its platforms change, and a
//! `leave` when it stops serving the repository (`--no-open`, or `open:` gone).
//! What it signed is kept in `<dir>/open.json`, so a later serve can leave.

const std = @import("std");
const records = @import("records");
const ciboard = @import("ciboard");
const ciwanted = @import("ciwanted");
const runs = @import("runs");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Key = records.Key;

/// CI wanted's gets an hour: both periods' 16 shards once.
pub const per_hour = 2 * ciwanted.shard_count;
/// Seconds between two of them when they're spread out.
pub const spacing = 3600 / per_hour;
/// What's kept of a key's meadow moderation, a runner card, a balance.
pub const day = 86400;

// ---- what to read when --------------------------------------------------------------------

/// At most `per_hour` reads in any hour, and (spread out) one every `spacing` seconds.
pub const Budget = struct {
    /// When the last `per_hour` reads were, oldest first.
    times: [per_hour]u64 = @splat(0),
    n: usize = 0,

    pub fn inLastHour(b: *const Budget, now: u64) usize {
        var k: usize = 0;
        for (b.times[0..b.n]) |t| {
            if (t + 3600 > now) k += 1;
        }
        return k;
    }

    pub fn allows(b: *const Budget, now: u64, spread: bool) bool {
        if (b.inLastHour(now) >= per_hour) return false;
        if (spread and b.n > 0 and b.times[b.n - 1] + spacing > now) return false;
        return true;
    }

    pub fn take(b: *Budget, now: u64) void {
        if (b.n == per_hour) {
            std.mem.copyForwards(u64, b.times[0 .. per_hour - 1], b.times[1..]);
            b.n -= 1;
        }
        b.times[b.n] = now;
        b.n += 1;
    }
};

pub const ShardAt = struct { period: u16, index: u16 };

/// The `i`-th of the 32 shards read in turn: this period's 16, then the last one's.
pub fn shardAt(i: usize, now_s: u64) ShardAt {
    const k = i % per_hour;
    const now = ciwanted.periodOf(now_s);
    return .{ .period = if (k < ciwanted.shard_count) now else now -| 1, .index = @intCast(k % ciwanted.shard_count) };
}

// ---- posts and candidates -----------------------------------------------------------------

pub const Post = struct {
    /// The hive's params (owner key ‖ name).
    hive: []const u8,
    signer: Key,
    platforms: []const []const u8,
    need: u64,
    about: []const u8,
    period: u16,
    rank: [32]u8,

    pub fn owner(p: Post) Key {
        return p.hive[0..32].*;
    }
};

/// The `want` posts of a shard's state, as the contract kept them.
pub fn postsOf(gpa: Allocator, params: []const u8, state: []const u8) ![]Post {
    const p = ciwanted.checkParams(params) catch return &.{};
    const recs = ciwanted.parseState(gpa, params, state) catch return &.{};
    var out: std.ArrayList(Post) = .empty;
    for (recs) |r| if (r.body.kind == .want) try out.append(gpa, .{
        .hive = r.body.hive,
        .signer = r.body.signer,
        .platforms = r.body.platforms,
        .need = r.body.need,
        .about = r.body.about,
        .period = p.period,
        .rank = r.rank,
    });
    return out.items;
}

/// What the public meadow bans and hides, of the keys read.
pub const Blocks = struct {
    keys: std.AutoHashMapUnmanaged(Key, void) = .empty,
    /// hive params, hex
    hives: std.StringHashMapUnmanaged(void) = .empty,

    pub fn blocks(b: *const Blocks, post: Post, hex: []const u8) bool {
        return b.keys.contains(post.owner()) or b.keys.contains(post.signer) or b.hives.contains(hex);
    }
};

pub const Balance = struct { person: Key, minutes: i64 };

pub const Candidate = struct {
    hive: []const u8,
    /// lowercase hex of `hive`
    hex: []const u8,
    /// every signer that asked, the owner first if it did
    signers: []const Key,
    /// the post's platforms this runner serves
    platforms: []const []const u8,
    need: u64,
    period: u16,
    favored: bool,
    balance: i64,
    rank: [32]u8,

    pub fn owner(c: Candidate) Key {
        return c.hive[0..32].*;
    }
};

pub const Choose = struct {
    /// the platforms this runner's sandbox serves
    platforms: []const []const u8,
    /// hive params of `--open-favor` and `--open-skip`
    favor: []const []const u8 = &.{},
    skip: []const []const u8 = &.{},
    blocks: ?*const Blocks = null,
    balances: []const Balance = &.{},
};

fn hasStr(list: []const []const u8, s: []const u8) bool {
    for (list) |x| if (std.mem.eql(u8, x, s)) return true;
    return false;
}

fn balanceOf(list: []const Balance, k: Key) i64 {
    for (list) |b| if (std.mem.eql(u8, &b.person, &k)) return b.minutes;
    return 0;
}

fn before(_: void, a: Candidate, b: Candidate) bool {
    if (a.favored != b.favored) return a.favored;
    if (a.balance != b.balance) return a.balance > b.balance;
    if (a.period != b.period) return a.period > b.period;
    return switch (std.mem.order(u8, &a.rank, &b.rank)) {
        .lt => true,
        .gt => false,
        .eq => std.mem.lessThan(u8, a.hive, b.hive),
    };
}

/// The repositories to try, in order: one per hive, with the platforms of its
/// posts this runner serves (none: left out), not skipped, not blocked by the
/// public meadow. A pure function of what was read.
pub fn candidates(gpa: Allocator, posts: []const Post, ch: Choose) ![]Candidate {
    var by: std.StringArrayHashMapUnmanaged(Candidate) = .empty;
    for (posts) |p| {
        if (hasStr(ch.skip, p.hive)) continue;
        const hex = try std.fmt.allocPrint(gpa, "{x}", .{p.hive});
        if (ch.blocks) |b| if (b.blocks(p, hex)) continue;
        var mine: std.ArrayList([]const u8) = .empty;
        for (p.platforms) |x| if (hasStr(ch.platforms, x)) try mine.append(gpa, x);
        if (mine.items.len == 0) continue;
        const gop = try by.getOrPut(gpa, p.hive);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{
                .hive = p.hive,
                .hex = hex,
                .signers = &.{},
                .platforms = mine.items,
                .need = p.need,
                .period = p.period,
                .favored = hasStr(ch.favor, p.hive),
                .balance = balanceOf(ch.balances, p.owner()),
                .rank = p.rank,
            };
        }
        const c = gop.value_ptr;
        // the union of what the posts ask for, the newest period, the best work
        for (mine.items) |x| if (!hasStr(c.platforms, x)) {
            const more = try gpa.alloc([]const u8, c.platforms.len + 1);
            @memcpy(more[0..c.platforms.len], c.platforms);
            more[c.platforms.len] = x;
            c.platforms = more;
        };
        c.period = @max(c.period, p.period);
        if (std.mem.order(u8, &p.rank, &c.rank) == .lt) c.rank = p.rank;
        c.need = @max(c.need, p.need);
        var known = false;
        for (c.signers) |s| if (std.mem.eql(u8, &s, &p.signer)) {
            known = true;
        };
        if (!known) {
            const more = try gpa.alloc(Key, c.signers.len + 1);
            const owner_first = std.mem.eql(u8, &p.signer, &p.owner());
            if (owner_first) {
                more[0] = p.signer;
                @memcpy(more[1..], c.signers);
            } else {
                @memcpy(more[0..c.signers.len], c.signers);
                more[c.signers.len] = p.signer;
            }
            c.signers = more;
        }
    }
    const out = try gpa.dupe(Candidate, by.values());
    for (out) |*c| std.mem.sort([]const u8, @constCast(c.platforms), {}, lessStr);
    std.mem.sort(Candidate, out, {}, before);
    return out;
}

fn lessStr(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.lessThan(u8, a, b);
}

/// What a repository's `open:` lets this runner run: its platforms that `served` has.
pub fn openPlatforms(gpa: Allocator, open_platforms: []const []const u8, served: []const []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (open_platforms) |p| if (hasStr(served, p) and !hasStr(out.items, p)) try out.append(gpa, p);
    std.mem.sort([]const u8, out.items, {}, lessStr);
    return out.items;
}

// ---- the board ----------------------------------------------------------------------------

/// A `runner` line for the repository's board: its platforms (sorted), stamped with `bits` of work, signed.
pub fn boardLine(gpa: Allocator, kp: Ed25519.KeyPair, hive: []const u8, platforms: []const []const u8, seq: u64, bits: u32) ![]u8 {
    const ps = try gpa.dupe([]const u8, platforms);
    std.mem.sort([]const u8, ps, {}, lessStr);
    const body = try ciboard.stamp(gpa, hive, .{ .kind = .runner, .key = kp.public_key.toBytes(), .seq = seq, .platforms = ps }, bits);
    return ciboard.sign(gpa, kp, hive, body);
}

/// A `leave` line: this runner stops serving the repository.
pub fn leaveLine(gpa: Allocator, kp: Ed25519.KeyPair, hive: []const u8, seq: u64, bits: u32) ![]u8 {
    const body = try ciboard.stamp(gpa, hive, .{ .kind = .leave, .key = kp.public_key.toBytes(), .seq = seq }, bits);
    return ciboard.sign(gpa, kp, hive, body);
}

/// This runner's line on a board's state, if the board kept one.
pub fn onBoard(gpa: Allocator, hive: []const u8, state: []const u8, key: Key) !?ciboard.Record {
    const recs = ciboard.parseState(gpa, hive, state) catch return null;
    for (recs) |r| if (std.mem.eql(u8, &r.body.key, &key)) return r;
    return null;
}

/// The board's runners (not those leaving), in its order.
pub fn boardRunners(gpa: Allocator, hive: []const u8, state: []const u8) ![]Key {
    const recs = ciboard.parseState(gpa, hive, state) catch return &.{};
    var out: std.ArrayList(Key) = .empty;
    for (recs) |r| if (r.body.kind == .runner) try out.append(gpa, r.body.key);
    return out.items;
}

// ---- which commits want a second result ---------------------------------------------------

pub const Said = struct { runner: Key, run: runs.Run };

/// The runs ("commit job platform") another open runner said passed or failed
/// and no listed runner said anything of: where this runner's result is the
/// one that can confirm it (design 4: "who runs the second copy?").
pub fn wanting(gpa: Allocator, results: []const Said, listed: []const Key, self: Key) !std.StringHashMapUnmanaged(void) {
    var listed_said: std.StringHashMapUnmanaged(void) = .empty;
    var out: std.StringHashMapUnmanaged(void) = .empty;
    for (results) |s| {
        if (s.run.status != .passed and s.run.status != .failed) continue;
        const k = try std.fmt.allocPrint(gpa, "{s} {s} {s}", .{ s.run.commit, s.run.job, s.run.platform });
        if (hasKey(listed, s.runner)) try listed_said.put(gpa, k, {});
    }
    for (results) |s| {
        if (s.run.status != .passed and s.run.status != .failed) continue;
        if (std.mem.eql(u8, &s.runner, &self) or hasKey(listed, s.runner)) continue;
        const k = try std.fmt.allocPrint(gpa, "{s} {s} {s}", .{ s.run.commit, s.run.job, s.run.platform });
        if (!listed_said.contains(k)) try out.put(gpa, k, {});
    }
    return out;
}

/// Of `wanting`, the commits.
pub fn wantingCommit(w: *const std.StringHashMapUnmanaged(void), commit: []const u8) bool {
    var it = w.keyIterator();
    while (it.next()) |k| if (std.mem.startsWith(u8, k.*, commit) and k.*.len > commit.len and k.*[commit.len] == ' ') return true;
    return false;
}

fn hasKey(list: []const Key, k: Key) bool {
    for (list) |x| if (std.mem.eql(u8, &x, &k)) return true;
    return false;
}

// ---- the day's minutes --------------------------------------------------------------------

pub const Spent = struct { ended: u64, vcpu_s: u64 };

/// vCPU-seconds of open jobs that ended in the last day.
pub fn usedToday(spent: []const Spent, now: u64) u64 {
    var n: u64 = 0;
    for (spent) |s| if (s.ended + day > now) {
        n += s.vcpu_s;
    };
    return n;
}

/// Whether an open job may start (HV-143: checked before each job, not once
/// for a commit; the runner asks it for a commit's first job before it posts
/// the commit's runs as queued): what the day used, with the most this job
/// can take (its `timeout:` × the VM's vCPUs) reserved, fits the day's
/// vCPU-minutes. A job that could take more than the whole limit starts only
/// on a day nothing ran yet, so the limit is passed by at most that one job.
pub fn mayStartJob(spent: []const Spent, now: u64, limit_minutes: u32, timeout_minutes: u16, cpus: u8) bool {
    const limit = @as(u64, limit_minutes) * 60;
    const reserve = @min(@as(u64, timeout_minutes) * 60 * @max(cpus, 1), limit);
    return usedToday(spent, now) + reserve <= limit and usedToday(spent, now) < limit;
}

pub fn vcpuSeconds(started: u64, ended: u64, cpus: u8) u64 {
    return (ended -| started) * @max(cpus, 1);
}

/// The last day's, the rest dropped.
pub fn prune(gpa: Allocator, spent: []const Spent, now: u64) ![]Spent {
    var out: std.ArrayList(Spent) = .empty;
    for (spent) |s| if (s.ended + day > now) try out.append(gpa, s);
    return out.items;
}

// ---- what the runner keeps: <dir>/open.json ------------------------------------------------

pub const Board = struct {
    /// the hive's params, hex
    hive: []const u8,
    seq: u64,
    /// empty: it left
    platforms: []const []const u8 = &.{},
};

pub const Kept = struct {
    boards: []const Board = &.{},
    spent: []const Spent = &.{},

    pub fn board(k: Kept, hex: []const u8) ?Board {
        for (k.boards) |b| if (std.mem.eql(u8, b.hive, hex)) return b;
        return null;
    }

    /// `k` with `b` in place of the hive's line (or added).
    pub fn with(k: Kept, gpa: Allocator, b: Board) !Kept {
        var out: std.ArrayList(Board) = .empty;
        var put = false;
        for (k.boards) |x| {
            if (std.mem.eql(u8, x.hive, b.hive)) {
                try out.append(gpa, b);
                put = true;
            } else try out.append(gpa, x);
        }
        if (!put) try out.append(gpa, b);
        return .{ .boards = out.items, .spent = k.spent };
    }
};

pub fn keptText(gpa: Allocator, k: Kept) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    var s: std.json.Stringify = .{ .writer = &out.writer, .options = .{ .whitespace = .indent_1 } };
    try s.write(k);
    try out.writer.writeByte('\n');
    return out.toOwnedSlice();
}

pub fn parseKept(gpa: Allocator, text: []const u8) !Kept {
    return std.json.parseFromSliceLeaky(Kept, gpa, text, .{ .ignore_unknown_fields = true }) catch error.BadKept;
}

// ---- tests ---------------------------------------------------------------------------------

const testing = std.testing;

test "CI wanted's reads: 32 an hour, one every 112 s when spread, all at once with --once" {
    var b: Budget = .{};
    const t0: u64 = 1_800_000_000;
    try testing.expect(b.allows(t0, true));
    b.take(t0);
    try testing.expect(!b.allows(t0 + 100, true)); // too soon, spread
    try testing.expect(b.allows(t0 + spacing, true));
    try testing.expect(b.allows(t0 + 1, false)); // --once: not spread
    var i: u64 = 1;
    while (i < per_hour) : (i += 1) b.take(t0 + i);
    try testing.expectEqual(@as(usize, per_hour), b.inLastHour(t0 + 40));
    try testing.expect(!b.allows(t0 + 40, false)); // the hour's 32 are used
    try testing.expect(b.allows(t0 + 3600, false)); // the first one is an hour old
    b.take(t0 + 3600);
    try testing.expectEqual(@as(usize, per_hour), b.n);
    try testing.expectEqual(t0 + 3600, b.times[per_hour - 1]);
    // the 32: this period's 16, then the last one's
    const now = 692 * ciwanted.period_seconds + 5;
    try testing.expectEqual(ShardAt{ .period = 692, .index = 0 }, shardAt(0, now));
    try testing.expectEqual(ShardAt{ .period = 692, .index = 15 }, shardAt(15, now));
    try testing.expectEqual(ShardAt{ .period = 691, .index = 0 }, shardAt(16, now));
    try testing.expectEqual(ShardAt{ .period = 692, .index = 1 }, shardAt(33, now));
}

test "candidates: one per repository, served platforms only, favored, then balance, period, work" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ana: Key = @splat(1);
    const ben: Key = @splat(2);
    const cy: Key = @splat(3);
    const h1 = try std.mem.concat(a, u8, &.{ &ana, "one" });
    const h2 = try std.mem.concat(a, u8, &.{ &ben, "two" });
    const h3 = try std.mem.concat(a, u8, &.{ &cy, "three" });
    const h4 = try std.mem.concat(a, u8, &.{ &cy, "mac-only" });
    const posts = [_]Post{
        .{ .hive = h1, .signer = ana, .platforms = &.{ "linux-arm64", "linux-x86_64" }, .need = 30, .about = "-", .period = 691, .rank = @splat(9) },
        .{ .hive = h1, .signer = cy, .platforms = &.{"linux-arm64"}, .need = 60, .about = "-", .period = 692, .rank = @splat(8) },
        .{ .hive = h2, .signer = ben, .platforms = &.{"linux-arm64"}, .need = 10, .about = "-", .period = 692, .rank = @splat(5) },
        .{ .hive = h3, .signer = cy, .platforms = &.{"linux-arm64"}, .need = 10, .about = "-", .period = 692, .rank = @splat(1) },
        .{ .hive = h4, .signer = cy, .platforms = &.{"macos-arm64"}, .need = 10, .about = "-", .period = 692, .rank = @splat(0) },
    };
    const served: []const []const u8 = &.{"linux-arm64"};
    var c = try candidates(a, &posts, .{ .platforms = served });
    try testing.expectEqual(@as(usize, 3), c.len); // mac-only: nothing this runner serves
    // no balances: this period's first (h1's newest post is 692 too), then by work
    try testing.expectEqualSlices(u8, h3, c[0].hive);
    try testing.expectEqualSlices(u8, h2, c[1].hive);
    try testing.expectEqualSlices(u8, h1, c[2].hive);
    try testing.expectEqual(@as(usize, 2), c[2].signers.len);
    try testing.expectEqualSlices(u8, &ana, &c[2].signers[0]); // the owner's post first
    try testing.expectEqual(@as(usize, 1), c[2].platforms.len); // linux-x86_64 isn't served
    try testing.expectEqual(@as(u64, 60), c[2].need);
    // a balance puts its poster's repository first; a favored one beats it; a skipped one is gone
    c = try candidates(a, &posts, .{ .platforms = served, .balances = &.{.{ .person = ben, .minutes = 40 }} });
    try testing.expectEqualSlices(u8, h2, c[0].hive);
    c = try candidates(a, &posts, .{ .platforms = served, .balances = &.{.{ .person = ben, .minutes = 40 }}, .favor = &.{h1}, .skip = &.{h3} });
    try testing.expectEqual(@as(usize, 2), c.len);
    try testing.expectEqualSlices(u8, h1, c[0].hive);
    try testing.expectEqualSlices(u8, h2, c[1].hive);
    // the public meadow's bans and hides
    var blocks: Blocks = .{};
    try blocks.keys.put(a, ben, {});
    try blocks.hives.put(a, try std.fmt.allocPrint(a, "{x}", .{h3}), {});
    c = try candidates(a, &posts, .{ .platforms = served, .blocks = &blocks });
    try testing.expectEqual(@as(usize, 1), c.len);
    try testing.expectEqualSlices(u8, h1, c[0].hive);
    // a banned signer's post leaves the others' for that repository
    try blocks.keys.put(a, cy, {});
    c = try candidates(a, &posts, .{ .platforms = served, .blocks = &blocks });
    try testing.expectEqual(@as(usize, 1), c.len);
    try testing.expectEqual(@as(usize, 1), c[0].signers.len);
    try testing.expectEqual(@as(u16, 691), c[0].period);
}

test "a shard's posts as the contract keeps them" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const meadow_owner = records.testKeyPair(9);
    const ana = records.testKeyPair(1);
    const hive = try std.mem.concat(a, u8, &.{ &ana.public_key.toBytes(), "one" });
    const params = ciwanted.shardParams(meadow_owner.public_key.toBytes(), 692, 16, ciwanted.shardOf(ana.public_key.toBytes(), 16));
    const body = try ciwanted.stamp(a, &params, .{ .kind = .want, .hive = hive, .signer = ana.public_key.toBytes(), .seq = 1, .platforms = &.{"linux-arm64"}, .need = 30 }, ciwanted.difficulty);
    const line = try ciwanted.sign(a, ana, &params, body);
    const state = try std.mem.concat(a, u8, &.{ ciwanted.empty_state, line, "\n" });
    const ps = try postsOf(a, &params, state);
    try testing.expectEqual(@as(usize, 1), ps.len);
    try testing.expectEqualSlices(u8, hive, ps[0].hive);
    try testing.expectEqual(@as(u16, 692), ps[0].period);
    try testing.expectEqual(@as(u64, 30), ps[0].need);
    try testing.expectEqual(@as(usize, 0), (try postsOf(a, &params, "not a state")).len);
}

test "the board's lines: a runner line, its platforms sorted, and a leave; the contract's rules" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const kp = records.testKeyPair(4);
    const hive = try std.mem.concat(a, u8, &.{ &@as(Key, @splat(1)), "one" });
    const line = try boardLine(a, kp, hive, &.{ "linux-x86_64", "linux-arm64" }, 7, ciboard.difficulty);
    const rec = try ciboard.parseLine(a, hive, line);
    try ciboard.verify(a, hive, rec);
    try testing.expectEqual(ciboard.Kind.runner, rec.body.kind);
    try testing.expectEqualStrings("linux-arm64", rec.body.platforms[0]);
    const state = try ciboard.serialize(a, try ciboard.normalize(a, &.{rec}));
    try testing.expect((try onBoard(a, hive, state, kp.public_key.toBytes())) != null);
    try testing.expectEqual(@as(usize, 1), (try boardRunners(a, hive, state)).len);
    const leave = try ciboard.parseLine(a, hive, try leaveLine(a, kp, hive, 8, ciboard.difficulty));
    try ciboard.verify(a, hive, leave);
    const after = try ciboard.serialize(a, try ciboard.normalize(a, &.{ rec, leave }));
    try testing.expectEqual(ciboard.Kind.leave, (try onBoard(a, hive, after, kp.public_key.toBytes())).?.body.kind);
    try testing.expectEqual(@as(usize, 0), (try boardRunners(a, hive, after)).len);
}

test "which runs want a second result: another open runner's, none of a listed runner's, not ours" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const me: Key = @splat(1);
    const other: Key = @splat(2);
    const listed: Key = @splat(3);
    const c1 = records.repeat("a", 40);
    const c2 = records.repeat("b", 40);
    const run = struct {
        fn of(commit: []const u8, status: runs.Status) runs.Run {
            return .{ .commit = commit, .job = "test", .platform = "linux-arm64", .seq = 1, .status = status };
        }
    }.of;
    const results = [_]Said{
        .{ .runner = other, .run = run(c1, .passed) },
        .{ .runner = other, .run = run(c2, .failed) },
        .{ .runner = listed, .run = run(c2, .passed) }, // a listed runner said: it counts on its own
        .{ .runner = me, .run = run(c1, .running) },
    };
    var w = try wanting(a, &results, &.{listed}, me);
    try testing.expect(wantingCommit(&w, c1));
    try testing.expect(!wantingCommit(&w, c2));
    try testing.expect(!wantingCommit(&w, c1[0..39]));
    // queued, running and error say nothing
    w = try wanting(a, &.{.{ .runner = other, .run = run(c1, .@"error") }}, &.{}, me);
    try testing.expectEqual(@as(u32, 0), w.count());
}

test "the day's minutes: open jobs start while vCPU-minutes are left" {
    const now: u64 = 1_800_000_000;
    const spent = [_]Spent{
        .{ .ended = now - day - 10, .vcpu_s = 100_000 }, // yesterday's: gone
        .{ .ended = now - 60, .vcpu_s = 2 * 600 }, // 20 vCPU-minutes
    };
    try testing.expectEqual(@as(u64, 1200), usedToday(&spent, now));
    try testing.expect(mayStartJob(&spent, now, 21, 0, 2));
    try testing.expect(!mayStartJob(&spent, now, 20, 0, 2));
    // HV-143: each job reserves its timeout × vCPUs: 20 used, a 10-minute 2-vCPU job needs 40
    try testing.expect(mayStartJob(&spent, now, 40, 10, 2));
    try testing.expect(!mayStartJob(&spent, now, 39, 10, 2));
    // a job bigger than the whole limit: only on a day nothing ran
    try testing.expect(!mayStartJob(&spent, now, 600, 360, 2));
    try testing.expect(mayStartJob(&.{}, now, 600, 360, 2));
    try testing.expect(!mayStartJob(&spent, now, 20, 1, 1));
    try testing.expectEqual(@as(u64, 120), vcpuSeconds(100, 160, 2));
    try testing.expectEqual(@as(u64, 0), vcpuSeconds(160, 100, 2));
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    try testing.expectEqual(@as(usize, 1), (try prune(arena.allocator(), &spent, now)).len);
}

test "what the runner keeps comes back as it was" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var k: Kept = .{ .spent = &.{.{ .ended = 5, .vcpu_s = 6 }} };
    k = try k.with(a, .{ .hive = "aa", .seq = 1, .platforms = &.{"linux-arm64"} });
    k = try k.with(a, .{ .hive = "bb", .seq = 2, .platforms = &.{"linux-arm64"} });
    k = try k.with(a, .{ .hive = "aa", .seq = 3 }); // left
    const back = try parseKept(a, try keptText(a, k));
    try testing.expectEqual(@as(usize, 2), back.boards.len);
    try testing.expectEqual(@as(u64, 3), back.board("aa").?.seq);
    try testing.expectEqual(@as(usize, 0), back.board("aa").?.platforms.len);
    try testing.expectEqual(@as(u64, 6), back.spent[0].vcpu_s);
    try testing.expect(back.board("cc") == null);
    try testing.expectError(error.BadKept, parseKept(a, "nope"));
}

test "a repository's open: platforms this runner serves" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const ps = try openPlatforms(arena.allocator(), &.{ "windows-x86_64", "linux-x86_64", "linux-arm64" }, &.{ "linux-arm64", "linux-x86_64" });
    try testing.expectEqual(@as(usize, 2), ps.len);
    try testing.expectEqualStrings("linux-arm64", ps[0]);
}
