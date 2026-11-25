//! The ci-board contract (HV-130 step 2; HV-118 phase 2): a repository's open
//! runners. Parameters: the hive's params. The records, their work, checks and
//! the cap are src/shared/ciboard.zig's (shared with `hive-runner`, which signs
//! them; web/ciboard.js is the page's twin), and HV-130's task file, "Finding a
//! repository's open runners", says why it is shaped so.
//!
//! The contract checks shapes, work and signatures only: whether a runner's
//! results count is the reader's question (HV-130's confirmations and score).
//!
//! **Cost guards** (as the shards', HV-77): a state over `max_state` bytes or
//! `max_runners` lines is refused before any signature is checked; an update
//! part the same; and one call's parts together carry at most two parts' bytes
//! and `max_new` records not known yet, so several parts can't multiply the
//! work. A full state is 64 signature checks and 64 BLAKE3 hashes.

const std = @import("std");
const freenet = @import("freenet");
const board = @import("ciboard");

const Record = board.Record;

comptime {
    freenet.exportContract(@This());
}

/// The most new records one update brings in: a full state's, twice (a state and a delta).
pub const max_new = 2 * board.max_runners;

fn checkParams(c: *freenet.Contract) error{ContractFailed}!void {
    _ = board.checkParams(c.parameters) catch return c.fail("parameters must be a hive's (owner key and name)");
}

fn verifyOrFail(c: *freenet.Contract, r: Record) !void {
    board.verify(c.allocator, c.parameters, r) catch |err| return switch (err) {
        error.NotEnoughWork => c.fail("a record without enough proof of work"),
        error.BadSignature => c.fail("bad signature"),
        error.OutOfMemory => error.OutOfMemory,
    };
}

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    try checkParams(c);
    const recs = board.parseState(c.allocator, c.parameters, state) catch |err| switch (err) {
        error.InvalidState => return .invalid,
        else => |e| return e,
    };
    for (recs) |r| board.verify(c.allocator, c.parameters, r) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .invalid,
    };
    const canonical = try board.serialize(c.allocator, try board.normalize(c.allocator, recs));
    return if (std.mem.eql(u8, canonical, if (state.len == 0) board.empty_state else state)) .valid else .invalid;
}

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    try checkParams(c);
    const gpa = c.allocator;
    const p = c.parameters;
    var all: std.ArrayList(Record) = .empty;
    try all.appendSlice(gpa, board.parseState(gpa, p, state) catch return error.InvalidState);
    var known: std.StringHashMapUnmanaged(void) = .empty;
    for (all.items) |r| try known.put(gpa, r.line, {});
    var bytes: usize = 0;
    var new: usize = 0;

    while (try updates.next()) |u| {
        const is_delta = u == .delta;
        bytes += switch (u) {
            .state => |s| s.len,
            .delta => |d| d.len,
            .state_and_delta => |x| x.state.len + x.delta.len,
            else => 0,
        };
        if (bytes > 2 * board.max_state) return if (is_delta) error.InvalidDelta else error.InvalidUpdate;
        // each part at most a full state's bytes and lines (parseLines), before any signature
        const incoming = switch (u) {
            .state => |s| board.parseState(gpa, p, s) catch return error.InvalidUpdate,
            .delta => |d| if (d.len > board.max_state) return error.InvalidDelta else board.parseLines(gpa, p, d) catch return error.InvalidDelta,
            .state_and_delta => |x| if (x.delta.len > board.max_state) return error.InvalidDelta else try std.mem.concat(gpa, Record, &.{
                board.parseState(gpa, p, x.state) catch return error.InvalidUpdate,
                board.parseLines(gpa, p, x.delta) catch return error.InvalidDelta,
            }),
            else => return c.fail("a ci-board has no related contracts"),
        };
        for (incoming) |r| {
            if (known.contains(r.line)) continue;
            new += 1;
            if (new > max_new) return c.fail("too many new records in one update");
            try verifyOrFail(c, r);
            try known.put(gpa, r.line, {});
            try all.append(gpa, r);
        }
    }
    return .{ .new_state = try board.serialize(gpa, try board.normalize(gpa, all.items)) };
}

/// Sorted 8-byte prefixes of BLAKE3(line), one per record (as ci.zig's).
pub fn summarizeState(c: *freenet.Contract, state: []const u8) ![]const u8 {
    const recs = try board.parseState(c.allocator, c.parameters, state);
    const out = try c.allocator.alloc([8]u8, recs.len);
    for (recs, out) |r, *h| h.* = lineHash(r.line);
    std.mem.sort([8]u8, out, {}, lessHash);
    return std.mem.sliceAsBytes(out);
}

/// The records whose hash isn't in `summary`, as lines (a delta).
pub fn getStateDelta(c: *freenet.Contract, state: []const u8, summary: []const u8) ![]const u8 {
    if (summary.len % 8 != 0) return c.fail("a summary is a list of 8-byte hashes");
    const theirs = std.mem.bytesAsSlice([8]u8, summary);
    const recs = try board.parseState(c.allocator, c.parameters, state);
    var out: std.Io.Writer.Allocating = .init(c.allocator);
    for (recs) |r| {
        if (std.sort.binarySearch([8]u8, theirs, lineHash(r.line), orderHash) == null) try out.writer.print("{s}\n", .{r.line});
    }
    return out.written();
}

fn lineHash(line: []const u8) [8]u8 {
    return freenet.types.blake3(&.{line})[0..8].*;
}

fn orderHash(key: [8]u8, item: [8]u8) std.math.Order {
    return std.mem.order(u8, &key, &item);
}

fn lessHash(_: void, a: [8]u8, b: [8]u8) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}

// ---- tests ------------------------------------------------------------------------------

const t = freenet.testing;
const testing = std.testing;
const records = @import("records");
const Ed25519 = std.crypto.sign.Ed25519;
const Self = @This();
const empty = board.empty_state;

const Fixture = struct {
    a: std.mem.Allocator,
    p: []const u8,

    fn init(a: std.mem.Allocator) !Fixture {
        return .{ .a = a, .p = try records.hiveParams(a, records.testKeyPair(1).public_key.toBytes(), "hive") };
    }

    fn kp(i: usize) Ed25519.KeyPair {
        var seed: [32]u8 = @splat(0x5c);
        std.mem.writeInt(u64, seed[0..8], i, .little);
        return Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
    }

    /// A signed line with '\n', stamped with the board's work.
    fn line(f: Fixture, key: Ed25519.KeyPair, kind: board.Kind, seq: u64) ![]const u8 {
        return f.lineOn(f.p, key, kind, seq, &.{"linux-x86_64"});
    }

    fn lineOn(f: Fixture, p: []const u8, key: Ed25519.KeyPair, kind: board.Kind, seq: u64, platforms: []const []const u8) ![]const u8 {
        const body = try stampFast(p, .{ .kind = kind, .key = key.public_key.toBytes(), .seq = seq, .platforms = if (kind == .runner) platforms else &.{} });
        return std.fmt.allocPrint(f.a, "{s}\n", .{try board.sign(f.a, key, p, body)});
    }

    fn apply(f: Fixture, state: []const u8, delta: []const u8) ![]const u8 {
        return switch (try t.update(Self, f.p, state, &.{.{ .delta = delta }})) {
            .ok => |ok| ok.new_state,
            .err => error.TestUnexpectedResult,
        };
    }

    fn lines(f: Fixture, state: []const u8) ![]Record {
        return board.parseState(f.a, f.p, state);
    }
};

/// `board.stamp` on up to 8 threads (tests run in Debug, where BLAKE3 is
/// slow): rounds of consecutive chunks, the lowest nonce found, so the same as
/// `stamp`'s (as meadow_shard.zig's).
fn stampFast(p: []const u8, b: board.Body) !board.Body {
    const threads = 8;
    const chunk: u64 = 1 << 15;
    var base: u64 = 0;
    while (true) : (base += threads * chunk) {
        var found: [threads]?u64 = @splat(null);
        var pool: [threads]std.Thread = undefined;
        for (&pool, &found, 0..) |*th, *fd, k| th.* = try std.Thread.spawn(.{}, searchNonce, .{ p, b, base + k * chunk, chunk, fd });
        for (pool) |th| th.join();
        for (found) |fd| if (fd) |n| {
            var s = b;
            s.nonce = n;
            return s;
        };
    }
}

fn searchNonce(p: []const u8, b: board.Body, from: u64, n: u64, out: *?u64) void {
    var buf: [board.max_line]u8 = undefined;
    var s = b;
    s.nonce = from;
    while (s.nonce < from + n) : (s.nonce += 1) {
        var w: std.Io.Writer = .fixed(&buf);
        switch (s.kind) {
            .leave => w.print("leave {x} {d} {d}", .{ &s.key, s.seq, s.nonce }) catch unreachable,
            .runner => {
                w.print("runner {x} {d} ", .{ &s.key, s.seq }) catch unreachable;
                for (s.platforms, 0..) |pl, i| w.print("{s}{s}", .{ if (i > 0) "," else "", pl }) catch unreachable;
                w.print(" {d}", .{s.nonce}) catch unreachable;
            },
        }
        if (board.work(board.workId(p, w.buffered())) >= board.difficulty) {
            out.* = s.nonce;
            return;
        }
    }
}

test "a runner registers, registers again, leaves: per key the last stays" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const f: Fixture = try .init(arena.allocator());
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, empty, .{})).ok);
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, "", .{})).ok);
    const r1 = Fixture.kp(1);
    const r2 = Fixture.kp(2);
    var s = try f.apply(empty, try f.line(r1, .runner, 1));
    s = try f.apply(s, try f.line(r2, .runner, 1));
    s = try f.apply(s, try f.line(r1, .runner, 2));
    var recs = try f.lines(s);
    try testing.expectEqual(@as(usize, 2), recs.len);
    for (recs) |r| if (std.mem.eql(u8, &r.body.key, &r1.public_key.toBytes())) try testing.expectEqual(@as(u64, 2), r.body.seq);
    // an older line arriving late changes nothing
    try testing.expectEqualStrings(s, try f.apply(s, try f.line(r1, .runner, 1)));
    // a leave at the same seq takes out
    s = try f.apply(s, try f.line(r2, .leave, 1));
    recs = try f.lines(s);
    for (recs) |r| if (std.mem.eql(u8, &r.body.key, &r2.public_key.toBytes())) try testing.expectEqual(board.Kind.leave, r.body.kind);
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, s, .{})).ok);
}

test "refused: no work, another key's signature, another board's line, bad params" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    const r1 = Fixture.kp(1);
    // too little work: the first nonce that has 0 bits
    const lazy = try std.fmt.allocPrint(a, "{s}\n", .{try board.sign(a, r1, f.p, .{ .kind = .runner, .key = r1.public_key.toBytes(), .seq = 1, .platforms = &.{"linux-x86_64"}, .nonce = 0 })});
    const lazy_rec = try board.parseLine(a, f.p, lazy[0 .. lazy.len - 1]);
    if (board.work(lazy_rec.rank) < board.difficulty) {
        try testing.expectEqualStrings("a record without enough proof of work", (try t.update(Self, f.p, empty, &.{.{ .delta = lazy }})).err.invalid_update_with_info);
        try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, f.p, try std.mem.concat(a, u8, &.{ empty, lazy }), .{})).ok);
    }
    // a line naming r1 signed by r2, with the work
    const forged_body = try stampFast(f.p, .{ .kind = .runner, .key = r1.public_key.toBytes(), .seq = 1, .platforms = &.{"linux-x86_64"} });
    const unsigned_part = try board.formatBody(a, forged_body);
    const sig = try Fixture.kp(2).sign(try board.signedMessage(a, f.p, unsigned_part), null);
    const forged = try std.fmt.allocPrint(a, "{s} {x}\n", .{ unsigned_part, &sig.toBytes() });
    try testing.expectEqualStrings("bad signature", (try t.update(Self, f.p, empty, &.{.{ .delta = forged }})).err.invalid_update_with_info);
    // r1's own line for another repository's board
    const other = try records.hiveParams(a, records.testKeyPair(1).public_key.toBytes(), "other");
    const replayed = try f.lineOn(other, r1, .runner, 1, &.{"linux-x86_64"});
    const r = try t.update(Self, f.p, empty, &.{.{ .delta = replayed }});
    try testing.expect(r == .err); // no work here (almost surely), or the signature fails
    // params that aren't a hive's
    try testing.expect((try t.validate(Self, "short", empty, .{})) == .err);
}

test "past 64 lines the lowest work hashes stay, in any order; a leave ranks as a runner does (HV-139)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    const n = board.max_runners + 8;
    var items: std.ArrayList([]const u8) = .empty;
    for (0..n) |i| try items.append(a, try f.line(Fixture.kp(100 + i), .runner, 1));
    var recs: std.ArrayList(Record) = .empty;
    for (items.items) |l| try recs.append(a, try board.parseLine(a, f.p, std.mem.trimEnd(u8, l, "\n")));
    const want = try board.serialize(a, try board.normalize(a, recs.items));
    const kept = try f.lines(want);
    try testing.expectEqual(@as(usize, board.max_runners), kept.len);
    // the 8 dropped are the 8 highest work hashes
    std.mem.sort(Record, recs.items, {}, struct {
        fn less(_: void, x: Record, y: Record) bool {
            return board.ranksBefore(x, y);
        }
    }.less);
    for (recs.items[board.max_runners..]) |dropped| try testing.expect(std.mem.indexOf(u8, want, dropped.line) == null);
    // any order, in two halves either way: the same
    var prng: std.Random.DefaultPrng = .init(0x77);
    for (0..4) |round| {
        prng.random().shuffle([]const u8, items.items);
        var s: []const u8 = empty;
        if (round % 2 == 0) {
            for (items.items) |d| s = try f.apply(s, d);
        } else {
            s = try f.apply(s, try std.mem.concat(a, u8, items.items[0 .. items.items.len / 2]));
            s = try f.apply(s, try std.mem.concat(a, u8, items.items[items.items.len / 2 ..]));
        }
        try testing.expectEqualStrings(want, s);
    }
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, want, .{})).ok);
    // a leave ranks with the runners (HV-139): a worse work hash than the
    // board's worst stays off; a better one takes the worst runner's place
    const worst = recs.items[board.max_runners - 1];
    var better: ?[]const u8 = null;
    var worse: ?[]const u8 = null;
    var k: usize = 999;
    while (better == null or worse == null) : (k += 1) {
        const l = try f.line(Fixture.kp(k), .leave, 1);
        const r = try board.parseLine(a, f.p, std.mem.trimEnd(u8, l, "\n"));
        if (board.ranksBefore(r, worst)) better = better orelse l else worse = worse orelse l;
    }
    try testing.expectEqualStrings(want, try f.apply(want, worse.?));
    const with_leave = try f.apply(want, better.?);
    try testing.expect(std.mem.indexOf(u8, with_leave, std.mem.trimEnd(u8, better.?, "\n")) != null);
    try testing.expect(std.mem.indexOf(u8, with_leave, worst.line) == null);
    try testing.expectEqual(@as(usize, board.max_runners), (try f.lines(with_leave)).len);
    // a state over the cap isn't one, and is refused before its signatures are checked
    const over = try std.mem.concat(a, u8, &.{ empty, try std.mem.concat(a, u8, items.items[0 .. board.max_runners + 1]) });
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, f.p, over, .{})).ok);
    try testing.expect((try t.update(Self, f.p, empty, &.{.{ .delta = over[empty.len..] }})) == .err);
}

test "one update brings in at most max_new new records" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    var parts: [3]std.ArrayList(u8) = @splat(.empty);
    for (0..3) |k| for (0..board.max_runners) |i| try parts[k].appendSlice(a, try f.line(Fixture.kp(1000 + k * board.max_runners + i), .runner, 1));
    const r = try t.update(Self, f.p, empty, &.{ .{ .delta = parts[0].items }, .{ .delta = parts[1].items }, .{ .delta = parts[2].items } });
    try testing.expect(r == .err);
    // two parts are fine
    try testing.expect((try t.update(Self, f.p, empty, &.{ .{ .delta = parts[0].items }, .{ .delta = parts[1].items } })) == .ok);
}

test "only canonical states: sorted, one line a key, winners only" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    const r1 = Fixture.kp(1);
    const r2 = Fixture.kp(2);
    const x1 = try f.line(r1, .runner, 1);
    const x2 = try f.line(r1, .runner, 2);
    const y = try f.line(r2, .runner, 1);
    const good = try f.apply(empty, try std.mem.concat(a, u8, &.{ x1, x2, y }));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, good, .{})).ok);
    const sorted_pair: [2][]const u8 = if (std.mem.order(u8, x2, y) == .lt) .{ x2, y } else .{ y, x2 };
    for ([_][]const u8{
        try std.mem.concat(a, u8, &.{ empty, x1, x2 }), // two lines of one key
        try std.mem.concat(a, u8, &.{ empty, sorted_pair[1], sorted_pair[0] }), // unsorted
        try std.mem.concat(a, u8, &.{ empty, y[0 .. y.len - 1] }), // no final newline
        "hive-ci-board-v2\n",
        "hello",
    }) |bad| try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, f.p, bad, .{})).ok);
}

test "peers catch up with summaries and deltas" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    const ahead = try f.apply(empty, try std.mem.concat(a, u8, &.{ try f.line(Fixture.kp(1), .runner, 2), try f.line(Fixture.kp(2), .runner, 1) }));
    var behind = try f.apply(empty, try f.line(Fixture.kp(1), .runner, 1));
    const delta = (try t.delta(Self, f.p, ahead, (try t.summarize(Self, f.p, behind)).ok)).ok;
    behind = try f.apply(behind, delta);
    try testing.expectEqualStrings(ahead, behind);
    try testing.expectEqual(@as(usize, 0), (try t.delta(Self, f.p, ahead, (try t.summarize(Self, f.p, behind)).ok)).ok.len);
}

test {
    _ = board;
}
