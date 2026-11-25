//! The ci contract (HV-123; HV-118 phase 1, step 3): one runner's results for
//! one repository. Parameters: the hive's params ‖ the runner's key. The
//! records, their checks and the merge are src/shared/runs.zig's (shared with
//! `hive-runner`, HV-124; web/ci.js is the page's twin), and DESIGN.md, "CI's
//! results: the `ci` contract", says why it is shaped so.
//!
//! The contract checks signatures and shapes only: whether a runner's results
//! count is the reader's question (the default branch's `.hive/ci`, HV-122),
//! as the meadow leaves moderation to its readers. A log is not here: it is a
//! `chunk` contract (src/contracts/chunk.zig), named by its id on the line.
//!
//! **Cost guards** (as the shards', HV-77): a state over `max_state` bytes or
//! `max_runs` lines is refused before any signature is checked; an update part
//! the same; one call's parts carry at most `max_call` bytes in all (HV-139, as
//! ci-board's: else many parts of known lines would be parsed for nothing);
//! and one call checks at most `max_new` signatures it hasn't seen, so several
//! parts can't multiply the work. A full state is 1024 signature checks, about
//! honey's 1000 (DESIGN.md, "Contract cost").

const std = @import("std");
const freenet = @import("freenet");
const runs = @import("runs");

const Record = runs.Record;

comptime {
    freenet.exportContract(@This());
}

/// The most signatures one update checks: a full state's, twice (a state and a delta).
pub const max_new = 2 * runs.max_runs;
/// The most bytes one update's parts carry in all: two full states (HV-139).
pub const max_call = 2 * runs.max_state;

fn checkParams(c: *freenet.Contract) error{ContractFailed}!void {
    _ = runs.checkParams(c.parameters) catch return c.fail("parameters must be a hive's (owner key and name) and a runner's key");
}

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    try checkParams(c);
    const recs = runs.parseState(c.allocator, state) catch |err| switch (err) {
        error.InvalidState => return .invalid,
        else => |e| return e,
    };
    for (recs) |r| if (!try runs.verify(c.allocator, c.parameters, r)) return .invalid;
    const canonical = try runs.serialize(c.allocator, try runs.normalize(c.allocator, recs));
    return if (std.mem.eql(u8, canonical, if (state.len == 0) runs.empty_state else state)) .valid else .invalid;
}

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    try checkParams(c);
    const gpa = c.allocator;
    var all: std.ArrayList(Record) = .empty;
    try all.appendSlice(gpa, runs.parseState(gpa, state) catch return error.InvalidState);
    var known: std.StringHashMapUnmanaged(void) = .empty;
    for (all.items) |r| try known.put(gpa, r.line, {});
    var checked: usize = 0;
    var bytes: usize = 0;

    while (try updates.next()) |u| {
        bytes += switch (u) {
            .state => |x| x.len,
            .delta => |d| d.len,
            .state_and_delta => |x| x.state.len + x.delta.len,
            else => 0,
        };
        if (bytes > max_call) return c.fail("an update's parts are at most two full states");
        const incoming = switch (u) {
            .state => |s| runs.parseState(gpa, s) catch return error.InvalidUpdate,
            .delta => |d| if (d.len > runs.max_state) return c.fail("an update is at most a full state") else runs.parseLines(gpa, d) catch return error.InvalidDelta,
            .state_and_delta => |x| if (x.delta.len > runs.max_state) return c.fail("an update is at most a full state") else try std.mem.concat(gpa, Record, &.{
                runs.parseState(gpa, x.state) catch return error.InvalidUpdate,
                runs.parseLines(gpa, x.delta) catch return error.InvalidDelta,
            }),
            else => return c.fail("ci has no related contracts"),
        };
        for (incoming) |r| {
            if (known.contains(r.line)) continue;
            checked += 1;
            if (checked > max_new) return c.fail("too many new results in one update");
            if (!try runs.verify(gpa, c.parameters, r)) return c.fail("bad signature");
            try known.put(gpa, r.line, {});
            try all.append(gpa, r);
        }
    }
    return .{ .new_state = try runs.serialize(gpa, try runs.normalize(gpa, all.items)) };
}

/// Sorted 8-byte prefixes of BLAKE3(line), one per record (as honey's).
pub fn summarizeState(c: *freenet.Contract, state: []const u8) ![]const u8 {
    const recs = try runs.parseState(c.allocator, state);
    const out = try c.allocator.alloc([8]u8, recs.len);
    for (recs, out) |r, *h| h.* = lineHash(r.line);
    std.mem.sort([8]u8, out, {}, lessHash);
    return std.mem.sliceAsBytes(out);
}

/// The records whose hash isn't in `summary`, as lines (a delta).
pub fn getStateDelta(c: *freenet.Contract, state: []const u8, summary: []const u8) ![]const u8 {
    if (summary.len % 8 != 0) return c.fail("a summary is a list of 8-byte hashes");
    const theirs = std.mem.bytesAsSlice([8]u8, summary);
    const recs = try runs.parseState(c.allocator, state);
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
const empty = runs.empty_state;

const Fixture = struct {
    a: std.mem.Allocator,
    runner: Ed25519.KeyPair,
    p: []const u8,

    fn init(a: std.mem.Allocator) !Fixture {
        const runner = records.testKeyPair(7);
        const hive = try records.hiveParams(a, records.testKeyPair(1).public_key.toBytes(), "hive");
        return .{ .a = a, .runner = runner, .p = try runs.params(a, hive, runner.public_key.toBytes()) };
    }

    /// a signed line with '\n', for `commit` (a hex digit repeated), job, status and seq
    fn line(f: Fixture, commit: u8, job: []const u8, status: runs.Status, seq: u64) ![]const u8 {
        return f.lineAs(f.runner, commit, job, status, seq);
    }

    fn lineAs(f: Fixture, kp: Ed25519.KeyPair, commit: u8, job: []const u8, status: runs.Status, seq: u64) ![]const u8 {
        const started: u64 = if (status == .queued) 0 else 1000;
        const ended: u64 = if (status.done()) 1060 else 0;
        const hex = try f.a.alloc(u8, 40);
        @memset(hex, commit);
        return std.fmt.allocPrint(f.a, "{s}\n", .{try runs.sign(f.a, kp, f.p, .{ .commit = hex, .job = job, .platform = "linux-x86_64", .seq = seq, .status = status, .started = started, .ended = ended })});
    }

    fn apply(f: Fixture, state: []const u8, delta: []const u8) ![]const u8 {
        return switch (try t.update(Self, f.p, state, &.{.{ .delta = delta }})) {
            .ok => |ok| ok.new_state,
            .err => error.TestUnexpectedResult,
        };
    }

    fn lines(f: Fixture, state: []const u8) ![]Record {
        return runs.parseState(f.a, state);
    }
};

test "a run goes queued, running, passed: the last stays" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const f: Fixture = try .init(arena.allocator());
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, empty, .{})).ok);
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, "", .{})).ok);
    var s = try f.apply(empty, try f.line('a', "test", .queued, 1));
    s = try f.apply(s, try f.line('a', "test", .running, 2));
    s = try f.apply(s, try f.line('a', "lint", .queued, 3));
    s = try f.apply(s, try f.line('a', "test", .passed, 4));
    const recs = try f.lines(s);
    try testing.expectEqual(@as(usize, 2), recs.len);
    try testing.expectEqualStrings("lint", recs[0].run.job); // sorted by line
    try testing.expectEqual(runs.Status.passed, recs[1].run.status);
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, s, .{})).ok);
    // an older line arriving late changes nothing
    try testing.expectEqualStrings(s, try f.apply(s, try f.line('a', "test", .running, 2)));
}

test "bad signatures are refused: another key's line, another runner's or repository's params" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    const stranger = records.testKeyPair(9);
    const forged = try f.lineAs(stranger, 'b', "test", .passed, 1);
    try testing.expectEqualStrings("bad signature", (try t.update(Self, f.p, empty, &.{.{ .delta = forged }})).err.invalid_update_with_info);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, f.p, try std.mem.concat(a, u8, &.{ empty, forged }), .{})).ok);
    // the runner's own line, replayed under another repository
    const other: Fixture = .{ .a = a, .runner = f.runner, .p = try runs.params(a, try records.hiveParams(a, records.testKeyPair(1).public_key.toBytes(), "other"), f.runner.public_key.toBytes()) };
    const replayed = try other.line('b', "test", .passed, 1);
    try testing.expectEqualStrings("bad signature", (try t.update(Self, f.p, empty, &.{.{ .delta = replayed }})).err.invalid_update_with_info);
    // params that aren't a hive's and a key
    try testing.expect((try t.validate(Self, f.p[0 .. f.p.len - 32], empty, .{})) == .err);
    try testing.expect((try t.validate(Self, "short", empty, .{})) == .err);
}

test "any order, in any batches, gives the same state" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    var items: std.ArrayList([]const u8) = .empty;
    const statuses = [_]runs.Status{ .queued, .running, .passed, .failed, .@"error", .cancelled };
    var seq: u64 = 1;
    for ("0123456789") |commit| for ([_][]const u8{ "test", "lint" }) |job| for (statuses[0..3]) |st| {
        try items.append(a, try f.line(commit, job, st, seq));
        seq += 1;
    };
    for (statuses[3..], 0..) |st, i| try items.append(a, try f.line('c', "build", st, 50 + i)); // same run, three endings
    try items.append(a, try f.line('d', "tie", .failed, 7)); // two lines of a run at one seq: the smaller line wins
    try items.append(a, try f.line('d', "tie", .passed, 7));
    var prng: std.Random.DefaultPrng = .init(0x123);
    var first: ?[]const u8 = null;
    for (0..30) |round| {
        prng.random().shuffle([]const u8, items.items);
        var s: []const u8 = empty;
        if (round % 2 == 0) {
            for (items.items) |d| s = try f.apply(s, d);
        } else {
            s = try f.apply(s, try std.mem.concat(a, u8, items.items[0 .. items.items.len / 2]));
            s = try f.apply(s, try std.mem.concat(a, u8, items.items));
        }
        if (first) |want| try testing.expectEqualStrings(want, s) else first = s;
    }
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, first.?, .{})).ok);
    const recs = try f.lines(first.?);
    try testing.expectEqual(@as(usize, 10 * 2 + 1 + 1), recs.len);
    for (recs) |r| {
        if (std.mem.eql(u8, r.run.job, "build")) try testing.expectEqual(runs.Status.cancelled, r.run.status);
        if (std.mem.eql(u8, r.run.job, "tie")) try testing.expectEqual(runs.Status.failed, r.run.status); // "failed" < "passed"
        if (std.mem.eql(u8, r.run.job, "test") or std.mem.eql(u8, r.run.job, "lint")) try testing.expectEqual(runs.Status.passed, r.run.status);
    }
}

test "one update's parts carry at most two full states' bytes (HV-139)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    // one known line repeated: no signature to check, only bytes to parse
    const one = try f.line('a', "test", .passed, 1);
    const s = try f.apply(empty, one);
    var big: std.ArrayList(u8) = .empty;
    for (0..runs.max_runs) |_| try big.appendSlice(a, one); // a part's most lines
    const part: freenet.Update = .{ .delta = big.items };
    const fit = max_call / big.items.len; // parts that fit the call's bytes
    try testing.expect(fit >= 2);
    var parts: std.ArrayList(freenet.Update) = .empty;
    for (0..fit) |_| try parts.append(a, part);
    try testing.expect((try t.update(Self, f.p, s, parts.items)) == .ok);
    try parts.append(a, part);
    try testing.expectEqualStrings("an update's parts are at most two full states", (try t.update(Self, f.p, s, parts.items)).err.invalid_update_with_info);
}

test "past max_runs the newest runs stay, in any order of arrival" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    const n = runs.max_runs + 40;
    var recs: std.ArrayList(Record) = .empty;
    for (0..n) |i| {
        const job = try std.fmt.allocPrint(a, "j{d}", .{i});
        const l = try f.line('e', job, .passed, i + 1);
        try recs.append(a, try runs.parseLine(a, std.mem.trimEnd(u8, l, "\n")));
    }
    const want = try runs.serialize(a, try runs.normalize(a, recs.items));
    const kept = try f.lines(want);
    try testing.expectEqual(@as(usize, runs.max_runs), kept.len);
    for (kept) |r| try testing.expect(r.run.seq > 40); // the 40 oldest went
    // two halves merged either way, the same
    const half = n / 2;
    const s1 = try runs.serialize(a, try runs.normalize(a, recs.items[half..]));
    const s2 = try runs.serialize(a, try runs.normalize(a, recs.items[0..half]));
    try testing.expectEqualStrings(want, try f.apply(s1, s2[empty.len..]));
    try testing.expectEqualStrings(want, try f.apply(s2, s1[empty.len..]));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, want, .{})).ok);
    // a dropped run's old line again changes nothing; a newer line of it comes back in
    try testing.expectEqualStrings(want, try f.apply(want, try f.line('e', "j0", .passed, 1)));
    const back = try f.apply(want, try f.line('e', "j0", .failed, n + 1));
    try testing.expect(std.mem.indexOf(u8, back, " j0 ") != null);
    try testing.expectEqual(@as(usize, runs.max_runs), (try f.lines(back)).len);
    // a state over the cap isn't one, and is refused before its signatures are checked
    const over = try runs.serialize(a, recs.items[0 .. runs.max_runs + 1]);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, f.p, over, .{})).ok);
    // an update past a state's lines is refused unread
    try testing.expect((try t.update(Self, f.p, empty, &.{.{ .delta = over[empty.len..] }})) == .err);
}

test "one update checks at most max_new new signatures" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    var parts: [3]std.ArrayList(u8) = @splat(.empty);
    for (0..3) |k| for (0..runs.max_runs) |i| {
        const job = try std.fmt.allocPrint(a, "k{d}-{d}", .{ k, i });
        try parts[k].appendSlice(a, try f.line('f', job, .queued, k * runs.max_runs + i + 1));
    };
    const r = try t.update(Self, f.p, empty, &.{ .{ .delta = parts[0].items }, .{ .delta = parts[1].items }, .{ .delta = parts[2].items } });
    try testing.expectEqualStrings("too many new results in one update", r.err.invalid_update_with_info);
    // two parts are fine
    try testing.expect((try t.update(Self, f.p, empty, &.{ .{ .delta = parts[0].items }, .{ .delta = parts[1].items } })) == .ok);
}

test "only canonical states: sorted, one line a run, winners only" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    const q = try f.line('a', "test", .queued, 1);
    const p = try f.line('a', "test", .passed, 2);
    const l = try f.line('a', "lint", .passed, 3);
    const good = try f.apply(empty, try std.mem.concat(a, u8, &.{ q, p, l }));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, good, .{})).ok);
    for ([_][]const u8{
        try std.mem.concat(a, u8, &.{ empty, q, p }), // two lines of one run
        try std.mem.concat(a, u8, &.{ empty, p, l }), // unsorted
        try std.mem.concat(a, u8, &.{ empty, l[0 .. l.len - 1] }), // no final newline
        "hive-ci-v2\n",
        "hello",
    }) |bad| try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, f.p, bad, .{})).ok);
}

test "peers catch up with summaries and deltas" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    const ahead = try f.apply(empty, try std.mem.concat(a, u8, &.{ try f.line('a', "test", .passed, 2), try f.line('b', "test", .running, 3) }));
    var behind = try f.apply(empty, try f.line('a', "test", .running, 1));
    const delta = (try t.delta(Self, f.p, ahead, (try t.summarize(Self, f.p, behind)).ok)).ok;
    behind = try f.apply(behind, delta);
    try testing.expectEqualStrings(ahead, behind);
    try testing.expectEqual(@as(usize, 0), (try t.delta(Self, f.p, ahead, (try t.summarize(Self, f.p, behind)).ok)).ok.len);
}

test {
    _ = runs;
}
