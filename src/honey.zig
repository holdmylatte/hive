//! The honey contract: who gave a hive honey, Hive's star (HV-15).
//!
//! Parameters: the hive's params (owner public key ‖ hive name, records.zig),
//! so each hive has one honey instance, found from its address alone.
//!
//! State: "hive-honey-v1\n" followed by at most `max_voters` record lines,
//! each ending in '\n', sorted by key (one line per key):
//!
//!     vote <key> <seq> <sig>
//!     unvote <key> <seq> <sig>
//!
//! key   the voter's public key (64 hex); the record must be signed by it
//! seq   decimal, from 1: the voter's own counter. Per key the highest seq
//!       wins; at the same seq an unvote wins over a vote (then the smaller
//!       line), so taking honey back can't be undone by the vote arriving
//!       later, in any order, and giving it again is a vote with a higher seq.
//!       An unvote stays as a tombstone for the same reason.
//!
//! The signature covers "hive-v1 honey <params hex>\n" followed by the line
//! up to the space before the signature: what the keeper signs for contract
//! type "honey" (keeper.zig, silently: honey is a hint, not a setting), so a
//! vote can't be replayed for another hive.
//!
//! The count is the number of `vote` lines. Anyone can make keys, so it's a
//! hint, never a rank (DESIGN.md). The cap keeps the `max_voters` lowest
//! keys, tombstones included, as Pixie's reaction counter does: the lowest
//! keys of a union are the lowest of the parts' lowest, so the merge stays a
//! pure function of every record seen, in any order. A hard cap that refuses
//! newcomers once full would depend on arrival order instead. Pages show
//! "N+" once the state is full. A full state is about 210 KB and 1000
//! signature checks, within what the hive and buzz contracts already do
//! (HV-06, HV-29); an update checks only the lines it hasn't seen.

const std = @import("std");
const freenet = @import("freenet");
const records = @import("records.zig");
const ed25519 = @import("ed25519/verify.zig");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Key = records.Key;
const sig_hex_len = records.sig_hex_len;

comptime {
    freenet.exportContract(@This());
}

pub const header = "hive-honey-v1";
pub const contract_type = "honey";
/// Most keys kept (tombstones included); the page's `HONEY_MAX` must match.
pub const max_voters = 1000;

const empty_state = header ++ "\n";

pub const Vote = struct {
    key: Key,
    seq: u64,
    /// false: an unvote (honey taken back).
    on: bool,
};

pub const Record = struct {
    vote: Vote,
    sig: records.Sig,
    line: []const u8,

    pub fn unsigned(r: Record) []const u8 {
        return r.line[0 .. r.line.len - 1 - sig_hex_len];
    }
};

pub fn formatBody(gpa: Allocator, v: Vote) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s} {x} {d}", .{ if (v.on) "vote" else "unvote", &v.key, v.seq });
}

pub fn signedMessage(gpa: Allocator, params: []const u8, unsigned_part: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s} {s} {x}\n{s}", .{ records.domain, contract_type, params, unsigned_part });
}

pub fn sign(gpa: Allocator, key_pair: Ed25519.KeyPair, params: []const u8, v: Vote) ![]u8 {
    const unsigned_part = try formatBody(gpa, v);
    const sig = try key_pair.sign(try signedMessage(gpa, params, unsigned_part), null);
    return std.fmt.allocPrint(gpa, "{s} {x}", .{ unsigned_part, &sig.toBytes() });
}

pub fn verify(gpa: Allocator, params: []const u8, rec: Record) Allocator.Error!bool {
    const msg = try signedMessage(gpa, params, rec.unsigned());
    defer gpa.free(msg);
    ed25519.verifyStrict(rec.sig, rec.vote.key, &.{msg}) catch return false;
    return true;
}

pub fn parseLine(gpa: Allocator, line: []const u8) error{ InvalidRecord, OutOfMemory }!Record {
    if (line.len < sig_hex_len + 2 or line.len > 160 + sig_hex_len or line[line.len - sig_hex_len - 1] != ' ') return error.InvalidRecord;
    var sig: records.Sig = undefined;
    const sig_hex = line[line.len - sig_hex_len ..];
    _ = std.fmt.hexToBytes(&sig, sig_hex) catch return error.InvalidRecord;
    if (!std.mem.eql(u8, sig_hex, &std.fmt.bytesToHex(sig, .lower))) return error.InvalidRecord;
    const text = line[0 .. line.len - sig_hex_len - 1];
    var it = std.mem.splitScalar(u8, text, ' ');
    const kind = it.next().?;
    const on = if (std.mem.eql(u8, kind, "vote")) true else if (std.mem.eql(u8, kind, "unvote")) false else return error.InvalidRecord;
    const key = try records.key32(it.next());
    const seq = try records.int(it.next());
    if (seq == 0 or it.next() != null) return error.InvalidRecord;
    const v: Vote = .{ .key = key, .seq = seq, .on = on };
    const again = try formatBody(gpa, v); // canonical: lowercase hex, no leading zeros
    defer gpa.free(again);
    if (!std.mem.eql(u8, again, text)) return error.InvalidRecord;
    return .{ .vote = v, .sig = sig, .line = line };
}

/// Lines ending in '\n', at most `max_voters` of them.
fn parseLines(gpa: Allocator, text: []const u8) error{ InvalidRecord, OutOfMemory }![]Record {
    var out: std.ArrayList(Record) = .empty;
    if (text.len == 0) return out.items;
    if (text[text.len - 1] != '\n') return error.InvalidRecord;
    var it = std.mem.splitScalar(u8, text[0 .. text.len - 1], '\n');
    while (it.next()) |line| {
        if (out.items.len == max_voters) return error.InvalidRecord;
        try out.append(gpa, try parseLine(gpa, line));
    }
    return out.items;
}

pub fn parseState(gpa: Allocator, state: []const u8) error{ InvalidState, OutOfMemory }![]Record {
    const s = if (state.len == 0) empty_state else state;
    if (!std.mem.startsWith(u8, s, empty_state)) return error.InvalidState;
    return parseLines(gpa, s[empty_state.len..]) catch |err| switch (err) {
        error.InvalidRecord => error.InvalidState,
        error.OutOfMemory => error.OutOfMemory,
    };
}

/// Which of two records of the same key wins: the higher seq, then an unvote, then the smaller line.
fn wins(a: Record, b: Record) bool {
    if (a.vote.seq != b.vote.seq) return a.vote.seq > b.vote.seq;
    if (a.vote.on != b.vote.on) return !a.vote.on;
    return std.mem.order(u8, a.line, b.line) == .lt;
}

fn lessByKey(_: void, a: Record, b: Record) bool {
    return switch (std.mem.order(u8, &a.vote.key, &b.vote.key)) {
        .lt => true,
        .gt => false,
        .eq => wins(a, b), // the winner first, so it's the one kept
    };
}

/// One record per key (the winner), the `max_voters` lowest keys, sorted by key.
pub fn normalize(gpa: Allocator, all: []const Record) Allocator.Error![]Record {
    const sorted = try gpa.dupe(Record, all);
    std.mem.sort(Record, sorted, {}, lessByKey);
    var out: std.ArrayList(Record) = .empty;
    for (sorted) |r| {
        if (out.items.len > 0 and std.mem.eql(u8, &out.items[out.items.len - 1].vote.key, &r.vote.key)) continue;
        if (out.items.len == max_voters) break;
        try out.append(gpa, r);
    }
    return out.items;
}

fn serialize(gpa: Allocator, recs: []const Record) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    out.writer.writeAll(empty_state) catch return error.OutOfMemory;
    for (recs) |r| out.writer.print("{s}\n", .{r.line}) catch return error.OutOfMemory;
    return out.written();
}

/// How many keys gave honey (the `vote` lines).
pub fn count(recs: []const Record) usize {
    var n: usize = 0;
    for (recs) |r| n += @intFromBool(r.vote.on);
    return n;
}

// ---- the contract functions ---------------------------------------------------------

fn checkParams(c: *freenet.Contract) error{ContractFailed}!void {
    _ = records.checkParams(c.parameters) catch return c.fail("parameters must be a hive's (owner key and name)");
}

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    try checkParams(c);
    const recs = parseState(c.allocator, state) catch |err| switch (err) {
        error.InvalidState => return .invalid,
        else => |e| return e,
    };
    for (recs) |r| if (!try verify(c.allocator, c.parameters, r)) return .invalid;
    const canonical = try serialize(c.allocator, try normalize(c.allocator, recs));
    return if (std.mem.eql(u8, canonical, if (state.len == 0) empty_state else state)) .valid else .invalid;
}

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    try checkParams(c);
    const gpa = c.allocator;
    var all: std.ArrayList(Record) = .empty;
    try all.appendSlice(gpa, parseState(gpa, state) catch return error.InvalidState);
    var known: std.StringHashMapUnmanaged(void) = .empty;
    for (all.items) |r| try known.put(gpa, r.line, {});

    while (try updates.next()) |u| {
        const incoming = switch (u) {
            .state => |s| parseState(gpa, s) catch return error.InvalidUpdate,
            .delta => |d| parseLines(gpa, d) catch return error.InvalidDelta,
            .state_and_delta => |x| try std.mem.concat(gpa, Record, &.{
                parseState(gpa, x.state) catch return error.InvalidUpdate,
                parseLines(gpa, x.delta) catch return error.InvalidDelta,
            }),
            else => return c.fail("honey has no related contracts"),
        };
        for (incoming) |r| {
            if (known.contains(r.line)) continue;
            if (!try verify(gpa, c.parameters, r)) return c.fail("bad signature");
            try known.put(gpa, r.line, {});
            try all.append(gpa, r);
        }
    }
    return .{ .new_state = try serialize(gpa, try normalize(gpa, all.items)) };
}

/// Sorted 8-byte prefixes of BLAKE3(line), one per record (as the hive contract's).
pub fn summarizeState(c: *freenet.Contract, state: []const u8) ![]const u8 {
    const recs = try parseState(c.allocator, state);
    const out = try c.allocator.alloc([8]u8, recs.len);
    for (recs, out) |r, *h| h.* = lineHash(r.line);
    std.mem.sort([8]u8, out, {}, lessHash);
    return std.mem.sliceAsBytes(out);
}

/// The records whose hash isn't in `summary`, as lines (a delta).
pub fn getStateDelta(c: *freenet.Contract, state: []const u8, summary: []const u8) ![]const u8 {
    if (summary.len % 8 != 0) return c.fail("a summary is a list of 8-byte hashes");
    const theirs = std.mem.bytesAsSlice([8]u8, summary);
    const recs = try parseState(c.allocator, state);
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
const Self = @This();

fn testParams(a: Allocator) ![]u8 {
    return records.hiveParams(a, records.testKeyPair(1).public_key.toBytes(), "hive");
}

fn voteLine(a: Allocator, kp: Ed25519.KeyPair, params: []const u8, seq: u64, on: bool) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}\n", .{try sign(a, kp, params, .{ .key = kp.public_key.toBytes(), .seq = seq, .on = on })});
}

fn apply(params: []const u8, state: []const u8, delta: []const u8) ![]const u8 {
    return switch (try t.update(Self, params, state, &.{.{ .delta = delta }})) {
        .ok => |ok| ok.new_state,
        .err => error.TestUnexpectedResult,
    };
}

fn countOf(a: Allocator, state: []const u8) !usize {
    return count(try parseState(a, state));
}

test "two keys give honey, one takes it back" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try testParams(a);
    const mira = records.testKeyPair(2);
    const juno = records.testKeyPair(3);

    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, empty_state, .{})).ok);
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, "", .{})).ok);
    var s = try apply(p, empty_state, try voteLine(a, mira, p, 1, true));
    s = try apply(p, s, try voteLine(a, juno, p, 1, true));
    try testing.expectEqual(@as(usize, 2), try countOf(a, s));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, s, .{})).ok);
    s = try apply(p, s, try voteLine(a, juno, p, 2, false));
    try testing.expectEqual(@as(usize, 1), try countOf(a, s));
    try testing.expectEqual(@as(usize, 2), (try parseState(a, s)).len); // the unvote stays
    // the old vote again changes nothing; a new one counts
    try testing.expectEqualStrings(s, try apply(p, s, try voteLine(a, juno, p, 1, true)));
    s = try apply(p, s, try voteLine(a, juno, p, 3, true));
    try testing.expectEqual(@as(usize, 2), try countOf(a, s));
}

test "bad signatures are refused: another key's vote, another hive's" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try testParams(a);
    const other_hive = try records.hiveParams(a, records.testKeyPair(1).public_key.toBytes(), "other");
    const mira = records.testKeyPair(2);
    const juno = records.testKeyPair(3);

    // juno signs a vote naming mira's key
    const forged = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, juno, p, .{ .key = mira.public_key.toBytes(), .seq = 1, .on = true })});
    try testing.expectEqualStrings("bad signature", (try t.update(Self, p, empty_state, &.{.{ .delta = forged }})).err.invalid_update_with_info);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, p, try std.mem.concat(a, u8, &.{ empty_state, forged }), .{})).ok);
    // a vote for another hive
    const replayed = try voteLine(a, mira, other_hive, 1, true);
    try testing.expectEqualStrings("bad signature", (try t.update(Self, p, empty_state, &.{.{ .delta = replayed }})).err.invalid_update_with_info);
    // parameters that aren't a hive's
    try testing.expect((try t.validate(Self, "short", empty_state, .{})) == .err);
}

test "any order of votes and unvotes gives the same state; repeats change nothing" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try testParams(a);
    var items: std.ArrayList([]const u8) = .empty;
    for (2..8) |i| {
        const kp = records.testKeyPair(@intCast(i));
        try items.append(a, try voteLine(a, kp, p, 1, true));
        if (i % 2 == 0) try items.append(a, try voteLine(a, kp, p, 2, false));
        if (i % 3 == 0) try items.append(a, try voteLine(a, kp, p, 2, true)); // a same-seq vote loses to the unvote
        if (i == 6) try items.append(a, try voteLine(a, kp, p, 5, true));
    }
    var prng: std.Random.DefaultPrng = .init(0x48);
    var first: ?[]const u8 = null;
    for (0..30) |round| {
        prng.random().shuffle([]const u8, items.items);
        var s: []const u8 = empty_state;
        if (round % 2 == 0) {
            for (items.items) |d| s = try apply(p, s, d);
        } else {
            // in batches, some twice
            s = try apply(p, s, try std.mem.concat(a, u8, items.items[0 .. items.items.len / 2]));
            s = try apply(p, s, try std.mem.concat(a, u8, items.items));
        }
        if (first) |want| try testing.expectEqualStrings(want, s) else first = s;
    }
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, first.?, .{})).ok);
    // keys 2..7: 2 and 4 unvoted, 6 voted again at 5; 3, 5, 7 voted
    try testing.expectEqual(@as(usize, 4), try countOf(a, first.?));
}

test "the cap keeps the lowest keys, in any order" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try testParams(a);
    const n = max_voters + 20;
    var recs: std.ArrayList(Record) = .empty;
    for (0..n) |i| {
        var seed: [32]u8 = @splat(0);
        std.mem.writeInt(u32, seed[0..4], @intCast(i + 1), .little);
        const kp = Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
        try recs.append(a, try parseLine(a, std.mem.trimEnd(u8, try voteLine(a, kp, p, 1, i % 10 != 0), "\n")));
    }
    const want = try serialize(a, try normalize(a, recs.items));
    const kept = try parseState(a, want);
    try testing.expectEqual(@as(usize, max_voters), kept.len);
    // the dropped keys are all above the kept ones
    var keys: std.ArrayList(Key) = .empty;
    for (recs.items) |r| try keys.append(a, r.vote.key);
    std.mem.sort(Key, keys.items, {}, struct {
        fn f(_: void, x: Key, y: Key) bool {
            return records.lessKey(x, y);
        }
    }.f);
    try testing.expectEqualSlices(u8, &keys.items[max_voters - 1], &kept[max_voters - 1].vote.key);
    // merging in two halves, in the other order, gives the same state
    const half = n / 2;
    const s1 = try serialize(a, try normalize(a, recs.items[half..]));
    const s2 = try serialize(a, try normalize(a, recs.items[0..half]));
    try testing.expectEqualStrings(want, try apply(p, s1, s2[empty_state.len..]));
    try testing.expectEqualStrings(want, try apply(p, s2, s1[empty_state.len..]));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, want, .{})).ok);
    // a state over the cap isn't one
    const over = try serialize(a, recs.items[0 .. max_voters + 1]);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, p, over, .{})).ok);
}

test "only canonical records and states parse" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try testParams(a);
    const sig = records.repeat("0", sig_hex_len);
    const key = records.repeat("ab", 32);
    _ = try parseLine(a, "vote " ++ key ++ " 1 " ++ sig);
    _ = try parseLine(a, "unvote " ++ key ++ " 9007199254740991 " ++ sig); // 2^53 − 1, the most (HV-42)
    for ([_][]const u8{
        "vote " ++ key ++ " 0 " ++ sig, // seq 0
        "vote " ++ key ++ " 01 " ++ sig,
        "vote " ++ key ++ " 9007199254740992 " ++ sig, // 2^53
        "unvote " ++ key ++ " 18446744073709551615 " ++ sig,
        "vote " ++ records.repeat("AB", 32) ++ " 1 " ++ sig, // uppercase hex
        "vote " ++ key ++ " 1 x " ++ sig,
        "vote " ++ key ++ " " ++ sig,
        "star " ++ key ++ " 1 " ++ sig,
        "vote " ++ key ++ " 1 " ++ records.repeat("0", sig_hex_len - 1),
    }) |l| try testing.expectError(error.InvalidRecord, parseLine(a, l));
    // two records of one key, unsorted keys, a missing final newline: not a state
    const m = records.testKeyPair(2);
    const j = records.testKeyPair(3);
    const m1 = try voteLine(a, m, p, 1, true);
    const m2 = try voteLine(a, m, p, 2, true);
    const j1 = try voteLine(a, j, p, 1, true);
    const sorted = try apply(p, empty_state, try std.mem.concat(a, u8, &.{ m1, j1 }));
    const flipped = try std.mem.concat(a, u8, &.{ empty_state, sorted[empty_state.len..][std.mem.indexOfScalar(u8, sorted[empty_state.len..], '\n').? + 1 ..], sorted[empty_state.len..][0 .. std.mem.indexOfScalar(u8, sorted[empty_state.len..], '\n').? + 1] });
    for ([_][]const u8{ try std.mem.concat(a, u8, &.{ empty_state, m1, m2 }), flipped, try std.mem.concat(a, u8, &.{ empty_state, m1[0 .. m1.len - 1] }), "hello" }) |bad|
        try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, p, bad, .{})).ok);
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, sorted, .{})).ok);
}

test "peers catch up with summaries and deltas" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try testParams(a);
    const m = records.testKeyPair(2);
    const j = records.testKeyPair(3);
    const k = records.testKeyPair(4);
    const ahead = try apply(p, empty_state, try std.mem.concat(a, u8, &.{ try voteLine(a, m, p, 1, true), try voteLine(a, j, p, 2, false), try voteLine(a, k, p, 1, true) }));
    var behind = try apply(p, empty_state, try std.mem.concat(a, u8, &.{ try voteLine(a, m, p, 1, true), try voteLine(a, j, p, 1, true) }));
    const delta = (try t.delta(Self, p, ahead, (try t.summarize(Self, p, behind)).ok)).ok;
    behind = try apply(p, behind, delta);
    try testing.expectEqualStrings(ahead, behind);
    try testing.expectEqual(@as(usize, 0), (try t.delta(Self, p, ahead, (try t.summarize(Self, p, behind)).ok)).ok.len);
}

test "numbers are at most 2^53 − 1: the page reads them exactly (HV-42)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try testParams(a);
    const mira = records.testKeyPair(2);
    const kept = try apply(p, empty_state, try voteLine(a, mira, p, records.max_int, true));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, kept, .{})).ok);
    try testing.expectEqual(records.max_int, (try parseState(a, kept))[0].vote.seq);
    for ([_]u64{ records.max_int + 1, std.math.maxInt(u64) }) |seq| {
        const line = try voteLine(a, mira, p, seq, true); // sign doesn't check; the contract does
        try testing.expect((try t.update(Self, p, empty_state, &.{.{ .delta = line }})) == .err);
        try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, p, try std.mem.concat(a, u8, &.{ empty_state, line }), .{})).ok);
    }
}
