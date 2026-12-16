//! The seal contract (HV-191 step 3a): one keeper's approvals, seals and (the
//! owner's) overrides for one repository's guarded branches. Parameters: the
//! hive's params ‖ the keeper's key. The records, their checks and the merge
//! are src/shared/seals.zig's (web/seals.js is the page's twin), and DESIGN.md,
//! "Seals: the `seal` contract", says why it is shaped so.
//!
//! The contract checks signatures and shapes only, and that an override is in
//! the owner's own contract. A line of a kind it doesn't know (the common
//! shape, seals.zig) is kept like any other, so a new kind of record needs no
//! new contract: whether a keeper's seal holds is the reader's
//! question (src/shared/sealcheck.zig), as `ci` leaves whether a result counts
//! to its readers. A seal's evidence is not here: it is a `chunk` contract
//! (src/contracts/chunk.zig), named by its id on the line.
//!
//! **Cost guards** (as ci's, HV-139): a state over `max_state` bytes or
//! `max_lines` lines is refused before any signature is checked; an update
//! part the same; one call's parts carry at most `max_call` bytes in all; and
//! one call checks at most `max_new` signatures it hasn't seen. A full state
//! is 1024 signature checks, as ci's and about honey's 1000 (DESIGN.md,
//! "Contract cost").

const std = @import("std");
const freenet = @import("freenet");
const seals = @import("seals");

const Record = seals.Record;

comptime {
    freenet.exportContract(@This());
}

/// The most signatures one update checks: a full state's, twice (a state and a delta).
pub const max_new = 2 * seals.max_lines;
/// The most bytes one update's parts carry in all: two full states.
pub const max_call = 2 * seals.max_state;

fn checkParams(c: *freenet.Contract) error{ContractFailed}!void {
    _ = seals.checkParams(c.parameters) catch return c.fail("parameters must be a hive's (owner key and name) and a keeper's key");
}

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    try checkParams(c);
    const recs = seals.parseState(c.allocator, state) catch |err| switch (err) {
        error.InvalidState => return .invalid,
        else => |e| return e,
    };
    for (recs) |r| if (!try seals.verify(c.allocator, c.parameters, r)) return .invalid;
    const canonical = try seals.serialize(c.allocator, try seals.normalize(c.allocator, recs));
    return if (std.mem.eql(u8, canonical, if (state.len == 0) seals.empty_state else state)) .valid else .invalid;
}

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    try checkParams(c);
    const gpa = c.allocator;
    var all: std.ArrayList(Record) = .empty;
    try all.appendSlice(gpa, seals.parseState(gpa, state) catch return error.InvalidState);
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
            .state => |s| seals.parseState(gpa, s) catch return error.InvalidUpdate,
            .delta => |d| if (d.len > seals.max_state) return c.fail("an update is at most a full state") else seals.parseLines(gpa, d) catch return error.InvalidDelta,
            .state_and_delta => |x| if (x.delta.len > seals.max_state) return c.fail("an update is at most a full state") else try std.mem.concat(gpa, Record, &.{
                seals.parseState(gpa, x.state) catch return error.InvalidUpdate,
                seals.parseLines(gpa, x.delta) catch return error.InvalidDelta,
            }),
            else => return c.fail("seal has no related contracts"),
        };
        for (incoming) |r| {
            if (known.contains(r.line)) continue;
            checked += 1;
            if (checked > max_new) return c.fail("too many new lines in one update");
            if (!try seals.verify(gpa, c.parameters, r)) return c.fail(if (r.entry.kind == .override) "bad signature, or an override outside the owner's contract" else "bad signature");
            try known.put(gpa, r.line, {});
            try all.append(gpa, r);
        }
    }
    return .{ .new_state = try seals.serialize(gpa, try seals.normalize(gpa, all.items)) };
}

/// Sorted 8-byte prefixes of BLAKE3(line), one per record (as ci's).
pub fn summarizeState(c: *freenet.Contract, state: []const u8) ![]const u8 {
    const recs = try seals.parseState(c.allocator, state);
    const out = try c.allocator.alloc([8]u8, recs.len);
    for (recs, out) |r, *h| h.* = lineHash(r.line);
    std.mem.sort([8]u8, out, {}, lessHash);
    return std.mem.sliceAsBytes(out);
}

/// The records whose hash isn't in `summary`, as lines (a delta).
pub fn getStateDelta(c: *freenet.Contract, state: []const u8, summary: []const u8) ![]const u8 {
    if (summary.len % 8 != 0) return c.fail("a summary is a list of 8-byte hashes");
    const theirs = std.mem.bytesAsSlice([8]u8, summary);
    const recs = try seals.parseState(c.allocator, state);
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
const empty = seals.empty_state;

const Fixture = struct {
    a: std.mem.Allocator,
    owner: Ed25519.KeyPair,
    keeper: Ed25519.KeyPair,
    hive: []const u8,
    /// the keeper's contract
    p: []const u8,
    /// the owner's contract
    op: []const u8,

    fn init(a: std.mem.Allocator) !Fixture {
        const owner = records.testKeyPair(1);
        const keeper = records.testKeyPair(2);
        const hive = try records.hiveParams(a, owner.public_key.toBytes(), "hive");
        return .{
            .a = a,
            .owner = owner,
            .keeper = keeper,
            .hive = hive,
            .p = try seals.params(a, hive, keeper.public_key.toBytes()),
            .op = try seals.params(a, hive, owner.public_key.toBytes()),
        };
    }

    fn hex(f: Fixture, c: u8) []const u8 {
        const out = f.a.alloc(u8, 40) catch unreachable;
        @memset(out, c);
        return out;
    }

    /// a signed line with '\n' in the keeper's contract
    fn approve(f: Fixture, ref: []const u8, commit: u8, seq: u64) ![]const u8 {
        // "yes": approved
        return f.lineIn(f.keeper, f.p, .{ .kind = .approve, .ref = ref, .seq = seq, .commit = f.hex(commit) });
    }

    fn seal(f: Fixture, ref: []const u8, commit: u8, seq: u64) ![]const u8 {
        return f.lineIn(f.keeper, f.p, .{ .kind = .seal, .ref = ref, .seq = seq, .commit = f.hex(commit), .base = f.hex('b'), .config = f.hex('b'), .evidence = @splat(commit) });
    }

    fn lineIn(f: Fixture, kp: Ed25519.KeyPair, p: []const u8, e: seals.Entry) ![]const u8 {
        return std.fmt.allocPrint(f.a, "{s}\n", .{try seals.sign(f.a, kp, p, e)});
    }

    fn applyTo(_: Fixture, p: []const u8, state: []const u8, delta: []const u8) ![]const u8 {
        return switch (try t.update(Self, p, state, &.{.{ .delta = delta }})) {
            .ok => |ok| ok.new_state,
            .err => error.TestUnexpectedResult,
        };
    }

    fn apply(f: Fixture, state: []const u8, delta: []const u8) ![]const u8 {
        return f.applyTo(f.p, state, delta);
    }

    fn lines(f: Fixture, state: []const u8) ![]Record {
        return seals.parseState(f.a, state);
    }
};

test "approvals of several commits stand side by side; each is withdrawn by its own newer line" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, empty, .{})).ok);
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, "", .{})).ok);
    var s = try f.apply(empty, try f.approve("refs/heads/main", 'a', 1));
    s = try f.apply(s, try f.approve("refs/heads/release", 'c', 2));
    s = try f.apply(s, try f.approve("refs/heads/main", 'd', 3));
    var recs = try f.lines(s);
    try testing.expectEqual(@as(usize, 3), recs.len);
    try testing.expect(try seals.approves(a, recs, "refs/heads/main", f.hex('a')));
    try testing.expect(try seals.approves(a, recs, "refs/heads/main", f.hex('d')));
    try testing.expect(try seals.approves(a, recs, "refs/heads/release", f.hex('c')));
    // an older approval arriving late changes nothing
    try testing.expectEqualStrings(s, try f.apply(s, try f.approve("refs/heads/main", 'a', 1)));
    // withdrawn: a newer "no" for that commit, which takes its line's place
    s = try f.apply(s, try f.lineIn(f.keeper, f.p, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 4, .commit = f.hex('a'), .withdrawn = true }));
    recs = try f.lines(s);
    try testing.expectEqual(@as(usize, 3), recs.len);
    try testing.expect(!try seals.approves(a, recs, "refs/heads/main", f.hex('a')));
    try testing.expect(try seals.approves(a, recs, "refs/heads/main", f.hex('d')));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, s, .{})).ok);
    // past keep_approvals commits of one ref, the oldest go
    for (0..seals.keep_approvals + 3) |i| {
        const c = try std.fmt.allocPrint(a, "{x:0>40}", .{i + 1});
        s = try f.apply(s, try f.lineIn(f.keeper, f.p, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 100 + i, .commit = c }));
    }
    var on_main: usize = 0;
    for (try f.lines(s)) |r| if (std.mem.eql(u8, r.entry.ref, "refs/heads/main")) {
        on_main += 1;
    };
    try testing.expectEqual(@as(usize, seals.keep_approvals), on_main);
}

test "a kind the contract doesn't know is kept, signature checked, 16 per kind and ref" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    var s: []const u8 = empty;
    for (0..seals.keep_other + 4) |i| {
        s = try f.apply(s, try f.lineIn(f.keeper, f.p, .{ .kind = .other, .word = "review-v2", .ref = "refs/heads/main", .seq = i + 1, .fields = try std.fmt.allocPrint(a, "model={d} ok", .{i}) }));
    }
    s = try f.apply(s, try f.lineIn(f.keeper, f.p, .{ .kind = .other, .word = "note", .ref = "refs/heads/main", .seq = 1 }));
    const recs = try f.lines(s);
    try testing.expectEqual(@as(usize, seals.keep_other + 1), recs.len);
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, s, .{})).ok);
    // another key's line of such a kind: refused like any other
    const forged = try f.lineIn(records.testKeyPair(9), f.p, .{ .kind = .other, .word = "note", .ref = "refs/heads/main", .seq = 2 });
    try testing.expectEqualStrings("bad signature", (try t.update(Self, f.p, s, &.{.{ .delta = forged }})).err.invalid_update_with_info);
    // a known kind's word with other fields isn't a line
    const bad = try std.fmt.allocPrint(a, "approve refs/heads/main 5 {s} {s}\n", .{ f.hex('a'), records.repeat("5", 128) });
    try testing.expect((try t.update(Self, f.p, s, &.{.{ .delta = bad }})) == .err);
}

test "seals: the newest keep_seals per branch stay, in any order of arrival" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    var items: std.ArrayList([]const u8) = .empty;
    const n = seals.keep_seals + 10;
    for (0..n) |i| try items.append(a, try f.seal("refs/heads/main", "123456789abcdef"[i % 15], i + 1));
    for (0..5) |i| try items.append(a, try f.seal("refs/heads/release", 'e', 1000 + i));
    try items.append(a, try f.approve("refs/heads/main", 'a', 500));
    var prng: std.Random.DefaultPrng = .init(0x5ea1);
    var first: ?[]const u8 = null;
    for (0..12) |round| {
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
    const recs = try f.lines(first.?);
    var main_seals: usize = 0;
    for (recs) |r| if (r.entry.kind == .seal and std.mem.eql(u8, r.entry.ref, "refs/heads/main")) {
        main_seals += 1;
        try testing.expect(r.entry.seq > 10); // the 10 oldest went
    };
    try testing.expectEqual(@as(usize, seals.keep_seals), main_seals);
    try testing.expectEqual(@as(usize, seals.keep_seals + 5 + 1), recs.len);
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, first.?, .{})).ok);
}

test "an override only in the owner's contract" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    const ov: seals.Entry = .{ .kind = .override, .ref = "refs/heads/main", .seq = 7, .commit = f.hex('a'), .reason = "aG90Zml4" };
    const mine = try f.lineIn(f.owner, f.op, ov);
    const s = try f.applyTo(f.op, empty, mine);
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.op, s, .{})).ok);
    // a keeper's own override, in their contract: refused, signed or not
    const theirs = try f.lineIn(f.keeper, f.p, ov);
    try testing.expectEqualStrings("bad signature, or an override outside the owner's contract", (try t.update(Self, f.p, empty, &.{.{ .delta = theirs }})).err.invalid_update_with_info);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, f.p, try std.mem.concat(a, u8, &.{ empty, theirs }), .{})).ok);
    // the owner's line replayed into a keeper's contract: another params, so a bad signature
    try testing.expect((try t.update(Self, f.p, empty, &.{.{ .delta = mine }})) == .err);
}

test "bad signatures are refused: another key's line, another keeper's or repository's params" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    const stranger = records.testKeyPair(9);
    const forged = try f.lineIn(stranger, f.p, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 1, .commit = f.hex('a') });
    try testing.expectEqualStrings("bad signature", (try t.update(Self, f.p, empty, &.{.{ .delta = forged }})).err.invalid_update_with_info);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, f.p, try std.mem.concat(a, u8, &.{ empty, forged }), .{})).ok);
    const other_hive = try seals.params(a, try records.hiveParams(a, f.owner.public_key.toBytes(), "other"), f.keeper.public_key.toBytes());
    const replayed = try f.lineIn(f.keeper, other_hive, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 1, .commit = f.hex('a') });
    try testing.expectEqualStrings("bad signature", (try t.update(Self, f.p, empty, &.{.{ .delta = replayed }})).err.invalid_update_with_info);
    try testing.expect((try t.validate(Self, f.p[0 .. f.p.len - 32], empty, .{})) == .err);
    try testing.expect((try t.validate(Self, "short", empty, .{})) == .err);
}

test "past max_lines the newest lines stay, and a full update's signatures are capped" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    // approvals of many branches: one line each, so only max_lines bounds them
    const n = seals.max_lines + 40;
    var recs: std.ArrayList(Record) = .empty;
    var parts: [3]std.ArrayList(u8) = @splat(.empty);
    for (0..n) |i| {
        const ref = try std.fmt.allocPrint(a, "refs/heads/b{d}", .{i});
        const l = try f.approve(ref, 'a', i + 1);
        try recs.append(a, try seals.parseLine(a, std.mem.trimEnd(u8, l, "\n")));
    }
    const want = try seals.serialize(a, try seals.normalize(a, recs.items));
    const kept = try f.lines(want);
    try testing.expectEqual(@as(usize, seals.max_lines), kept.len);
    for (kept) |r| try testing.expect(r.entry.seq > 40);
    const half = n / 2;
    const s1 = try seals.serialize(a, try seals.normalize(a, recs.items[half..]));
    const s2 = try seals.serialize(a, try seals.normalize(a, recs.items[0..half]));
    try testing.expectEqualStrings(want, try f.apply(s1, s2[empty.len..]));
    try testing.expectEqualStrings(want, try f.apply(s2, s1[empty.len..]));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, want, .{})).ok);
    // a state over the cap isn't one
    const over = try seals.serialize(a, recs.items[0 .. seals.max_lines + 1]);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, f.p, over, .{})).ok);
    try testing.expect((try t.update(Self, f.p, empty, &.{.{ .delta = over[empty.len..] }})) == .err);
    // three parts of a full state's new lines: more than max_new signatures
    for (0..3) |k| for (0..seals.max_lines) |i| {
        const ref = try std.fmt.allocPrint(a, "refs/heads/k{d}-{d}", .{ k, i });
        try parts[k].appendSlice(a, try f.approve(ref, 'f', k * seals.max_lines + i + 1));
    };
    const r = try t.update(Self, f.p, empty, &.{ .{ .delta = parts[0].items }, .{ .delta = parts[1].items }, .{ .delta = parts[2].items } });
    try testing.expectEqualStrings("too many new lines in one update", r.err.invalid_update_with_info);
    try testing.expect((try t.update(Self, f.p, empty, &.{ .{ .delta = parts[0].items }, .{ .delta = parts[1].items } })) == .ok);
}

test "one update's parts carry at most two full states' bytes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    const one = try f.approve("refs/heads/main", 'a', 1);
    const s = try f.apply(empty, one);
    var big: std.ArrayList(u8) = .empty;
    for (0..seals.max_lines) |_| try big.appendSlice(a, one);
    const part: freenet.Update = .{ .delta = big.items };
    const fit = max_call / big.items.len;
    try testing.expect(fit >= 2);
    var parts: std.ArrayList(freenet.Update) = .empty;
    for (0..fit) |_| try parts.append(a, part);
    try testing.expect((try t.update(Self, f.p, s, parts.items)) == .ok);
    // past the bytes: refused (one more part, unless it's already over)
    while (parts.items.len * big.items.len <= max_call) try parts.append(a, part);
    try testing.expectEqualStrings("an update's parts are at most two full states", (try t.update(Self, f.p, s, parts.items)).err.invalid_update_with_info);
}

test "only canonical states: sorted, each line once, kept lines only" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    const a1 = try f.approve("refs/heads/main", 'c', 1);
    const a2 = try f.approve("refs/heads/main", 'c', 2);
    const s1 = try f.seal("refs/heads/main", 'c', 3);
    const good = try f.apply(empty, try std.mem.concat(a, u8, &.{ a1, a2, s1 }));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, f.p, good, .{})).ok);
    try testing.expectEqual(@as(usize, 2), (try f.lines(good)).len);
    for ([_][]const u8{
        try std.mem.concat(a, u8, &.{ empty, a1, a2 }), // two lines of one approval's commit
        try std.mem.concat(a, u8, &.{ empty, s1, a2 }), // unsorted
        try std.mem.concat(a, u8, &.{ empty, a2, a2 }), // a line twice
        try std.mem.concat(a, u8, &.{ empty, a2[0 .. a2.len - 1] }), // no final newline
        "hive-seal-v2\n",
        "hello",
    }) |x| try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, f.p, x, .{})).ok);
}

test "peers catch up with summaries and deltas" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = try .init(a);
    const ahead = try f.apply(empty, try std.mem.concat(a, u8, &.{ try f.approve("refs/heads/main", 'a', 2), try f.seal("refs/heads/main", 'a', 3) }));
    var behind = try f.apply(empty, try f.approve("refs/heads/main", 'c', 1));
    const delta = (try t.delta(Self, f.p, ahead, (try t.summarize(Self, f.p, behind)).ok)).ok;
    behind = try f.apply(behind, delta);
    // and the other way: both hold all three lines (approvals of two commits stand side by side)
    const back = (try t.delta(Self, f.p, behind, (try t.summarize(Self, f.p, ahead)).ok)).ok;
    const caught = try f.apply(ahead, back);
    try testing.expectEqualStrings(caught, behind);
    try testing.expectEqual(@as(usize, 3), (try f.lines(behind)).len);
    try testing.expectEqual(@as(usize, 0), (try t.delta(Self, f.p, caught, (try t.summarize(Self, f.p, behind)).ok)).ok.len);
}

test {
    _ = seals;
}
