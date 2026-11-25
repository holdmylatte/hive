//! The ci-wanted contract (HV-130 step 3; HV-118 phase 2): one shard of one
//! period of the "CI wanted" board, where a repository asks open runners for
//! help. The records, their work, checks and caps are src/shared/ciwanted.zig's
//! (shared with `hive-runner`, which reads them; web/ciwanted.js is the page's
//! twin), and HV-130's task file, "The CI wanted board", says why it is shaped so.
//!
//! The contract checks shapes, the shard, work and signatures, and keeps the
//! hive owner's own posts first; whether a maintainer's post counts, and the
//! public meadow's own bans and hides, are the reader's (it reads the hive
//! anyway before showing or serving a post).
//!
//! **Cost guards** (as the meadow shards', HV-77): a state over `max_state`
//! bytes or `max_lines` lines is refused before any signature is checked; an
//! update part the same; and one call's parts together carry at most two parts'
//! bytes and a full state's worth of records not known yet (count and bytes,
//! before each signature).

const std = @import("std");
const freenet = @import("freenet");
const wanted = @import("ciwanted");

const Record = wanted.Record;
const Params = wanted.Params;

comptime {
    freenet.exportContract(@This());
}

fn paramsOf(c: *freenet.Contract) error{ContractFailed}!Params {
    return wanted.checkParams(c.parameters) catch c.fail("parameters must be 0x05, the public meadow owner's key, a period, a shard count and a shard index below it (two bytes each, big-endian)");
}

fn verifyOrFail(c: *freenet.Contract, p: Params, r: Record) !void {
    wanted.verify(c.allocator, p, c.parameters, r) catch |err| return switch (err) {
        error.WrongShard => c.fail("a record of another shard: its repository's owner key belongs to another shard"),
        error.NotEnoughWork => c.fail("a record without enough proof of work"),
        error.BadSignature => c.fail("bad signature"),
        error.OwnerBanned => c.fail("the board's owner can't be banned from it"),
        error.OwnerAsMod => c.fail("the board's owner moderates it already; mods names the others"),
        error.OutOfMemory => error.OutOfMemory,
    };
}

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    const p = try paramsOf(c);
    // more bytes or lines than a full state: refused before any signature
    if (state.len > wanted.max_state) return .invalid;
    if (std.mem.count(u8, state, "\n") > wanted.max_lines + 1) return .invalid;
    const recs = wanted.parseState(c.allocator, c.parameters, state) catch |err| switch (err) {
        error.InvalidState => return .invalid,
        else => |e| return e,
    };
    for (recs) |r| wanted.verify(c.allocator, p, c.parameters, r) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .invalid,
    };
    const canonical = try wanted.serialize(c.allocator, try wanted.normalize(c.allocator, p, recs));
    return if (std.mem.eql(u8, canonical, if (state.len == 0) wanted.empty_state else state)) .valid else .invalid;
}

/// What one updateState call may bring in all its parts together (meadow_shard.zig's).
const CallBudget = struct {
    bytes: usize = 0,
    new_lines: usize = 0,
    new_bytes: usize = 0,

    fn part(b: *CallBudget, n: usize) bool {
        b.bytes += n;
        return b.bytes <= 2 * wanted.max_update;
    }

    fn admit(b: *CallBudget, line: []const u8) bool {
        b.new_lines += 1;
        b.new_bytes += line.len;
        return b.new_lines <= wanted.max_lines and b.new_bytes <= wanted.max_update;
    }
};

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    const p = try paramsOf(c);
    const gpa = c.allocator;
    const raw = c.parameters;
    var all: std.ArrayList(Record) = .empty;
    try all.appendSlice(gpa, wanted.parseState(gpa, raw, state) catch return error.InvalidState);
    var known: std.StringHashMapUnmanaged(void) = .empty;
    for (all.items) |r| try known.put(gpa, r.line, {});

    var call: CallBudget = .{};
    while (try updates.next()) |u| {
        const is_delta = u == .delta;
        const size: usize = switch (u) {
            .state => |s| s.len,
            .delta => |d| d.len,
            .state_and_delta => |x| x.state.len + x.delta.len,
            else => 0,
        };
        if (!call.part(size)) return if (is_delta) error.InvalidDelta else error.InvalidUpdate;
        // each part at most a full state's bytes (and lines: parseLines), before any signature
        const incoming = switch (u) {
            .state => |s| if (s.len > wanted.max_update) return error.InvalidUpdate else wanted.parseState(gpa, raw, s) catch return error.InvalidUpdate,
            .delta => |d| if (d.len > wanted.max_update) return error.InvalidDelta else wanted.parseLines(gpa, raw, d) catch return error.InvalidDelta,
            .state_and_delta => |x| if (x.state.len > wanted.max_update or x.delta.len > wanted.max_update) return error.InvalidUpdate else try std.mem.concat(gpa, Record, &.{
                wanted.parseState(gpa, raw, x.state) catch return error.InvalidUpdate,
                wanted.parseLines(gpa, raw, x.delta) catch return error.InvalidDelta,
            }),
            else => return c.fail("a ci-wanted shard has no related contracts"),
        };
        for (incoming) |r| {
            if (known.contains(r.line)) continue;
            if (!call.admit(r.line)) return if (is_delta) error.InvalidDelta else error.InvalidUpdate;
            try verifyOrFail(c, p, r);
            try known.put(gpa, r.line, {});
            try all.append(gpa, r);
        }
    }
    return .{ .new_state = try wanted.serialize(gpa, try wanted.normalize(gpa, p, all.items)) };
}

/// Sorted 8-byte prefixes of BLAKE3(line), one per record (as the shards').
pub fn summarizeState(c: *freenet.Contract, state: []const u8) ![]const u8 {
    const recs = try wanted.parseState(c.allocator, c.parameters, state);
    const out = try c.allocator.alloc(wanted.Id, recs.len);
    for (recs, out) |r, *h| h.* = wanted.lineId(r.line);
    std.mem.sort(wanted.Id, out, {}, lessId);
    return std.mem.sliceAsBytes(out);
}

/// The records whose hash isn't in `summary`, as lines (a delta).
pub fn getStateDelta(c: *freenet.Contract, state: []const u8, summary: []const u8) ![]const u8 {
    if (summary.len % 8 != 0) return c.fail("a summary is a list of 8-byte hashes");
    const theirs = std.mem.bytesAsSlice(wanted.Id, summary);
    const recs = try wanted.parseState(c.allocator, c.parameters, state);
    var out: std.Io.Writer.Allocating = .init(c.allocator);
    for (recs) |r| {
        if (std.sort.binarySearch(wanted.Id, theirs, wanted.lineId(r.line), orderId) == null) try out.writer.print("{s}\n", .{r.line});
    }
    return out.written();
}

fn orderId(key: wanted.Id, item: wanted.Id) std.math.Order {
    return std.mem.order(u8, &key, &item);
}

fn lessId(_: void, a: wanted.Id, b: wanted.Id) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}

// ---- tests ------------------------------------------------------------------------------

const t = freenet.testing;
const testing = std.testing;
const records = @import("records");
const Ed25519 = std.crypto.sign.Ed25519;
const Key = records.Key;
const Self = @This();
const empty = wanted.empty_state;

fn kp(kind: u8, i: usize) Ed25519.KeyPair {
    var seed: [32]u8 = @splat(0x3c);
    seed[0] = kind;
    std.mem.writeInt(u64, seed[1..9], i, .little);
    return Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
}

fn pk(k: Ed25519.KeyPair) Key {
    return k.public_key.toBytes();
}

/// A key whose shard among `count` is `index`, from `start` on.
fn keyIn(kind: u8, count: u16, index: u16, start: usize) Ed25519.KeyPair {
    var i = start;
    while (true) : (i += 1) {
        const k = kp(kind, i);
        if (wanted.shardOf(pk(k), count) == index) return k;
    }
}

const Fixture = struct {
    a: std.mem.Allocator,
    owner: Ed25519.KeyPair,
    params: [wanted.params_len]u8,

    fn init(a: std.mem.Allocator) Fixture {
        const owner = kp(1, 0);
        return .{ .a = a, .owner = owner, .params = wanted.shardParams(pk(owner), 692, 1, 0) };
    }

    fn hive(f: Fixture, owner: Ed25519.KeyPair, name: []const u8) ![]u8 {
        return records.hiveParams(f.a, pk(owner), name);
    }

    /// A signed line with '\n' (posts stamped with the shard's work).
    fn line(f: Fixture, signer: Ed25519.KeyPair, b: wanted.Body) ![]const u8 {
        return f.lineOn(&f.params, signer, b);
    }

    fn lineOn(f: Fixture, params: []const u8, signer: Ed25519.KeyPair, b: wanted.Body) ![]const u8 {
        const body = if (b.isPost()) try stampFast(params, b) else b;
        return std.fmt.allocPrint(f.a, "{s}\n", .{try wanted.sign(f.a, signer, params, body)});
    }

    fn want(f: Fixture, signer: Ed25519.KeyPair, hive_params: []const u8, seq: u64) ![]const u8 {
        return f.line(signer, .{ .kind = .want, .hive = hive_params, .signer = pk(signer), .seq = seq, .platforms = &.{"linux-x86_64"}, .need = 60 });
    }

    fn apply(f: Fixture, state: []const u8, delta: []const u8) ![]const u8 {
        return switch (try t.update(Self, &f.params, state, &.{.{ .delta = delta }})) {
            .ok => |ok| ok.new_state,
            .err => error.TestUnexpectedResult,
        };
    }

    fn refusal(f: Fixture, state: []const u8, delta: []const u8) ![]const u8 {
        return (try t.update(Self, &f.params, state, &.{.{ .delta = delta }})).err.invalid_update_with_info;
    }

    fn lines(f: Fixture, state: []const u8) ![]Record {
        return wanted.parseState(f.a, &f.params, state);
    }

    fn has(f: Fixture, state: []const u8, l: []const u8) bool {
        _ = f;
        return std.mem.indexOf(u8, state, l) != null;
    }

    fn valid(f: Fixture, state: []const u8) !void {
        try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, &f.params, state, .{})).ok);
    }
};

/// `wanted.stamp` on 8 threads (tests run in Debug), the lowest nonce found from the body's.
fn stampFast(params: []const u8, b: wanted.Body) !wanted.Body {
    const threads = 8;
    const chunk: u64 = 1 << 14;
    var base: u64 = b.nonce;
    while (true) : (base += threads * chunk) {
        var found: [threads]?u64 = @splat(null);
        var pool: [threads]std.Thread = undefined;
        for (&pool, &found, 0..) |*th, *fd, k| th.* = try std.Thread.spawn(.{}, searchNonce, .{ params, b, base + k * chunk, chunk, fd });
        for (pool) |th| th.join();
        for (found) |fd| if (fd) |n| {
            var s = b;
            s.nonce = n;
            return s;
        };
    }
}

fn searchNonce(params: []const u8, b: wanted.Body, from: u64, n: u64, out: *?u64) void {
    var buf: [wanted.max_post_line]u8 = undefined;
    var s = b;
    s.nonce = from;
    var fba: std.heap.FixedBufferAllocator = .init(&buf);
    while (s.nonce < from + n) : (s.nonce += 1) {
        fba.reset();
        const text = wanted.formatBody(fba.allocator(), s) catch unreachable;
        if (wanted.work(wanted.workId(params, text)) >= wanted.difficulty) {
            out.* = s.nonce;
            return;
        }
    }
}

test "a repository's owner posts, posts again, takes it back; per (hive, signer) the last stays" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const f: Fixture = .init(arena.allocator());
    try f.valid(empty);
    try f.valid("");
    const alice = kp(2, 0);
    const bob = kp(2, 1);
    const h = try f.hive(alice, "zig-thing");
    var s = try f.apply(empty, try f.want(alice, h, 1));
    s = try f.apply(s, try f.want(bob, h, 1)); // a maintainer, as far as the contract knows
    s = try f.apply(s, try f.want(alice, h, 2));
    var recs = try f.lines(s);
    try testing.expectEqual(@as(usize, 2), recs.len);
    for (recs) |r| if (std.mem.eql(u8, &r.body.signer, &pk(alice))) try testing.expectEqual(@as(u64, 2), r.body.seq);
    // an older line arriving late changes nothing
    try testing.expectEqualStrings(s, try f.apply(s, try f.want(alice, h, 1)));
    // an unwant at the same seq takes back
    s = try f.apply(s, try f.line(alice, .{ .kind = .unwant, .hive = h, .signer = pk(alice), .seq = 2 }));
    recs = try f.lines(s);
    for (recs) |r| if (std.mem.eql(u8, &r.body.signer, &pk(alice))) try testing.expectEqual(wanted.Kind.unwant, r.body.kind);
    try f.valid(s);
}

test "refused: another shard's repository, too little work, forged and misplaced signatures, bad params" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const alice = kp(2, 0);
    const h = try f.hive(alice, "hive");
    // another shard: in a board of 16 shards, a repository whose owner belongs elsewhere
    const sixteen = wanted.shardParams(pk(f.owner), 692, 16, 0);
    const elsewhere = keyIn(3, 16, 5, 0);
    const eh = try f.hive(elsewhere, "hive");
    const misplaced = try f.lineOn(&wanted.shardParams(pk(f.owner), 692, 16, 5), elsewhere, .{ .kind = .want, .hive = eh, .signer = pk(elsewhere), .seq = 1, .platforms = &.{"linux-x86_64"} });
    const r0 = try t.update(Self, &sixteen, empty, &.{.{ .delta = misplaced }});
    try testing.expect(r0 == .err); // its work and signature are for shard 5, and it belongs there
    var shard5 = wanted.shardParams(pk(f.owner), 692, 16, 5);
    try testing.expect((try t.update(Self, &shard5, empty, &.{.{ .delta = misplaced }})) == .ok);
    // too little work: the first nonce that has 0 bits
    var lazy_body: wanted.Body = .{ .kind = .want, .hive = h, .signer = pk(alice), .seq = 1, .platforms = &.{"linux-x86_64"} };
    while (true) : (lazy_body.nonce += 1) {
        if (wanted.work(wanted.workId(&f.params, try wanted.formatBody(a, lazy_body))) < wanted.difficulty) break;
    }
    const lazy = try std.fmt.allocPrint(a, "{s}\n", .{try wanted.sign(a, alice, &f.params, lazy_body)});
    try testing.expectEqualStrings("a record without enough proof of work", try f.refusal(empty, lazy));
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &f.params, try std.mem.concat(a, u8, &.{ empty, lazy }), .{})).ok);
    // a post naming alice as signer, signed by bob, with the work
    const forged_body = try stampFast(&f.params, .{ .kind = .want, .hive = h, .signer = pk(alice), .seq = 1, .platforms = &.{"linux-x86_64"} });
    const unsigned_part = try wanted.formatBody(a, forged_body);
    const sig = try kp(2, 1).sign(try wanted.signedMessage(a, wanted.post_type, &f.params, unsigned_part), null);
    try testing.expectEqualStrings("bad signature", try f.refusal(empty, try std.fmt.allocPrint(a, "{s} {x}\n", .{ unsigned_part, &sig.toBytes() })));
    // a post signed as the meadow's type (so a meadow question could be shown for it): refused
    const as_meadow = try kp(2, 0).sign(try wanted.signedMessage(a, wanted.moderation_type, &f.params, unsigned_part), null);
    try testing.expectEqualStrings("bad signature", try f.refusal(empty, try std.fmt.allocPrint(a, "{s} {x}\n", .{ unsigned_part, &as_meadow.toBytes() })));
    // a hide signed as ci-wanted (unasked by the keeper): refused
    const hide_text = try wanted.formatBody(a, .{ .kind = .hide, .signer = pk(f.owner), .hive = h, .seq = 1 });
    const hide_sig = try f.owner.sign(try wanted.signedMessage(a, wanted.post_type, &f.params, hide_text), null);
    try testing.expectEqualStrings("bad signature", try f.refusal(empty, try std.fmt.allocPrint(a, "{s} {x}\n", .{ hide_text, &hide_sig.toBytes() })));
    // a post for the last period, replayed into this one: its work and signature are the last period's
    const last = wanted.shardParams(pk(f.owner), 691, 1, 0);
    const replayed = try f.lineOn(&last, alice, .{ .kind = .want, .hive = h, .signer = pk(alice), .seq = 1, .platforms = &.{"linux-x86_64"} });
    try testing.expect((try t.update(Self, &f.params, empty, &.{.{ .delta = replayed }})) == .err);
    // the owner can't be banned, nor named a mod
    try testing.expectEqualStrings("the board's owner can't be banned from it", try f.refusal(empty, try f.line(f.owner, .{ .kind = .ban, .signer = pk(f.owner), .key = pk(f.owner), .seq = 1 })));
    try testing.expectEqualStrings("the board's owner moderates it already; mods names the others", try f.refusal(empty, try f.line(f.owner, .{ .kind = .mods, .seq = 1, .mods = &.{pk(f.owner)} })));
    // params that aren't a ci-wanted shard's
    try testing.expect((try t.validate(Self, "short", empty, .{})) == .err);
    var meadowish = f.params;
    meadowish[0] = 3;
    try testing.expect((try t.validate(Self, &meadowish, empty, .{})) == .err);
}

test "the owner's dial (HV-139): a mods record's extra drops posts short of the work, and newer ones too" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const extra = 4;
    // posts at the shard's work: each stays or goes by its own work hash
    var s: []const u8 = empty;
    var posts: [6][]const u8 = undefined;
    for (&posts, 0..) |*l, i| {
        const who = kp(2, 40 + i);
        l.* = try f.want(who, try f.hive(who, "flood"), 1);
        s = try f.apply(s, l.*);
    }
    try testing.expectEqual(@as(usize, posts.len), (try f.lines(s)).len);
    s = try f.apply(s, try f.line(f.owner, .{ .kind = .mods, .seq = 1, .extra = extra }));
    try f.valid(s);
    var left: usize = 0;
    for (posts) |l| {
        const r = try wanted.parseLine(a, &f.params, std.mem.trimEnd(u8, l, "\n"));
        const keeps = wanted.work(r.rank) >= wanted.difficulty + extra;
        try testing.expectEqual(keeps, f.has(s, r.line));
        if (keeps) left += 1;
    }
    try testing.expectEqual(left + 1, (try f.lines(s)).len); // and the mods line
    // a new post short of the bar is dropped on arrival; one with the work stays
    const carol = kp(2, 60);
    const ch = try f.hive(carol, "real");
    var cheap_body: wanted.Body = .{ .kind = .want, .hive = ch, .signer = pk(carol), .seq = 1, .platforms = &.{"linux-x86_64"} };
    while (true) : (cheap_body.nonce += 1) {
        const w = wanted.work(wanted.workId(&f.params, try wanted.formatBody(a, cheap_body)));
        if (w >= wanted.difficulty and w < wanted.difficulty + extra) break;
    }
    const cheap = try std.fmt.allocPrint(a, "{s}\n", .{try wanted.sign(a, carol, &f.params, cheap_body)});
    try testing.expectEqualStrings(s, try f.apply(s, cheap));
    const dear_body = try wanted.stamp(a, &f.params, cheap_body, wanted.difficulty + extra);
    const dear = try std.fmt.allocPrint(a, "{s}\n", .{try wanted.sign(a, carol, &f.params, dear_body)});
    const s2 = try f.apply(s, dear);
    try testing.expect(f.has(s2, std.mem.trimEnd(u8, dear, "\n")));
    try f.valid(s2);
    // more than the most extra isn't a mods record
    try testing.expectError(error.InvalidRecord, wanted.sign(a, f.owner, &f.params, .{ .kind = .mods, .seq = 2, .extra = wanted.max_extra_work + 1 }));
}

test "moderation: the owner and mods hide repositories and ban keys; strangers' moderation is dropped; unhide and unban put back" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const mod = kp(4, 0);
    const alice = kp(2, 0);
    const spammer = kp(2, 9);
    const h = try f.hive(alice, "hive");
    const other = try f.hive(kp(2, 1), "other");
    var s = try f.apply(empty, try std.mem.concat(a, u8, &.{ try f.want(alice, h, 1), try f.want(spammer, h, 1), try f.want(spammer, other, 1), try f.want(kp(2, 1), other, 1) }));
    try testing.expectEqual(@as(usize, 4), (try f.lines(s)).len);
    // a stranger's ban is kept out
    const stranger_ban = try f.line(kp(5, 0), .{ .kind = .ban, .signer = pk(kp(5, 0)), .key = pk(spammer), .seq = 1 });
    try testing.expectEqualStrings(s, try f.apply(s, stranger_ban));
    // the owner names a mod; the mod bans the spammer: every post it signs goes, in this shard
    s = try f.apply(s, try f.line(f.owner, .{ .kind = .mods, .seq = 1, .mods = &.{pk(mod)} }));
    s = try f.apply(s, try f.line(mod, .{ .kind = .ban, .signer = pk(mod), .key = pk(spammer), .seq = 1 }));
    var posts: usize = 0;
    for (try f.lines(s)) |r| if (r.body.isPost()) {
        posts += 1;
        try testing.expect(!std.mem.eql(u8, &r.body.signer, &pk(spammer)));
    };
    try testing.expectEqual(@as(usize, 2), posts);
    // the owner hides alice's repository: its posts go; unhide puts them back (the records were kept: a re-sync in practice)
    const hide = try f.line(f.owner, .{ .kind = .hide, .signer = pk(f.owner), .hive = h, .seq = 1 });
    const hidden = try f.apply(s, hide);
    try testing.expect(!f.has(hidden, try f.want(alice, h, 1)));
    try f.valid(hidden);
    const unhide = try f.line(f.owner, .{ .kind = .unhide, .signer = pk(f.owner), .hive = h, .seq = 2 });
    const back = try f.apply(try f.apply(hidden, unhide), try f.want(alice, h, 1));
    try testing.expect(f.has(back, try f.want(alice, h, 1)));
    // banning a repository's owner drops every post for its repositories, whoever signed them
    const s2 = try f.apply(back, try f.line(mod, .{ .kind = .ban, .signer = pk(mod), .key = pk(alice), .seq = 1 }));
    for (try f.lines(s2)) |r| if (r.body.isPost()) try testing.expect(!std.mem.eql(u8, r.body.hive[0..32], &pk(alice)));
    // the mods line signs the generation: the same line serves next period's shard
    const next = wanted.shardParams(pk(f.owner), 693, 1, 0);
    const mods_line = try f.line(f.owner, .{ .kind = .mods, .seq = 1, .mods = &.{pk(mod)} });
    try testing.expect((try t.update(Self, &next, empty, &.{.{ .delta = mods_line }})) == .ok);
}

test "caps: 4 signers a repository (the owner's first), 16 repositories an owner key (the owner's own posts first)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const alice = kp(2, 0);
    const h = try f.hive(alice, "hive");
    // 6 strangers and the owner post for one repository: the owner's stays, and 3 others
    var all: std.ArrayList(u8) = .empty;
    for (0..6) |i| try all.appendSlice(a, try f.want(kp(6, i), h, 1));
    const own = try f.want(alice, h, 1);
    try all.appendSlice(a, own);
    const s = try f.apply(empty, all.items);
    try testing.expectEqual(@as(usize, wanted.max_signers), (try f.lines(s)).len);
    try testing.expect(f.has(s, own));
    // a stranger makes up 20 repositories under alice's key; alice's own real one stays among the 16
    var made_up: std.ArrayList(u8) = .empty;
    for (0..20) |i| try made_up.appendSlice(a, try f.want(kp(7, 0), try f.hive(alice, try std.fmt.allocPrint(a, "fake{d}", .{i})), 1));
    const s2 = try f.apply(s, made_up.items);
    try testing.expect(f.has(s2, own));
    var hives: std.StringHashMapUnmanaged(void) = .empty;
    for (try f.lines(s2)) |r| try hives.put(a, r.body.hive, {});
    try testing.expectEqual(@as(usize, wanted.max_per_owner), hives.count());
    try f.valid(s2);
}

test "any order gives the same state; repeats change nothing" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const mod = kp(4, 0);
    var items: std.ArrayList([]const u8) = .empty;
    try items.append(a, try f.line(f.owner, .{ .kind = .mods, .seq = 1, .mods = &.{pk(mod)} }));
    for (0..6) |i| {
        const owner = kp(2, i);
        const h = try f.hive(owner, "hive");
        try items.append(a, try f.want(owner, h, 1));
        try items.append(a, try f.want(kp(6, i), h, 1));
        if (i % 2 == 0) try items.append(a, try f.line(owner, .{ .kind = .unwant, .hive = h, .signer = pk(owner), .seq = 1 }));
    }
    try items.append(a, try f.line(mod, .{ .kind = .hide, .signer = pk(mod), .hive = try f.hive(kp(2, 1), "hive"), .seq = 1 }));
    try items.append(a, try f.line(mod, .{ .kind = .ban, .signer = pk(mod), .key = pk(kp(6, 3)), .seq = 1 }));
    try items.append(a, try f.line(mod, .{ .kind = .unban, .signer = pk(mod), .key = pk(kp(6, 4)), .seq = 1 }));
    var want: ?[]const u8 = null;
    var prng: std.Random.DefaultPrng = .init(0x5eed);
    for (0..6) |round| {
        prng.random().shuffle([]const u8, items.items);
        var s: []const u8 = empty;
        if (round % 2 == 0) {
            // one at a time: send everything again until nothing changes, as peers that kept
            // them would (a mod's record before the mods line naming them is dropped, as the
            // meadow shard's)
            var last: []const u8 = "";
            while (!std.mem.eql(u8, last, s)) {
                last = s;
                for (items.items) |d| s = try f.apply(s, d);
            }
        } else {
            s = try f.apply(s, try std.mem.concat(a, u8, items.items[0 .. items.items.len / 2]));
            s = try f.apply(s, try std.mem.concat(a, u8, items.items));
            s = try f.apply(s, try std.mem.concat(a, u8, items.items));
        }
        // repeats change nothing
        try testing.expectEqualStrings(s, try f.apply(s, try std.mem.concat(a, u8, items.items[0..3])));
        if (want) |w| try testing.expectEqualStrings(w, s) else want = s;
    }
    try f.valid(want.?);
}

test "past 512 posts: the lowest work hashes stay, the meadow owner's and mods' own first; unwants only in the room left" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const mod = kp(4, 0);
    // posts by their repositories' owners: 1 repository each, so only the budget trims
    var recs: std.ArrayList(Record) = .empty;
    var lines: std.ArrayList([]const u8) = .empty;
    for (0..wanted.max_posts + 4) |i| {
        const owner = kp(8, i);
        const l = try f.want(owner, try f.hive(owner, "r"), 1);
        try lines.append(a, l);
        try recs.append(a, try wanted.parseLine(a, &f.params, std.mem.trimEnd(u8, l, "\n")));
    }
    const p = try wanted.checkParams(&f.params);
    const full = try wanted.serialize(a, try wanted.normalize(a, p, recs.items));
    try testing.expectEqual(@as(usize, wanted.max_posts), (try f.lines(full)).len);
    try f.valid(full);
    // the mods' own post stays in a full budget, whatever its rank
    const mods_line = try f.line(f.owner, .{ .kind = .mods, .seq = 1, .mods = &.{pk(mod)} });
    const mod_post = try f.want(mod, try f.hive(mod, "mine"), 1);
    const s = try f.apply(full, try std.mem.concat(a, u8, &.{ mods_line, mod_post }));
    try testing.expect(f.has(s, mod_post));
    try testing.expectEqual(@as(usize, wanted.max_posts + 1), (try f.lines(s)).len); // the posts, and the mods line
    // a stranger's unwant takes no post's place
    const stranger_unwant = try f.line(kp(9, 0), .{ .kind = .unwant, .hive = try f.hive(kp(9, 0), "x"), .signer = pk(kp(9, 0)), .seq = 1 });
    try testing.expectEqualStrings(s, try f.apply(s, stranger_unwant));
    // two halves in either order: the same full state
    const half = lines.items.len / 2;
    const one = try f.apply(try f.apply(empty, try std.mem.concat(a, u8, lines.items[0..half])), try std.mem.concat(a, u8, lines.items[half..]));
    const two = try f.apply(try f.apply(empty, try std.mem.concat(a, u8, lines.items[half..])), try std.mem.concat(a, u8, lines.items[0..half]));
    try testing.expectEqualStrings(full, one);
    try testing.expectEqualStrings(full, two);
}

test "cost guards: more lines than a full state, or a call past a full state's new records, refused before signatures" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    // max_lines + 1 lines of an unparsed junk shape: refused by count before anything else
    var junk: std.ArrayList(u8) = .empty;
    try junk.appendSlice(a, empty);
    for (0..wanted.max_lines + 2) |_| try junk.appendSlice(a, "x\n");
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &f.params, junk.items, .{})).ok);
    try testing.expect((try t.update(Self, &f.params, empty, &.{.{ .delta = junk.items[empty.len..] }})) == .err);
    // a part past max_update bytes: refused unread
    const big = try a.alloc(u8, wanted.max_update + 1);
    @memset(big, 'x');
    try testing.expect((try t.update(Self, &f.params, empty, &.{.{ .delta = big }})) == .err);
}

test "only canonical states: sorted, one record a (hive, signer), winners only" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const alice = kp(2, 0);
    const h = try f.hive(alice, "hive");
    const x1 = try f.want(alice, h, 1);
    const x2 = try f.want(alice, h, 2);
    const y = try f.want(kp(2, 1), try f.hive(kp(2, 1), "hive"), 1);
    const good = try f.apply(empty, try std.mem.concat(a, u8, &.{ x1, x2, y }));
    try f.valid(good);
    const sorted_pair: [2][]const u8 = if (std.mem.order(u8, x2, y) == .lt) .{ x2, y } else .{ y, x2 };
    for ([_][]const u8{
        try std.mem.concat(a, u8, &.{ empty, x1, x2 }), // two records of one (hive, signer)
        try std.mem.concat(a, u8, &.{ empty, sorted_pair[1], sorted_pair[0] }), // unsorted
        try std.mem.concat(a, u8, &.{ empty, y[0 .. y.len - 1] }), // no final newline
        "hive-ci-wanted-v2\n",
        "hello",
    }) |bad| try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &f.params, bad, .{})).ok);
}

test "peers catch up with summaries and deltas" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const alice = kp(2, 0);
    const h = try f.hive(alice, "hive");
    const ahead = try f.apply(empty, try std.mem.concat(a, u8, &.{ try f.want(alice, h, 2), try f.want(kp(2, 1), try f.hive(kp(2, 1), "x"), 1) }));
    var behind = try f.apply(empty, try f.want(alice, h, 1));
    const delta = (try t.delta(Self, &f.params, ahead, (try t.summarize(Self, &f.params, behind)).ok)).ok;
    behind = try f.apply(behind, delta);
    try testing.expectEqualStrings(ahead, behind);
    try testing.expectEqual(@as(usize, 0), (try t.delta(Self, &f.params, ahead, (try t.summarize(Self, &f.params, behind)).ok)).ok.len);
}

test {
    _ = wanted;
}
