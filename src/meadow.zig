//! The meadow contract: a directory where hives can be found (HV-16; DESIGN.md,
//! "Meadow"). It's the only shared piece of Hive, and optional.
//!
//! Parameters pick the meadow:
//!
//!     0x00 ‖ series (1 byte)        the open meadow: any hive's owner lists it,
//!                                   with proof of work. Pages use series 0; a
//!                                   flooded or full meadow moves on to the next.
//!     0x01 ‖ curator key (32 bytes) a curated meadow: only the curator adds and
//!                                   removes hives. Anyone can run one.
//!
//! State: "hive-meadow-v1\n" followed by at most `max_hives` record lines,
//! each ending in '\n', sorted by hive (one line per hive). Records:
//!
//!     list <hive> <seq> <nonce> <about> <sig>      open meadow, by the hive's owner
//!     unlist <hive> <seq> <nonce> <sig>            open meadow, by the hive's owner
//!     include <hive> <seq> <about> <sig>           curated meadow, by the curator
//!     exclude <hive> <seq> <sig>                   curated meadow, by the curator
//!
//! hive    the hive's params in hex (owner key ‖ name, records.zig).
//! seq     decimal, from 1. Per hive the highest seq wins; at the same seq an
//!         unlist (exclude) wins over a list (include), then the smaller line.
//!         So taking a hive out can't be undone by its old listing arriving
//!         later, in any order, and listing it again is a higher seq. The
//!         unlist stays as a tombstone for the same reason (as honey's).
//! nonce   decimal: what the owner varied for the proof of work. In the open
//!         meadow every record's work hash, BLAKE3 of the meadow's params ‖
//!         its unsigned part (the line up to the space before the
//!         signature), starts with `open_difficulty` zero bits, unlists too:
//!         they take room as well. The params are in it (HV-45) so work done
//!         for one series doesn't count in another: moving to the next series
//!         after a flood makes a flooder do the work again.
//! about   base64 (standard) of short UTF-8 JSON, not read here: the page's
//!         listing (description, topics, default branch, archived, moved_to;
//!         web/meadow.js). At most `max_about` characters.
//!
//! The signature covers "hive-v1 meadow <params hex>\n" followed by the
//! unsigned part: what the keeper signs for contract type "meadow"
//! (keeper.zig asks first for list and include: they make a public statement
//! with the user's key), so a record can't be replayed in another meadow.
//!
//! **Spam.** Anyone can make keys and hives, so the open meadow makes each
//! record cost work: about 2^20 BLAKE3 hashes on average, about 4 s in a page
//! on a laptop (280k hashes/s measured in JavaScriptCore; slower phones take
//! several times that), while checking one is a single hash. Caps keep the state bounded:
//!
//! 1. at most `max_per_owner` hives per owner key (open meadow only);
//! 2. at most `max_hives` hives in all.
//!
//! Both keep the hives with the lowest rank, BLAKE3 of the hive's params:
//! a property of the hive, not of its record, so the merge is a pure function
//! of every record seen, in any order (a hive evicted once stays evicted
//! under any superset; a cap that refused newcomers once full would depend
//! on arrival order instead). A hive's rank can't be chosen without grinding
//! keys or names, itself work. When a flood fills the open meadow, pages move
//! to the next series. A curated meadow needs no work: only its curator
//! writes to it, and that is the answer to spam the open meadow can't give.
//!
//! A full state is about 1 MB and 1000 signature checks, as honey's; an
//! update checks only the lines it hasn't seen.

const std = @import("std");
const freenet = @import("freenet");
const records = @import("records.zig");
const ed25519 = @import("ed25519/verify.zig");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Blake3 = std.crypto.hash.Blake3;
const Key = records.Key;
const sig_hex_len = records.sig_hex_len;

comptime {
    freenet.exportContract(@This());
}

pub const header = "hive-meadow-v1";
pub const contract_type = "meadow";
/// Leading zero bits every open-meadow record's id needs; web/meadow.js `DIFFICULTY` must match.
pub const open_difficulty = 20;
/// Most hives kept (tombstones included); web/meadow.js `MAX` must match.
pub const max_hives = 1000;
/// Most hives per owner key in the open meadow (tombstones included).
pub const max_per_owner = 16;
/// Longest `about` (base64 characters, 384 bytes of JSON): the keeper signs fields of at most 512.
pub const max_about = 512;
const max_line = 1200;

const empty_state = header ++ "\n";

pub const Kind = enum { list, unlist, include, exclude };

pub const Body = struct {
    kind: Kind,
    /// The hive's params (owner key ‖ name).
    hive: []const u8,
    seq: u64,
    /// list and unlist only.
    nonce: u64 = 0,
    /// list and include only.
    about: []const u8 = "",

    pub fn on(b: Body) bool {
        return b.kind == .list or b.kind == .include;
    }

    pub fn owner(b: Body) Key {
        return b.hive[0..32].*;
    }
};

pub const Record = struct {
    body: Body,
    sig: records.Sig,
    line: []const u8,
    rank: [32]u8,

    pub fn unsigned(r: Record) []const u8 {
        return r.line[0 .. r.line.len - 1 - sig_hex_len];
    }
};

// ---- parameters ------------------------------------------------------------------

pub const Params = union(enum) { open: u8, curated: Key };

pub fn checkParams(params: []const u8) error{InvalidParams}!Params {
    if (params.len == 2 and params[0] == 0) return .{ .open = params[1] };
    if (params.len == 33 and params[0] == 1) return .{ .curated = params[1..33].* };
    return error.InvalidParams;
}

pub fn openParams(series: u8) [2]u8 {
    return .{ 0, series };
}

pub fn curatedParams(curator: Key) [33]u8 {
    return [1]u8{1} ++ curator;
}

// ---- formatting, work and signing ------------------------------------------------------

pub fn formatBody(gpa: Allocator, b: Body) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    const w = &out.writer;
    (switch (b.kind) {
        .list => w.print("list {x} {d} {d} {s}", .{ b.hive, b.seq, b.nonce, b.about }),
        .unlist => w.print("unlist {x} {d} {d}", .{ b.hive, b.seq, b.nonce }),
        .include => w.print("include {x} {d} {s}", .{ b.hive, b.seq, b.about }),
        .exclude => w.print("exclude {x} {d}", .{ b.hive, b.seq }),
    }) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

/// What a record's proof of work is counted on: BLAKE3 of the meadow's
/// params ‖ the record's unsigned part (HV-45), so work done for one series
/// (or meadow) doesn't count in another. The params are 2 bytes in the open
/// meadow, so the concatenation is unambiguous. web/meadow.js `workId` matches.
pub fn workId(params: []const u8, unsigned_part: []const u8) [32]u8 {
    var h: Blake3 = .init(.{});
    h.update(params);
    h.update(unsigned_part);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

/// Leading zero bits.
pub fn work(id: [32]u8) u32 {
    var n: u32 = 0;
    for (id) |x| {
        if (x != 0) return n + @clz(x);
        n += 8;
    }
    return n;
}

/// A hive's rank for the caps: BLAKE3 of its params (lowest kept).
pub fn rankOf(hive: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Blake3.hash(hive, &out, .{});
    return out;
}

/// The work a record needs in this meadow.
pub fn difficulty(p: Params) u32 {
    return switch (p) {
        .open => open_difficulty,
        .curated => 0,
    };
}

/// `b` with the first nonce (from 0) whose work hash in the meadow `params`
/// has `bits` zero bits.
pub fn stamp(gpa: Allocator, params: []const u8, b: Body, bits: u32) !Body {
    var s = b;
    s.nonce = 0;
    while (true) : (s.nonce += 1) {
        const text = try formatBody(gpa, s);
        defer gpa.free(text);
        if (work(workId(params, text)) >= bits) return s;
    }
}

pub fn signedMessage(gpa: Allocator, params: []const u8, unsigned_part: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s} {s} {x}\n{s}", .{ records.domain, contract_type, params, unsigned_part });
}

pub fn sign(gpa: Allocator, key_pair: Ed25519.KeyPair, params: []const u8, b: Body) ![]u8 {
    const unsigned_part = try formatBody(gpa, b);
    const sig = try key_pair.sign(try signedMessage(gpa, params, unsigned_part), null);
    return std.fmt.allocPrint(gpa, "{s} {x}", .{ unsigned_part, &sig.toBytes() });
}

pub const VerifyError = error{ WrongMeadow, NotEnoughWork, BadSignature, OutOfMemory };

/// The kind fits the meadow, the work, and the signature: the hive's owner's
/// in the open meadow, the curator's in a curated one.
pub fn verify(gpa: Allocator, p: Params, raw_params: []const u8, rec: Record) VerifyError!void {
    const signer: Key = switch (p) {
        .open => blk: {
            if (rec.body.kind != .list and rec.body.kind != .unlist) return error.WrongMeadow;
            if (work(workId(raw_params, rec.unsigned())) < open_difficulty) return error.NotEnoughWork;
            break :blk rec.body.owner();
        },
        .curated => |curator| blk: {
            if (rec.body.kind != .include and rec.body.kind != .exclude) return error.WrongMeadow;
            break :blk curator;
        },
    };
    const msg = try signedMessage(gpa, raw_params, rec.unsigned());
    defer gpa.free(msg);
    ed25519.verifyStrict(rec.sig, signer, &.{msg}) catch return error.BadSignature;
}

// ---- parsing ---------------------------------------------------------------------------

pub const ParseError = error{ InvalidRecord, OutOfMemory };

fn isBase64(s: []const u8) bool {
    if (s.len == 0 or s.len > max_about or s.len % 4 != 0) return false;
    for (s, 0..) |c, i| {
        const ok = std.ascii.isAlphanumeric(c) or c == '+' or c == '/' or (c == '=' and i + 2 >= s.len);
        if (!ok) return false;
    }
    return true;
}

pub fn parseLine(gpa: Allocator, line: []const u8) ParseError!Record {
    if (line.len < sig_hex_len + 2 or line.len > max_line or line[line.len - sig_hex_len - 1] != ' ') return error.InvalidRecord;
    var sig: records.Sig = undefined;
    const sig_hex = line[line.len - sig_hex_len ..];
    _ = std.fmt.hexToBytes(&sig, sig_hex) catch return error.InvalidRecord;
    if (!std.mem.eql(u8, sig_hex, &std.fmt.bytesToHex(sig, .lower))) return error.InvalidRecord;
    const text = line[0 .. line.len - sig_hex_len - 1];
    var it = std.mem.splitScalar(u8, text, ' ');
    const kind = std.meta.stringToEnum(Kind, it.next().?) orelse return error.InvalidRecord;
    const hive_hex = it.next() orelse return error.InvalidRecord;
    if (hive_hex.len % 2 != 0 or hive_hex.len > 2 * (32 + records.max_name)) return error.InvalidRecord;
    const hive = try gpa.alloc(u8, hive_hex.len / 2);
    _ = std.fmt.hexToBytes(hive, hive_hex) catch return error.InvalidRecord;
    _ = records.checkParams(hive) catch return error.InvalidRecord;
    var b: Body = .{ .kind = kind, .hive = hive, .seq = try records.int(it.next()) };
    if (b.seq == 0) return error.InvalidRecord;
    if (kind == .list or kind == .unlist) b.nonce = try records.int(it.next());
    if (kind == .list or kind == .include) {
        b.about = it.next() orelse return error.InvalidRecord;
        if (!isBase64(b.about)) return error.InvalidRecord;
    }
    if (it.next() != null) return error.InvalidRecord;
    const again = try formatBody(gpa, b); // canonical: lowercase hex, no leading zeros
    defer gpa.free(again);
    if (!std.mem.eql(u8, again, text)) return error.InvalidRecord;
    return .{ .body = b, .sig = sig, .line = line, .rank = rankOf(hive) };
}

/// Lines ending in '\n', at most `max_hives` of them.
fn parseLines(gpa: Allocator, text: []const u8) ParseError![]Record {
    var out: std.ArrayList(Record) = .empty;
    if (text.len == 0) return out.items;
    if (text[text.len - 1] != '\n') return error.InvalidRecord;
    var it = std.mem.splitScalar(u8, text[0 .. text.len - 1], '\n');
    while (it.next()) |line| {
        if (out.items.len == max_hives) return error.InvalidRecord;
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

// ---- normalize ---------------------------------------------------------------------------

/// Which of two records of the same hive wins: the higher seq, then the one taking it out, then the smaller line.
fn wins(a: Record, b: Record) bool {
    if (a.body.seq != b.body.seq) return a.body.seq > b.body.seq;
    if (a.body.on() != b.body.on()) return !a.body.on();
    return std.mem.order(u8, a.line, b.line) == .lt;
}

fn lessByHive(_: void, a: Record, b: Record) bool {
    return switch (std.mem.order(u8, a.body.hive, b.body.hive)) {
        .lt => true,
        .gt => false,
        .eq => wins(a, b), // the winner first, so it's the one kept
    };
}

fn lessByRank(_: void, a: Record, b: Record) bool {
    return std.mem.order(u8, &a.rank, &b.rank) == .lt;
}

fn lessByOwnerRank(_: void, a: Record, b: Record) bool {
    return switch (std.mem.order(u8, a.body.hive[0..32], b.body.hive[0..32])) {
        .lt => true,
        .gt => false,
        .eq => lessByRank({}, a, b),
    };
}

/// One record per hive (the winner); in the open meadow at most
/// `max_per_owner` hives per owner; at most `max_hives` in all; the lowest
/// ranks kept; sorted by hive.
pub fn normalize(gpa: Allocator, p: Params, all: []const Record) Allocator.Error![]Record {
    const sorted = try gpa.dupe(Record, all);
    std.mem.sort(Record, sorted, {}, lessByHive);
    var one: std.ArrayList(Record) = .empty;
    for (sorted) |r| {
        if (one.items.len > 0 and std.mem.eql(u8, one.items[one.items.len - 1].body.hive, r.body.hive)) continue;
        try one.append(gpa, r);
    }
    var capped = one.items;
    if (p == .open) {
        std.mem.sort(Record, capped, {}, lessByOwnerRank);
        var kept: std.ArrayList(Record) = .empty;
        var run: usize = 0;
        for (capped, 0..) |r, i| {
            run = if (i > 0 and std.mem.eql(u8, capped[i - 1].body.hive[0..32], r.body.hive[0..32])) run + 1 else 0;
            if (run < max_per_owner) try kept.append(gpa, r);
        }
        capped = kept.items;
    }
    std.mem.sort(Record, capped, {}, lessByRank);
    const out = capped[0..@min(capped.len, max_hives)];
    std.mem.sort(Record, out, {}, lessByHive);
    return out;
}

fn serialize(gpa: Allocator, recs: []const Record) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    out.writer.writeAll(empty_state) catch return error.OutOfMemory;
    for (recs) |r| out.writer.print("{s}\n", .{r.line}) catch return error.OutOfMemory;
    return out.written();
}

// ---- the contract functions ---------------------------------------------------------

fn meadowParams(c: *freenet.Contract) error{ContractFailed}!Params {
    return checkParams(c.parameters) catch c.fail("parameters must be 0x00 and a series byte (the open meadow), or 0x01 and a curator's key");
}

fn verifyOrFail(c: *freenet.Contract, p: Params, r: Record) !void {
    verify(c.allocator, p, c.parameters, r) catch |err| return switch (err) {
        error.WrongMeadow => c.fail(if (p == .open) "the open meadow takes list and unlist records" else "a curated meadow takes include and exclude records"),
        error.NotEnoughWork => c.fail("a record without enough proof of work"),
        error.BadSignature => c.fail("bad signature"),
        error.OutOfMemory => error.OutOfMemory,
    };
}

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    const p = try meadowParams(c);
    const recs = parseState(c.allocator, state) catch |err| switch (err) {
        error.InvalidState => return .invalid,
        else => |e| return e,
    };
    for (recs) |r| verify(c.allocator, p, c.parameters, r) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .invalid,
    };
    const canonical = try serialize(c.allocator, try normalize(c.allocator, p, recs));
    return if (std.mem.eql(u8, canonical, if (state.len == 0) empty_state else state)) .valid else .invalid;
}

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    const p = try meadowParams(c);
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
            else => return c.fail("a meadow has no related contracts"),
        };
        for (incoming) |r| {
            if (known.contains(r.line)) continue;
            try verifyOrFail(c, p, r);
            try known.put(gpa, r.line, {});
            try all.append(gpa, r);
        }
    }
    return .{ .new_state = try serialize(gpa, try normalize(gpa, p, all.items)) };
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

const about_json = "eyJkZXNjcmlwdGlvbiI6ImJlZXMifQ=="; // {"description":"bees"}

fn hiveOf(a: Allocator, kp: Ed25519.KeyPair, name: []const u8) ![]u8 {
    return records.hiveParams(a, kp.public_key.toBytes(), name);
}

/// A signed line with a newline; stamped for the open meadow.
fn signed(a: Allocator, kp: Ed25519.KeyPair, p: []const u8, b: Body) ![]const u8 {
    const body = if (b.kind == .list or b.kind == .unlist) try stamp(a, p, b, open_difficulty) else b;
    return std.fmt.allocPrint(a, "{s}\n", .{try sign(a, kp, p, body)});
}

fn apply(p: []const u8, state: []const u8, delta: []const u8) ![]const u8 {
    return switch (try t.update(Self, p, state, &.{.{ .delta = delta }})) {
        .ok => |ok| ok.new_state,
        .err => error.TestUnexpectedResult,
    };
}

fn onCount(a: Allocator, state: []const u8) !usize {
    var n: usize = 0;
    for (try parseState(a, state)) |r| n += @intFromBool(r.body.on());
    return n;
}

test "an owner lists a hive in the open meadow, updates and unlists it" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = openParams(0);
    const mira = records.testKeyPair(2);
    const hive = try hiveOf(a, mira, "hive");

    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, &p, empty_state, .{})).ok);
    var s = try apply(&p, empty_state, try signed(a, mira, &p, .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json }));
    try testing.expectEqual(@as(usize, 1), try onCount(a, s));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, &p, s, .{})).ok);
    // a newer listing replaces it
    const v2 = try signed(a, mira, &p, .{ .kind = .list, .hive = hive, .seq = 2, .about = "e30=" });
    s = try apply(&p, s, v2);
    try testing.expectEqualStrings(empty_state ++ "", s[0..empty_state.len]);
    try testing.expectEqualStrings(v2, s[empty_state.len..]);
    // unlisted: a tombstone; the old listing again changes nothing
    s = try apply(&p, s, try signed(a, mira, &p, .{ .kind = .unlist, .hive = hive, .seq = 3 }));
    try testing.expectEqual(@as(usize, 0), try onCount(a, s));
    try testing.expectEqual(@as(usize, 1), (try parseState(a, s)).len);
    try testing.expectEqualStrings(s, try apply(&p, s, v2));
    s = try apply(&p, s, try signed(a, mira, &p, .{ .kind = .list, .hive = hive, .seq = 4, .about = about_json }));
    try testing.expectEqual(@as(usize, 1), try onCount(a, s));
}

test "refused: another key's listing, too little work, the wrong kind, another meadow's signature" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = openParams(0);
    const mira = records.testKeyPair(2);
    const juno = records.testKeyPair(3);
    const hive = try hiveOf(a, mira, "hive");

    // juno lists mira's hive
    const forged = try signed(a, juno, &p, .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json });
    try testing.expectEqualStrings("bad signature", (try t.update(Self, &p, empty_state, &.{.{ .delta = forged }})).err.invalid_update_with_info);
    // no work: find a nonce whose id has fewer zero bits than needed
    var lazy: Body = .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json };
    while (work(workId(&p, try formatBody(a, lazy))) >= open_difficulty) lazy.nonce += 1;
    const cheap = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, mira, &p, lazy)});
    try testing.expectEqualStrings("a record without enough proof of work", (try t.update(Self, &p, empty_state, &.{.{ .delta = cheap }})).err.invalid_update_with_info);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &p, try std.mem.concat(a, u8, &.{ empty_state, cheap }), .{})).ok);
    // include belongs to curated meadows
    const inc = try signed(a, mira, &p, .{ .kind = .include, .hive = hive, .seq = 1, .about = about_json });
    try testing.expectEqualStrings("the open meadow takes list and unlist records", (try t.update(Self, &p, empty_state, &.{.{ .delta = inc }})).err.invalid_update_with_info);
    // a listing stamped and signed for series 1 isn't one for series 0: its work doesn't count here
    const p1 = openParams(1);
    const other = try signed(a, mira, &p1, .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json });
    try testing.expectEqualStrings("a record without enough proof of work", (try t.update(Self, &p, empty_state, &.{.{ .delta = other }})).err.invalid_update_with_info);
    // nor is its signature, with work for series 0 (a found nonce, then the series 1 signature)
    const stamped0 = try stamp(a, &p, .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json }, open_difficulty);
    const signed1 = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, mira, &p1, stamped0)});
    try testing.expectEqualStrings("bad signature", (try t.update(Self, &p, empty_state, &.{.{ .delta = signed1 }})).err.invalid_update_with_info);
    // parameters that aren't a meadow's
    try testing.expect((try t.validate(Self, "x", empty_state, .{})) == .err);
    try testing.expect((try t.validate(Self, &[_]u8{ 2, 0 }, empty_state, .{})) == .err);
}

test "work is bound to the meadow (HV-45): a listing stamped for series 0, signed for series 1, is refused there" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p0 = openParams(0);
    const p1 = openParams(1);
    const mira = records.testKeyPair(2);
    const hive = try hiveOf(a, mira, "hive");
    // the flood: stamp once for series 0, then sign the same unsigned line for series 1
    const b = try stamp(a, &p0, .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json }, open_difficulty);
    try testing.expect(work(workId(&p0, try formatBody(a, b))) >= open_difficulty);
    try testing.expect(work(workId(&p1, try formatBody(a, b))) < open_difficulty);
    const in0 = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, mira, &p0, b)});
    const in1 = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, mira, &p1, b)});
    _ = try apply(&p0, empty_state, in0);
    try testing.expectEqualStrings("a record without enough proof of work", (try t.update(Self, &p1, empty_state, &.{.{ .delta = in1 }})).err.invalid_update_with_info);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &p1, try std.mem.concat(a, u8, &.{ empty_state, in1 }), .{})).ok);
    // stamped for series 1, it's kept there
    _ = try apply(&p1, empty_state, try signed(a, mira, &p1, .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json }));
}

test "the work hash: BLAKE3 of params ‖ unsigned part, as web/meadow.js computes it" {
    // web_test.js "meadow proof of work" checks the same value
    const unsigned_part = "unlist " ++ records.repeat("ab", 32) ++ "68697665 1 0";
    const id = workId(&openParams(1), unsigned_part);
    var want: [32]u8 = undefined;
    Blake3.hash(&[_]u8{ 0, 1 } ++ unsigned_part, &want, .{});
    try testing.expectEqualSlices(u8, &want, &id);
    try testing.expectEqualStrings("39abcd7a9c231f3b264e1b17a26c35e95ab496977f47fcacf1f5a3c233c78635", &std.fmt.bytesToHex(id, .lower));
    // not the old work hash, BLAKE3 of the unsigned part alone
    try testing.expect(!std.mem.eql(u8, &id, &workId("", unsigned_part)));
}

test "a curated meadow: only the curator includes and excludes, no work needed" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const curator = records.testKeyPair(9);
    const p = curatedParams(curator.public_key.toBytes());
    const mira = records.testKeyPair(2);
    const hive = try hiveOf(a, mira, "hive");

    var s = try apply(&p, empty_state, try signed(a, curator, &p, .{ .kind = .include, .hive = hive, .seq = 1, .about = about_json }));
    try testing.expectEqual(@as(usize, 1), try onCount(a, s));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, &p, s, .{})).ok);
    // the owner can't include their own hive here, nor list it
    const own = try signed(a, mira, &p, .{ .kind = .include, .hive = try hiveOf(a, mira, "other"), .seq = 1, .about = about_json });
    try testing.expectEqualStrings("bad signature", (try t.update(Self, &p, s, &.{.{ .delta = own }})).err.invalid_update_with_info);
    const listed = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, mira, &p, .{ .kind = .list, .hive = hive, .seq = 2, .about = about_json })});
    try testing.expectEqualStrings("a curated meadow takes include and exclude records", (try t.update(Self, &p, s, &.{.{ .delta = listed }})).err.invalid_update_with_info);
    s = try apply(&p, s, try signed(a, curator, &p, .{ .kind = .exclude, .hive = hive, .seq = 2 }));
    try testing.expectEqual(@as(usize, 0), try onCount(a, s));
}

test "any order gives the same state; repeats change nothing" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const curator = records.testKeyPair(9);
    const p = curatedParams(curator.public_key.toBytes()); // no work: the merge is the same as the open meadow's
    var items: std.ArrayList([]const u8) = .empty;
    for (2..8) |i| {
        const hive = try hiveOf(a, records.testKeyPair(@intCast(i)), "hive");
        try items.append(a, try signed(a, curator, &p, .{ .kind = .include, .hive = hive, .seq = 1, .about = about_json }));
        if (i % 2 == 0) try items.append(a, try signed(a, curator, &p, .{ .kind = .exclude, .hive = hive, .seq = 2 }));
        if (i % 3 == 0) try items.append(a, try signed(a, curator, &p, .{ .kind = .include, .hive = hive, .seq = 2, .about = "e30=" })); // loses to the exclude
        if (i == 6) try items.append(a, try signed(a, curator, &p, .{ .kind = .include, .hive = hive, .seq = 5, .about = "e30=" }));
    }
    var prng: std.Random.DefaultPrng = .init(0x4d);
    var first: ?[]const u8 = null;
    for (0..30) |round| {
        prng.random().shuffle([]const u8, items.items);
        var s: []const u8 = empty_state;
        if (round % 2 == 0) {
            for (items.items) |d| s = try apply(&p, s, d);
        } else {
            s = try apply(&p, s, try std.mem.concat(a, u8, items.items[0 .. items.items.len / 2]));
            s = try apply(&p, s, try std.mem.concat(a, u8, items.items));
        }
        if (first) |want| try testing.expectEqualStrings(want, s) else first = s;
    }
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, &p, first.?, .{})).ok);
    // hives 2..7: 2 and 4 excluded, 6 included again at 5; 3, 5, 7 included
    try testing.expectEqual(@as(usize, 4), try onCount(a, first.?));
}

fn fakeRecord(a: Allocator, kp: Ed25519.KeyPair, p: []const u8, name: []const u8) !Record {
    // signed, not stamped: normalize doesn't check work
    const line = try sign(a, kp, p, .{ .kind = .include, .hive = try hiveOf(a, kp, name), .seq = 1, .about = about_json });
    return parseLine(a, line);
}

test "caps keep the lowest ranks, per owner and in all, in any order" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const open = checkParams(&openParams(0)) catch unreachable;
    const p = openParams(0);
    // one owner with more than max_per_owner hives
    const mira = records.testKeyPair(2);
    var mine: std.ArrayList(Record) = .empty;
    for (0..max_per_owner + 5) |i| try mine.append(a, try fakeRecord(a, mira, &p, try std.fmt.allocPrint(a, "h{d}", .{i})));
    const kept = try normalize(a, open, mine.items);
    try testing.expectEqual(@as(usize, max_per_owner), kept.len);
    var ranks: std.ArrayList([32]u8) = .empty;
    for (mine.items) |r| try ranks.append(a, r.rank);
    std.mem.sort([32]u8, ranks.items, {}, struct {
        fn f(_: void, x: [32]u8, y: [32]u8) bool {
            return std.mem.order(u8, &x, &y) == .lt;
        }
    }.f);
    for (kept) |r| try testing.expect(std.mem.order(u8, &r.rank, &ranks.items[max_per_owner - 1]) != .gt);

    // many owners: the total cap, and halves merged either way give the same
    var many: std.ArrayList(Record) = .empty;
    for (0..max_hives + 30) |i| {
        var seed: [32]u8 = @splat(0);
        std.mem.writeInt(u32, seed[0..4], @intCast(i + 1), .little);
        const kp = Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
        try many.append(a, try fakeRecord(a, kp, &p, "hive"));
    }
    try many.appendSlice(a, mine.items);
    const all = try normalize(a, open, many.items);
    try testing.expectEqual(@as(usize, max_hives), all.len);
    const half = many.items.len / 2;
    const s1 = try normalize(a, open, many.items[half..]);
    const s2 = try normalize(a, open, many.items[0..half]);
    const want = try serialize(a, all);
    try testing.expectEqualStrings(want, try serialize(a, try normalize(a, open, try std.mem.concat(a, Record, &.{ s1, s2 }))));
    try testing.expectEqualStrings(want, try serialize(a, try normalize(a, open, try std.mem.concat(a, Record, &.{ s2, many.items[half..] }))));
}

test "only canonical records and states parse" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sig = records.repeat("0", sig_hex_len);
    const hive = records.repeat("ab", 32) ++ "68697665"; // key ‖ "hive"
    _ = try parseLine(a, "list " ++ hive ++ " 1 0 " ++ about_json ++ " " ++ sig);
    _ = try parseLine(a, "unlist " ++ hive ++ " 2 77 " ++ sig);
    _ = try parseLine(a, "include " ++ hive ++ " 1 " ++ about_json ++ " " ++ sig);
    _ = try parseLine(a, "exclude " ++ hive ++ " 1 " ++ sig);
    for ([_][]const u8{
        "list " ++ hive ++ " 0 0 " ++ about_json ++ " " ++ sig, // seq 0
        "list " ++ hive ++ " 01 0 " ++ about_json ++ " " ++ sig,
        "list " ++ hive ++ " 1 0 eyJ " ++ sig, // base64 length
        "list " ++ hive ++ " 1 0 a!b= " ++ sig,
        "list " ++ hive ++ " 1 0 " ++ sig, // no about
        "list " ++ records.repeat("AB", 32) ++ "68697665 1 0 " ++ about_json ++ " " ++ sig, // uppercase
        "list " ++ records.repeat("ab", 32) ++ " 1 0 " ++ about_json ++ " " ++ sig, // no name
        "exclude " ++ hive ++ " 1 x " ++ sig,
        "star " ++ hive ++ " 1 " ++ sig,
        "include " ++ hive ++ " 1 " ++ records.repeat("A", max_about + 4) ++ " " ++ sig,
    }) |l| try testing.expectError(error.InvalidRecord, parseLine(a, l));
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &openParams(0), "hello", .{})).ok);
}

test "peers catch up with summaries and deltas" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const curator = records.testKeyPair(9);
    const p = curatedParams(curator.public_key.toBytes());
    const h = [_][]u8{ try hiveOf(a, records.testKeyPair(2), "a"), try hiveOf(a, records.testKeyPair(3), "b"), try hiveOf(a, records.testKeyPair(4), "c") };
    const ahead = try apply(&p, empty_state, try std.mem.concat(a, u8, &.{
        try signed(a, curator, &p, .{ .kind = .include, .hive = h[0], .seq = 1, .about = about_json }),
        try signed(a, curator, &p, .{ .kind = .exclude, .hive = h[1], .seq = 2 }),
        try signed(a, curator, &p, .{ .kind = .include, .hive = h[2], .seq = 1, .about = about_json }),
    }));
    var behind = try apply(&p, empty_state, try signed(a, curator, &p, .{ .kind = .include, .hive = h[1], .seq = 1, .about = about_json }));
    const delta = (try t.delta(Self, &p, ahead, (try t.summarize(Self, &p, behind)).ok)).ok;
    behind = try apply(&p, behind, delta);
    try testing.expectEqualStrings(ahead, behind);
}

test "numbers are at most 2^53 − 1: the page reads them exactly (HV-42)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const curator = records.testKeyPair(9);
    const p = curatedParams(curator.public_key.toBytes());
    const hive = try hiveOf(a, records.testKeyPair(2), "hive");
    const kept = try apply(&p, empty_state, try signed(a, curator, &p, .{ .kind = .include, .hive = hive, .seq = records.max_int, .about = about_json }));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, &p, kept, .{})).ok);
    for ([_]u64{ records.max_int + 1, std.math.maxInt(u64) }) |seq| {
        const line = try signed(a, curator, &p, .{ .kind = .include, .hive = hive, .seq = seq, .about = about_json });
        try testing.expect((try t.update(Self, &p, empty_state, &.{.{ .delta = line }})) == .err);
        try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &p, try std.mem.concat(a, u8, &.{ empty_state, line }), .{})).ok);
    }
    // a nonce (the open meadow's work) has the same limit
    const sig = records.repeat("0", sig_hex_len);
    const hex = try std.fmt.allocPrint(a, "{x}", .{hive});
    _ = try parseLine(a, try std.mem.concat(a, u8, &.{ "unlist ", hex, " 1 9007199254740991 ", sig }));
    try testing.expectError(error.InvalidRecord, parseLine(a, try std.mem.concat(a, u8, &.{ "unlist ", hex, " 1 9007199254740992 ", sig })));
}
