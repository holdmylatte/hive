//! The profile contract: a person's name, bio and avatar hue (HV-10).
//!
//! Parameters: the person's Ed25519 public key (32 bytes).
//!
//! State: "hive-profile-v1\n" followed by at most one record line:
//!
//!     profile <version> <about> <sig>
//!
//! version  decimal, from 1; the highest wins (ties: the smaller line)
//! about    "-" (no profile) or base64 (standard) of UTF-8 JSON, at most
//!          2048 characters: {"name", "bio", "hue", "avatar"}. Not read here: the page
//!          checks the fields (web/profile.js) and shows a name only next to
//!          its key, since anyone can call themselves anything.
//!
//! The signature covers "hive-v1 profile <params hex>\n" followed by the
//! line up to the space before the signature, and must verify with the
//! params key: what the keeper signs for contract type "profile"
//! (keeper.zig), so only the key's owner sets their profile.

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

pub const header = "hive-profile-v1";
pub const contract_type = "profile";
pub const max_about = 2048;

const empty_state = header ++ "\n";

pub const Profile = struct {
    version: u64,
    /// Base64 of a JSON object; "" for none.
    about: []const u8 = "",
};

pub const Record = struct {
    profile: Profile,
    sig: records.Sig,
    line: []const u8,

    pub fn unsigned(r: Record) []const u8 {
        return r.line[0 .. r.line.len - 1 - sig_hex_len];
    }
};

pub fn formatBody(gpa: Allocator, p: Profile) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "profile {d} {s}", .{ p.version, if (p.about.len == 0) "-" else p.about });
}

pub fn signedMessage(gpa: Allocator, params: []const u8, unsigned_part: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s} {s} {x}\n{s}", .{ records.domain, contract_type, params, unsigned_part });
}

pub fn sign(gpa: Allocator, key_pair: Ed25519.KeyPair, p: Profile) ![]u8 {
    try check(p);
    const unsigned_part = try formatBody(gpa, p);
    const pk = key_pair.public_key.toBytes();
    const sig = try key_pair.sign(try signedMessage(gpa, &pk, unsigned_part), null);
    return std.fmt.allocPrint(gpa, "{s} {x}", .{ unsigned_part, &sig.toBytes() });
}

pub fn verify(gpa: Allocator, key: Key, rec: Record) Allocator.Error!bool {
    const msg = try signedMessage(gpa, &key, rec.unsigned());
    defer gpa.free(msg);
    ed25519.verifyStrict(rec.sig, key, &.{msg}) catch return false;
    return true;
}

pub fn check(p: Profile) error{InvalidRecord}!void {
    if (p.version == 0 or p.version > records.max_int or p.about.len > max_about) return error.InvalidRecord;
    if (p.about.len == 0) return;
    if (p.about.len % 4 != 0) return error.InvalidRecord;
    for (p.about) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '+' or ch == '/' or ch == '=')) return error.InvalidRecord;
    var buf: [max_about]u8 = undefined;
    const n = std.base64.standard.Decoder.calcSizeForSlice(p.about) catch return error.InvalidRecord;
    std.base64.standard.Decoder.decode(buf[0..n], p.about) catch return error.InvalidRecord;
}

pub fn parseLine(gpa: Allocator, line: []const u8) error{ InvalidRecord, OutOfMemory }!Record {
    if (line.len < sig_hex_len + 2 or line.len > max_about + 64 + sig_hex_len or line[line.len - sig_hex_len - 1] != ' ') return error.InvalidRecord;
    var sig: records.Sig = undefined;
    const sig_hex = line[line.len - sig_hex_len ..];
    _ = std.fmt.hexToBytes(&sig, sig_hex) catch return error.InvalidRecord;
    if (!std.mem.eql(u8, sig_hex, &std.fmt.bytesToHex(sig, .lower))) return error.InvalidRecord;
    const text = line[0 .. line.len - sig_hex_len - 1];
    var it = std.mem.splitScalar(u8, text, ' ');
    if (!std.mem.eql(u8, it.next().?, "profile")) return error.InvalidRecord;
    const version = try records.int(it.next());
    const about_field = it.next() orelse return error.InvalidRecord;
    if (it.next() != null) return error.InvalidRecord;
    const p: Profile = .{ .version = version, .about = if (std.mem.eql(u8, about_field, "-")) "" else about_field };
    try check(p);
    const again = try formatBody(gpa, p);
    defer gpa.free(again);
    if (!std.mem.eql(u8, again, text)) return error.InvalidRecord;
    return .{ .profile = p, .sig = sig, .line = line };
}

/// A state's record, or null for an empty profile.
pub fn parseState(gpa: Allocator, state: []const u8) error{ InvalidState, OutOfMemory }!?Record {
    const s = if (state.len == 0) empty_state else state;
    if (!std.mem.startsWith(u8, s, empty_state)) return error.InvalidState;
    return parseLines(gpa, s[empty_state.len..]) catch |err| switch (err) {
        error.InvalidRecord => error.InvalidState,
        error.OutOfMemory => error.OutOfMemory,
    };
}

/// At most one line, ending in '\n'; "" for none.
fn parseLines(gpa: Allocator, text: []const u8) error{ InvalidRecord, OutOfMemory }!?Record {
    if (text.len == 0) return null;
    if (text[text.len - 1] != '\n' or std.mem.indexOfScalar(u8, text, '\n') != text.len - 1) return error.InvalidRecord;
    return try parseLine(gpa, text[0 .. text.len - 1]);
}

/// The record that wins: the higher version, then the smaller line.
fn newer(a: ?Record, b: Record) Record {
    const x = a orelse return b;
    if (b.profile.version != x.profile.version) return if (b.profile.version > x.profile.version) b else x;
    return if (std.mem.order(u8, b.line, x.line) == .lt) b else x;
}

fn serialize(gpa: Allocator, rec: ?Record) ![]u8 {
    const r = rec orelse return gpa.dupe(u8, empty_state);
    return std.fmt.allocPrint(gpa, "{s}{s}\n", .{ empty_state, r.line });
}

// ---- the contract functions ---------------------------------------------------------

fn keyOf(c: *freenet.Contract) error{ContractFailed}!Key {
    if (c.parameters.len != 32) return c.fail("parameters must be a 32-byte public key");
    return c.parameters[0..32].*;
}

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    const key = try keyOf(c);
    const rec = parseState(c.allocator, state) catch |err| switch (err) {
        error.InvalidState => return .invalid,
        else => |e| return e,
    };
    if (rec) |r| if (!try verify(c.allocator, key, r)) return .invalid;
    return if (std.mem.eql(u8, try serialize(c.allocator, rec), if (state.len == 0) empty_state else state)) .valid else .invalid;
}

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    const key = try keyOf(c);
    const gpa = c.allocator;
    var best = parseState(gpa, state) catch return error.InvalidState;
    while (try updates.next()) |u| {
        var incoming: [2]?Record = .{ null, null };
        switch (u) {
            .state => |x| incoming[0] = parseState(gpa, x) catch return error.InvalidUpdate,
            .delta => |d| incoming[0] = parseLines(gpa, d) catch return error.InvalidDelta,
            .state_and_delta => |x| {
                incoming[0] = parseState(gpa, x.state) catch return error.InvalidUpdate;
                incoming[1] = parseLines(gpa, x.delta) catch return error.InvalidDelta;
            },
            else => return c.fail("profiles have no related contracts"),
        }
        for (incoming) |maybe| {
            const r = maybe orelse continue;
            if (best != null and std.mem.eql(u8, best.?.line, r.line)) continue;
            if (!try verify(gpa, key, r)) return c.fail("bad signature");
            best = newer(best, r);
        }
    }
    return .{ .new_state = try serialize(gpa, best) };
}

/// BLAKE3 of the record's line; empty for no profile.
pub fn summarizeState(c: *freenet.Contract, state: []const u8) ![]const u8 {
    const rec = try parseState(c.allocator, state) orelse return "";
    return try c.allocator.dupe(u8, &freenet.types.blake3(&.{rec.line}));
}

/// The record, unless the summary is of the same line.
pub fn getStateDelta(c: *freenet.Contract, state: []const u8, summary: []const u8) ![]const u8 {
    const rec = try parseState(c.allocator, state) orelse return "";
    if (std.mem.eql(u8, summary, &freenet.types.blake3(&.{rec.line}))) return "";
    return std.fmt.allocPrint(c.allocator, "{s}\n", .{rec.line});
}

// ---- tests ------------------------------------------------------------------------------

const t = freenet.testing;
const testing = std.testing;
const Self = @This();

const about_mira = "eyJuYW1lIjoiTWlyYSIsImh1ZSI6NDB9"; // {"name":"Mira","hue":40}
const about_juno = "eyJuYW1lIjoiSnVubyJ9"; // {"name":"Juno"}

fn signed(a: Allocator, kp: Ed25519.KeyPair, version: u64, about: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s}\n", .{try sign(a, kp, .{ .version = version, .about = about })});
}

fn apply(params: []const u8, state: []const u8, delta: []const u8) ![]const u8 {
    return switch (try t.update(Self, params, state, &.{.{ .delta = delta }})) {
        .ok => |ok| ok.new_state,
        .err => error.TestUnexpectedResult,
    };
}

test "a profile round-trips; only its key signs it" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const mira = records.testKeyPair(1);
    const juno = records.testKeyPair(2);
    const pk = mira.public_key.toBytes();

    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, &pk, empty_state, .{})).ok);
    const s = try apply(&pk, empty_state, try signed(a, mira, 1, about_mira));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, &pk, s, .{})).ok);
    try testing.expectEqualStrings(about_mira, (try parseState(a, s)).?.profile.about);

    // juno signs a profile for mira's key: refused, and invalid as a state
    const forged = try signed(a, juno, 9, about_juno);
    try testing.expectEqualStrings("bad signature", (try t.update(Self, &pk, s, &.{.{ .delta = forged }})).err.invalid_update_with_info);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &pk, try std.mem.concat(a, u8, &.{ empty_state, forged }), .{})).ok);
    // a cleared profile is a record too
    const cleared = try apply(&pk, s, try signed(a, mira, 2, ""));
    try testing.expectEqualStrings("", (try parseState(a, cleared)).?.profile.about);
}

test "the highest version wins, in any order" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const mira = records.testKeyPair(1);
    const pk = mira.public_key.toBytes();
    const v1 = try signed(a, mira, 1, about_juno);
    const v2 = try signed(a, mira, 2, about_mira);
    const v3a = try signed(a, mira, 3, about_juno);
    const v3b = try signed(a, mira, 3, about_mira);
    const items = [_][]const u8{ v1, v2, v3a, v3b };
    var prng: std.Random.DefaultPrng = .init(0x9f);
    var first: ?[]const u8 = null;
    var order = items;
    for (0..20) |_| {
        prng.random().shuffle([]const u8, &order);
        var s: []const u8 = empty_state;
        for (order) |d| s = try apply(&pk, s, d);
        if (first) |want| try testing.expectEqualStrings(want, s) else first = s;
    }
    const want = if (std.mem.order(u8, v3a, v3b) == .lt) v3a else v3b;
    try testing.expectEqualStrings(try std.mem.concat(a, u8, &.{ empty_state, want }), first.?);
    // an older one arriving later changes nothing
    try testing.expectEqualStrings(first.?, try apply(&pk, first.?, v2));
}

test "only canonical, bounded records parse" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sig = records.repeat("0", sig_hex_len);
    _ = try parseLine(a, "profile 1 " ++ about_mira ++ " " ++ sig);
    _ = try parseLine(a, "profile 7 - " ++ sig);
    const big = try a.alloc(u8, max_about + 4);
    @memset(big, 'Q');
    for ([_][]const u8{
        "profile 0 - " ++ sig, // version 0
        "profile 01 - " ++ sig,
        "profile 1 not!base64 " ++ sig,
        "profile 1 eyJ " ++ sig,
        "profile 1 " ++ about_mira ++ " x " ++ sig,
        "meta 1 - - - " ++ sig,
        try std.mem.concat(a, u8, &.{ "profile 1 ", big, " ", sig }),
    }) |l| try testing.expectError(error.InvalidRecord, parseLine(a, l));
    // two lines, or a missing final newline, aren't a state
    const mira = records.testKeyPair(1);
    const pk = mira.public_key.toBytes();
    const l1 = try signed(a, mira, 1, about_mira);
    const l2 = try signed(a, mira, 2, about_mira);
    for ([_][]const u8{ try std.mem.concat(a, u8, &.{ empty_state, l1, l2 }), try std.mem.concat(a, u8, &.{ empty_state, l1[0 .. l1.len - 1] }), "hello" }) |bad|
        try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &pk, bad, .{})).ok);
    try testing.expect((try t.validate(Self, "short", empty_state, .{})) == .err);
}

test "peers catch up with summaries and deltas" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const mira = records.testKeyPair(1);
    const pk = mira.public_key.toBytes();
    const newer_peer = try apply(&pk, empty_state, try signed(a, mira, 4, about_mira));
    var older_peer = try apply(&pk, empty_state, try signed(a, mira, 2, about_juno));
    const summary = (try t.summarize(Self, &pk, older_peer)).ok;
    const delta = (try t.delta(Self, &pk, newer_peer, summary)).ok;
    older_peer = try apply(&pk, older_peer, delta);
    try testing.expectEqualStrings(newer_peer, older_peer);
    try testing.expectEqual(@as(usize, 0), (try t.delta(Self, &pk, newer_peer, (try t.summarize(Self, &pk, older_peer)).ok)).ok.len);
}

test "numbers are at most 2^53 − 1: the page reads them exactly (HV-42)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const mira = records.testKeyPair(1);
    const pk = mira.public_key.toBytes();
    const kept = try apply(&pk, empty_state, try signed(a, mira, records.max_int, about_mira));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, &pk, kept, .{})).ok);
    try testing.expectError(error.InvalidRecord, sign(a, mira, .{ .version = records.max_int + 1, .about = about_mira }));
    for ([_]u64{ records.max_int + 1, std.math.maxInt(u64) }) |version| {
        const unsigned_part = try formatBody(a, .{ .version = version, .about = about_mira });
        const sig = try mira.sign(try signedMessage(a, &pk, unsigned_part), null);
        const raw = try std.fmt.allocPrint(a, "{s} {x}\n", .{ unsigned_part, &sig.toBytes() });
        try testing.expect((try t.update(Self, &pk, empty_state, &.{.{ .delta = raw }})) == .err);
        try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &pk, try std.mem.concat(a, u8, &.{ empty_state, raw }), .{})).ok);
    }
}
