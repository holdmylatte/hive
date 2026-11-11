//! The meadow-shard contract: one shard of a sharded public meadow (HV-77;
//! DESIGN.md, "Meadow shards"). The moderated meadow (src/meadow.zig, frozen)
//! holds at most 1000 hives in one contract, which the node re-checks whole on
//! every update; a sharded meadow spreads owners over N of these, each with
//! the same cost as a full meadow, so N shards hold N times as much.
//!
//! Parameters (38 bytes):
//!
//!     0x03 ‖ owner key (32) ‖ series (1) ‖ shard count (2, big-endian)
//!          ‖ shard index (2, big-endian)
//!
//! owner   the meadow's owner: names the mods, moderates, moves a shard.
//! series  per shard: a flooded shard moves to its next series alone (the
//!         owner's `moved` record in the old one points there).
//! count   the shards in this generation (1 to 65535; 16 for the first, then
//!         32, 64…: a new generation is the same code with other params).
//! index   this shard, below count.
//!
//! An owner key belongs to one shard of a generation: `shardOf(key, count)`,
//! the first 4 bytes of BLAKE3(key) as a big-endian u32, mod count. A
//! listing, hide or ban whose owner key (the hive's owner, or the banned key)
//! belongs to another shard is refused, so everything about one owner lives
//! in one shard: a ban is one record, and every rule is checked here alone.
//!
//! State: "hive-meadow-shard-v1\n" followed by record lines, each ending in
//! '\n': the `mods` record (if any), the `moved` record (if any), the
//! moderation records sorted by line, then the listings sorted by hive.
//! Records, in the moderated meadow's formats (meadow.zig), plus `moved`:
//!
//!     list <hive> <seq> <nonce> <about> <sig>      by the hive's owner
//!     unlist <hive> <seq> <nonce> <sig>            by the hive's owner
//!     mods <version> <mods> <kept> <sig>           by the meadow's owner
//!     hide <signer> <hive> <seq> <sig>             by the owner or a mod
//!     unhide <signer> <hive> <seq> <sig>           by the owner or a mod
//!     ban <signer> <key> <seq> <sig>               by the owner or a mod
//!     unban <signer> <key> <seq> <sig>             by the owner or a mod
//!     moved <series> <sig>                         by the meadow's owner
//!
//! Fields are meadow.zig's (seq, nonce, about, signer, key, mods, kept), with
//! `kept` up to `max_kept` ids. `moved`: this shard continues in `series`
//! (above this one's); the highest wins, then the smaller line.
//!
//! **Signatures** (HV-77 3a): signed as contract type `meadow`, so the keeper
//! asks its meadow questions (list, hide, ban, mods) with no keeper change:
//! "hive-v1 meadow <params hex>\n" ‖ the unsigned part. Every record signs
//! this shard's full params, except `mods`, which signs the generation's,
//! `0x03 ‖ owner ‖ count` (35 bytes): one line serves every shard and series
//! of a generation, and the owner signs it once. The 0x03 params are never a
//! moderated meadow's (0x02, 34 bytes), so no record crosses over.
//!
//! **Work** (HV-45): a listing's (list, unlist) work hash, BLAKE3 of the full
//! params ‖ its unsigned part, starts with `open_difficulty` zero bits.
//!
//! **normalize** keeps, as a pure function of the records it holds (so peers
//! that hold the same records agree, in any order of arrival; nothing over a
//! cap refuses a merge, HV-73's lesson):
//!
//! 1. mods: the owner's record with the highest version (then the smaller
//!    line). moved: the highest series (then the smaller line).
//! 2. moderation records signed by the owner, a mod, or kept; per target the
//!    winner (meadow.zig's rule). At most `max_moderation` targets: past it,
//!    the owner's first, then those taking out (hide, ban) before those
//!    putting back, then by line; the records of a target past the cap are
//!    dropped. Caveat (HV-77 review): ranking by the winning record, not by
//!    the target, means a trimmed put-back (unhide, unban) lets an older
//!    take-out of the same target come back from a peer that still holds it,
//!    so past the cap the outcome can depend on arrival order. Only the owner
//!    and mods write moderation, and the page signs no new target once a
//!    shard has `max_moderation` (it offers moving the shard to its next
//!    series), so this needs mods racing at the cap.
//! 3. listings, per hive the winner, unless hidden or its owner banned; at
//!    most `max_per_owner` per owner key (the lowest ranks), then the
//!    owner's and mods' own first, then the lowest ranks, up to `budget`
//!    minus the moderation records kept: the **shared budget** (HV-77). A
//!    ban costs a line and frees up to 16; listings never get fewer than
//!    `budget - max_moderation`. The owner's and mods' own listings (up to
//!    16 + 32 × 16 = 528) can exceed that floor; past it they compete by
//!    rank too. Rank costs one hash to try against 2^20 for a listing's work,
//!    so who stays is effectively random only while nobody grinds names.
//!
//! As meadow.zig, with its caveat: a record dropped because the state it met
//! didn't allow it yet (a mod's hide before the mods naming them, a listing
//! of a key banned and unbanned since, a listing past the budget) comes back
//! only with a sync from a peer that kept it; the page puts its owner's own
//! listing again when it's missing.
//!
//! **Cost guards:** a state of more lines than a full one is refused before
//! any signature is checked, and an update part past a full state's bytes or
//! lines is refused unread. One call's parts together carry at most two
//! parts' bytes and a full state's worth of records not known yet (count and
//! bytes, before each signature): a merge sends one part, and several parts
//! can't multiply the signature checks (HV-77 review). A full shard is
//! `budget` + 2 lines, about the moderated meadow's 1257 (DESIGN.md,
//! "Contract cost").
//!
//! The generation's `mods` domain (`0x03 ‖ owner ‖ count`, type `meadow`) is
//! reserved by this contract for good: a later fixed shard contract that
//! keeps it accepts these lines, including old mods records, so it should
//! pick new params if they mustn't carry over. One `kept` (512 ids) covers a
//! whole generation: removing a mod with more records than that lets the
//! rest lapse (the page warns and offers signing them again as the owner).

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

pub const header = "hive-meadow-shard-v1";
/// The signature domain's contract type: the meadow's (HV-77 3a).
pub const contract_type = "meadow";
/// Leading zero bits every listing's work hash needs (meadow.zig's).
pub const open_difficulty = 20;
/// Lines of listings and moderation records together, in a shard (HV-77).
pub const budget = 1280;
/// Most moderation targets kept (hides, unhides, bans, unbans).
pub const max_moderation = 768;
/// Listings always have room for this many.
pub const min_listings = budget - max_moderation;
/// Most hives per owner key (tombstones included).
pub const max_per_owner = 16;
/// Most moderators.
pub const max_mods = 32;
/// Most ids in a mods record's `kept` (512 keep the line near 9 KiB, under
/// the keeper's 16 KiB `max_line`).
pub const max_kept = 512;
/// Longest `about` (base64 characters, 384 bytes of JSON).
pub const max_about = 512;
/// The keeper signs lines up to 16 KiB (keeper.zig max_line).
pub const max_line = 16 * 1024;
/// Most lines in a state or an update part: the budget, mods and moved.
pub const max_lines = budget + 2;
/// The longest listing line: "list " ‖ hive hex ‖ seq ‖ nonce ‖ about ‖ sig.
pub const max_listing_line = "list ".len + 2 * (32 + records.max_name) + 1 + 16 + 1 + 16 + 1 + max_about + 1 + sig_hex_len;
/// A full state's most bytes: the budget's lines at the longest, mods and moved.
pub const max_state = header.len + 1 + budget * (max_listing_line + 1) + 2 * (max_line + 1);
/// The most bytes in one update part (a state or a delta).
pub const max_update = max_state;
pub const params_len = 38;

const empty_state = header ++ "\n";

/// A record's id, for a mods record's `kept` and for summaries: the first 8 bytes of BLAKE3 of its line.
pub const Id = [8]u8;

pub const Kind = enum { list, unlist, hide, unhide, ban, unban, mods, moved };

pub const Body = struct {
    kind: Kind,
    /// The hive's params (owner key ‖ name): list, unlist, hide, unhide.
    hive: []const u8 = "",
    /// The seq; for mods, the version; for moved, the series.
    seq: u64,
    /// list and unlist only.
    nonce: u64 = 0,
    /// list only.
    about: []const u8 = "",
    /// hide, unhide, ban, unban: who signed.
    signer: Key = @splat(0),
    /// ban and unban: the owner key taken out.
    key: Key = @splat(0),
    /// mods only.
    mods: []const Key = &.{},
    kept: []const Id = &.{},

    /// Takes something out: wins a tie at the same seq.
    pub fn takesOut(b: Body) bool {
        return switch (b.kind) {
            .unlist, .hide, .ban => true,
            else => false,
        };
    }

    pub fn on(b: Body) bool {
        return b.kind == .list;
    }

    pub fn isListing(b: Body) bool {
        return b.kind == .list or b.kind == .unlist;
    }

    pub fn isModeration(b: Body) bool {
        return switch (b.kind) {
            .hide, .unhide, .ban, .unban => true,
            else => false,
        };
    }

    /// The owner key the record is about: a hive's owner, or a banned key.
    pub fn target(b: Body) Key {
        return switch (b.kind) {
            .ban, .unban => b.key,
            else => b.hive[0..32].*,
        };
    }

    pub fn owner(b: Body) Key {
        return b.hive[0..32].*;
    }
};

pub const Record = struct {
    body: Body,
    sig: records.Sig,
    line: []const u8,
    /// Listings only: the hive's rank for the caps.
    rank: [32]u8,

    pub fn unsigned(r: Record) []const u8 {
        return r.line[0 .. r.line.len - 1 - sig_hex_len];
    }
};

// ---- parameters ------------------------------------------------------------------

pub const Params = struct { owner: Key, series: u8, count: u16, index: u16 };

pub fn checkParams(params: []const u8) error{InvalidParams}!Params {
    if (params.len != params_len or params[0] != 3) return error.InvalidParams;
    const count = std.mem.readInt(u16, params[34..36], .big);
    const index = std.mem.readInt(u16, params[36..38], .big);
    if (count == 0 or index >= count) return error.InvalidParams;
    return .{ .owner = params[1..33].*, .series = params[33], .count = count, .index = index };
}

pub fn shardParams(owner: Key, series: u8, count: u16, index: u16) [params_len]u8 {
    var out: [params_len]u8 = undefined;
    out[0] = 3;
    out[1..33].* = owner;
    out[33] = series;
    std.mem.writeInt(u16, out[34..36], count, .big);
    std.mem.writeInt(u16, out[36..38], index, .big);
    return out;
}

/// What a `mods` record signs: the generation, without series or index.
pub fn generationParams(owner: Key, count: u16) [35]u8 {
    var out: [35]u8 = undefined;
    out[0] = 3;
    out[1..33].* = owner;
    std.mem.writeInt(u16, out[33..35], count, .big);
    return out;
}

/// The shard an owner key belongs to in a generation of `count` shards: the
/// first 4 bytes of BLAKE3(key), big-endian, mod count. web/meadow.js matches.
pub fn shardOf(key: Key, count: u16) u16 {
    var h: [32]u8 = undefined;
    Blake3.hash(&key, &h, .{});
    return @intCast(std.mem.readInt(u32, h[0..4], .big) % count);
}

// ---- formatting, work and signing ------------------------------------------------------

fn writeKeys(w: *std.Io.Writer, keys: []const Key) std.Io.Writer.Error!void {
    if (keys.len == 0) try w.writeByte('-');
    for (keys, 0..) |k, i| try w.print("{s}{x}", .{ if (i > 0) "," else "", &k });
}

fn writeIds(w: *std.Io.Writer, ids: []const Id) std.Io.Writer.Error!void {
    if (ids.len == 0) try w.writeByte('-');
    for (ids, 0..) |id, i| try w.print("{s}{x}", .{ if (i > 0) "," else "", &id });
}

pub fn formatBody(gpa: Allocator, b: Body) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    const w = &out.writer;
    (switch (b.kind) {
        .list => w.print("list {x} {d} {d} {s}", .{ b.hive, b.seq, b.nonce, b.about }),
        .unlist => w.print("unlist {x} {d} {d}", .{ b.hive, b.seq, b.nonce }),
        .hide, .unhide => w.print("{t} {x} {x} {d}", .{ b.kind, &b.signer, b.hive, b.seq }),
        .ban, .unban => w.print("{t} {x} {x} {d}", .{ b.kind, &b.signer, &b.key, b.seq }),
        .moved => w.print("moved {d}", .{b.seq}),
        .mods => blk: {
            w.print("mods {d} ", .{b.seq}) catch |e| break :blk e;
            writeKeys(w, b.mods) catch |e| break :blk e;
            w.writeByte(' ') catch |e| break :blk e;
            break :blk writeIds(w, b.kept);
        },
    }) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

/// What a listing's proof of work is counted on: BLAKE3 of the shard's
/// params ‖ the record's unsigned part (meadow.zig's, HV-45). The params are
/// 38 bytes, so the concatenation is unambiguous.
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

/// A hive's rank for the caps: BLAKE3 of its params (lowest kept), as meadow.zig's.
pub fn rankOf(hive: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    Blake3.hash(hive, &out, .{});
    return out;
}

pub fn lineId(line: []const u8) Id {
    return freenet.types.blake3(&.{line})[0..8].*;
}

/// `b` with the first nonce (from 0) whose work hash in `params` has `bits` zero bits.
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

/// A signed line (no newline). `params` is what the record signs: the
/// shard's, or for a mods record the generation's (`generationParams`).
pub fn sign(gpa: Allocator, key_pair: Ed25519.KeyPair, params: []const u8, b: Body) ![]u8 {
    const unsigned_part = try formatBody(gpa, b);
    const sig = try key_pair.sign(try signedMessage(gpa, params, unsigned_part), null);
    return std.fmt.allocPrint(gpa, "{s} {x}", .{ unsigned_part, &sig.toBytes() });
}

pub const VerifyError = error{ WrongShard, WrongSeries, NotEnoughWork, BadSignature, OwnerBanned, OwnerAsMod, OutOfMemory };

/// The record belongs here (its owner key in this shard; a move to a later
/// series), has the work, and the signature: the hive's owner's (listings),
/// the meadow owner's (mods, moved), or the record's signer's (moderation:
/// whether that signer may moderate is normalize's to decide).
pub fn verify(gpa: Allocator, p: Params, raw_params: []const u8, rec: Record) VerifyError!void {
    const b = rec.body;
    const signer: Key = switch (b.kind) {
        .list, .unlist => blk: {
            if (shardOf(b.owner(), p.count) != p.index) return error.WrongShard;
            if (work(workId(raw_params, rec.unsigned())) < open_difficulty) return error.NotEnoughWork;
            break :blk b.owner();
        },
        .hide, .unhide => blk: {
            if (shardOf(b.owner(), p.count) != p.index) return error.WrongShard;
            break :blk b.signer;
        },
        .ban, .unban => blk: {
            if (shardOf(b.key, p.count) != p.index) return error.WrongShard;
            if (std.mem.eql(u8, &b.key, &p.owner)) return error.OwnerBanned;
            break :blk b.signer;
        },
        .mods => blk: {
            if (contains(b.mods, p.owner)) return error.OwnerAsMod;
            break :blk p.owner;
        },
        .moved => blk: {
            if (b.seq <= p.series) return error.WrongSeries;
            break :blk p.owner;
        },
    };
    const generation = generationParams(p.owner, p.count);
    const msg = try signedMessage(gpa, if (b.kind == .mods) &generation else raw_params, rec.unsigned());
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

fn hiveField(gpa: Allocator, s: ?[]const u8) ParseError![]u8 {
    const hive_hex = s orelse return error.InvalidRecord;
    if (hive_hex.len % 2 != 0 or hive_hex.len > 2 * (32 + records.max_name)) return error.InvalidRecord;
    const hive = try gpa.alloc(u8, hive_hex.len / 2);
    _ = std.fmt.hexToBytes(hive, hive_hex) catch return error.InvalidRecord;
    _ = records.checkParams(hive) catch return error.InvalidRecord;
    return hive;
}

fn keyList(gpa: Allocator, s: ?[]const u8) ParseError![]const Key {
    const str = s orelse return error.InvalidRecord;
    if (std.mem.eql(u8, str, "-")) return &.{};
    var out: std.ArrayList(Key) = .empty;
    var it = std.mem.splitScalar(u8, str, ',');
    while (it.next()) |k| {
        if (out.items.len == max_mods) return error.InvalidRecord;
        const key = try records.key32(k);
        if (out.items.len > 0 and !records.lessKey(out.items[out.items.len - 1], key)) return error.InvalidRecord; // sorted, no repeats
        try out.append(gpa, key);
    }
    return out.items;
}

fn idList(gpa: Allocator, s: ?[]const u8) ParseError![]const Id {
    const str = s orelse return error.InvalidRecord;
    if (std.mem.eql(u8, str, "-")) return &.{};
    var out: std.ArrayList(Id) = .empty;
    var it = std.mem.splitScalar(u8, str, ',');
    while (it.next()) |hex| {
        if (out.items.len == max_kept or hex.len != 16) return error.InvalidRecord;
        var id: Id = undefined;
        _ = std.fmt.hexToBytes(&id, hex) catch return error.InvalidRecord;
        if (out.items.len > 0 and std.mem.order(u8, &out.items[out.items.len - 1], &id) != .lt) return error.InvalidRecord;
        try out.append(gpa, id);
    }
    return out.items;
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
    var b: Body = .{ .kind = kind, .seq = 0 };
    switch (kind) {
        .list, .unlist => {
            b.hive = try hiveField(gpa, it.next());
            b.seq = try records.int(it.next());
            b.nonce = try records.int(it.next());
            if (kind == .list) {
                b.about = it.next() orelse return error.InvalidRecord;
                if (!isBase64(b.about)) return error.InvalidRecord;
            }
        },
        .hide, .unhide => {
            b.signer = try records.key32(it.next());
            b.hive = try hiveField(gpa, it.next());
            b.seq = try records.int(it.next());
        },
        .ban, .unban => {
            b.signer = try records.key32(it.next());
            b.key = try records.key32(it.next());
            b.seq = try records.int(it.next());
        },
        .mods => {
            b.seq = try records.int(it.next());
            b.mods = try keyList(gpa, it.next());
            b.kept = try idList(gpa, it.next());
        },
        .moved => {
            b.seq = try records.int(it.next());
            if (b.seq > 255) return error.InvalidRecord; // a series is a byte
        },
    }
    if (b.seq == 0) return error.InvalidRecord;
    if (it.next() != null) return error.InvalidRecord;
    const again = try formatBody(gpa, b); // canonical: lowercase hex, no leading zeros
    defer gpa.free(again);
    if (!std.mem.eql(u8, again, text)) return error.InvalidRecord;
    return .{ .body = b, .sig = sig, .line = line, .rank = if (b.isListing()) rankOf(b.hive) else @splat(0) };
}

/// Lines ending in '\n', at most `max_lines` of them.
fn parseLines(gpa: Allocator, text: []const u8) ParseError![]Record {
    var out: std.ArrayList(Record) = .empty;
    if (text.len == 0) return out.items;
    if (text[text.len - 1] != '\n') return error.InvalidRecord;
    var it = std.mem.splitScalar(u8, text[0 .. text.len - 1], '\n');
    while (it.next()) |line| {
        if (out.items.len == max_lines) return error.InvalidRecord;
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

fn contains(keys: []const Key, k: Key) bool {
    for (keys) |x| if (std.mem.eql(u8, &x, &k)) return true;
    return false;
}

fn orderId(key: Id, item: Id) std.math.Order {
    return std.mem.order(u8, &key, &item);
}

fn lessLine(a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// Which of two records of the same target wins: the higher seq, then the one taking out, then the smaller line.
fn wins(a: Record, b: Record) bool {
    if (a.body.seq != b.body.seq) return a.body.seq > b.body.seq;
    if (a.body.takesOut() != b.body.takesOut()) return a.body.takesOut();
    return lessLine(a.line, b.line);
}

/// A moderation record's target: 'h' ‖ hive for hide/unhide, 'k' ‖ key for ban/unban.
fn targetOrder(a: Body, b: Body) std.math.Order {
    const ah = a.kind == .hide or a.kind == .unhide;
    const bh = b.kind == .hide or b.kind == .unhide;
    if (ah != bh) return if (ah) .lt else .gt;
    return if (ah) std.mem.order(u8, a.hive, b.hive) else std.mem.order(u8, &a.key, &b.key);
}

fn lessByTarget(_: void, a: Record, b: Record) bool {
    return switch (targetOrder(a.body, b.body)) {
        .lt => true,
        .gt => false,
        .eq => wins(a, b), // the winner first, so it's the one kept
    };
}

fn lessByHive(_: void, a: Record, b: Record) bool {
    return switch (std.mem.order(u8, a.body.hive, b.body.hive)) {
        .lt => true,
        .gt => false,
        .eq => wins(a, b), // the winner first, so it's the one kept
    };
}

fn lessByLine(_: void, a: Record, b: Record) bool {
    return lessLine(a.line, b.line);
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

/// Moderation past the cap: the owner's first, then taking out before putting back, then by line.
fn lessToKeep(owner: Key, a: Record, b: Record) bool {
    const ao = std.mem.eql(u8, &a.body.signer, &owner);
    const bo = std.mem.eql(u8, &b.body.signer, &owner);
    if (ao != bo) return ao;
    if (a.body.takesOut() != b.body.takesOut()) return a.body.takesOut();
    return lessLine(a.line, b.line);
}

/// Listings in the budget: the owner's and mods' own first, then by rank.
const Privileged = struct {
    owner: Key,
    mods: []const Key,

    fn has(self: Privileged, r: Record) bool {
        const k = r.body.owner();
        return std.mem.eql(u8, &k, &self.owner) or contains(self.mods, k);
    }

    fn less(self: Privileged, a: Record, b: Record) bool {
        const ap = self.has(a);
        const bp = self.has(b);
        if (ap != bp) return ap;
        return lessByRank({}, a, b);
    }
};

/// The state's records, in its order (see the top of this file).
pub fn normalize(gpa: Allocator, p: Params, all: []const Record) Allocator.Error![]Record {
    var out: std.ArrayList(Record) = .empty;
    const owner = p.owner;

    // 1. mods: the highest version, then the smaller line; moved: the highest series, then the smaller line
    var mods: ?Record = null;
    var moved: ?Record = null;
    for (all) |r| switch (r.body.kind) {
        .mods => if (mods == null or r.body.seq > mods.?.body.seq or (r.body.seq == mods.?.body.seq and lessLine(r.line, mods.?.line))) {
            mods = r;
        },
        .moved => if (moved == null or r.body.seq > moved.?.body.seq or (r.body.seq == moved.?.body.seq and lessLine(r.line, moved.?.line))) {
            moved = r;
        },
        else => {},
    };
    const mod_keys: []const Key = if (mods) |m| m.body.mods else &.{};
    const kept: []const Id = if (mods) |m| m.body.kept else &.{};
    if (mods) |m| try out.append(gpa, m);
    if (moved) |m| try out.append(gpa, m);

    // 2. moderation: signed by the owner, a mod, or kept; per target the winner; at most max_moderation targets
    var moderation: std.ArrayList(Record) = .empty;
    for (all) |r| {
        if (!r.body.isModeration()) continue;
        const s = r.body.signer;
        const ok = std.mem.eql(u8, &s, &owner) or contains(mod_keys, s) or
            std.sort.binarySearch(Id, kept, lineId(r.line), orderId) != null;
        if (ok) try moderation.append(gpa, r);
    }
    std.mem.sort(Record, moderation.items, {}, lessByTarget);
    var winners: std.ArrayList(Record) = .empty;
    for (moderation.items) |r| {
        if (winners.items.len > 0 and targetOrder(winners.items[winners.items.len - 1].body, r.body) == .eq) continue;
        try winners.append(gpa, r);
    }
    if (winners.items.len > max_moderation) {
        std.mem.sort(Record, winners.items, owner, lessToKeep);
        winners.items.len = max_moderation;
    }
    var hidden: std.StringHashMapUnmanaged(void) = .empty;
    var banned: std.AutoHashMapUnmanaged(Key, void) = .empty;
    for (winners.items) |r| switch (r.body.kind) {
        .hide => try hidden.put(gpa, r.body.hive, {}),
        .ban => try banned.put(gpa, r.body.key, {}),
        else => {},
    };
    std.mem.sort(Record, winners.items, {}, lessByLine);
    try out.appendSlice(gpa, winners.items);

    // 3. listings: per hive the winner, not hidden or banned; per owner; the shared budget
    var listings: std.ArrayList(Record) = .empty;
    for (all) |r| if (r.body.isListing()) try listings.append(gpa, r);
    std.mem.sort(Record, listings.items, {}, lessByHive);
    var one: std.ArrayList(Record) = .empty;
    for (listings.items) |r| {
        if (one.items.len > 0 and std.mem.eql(u8, one.items[one.items.len - 1].body.hive, r.body.hive)) continue;
        if (hidden.contains(r.body.hive) or banned.contains(r.body.owner())) continue;
        try one.append(gpa, r);
    }
    std.mem.sort(Record, one.items, {}, lessByOwnerRank);
    var capped: std.ArrayList(Record) = .empty;
    var run: usize = 0;
    for (one.items, 0..) |r, i| {
        run = if (i > 0 and std.mem.eql(u8, one.items[i - 1].body.hive[0..32], r.body.hive[0..32])) run + 1 else 0;
        if (run < max_per_owner) try capped.append(gpa, r);
    }
    std.mem.sort(Record, capped.items, Privileged{ .owner = owner, .mods = mod_keys }, Privileged.less);
    const shown = capped.items[0..@min(capped.items.len, budget - winners.items.len)];
    std.mem.sort(Record, shown, {}, lessByHive);
    try out.appendSlice(gpa, shown);
    return out.items;
}

fn serialize(gpa: Allocator, recs: []const Record) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    out.writer.writeAll(empty_state) catch return error.OutOfMemory;
    for (recs) |r| out.writer.print("{s}\n", .{r.line}) catch return error.OutOfMemory;
    return out.written();
}

// ---- the contract functions ---------------------------------------------------------

fn shardOfContract(c: *freenet.Contract) error{ContractFailed}!Params {
    return checkParams(c.parameters) catch c.fail("parameters must be 0x03, the meadow owner's key, a series byte, a shard count and a shard index below it (two bytes each, big-endian)");
}

fn verifyOrFail(c: *freenet.Contract, p: Params, r: Record) !void {
    verify(c.allocator, p, c.parameters, r) catch |err| return switch (err) {
        error.WrongShard => c.fail("a record of another shard: its owner key belongs to another shard of this generation"),
        error.WrongSeries => c.fail("a shard moves only to a later series"),
        error.NotEnoughWork => c.fail("a record without enough proof of work"),
        error.BadSignature => c.fail("bad signature"),
        error.OwnerBanned => c.fail("a meadow's owner can't be banned from it"),
        error.OwnerAsMod => c.fail("a meadow's owner moderates it already; mods names the others"),
        error.OutOfMemory => error.OutOfMemory,
    };
}

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    const p = try shardOfContract(c);
    // more bytes or lines than a full state: refused before any signature
    if (state.len > max_state) return .invalid;
    if (std.mem.count(u8, state, "\n") > max_lines + 1) return .invalid;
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

/// What one updateState call may bring in all its parts together (a merge
/// sends one part; the HV-77 review found the guards were per part): at most
/// two parts' bytes (a state and a delta), and a full state's worth of records
/// not known yet, in count and in bytes, counted before each one's signature.
const CallBudget = struct {
    bytes: usize = 0,
    new_lines: usize = 0,
    new_bytes: usize = 0,

    /// A part of `n` bytes: false past two parts' worth in the call.
    fn part(b: *CallBudget, n: usize) bool {
        b.bytes += n;
        return b.bytes <= 2 * max_update;
    }

    /// A record not known yet: false past a full state's worth in the call.
    fn admit(b: *CallBudget, line: []const u8) bool {
        b.new_lines += 1;
        b.new_bytes += line.len;
        return b.new_lines <= max_lines and b.new_bytes <= max_update;
    }
};

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    const p = try shardOfContract(c);
    const gpa = c.allocator;
    var all: std.ArrayList(Record) = .empty;
    try all.appendSlice(gpa, parseState(gpa, state) catch return error.InvalidState);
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
            .state => |s| if (s.len > max_update) return error.InvalidUpdate else parseState(gpa, s) catch return error.InvalidUpdate,
            .delta => |d| if (d.len > max_update) return error.InvalidDelta else parseLines(gpa, d) catch return error.InvalidDelta,
            .state_and_delta => |x| if (x.state.len > max_update or x.delta.len > max_update) return error.InvalidUpdate else try std.mem.concat(gpa, Record, &.{
                parseState(gpa, x.state) catch return error.InvalidUpdate,
                parseLines(gpa, x.delta) catch return error.InvalidDelta,
            }),
            else => return c.fail("a meadow shard has no related contracts"),
        };
        for (incoming) |r| {
            if (known.contains(r.line)) continue;
            if (!call.admit(r.line)) return if (is_delta) error.InvalidDelta else error.InvalidUpdate;
            try verifyOrFail(c, p, r);
            try known.put(gpa, r.line, {});
            try all.append(gpa, r);
        }
    }
    return .{ .new_state = try serialize(gpa, try normalize(gpa, p, all.items)) };
}

/// Sorted 8-byte prefixes of BLAKE3(line), one per record (as meadow.zig's).
pub fn summarizeState(c: *freenet.Contract, state: []const u8) ![]const u8 {
    const recs = try parseState(c.allocator, state);
    const out = try c.allocator.alloc(Id, recs.len);
    for (recs, out) |r, *h| h.* = lineId(r.line);
    std.mem.sort(Id, out, {}, lessId);
    return std.mem.sliceAsBytes(out);
}

/// The records whose hash isn't in `summary`, as lines (a delta).
pub fn getStateDelta(c: *freenet.Contract, state: []const u8, summary: []const u8) ![]const u8 {
    if (summary.len % 8 != 0) return c.fail("a summary is a list of 8-byte hashes");
    const theirs = std.mem.bytesAsSlice(Id, summary);
    const recs = try parseState(c.allocator, state);
    var out: std.Io.Writer.Allocating = .init(c.allocator);
    for (recs) |r| {
        if (std.sort.binarySearch(Id, theirs, lineId(r.line), orderId) == null) try out.writer.print("{s}\n", .{r.line});
    }
    return out.written();
}

fn lessId(_: void, a: Id, b: Id) bool {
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

fn pk(kp: Ed25519.KeyPair) Key {
    return kp.public_key.toBytes();
}

/// A signed line with a newline, for the shard `p`: listings stamped, a mods
/// record signed for the generation.
fn signed(a: Allocator, kp: Ed25519.KeyPair, p: []const u8, b: Body) ![]const u8 {
    const pp = checkParams(p) catch unreachable;
    const body = if (b.kind == .list or b.kind == .unlist) try stampFast(p, b) else b;
    const generation = generationParams(pp.owner, pp.count);
    return std.fmt.allocPrint(a, "{s}\n", .{try sign(a, kp, if (b.kind == .mods) &generation else p, body)});
}

/// `stamp` on up to 8 threads (tests run in Debug, where BLAKE3 is slow):
/// rounds of consecutive chunks, the lowest nonce found, so the same as
/// `stamp`'s.
fn stampFast(params: []const u8, b: Body) !Body {
    const threads = 8;
    const chunk: u64 = 1 << 15;
    var base: u64 = 0;
    while (true) : (base += threads * chunk) {
        var found: [threads]?u64 = @splat(null);
        var pool: [threads]std.Thread = undefined;
        for (&pool, &found, 0..) |*th, *f, k| th.* = try std.Thread.spawn(.{}, searchNonce, .{ params, b, base + k * chunk, chunk, f });
        for (pool) |th| th.join();
        for (found) |f| if (f) |n| {
            var s = b;
            s.nonce = n;
            return s;
        };
    }
}

fn searchNonce(params: []const u8, b: Body, start: u64, n: u64, out: *?u64) void {
    var buf: [1200]u8 = undefined;
    const head = std.fmt.bufPrint(&buf, "{t} {x} {d} ", .{ b.kind, b.hive, b.seq }) catch unreachable;
    var nonce = start;
    while (nonce < start + n) : (nonce += 1) {
        const tail = (if (b.kind == .list)
            std.fmt.bufPrint(buf[head.len..], "{d} {s}", .{ nonce, b.about })
        else
            std.fmt.bufPrint(buf[head.len..], "{d}", .{nonce})) catch unreachable;
        if (work(workId(params, buf[0 .. head.len + tail.len])) >= open_difficulty) {
            out.* = nonce;
            return;
        }
    }
}

/// Signed, not stamped (normalize doesn't check work), parsed.
fn fakeListing(a: Allocator, kp: Ed25519.KeyPair, p: []const u8, name: []const u8) !Record {
    return parseLine(a, try sign(a, kp, p, .{ .kind = .list, .hive = try hiveOf(a, kp, name), .seq = 1, .about = about_json }));
}

fn apply(p: []const u8, state: []const u8, delta: []const u8) ![]const u8 {
    return switch (try t.update(Self, p, state, &.{.{ .delta = delta }})) {
        .ok => |ok| ok.new_state,
        .err => |e| {
            std.debug.print("refused: {any}\n", .{e});
            return error.TestUnexpectedResult;
        },
    };
}

fn refusal(p: []const u8, state: []const u8, delta: []const u8) ![]const u8 {
    return (try t.update(Self, p, state, &.{.{ .delta = delta }})).err.invalid_update_with_info;
}

fn expectValid(p: []const u8, state: []const u8) !void {
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, state, .{})).ok);
}

fn onCount(a: Allocator, state: []const u8) !usize {
    var n: usize = 0;
    for (try parseState(a, state)) |r| n += @intFromBool(r.body.on());
    return n;
}

fn shows(a: Allocator, state: []const u8, hive: []const u8) !bool {
    for (try parseState(a, state)) |r| if (r.body.on() and std.mem.eql(u8, r.body.hive, hive)) return true;
    return false;
}

fn kindCount(recs: []const Record, kind: Kind) usize {
    var n: usize = 0;
    for (recs) |r| n += @intFromBool(r.body.kind == kind);
    return n;
}

/// A deterministic throwaway key: `kind` and `i` in the seed.
fn keyPair(kind: u8, i: usize) Ed25519.KeyPair {
    var seed: [32]u8 = @splat(0x3c);
    seed[0] = kind;
    std.mem.writeInt(u64, seed[1..9], i, .little);
    return Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
}

/// The first throwaway key (from `start`) in shard `index` of `count`.
fn keyIn(count: u16, index: u16, start: usize) Ed25519.KeyPair {
    var i = start;
    while (true) : (i += 1) {
        const kp = keyPair(0xee, i);
        if (shardOf(pk(kp), count) == index) return kp;
    }
}

/// The test shard: owned by key 9, series 0, a generation of one shard (every key belongs).
const Fixture = struct {
    a: Allocator,
    owner: Ed25519.KeyPair,
    theo: Ed25519.KeyPair, // a mod
    ivy: Ed25519.KeyPair, // another mod
    mira: Ed25519.KeyPair, // lists hives
    spam: Ed25519.KeyPair, // lists spam
    params: [params_len]u8,

    fn init(a: Allocator) Fixture {
        const owner = records.testKeyPair(9);
        return .{
            .a = a,
            .owner = owner,
            .theo = records.testKeyPair(5),
            .ivy = records.testKeyPair(6),
            .mira = records.testKeyPair(2),
            .spam = records.testKeyPair(3),
            .params = shardParams(pk(owner), 0, 1, 0),
        };
    }
    fn list(f: *const Fixture, kp: Ed25519.KeyPair, name: []const u8, seq: u64) ![]const u8 {
        return signed(f.a, kp, &f.params, .{ .kind = .list, .hive = try hiveOf(f.a, kp, name), .seq = seq, .about = about_json });
    }
    fn mods(f: *const Fixture, version: u64, keys: []const Key, kept: []const Id) ![]const u8 {
        const sorted = try f.a.dupe(Key, keys);
        std.mem.sort(Key, sorted, {}, struct {
            fn less(_: void, x: Key, y: Key) bool {
                return records.lessKey(x, y);
            }
        }.less);
        return signed(f.a, f.owner, &f.params, .{ .kind = .mods, .seq = version, .mods = sorted, .kept = kept });
    }
    fn hide(f: *const Fixture, by: Ed25519.KeyPair, kind: Kind, hive: []const u8, seq: u64) ![]const u8 {
        return signed(f.a, by, &f.params, .{ .kind = kind, .signer = pk(by), .hive = hive, .seq = seq });
    }
    fn ban(f: *const Fixture, by: Ed25519.KeyPair, kind: Kind, key: Key, seq: u64) ![]const u8 {
        return signed(f.a, by, &f.params, .{ .kind = kind, .signer = pk(by), .key = key, .seq = seq });
    }
    fn moved(f: *const Fixture, by: Ed25519.KeyPair, series: u64) ![]const u8 {
        return signed(f.a, by, &f.params, .{ .kind = .moved, .seq = series });
    }
};

test "params: 0x03, owner, series, count and index; an owner key's shard; the work hash" {
    const owner: Key = @splat(0xcd);
    const p = shardParams(owner, 4, 16, 9);
    const got = try checkParams(&p);
    try testing.expectEqual(@as(u8, 4), got.series);
    try testing.expectEqual(@as(u16, 16), got.count);
    try testing.expectEqual(@as(u16, 9), got.index);
    try testing.expectEqualSlices(u8, &owner, &got.owner);
    try testing.expectEqualSlices(u8, &([_]u8{3} ++ owner ++ [_]u8{ 0, 16 }), &generationParams(owner, 16));
    // refused: a moderated meadow's params, another length, no shards, an index past the count
    try testing.expectError(error.InvalidParams, checkParams(p[0..37]));
    try testing.expectError(error.InvalidParams, checkParams(&(p ++ [_]u8{0})));
    var x = p;
    x[0] = 2;
    try testing.expectError(error.InvalidParams, checkParams(&x));
    try testing.expectError(error.InvalidParams, checkParams(&shardParams(owner, 0, 0, 0)));
    try testing.expectError(error.InvalidParams, checkParams(&shardParams(owner, 0, 16, 16)));
    _ = try checkParams(&shardParams(owner, 255, 65535, 65534));
    // web/meadow.js checks the same values: the shard of a key, and a listing's work hash
    var h: [32]u8 = undefined;
    Blake3.hash(&owner, &h, .{});
    try testing.expectEqual(@as(u16, @intCast(std.mem.readInt(u32, h[0..4], .big) % 16)), shardOf(owner, 16));
    try testing.expectEqual(@as(u16, 0), shardOf(owner, 1));
    try testing.expectEqual(@as(u16, 7), shardOf(owner, 16));
    try testing.expectEqual(@as(u16, 55), shardOf(owner, 64));
    const unsigned_part = "unlist " ++ records.repeat("ab", 32) ++ "68697665 1 0";
    try testing.expectEqualStrings("790233b55c501afadfcc83eba1e5a845e4d410ce10f9f7784527fc3f3a75f2d6", &std.fmt.bytesToHex(workId(&p, unsigned_part), .lower));
}

test "an owner lists a hive, updates and unlists it" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p = &f.params;
    const hive = try hiveOf(a, f.mira, "hive");

    try expectValid(p, empty_state);
    var s = try apply(p, empty_state, try f.list(f.mira, "hive", 1));
    try testing.expectEqual(@as(usize, 1), try onCount(a, s));
    try expectValid(p, s);
    const v2 = try signed(a, f.mira, p, .{ .kind = .list, .hive = hive, .seq = 2, .about = "e30=" });
    s = try apply(p, s, v2);
    try testing.expectEqualStrings(v2, s[empty_state.len..]);
    s = try apply(p, s, try signed(a, f.mira, p, .{ .kind = .unlist, .hive = hive, .seq = 3 }));
    try testing.expectEqual(@as(usize, 0), try onCount(a, s));
    try testing.expectEqualStrings(s, try apply(p, s, v2));
    s = try apply(p, s, try f.list(f.mira, "hive", 4));
    try testing.expectEqual(@as(usize, 1), try onCount(a, s));
    try expectValid(p, s);
}

test "refused: another shard's key, too little work, another series' work, forged and misplaced signatures" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const owner = pk(f.owner);
    // a generation of 16: mira belongs to one shard; the shard after it refuses her records
    const mira = keyIn(16, 3, 0);
    const p3 = shardParams(owner, 0, 16, 3);
    const p4 = shardParams(owner, 0, 16, 4);
    const hive = try hiveOf(a, mira, "hive");
    const listing = try signed(a, mira, &p4, .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json });
    const wrong = "a record of another shard: its owner key belongs to another shard of this generation";
    try testing.expectEqualStrings(wrong, try refusal(&p4, empty_state, listing));
    try testing.expectEqualStrings(wrong, try refusal(&p4, empty_state, try signed(a, f.owner, &p4, .{ .kind = .hide, .signer = owner, .hive = hive, .seq = 1 })));
    try testing.expectEqualStrings(wrong, try refusal(&p4, empty_state, try signed(a, f.owner, &p4, .{ .kind = .ban, .signer = owner, .key = pk(mira), .seq = 1 })));
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &p4, try std.mem.concat(a, u8, &.{ empty_state, listing }), .{})).ok);
    // in her own shard, the same records are kept
    _ = try apply(&p3, empty_state, try std.mem.concat(a, u8, &.{
        try signed(a, mira, &p3, .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json }),
        try signed(a, f.owner, &p3, .{ .kind = .ban, .signer = owner, .key = pk(mira), .seq = 1 }),
    }));

    const p = &f.params;
    const mhive = try hiveOf(a, f.mira, "hive");
    // someone else's listing; no work
    try testing.expectEqualStrings("bad signature", try refusal(p, empty_state, try signed(a, f.spam, p, .{ .kind = .list, .hive = mhive, .seq = 1, .about = about_json })));
    var lazy: Body = .{ .kind = .list, .hive = mhive, .seq = 1, .about = about_json };
    while (work(workId(p, try formatBody(a, lazy))) >= open_difficulty) lazy.nonce += 1;
    try testing.expectEqualStrings("a record without enough proof of work", try refusal(p, empty_state, try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, f.mira, p, lazy)})));
    // a listing signed for series 1 isn't one for series 0 (work for one isn't for the other: the params are in the work hash)
    const p1 = shardParams(owner, 1, 1, 0);
    const stamped0 = try stampFast(p, .{ .kind = .list, .hive = mhive, .seq = 1, .about = about_json });
    try testing.expectEqualStrings("bad signature", try refusal(p, empty_state, try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, f.mira, &p1, stamped0)})));
    // mods: the owner's, signed for the generation; not the shard's params, not another generation's
    const mods_body: Body = .{ .kind = .mods, .seq = 1, .mods = &.{pk(f.theo)} };
    try testing.expectEqualStrings("bad signature", try refusal(p, empty_state, try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, f.owner, p, mods_body)})));
    try testing.expectEqualStrings("bad signature", try refusal(p, empty_state, try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, f.owner, &generationParams(owner, 2), mods_body)})));
    try testing.expectEqualStrings("bad signature", try refusal(p, empty_state, try signed(a, f.theo, p, mods_body)));
    try testing.expectEqualStrings("a meadow's owner moderates it already; mods names the others", try refusal(p, empty_state, try f.mods(1, &.{owner}, &.{})));
    try testing.expectEqualStrings("a meadow's owner can't be banned from it", try refusal(p, empty_state, try f.ban(f.theo, .ban, owner, 1)));
    // moved: the owner's, to a later series
    try testing.expectEqualStrings("bad signature", try refusal(p, empty_state, try f.moved(f.theo, 1)));
    try testing.expectEqualStrings("a shard moves only to a later series", try refusal(&p1, empty_state, try signed(a, f.owner, &p1, .{ .kind = .moved, .seq = 1 })));
    // a moderation record signed by someone other than its signer field
    try testing.expectEqualStrings("bad signature", try refusal(p, empty_state, try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, f.spam, p, .{ .kind = .hide, .signer = owner, .hive = mhive, .seq = 1 })})));
    // a curated meadow's kinds aren't records here
    try testing.expect((try t.update(Self, p, empty_state, &.{.{ .delta = "include " ++ records.repeat("ab", 32) ++ "68697665 1 " ++ about_json ++ " " ++ records.repeat("0", sig_hex_len) ++ "\n" }})) == .err);
    // parameters that aren't a shard's
    try testing.expect((try t.validate(Self, "x", empty_state, .{})) == .err);
    try testing.expect((try t.validate(Self, p[0..34], empty_state, .{})) == .err);
}

test "one mods line serves every shard and series of a generation" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = records.testKeyPair(9);
    const gen = generationParams(pk(owner), 16);
    const line = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, owner, &gen, .{ .kind = .mods, .seq = 1, .mods = &.{pk(records.testKeyPair(5))} })});
    for ([_][params_len]u8{ shardParams(pk(owner), 0, 16, 0), shardParams(pk(owner), 0, 16, 7), shardParams(pk(owner), 3, 16, 15) }) |p| {
        const s = try apply(&p, empty_state, line);
        try testing.expectEqualStrings(line, s[empty_state.len..]);
        try expectValid(&p, s);
    }
    // the next generation (32 shards) needs its own
    const p32 = shardParams(pk(owner), 0, 32, 0);
    try testing.expectEqualStrings("bad signature", try refusal(&p32, empty_state, line));
}

test "the owner and mods hide hives and ban keys; unhide and unban put them back; a removed mod's kept records stay" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p = &f.params;
    const good = try hiveOf(a, f.mira, "hive");
    const junk = try hiveOf(a, f.spam, "junk");
    const junk2 = try hiveOf(a, f.spam, "junk2");

    var s = try apply(p, empty_state, try std.mem.concat(a, u8, &.{ try f.list(f.mira, "hive", 1), try f.list(f.spam, "junk", 1), try f.list(f.spam, "junk2", 1) }));
    try testing.expectEqual(@as(usize, 3), try onCount(a, s));
    // theo isn't a mod yet: his hide is dropped; named, it counts
    const theo_hide = try f.hide(f.theo, .hide, junk, 1);
    s = try apply(p, s, theo_hide);
    try testing.expectEqual(@as(usize, 3), try onCount(a, s));
    s = try apply(p, s, try std.mem.concat(a, u8, &.{ try f.mods(1, &.{pk(f.theo)}, &.{}), theo_hide }));
    try testing.expect(!try shows(a, s, junk));
    try expectValid(p, s);
    try testing.expectEqualStrings(s, try apply(p, s, try f.list(f.spam, "junk", 2)));
    // a ban drops every listing of the key, and later ones
    s = try apply(p, s, try f.ban(f.theo, .ban, pk(f.spam), 1));
    try testing.expect(!try shows(a, s, junk2));
    try testing.expectEqualStrings(s, try apply(p, s, try f.list(f.spam, "junk3", 1)));
    // an unban at the same seq loses; a higher one wins
    try testing.expectEqualStrings(s, try apply(p, s, try f.ban(f.owner, .unban, pk(f.spam), 1)));
    s = try apply(p, s, try f.ban(f.owner, .unban, pk(f.spam), 2));
    s = try apply(p, s, try f.list(f.spam, "junk3", 1));
    try testing.expectEqual(@as(usize, 2), try onCount(a, s));
    // the owner removes theo, keeping his hide; what he signs later doesn't count
    s = try apply(p, s, try f.mods(2, &.{}, &.{lineId(std.mem.trimEnd(u8, theo_hide, "\n"))}));
    try testing.expect(!try shows(a, try apply(p, s, try f.list(f.spam, "junk", 3)), junk));
    s = try apply(p, s, try f.hide(f.theo, .hide, good, 1));
    try testing.expect(try shows(a, s, good));
    try expectValid(p, s);
    // unhide: listed again, it shows
    s = try apply(p, s, try f.hide(f.owner, .unhide, junk, 2));
    s = try apply(p, s, try f.list(f.spam, "junk", 3));
    try testing.expect(try shows(a, s, junk));
    try expectValid(p, s);
}

test "any order gives the same state; repeats change nothing" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p = &f.params;
    const junk = try hiveOf(a, f.spam, "junk");
    const hive = try hiveOf(a, f.mira, "hive");
    const other = try hiveOf(a, f.mira, "other");
    var items: std.ArrayList([]const u8) = .empty;
    try items.appendSlice(a, &.{
        try f.list(f.mira, "hive", 1),
        try f.list(f.mira, "hive", 2),
        try f.list(f.spam, "junk", 1),
        try f.list(f.spam, "junk2", 1),
        try signed(a, f.mira, p, .{ .kind = .unlist, .hive = hive, .seq = 3 }),
        try f.list(f.mira, "other", 1),
        try f.mods(1, &.{pk(f.theo)}, &.{}),
        try f.mods(2, &.{ pk(f.ivy), pk(f.theo) }, &.{}),
        try f.hide(f.owner, .hide, junk, 1),
        try f.hide(f.ivy, .unhide, junk, 1), // loses: the hide wins the tie
        try f.hide(f.theo, .hide, other, 1), // a mod's hide at the same seq as ivy's unhide below
        try f.hide(f.ivy, .unhide, other, 2), // wins: a higher seq
        try f.hide(f.theo, .hide, other, 2), // ...but at seq 2 the hide wins the tie
        try f.ban(f.ivy, .ban, pk(f.spam), 1),
        try f.ban(f.owner, .ban, pk(f.mira), 1),
        try f.ban(f.theo, .unban, pk(f.mira), 2),
        try f.moved(f.owner, 2),
        try f.moved(f.owner, 5), // the highest series wins
    });
    var prng: std.Random.DefaultPrng = .init(0x77d);
    var first: ?[]const u8 = null;
    for (0..40) |round| {
        prng.random().shuffle([]const u8, items.items);
        var s: []const u8 = empty_state;
        if (round % 2 == 0) {
            // one at a time: send everything again until nothing changes, as peers that kept them would
            var last: []const u8 = "";
            while (!std.mem.eql(u8, last, s)) {
                last = s;
                for (items.items) |d| s = try apply(p, s, d);
            }
        } else {
            s = try apply(p, s, try std.mem.concat(a, u8, items.items[0 .. items.items.len / 2]));
            s = try apply(p, s, try std.mem.concat(a, u8, items.items));
            s = try apply(p, s, try std.mem.concat(a, u8, items.items));
        }
        if (first) |want| try testing.expectEqualStrings(want, s) else first = s;
    }
    try expectValid(p, first.?);
    const recs = try parseState(a, first.?);
    // nothing of mira shows ("hive" unlisted, "other" hidden at seq 2; her ban lifted), spam banned
    try testing.expectEqual(@as(usize, 0), try onCount(a, first.?));
    try testing.expectEqual(@as(usize, 1), kindCount(recs, .moved));
    for (recs) |r| if (r.body.kind == .moved) try testing.expectEqual(@as(u64, 5), r.body.seq);
}

test "a hide or ban before or after the listing it targets: the same state" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p = &f.params;
    const junk = try hiveOf(a, f.spam, "junk");
    const listing = try f.list(f.spam, "junk", 1);
    const keep = try f.list(f.mira, "hive", 1);
    for ([_][]const u8{ try f.hide(f.owner, .hide, junk, 1), try f.ban(f.owner, .ban, pk(f.spam), 1) }) |m| {
        const before = try apply(p, try apply(p, empty_state, m), try std.mem.concat(a, u8, &.{ listing, keep }));
        const after = try apply(p, try apply(p, empty_state, try std.mem.concat(a, u8, &.{ listing, keep })), m);
        const together = try apply(p, empty_state, try std.mem.concat(a, u8, &.{ keep, m, listing }));
        try testing.expectEqualStrings(before, after);
        try testing.expectEqualStrings(before, together);
        try testing.expect(!try shows(a, before, junk));
        try testing.expectEqual(@as(usize, 1), try onCount(a, before));
    }
    // two mods' hides of one hive at the same seq: the smaller line stays
    const mods = try f.mods(1, &.{ pk(f.theo), pk(f.ivy) }, &.{});
    const h1 = try f.hide(f.theo, .hide, junk, 1);
    const h2 = try f.hide(f.ivy, .hide, junk, 1);
    const s12 = try apply(p, try apply(p, empty_state, try std.mem.concat(a, u8, &.{ mods, h1 })), h2);
    const s21 = try apply(p, try apply(p, empty_state, try std.mem.concat(a, u8, &.{ mods, h2 })), h1);
    try testing.expectEqualStrings(s12, s21);
    try testing.expectEqual(@as(usize, 1), kindCount(try parseState(a, s12), .hide));
    try testing.expect(std.mem.indexOf(u8, s12, if (lessLine(h1, h2)) h1 else h2) != null);
}

test "the shared budget: listings get what moderation leaves, never less than 512, the lowest ranks" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = records.testKeyPair(9);
    const p = shardParams(pk(owner), 0, 1, 0);
    const pp = try checkParams(&p);
    // 1300 listings, 16 per key
    var listings: std.ArrayList(Record) = .empty;
    const owners = (budget + 20 + max_per_owner - 1) / max_per_owner;
    for (0..owners) |o| {
        const kp = keyPair(1, o);
        for (0..max_per_owner) |i| try listings.append(a, try fakeListing(a, kp, &p, try std.fmt.allocPrint(a, "h{d}", .{i})));
    }
    // bans by the owner of keys that list nothing
    var bans: std.ArrayList(Record) = .empty;
    for (0..max_moderation + 40) |i| try bans.append(a, try parseLine(a, try sign(a, owner, &p, .{ .kind = .ban, .signer = pk(owner), .key = pk(keyPair(2, i)), .seq = 1 })));

    var ranks: std.ArrayList([32]u8) = .empty;
    for (listings.items) |r| try ranks.append(a, r.rank);
    std.mem.sort([32]u8, ranks.items, {}, struct {
        fn f(_: void, x: [32]u8, y: [32]u8) bool {
            return std.mem.order(u8, &x, &y) == .lt;
        }
    }.f);
    for ([_]usize{ 0, 100, max_moderation, max_moderation + 40 }) |m| {
        const all = try std.mem.concat(a, Record, &.{ listings.items, bans.items[0..m] });
        const kept = try normalize(a, pp, all);
        const moderation: usize = @min(m, max_moderation);
        try testing.expectEqual(moderation, kindCount(kept, .ban));
        try testing.expectEqual(budget - moderation, kindCount(kept, .list));
        try testing.expect(kindCount(kept, .list) >= min_listings);
        // the lowest ranks
        for (kept) |r| if (r.body.kind == .list) try testing.expect(std.mem.order(u8, &r.rank, &ranks.items[budget - moderation - 1]) != .gt);
        // halves merged either way give the same, and it's a valid state within the size guard
        const half = all.len / 2;
        const want = try serialize(a, kept);
        try testing.expectEqualStrings(want, try serialize(a, try normalize(a, pp, try std.mem.concat(a, Record, &.{ try normalize(a, pp, all[half..]), try normalize(a, pp, all[0..half]) }))));
        try testing.expectEqualStrings(want, try serialize(a, try normalize(a, pp, try std.mem.concat(a, Record, &.{ try normalize(a, pp, all[0..half]), all[half..] }))));
        try testing.expect(want.len <= max_state);
    }
    // a ban frees its key's lines: 16 listings out, 1 ban in, the next 15 ranks in
    const full = try normalize(a, pp, listings.items);
    const victim = full[full.len - 1].body.owner();
    const with_ban = try normalize(a, pp, try std.mem.concat(a, Record, &.{ listings.items, &.{try parseLine(a, try sign(a, owner, &p, .{ .kind = .ban, .signer = pk(owner), .key = victim, .seq = 1 }))} }));
    try testing.expectEqual(@as(usize, budget - 1), kindCount(with_ban, .list));
    for (with_ban) |r| if (r.body.kind == .list) try testing.expect(!std.mem.eql(u8, &r.body.owner(), &victim));
}

test "the owner's and mods' own listings stay in a full budget" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = records.testKeyPair(9);
    const theo = records.testKeyPair(5);
    const p = shardParams(pk(owner), 0, 1, 0);
    const pp = try checkParams(&p);
    var others: std.ArrayList(Record) = .empty;
    for (0..budget / max_per_owner + 2) |o| {
        const kp = keyPair(3, o);
        for (0..max_per_owner) |i| try others.append(a, try fakeListing(a, kp, &p, try std.fmt.allocPrint(a, "h{d}", .{i})));
    }
    const full = try normalize(a, pp, others.items);
    var highest: [32]u8 = @splat(0);
    for (full) |r| if (std.mem.order(u8, &r.rank, &highest) == .gt) {
        highest = r.rank;
    };
    // a hive of theo's and of the owner's ranked above every kept one
    var mine: [2]Record = undefined;
    for ([_]Ed25519.KeyPair{ theo, owner }, &mine) |kp, *slot| {
        var i: usize = 0;
        while (true) : (i += 1) {
            const r = try fakeListing(a, kp, &p, try std.fmt.allocPrint(a, "mine{d}", .{i}));
            if (std.mem.order(u8, &r.rank, &highest) == .gt) {
                slot.* = r;
                break;
            }
        }
    }
    const mods = try parseLine(a, try sign(a, owner, &generationParams(pk(owner), 1), .{ .kind = .mods, .seq = 1, .mods = &.{pk(theo)} }));
    const kept = try normalize(a, pp, try std.mem.concat(a, Record, &.{ others.items, &mine, &.{mods} }));
    try testing.expectEqual(@as(usize, budget), kindCount(kept, .list));
    for (mine) |m| {
        var found = false;
        for (kept) |r| found = found or std.mem.eql(u8, r.line, m.line);
        try testing.expect(found);
    }
    // without the mods record, theo's is just another listing, out of the budget
    const plain = try normalize(a, pp, try std.mem.concat(a, Record, &.{ others.items, &mine }));
    for (plain) |r| try testing.expect(!std.mem.eql(u8, r.line, mine[0].line));
}

test "past 768 moderation targets: trimmed, never refused; the owner's first, taking out before putting back; concurrent last records converge" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p = &f.params;
    var lines: std.ArrayList(u8) = .empty;
    try lines.appendSlice(a, try f.mods(1, &.{ pk(f.theo), pk(f.ivy) }, &.{}));
    for (0..max_moderation - 1) |i| try lines.appendSlice(a, try f.ban(if (i % 2 == 0) f.theo else f.ivy, .ban, pk(keyPair(4, i)), 1));
    const nearly = try apply(p, empty_state, lines.items);
    try testing.expectEqual(@as(usize, max_moderation - 1), kindCount(try parseState(a, nearly), .ban));
    // peer A takes theo's last ban, peer B ivy's: both valid, and they merge alike both ways
    const x = try f.ban(f.theo, .ban, pk(keyPair(5, 0)), 1);
    const y = try f.ban(f.ivy, .ban, pk(keyPair(5, 1)), 1);
    const peer_a = try apply(p, nearly, x);
    const peer_b = try apply(p, nearly, y);
    try expectValid(p, peer_a);
    try expectValid(p, peer_b);
    const ab = (try t.update(Self, p, peer_a, &.{.{ .state = peer_b }})).ok.new_state;
    const ba = (try t.update(Self, p, peer_b, &.{.{ .state = peer_a }})).ok.new_state;
    try testing.expectEqualStrings(ab, ba);
    try expectValid(p, ab);
    try testing.expectEqual(@as(usize, max_moderation), kindCount(try parseState(a, ab), .ban));
    // a listing sent with the other peer's ban still gets in
    const listing = try f.list(f.mira, "hive", 1);
    const a2 = try apply(p, peer_a, try std.mem.concat(a, u8, &.{ y, listing }));
    const b2 = try apply(p, peer_b, try std.mem.concat(a, u8, &.{ x, listing }));
    try testing.expectEqualStrings(a2, b2);
    try testing.expectEqual(@as(usize, 1), try onCount(a, a2));
    // past the cap the owner's ban stays, and a mod's put-back goes before any take-out
    const owners = try f.ban(f.owner, .ban, pk(keyPair(5, 2)), 1);
    const back = try f.ban(f.theo, .unban, pk(keyPair(5, 3)), 1);
    const s = try apply(p, a2, try std.mem.concat(a, u8, &.{ back, owners }));
    try testing.expectEqual(@as(usize, max_moderation), kindCount(try parseState(a, s), .ban) + kindCount(try parseState(a, s), .unban));
    try testing.expect(std.mem.indexOf(u8, s, owners) != null);
    try testing.expect(std.mem.indexOf(u8, s, back) == null);
    try expectValid(p, s);
    // listings still get their floor
    try testing.expectEqual(@as(usize, 1), try onCount(a, s));
}

test "moved: the owner's, the highest series, outside the budget" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = records.testKeyPair(9);
    const p = shardParams(pk(owner), 0, 1, 0);
    const pp = try checkParams(&p);
    var all: std.ArrayList(Record) = .empty;
    for (0..budget / max_per_owner + 1) |o| {
        const kp = keyPair(6, o);
        for (0..max_per_owner) |i| try all.append(a, try fakeListing(a, kp, &p, try std.fmt.allocPrint(a, "h{d}", .{i})));
    }
    try all.append(a, try parseLine(a, try sign(a, owner, &p, .{ .kind = .moved, .seq = 1 })));
    try all.append(a, try parseLine(a, try sign(a, owner, &p, .{ .kind = .moved, .seq = 2 })));
    const kept = try normalize(a, pp, all.items);
    try testing.expectEqual(@as(usize, budget), kindCount(kept, .list));
    try testing.expectEqual(@as(usize, 1), kindCount(kept, .moved));
    try testing.expectEqual(Kind.moved, kept[0].body.kind);
    try testing.expectEqual(@as(u64, 2), kept[0].body.seq);
}

test "cost guards: more lines than a full state, or an update past a state's size, refused unread" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p = &f.params;
    // lines that parse but are never verified: the count refuses them first
    const one = "ban " ++ records.repeat("cd", 32) ++ " " ++ records.repeat("ef", 32) ++ " 1 " ++ records.repeat("0", sig_hex_len) ++ "\n";
    var lines: std.ArrayList(u8) = .empty;
    try lines.appendSlice(a, empty_state);
    for (0..max_lines + 1) |_| try lines.appendSlice(a, one);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, p, lines.items, .{})).ok);
    try testing.expect((try t.update(Self, p, empty_state, &.{.{ .delta = lines.items[empty_state.len..] }})) == .err);
    const huge = try a.alloc(u8, max_update + 1);
    @memset(huge, 'x');
    try testing.expect((try t.update(Self, p, empty_state, &.{.{ .delta = huge }})) == .err);
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, p, try std.mem.concat(a, u8, &.{ empty_state, huge }), .{})).ok);
}

test "cost guards across a call: its parts together bring at most a full state's new records" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p = &f.params;
    var bans: std.ArrayList([]const u8) = .empty;
    for (0..1600) |i| {
        var k: Key = @splat(0x77);
        std.mem.writeInt(u32, k[0..4], @intCast(i), .big);
        try bans.append(a, try signed(a, f.owner, p, .{ .kind = .ban, .signer = pk(f.owner), .key = k, .seq = 1 }));
    }
    const b = bans.items;
    // (a) one part of a full state's worth of new records: taken
    try testing.expect((try t.update(Self, p, empty_state, &.{.{ .delta = try std.mem.concat(a, u8, b[0..max_lines]) }})) == .ok);
    // (b) two parts, together past it: refused (each alone is taken)
    try testing.expect((try t.update(Self, p, empty_state, &.{ .{ .delta = try std.mem.concat(a, u8, b[0..800]) }, .{ .delta = try std.mem.concat(a, u8, b[800..1600]) } })) == .err);
    // (c) a state and a delta together past it: refused
    const part = try apply(p, empty_state, try std.mem.concat(a, u8, b[0..700]));
    try testing.expect((try t.update(Self, p, empty_state, &.{.{ .state_and_delta = .{ .state = part, .delta = try std.mem.concat(a, u8, b[700..1600]) } }})) == .err);
    // (d) lines already known, or repeated within the call, don't count
    try testing.expect((try t.update(Self, p, part, &.{ .{ .state = part }, .{ .delta = try std.mem.concat(a, u8, b[0..1200]) } })) == .ok);
    try testing.expect((try t.update(Self, p, empty_state, &.{ .{ .delta = try std.mem.concat(a, u8, b[0..900]) }, .{ .delta = try std.mem.concat(a, u8, b[0..900]) } })) == .ok);
}

test "only canonical records and states parse" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sig = records.repeat("0", sig_hex_len);
    const hive = records.repeat("ab", 32) ++ "68697665";
    const k = records.repeat("cd", 32);
    const k2 = records.repeat("ef", 32);
    _ = try parseLine(a, "list " ++ hive ++ " 1 0 " ++ about_json ++ " " ++ sig);
    _ = try parseLine(a, "unlist " ++ hive ++ " 2 77 " ++ sig);
    _ = try parseLine(a, "hide " ++ k ++ " " ++ hive ++ " 1 " ++ sig);
    _ = try parseLine(a, "unhide " ++ k ++ " " ++ hive ++ " 2 " ++ sig);
    _ = try parseLine(a, "ban " ++ k ++ " " ++ k2 ++ " 1 " ++ sig);
    _ = try parseLine(a, "unban " ++ k ++ " " ++ k2 ++ " 3 " ++ sig);
    _ = try parseLine(a, "mods 1 - - " ++ sig);
    _ = try parseLine(a, "mods 2 " ++ k ++ "," ++ k2 ++ " 0011223344556677,8899aabbccddeeff " ++ sig);
    _ = try parseLine(a, "moved 1 " ++ sig);
    _ = try parseLine(a, "moved 255 " ++ sig);
    for ([_][]const u8{
        "list " ++ hive ++ " 0 0 " ++ about_json ++ " " ++ sig,
        "list " ++ hive ++ " 01 0 " ++ about_json ++ " " ++ sig,
        "list " ++ hive ++ " 1 0 eyJ " ++ sig,
        "list " ++ hive ++ " 1 0 " ++ sig,
        "list " ++ records.repeat("AB", 32) ++ "68697665 1 0 " ++ about_json ++ " " ++ sig,
        "include " ++ hive ++ " 1 " ++ about_json ++ " " ++ sig, // a curated meadow's
        "exclude " ++ hive ++ " 1 " ++ sig,
        "hide " ++ k ++ " " ++ hive ++ " 0 " ++ sig,
        "ban " ++ k ++ " " ++ hive ++ " 1 " ++ sig,
        "mods 0 - - " ++ sig,
        "mods 1 " ++ k2 ++ "," ++ k ++ " - " ++ sig,
        "mods 1 - 8899aabbccddeeff,0011223344556677 " ++ sig,
        "moved 0 " ++ sig,
        "moved 256 " ++ sig, // a series is a byte
        "moved 01 " ++ sig,
        "moved 1 2 " ++ sig,
    }) |l| try testing.expectError(error.InvalidRecord, parseLine(a, l));
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &shardParams(@splat(1), 0, 1, 0), "hello", .{})).ok);
    // a valid state in another order isn't one
    const f: Fixture = .init(a);
    const s = try apply(&f.params, empty_state, try std.mem.concat(a, u8, &.{ try f.list(f.mira, "a", 1), try f.ban(f.owner, .ban, pk(f.spam), 1) }));
    try expectValid(&f.params, s);
    const body = s[empty_state.len..];
    const nl = std.mem.indexOfScalar(u8, body, '\n').? + 1;
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &f.params, try std.mem.concat(a, u8, &.{ empty_state, body[nl..], body[0..nl] }), .{})).ok);
}

test "the longest records parse: a full mods record, under the keeper's 16 KiB" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var keys: [max_mods]Key = undefined;
    for (&keys, 0..) |*k, i| k.* = @splat(@intCast(i + 1));
    var ids: [max_kept + 1]Id = undefined;
    for (&ids, 0..) |*id, i| {
        id.* = @splat(0);
        std.mem.writeInt(u32, id[4..8], @intCast(i), .big);
    }
    const owner = records.testKeyPair(9);
    const gen = generationParams(pk(owner), 16);
    const line = try sign(a, owner, &gen, .{ .kind = .mods, .seq = records.max_int, .mods = &keys, .kept = ids[0..max_kept] });
    try testing.expect(line.len < max_line);
    const r = try parseLine(a, line);
    try testing.expectEqual(@as(usize, max_kept), r.body.kept.len);
    try testing.expectError(error.InvalidRecord, parseLine(a, try sign(a, owner, &gen, .{ .kind = .mods, .seq = 1, .mods = &keys, .kept = &ids })));
    // a listing at its longest is max_listing_line
    var name: [records.max_name]u8 = @splat('x');
    const about: [max_about]u8 = @splat('A');
    const hive = try records.hiveParams(a, pk(owner), &name);
    const p = shardParams(pk(owner), 0, 1, 0);
    const longest = try sign(a, owner, &p, .{ .kind = .list, .hive = hive, .seq = records.max_int, .nonce = records.max_int, .about = &about });
    try testing.expectEqual(@as(usize, max_listing_line), longest.len);
    _ = try parseLine(a, longest);
}

test "peers catch up with summaries and deltas" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p = &f.params;
    const junk = try hiveOf(a, f.spam, "junk");
    const ahead = try apply(p, empty_state, try std.mem.concat(a, u8, &.{
        try f.list(f.mira, "a", 1),
        try f.mods(1, &.{pk(f.theo)}, &.{}),
        try f.hide(f.theo, .hide, junk, 1),
        try f.moved(f.owner, 1),
    }));
    var behind = try apply(p, empty_state, try f.list(f.spam, "junk", 1));
    const delta = (try t.delta(Self, p, ahead, (try t.summarize(Self, p, behind)).ok)).ok;
    behind = try apply(p, behind, delta);
    try testing.expectEqualStrings(ahead, behind);
}

test "numbers are at most 2^53 − 1: the page reads them exactly (HV-42)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sig = records.repeat("0", sig_hex_len);
    const hex = records.repeat("ab", 32) ++ "68697665";
    _ = try parseLine(a, "unlist " ++ hex ++ " 1 9007199254740991 " ++ sig);
    try testing.expectError(error.InvalidRecord, parseLine(a, "unlist " ++ hex ++ " 1 9007199254740992 " ++ sig));
    try testing.expectError(error.InvalidRecord, parseLine(a, "ban " ++ records.repeat("cd", 32) ++ " " ++ records.repeat("ef", 32) ++ " 9007199254740992 " ++ sig));
    try testing.expectError(error.InvalidRecord, parseLine(a, "mods 9007199254740992 - - " ++ sig));
}

/// Lines near the meadow's records: each a seed with 1 to 3 random edits.
fn mutatedLines(gpa: Allocator, seed: u64, n: usize) ![]const []const u8 {
    const sig = records.repeat("0", sig_hex_len);
    const hive = records.repeat("ab", 32) ++ "68697665";
    const k = records.repeat("cd", 32);
    const k2 = records.repeat("ef", 32);
    const seeds = [_][]const u8{
        "list " ++ hive ++ " 1 0 " ++ about_json ++ " " ++ sig,
        "list " ++ hive ++ " 9007199254740991 12 e30= " ++ sig,
        "unlist " ++ hive ++ " 2 77 " ++ sig,
        "hide " ++ k ++ " " ++ hive ++ " 1 " ++ sig,
        "unhide " ++ k ++ " " ++ hive ++ " 2 " ++ sig,
        "ban " ++ k ++ " " ++ k2 ++ " 1 " ++ sig,
        "unban " ++ k ++ " " ++ k2 ++ " 3 " ++ sig,
        "mods 1 - - " ++ sig,
        "mods 2 " ++ k ++ "," ++ k2 ++ " 0011223344556677,8899aabbccddeeff " ++ sig,
        "mods 3 " ++ k2 ++ " - " ++ sig,
    };
    const alpha = " -,0123456789abcdefABCDEF=+/xlimsuhbn";
    var prng: std.Random.DefaultPrng = .init(seed);
    const r = prng.random();
    const out = try gpa.alloc([]const u8, n);
    for (out) |*line| {
        var buf: std.ArrayList(u8) = .empty;
        try buf.appendSlice(gpa, seeds[r.uintLessThan(usize, seeds.len)]);
        for (0..r.intRangeAtMost(usize, 1, 3)) |_| {
            if (buf.items.len == 0) break;
            const pos = r.uintLessThan(usize, buf.items.len);
            switch (r.uintLessThan(u8, 4)) {
                0 => buf.items[pos] = alpha[r.uintLessThan(usize, alpha.len)],
                1 => _ = buf.orderedRemove(pos),
                2 => try buf.insert(gpa, pos, alpha[r.uintLessThan(usize, alpha.len)]),
                else => buf.items.len = pos,
            }
        }
        line.* = buf.items;
    }
    return out;
}

test "the meadow's records, differentially: 40,000 mutated lines parse alike, with the same fields" {
    const meadow = @import("meadow.zig");
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var valid: usize = 0;
    for (try mutatedLines(a, 0x3ead, 40_000)) |x| {
        if (x.len == 0) continue;
        const theirs = meadow.parseLine(a, x);
        const mine = parseLine(a, x);
        // include and exclude are a curated meadow's: refused here, by design
        if (theirs) |r| {
            if (r.body.kind == .include or r.body.kind == .exclude) {
                try testing.expectError(error.InvalidRecord, mine);
                continue;
            }
        } else |_| {}
        const ok_theirs = if (theirs) |_| true else |_| false;
        const ok_mine = if (mine) |_| true else |_| false;
        if (ok_theirs != ok_mine) {
            std.debug.print("meadow {} meadow-shard {}: {s}\n", .{ ok_theirs, ok_mine, x });
            return error.TestUnexpectedResult;
        }
        if (mine) |m| {
            valid += 1;
            const o = theirs catch unreachable;
            try testing.expectEqualStrings(@tagName(o.body.kind), @tagName(m.body.kind));
            try testing.expectEqualStrings(try meadow.formatBody(a, o.body), try formatBody(a, m.body));
            try testing.expectEqualSlices(u8, &o.rank, &m.rank);
            try testing.expectEqualSlices(u8, &meadow.lineId(x), &lineId(x));
        } else |_| {}
    }
    try testing.expect(valid > 1000);
}
