//! The meadow contract: a directory where hives can be found (HV-16; DESIGN.md,
//! "Meadow"). It's the only shared piece of Hive, and optional.
//!
//! Parameters pick the meadow:
//!
//!     0x01 ‖ curator key (32 bytes)   a curated meadow: only the curator adds and
//!                                     removes hives. Anyone can run one.
//!     0x02 ‖ owner key (32 bytes) ‖ series (1 byte)
//!                                     a moderated meadow (HV-63): any hive's owner
//!                                     lists it, with proof of work; the meadow's
//!                                     owner and the moderators they name take
//!                                     listings out (hide) and keys out (ban).
//!                                     The public meadow is one of these, its
//!                                     owner a key the page ships with; a flooded
//!                                     or full one moves on to the next series.
//!
//! (0x00 ‖ series, the unmoderated open meadow of HV-16, is gone: HV-63.)
//!
//! State: "hive-meadow-v1\n" followed by record lines, each ending in '\n':
//! the `mods` record first (if any), then the moderation records sorted by
//! line, then the listings sorted by hive (one line per hive). Records:
//!
//!     list <hive> <seq> <nonce> <about> <sig>      moderated, by the hive's owner
//!     unlist <hive> <seq> <nonce> <sig>            moderated, by the hive's owner
//!     mods <version> <mods> <kept> <sig>           moderated, by the meadow's owner
//!     hide <signer> <hive> <seq> <sig>             moderated, by the owner or a mod
//!     unhide <signer> <hive> <seq> <sig>           moderated, by the owner or a mod
//!     ban <signer> <key> <seq> <sig>               moderated, by the owner or a mod
//!     unban <signer> <key> <seq> <sig>             moderated, by the owner or a mod
//!     include <hive> <seq> <about> <sig>           curated, by the curator
//!     exclude <hive> <seq> <sig>                   curated, by the curator
//!
//! hive    the hive's params in hex (owner key ‖ name, records.zig).
//! seq     decimal, from 1. Per target (a hive's listing; a hive's hide or
//!         unhide; a key's ban or unban) the highest seq wins; at the same seq
//!         the record taking something out wins (unlist, exclude, hide, ban),
//!         then the smaller line. So taking out can't be undone by an older
//!         record arriving later, in any order, and putting back is a higher
//!         seq. The loser-proof winner stays as a tombstone (as honey's).
//! nonce   decimal: what the owner varied for the proof of work. Every list
//!         and unlist's work hash, BLAKE3 of the meadow's params ‖ its
//!         unsigned part (the line up to the space before the signature),
//!         starts with `open_difficulty` zero bits, unlists too: they take
//!         room as well. The params are in it (HV-45) so work done for one
//!         meadow or series doesn't count in another: moving to the next
//!         series after a flood makes a flooder do the work again.
//! about   base64 (standard) of short UTF-8 JSON, not read here: the page's
//!         listing (description, topics, default branch, archived, moved_to;
//!         web/meadow.js). At most `max_about` characters.
//! signer  the moderation record's signer, in hex: the owner or a mod.
//! key     an owner key (hex) whose listings a ban drops, now and later. The
//!         meadow's owner can't be banned.
//! mods    the meadow's moderators: "-" or sorted, comma-separated keys, at
//!         most `max_mods`, without the owner. `version` (in the seq field)
//!         from 1; the highest wins, then the smaller line.
//! kept    the moderation records of former mods that still count: "-" or
//!         sorted, comma-separated ids (the first 8 bytes of BLAKE3 of the
//!         record's line, in hex), at most `max_moderation`. A mod removed
//!         from `mods` signs nothing more that counts, but what they did
//!         stays (the owner's decision, HV-63): the page puts the ids of a
//!         leaving mod's records here when the owner saves the list. Ids, not
//!         keys, so a former mod can't add records later.
//!
//! The signature covers "hive-v1 meadow <params hex>\n" followed by the
//! unsigned part: what the keeper signs for contract type "meadow"
//! (keeper.zig asks first for list, include, hide, ban and mods: they make a
//! public statement with the user's key), so a record can't be replayed in
//! another meadow.
//!
//! normalize keeps, in a moderated meadow:
//!
//! 1. mods: the owner's record with the highest version.
//! 2. moderation records signed by the owner, a mod, or kept; per target the
//!    winner. Refused past `max_moderation` (never evicted: hides and bans
//!    are what keep the meadow clean); taking a mod's records out with a new
//!    `mods` makes room, or the meadow moves to the next series.
//! 3. listings, per hive the winner, unless the hive is hidden or its owner
//!    banned (dropped, the hide or ban the tombstone that keeps them out);
//!    at most `max_per_owner` hives per owner key and `max_hives` in all.
//!
//! **Spam.** Anyone can make keys and hives, so each listing costs work:
//! about 2^20 BLAKE3 hashes on average, about 4 s in a page on a laptop
//! (280k hashes/s measured in JavaScriptCore; slower phones take several
//! times that), while checking one is a single hash. The listing caps keep
//! the hives with the lowest rank, BLAKE3 of the hive's params: a property of
//! the hive, not of its record, so the merge is a pure function of the
//! records it holds (a hive evicted once stays evicted under any superset; a
//! cap that refused newcomers once full would depend on arrival order). A
//! hive's rank can't be chosen without grinding keys or names, itself work.
//! Moderators then take out what's left. A curated meadow needs no work:
//! only its curator writes to it.
//!
//! Like buzz, it merges in any order with one caveat: a record dropped on one
//! peer because the state it met didn't allow it yet (a mod's hide before
//! the mods record naming them, a listing of a key banned and unbanned
//! since) comes back only with a sync from a peer that kept it.
//!
//! A full state is about 1 MB and 1256 signature checks (DESIGN.md, "Contract
//! cost"); an update checks only the lines it hasn't seen.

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
/// Leading zero bits every listing's work hash needs; web/meadow.js `DIFFICULTY` must match.
pub const open_difficulty = 20;
/// Most hives kept (tombstones included); web/meadow.js `MAX` must match.
pub const max_hives = 1000;
/// Most hives per owner key in a moderated meadow (tombstones included).
pub const max_per_owner = 16;
/// Most moderation records (hides, unhides, bans, unbans) kept; past it new ones are refused.
pub const max_moderation = 256;
/// Most moderators.
pub const max_mods = 32;
/// Longest `about` (base64 characters, 384 bytes of JSON).
pub const max_about = 512;
/// The keeper signs lines up to 16 KiB (keeper.zig max_line); a full mods record is about 7 KiB.
pub const max_line = 16 * 1024;
/// Most lines in a state or a delta.
const max_lines = max_hives + max_moderation + 1;

const empty_state = header ++ "\n";

/// A moderation record's id in `kept`: the first 8 bytes of BLAKE3 of its line.
pub const Id = [8]u8;

pub const Kind = enum { list, unlist, include, exclude, hide, unhide, ban, unban, mods };

pub const Body = struct {
    kind: Kind,
    /// The hive's params (owner key ‖ name): list, unlist, include, exclude, hide, unhide.
    hive: []const u8 = "",
    /// The seq; for mods, the version.
    seq: u64,
    /// list and unlist only.
    nonce: u64 = 0,
    /// list and include only.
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
            .unlist, .exclude, .hide, .ban => true,
            else => false,
        };
    }

    /// Shows a hive: the listing kinds that put one in the meadow.
    pub fn on(b: Body) bool {
        return b.kind == .list or b.kind == .include;
    }

    pub fn isListing(b: Body) bool {
        return switch (b.kind) {
            .list, .unlist, .include, .exclude => true,
            else => false,
        };
    }

    pub fn isModeration(b: Body) bool {
        return switch (b.kind) {
            .hide, .unhide, .ban, .unban => true,
            else => false,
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

pub const Moderated = struct { owner: Key, series: u8 };
pub const Params = union(enum) { curated: Key, moderated: Moderated };

pub fn checkParams(params: []const u8) error{InvalidParams}!Params {
    if (params.len == 33 and params[0] == 1) return .{ .curated = params[1..33].* };
    if (params.len == 34 and params[0] == 2) return .{ .moderated = .{ .owner = params[1..33].*, .series = params[33] } };
    return error.InvalidParams;
}

pub fn curatedParams(curator: Key) [33]u8 {
    return [1]u8{1} ++ curator;
}

pub fn moderatedParams(owner: Key, series: u8) [34]u8 {
    return [1]u8{2} ++ owner ++ [1]u8{series};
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
        .include => w.print("include {x} {d} {s}", .{ b.hive, b.seq, b.about }),
        .exclude => w.print("exclude {x} {d}", .{ b.hive, b.seq }),
        .hide, .unhide => w.print("{t} {x} {x} {d}", .{ b.kind, &b.signer, b.hive, b.seq }),
        .ban, .unban => w.print("{t} {x} {x} {d}", .{ b.kind, &b.signer, &b.key, b.seq }),
        .mods => blk: {
            w.print("mods {d} ", .{b.seq}) catch |e| break :blk e;
            writeKeys(w, b.mods) catch |e| break :blk e;
            w.writeByte(' ') catch |e| break :blk e;
            break :blk writeIds(w, b.kept);
        },
    }) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

/// What a listing's proof of work is counted on: BLAKE3 of the meadow's
/// params ‖ the record's unsigned part (HV-45), so work done for one meadow
/// or series doesn't count in another. The params have a fixed length per
/// kind, so the concatenation is unambiguous. web/meadow.js `workId` matches.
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

/// A record's id, for a mods record's `kept` and for summaries: the first 8 bytes of BLAKE3 of its line.
pub fn lineId(line: []const u8) Id {
    return freenet.types.blake3(&.{line})[0..8].*;
}

/// The work a record needs in this meadow: listings in a moderated one.
pub fn difficulty(p: Params, kind: Kind) u32 {
    return switch (p) {
        .moderated => if (kind == .list or kind == .unlist) open_difficulty else 0,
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

pub const VerifyError = error{ WrongMeadow, NotEnoughWork, BadSignature, OwnerBanned, OwnerAsMod, OutOfMemory };

/// The kind fits the meadow, the work, and the signature: in a moderated
/// meadow the hive's owner's (listings), the meadow owner's (mods), or the
/// record's signer's (moderation: whether that signer may moderate is
/// normalize's to decide, from the mods record it holds); the curator's in a
/// curated one.
pub fn verify(gpa: Allocator, p: Params, raw_params: []const u8, rec: Record) VerifyError!void {
    const b = rec.body;
    const signer: Key = switch (p) {
        .moderated => |m| switch (b.kind) {
            .list, .unlist => blk: {
                if (work(workId(raw_params, rec.unsigned())) < open_difficulty) return error.NotEnoughWork;
                break :blk b.owner();
            },
            .mods => blk: {
                if (contains(b.mods, m.owner)) return error.OwnerAsMod;
                break :blk m.owner;
            },
            .hide, .unhide => b.signer,
            .ban, .unban => blk: {
                if (std.mem.eql(u8, &b.key, &m.owner)) return error.OwnerBanned;
                break :blk b.signer;
            },
            .include, .exclude => return error.WrongMeadow,
        },
        .curated => |curator| blk: {
            if (b.kind != .include and b.kind != .exclude) return error.WrongMeadow;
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
        if (out.items.len == max_moderation or hex.len != 16) return error.InvalidRecord;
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
        .list, .unlist, .include, .exclude => {
            b.hive = try hiveField(gpa, it.next());
            b.seq = try records.int(it.next());
            if (kind == .list or kind == .unlist) b.nonce = try records.int(it.next());
            if (kind == .list or kind == .include) {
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

/// Which of two records of the same target wins: the higher seq, then the one taking out, then the smaller line.
fn wins(a: Record, b: Record) bool {
    if (a.body.seq != b.body.seq) return a.body.seq > b.body.seq;
    if (a.body.takesOut() != b.body.takesOut()) return a.body.takesOut();
    return std.mem.order(u8, a.line, b.line) == .lt;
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
    return std.mem.order(u8, a.line, b.line) == .lt;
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

pub const NormalizeError = error{ ModerationFull, OutOfMemory };

/// The state's records, in its order (see the top of this file). Refuses a
/// moderated meadow whose moderation records, after the rules, are more than
/// `max_moderation`.
pub fn normalize(gpa: Allocator, p: Params, all: []const Record) NormalizeError![]Record {
    var out: std.ArrayList(Record) = .empty;
    var hidden: std.StringHashMapUnmanaged(void) = .empty;
    var banned: std.AutoHashMapUnmanaged(Key, void) = .empty;

    if (p == .moderated) {
        const owner = p.moderated.owner;
        // 1. mods: the highest version, then the smaller line
        var mods: ?Record = null;
        for (all) |r| if (r.body.kind == .mods) {
            if (mods == null or r.body.seq > mods.?.body.seq or (r.body.seq == mods.?.body.seq and std.mem.order(u8, r.line, mods.?.line) == .lt)) mods = r;
        };
        const mod_keys: []const Key = if (mods) |m| m.body.mods else &.{};
        const kept: []const Id = if (mods) |m| m.body.kept else &.{};
        if (mods) |m| try out.append(gpa, m);

        // 2. moderation: signed by the owner, a mod, or kept; per target the winner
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
        if (winners.items.len > max_moderation) return error.ModerationFull;
        for (winners.items) |r| switch (r.body.kind) {
            .hide => try hidden.put(gpa, r.body.hive, {}),
            .ban => try banned.put(gpa, r.body.key, {}),
            else => {},
        };
        std.mem.sort(Record, winners.items, {}, lessByLine);
        try out.appendSlice(gpa, winners.items);
    }

    // 3. listings: per hive the winner, not hidden or banned; the caps
    var listings: std.ArrayList(Record) = .empty;
    for (all) |r| if (r.body.isListing()) try listings.append(gpa, r);
    std.mem.sort(Record, listings.items, {}, lessByHive);
    var one: std.ArrayList(Record) = .empty;
    for (listings.items) |r| {
        if (one.items.len > 0 and std.mem.eql(u8, one.items[one.items.len - 1].body.hive, r.body.hive)) continue;
        if (hidden.contains(r.body.hive) or banned.contains(r.body.owner())) continue;
        try one.append(gpa, r);
    }
    var capped = one.items;
    if (p == .moderated) {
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
    const shown = capped[0..@min(capped.len, max_hives)];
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

fn meadowParams(c: *freenet.Contract) error{ContractFailed}!Params {
    return checkParams(c.parameters) catch c.fail("parameters must be 0x01 and a curator's key (a curated meadow), or 0x02, an owner's key and a series byte (a moderated meadow)");
}

fn verifyOrFail(c: *freenet.Contract, p: Params, r: Record) !void {
    verify(c.allocator, p, c.parameters, r) catch |err| return switch (err) {
        error.WrongMeadow => c.fail(if (p == .moderated) "a moderated meadow takes list, unlist, mods and moderation records" else "a curated meadow takes include and exclude records"),
        error.NotEnoughWork => c.fail("a record without enough proof of work"),
        error.BadSignature => c.fail("bad signature"),
        error.OwnerBanned => c.fail("a meadow's owner can't be banned from it"),
        error.OwnerAsMod => c.fail("a meadow's owner moderates it already; mods names the others"),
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
    const normal = normalize(c.allocator, p, recs) catch |err| switch (err) {
        error.ModerationFull => return .invalid,
        error.OutOfMemory => return error.OutOfMemory,
    };
    const canonical = try serialize(c.allocator, normal);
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
    const normal = normalize(gpa, p, all.items) catch |err| switch (err) {
        error.ModerationFull => return c.fail("the meadow's moderation is full: take a former moderator's records out, or move to the next series"),
        error.OutOfMemory => return error.OutOfMemory,
    };
    return .{ .new_state = try serialize(gpa, normal) };
}

/// Sorted 8-byte prefixes of BLAKE3(line), one per record (as the hive contract's).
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

/// A signed line with a newline; listings stamped for a moderated meadow.
fn signed(a: Allocator, kp: Ed25519.KeyPair, p: []const u8, b: Body) ![]const u8 {
    const body = if (b.kind == .list or b.kind == .unlist) try stamp(a, p, b, open_difficulty) else b;
    return std.fmt.allocPrint(a, "{s}\n", .{try sign(a, kp, p, body)});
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

fn onCount(a: Allocator, state: []const u8) !usize {
    var n: usize = 0;
    for (try parseState(a, state)) |r| n += @intFromBool(r.body.on());
    return n;
}

fn shows(a: Allocator, state: []const u8, hive: []const u8) !bool {
    for (try parseState(a, state)) |r| if (r.body.on() and std.mem.eql(u8, r.body.hive, hive)) return true;
    return false;
}

/// The test meadow: owned by key 9, series 0.
const Fixture = struct {
    a: Allocator,
    owner: Ed25519.KeyPair,
    theo: Ed25519.KeyPair, // a mod
    ivy: Ed25519.KeyPair, // another mod
    mira: Ed25519.KeyPair, // lists hives
    spam: Ed25519.KeyPair, // lists spam
    params: [34]u8,

    fn init(a: Allocator) Fixture {
        const owner = records.testKeyPair(9);
        return .{
            .a = a,
            .owner = owner,
            .theo = records.testKeyPair(5),
            .ivy = records.testKeyPair(6),
            .mira = records.testKeyPair(2),
            .spam = records.testKeyPair(3),
            .params = moderatedParams(pk(owner), 0),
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
};

test "an owner lists a hive, updates and unlists it" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p = &f.params;
    const hive = try hiveOf(a, f.mira, "hive");

    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, empty_state, .{})).ok);
    var s = try apply(p, empty_state, try f.list(f.mira, "hive", 1));
    try testing.expectEqual(@as(usize, 1), try onCount(a, s));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, s, .{})).ok);
    // a newer listing replaces it
    const v2 = try signed(a, f.mira, p, .{ .kind = .list, .hive = hive, .seq = 2, .about = "e30=" });
    s = try apply(p, s, v2);
    try testing.expectEqualStrings(v2, s[empty_state.len..]);
    // unlisted: a tombstone; the old listing again changes nothing
    s = try apply(p, s, try signed(a, f.mira, p, .{ .kind = .unlist, .hive = hive, .seq = 3 }));
    try testing.expectEqual(@as(usize, 0), try onCount(a, s));
    try testing.expectEqual(@as(usize, 1), (try parseState(a, s)).len);
    try testing.expectEqualStrings(s, try apply(p, s, v2));
    s = try apply(p, s, try f.list(f.mira, "hive", 4));
    try testing.expectEqual(@as(usize, 1), try onCount(a, s));
}

test "refused: another key's listing, too little work, the wrong kind, another meadow's signature" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p = &f.params;
    const hive = try hiveOf(a, f.mira, "hive");

    // spam lists mira's hive
    const forged = try signed(a, f.spam, p, .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json });
    try testing.expectEqualStrings("bad signature", try refusal(p, empty_state, forged));
    // no work: find a nonce whose id has fewer zero bits than needed
    var lazy: Body = .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json };
    while (work(workId(p, try formatBody(a, lazy))) >= open_difficulty) lazy.nonce += 1;
    const cheap = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, f.mira, p, lazy)});
    try testing.expectEqualStrings("a record without enough proof of work", try refusal(p, empty_state, cheap));
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, p, try std.mem.concat(a, u8, &.{ empty_state, cheap }), .{})).ok);
    // include belongs to curated meadows
    const inc = try signed(a, f.mira, p, .{ .kind = .include, .hive = hive, .seq = 1, .about = about_json });
    try testing.expectEqualStrings("a moderated meadow takes list, unlist, mods and moderation records", try refusal(p, empty_state, inc));
    // a listing stamped and signed for series 1 isn't one for series 0: its work doesn't count here
    const p1 = moderatedParams(pk(f.owner), 1);
    const other = try signed(a, f.mira, &p1, .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json });
    try testing.expectEqualStrings("a record without enough proof of work", try refusal(p, empty_state, other));
    // nor is its signature, with work for series 0 (a found nonce, then the series 1 signature)
    const stamped0 = try stamp(a, p, .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json }, open_difficulty);
    const signed1 = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, f.mira, &p1, stamped0)});
    try testing.expectEqualStrings("bad signature", try refusal(p, empty_state, signed1));
    // mods only from the meadow's owner; the owner isn't a mod, nor banned
    try testing.expectEqualStrings("bad signature", try refusal(p, empty_state, try signed(a, f.theo, p, .{ .kind = .mods, .seq = 1, .mods = &.{pk(f.theo)} })));
    try testing.expectEqualStrings("a meadow's owner moderates it already; mods names the others", try refusal(p, empty_state, try f.mods(1, &.{pk(f.owner)}, &.{})));
    try testing.expectEqualStrings("a meadow's owner can't be banned from it", try refusal(p, empty_state, try f.ban(f.theo, .ban, pk(f.owner), 1)));
    // a moderation record signed by someone other than its signer field
    const lying = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, f.spam, p, .{ .kind = .hide, .signer = pk(f.owner), .hive = hive, .seq = 1 })});
    try testing.expectEqualStrings("bad signature", try refusal(p, empty_state, lying));
    // parameters that aren't a meadow's, the old open meadow's among them
    try testing.expect((try t.validate(Self, "x", empty_state, .{})) == .err);
    try testing.expect((try t.validate(Self, &[_]u8{ 0, 0 }, empty_state, .{})) == .err);
    try testing.expect((try t.validate(Self, p[0..33], empty_state, .{})) == .err);
}

test "work is bound to the meadow (HV-45): a listing stamped for series 0, signed for series 1, is refused there" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p0 = f.params;
    const p1 = moderatedParams(pk(f.owner), 1);
    const hive = try hiveOf(a, f.mira, "hive");
    // the flood: stamp once for series 0, then sign the same unsigned line for series 1
    const b = try stamp(a, &p0, .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json }, open_difficulty);
    try testing.expect(work(workId(&p0, try formatBody(a, b))) >= open_difficulty);
    try testing.expect(work(workId(&p1, try formatBody(a, b))) < open_difficulty);
    const in0 = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, f.mira, &p0, b)});
    const in1 = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, f.mira, &p1, b)});
    _ = try apply(&p0, empty_state, in0);
    try testing.expectEqualStrings("a record without enough proof of work", try refusal(&p1, empty_state, in1));
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &p1, try std.mem.concat(a, u8, &.{ empty_state, in1 }), .{})).ok);
    // stamped for series 1, it's kept there
    _ = try apply(&p1, empty_state, try signed(a, f.mira, &p1, .{ .kind = .list, .hive = hive, .seq = 1, .about = about_json }));
    // and another owner's meadow is another meadow
    const theirs = moderatedParams(pk(f.theo), 0);
    try testing.expectEqualStrings("a record without enough proof of work", try refusal(&theirs, empty_state, in0));
}

test "the work hash: BLAKE3 of params ‖ unsigned part, as web/meadow.js computes it" {
    // web_test.js "meadow proof of work" checks the same value
    const unsigned_part = "unlist " ++ records.repeat("ab", 32) ++ "68697665 1 0";
    const params = moderatedParams(@splat(0xcd), 1);
    const id = workId(&params, unsigned_part);
    var want: [32]u8 = undefined;
    Blake3.hash(&params ++ unsigned_part, &want, .{});
    try testing.expectEqualSlices(u8, &want, &id);
    try testing.expectEqualStrings("45c98099e09b53c1103af2959d6582c7232d7c62650dfa24aa4f8ab42808a9cc", &std.fmt.bytesToHex(id, .lower));
}

test "the owner and mods hide hives and ban keys; unhide and unban put them back" {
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
    // theo isn't a mod yet: his hide is dropped
    const theo_hide = try f.hide(f.theo, .hide, junk, 1);
    s = try apply(p, s, theo_hide);
    try testing.expectEqual(@as(usize, 3), try onCount(a, s));
    // the owner names theo; his hide now counts, and the listing is gone for good
    s = try apply(p, s, try std.mem.concat(a, u8, &.{ try f.mods(1, &.{pk(f.theo)}, &.{}), theo_hide }));
    try testing.expect(!try shows(a, s, junk));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, s, .{})).ok);
    // the hidden listing again, or a newer one, changes nothing
    try testing.expectEqualStrings(s, try apply(p, s, try f.list(f.spam, "junk", 2)));
    // a ban drops every listing of the key, and later ones
    s = try apply(p, s, try f.ban(f.theo, .ban, pk(f.spam), 1));
    try testing.expect(!try shows(a, s, junk2));
    try testing.expectEqual(@as(usize, 1), try onCount(a, s));
    try testing.expectEqualStrings(s, try apply(p, s, try f.list(f.spam, "junk3", 1)));
    // an unban at the same seq loses to the ban; a higher one wins, and a new listing shows
    try testing.expectEqualStrings(s, try apply(p, s, try f.ban(f.owner, .unban, pk(f.spam), 1)));
    s = try apply(p, s, try f.ban(f.owner, .unban, pk(f.spam), 2));
    s = try apply(p, s, try f.list(f.spam, "junk3", 1));
    try testing.expectEqual(@as(usize, 2), try onCount(a, s));
    // unhide: the owner lists the hive again and it shows
    s = try apply(p, s, try f.hide(f.owner, .unhide, junk, 2));
    s = try apply(p, s, try f.list(f.spam, "junk", 3));
    try testing.expect(try shows(a, s, junk));
    try testing.expect(try shows(a, s, good));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, s, .{})).ok);
}

test "a removed mod's records stay when kept; what they sign later doesn't count" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p = &f.params;
    const junk = try hiveOf(a, f.spam, "junk");
    const good = try hiveOf(a, f.mira, "hive");

    var s = try apply(p, empty_state, try std.mem.concat(a, u8, &.{
        try f.list(f.mira, "hive", 1),            try f.list(f.spam, "junk", 1),
        try f.mods(1, &.{pk(f.theo)}, &.{}), try f.hide(f.theo, .hide, junk, 1),
    }));
    try testing.expect(!try shows(a, s, junk));
    // the owner removes theo, keeping his hide (the page puts its id in kept)
    const theo_hide = std.mem.trimEnd(u8, try f.hide(f.theo, .hide, junk, 1), "\n");
    s = try apply(p, s, try f.mods(2, &.{}, &.{lineId(theo_hide)}));
    try testing.expect(!try shows(a, s, junk));
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, s, .{})).ok);
    // what theo signs now doesn't count
    s = try apply(p, s, try f.hide(f.theo, .hide, good, 1));
    try testing.expect(try shows(a, s, good));
    // without the id in kept, his hide goes with him (a peer that still has the listing brings it back)
    const dropped = try apply(p, s, try f.mods(3, &.{}, &.{}));
    try testing.expect(try shows(a, try apply(p, dropped, try f.list(f.spam, "junk", 1)), junk));
}

test "any order gives the same state; repeats change nothing" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p = &f.params;
    const junk = try hiveOf(a, f.spam, "junk");
    const hive = try hiveOf(a, f.mira, "hive");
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
        try f.ban(f.ivy, .ban, pk(f.spam), 1),
        try f.ban(f.owner, .ban, pk(f.mira), 1),
        try f.ban(f.theo, .unban, pk(f.mira), 2),
    });
    var prng: std.Random.DefaultPrng = .init(0x4d);
    var first: ?[]const u8 = null;
    for (0..30) |round| {
        prng.random().shuffle([]const u8, items.items);
        var s: []const u8 = empty_state;
        if (round % 2 == 0) {
            // one at a time: a record the state didn't allow yet (a mod's before the mods
            // naming them, a listing while its key was banned) is dropped, so send everything
            // again until nothing changes, as peers that kept them would
            var last: []const u8 = "";
            while (!std.mem.eql(u8, last, s)) {
                last = s;
                for (items.items) |d| s = try apply(p, s, d);
            }
        } else {
            s = try apply(p, s, try std.mem.concat(a, u8, items.items[0 .. items.items.len / 2]));
            s = try apply(p, s, try std.mem.concat(a, u8, items.items));
            s = try apply(p, s, try std.mem.concat(a, u8, items.items)); // what the half dropped
        }
        if (first) |want| try testing.expectEqualStrings(want, s) else first = s;
    }
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, first.?, .{})).ok);
    // mira's "other" shows (her ban lifted); "hive" unlisted; spam banned
    try testing.expectEqual(@as(usize, 1), try onCount(a, first.?));
}

test "moderation is capped, never evicted: past the cap new records are refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const f: Fixture = .init(a);
    const p = &f.params;
    var bans: std.ArrayList(u8) = .empty;
    for (0..max_moderation) |i| {
        var k: Key = @splat(0);
        std.mem.writeInt(u32, k[0..4], @intCast(i + 1), .little);
        try bans.appendSlice(a, try f.ban(f.owner, .ban, k, 1));
    }
    var s = try apply(p, empty_state, bans.items);
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, p, s, .{})).ok);
    // a new target is refused; a newer record for a known target isn't
    var k: Key = @splat(0xee);
    try testing.expectEqualStrings("the meadow's moderation is full: take a former moderator's records out, or move to the next series", try refusal(p, s, try f.ban(f.owner, .ban, k, 1)));
    k = @splat(0);
    std.mem.writeInt(u32, k[0..4], 1, .little);
    s = try apply(p, s, try f.ban(f.owner, .unban, k, 2));
    // a state over the cap isn't valid
    const over = try std.mem.concat(a, u8, &.{ s, try f.ban(f.owner, .ban, @splat(0xee), 1) });
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, p, over, .{})).ok);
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
    try testing.expectEqualStrings("bad signature", try refusal(&p, s, own));
    const listed = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, mira, &p, .{ .kind = .list, .hive = hive, .seq = 2, .about = about_json })});
    try testing.expectEqualStrings("a curated meadow takes include and exclude records", try refusal(&p, s, listed));
    const hide = try signed(a, curator, &p, .{ .kind = .hide, .signer = pk(curator), .hive = hive, .seq = 1 });
    try testing.expectEqualStrings("a curated meadow takes include and exclude records", try refusal(&p, s, hide));
    s = try apply(&p, s, try signed(a, curator, &p, .{ .kind = .exclude, .hive = hive, .seq = 2 }));
    try testing.expectEqual(@as(usize, 0), try onCount(a, s));
}

test "a curated meadow merges in any order too" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const curator = records.testKeyPair(9);
    const p = curatedParams(curator.public_key.toBytes());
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
    const line = try sign(a, kp, p, .{ .kind = .list, .hive = try hiveOf(a, kp, name), .seq = 1, .about = about_json });
    return parseLine(a, line);
}

test "caps keep the lowest ranks, per owner and in all, in any order" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = moderatedParams(pk(records.testKeyPair(9)), 0);
    const moderated = checkParams(&p) catch unreachable;
    // one owner with more than max_per_owner hives
    const mira = records.testKeyPair(2);
    var mine: std.ArrayList(Record) = .empty;
    for (0..max_per_owner + 5) |i| try mine.append(a, try fakeRecord(a, mira, &p, try std.fmt.allocPrint(a, "h{d}", .{i})));
    const kept = try normalize(a, moderated, mine.items);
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
    const all = try normalize(a, moderated, many.items);
    try testing.expectEqual(@as(usize, max_hives), all.len);
    const half = many.items.len / 2;
    const s1 = try normalize(a, moderated, many.items[half..]);
    const s2 = try normalize(a, moderated, many.items[0..half]);
    const want = try serialize(a, all);
    try testing.expectEqualStrings(want, try serialize(a, try normalize(a, moderated, try std.mem.concat(a, Record, &.{ s1, s2 }))));
    try testing.expectEqualStrings(want, try serialize(a, try normalize(a, moderated, try std.mem.concat(a, Record, &.{ s2, many.items[half..] }))));
}

test "only canonical records and states parse" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sig = records.repeat("0", sig_hex_len);
    const hive = records.repeat("ab", 32) ++ "68697665"; // key ‖ "hive"
    const k = records.repeat("cd", 32);
    const k2 = records.repeat("ef", 32);
    _ = try parseLine(a, "list " ++ hive ++ " 1 0 " ++ about_json ++ " " ++ sig);
    _ = try parseLine(a, "unlist " ++ hive ++ " 2 77 " ++ sig);
    _ = try parseLine(a, "include " ++ hive ++ " 1 " ++ about_json ++ " " ++ sig);
    _ = try parseLine(a, "exclude " ++ hive ++ " 1 " ++ sig);
    _ = try parseLine(a, "hide " ++ k ++ " " ++ hive ++ " 1 " ++ sig);
    _ = try parseLine(a, "unhide " ++ k ++ " " ++ hive ++ " 2 " ++ sig);
    _ = try parseLine(a, "ban " ++ k ++ " " ++ k2 ++ " 1 " ++ sig);
    _ = try parseLine(a, "unban " ++ k ++ " " ++ k2 ++ " 3 " ++ sig);
    _ = try parseLine(a, "mods 1 - - " ++ sig);
    _ = try parseLine(a, "mods 2 " ++ k ++ "," ++ k2 ++ " 0011223344556677,8899aabbccddeeff " ++ sig);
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
        "hide " ++ hive ++ " 1 " ++ sig, // no signer
        "hide " ++ k ++ " " ++ hive ++ " 0 " ++ sig, // seq 0
        "ban " ++ k ++ " " ++ hive ++ " 1 " ++ sig, // a hive, not a key
        "mods 0 - - " ++ sig, // version 0
        "mods 1 " ++ k2 ++ "," ++ k ++ " - " ++ sig, // unsorted
        "mods 1 " ++ k ++ "," ++ k ++ " - " ++ sig, // repeated
        "mods 1 - 8899aabbccddeeff,0011223344556677 " ++ sig, // unsorted ids
        "mods 1 - 00112233 " ++ sig, // short id
        "mods 1 " ++ k ++ " " ++ sig, // no kept
    }) |l| try testing.expectError(error.InvalidRecord, parseLine(a, l));
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, &moderatedParams(@splat(1), 0), "hello", .{})).ok);
}

test "the longest records parse: a full mods record" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var keys: [max_mods]Key = undefined;
    for (&keys, 0..) |*k, i| k.* = @splat(@intCast(i + 1));
    var ids: [max_moderation]Id = undefined;
    for (&ids, 0..) |*id, i| {
        id.* = @splat(0);
        std.mem.writeInt(u32, id[4..8], @intCast(i), .big);
    }
    const owner = records.testKeyPair(9);
    const p = moderatedParams(pk(owner), 0);
    const line = try sign(a, owner, &p, .{ .kind = .mods, .seq = records.max_int, .mods = &keys, .kept = &ids });
    try testing.expect(line.len < max_line);
    const r = try parseLine(a, line);
    try testing.expectEqual(@as(usize, max_mods), r.body.mods.len);
    try testing.expectEqual(@as(usize, max_moderation), r.body.kept.len);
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
        try f.list(f.ivy, "c", 1),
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
    // a nonce (the listings' work), a ban's seq and a mods version have the same limit
    const sig = records.repeat("0", sig_hex_len);
    const hex = try std.fmt.allocPrint(a, "{x}", .{hive});
    _ = try parseLine(a, try std.mem.concat(a, u8, &.{ "unlist ", hex, " 1 9007199254740991 ", sig }));
    try testing.expectError(error.InvalidRecord, parseLine(a, try std.mem.concat(a, u8, &.{ "unlist ", hex, " 1 9007199254740992 ", sig })));
    try testing.expectError(error.InvalidRecord, parseLine(a, "ban " ++ records.repeat("cd", 32) ++ " " ++ records.repeat("ef", 32) ++ " 9007199254740992 " ++ sig));
    try testing.expectError(error.InvalidRecord, parseLine(a, "mods 9007199254740992 - - " ++ sig));
}
