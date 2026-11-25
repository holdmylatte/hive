//! The "CI wanted" board (HV-130 step 3; HV-118 phase 2): the records of the
//! `ci-wanted` contract (src/contracts/ci_wanted.zig), shared with
//! `hive-runner`, which reads them (step 7). web/ciwanted.js is the page's
//! twin; both run the vectors in testdata/ci_wanted_vectors.json
//! (tests/ciwanted_test.js). HV-130's task file, "The CI wanted board", says
//! why it is shaped so.
//!
//! **Sharded, by period.** Parameters (39 bytes):
//!
//!     0x05 ‖ the public meadow's owner key (32) ‖ period (2, big-endian)
//!          ‖ shard count (2, big-endian) ‖ shard index (2, big-endian)
//!
//! period  Unix seconds ÷ `period_seconds` (30 days): each period is a fresh
//!         set of contracts, so posts expire with it and the contract needs
//!         no clock. Readers read this period and the one before.
//! count   16 for now; index below it.
//!
//! A repository belongs to the shard of its **owner key** (`shardOf`, the
//! meadow's rule: the first 4 bytes of BLAKE3(key), big-endian, mod count), so
//! an owner's posts, the per-owner cap and a hide all live in one shard.
//!
//! State: "hive-ci-wanted-v1\n" followed by record lines, each ending in '\n':
//! the `mods` record (if any), the moderation records sorted by line, then the
//! posts sorted by line.
//!
//!     want <hive> <signer> <seq> <platforms> <need> <nonce> <about> <sig>
//!     unwant <hive> <signer> <seq> <nonce> <sig>
//!     mods <version> <extra> <mods> <kept> <sig>  by the meadow's owner
//!     hide <signer> <hive> <seq> <sig>             by the owner or a mod
//!     unhide <signer> <hive> <seq> <sig>
//!     ban <signer> <key> <seq> <sig>               by the owner or a mod
//!     unban <signer> <key> <seq> <sig>
//!
//! hive       the repository's params (owner key ‖ name), lowercase hex, as
//!            the meadow's records have them (so the keeper's questions name it)
//! signer     who posts or moderates (64 lowercase hex): for a post, the
//!            repository's owner or a maintainer. The contract can check only
//!            the owner (whose post comes first); a maintainer's post is the
//!            reader's to check (it reads the hive anyway), and anyone else's
//!            is dropped by every reader, its room bounded by the caps below
//! seq        1 to 2^53 − 1; per (hive, signer) the highest wins, then
//!            `unwant` (it takes back), then the smaller line. For mods, the
//!            version.
//! platforms  what the jobs run on: 1 to 8 names (ci-board's rule), sorted,
//!            no repeats, joined with ','
//! need       about how many vCPU-minutes a day it wants: 0 to 10,000
//! nonce      0 to 2^53 − 1, for the proof of work (an `unwant` has one too,
//!            as a ci-board `leave`: else free take-backs could crowd out a
//!            real one, and the older post would come back from a peer)
//! about      "-", or base64 (4n characters, up to 256) of a small JSON object
//!            the contract doesn't read: `image` (what the jobs need, such as
//!            "zig 0.15.1, debian") and `note`. No minutes "offered": with no
//!            ledger (HV-130 call 6) an offer couldn't be held to.
//! extra      mods only (HV-139): the owner's dial for a flood, 0 to
//!            `max_extra_work`: the zero bits posts need beyond
//!            `open_difficulty` (each bit doubles a post's work). 0 is the
//!            board as it opened
//! mods, kept the meadow's (sorted keys, at most 32; sorted 8-byte record ids,
//!            at most 512, which keep a removed mod's records)
//!
//! **Signatures.** Posts are signed as contract type `ci-wanted` over the
//! shard's params, which the keeper signs unasked (the page asks first in its
//! own dialog). Moderation is signed as type `meadow`, so the keeper asks its
//! meadow questions ("Hide the repository…", "Ban the key…", "Change who
//! moderates the meadow…") with no keeper change: hide, unhide, ban and unban
//! over the shard's params, `mods` over the board's **generation**, `0x05 ‖
//! owner ‖ count` (35 bytes), so one mods line serves every shard of every
//! period, and the page puts the same line into a new period's shards. The
//! 0x05 params are never a meadow's or a meadow shard's (0x02, 0x03), so no
//! record crosses over.
//!
//! **Work:** a post's (want, unwant) work hash, BLAKE3 of the shard's params ‖
//! its unsigned part, starts with `open_difficulty` zero bits. The params hold
//! the period, so work never carries into the next one.
//!
//! **normalize** keeps, as a pure function of the records it holds (so peers
//! holding the same records agree, in any order of arrival):
//!
//! 1. mods: the record with the highest version (then the smaller line).
//! 2. moderation records signed by the owner, a mod, or kept; per target the
//!    winner. At most `max_moderation` targets: past it, the owner's first,
//!    then those taking out before those putting back, then by line (the
//!    meadow shard's rule, with its caveat).
//! 3. posts: per (hive, signer) the winner, unless the hive is hidden, or its
//!    signer or the hive's owner banned, or (the mods record's `extra` above
//!    0) its work hash has fewer than `difficulty + extra` zero bits: raising
//!    the dial drops the cheaper posts already held, everyone's alike, and
//!    lowering it again brings none back. Of the `want` winners: per hive at
//!    most `max_signers` (the hive owner's own first, then by work hash); per
//!    owner key at most `max_per_owner` hives (those with the owner's own post
//!    first, so nobody can push an owner's real repositories out with made-up
//!    names under their key; then by their best work hash); then at most
//!    `max_posts` (the meadow owner's and mods' own first, then by work hash).
//!    The `unwant` winners fill the room left, by work hash: a take-back never
//!    pushes out a post.
//!
//! A ban is accepted in any shard (the meadow's must be in its key's): it
//! drops every post its key signs in that shard and every post for hives the
//! key owns there, so a mod bans a spamming signer in each shard it posts in.
//! Readers also honour the public meadow's own bans and hides (HV-130): that
//! is theirs, not the contract's.
//!
//! **Cost guards** (as the meadow shards'): a state of more lines or bytes
//! than a full one is refused before any signature is checked; an update part
//! the same; one call's parts carry at most two parts' bytes and a full state's
//! worth of records not known yet.

const std = @import("std");
const records = @import("records");
const ed25519 = @import("ed25519");
const ciboard = @import("ciboard");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Blake3 = std.crypto.hash.Blake3;
pub const Key = records.Key;
pub const Sig = records.Sig;
pub const sig_hex_len = records.sig_hex_len;

pub const header = "hive-ci-wanted-v1";
pub const empty_state = header ++ "\n";
/// The signature domain's type of posts (signed unasked by the keeper).
pub const post_type = "ci-wanted";
/// The signature domain's type of moderation: the meadow's, for the keeper's questions.
pub const moderation_type = "meadow";
pub const params_len = 39;
pub const generation_len = 35;
/// A period: 30 days.
pub const period_seconds = 30 * 24 * 60 * 60;
/// Shards in the first generation.
pub const shard_count = 16;
/// Leading zero bits a post's work hash needs (the meadow's).
pub const open_difficulty = 20;
/// What `verify` asks: `open_difficulty`, but 8 bits in unit tests (they run
/// in Debug; the vectors, mkciwanted and the Wasm build check 20), as ciboard's.
pub const difficulty: u32 = if (@import("builtin").is_test) 8 else open_difficulty;
/// Posts kept in a shard (wants first, then unwants in the room left).
pub const max_posts = 512;
/// Moderation targets kept in a shard: as many as posts (HV-139), so the
/// owner and mods can take out every post of a full shard, one target each.
pub const max_moderation = max_posts;
/// The most a mods record raises posts' work (HV-139): 20 + 12 = 32 bits,
/// some minutes for a page.
pub const max_extra_work = 12;
/// Signers per hive.
pub const max_signers = 4;
/// Hives per owner key.
pub const max_per_owner = 16;
pub const max_mods = 32;
pub const max_kept = 512;
/// Longest `about` (base64 characters: 192 bytes of JSON).
pub const max_about = 256;
pub const max_need = 10_000;
pub const max_platforms = ciboard.max_platforms;
pub const max_platform = ciboard.max_platform;
/// The keeper signs lines up to 16 KiB.
pub const max_line = 16 * 1024;
/// Most lines in a state or an update part.
pub const max_lines = max_posts + max_moderation + 1;

const hive_hex_max = 2 * (32 + records.max_name);
pub const max_post_line = "want ".len + hive_hex_max + 1 + 64 + 1 + 16 + 1 + max_platforms * (max_platform + 1) - 1 + 1 + 5 + 1 + 16 + 1 + max_about + 1 + sig_hex_len;
pub const max_moderation_line = "unhide ".len + 64 + 1 + hive_hex_max + 1 + 16 + 1 + sig_hex_len;
pub const max_mods_line = "mods ".len + 16 + 1 + 2 + 1 + max_mods * 65 - 1 + 1 + max_kept * 17 - 1 + 1 + sig_hex_len;
/// A full state's most bytes.
pub const max_state = empty_state.len + max_posts * (max_post_line + 1) + max_moderation * (max_moderation_line + 1) + max_mods_line + 1;
/// The most bytes in one update part.
pub const max_update = max_state;

/// A record's id, for a mods record's `kept` and for summaries: the first 8 bytes of BLAKE3 of its line.
pub const Id = [8]u8;

pub const Kind = enum { want, unwant, hide, unhide, ban, unban, mods };

pub const Body = struct {
    kind: Kind,
    /// want, unwant, hide, unhide: the hive's params (owner key ‖ name).
    hive: []const u8 = "",
    /// Who signed (not mods: the meadow's owner).
    signer: Key = @splat(0),
    /// The seq; for mods, the version.
    seq: u64,
    /// want only: sorted, no repeats.
    platforms: []const []const u8 = &.{},
    /// want only.
    need: u64 = 0,
    /// want and unwant.
    nonce: u64 = 0,
    /// want only: "-" or base64.
    about: []const u8 = "-",
    /// ban and unban: the key taken out.
    key: Key = @splat(0),
    /// mods only (HV-139): the zero bits posts need beyond `open_difficulty`.
    extra: u64 = 0,
    /// mods only.
    mods: []const Key = &.{},
    kept: []const Id = &.{},

    /// Takes something out: wins a tie at the same seq.
    pub fn takesOut(b: Body) bool {
        return switch (b.kind) {
            .unwant, .hide, .ban => true,
            else => false,
        };
    }

    pub fn isPost(b: Body) bool {
        return b.kind == .want or b.kind == .unwant;
    }

    pub fn isModeration(b: Body) bool {
        return switch (b.kind) {
            .hide, .unhide, .ban, .unban => true,
            else => false,
        };
    }

    /// The hive's owner key.
    pub fn owner(b: Body) Key {
        return b.hive[0..32].*;
    }
};

pub const Record = struct {
    body: Body,
    sig: Sig,
    /// The whole line, without '\n'.
    line: []const u8,
    /// Posts only: the work hash, the rank for the caps (lowest first).
    rank: [32]u8,

    pub fn unsigned(r: Record) []const u8 {
        return r.line[0 .. r.line.len - 1 - sig_hex_len];
    }
};

// ---- params -----------------------------------------------------------------------------

pub const Params = struct { owner: Key, period: u16, count: u16, index: u16 };

pub fn checkParams(params: []const u8) error{InvalidParams}!Params {
    if (params.len != params_len or params[0] != 5) return error.InvalidParams;
    const count = std.mem.readInt(u16, params[35..37], .big);
    const index = std.mem.readInt(u16, params[37..39], .big);
    if (count == 0 or index >= count) return error.InvalidParams;
    return .{ .owner = params[1..33].*, .period = std.mem.readInt(u16, params[33..35], .big), .count = count, .index = index };
}

pub fn shardParams(owner: Key, period: u16, count: u16, index: u16) [params_len]u8 {
    var out: [params_len]u8 = undefined;
    out[0] = 5;
    out[1..33].* = owner;
    std.mem.writeInt(u16, out[33..35], period, .big);
    std.mem.writeInt(u16, out[35..37], count, .big);
    std.mem.writeInt(u16, out[37..39], index, .big);
    return out;
}

/// What a `mods` record signs: the board's generation, without period or index.
pub fn generationParams(owner: Key, count: u16) [generation_len]u8 {
    var out: [generation_len]u8 = undefined;
    out[0] = 5;
    out[1..33].* = owner;
    std.mem.writeInt(u16, out[33..35], count, .big);
    return out;
}

/// The period of a time in Unix seconds.
pub fn periodOf(unix_seconds: u64) u16 {
    return @intCast(@min(unix_seconds / period_seconds, std.math.maxInt(u16)));
}

/// The shard an owner key belongs to among `count`: the meadow shards' rule
/// (meadow_shard.zig shardOf). web/ciwanted.js matches.
pub fn shardOf(key: Key, count: u16) u16 {
    var h: [32]u8 = undefined;
    Blake3.hash(&key, &h, .{});
    return @intCast(std.mem.readInt(u32, h[0..4], .big) % count);
}

// ---- fields ------------------------------------------------------------------------------

fn isLowerHex(s: []const u8) bool {
    for (s) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

/// "-", or base64 of 4n characters up to `max_about`, '=' only in the last two (the meadow's rule).
pub fn validAbout(s: []const u8) bool {
    if (std.mem.eql(u8, s, "-")) return true;
    if (s.len == 0 or s.len > max_about or s.len % 4 != 0) return false;
    for (s, 0..) |c, i| {
        const ok = std.ascii.isAlphanumeric(c) or c == '+' or c == '/' or (c == '=' and i + 2 >= s.len);
        if (!ok) return false;
    }
    return true;
}

/// The fields' rules that formatting can't show: ranges, a want's platforms, sorted lists.
pub fn check(b: Body) error{InvalidRecord}!void {
    if (b.seq == 0 or b.seq > records.max_int or b.nonce > records.max_int) return error.InvalidRecord;
    if (b.kind != .want and (b.platforms.len != 0 or b.need != 0 or !std.mem.eql(u8, b.about, "-"))) return error.InvalidRecord;
    if (b.kind != .want and b.kind != .unwant and b.nonce != 0) return error.InvalidRecord;
    if (b.kind != .mods and (b.mods.len != 0 or b.kept.len != 0 or b.extra != 0)) return error.InvalidRecord;
    switch (b.kind) {
        .want, .unwant, .hide, .unhide => _ = records.checkParams(b.hive) catch return error.InvalidRecord,
        else => if (b.hive.len != 0) return error.InvalidRecord,
    }
    switch (b.kind) {
        .want => {
            if (b.platforms.len == 0 or b.platforms.len > max_platforms) return error.InvalidRecord;
            for (b.platforms, 0..) |p, i| {
                if (!ciboard.validPlatform(p)) return error.InvalidRecord;
                if (i > 0 and std.mem.order(u8, b.platforms[i - 1], p) != .lt) return error.InvalidRecord;
            }
            if (b.need > max_need or !validAbout(b.about)) return error.InvalidRecord;
        },
        .mods => {
            if (b.mods.len > max_mods or b.kept.len > max_kept or b.extra > max_extra_work) return error.InvalidRecord;
            for (b.mods, 0..) |k, i| if (i > 0 and !records.lessKey(b.mods[i - 1], k)) return error.InvalidRecord;
            for (b.kept, 0..) |id, i| if (i > 0 and std.mem.order(u8, &b.kept[i - 1], &id) != .lt) return error.InvalidRecord;
        },
        else => {},
    }
}

// ---- lines, work, signing ----------------------------------------------------------------

fn writeKeys(w: *std.Io.Writer, keys: []const Key) std.Io.Writer.Error!void {
    if (keys.len == 0) try w.writeByte('-');
    for (keys, 0..) |k, i| try w.print("{s}{x}", .{ if (i > 0) "," else "", &k });
}

fn writeIds(w: *std.Io.Writer, ids: []const Id) std.Io.Writer.Error!void {
    if (ids.len == 0) try w.writeByte('-');
    for (ids, 0..) |id, i| try w.print("{s}{x}", .{ if (i > 0) "," else "", &id });
}

fn writeBody(w: *std.Io.Writer, b: Body) std.Io.Writer.Error!void {
    switch (b.kind) {
        .want => {
            try w.print("want {x} {x} {d} ", .{ b.hive, &b.signer, b.seq });
            for (b.platforms, 0..) |p, i| try w.print("{s}{s}", .{ if (i > 0) "," else "", p });
            try w.print(" {d} {d} {s}", .{ b.need, b.nonce, b.about });
        },
        .unwant => try w.print("unwant {x} {x} {d} {d}", .{ b.hive, &b.signer, b.seq, b.nonce }),
        .hide, .unhide => try w.print("{t} {x} {x} {d}", .{ b.kind, &b.signer, b.hive, b.seq }),
        .ban, .unban => try w.print("{t} {x} {x} {d}", .{ b.kind, &b.signer, &b.key, b.seq }),
        .mods => {
            try w.print("mods {d} {d} ", .{ b.seq, b.extra });
            try writeKeys(w, b.mods);
            try w.writeByte(' ');
            try writeIds(w, b.kept);
        },
    }
}

pub fn formatBody(gpa: Allocator, b: Body) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    writeBody(&out.writer, b) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

/// What a post's work and rank are counted on: BLAKE3 of the shard's params ‖ its unsigned part.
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

pub fn lineId(line: []const u8) Id {
    var h: [32]u8 = undefined;
    Blake3.hash(line, &h, .{});
    return h[0..8].*;
}

/// `b` with the first nonce (from `b.nonce`) whose work hash in shard `params` has `bits` zero bits.
pub fn stamp(gpa: Allocator, params: []const u8, b: Body, bits: u32) !Body {
    var s = b;
    while (true) : (s.nonce += 1) {
        if (s.nonce > records.max_int) return error.NoNonce;
        const text = try formatBody(gpa, s);
        defer gpa.free(text);
        if (work(workId(params, text)) >= bits) return s;
    }
}

/// The contract type a record is signed as.
pub fn signType(kind: Kind) []const u8 {
    return if (kind == .want or kind == .unwant) post_type else moderation_type;
}

pub fn signedMessage(gpa: Allocator, kind_of_contract: []const u8, params: []const u8, unsigned_part: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s} {s} {x}\n{s}", .{ records.domain, kind_of_contract, params, unsigned_part });
}

/// What a record signs, given the shard's params: the shard's, or for mods the generation's.
fn signedParams(p: Params, shard_params: []const u8, kind: Kind, buf: *[generation_len]u8) []const u8 {
    if (kind != .mods) return shard_params;
    buf.* = generationParams(p.owner, p.count);
    return buf;
}

/// A signed line (without '\n') by `key_pair` for shard `params`: the body's
/// signer (the meadow's owner for mods). Checks the body; the work is the
/// caller's (`stamp`).
pub fn sign(gpa: Allocator, key_pair: Ed25519.KeyPair, params: []const u8, b: Body) ![]u8 {
    const p = try checkParams(params);
    try check(b);
    const signer: Key = if (b.kind == .mods) p.owner else b.signer;
    if (!std.mem.eql(u8, &signer, &key_pair.public_key.toBytes())) return error.WrongKey;
    const unsigned_part = try formatBody(gpa, b);
    var buf: [generation_len]u8 = undefined;
    const sig = try key_pair.sign(try signedMessage(gpa, signType(b.kind), signedParams(p, params, b.kind, &buf), unsigned_part), null);
    return std.fmt.allocPrint(gpa, "{s} {x}", .{ unsigned_part, &sig.toBytes() });
}

pub const VerifyError = error{ WrongShard, NotEnoughWork, BadSignature, OwnerBanned, OwnerAsMod, OutOfMemory };

/// The record belongs here (a post's or hide's hive in this shard), has the
/// work (posts), and the signature: its signer's, or the meadow owner's for
/// mods. Whether a moderator may moderate is normalize's to decide.
pub fn verify(gpa: Allocator, p: Params, raw_params: []const u8, rec: Record) VerifyError!void {
    const b = rec.body;
    const signer: Key = switch (b.kind) {
        .want, .unwant => blk: {
            if (shardOf(b.owner(), p.count) != p.index) return error.WrongShard;
            if (work(rec.rank) < difficulty) return error.NotEnoughWork;
            break :blk b.signer;
        },
        .hide, .unhide => blk: {
            if (shardOf(b.owner(), p.count) != p.index) return error.WrongShard;
            break :blk b.signer;
        },
        .ban, .unban => blk: {
            if (std.mem.eql(u8, &b.key, &p.owner)) return error.OwnerBanned;
            break :blk b.signer;
        },
        .mods => blk: {
            if (contains(b.mods, p.owner)) return error.OwnerAsMod;
            break :blk p.owner;
        },
    };
    var buf: [generation_len]u8 = undefined;
    const msg = try signedMessage(gpa, signType(b.kind), signedParams(p, raw_params, b.kind, &buf), rec.unsigned());
    defer gpa.free(msg);
    ed25519.verifyStrict(rec.sig, signer, &.{msg}) catch return error.BadSignature;
}

// ---- parsing ---------------------------------------------------------------------------

pub const ParseError = error{ InvalidRecord, OutOfMemory };

fn hiveField(gpa: Allocator, s: ?[]const u8) ParseError![]u8 {
    const hive_hex = s orelse return error.InvalidRecord;
    if (hive_hex.len % 2 != 0 or hive_hex.len > hive_hex_max) return error.InvalidRecord;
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
        try out.append(gpa, try records.key32(k));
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
        try out.append(gpa, id);
    }
    return out.items;
}

fn platformList(gpa: Allocator, s: ?[]const u8) ParseError![]const []const u8 {
    const str = s orelse return error.InvalidRecord;
    var out: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, str, ',');
    while (it.next()) |name| {
        if (out.items.len == max_platforms) return error.InvalidRecord;
        try out.append(gpa, name);
    }
    return out.items;
}

/// One line of shard `params` (a post's rank is its work hash there).
pub fn parseLine(gpa: Allocator, params: []const u8, line: []const u8) ParseError!Record {
    if (line.len < sig_hex_len + 2 or line.len > max_line or line[line.len - sig_hex_len - 1] != ' ') return error.InvalidRecord;
    var sig: Sig = undefined;
    const sig_hex = line[line.len - sig_hex_len ..];
    if (!isLowerHex(sig_hex)) return error.InvalidRecord;
    _ = std.fmt.hexToBytes(&sig, sig_hex) catch return error.InvalidRecord;
    const text = line[0 .. line.len - sig_hex_len - 1];
    var it = std.mem.splitScalar(u8, text, ' ');
    const kind = std.meta.stringToEnum(Kind, it.next().?) orelse return error.InvalidRecord;
    var b: Body = .{ .kind = kind, .seq = 0 };
    switch (kind) {
        .want, .unwant => {
            b.hive = try hiveField(gpa, it.next());
            b.signer = try records.key32(it.next());
            b.seq = try records.int(it.next());
            if (kind == .want) {
                b.platforms = try platformList(gpa, it.next());
                b.need = try records.int(it.next());
            }
            b.nonce = try records.int(it.next());
            if (kind == .want) b.about = it.next() orelse return error.InvalidRecord;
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
            b.extra = try records.int(it.next());
            b.mods = try keyList(gpa, it.next());
            b.kept = try idList(gpa, it.next());
        },
    }
    if (it.next() != null) return error.InvalidRecord;
    try check(b);
    const again = try formatBody(gpa, b); // canonical: lowercase hex, no leading zeros
    defer gpa.free(again);
    if (!std.mem.eql(u8, again, text)) return error.InvalidRecord;
    return .{ .body = b, .sig = sig, .line = line, .rank = if (b.isPost()) workId(params, text) else @splat(0) };
}

/// Lines ending in '\n', at most `max_lines` of them.
pub fn parseLines(gpa: Allocator, params: []const u8, text: []const u8) ParseError![]Record {
    var out: std.ArrayList(Record) = .empty;
    if (text.len == 0) return out.items;
    if (text[text.len - 1] != '\n') return error.InvalidRecord;
    var it = std.mem.splitScalar(u8, text[0 .. text.len - 1], '\n');
    while (it.next()) |line| {
        if (out.items.len == max_lines) return error.InvalidRecord;
        try out.append(gpa, try parseLine(gpa, params, line));
    }
    return out.items;
}

pub fn parseState(gpa: Allocator, params: []const u8, state: []const u8) error{ InvalidState, OutOfMemory }![]Record {
    const s = if (state.len == 0) empty_state else state;
    if (s.len > max_state or !std.mem.startsWith(u8, s, empty_state)) return error.InvalidState;
    return parseLines(gpa, params, s[empty_state.len..]) catch |err| switch (err) {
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

/// Of two records of one target (moderation) or one (hive, signer) (posts):
/// the higher seq, then the one taking out, then the smaller line.
pub fn wins(a: Record, b: Record) bool {
    if (a.body.seq != b.body.seq) return a.body.seq > b.body.seq;
    if (a.body.takesOut() != b.body.takesOut()) return a.body.takesOut();
    return lessLine(a.line, b.line);
}

/// For the caps: the lower work hash, then the smaller line.
pub fn ranksBefore(a: Record, b: Record) bool {
    return switch (std.mem.order(u8, &a.rank, &b.rank)) {
        .lt => true,
        .gt => false,
        .eq => lessLine(a.line, b.line),
    };
}

/// A moderation record's target: hides (by hive) before bans (by key).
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

/// Posts by (hive, signer), the winner first.
fn postOrder(a: Body, b: Body) std.math.Order {
    const h = std.mem.order(u8, a.hive, b.hive);
    return if (h != .eq) h else std.mem.order(u8, &a.signer, &b.signer);
}

fn lessByPost(_: void, a: Record, b: Record) bool {
    return switch (postOrder(a.body, b.body)) {
        .lt => true,
        .gt => false,
        .eq => wins(a, b),
    };
}

fn lessByLine(_: void, a: Record, b: Record) bool {
    return lessLine(a.line, b.line);
}

fn lessByRank(_: void, a: Record, b: Record) bool {
    return ranksBefore(a, b);
}

fn byOwnSigner(a: Record) bool {
    return std.mem.eql(u8, &a.body.signer, a.body.hive[0..32]);
}

/// Within a hive: the hive owner's own post first, then by rank.
fn lessInHive(_: void, a: Record, b: Record) bool {
    const h = std.mem.order(u8, a.body.hive, b.body.hive);
    if (h != .eq) return h == .lt;
    const ao = byOwnSigner(a);
    const bo = byOwnSigner(b);
    if (ao != bo) return ao;
    return ranksBefore(a, b);
}

/// A hive's place among its owner's: one with the owner's own post first, then its first post's rank, then the hive.
const HiveLead = struct {
    lead: Record,
    own: bool,
    /// the hive's posts kept: per_hive[start .. start + len]
    start: usize,
    len: usize,

    fn less(_: void, a: HiveLead, b: HiveLead) bool {
        const o = std.mem.order(u8, a.lead.body.hive[0..32], b.lead.body.hive[0..32]);
        if (o != .eq) return o == .lt;
        if (a.own != b.own) return a.own;
        return switch (std.mem.order(u8, &a.lead.rank, &b.lead.rank)) {
            .lt => true,
            .gt => false,
            .eq => std.mem.order(u8, a.lead.body.hive, b.lead.body.hive) == .lt,
        };
    }
};

/// In the shard's budget: the meadow owner's and mods' own posts first, then by rank.
const Privileged = struct {
    owner: Key,
    mods: []const Key,

    fn has(self: Privileged, r: Record) bool {
        return std.mem.eql(u8, &r.body.signer, &self.owner) or contains(self.mods, r.body.signer);
    }

    fn less(self: Privileged, a: Record, b: Record) bool {
        const ap = self.has(a);
        const bp = self.has(b);
        if (ap != bp) return ap;
        return ranksBefore(a, b);
    }
};

/// The caps, for tests and vectors (the contract uses `.{}`).
pub const Caps = struct {
    posts: usize = max_posts,
    moderation: usize = max_moderation,
    signers: usize = max_signers,
    per_owner: usize = max_per_owner,
};

/// The state's records, in its order (see the top of this file).
pub fn normalizeCapped(gpa: Allocator, p: Params, all: []const Record, caps: Caps) Allocator.Error![]Record {
    var out: std.ArrayList(Record) = .empty;
    const owner = p.owner;

    // 1. mods: the highest version, then the smaller line
    var mods: ?Record = null;
    for (all) |r| if (r.body.kind == .mods) {
        if (mods == null or r.body.seq > mods.?.body.seq or (r.body.seq == mods.?.body.seq and lessLine(r.line, mods.?.line))) mods = r;
    };
    const mod_keys: []const Key = if (mods) |m| m.body.mods else &.{};
    const kept: []const Id = if (mods) |m| m.body.kept else &.{};
    const extra: u64 = if (mods) |m| m.body.extra else 0;
    if (mods) |m| try out.append(gpa, m);

    // 2. moderation: signed by the owner, a mod, or kept; per target the winner; at most caps.moderation
    var moderation: std.ArrayList(Record) = .empty;
    defer moderation.deinit(gpa);
    for (all) |r| {
        if (!r.body.isModeration()) continue;
        const s = r.body.signer;
        const ok = std.mem.eql(u8, &s, &owner) or contains(mod_keys, s) or
            std.sort.binarySearch(Id, kept, lineId(r.line), orderId) != null;
        if (ok) try moderation.append(gpa, r);
    }
    std.mem.sort(Record, moderation.items, {}, lessByTarget);
    var winners: std.ArrayList(Record) = .empty;
    defer winners.deinit(gpa);
    for (moderation.items) |r| {
        if (winners.items.len > 0 and targetOrder(winners.items[winners.items.len - 1].body, r.body) == .eq) continue;
        try winners.append(gpa, r);
    }
    if (winners.items.len > caps.moderation) {
        std.mem.sort(Record, winners.items, owner, lessToKeep);
        winners.items.len = caps.moderation;
    }
    var hidden: std.StringHashMapUnmanaged(void) = .empty;
    defer hidden.deinit(gpa);
    var banned: std.AutoHashMapUnmanaged(Key, void) = .empty;
    defer banned.deinit(gpa);
    for (winners.items) |r| switch (r.body.kind) {
        .hide => try hidden.put(gpa, r.body.hive, {}),
        .ban => try banned.put(gpa, r.body.key, {}),
        else => {},
    };
    std.mem.sort(Record, winners.items, {}, lessByLine);
    try out.appendSlice(gpa, winners.items);

    // 3. posts: per (hive, signer) the winner, not hidden or banned
    var posts: std.ArrayList(Record) = .empty;
    defer posts.deinit(gpa);
    for (all) |r| if (r.body.isPost()) try posts.append(gpa, r);
    std.mem.sort(Record, posts.items, {}, lessByPost);
    var live: std.ArrayList(Record) = .empty;
    defer live.deinit(gpa);
    var gone: std.ArrayList(Record) = .empty;
    defer gone.deinit(gpa);
    for (posts.items, 0..) |r, i| {
        if (i > 0 and postOrder(posts.items[i - 1].body, r.body) == .eq) continue;
        if (hidden.contains(r.body.hive) or banned.contains(r.body.signer) or banned.contains(r.body.owner())) continue;
        if (extra > 0 and work(r.rank) < difficulty + extra) continue; // HV-139: the owner's dial
        try (if (r.body.kind == .want) &live else &gone).append(gpa, r);
    }

    // per hive at most caps.signers: the hive owner's own first, then by rank
    std.mem.sort(Record, live.items, {}, lessInHive);
    var per_hive: std.ArrayList(Record) = .empty;
    defer per_hive.deinit(gpa);
    var leads: std.ArrayList(HiveLead) = .empty;
    defer leads.deinit(gpa);
    {
        var i: usize = 0;
        while (i < live.items.len) {
            var j = i + 1;
            while (j < live.items.len and std.mem.eql(u8, live.items[j].body.hive, live.items[i].body.hive)) j += 1;
            const start = per_hive.items.len;
            try per_hive.appendSlice(gpa, live.items[i..@min(j, i + caps.signers)]);
            try leads.append(gpa, .{ .lead = live.items[i], .own = byOwnSigner(live.items[i]), .start = start, .len = per_hive.items.len - start });
            i = j;
        }
    }
    // per owner key at most caps.per_owner hives: those with the owner's own post first, then by rank
    std.mem.sort(HiveLead, leads.items, {}, HiveLead.less);
    var capped: std.ArrayList(Record) = .empty;
    defer capped.deinit(gpa);
    var run: usize = 0;
    for (leads.items, 0..) |l, i| {
        run = if (i > 0 and std.mem.eql(u8, leads.items[i - 1].lead.body.hive[0..32], l.lead.body.hive[0..32])) run + 1 else 0;
        if (run < caps.per_owner) try capped.appendSlice(gpa, per_hive.items[l.start .. l.start + l.len]);
    }
    // the shard's budget: the meadow owner's and mods' own first, then by rank; unwants in the room left
    std.mem.sort(Record, capped.items, Privileged{ .owner = owner, .mods = mod_keys }, Privileged.less);
    const shown = capped.items[0..@min(capped.items.len, caps.posts)];
    std.mem.sort(Record, gone.items, {}, lessByRank);
    const back = gone.items[0..@min(gone.items.len, caps.posts - shown.len)];
    var kept_posts: std.ArrayList(Record) = .empty;
    defer kept_posts.deinit(gpa);
    try kept_posts.appendSlice(gpa, shown);
    try kept_posts.appendSlice(gpa, back);
    std.mem.sort(Record, kept_posts.items, {}, lessByLine);
    try out.appendSlice(gpa, kept_posts.items);
    return out.items;
}

/// Moderation past the cap: the owner's first, then taking out before putting back, then by line.
fn lessToKeep(owner: Key, a: Record, b: Record) bool {
    const ao = std.mem.eql(u8, &a.body.signer, &owner);
    const bo = std.mem.eql(u8, &b.body.signer, &owner);
    if (ao != bo) return ao;
    if (a.body.takesOut() != b.body.takesOut()) return a.body.takesOut();
    return lessLine(a.line, b.line);
}

pub fn normalize(gpa: Allocator, p: Params, all: []const Record) Allocator.Error![]Record {
    return normalizeCapped(gpa, p, all, .{});
}

pub fn serialize(gpa: Allocator, recs: []const Record) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    out.writer.writeAll(empty_state) catch return error.OutOfMemory;
    for (recs) |r| out.writer.print("{s}\n", .{r.line}) catch return error.OutOfMemory;
    return out.written();
}

// ---- tests -------------------------------------------------------------------------------

const testing = std.testing;

/// The vectors web/ciwanted.js runs too: lines that parse or don't, work hashes, merges.
const vectors_json = @embedFile("testdata/ci_wanted_vectors.json");

const VectorCaps = struct { posts: ?usize = null, moderation: ?usize = null, signers: ?usize = null, per_owner: ?usize = null };

const Vector = struct {
    name: []const u8,
    /// the shard's params, hex
    params: []const u8,
    /// a parse case: the line, whether it's a record, and (if a post) its work hash's zero bits
    line: ?[]const u8 = null,
    ok: ?bool = null,
    work: ?u32 = null,
    /// a merge case: lines (in this order), the caps, and the state's lines after
    lines: ?[]const []const u8 = null,
    caps: ?VectorCaps = null,
    out: ?[]const []const u8 = null,
};

fn capsOf(v: ?VectorCaps) Caps {
    const c = v orelse return .{};
    return .{
        .posts = c.posts orelse max_posts,
        .moderation = c.moderation orelse max_moderation,
        .signers = c.signers orelse max_signers,
        .per_owner = c.per_owner orelse max_per_owner,
    };
}

test "the shared vectors (web/ciwanted.js runs them too)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const vectors = try std.json.parseFromSliceLeaky([]const Vector, a, vectors_json, .{});
    try testing.expect(vectors.len >= 30);
    for (vectors) |v| {
        errdefer std.debug.print("vector: {s}\n", .{v.name});
        const params = try a.alloc(u8, v.params.len / 2);
        _ = try std.fmt.hexToBytes(params, v.params);
        if (v.line) |line| {
            const got = parseLine(a, params, line);
            if (got) |r| {
                try testing.expect(v.ok.?);
                if (v.work) |bits| try testing.expectEqual(bits, work(r.rank));
            } else |err| switch (err) {
                error.InvalidRecord => try testing.expect(!v.ok.?),
                else => |e| return e,
            }
            continue;
        }
        const p = try checkParams(params);
        var recs: std.ArrayList(Record) = .empty;
        for (v.lines.?) |l| try recs.append(a, try parseLine(a, params, l));
        const kept = try normalizeCapped(a, p, recs.items, capsOf(v.caps));
        if (v.out.?.len != kept.len) {
            for (kept) |k| std.debug.print("  got {s}\n", .{k.line});
        }
        try testing.expectEqual(v.out.?.len, kept.len);
        for (v.out.?, kept) |want, got| try testing.expectEqualStrings(want, got.line);
        std.mem.reverse(Record, recs.items);
        const again = try normalizeCapped(a, p, recs.items, capsOf(v.caps));
        for (kept, again) |x, y| try testing.expectEqualStrings(x.line, y.line);
    }
}

test "params: 0x05, owner, period, count, index; the generation; a period" {
    const owner = records.testKeyPair(1).public_key.toBytes();
    const sp = shardParams(owner, 692, 16, 3);
    const p = try checkParams(&sp);
    try testing.expectEqual(@as(u16, 692), p.period);
    try testing.expectEqual(@as(u16, 16), p.count);
    try testing.expectEqual(@as(u16, 3), p.index);
    try testing.expectEqualSlices(u8, &owner, &p.owner);
    try testing.expectError(error.InvalidParams, checkParams(&shardParams(owner, 1, 16, 16)));
    try testing.expectError(error.InvalidParams, checkParams(&shardParams(owner, 1, 0, 0)));
    var meadowish = sp;
    meadowish[0] = 3;
    try testing.expectError(error.InvalidParams, checkParams(&meadowish));
    try testing.expectError(error.InvalidParams, checkParams(sp[0..38]));
    const g = generationParams(owner, 16);
    try testing.expectEqual(@as(u8, 5), g[0]);
    try testing.expectEqualSlices(u8, sp[0..33], g[0..33]);
    try testing.expectEqualSlices(u8, sp[35..37], g[33..35]);
    try testing.expectEqual(@as(u16, 0), periodOf(0));
    try testing.expectEqual(@as(u16, 1), periodOf(period_seconds));
    try testing.expectEqual(@as(u16, 691), periodOf(1_793_000_000));
}

test "lines round-trip, carry their work, and sign as their type over their params" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const meadow_owner = records.testKeyPair(9);
    const poster = records.testKeyPair(7);
    const params = shardParams(meadow_owner.public_key.toBytes(), 692, 1, 0);
    const p = try checkParams(&params);
    const hive = try records.hiveParams(a, poster.public_key.toBytes(), "hive");
    const body = try stamp(a, &params, .{ .kind = .want, .hive = hive, .signer = poster.public_key.toBytes(), .seq = 3, .platforms = &.{ "linux-arm64", "linux-x86_64" }, .need = 120, .about = "eyJpbWFnZSI6InppZyJ9" }, 12);
    const line = try sign(a, poster, &params, body);
    const rec = try parseLine(a, &params, line);
    try testing.expect(work(rec.rank) >= 12);
    try verify(a, p, &params, rec);
    // another period: another rank, and the signature doesn't hold
    const next = shardParams(meadow_owner.public_key.toBytes(), 693, 1, 0);
    var moved = try parseLine(a, &next, line);
    moved.rank = @splat(0);
    try testing.expectError(error.BadSignature, verify(a, try checkParams(&next), &next, moved));
    // a post is signed as ci-wanted, a hide as meadow
    const msg = try signedMessage(a, post_type, &params, rec.unsigned());
    try ed25519.verifyStrict(rec.sig, poster.public_key.toBytes(), &.{msg});
    const hide = try parseLine(a, &params, try sign(a, meadow_owner, &params, .{ .kind = .hide, .signer = meadow_owner.public_key.toBytes(), .hive = hive, .seq = 1 }));
    try ed25519.verifyStrict(hide.sig, meadow_owner.public_key.toBytes(), &.{try signedMessage(a, moderation_type, &params, hide.unsigned())});
    // mods over the generation: the same line verifies in another period's shard
    const mods_line = try sign(a, meadow_owner, &params, .{ .kind = .mods, .seq = 1, .mods = &.{poster.public_key.toBytes()} });
    try verify(a, try checkParams(&next), &next, try parseLine(a, &next, mods_line));
    // the body's signer must be the key's; bad bodies aren't signed
    try testing.expectError(error.WrongKey, sign(a, records.testKeyPair(8), &params, body));
    try testing.expectError(error.WrongKey, sign(a, poster, &params, .{ .kind = .mods, .seq = 1 }));
    try testing.expectError(error.InvalidRecord, sign(a, poster, &params, .{ .kind = .want, .hive = hive, .signer = poster.public_key.toBytes(), .seq = 1, .platforms = &.{ "linux-x86_64", "linux-arm64" } }));
    try testing.expectError(error.InvalidRecord, sign(a, poster, &params, .{ .kind = .want, .hive = hive, .signer = poster.public_key.toBytes(), .seq = 1, .platforms = &.{"linux-x86_64"}, .need = max_need + 1 }));
    try testing.expectError(error.InvalidRecord, sign(a, poster, &params, .{ .kind = .unwant, .hive = hive, .signer = poster.public_key.toBytes(), .seq = 0 }));
}

test "the longest lines fit their bounds" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var names: [max_platforms][]const u8 = undefined;
    for (&names, 0..) |*n, i| {
        const s = try a.alloc(u8, max_platform);
        @memset(s, 'p');
        s[max_platform - 1] = 'a' + @as(u8, @intCast(i));
        n.* = s;
    }
    var name: [records.max_name]u8 = @splat('x');
    const hive = try records.hiveParams(a, @splat(0xff), &name);
    const about_bytes: [max_about]u8 = @splat('A');
    const about: []const u8 = &about_bytes;
    const want = try formatBody(a, .{ .kind = .want, .hive = hive, .signer = @splat(0xff), .seq = records.max_int, .platforms = &names, .need = max_need, .nonce = records.max_int, .about = about });
    try testing.expectEqual(max_post_line, want.len + 1 + sig_hex_len);
    const hide = try formatBody(a, .{ .kind = .unhide, .hive = hive, .signer = @splat(0xff), .seq = records.max_int });
    try testing.expectEqual(max_moderation_line, hide.len + 1 + sig_hex_len);
    var mod_keys: [max_mods]Key = undefined;
    for (&mod_keys, 0..) |*k, i| k.* = @splat(@intCast(i));
    var ids: [max_kept]Id = undefined;
    for (&ids, 0..) |*id, i| {
        id.* = @splat(0);
        std.mem.writeInt(u32, id[4..8], @intCast(i), .big);
    }
    const mods = try formatBody(a, .{ .kind = .mods, .seq = records.max_int, .extra = max_extra_work, .mods = &mod_keys, .kept = &ids });
    try testing.expectEqual(max_mods_line, mods.len + 1 + sig_hex_len);
    try testing.expect(max_mods_line <= max_line);
}
