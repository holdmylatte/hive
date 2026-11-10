//! The buzz's record lines (`post`, `hide`, `mods`; src/buzz.zig), for the
//! contracts that carry a hive's issues past the buzz's limit: buzz-thread
//! and buzz-index (HV-73; DESIGN.md, "Issues past the buzz's limit").
//!
//! The buzz is frozen (its code is its address), and a contract file can't
//! import another (each exports the contract functions), so this is a copy
//! of buzz.zig's record code, byte for byte in what it accepts and writes:
//! a post here has the same unsigned part, so the same id, as in the buzz,
//! and the buzz's own `mods` record is accepted as it is. The tests check
//! both against buzz.zig.
//!
//! What differs per contract is passed in: the contract type and params a
//! record is signed for, and the work hash, BLAKE3 of the signed message
//! ("hive-v1 <type> <params hex>\n" ‖ the unsigned part).

const std = @import("std");
const freenet = @import("freenet");
const records = @import("records.zig");
const ed25519 = @import("ed25519/verify.zig");

const Allocator = std.mem.Allocator;
pub const Key = records.Key;
pub const Sig = records.Sig;
pub const Id = [32]u8;
pub const sig_hex_len = records.sig_hex_len;

// buzz.zig's limits for its records
pub const max_post = 8 * 1024;
pub const max_hide_ids = 64;
pub const max_mods = 32;
pub const max_banned = 192;
pub const max_line = 16 * 1024;
pub const max_difficulty = 32;

/// The buzz's contract type: its `mods` record is signed for it.
pub const buzz_type = "buzz";

pub const Kind = enum {
    issue,
    pollen,
    comment,
    edit,
    close,
    reopen,
    merge,

    pub fn opens(k: Kind) bool {
        return k == .issue or k == .pollen;
    }
};

pub const Reason = enum { spam, abuse, @"off-topic", other };

pub const Post = struct {
    author: Key,
    time: u64,
    kind: Kind,
    /// The thread's opening post; null for an opening post.
    thread: ?Id = null,
    /// The post an edit replaces the text of.
    target: ?Id = null,
    nonce: u64 = 0,
    /// Base64 of UTF-8 JSON; "" for none.
    text: []const u8 = "",
};

pub const Hide = struct {
    signer: Key,
    reason: Reason,
    /// Sorted, distinct.
    ids: []const Id,
};

pub const Mods = struct {
    version: u64,
    mods: []const Key = &.{},
    banned: []const Key = &.{},
};

/// BLAKE3 of a record's unsigned part: a post's id, and what hides name.
pub fn recordId(unsigned_part: []const u8) Id {
    var out: Id = undefined;
    std.crypto.hash.Blake3.hash(unsigned_part, &out, .{});
    return out;
}

/// Leading zero bits of a hash.
pub fn work(id: Id) u32 {
    var n: u32 = 0;
    for (id) |b| {
        if (b != 0) return n + @clz(b);
        n += 8;
    }
    return n;
}

/// What a record's proof of work is counted on (HV-45, HV-73): BLAKE3 of the
/// message it is signed as. The type and the hex params end in "\n", so the
/// concatenation is unambiguous although these params aren't prefix-free,
/// and work done for one contract doesn't count in another.
pub fn workId(contract_type: []const u8, params: []const u8, unsigned_part: []const u8) Id {
    var h: std.crypto.hash.Blake3 = .init(.{});
    var hex_buf: [2 * 256]u8 = undefined;
    h.update(records.domain);
    h.update(" ");
    h.update(contract_type);
    h.update(" ");
    var rest = params;
    while (rest.len > 0) {
        const n = @min(rest.len, hex_buf.len / 2);
        const hex = std.fmt.bufPrint(&hex_buf, "{x}", .{rest[0..n]}) catch unreachable;
        h.update(hex);
        rest = rest[n..];
    }
    h.update("\n");
    h.update(unsigned_part);
    var out: Id = undefined;
    h.final(&out);
    return out;
}

pub fn signedMessage(gpa: Allocator, contract_type: []const u8, params: []const u8, unsigned_part: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s} {s} {x}\n{s}", .{ records.domain, contract_type, params, unsigned_part });
}

pub fn verifySig(gpa: Allocator, contract_type: []const u8, params: []const u8, unsigned_part: []const u8, sig: Sig, signer: Key) error{ BadSignature, OutOfMemory }!void {
    const msg = try signedMessage(gpa, contract_type, params, unsigned_part);
    defer gpa.free(msg);
    ed25519.verifyStrict(sig, signer, &.{msg}) catch return error.BadSignature;
}

// ---- the buzz's params --------------------------------------------------------------

pub const BuzzParams = struct { owner: Key, hive: []const u8, difficulty: u8, series: u8 };

/// buzz.zig checkParams: hive params ‖ difficulty (0 to 32) ‖ series.
pub fn checkBuzzParams(params: []const u8) error{InvalidParams}!BuzzParams {
    if (params.len < 2) return error.InvalidParams;
    const hive = params[0 .. params.len - 2];
    const owner = try records.checkParams(hive);
    const difficulty = params[params.len - 2];
    if (difficulty > max_difficulty) return error.InvalidParams;
    return .{ .owner = owner, .hive = hive, .difficulty = difficulty, .series = params[params.len - 1] };
}

pub fn buzzParams(gpa: Allocator, hive_params: []const u8, difficulty: u8, series: u8) ![]u8 {
    const p = try std.mem.concat(gpa, u8, &.{ hive_params, &.{ difficulty, series } });
    _ = try checkBuzzParams(p);
    return p;
}

// ---- writing --------------------------------------------------------------------------

pub fn writePost(w: *std.Io.Writer, p: Post) std.Io.Writer.Error!void {
    try w.print("post {x} {d} {t} ", .{ &p.author, p.time, p.kind });
    try writeOptId(w, p.thread);
    try w.writeByte(' ');
    try writeOptId(w, p.target);
    try w.print(" {d} {s}", .{ p.nonce, if (p.text.len == 0) "-" else p.text });
}

pub fn writeHide(w: *std.Io.Writer, h: Hide) std.Io.Writer.Error!void {
    try w.print("hide {x} {t} ", .{ &h.signer, h.reason });
    for (h.ids, 0..) |x, i| try w.print("{s}{x}", .{ if (i > 0) "," else "", &x });
}

pub fn writeMods(w: *std.Io.Writer, m: Mods) std.Io.Writer.Error!void {
    try w.print("mods {d} ", .{m.version});
    try writeKeys(w, m.mods);
    try w.writeByte(' ');
    try writeKeys(w, m.banned);
}

pub fn writeOptId(w: *std.Io.Writer, x: ?Id) std.Io.Writer.Error!void {
    if (x) |v| try w.print("{x}", .{&v}) else try w.writeByte('-');
}

fn writeKeys(w: *std.Io.Writer, keys: []const Key) std.Io.Writer.Error!void {
    if (keys.len == 0) try w.writeByte('-');
    for (keys, 0..) |k, i| try w.print("{s}{x}", .{ if (i > 0) "," else "", &k });
}

// ---- parsing ----------------------------------------------------------------------------

pub const ParseError = error{ InvalidRecord, OutOfMemory };
pub const Fields = std.mem.SplitIterator(u8, .scalar);

/// A line's unsigned part and signature; only lowercase hex parses.
pub fn splitSigned(line: []const u8) error{InvalidRecord}!struct { unsigned: []const u8, sig: Sig } {
    if (line.len < sig_hex_len + 2 or line[line.len - sig_hex_len - 1] != ' ') return error.InvalidRecord;
    var sig: Sig = undefined;
    const sig_hex = line[line.len - sig_hex_len ..];
    _ = std.fmt.hexToBytes(&sig, sig_hex) catch return error.InvalidRecord;
    if (!std.mem.eql(u8, sig_hex, &std.fmt.bytesToHex(sig, .lower))) return error.InvalidRecord;
    return .{ .unsigned = line[0 .. line.len - sig_hex_len - 1], .sig = sig };
}

/// The fields after "post".
pub fn parsePost(it: *Fields) error{InvalidRecord}!Post {
    return .{
        .author = try records.key32(it.next()),
        .time = try records.int(it.next()),
        .kind = std.meta.stringToEnum(Kind, it.next() orelse return error.InvalidRecord) orelse return error.InvalidRecord,
        .thread = try optId(it.next()),
        .target = try optId(it.next()),
        .nonce = try records.int(it.next()),
        .text = blk: {
            const s = it.next() orelse return error.InvalidRecord;
            break :blk if (std.mem.eql(u8, s, "-")) "" else s;
        },
    };
}

/// The fields after "hide".
pub fn parseHide(gpa: Allocator, it: *Fields) ParseError!Hide {
    return .{
        .signer = try records.key32(it.next()),
        .reason = std.meta.stringToEnum(Reason, it.next() orelse return error.InvalidRecord) orelse return error.InvalidRecord,
        .ids = try keyList(gpa, it.next(), max_hide_ids, false),
    };
}

/// The fields after "mods".
pub fn parseMods(gpa: Allocator, it: *Fields) ParseError!Mods {
    return .{
        .version = try records.int(it.next()),
        .mods = try keyList(gpa, it.next(), max_mods, true),
        .banned = try keyList(gpa, it.next(), max_banned, true),
    };
}

pub fn checkPost(p: Post) error{InvalidRecord}!void {
    const shape_ok = switch (p.kind) {
        .issue, .pollen => p.thread == null and p.target == null and p.text.len > 0,
        .comment => p.thread != null and p.target == null and p.text.len > 0,
        .edit => p.thread != null and p.target != null and p.text.len > 0,
        .close, .reopen, .merge => p.thread != null and p.target == null,
    };
    if (!shape_ok) return error.InvalidRecord;
    if (p.time > records.max_int or p.nonce > records.max_int) return error.InvalidRecord;
    if (p.text.len > max_post or !validBase64(p.text, max_post)) return error.InvalidRecord;
}

pub fn checkHide(h: Hide) error{InvalidRecord}!void {
    if (h.ids.len == 0 or h.ids.len > max_hide_ids) return error.InvalidRecord;
    if (!strictlySorted(h.ids)) return error.InvalidRecord;
}

pub fn checkMods(m: Mods) error{InvalidRecord}!void {
    if (m.version == 0 or m.version > records.max_int or m.mods.len > max_mods or m.banned.len > max_banned) return error.InvalidRecord;
    if (!strictlySorted(m.mods) or !strictlySorted(m.banned)) return error.InvalidRecord;
    for (m.mods) |k| if (contains(m.banned, k)) return error.InvalidRecord;
}

/// Standard base64 (padded) that decodes to at most `max_decoded` bytes; "" passes.
pub fn validBase64(s: []const u8, comptime max_decoded: usize) bool {
    if (s.len == 0) return true;
    if (s.len % 4 != 0) return false;
    for (s) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '+' or ch == '/' or ch == '=')) return false;
    const n = std.base64.standard.Decoder.calcSizeForSlice(s) catch return false;
    var buf: [max_decoded]u8 = undefined;
    if (n > buf.len) return false;
    std.base64.standard.Decoder.decode(buf[0..n], s) catch return false;
    return true;
}

pub fn optId(s: ?[]const u8) error{InvalidRecord}!?Id {
    const str = s orelse return error.InvalidRecord;
    if (std.mem.eql(u8, str, "-")) return null;
    return try records.key32(str);
}

/// "-" (when `dash_empty`) or comma-separated 64-hex values.
pub fn keyList(gpa: Allocator, s: ?[]const u8, max: usize, dash_empty: bool) ParseError![]const Key {
    const str = s orelse return error.InvalidRecord;
    if (std.mem.eql(u8, str, "-")) return if (dash_empty) &.{} else error.InvalidRecord;
    var out: std.ArrayList(Key) = .empty;
    var it = std.mem.splitScalar(u8, str, ',');
    while (it.next()) |k| {
        if (out.items.len == max) return error.InvalidRecord;
        try out.append(gpa, try records.key32(k));
    }
    return out.items;
}

pub fn strictlySorted(keys: []const Key) bool {
    var i: usize = 1;
    while (i < keys.len) : (i += 1) if (!records.lessKey(keys[i - 1], keys[i])) return false;
    return true;
}

pub fn contains(keys: []const Key, k: Key) bool {
    for (keys) |x| if (std.mem.eql(u8, &x, &k)) return true;
    return false;
}

/// The owner, or a key in `mods`.
pub fn isMod(owner: Key, mods: []const Key, k: Key) bool {
    return std.mem.eql(u8, &owner, &k) or contains(mods, k);
}

// ---- states: summaries and deltas, as the buzz's ------------------------------------

pub fn lineHash(line: []const u8) [8]u8 {
    return freenet.types.blake3(&.{line})[0..8].*;
}

fn lessHash(_: void, a: [8]u8, b: [8]u8) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}

fn orderHash(key: [8]u8, item: [8]u8) std.math.Order {
    return std.mem.order(u8, &key, &item);
}

/// Sorted 8-byte prefixes of BLAKE3(line), one per line.
pub fn summarize(gpa: Allocator, lines: []const []const u8) ![]const u8 {
    const out = try gpa.alloc([8]u8, lines.len);
    for (lines, out) |l, *h| h.* = lineHash(l);
    std.mem.sort([8]u8, out, {}, lessHash);
    return std.mem.sliceAsBytes(out);
}

/// The lines whose hash isn't in `summary` (a sorted list of 8-byte hashes).
pub fn delta(gpa: Allocator, lines: []const []const u8, summary: []const u8) ![]const u8 {
    const theirs = std.mem.bytesAsSlice([8]u8, summary);
    var out: std.Io.Writer.Allocating = .init(gpa);
    for (lines) |l| {
        if (std.sort.binarySearch([8]u8, theirs, lineHash(l), orderHash) == null) try out.writer.print("{s}\n", .{l});
    }
    return out.written();
}

/// A state's lines after its header line, each ending in '\n', at most `max_lines`.
pub fn stateLines(gpa: Allocator, state: []const u8, comptime header: []const u8) ![]const []const u8 {
    if (!std.mem.startsWith(u8, state, header ++ "\n")) return error.InvalidState;
    return splitLines(gpa, state[header.len + 1 ..], std.math.maxInt(usize)) catch |err| switch (err) {
        error.InvalidRecord => error.InvalidState,
        else => |e| e,
    };
}

/// Lines each ending in '\n' (a delta), at most `max_lines`.
pub fn splitLines(gpa: Allocator, text: []const u8, max_lines: usize) ![]const []const u8 {
    if (text.len > 0 and text[text.len - 1] != '\n') return error.InvalidRecord;
    var out: std.ArrayList([]const u8) = .empty;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (line.len == 0) {
            if (it.peek() == null) break;
            return error.InvalidRecord;
        }
        if (out.items.len >= max_lines) return error.InvalidRecord;
        try out.append(gpa, line);
    }
    return out.items;
}
