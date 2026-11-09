//! The buzz contract: one hive's issues and pollen (pull requests), with
//! moderation (HV-08; DESIGN.md, "Issues and pull requests").
//!
//! Parameters: hive params (owner public key ‖ hive name, records.zig) ‖
//! difficulty (1 byte, 0 to 32) ‖ series (1 byte). `difficulty` is the
//! proof of work a post needs (leading zero bits of its id), fixed per
//! instance because a contract can't change it in place: a flooded hive
//! moves its buzz to a new instance with a higher one. `series` numbers
//! instances with the same difficulty (a full buzz moves on too). Both are
//! 0 by default; the hive's `about` names the instance (web/buzz.js).
//!
//! State: "hive-buzz-v1\n" followed by record lines, each ending in '\n',
//! sorted bytewise, after `normalize`. A record is one line of fields
//! separated by single spaces, the last one the signature (128 hex):
//!
//!     post <author> <time> <kind> <thread> <target> <nonce> <text> <sig>
//!     hide <signer> <reason> <post ids> <sig>
//!     mods <version> <mods> <banned> <sig>
//!
//! post    by anyone. Its id is BLAKE3 of its unsigned part (the line up to
//!         the space before the signature); other records name posts by it.
//!         With difficulty d, its work hash, BLAKE3 of the params ‖ the
//!         unsigned part, starts with d zero bits, and `nonce` (decimal) is
//!         what the author varied to get there. The params are in the work
//!         hash (HV-45), not the id, so a post stamped for one hive or
//!         instance has no work in another, and threads keep their ids.
//!         kind    issue | pollen (open a thread: thread and target "-")
//!                 comment (thread: the opening post's id; target "-")
//!                 edit (thread; target: the post it replaces the text of)
//!                 close | reopen | merge (thread; target "-")
//!         time    unix seconds, as the author claims (contracts have no clock)
//!         text    base64 (standard) of UTF-8 JSON, not read here; "-" for none
//!                 (close, reopen and merge only). At most 8 KiB per post.
//!         Who may close, reopen, merge or edit what is the page's to read
//!         (web/buzz.js `threads`): the contract keeps every post.
//! hide    by the owner or a mod: 1 to 64 post ids (sorted, comma-separated)
//!         whose posts are dropped for good. `reason` is spam, abuse,
//!         off-topic or other, shown in the page only.
//! mods    by the owner only; the highest version wins. `mods`: keys that may
//!         hide (the page keeps them equal to the hive's keepers). `banned`:
//!         keys whose posts are dropped. Both "-" or sorted, comma-separated
//!         keys, disjoint, without the owner.
//!
//! The signature covers "hive-v1 buzz <params hex>\n" followed by the
//! unsigned part: what the keeper signs for contract type "buzz"
//! (keeper.zig), so a record can't be replayed in another hive or instance.
//!
//! normalize keeps:
//!
//! 1. mods: the owner's record with the highest version (ties: smallest line).
//! 2. hides signed by the owner or a mod; one line per distinct unsigned part.
//! 3. posts not hidden, not in a hidden thread, not editing a hidden post,
//!    not by a banned key; one line per distinct unsigned part. A hide is a
//!    tombstone: it stays, so the post can't come back from a peer that
//!    still has it, in any order.
//! 4. at most 256 posts per author (the owner and mods: no limit), the
//!    earliest by (time, line).
//!
//! and refuses a state over 768 posts, 128 hides or 2 MiB: hiding or
//! banning makes room. Measured on slow cores (HV-29, `zig build mkbuzz`):
//! a full state takes about 0.77 s per contract call, 6.5x inside the
//! node's 5 s; at 1024 posts and 256 hides it was 4.7x.
//!
//! Like the hive, it merges in any order, with the same caveat: a record
//! dropped on one peer because the state it met didn't allow it yet (a mod's
//! hide before the mods record naming them, a post past its author's limit
//! until a hide freed room, a post of a key banned and unbanned since) comes
//! back only with a sync from a peer that kept it.

const std = @import("std");
const freenet = @import("freenet");
const records = @import("records.zig");
const ed25519 = @import("ed25519/verify.zig");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Key = records.Key;
const Sig = records.Sig;
const Id = [32]u8;
const sig_hex_len = records.sig_hex_len;

comptime {
    freenet.exportContract(@This());
}

pub const header = "hive-buzz-v1";
pub const contract_type = "buzz";

pub const max_post = 8 * 1024; // a post's unsigned part
pub const max_hide_ids = 64;
pub const max_mods = 32;
pub const max_banned = 192; // a full mods record stays under the keeper's 16 KiB line
/// The keeper signs lines up to 16 KiB (keeper.zig max_line): the longest record, a full mods, fits.
pub const max_line = 16 * 1024;
pub const max_posts = 768; // HV-29: with max_hides, ~900 signature checks on a full state
pub const max_hides = 128; // 64 ids each: up to 8,192 hidden posts
pub const max_author_posts = 256;
pub const max_state = 2 * 1024 * 1024;
pub const max_difficulty = 32;

pub const Kind = enum {
    issue,
    pollen,
    comment,
    edit,
    close,
    reopen,
    merge,

    fn opens(k: Kind) bool {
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

pub const Body = union(enum) { post: Post, hide: Hide, mods: Mods };

pub const Record = struct {
    body: Body,
    sig: Sig,
    /// The whole line, without '\n'.
    line: []const u8,

    pub fn unsigned(r: Record) []const u8 {
        return r.line[0 .. r.line.len - 1 - sig_hex_len];
    }

    pub fn signer(r: Record, owner: Key) Key {
        return switch (r.body) {
            .post => |p| p.author,
            .hide => |h| h.signer,
            .mods => owner,
        };
    }

    /// A post's id.
    pub fn id(r: Record) Id {
        return postId(r.unsigned());
    }
};

pub fn postId(unsigned_part: []const u8) Id {
    var out: Id = undefined;
    std.crypto.hash.Blake3.hash(unsigned_part, &out, .{});
    return out;
}

/// What a post's proof of work is counted on: BLAKE3 of the buzz params ‖
/// the post's unsigned part (HV-45), so work done for one hive or instance
/// doesn't count in another. Buzz params are prefix-free (a hive name holds no
/// byte below '-', and the difficulty byte that ends it is at most 32), so
/// the concatenation is unambiguous. web/buzz.js `workId` matches.
pub fn workId(params: []const u8, unsigned_part: []const u8) Id {
    var h: std.crypto.hash.Blake3 = .init(.{});
    h.update(params);
    h.update(unsigned_part);
    var out: Id = undefined;
    h.final(&out);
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

// ---- parameters ------------------------------------------------------------------

pub const Params = struct { owner: Key, hive: []const u8, difficulty: u8, series: u8 };

pub fn checkParams(params: []const u8) error{InvalidParams}!Params {
    if (params.len < 2) return error.InvalidParams;
    const hive = params[0 .. params.len - 2];
    const owner = try records.checkParams(hive);
    const difficulty = params[params.len - 2];
    if (difficulty > max_difficulty) return error.InvalidParams;
    return .{ .owner = owner, .hive = hive, .difficulty = difficulty, .series = params[params.len - 1] };
}

pub fn buzzParams(gpa: Allocator, hive_params: []const u8, difficulty: u8, series: u8) ![]u8 {
    const p = try std.mem.concat(gpa, u8, &.{ hive_params, &.{ difficulty, series } });
    _ = try checkParams(p);
    return p;
}

// ---- formatting and signing ----------------------------------------------------------

pub fn formatBody(gpa: Allocator, body: Body) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    writeBody(&out.writer, body) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeBody(w: *std.Io.Writer, body: Body) std.Io.Writer.Error!void {
    switch (body) {
        .post => |p| {
            try w.print("post {x} {d} {t} ", .{ &p.author, p.time, p.kind });
            try writeOptId(w, p.thread);
            try w.writeByte(' ');
            try writeOptId(w, p.target);
            try w.print(" {d} {s}", .{ p.nonce, if (p.text.len == 0) "-" else p.text });
        },
        .hide => |h| {
            try w.print("hide {x} {t} ", .{ &h.signer, h.reason });
            for (h.ids, 0..) |x, i| try w.print("{s}{x}", .{ if (i > 0) "," else "", &x });
        },
        .mods => |m| {
            try w.print("mods {d} ", .{m.version});
            try writeKeys(w, m.mods);
            try w.writeByte(' ');
            try writeKeys(w, m.banned);
        },
    }
}

fn writeOptId(w: *std.Io.Writer, x: ?Id) std.Io.Writer.Error!void {
    if (x) |v| try w.print("{x}", .{&v}) else try w.writeByte('-');
}

fn writeKeys(w: *std.Io.Writer, keys: []const Key) std.Io.Writer.Error!void {
    if (keys.len == 0) try w.writeByte('-');
    for (keys, 0..) |k, i| try w.print("{s}{x}", .{ if (i > 0) "," else "", &k });
}

pub fn signedMessage(gpa: Allocator, params: []const u8, unsigned_part: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s} {s} {x}\n{s}", .{ records.domain, contract_type, params, unsigned_part });
}

/// Checks `body` and returns its signed line. A post must already carry
/// enough work for the params' difficulty (`stamp`).
pub fn sign(gpa: Allocator, key_pair: Ed25519.KeyPair, params: []const u8, body: Body) ![]u8 {
    try checkBody(body);
    const unsigned_part = try formatBody(gpa, body);
    const sig = try key_pair.sign(try signedMessage(gpa, params, unsigned_part), null);
    return std.fmt.allocPrint(gpa, "{s} {x}", .{ unsigned_part, &sig.toBytes() });
}

/// `post` with the first nonce (from 0) whose work hash in the buzz `params`
/// has the params' difficulty in zero bits.
pub fn stamp(gpa: Allocator, params: []const u8, post: Post) !Post {
    const difficulty = (try checkParams(params)).difficulty;
    var p = post;
    p.nonce = 0;
    while (true) : (p.nonce += 1) {
        const text = try formatBody(gpa, .{ .post = p });
        defer gpa.free(text);
        if (work(workId(params, text)) >= difficulty) return p;
    }
}

pub const VerifyError = error{ BadSignature, NotEnoughWork, OutOfMemory };

/// The signature, and a post's work.
pub fn verify(gpa: Allocator, params: Params, raw_params: []const u8, rec: Record) VerifyError!void {
    if (rec.body == .post and work(workId(raw_params, rec.unsigned())) < params.difficulty) return error.NotEnoughWork;
    const msg = try signedMessage(gpa, raw_params, rec.unsigned());
    defer gpa.free(msg);
    ed25519.verifyStrict(rec.sig, rec.signer(params.owner), &.{msg}) catch return error.BadSignature;
}

// ---- parsing ---------------------------------------------------------------------------

pub const ParseError = error{ InvalidRecord, OutOfMemory };

pub fn parseLine(gpa: Allocator, line: []const u8) ParseError!Record {
    if (line.len < sig_hex_len + 2 or line[line.len - sig_hex_len - 1] != ' ') return error.InvalidRecord;
    var sig: Sig = undefined;
    const sig_hex = line[line.len - sig_hex_len ..];
    _ = std.fmt.hexToBytes(&sig, sig_hex) catch return error.InvalidRecord;
    if (!std.mem.eql(u8, sig_hex, &std.fmt.bytesToHex(sig, .lower))) return error.InvalidRecord;
    return .{ .body = try parseBody(gpa, line[0 .. line.len - sig_hex_len - 1]), .sig = sig, .line = line };
}

/// The unsigned part of a line; only the canonical encoding parses.
pub fn parseBody(gpa: Allocator, text: []const u8) ParseError!Body {
    if (text.len > max_line) return error.InvalidRecord; // before any work; checkBody has the exact limits
    var it = std.mem.splitScalar(u8, text, ' ');
    const kind = it.next().?;
    const body: Body = if (std.mem.eql(u8, kind, "post")) .{ .post = .{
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
    } } else if (std.mem.eql(u8, kind, "hide")) .{ .hide = .{
        .signer = try records.key32(it.next()),
        .reason = std.meta.stringToEnum(Reason, it.next() orelse return error.InvalidRecord) orelse return error.InvalidRecord,
        .ids = try keyList(gpa, it.next(), max_hide_ids, false),
    } } else if (std.mem.eql(u8, kind, "mods")) .{ .mods = .{
        .version = try records.int(it.next()),
        .mods = try keyList(gpa, it.next(), max_mods, true),
        .banned = try keyList(gpa, it.next(), max_banned, true),
    } } else return error.InvalidRecord;
    if (it.next() != null) return error.InvalidRecord;

    checkBody(body) catch return error.InvalidRecord;
    const again = try formatBody(gpa, body);
    defer gpa.free(again);
    if (!std.mem.eql(u8, again, text)) return error.InvalidRecord;
    return body;
}

pub fn checkBody(body: Body) error{InvalidRecord}!void {
    switch (body) {
        .post => |p| {
            const shape_ok = switch (p.kind) {
                .issue, .pollen => p.thread == null and p.target == null and p.text.len > 0,
                .comment => p.thread != null and p.target == null and p.text.len > 0,
                .edit => p.thread != null and p.target != null and p.text.len > 0,
                .close, .reopen, .merge => p.thread != null and p.target == null,
            };
            if (!shape_ok) return error.InvalidRecord;
            if (p.time > records.max_int or p.nonce > records.max_int) return error.InvalidRecord;
            if (p.text.len > max_post or !validBase64(p.text)) return error.InvalidRecord;
        },
        .hide => |h| {
            if (h.ids.len == 0 or h.ids.len > max_hide_ids) return error.InvalidRecord;
            if (!strictlySorted(h.ids)) return error.InvalidRecord;
        },
        .mods => |m| {
            if (m.version == 0 or m.version > records.max_int or m.mods.len > max_mods or m.banned.len > max_banned) return error.InvalidRecord;
            if (!strictlySorted(m.mods) or !strictlySorted(m.banned)) return error.InvalidRecord;
            for (m.mods) |k| if (contains(m.banned, k)) return error.InvalidRecord;
        },
    }
}

fn validBase64(s: []const u8) bool {
    if (s.len == 0) return true;
    if (s.len % 4 != 0) return false;
    for (s) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '+' or ch == '/' or ch == '=')) return false;
    const n = std.base64.standard.Decoder.calcSizeForSlice(s) catch return false;
    var buf: [max_post]u8 = undefined;
    if (n > buf.len) return false;
    std.base64.standard.Decoder.decode(buf[0..n], s) catch return false;
    return true;
}

fn optId(s: ?[]const u8) error{InvalidRecord}!?Id {
    const str = s orelse return error.InvalidRecord;
    if (std.mem.eql(u8, str, "-")) return null;
    return try records.key32(str);
}

/// "-" (when `dash_empty`) or comma-separated 64-hex values.
fn keyList(gpa: Allocator, s: ?[]const u8, max: usize, dash_empty: bool) ParseError![]const Key {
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

fn strictlySorted(keys: []const Key) bool {
    var i: usize = 1;
    while (i < keys.len) : (i += 1) if (!records.lessKey(keys[i - 1], keys[i])) return false;
    return true;
}

fn contains(keys: []const Key, k: Key) bool {
    for (keys) |x| if (std.mem.eql(u8, &x, &k)) return true;
    return false;
}

// ---- the contract functions --------------------------------------------------------------

const empty_state = header ++ "\n";

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    const params = try paramsOf(c);
    if (state.len > max_state + 1024) return .invalid;
    const recs = parseState(c.allocator, state) catch return .invalid;
    for (recs) |r| verify(c.allocator, params, c.parameters, r) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return .invalid,
    };
    const normalized = normalize(c.allocator, params.owner, recs) catch |err| switch (err) {
        error.BuzzFull => return .invalid,
        else => |e| return e,
    };
    const canonical = try serialize(c.allocator, normalized);
    return if (std.mem.eql(u8, canonical, state)) .valid else .invalid;
}

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    const params = try paramsOf(c);
    const gpa = c.allocator;

    var all: std.ArrayList(Record) = .empty;
    try all.appendSlice(gpa, try parseState(gpa, if (state.len == 0) empty_state else state));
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
            else => return c.fail("buzz has no related contracts"),
        };
        for (incoming) |r| {
            if (known.contains(r.line)) continue;
            verify(gpa, params, c.parameters, r) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.BadSignature => return c.fail("bad signature"),
                error.NotEnoughWork => return c.fail("a post without enough proof of work"),
            };
            try known.put(gpa, r.line, {});
            try all.append(gpa, r);
        }
    }
    const normalized = normalize(gpa, params.owner, all.items) catch |err| switch (err) {
        error.BuzzFull => return c.fail("the buzz is full: hide or ban to make room"),
        else => |e| return e,
    };
    return .{ .new_state = try serialize(gpa, normalized) };
}

/// Sorted 8-byte prefixes of BLAKE3(line), one per record.
pub fn summarizeState(c: *freenet.Contract, state: []const u8) ![]const u8 {
    const recs = try parseState(c.allocator, if (state.len == 0) empty_state else state);
    const out = try c.allocator.alloc([8]u8, recs.len);
    for (recs, out) |r, *h| h.* = lineHash(r.line);
    std.mem.sort([8]u8, out, {}, lessHash);
    return std.mem.sliceAsBytes(out);
}

/// The records whose hash isn't in `summary`, as lines.
pub fn getStateDelta(c: *freenet.Contract, state: []const u8, summary: []const u8) ![]const u8 {
    if (summary.len % 8 != 0) return c.fail("a summary is a list of 8-byte hashes");
    const theirs = std.mem.bytesAsSlice([8]u8, summary);
    const recs = try parseState(c.allocator, if (state.len == 0) empty_state else state);
    var out: std.Io.Writer.Allocating = .init(c.allocator);
    for (recs) |r| {
        const h = lineHash(r.line);
        if (std.sort.binarySearch([8]u8, theirs, h, orderHash) == null) try out.writer.print("{s}\n", .{r.line});
    }
    return out.written();
}

fn paramsOf(c: *freenet.Contract) error{ContractFailed}!Params {
    return checkParams(c.parameters) catch c.fail("parameters must be a hive's (owner key and name), a difficulty (0 to 32) and a series byte");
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

// ---- state -----------------------------------------------------------------------------------

pub fn parseState(gpa: Allocator, state: []const u8) ![]Record {
    if (!std.mem.startsWith(u8, state, empty_state)) return error.InvalidState;
    return parseLines(gpa, state[empty_state.len..]) catch |err| switch (err) {
        error.InvalidRecord => error.InvalidState,
        else => |e| e,
    };
}

pub fn parseLines(gpa: Allocator, text: []const u8) ![]Record {
    if (text.len > 0 and text[text.len - 1] != '\n') return error.InvalidRecord;
    var out: std.ArrayList(Record) = .empty;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |line| {
        if (line.len == 0) {
            if (it.peek() == null) break;
            return error.InvalidRecord;
        }
        if (out.items.len >= 4 * (max_posts + max_hides)) return error.InvalidRecord;
        try out.append(gpa, try parseLine(gpa, line));
    }
    return out.items;
}

pub fn serialize(gpa: Allocator, recs: []const Record) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    try out.writer.writeAll(empty_state);
    for (recs) |r| try out.writer.print("{s}\n", .{r.line});
    return out.toOwnedSlice();
}

fn lessLine(_: void, a: Record, b: Record) bool {
    return std.mem.order(u8, a.line, b.line) == .lt;
}

const IdSet = std.AutoHashMapUnmanaged(Id, void);

/// Signature-checked records (any order, duplicates allowed) -> the
/// canonical record list, sorted by line. See the file comment for the rules.
pub fn normalize(gpa: Allocator, owner: Key, recs: []const Record) ![]Record {
    const sorted = try gpa.dupe(Record, recs);
    std.mem.sort(Record, sorted, {}, lessLine);

    // 1. mods
    var mods: ?Record = null;
    for (sorted) |r| if (r.body == .mods) {
        const m = r.body.mods;
        if (contains(m.mods, owner) or contains(m.banned, owner)) continue;
        if (mods == null or m.version > mods.?.body.mods.version) mods = r; // sorted: ties keep the smaller line
    };
    const mod_keys: []const Key = if (mods) |m| m.body.mods.mods else &.{};
    const banned: []const Key = if (mods) |m| m.body.mods.banned else &.{};
    const isMod = struct {
        fn f(o: Key, ks: []const Key, k: Key) bool {
            return std.mem.eql(u8, &o, &k) or contains(ks, k);
        }
    }.f;

    var out: std.ArrayList(Record) = .empty;
    if (mods) |m| try out.append(gpa, m);

    // 2. hides
    var hidden: IdSet = .empty;
    var hides: usize = 0;
    for (sorted, 0..) |r, j| {
        if (r.body != .hide or !isMod(owner, mod_keys, r.body.hide.signer)) continue;
        if (j > 0 and sameUnsigned(sorted[j - 1], r)) continue;
        for (r.body.hide.ids) |x| try hidden.put(gpa, x, {});
        hides += 1;
        try out.append(gpa, r);
    }
    if (hides > max_hides) return error.BuzzFull;

    // 3. posts
    const Kept = struct { rec: Record, author: Key, time: u64 };
    var posts: std.ArrayList(Kept) = .empty;
    for (sorted, 0..) |r, j| {
        if (r.body != .post) continue;
        const p = r.body.post;
        if (contains(banned, p.author)) continue;
        if (hidden.contains(r.id())) continue;
        if (p.thread) |x| if (hidden.contains(x)) continue;
        if (p.target) |x| if (hidden.contains(x)) continue;
        if (j > 0 and sameUnsigned(sorted[j - 1], r)) continue;
        try posts.append(gpa, .{ .rec = r, .author = p.author, .time = p.time });
    }

    // 4. per author: the earliest by (time, line); lines are sorted by author first
    std.mem.sort(Kept, posts.items, {}, struct {
        fn lt(_: void, a: Kept, b: Kept) bool {
            switch (std.mem.order(u8, &a.author, &b.author)) {
                .lt => return true,
                .gt => return false,
                .eq => {},
            }
            if (a.time != b.time) return a.time < b.time;
            return std.mem.order(u8, a.rec.line, b.rec.line) == .lt;
        }
    }.lt);
    var count: usize = 0;
    var prev: ?Key = null;
    var kept: usize = 0;
    for (posts.items) |k| {
        if (prev == null or !std.mem.eql(u8, &prev.?, &k.author)) count = 0;
        prev = k.author;
        count += 1;
        if (count > max_author_posts and !isMod(owner, mod_keys, k.author)) continue;
        kept += 1;
        try out.append(gpa, k.rec);
    }
    if (kept > max_posts) return error.BuzzFull;

    var size: usize = empty_state.len;
    for (out.items) |r| size += r.line.len + 1;
    if (size > max_state) return error.BuzzFull;

    std.mem.sort(Record, out.items, {}, lessLine);
    return out.items;
}

fn sameUnsigned(a: Record, b: Record) bool {
    return std.meta.activeTag(a.body) == std.meta.activeTag(b.body) and std.mem.eql(u8, a.unsigned(), b.unsigned());
}

// ---- tests ---------------------------------------------------------------------------------

const t = freenet.testing;
const testing = std.testing;
const repeat = records.repeat;
const Self = @This();

const Fixture = struct {
    arena: std.heap.ArenaAllocator,
    owner: Ed25519.KeyPair,
    theo: Ed25519.KeyPair, // becomes a mod
    juno: Ed25519.KeyPair, // anyone
    spam: Ed25519.KeyPair,
    params: []const u8,
    clock: u64 = 1_700_000_000,

    fn init(difficulty: u8) !*Fixture {
        const f = try testing.allocator.create(Fixture);
        f.* = .{
            .arena = .init(testing.allocator),
            .owner = records.testKeyPair(1),
            .theo = records.testKeyPair(2),
            .juno = records.testKeyPair(3),
            .spam = records.testKeyPair(4),
            .params = undefined,
        };
        const a = f.arena.allocator();
        f.params = try buzzParams(a, try records.hiveParams(a, pk(f.owner), "hive"), difficulty, 0);
        return f;
    }

    fn deinit(f: *Fixture) void {
        f.arena.deinit();
        testing.allocator.destroy(f);
    }

    fn pk(kp: Ed25519.KeyPair) Key {
        return kp.public_key.toBytes();
    }

    fn line(f: *Fixture, kp: Ed25519.KeyPair, body: Body) ![]const u8 {
        const a = f.arena.allocator();
        return std.fmt.allocPrint(a, "{s}\n", .{try sign(a, kp, f.params, body)});
    }

    /// A post (stamped for the params' difficulty) and its id.
    fn post(f: *Fixture, kp: Ed25519.KeyPair, kind: Kind, thread: ?Id, target: ?Id, text: []const u8) !struct { line: []const u8, id: Id } {
        const a = f.arena.allocator();
        f.clock += 60;
        const p = try stamp(a, f.params, .{ .author = pk(kp), .time = f.clock, .kind = kind, .thread = thread, .target = target, .text = text });
        const l = try f.line(kp, .{ .post = p });
        return .{ .line = l, .id = postId(l[0 .. l.len - 2 - sig_hex_len]) };
    }

    fn hide(f: *Fixture, kp: Ed25519.KeyPair, ids: []const Id) ![]const u8 {
        const a = f.arena.allocator();
        const sorted = try a.dupe(Id, ids);
        std.mem.sort(Id, sorted, {}, struct {
            fn lt(_: void, x: Id, y: Id) bool {
                return records.lessKey(x, y);
            }
        }.lt);
        return f.line(kp, .{ .hide = .{ .signer = pk(kp), .reason = .spam, .ids = sorted } });
    }

    fn mods(f: *Fixture, version: u64, mod_keys: []const Key, banned: []const Key) ![]const u8 {
        return f.line(f.owner, .{ .mods = .{ .version = version, .mods = mod_keys, .banned = banned } });
    }

    fn apply(f: *Fixture, state: []const u8, deltas: []const []const u8) ![]const u8 {
        var cur = state;
        for (deltas) |d| {
            const res = try t.update(Self, f.params, cur, &.{.{ .delta = d }});
            switch (res) {
                .ok => |ok| cur = ok.new_state,
                .err => |e| {
                    std.debug.print("update failed: {any}\n", .{e});
                    return error.TestUnexpectedResult;
                },
            }
        }
        return cur;
    }

    fn refused(f: *Fixture, state: []const u8, delta: []const u8) ![]const u8 {
        return (try t.update(Self, f.params, state, &.{.{ .delta = delta }})).err.invalid_update_with_info;
    }

    /// The posts in a state, by kind and author byte: "issue1", "comment3", ...
    fn posts(f: *Fixture, state: []const u8) ![]const []const u8 {
        const a = f.arena.allocator();
        var out: std.ArrayList([]const u8) = .empty;
        for (try parseState(a, state)) |r| if (r.body == .post)
            try out.append(a, try std.fmt.allocPrint(a, "{t}{d}", .{ r.body.post.kind, keyByte(f, r.body.post.author) }));
        std.mem.sort([]const u8, out.items, {}, struct {
            fn lt(_: void, x: []const u8, y: []const u8) bool {
                return std.mem.order(u8, x, y) == .lt;
            }
        }.lt);
        return out.items;
    }

    fn keyByte(f: *Fixture, k: Key) u8 {
        for ([_]Ed25519.KeyPair{ f.owner, f.theo, f.juno, f.spam }, 1..) |kp, i| if (std.mem.eql(u8, &pk(kp), &k)) return @intCast(i);
        return 0;
    }
};

fn expectValid(params: []const u8, state: []const u8) !void {
    try testing.expectEqual(freenet.ValidateResult.valid, (try t.validate(Self, params, state, .{})).ok);
}

const b64_hello = "eyJib2R5IjoiaGVsbG8ifQ=="; // {"body":"hello"}
const b64_title = "eyJ0aXRsZSI6IkJ1Z3MifQ=="; // {"title":"Bugs"}

test "records round-trip and verify" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const params = try checkParams(f.params);
    const thread: Id = @splat(0xab);
    const cases = [_]struct { kp: Ed25519.KeyPair, body: Body }{
        .{ .kp = f.juno, .body = .{ .post = .{ .author = Fixture.pk(f.juno), .time = 5, .kind = .issue, .text = b64_title } } },
        .{ .kp = f.juno, .body = .{ .post = .{ .author = Fixture.pk(f.juno), .time = 6, .kind = .edit, .thread = thread, .target = @splat(0xcd), .nonce = 9, .text = b64_hello } } },
        .{ .kp = f.juno, .body = .{ .post = .{ .author = Fixture.pk(f.juno), .time = 7, .kind = .close, .thread = thread } } },
        .{ .kp = f.theo, .body = .{ .hide = .{ .signer = Fixture.pk(f.theo), .reason = .@"off-topic", .ids = &.{ @splat(1), @splat(2) } } } },
        .{ .kp = f.owner, .body = .{ .mods = .{ .version = 2, .mods = &.{Fixture.pk(f.theo)}, .banned = &.{Fixture.pk(f.spam)} } } },
        .{ .kp = f.owner, .body = .{ .mods = .{ .version = 1 } } },
    };
    for (cases) |case| {
        const l = try sign(a, case.kp, f.params, case.body);
        const rec = try parseLine(a, l);
        try testing.expectEqualStrings(l, rec.line);
        try verify(a, params, f.params, rec);
    }
    // mods must come from the owner; a post from its author
    const forged = try parseLine(a, try sign(a, f.theo, f.params, .{ .mods = .{ .version = 9, .mods = &.{Fixture.pk(f.theo)} } }));
    try testing.expectError(error.BadSignature, verify(a, params, f.params, forged));
    const as_juno = try parseLine(a, try sign(a, f.spam, f.params, .{ .post = .{ .author = Fixture.pk(f.juno), .time = 1, .kind = .issue, .text = b64_title } }));
    try testing.expectError(error.BadSignature, verify(a, params, f.params, as_juno));
    // a buzz record isn't a hive record of the same hive (another domain)
    const msg = try signedMessage(a, f.params, "mods 1 - -");
    try testing.expect(std.mem.startsWith(u8, msg, "hive-v1 buzz "));
}

test "only canonical encodings parse" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sig = repeat("0", sig_hex_len);
    const k = repeat("11", 32);
    const id = repeat("ab", 32);
    _ = try parseLine(a, "post " ++ k ++ " 5 issue - - 0 " ++ b64_title ++ " " ++ sig);
    _ = try parseLine(a, "post " ++ k ++ " 5 close " ++ id ++ " - 0 - " ++ sig);
    _ = try parseLine(a, "hide " ++ k ++ " spam " ++ id ++ " " ++ sig);
    const bad = [_][]const u8{
        "post " ++ k ++ " 05 issue - - 0 " ++ b64_title ++ " " ++ sig, // leading zero
        "post " ++ k ++ " 5 issue - - 0 - " ++ sig, // an issue without text
        "post " ++ k ++ " 5 issue " ++ id ++ " - 0 " ++ b64_title ++ " " ++ sig, // an issue in a thread
        "post " ++ k ++ " 5 comment - - 0 " ++ b64_hello ++ " " ++ sig, // a comment in no thread
        "post " ++ k ++ " 5 edit " ++ id ++ " - 0 " ++ b64_hello ++ " " ++ sig, // an edit of nothing
        "post " ++ k ++ " 5 close " ++ id ++ " " ++ id ++ " 0 - " ++ sig, // close with a target
        "post " ++ k ++ " 5 shout - - 0 " ++ b64_title ++ " " ++ sig, // unknown kind
        "post " ++ k ++ " 5 issue - - 0 not!base64 " ++ sig,
        "post " ++ k ++ " 5 issue - - 0 eyJ " ++ sig, // not a multiple of 4
        "post " ++ k ++ " 5 issue - - 0 " ++ b64_title ++ " x " ++ sig, // an extra field
        "post " ++ k ++ " 5 close " ++ repeat("AB", 32) ++ " - 0 - " ++ sig, // uppercase
        "hide " ++ k ++ " spam - " ++ sig, // no ids
        "hide " ++ k ++ " rude " ++ id ++ " " ++ sig, // unknown reason
        "hide " ++ k ++ " spam " ++ id ++ "," ++ id ++ " " ++ sig, // not strictly sorted
        "mods 0 - - " ++ sig, // version 0
        "mods 1 " ++ k ++ " " ++ k ++ " " ++ sig, // a mod also banned
        "mods 1 " ++ repeat("22", 32) ++ "," ++ k ++ " - " ++ sig, // unsorted
        "meta 1 - - - " ++ sig, // a hive record
    };
    for (bad) |l| try testing.expectError(error.InvalidRecord, parseLine(a, l));
    // a post's text is at most 8 KiB
    const text = try a.alloc(u8, max_post + 4);
    @memset(text, 'Q');
    const long = try std.mem.concat(a, u8, &.{ "post " ++ k ++ " 5 issue - - 0 ", text, " " ++ sig });
    try testing.expectError(error.InvalidRecord, parseLine(a, long));
}

test "the longest records parse: a full mods record, a full hide" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const keys = try a.alloc(Key, max_mods + max_banned);
    for (keys, 0..) |*k, i| {
        k.* = @splat(0x33);
        std.mem.writeInt(u16, k[0..2], @intCast(i + 1), .big);
    }
    const mods_line = try f.mods(1, keys[0..max_mods], keys[max_mods..]);
    try testing.expect(mods_line.len > 14 * 1024 and mods_line.len - 2 - sig_hex_len <= max_line);
    const ids = try a.alloc(Id, max_hide_ids);
    for (ids, 0..) |*x, i| x.* = @splat(@intCast(i));
    const s = try f.apply(header ++ "\n", &.{ mods_line, try f.hide(f.owner, ids) });
    try expectValid(f.params, s);
    try testing.expect(std.mem.indexOf(u8, s, mods_line) != null);
}

test "params: a hive's, a difficulty and a series" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner: Key = @splat(7);
    const hive = try records.hiveParams(a, owner, "hive");
    const p = try checkParams(try buzzParams(a, hive, 12, 3));
    try testing.expectEqual(owner, p.owner);
    try testing.expectEqualStrings("hive", p.hive[32..]);
    try testing.expectEqual(@as(u8, 12), p.difficulty);
    try testing.expectEqual(@as(u8, 3), p.series);
    try testing.expectError(error.InvalidParams, checkParams(hive)); // the name's last two letters aren't a difficulty of 'v' and 'e'
    try testing.expectError(error.InvalidParams, buzzParams(a, hive, 33, 0));
    try testing.expectError(error.InvalidParams, checkParams(&owner ++ [_]u8{ 0, 0 })); // no hive name
}

test "an issue, a comment, an edit, closed" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const issue = try f.post(f.juno, .issue, null, null, b64_title);
    const comment = try f.post(f.theo, .comment, issue.id, null, b64_hello);
    const s = try f.apply(header ++ "\n", &.{
        issue.line,
        comment.line,
        (try f.post(f.theo, .edit, issue.id, comment.id, b64_hello)).line,
        (try f.post(f.juno, .close, issue.id, null, "")).line,
    });
    try expectValid(f.params, s);
    try testing.expectEqualDeep(@as([]const []const u8, &.{ "close3", "comment2", "edit2", "issue3" }), try f.posts(s));
    // a garbage state isn't valid; nor are bad params
    try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, f.params, "hello", .{})).ok);
    try testing.expect((try t.validate(Self, "short", header ++ "\n", .{})) == .err);
}

test "hides: the owner's and mods' only; the post's text is gone and can't come back" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const spam = try f.post(f.spam, .issue, null, null, b64_title);
    const reply = try f.post(f.juno, .comment, spam.id, null, b64_hello);
    const fine = try f.post(f.juno, .issue, null, null, b64_hello);
    var s = try f.apply(header ++ "\n", &.{ spam.line, reply.line, fine.line });

    // a stranger's hide is dropped; so is theo's until he's a mod
    s = try f.apply(s, &.{ try f.hide(f.juno, &.{spam.id}), try f.hide(f.theo, &.{spam.id}) });
    try testing.expectEqual(@as(usize, 3), (try f.posts(s)).len);
    try testing.expect(std.mem.indexOf(u8, s, "hide ") == null);

    s = try f.apply(s, &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), try f.hide(f.theo, &.{spam.id}) });
    try expectValid(f.params, s);
    // the thread goes with its opening post; the text is out of the state
    try testing.expectEqualDeep(@as([]const []const u8, &.{"issue3"}), try f.posts(s));
    try testing.expect(std.mem.indexOf(u8, s, spam.line[0 .. spam.line.len - 1]) == null);
    // sent again by a peer that still has them: still gone
    const again = try f.apply(s, &.{ spam.line, reply.line });
    try testing.expectEqualStrings(s, again);

    // a hide that arrives before its post
    const late = try f.post(f.spam, .comment, fine.id, null, b64_hello);
    s = try f.apply(s, &.{ try f.hide(f.owner, &.{late.id}), late.line });
    try testing.expectEqualDeep(@as([]const []const u8, &.{"issue3"}), try f.posts(s));
    try expectValid(f.params, s);
}

test "an edit of a hidden post goes too" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const issue = try f.post(f.juno, .issue, null, null, b64_title);
    const c = try f.post(f.spam, .comment, issue.id, null, b64_hello);
    const e = try f.post(f.spam, .edit, issue.id, c.id, b64_hello);
    const s = try f.apply(header ++ "\n", &.{ issue.line, c.line, e.line, try f.hide(f.owner, &.{c.id}) });
    try testing.expectEqualDeep(@as([]const []const u8, &.{"issue3"}), try f.posts(s));
}

test "bans drop a key's posts; unbanning lets new ones in" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const one = try f.post(f.spam, .issue, null, null, b64_title);
    var s = try f.apply(header ++ "\n", &.{ one.line, try f.mods(1, &.{}, &.{Fixture.pk(f.spam)}) });
    try testing.expectEqual(@as(usize, 0), (try f.posts(s)).len);
    s = try f.apply(s, &.{(try f.post(f.spam, .issue, null, null, b64_hello)).line});
    try testing.expectEqual(@as(usize, 0), (try f.posts(s)).len);
    s = try f.apply(s, &.{ try f.mods(2, &.{}, &.{}), (try f.post(f.spam, .issue, null, null, b64_hello)).line });
    try testing.expectEqualDeep(@as([]const []const u8, &.{"issue4"}), try f.posts(s));
    try expectValid(f.params, s);
    // the owner can't be banned, nor be a mod (always one)
    const self_ban = try f.mods(3, &.{}, &.{Fixture.pk(f.owner)});
    const s2 = try f.apply(s, &.{self_ban});
    try testing.expect(std.mem.indexOf(u8, s2, "mods 3") == null);
}

test "at most 256 posts per author, the earliest; mods have no limit" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    var juno: std.ArrayList(u8) = .empty;
    var theo: std.ArrayList(u8) = .empty;
    for (0..max_author_posts + 3) |_| try juno.appendSlice(a, (try f.post(f.juno, .issue, null, null, b64_hello)).line);
    for (0..max_author_posts + 3) |_| try theo.appendSlice(a, (try f.post(f.theo, .issue, null, null, b64_hello)).line);
    // juno's earliest stay whatever order they come in
    const first_line = juno.items[0 .. std.mem.indexOfScalar(u8, juno.items, '\n').? + 1];
    const s = try f.apply(header ++ "\n", &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), juno.items[first_line.len..], first_line, theo.items });
    try expectValid(f.params, s);
    var n_juno: usize = 0;
    var n_theo: usize = 0;
    for (try parseState(a, s)) |r| if (r.body == .post) {
        if (std.mem.eql(u8, &r.body.post.author, &Fixture.pk(f.juno))) n_juno += 1 else n_theo += 1;
    };
    try testing.expectEqual(@as(usize, max_author_posts), n_juno);
    try testing.expectEqual(@as(usize, max_author_posts + 3), n_theo);
    try testing.expect(std.mem.indexOf(u8, s, first_line) != null);
}

test "a full buzz refuses more; hiding makes room" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    var lines: std.ArrayList(u8) = .empty;
    var ids: std.ArrayList(Id) = .empty;
    for (0..max_posts) |_| {
        const p = try f.post(f.owner, .issue, null, null, b64_hello);
        try lines.appendSlice(a, p.line);
        try ids.append(a, p.id);
    }
    const full = try f.apply(header ++ "\n", &.{lines.items});
    try expectValid(f.params, full);
    const extra = try f.post(f.juno, .issue, null, null, b64_hello);
    try testing.expectEqualStrings("the buzz is full: hide or ban to make room", try f.refused(full, extra.line));
    const room = try f.apply(full, &.{ try f.hide(f.owner, ids.items[0..1]), extra.line });
    try expectValid(f.params, room);

    // hides are capped too: 256 records
    var hides: std.ArrayList(u8) = .empty;
    for (0..max_hides) |i| try hides.appendSlice(a, try f.hide(f.owner, &.{@as(Id, @splat(@intCast(i)))}));
    const many = try f.apply(header ++ "\n", &.{hides.items});
    try expectValid(f.params, many);
    try testing.expectEqualStrings("the buzz is full: hide or ban to make room", try f.refused(many, try f.hide(f.owner, &.{ @splat(1), @splat(2) })));
}

test "proof of work: a post's id needs the params' zero bits" {
    const f = try Fixture.init(8);
    defer f.deinit();
    const a = f.arena.allocator();
    const good = try f.post(f.juno, .issue, null, null, b64_title);
    try testing.expect(work(workId(f.params, good.line[0 .. good.line.len - 2 - sig_hex_len])) >= 8);
    const s = try f.apply(header ++ "\n", &.{good.line});
    try expectValid(f.params, s);
    // the same post with a nonce that doesn't do the work
    var p = (try parseLine(a, good.line[0 .. good.line.len - 1])).body.post;
    p.nonce += 1;
    while (work(workId(f.params, try formatBody(a, .{ .post = p }))) >= 8) p.nonce += 1;
    try testing.expectEqualStrings("a post without enough proof of work", try f.refused(s, try f.line(f.juno, .{ .post = p })));
    // hides and mods need none
    _ = try f.apply(s, &.{ try f.hide(f.owner, &.{good.id}), try f.mods(1, &.{}, &.{}) });
}

test "work is bound to the params (HV-45): a post stamped for one hive has none in another" {
    const f = try Fixture.init(8);
    defer f.deinit();
    const a = f.arena.allocator();
    const good = try f.post(f.juno, .issue, null, null, b64_title);
    const unsigned_part = good.line[0 .. good.line.len - 2 - sig_hex_len];
    const p = (try parseLine(a, good.line[0 .. good.line.len - 1])).body.post;
    // the same unsigned line, signed for another hive of the owner's, for another
    // owner's hive, and for the next instance (series) of this one
    const others = [_][]const u8{
        try buzzParams(a, try records.hiveParams(a, Fixture.pk(f.owner), "other"), 8, 0),
        try buzzParams(a, try records.hiveParams(a, Fixture.pk(f.juno), "hive"), 8, 0),
        try buzzParams(a, try records.hiveParams(a, Fixture.pk(f.owner), "hive"), 8, 1),
    };
    for (others) |q| {
        try testing.expect(work(workId(q, unsigned_part)) < 8);
        const replayed = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, f.juno, q, .{ .post = p })});
        try testing.expectEqualStrings(unsigned_part, replayed[0 .. replayed.len - 2 - sig_hex_len]);
        try testing.expectEqualStrings("a post without enough proof of work", (try t.update(Self, q, header ++ "\n", &.{.{ .delta = replayed }})).err.invalid_update_with_info);
        try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, q, try std.mem.concat(a, u8, &.{ header ++ "\n", replayed }), .{})).ok);
        // stamped for that hive, it's kept there, and its id is still BLAKE3 of the unsigned part
        const own = try stamp(a, q, p);
        const line = try std.fmt.allocPrint(a, "{s}\n", .{try sign(a, f.juno, q, .{ .post = own })});
        _ = switch (try t.update(Self, q, header ++ "\n", &.{.{ .delta = line }})) {
            .ok => {},
            .err => return error.TestUnexpectedResult,
        };
        try testing.expectEqualSlices(u8, &postId(line[0 .. line.len - 2 - sig_hex_len]), &(try parseLine(a, line[0 .. line.len - 1])).id());
    }
}

test "the work hash: BLAKE3 of params ‖ unsigned part, as web/buzz.js computes it" {
    // web_test.js "buzz proof of work" checks the same value
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const q = try buzzParams(a, try records.hiveParams(a, @as(Key, @splat(0xab)), "hive"), 4, 0);
    const id = workId(q, "post " ++ repeat("11", 32) ++ " 5 issue - - 7 e30=");
    try testing.expectEqualStrings("77964ce05a30d42a85a77f46cfe27bf5886e2c176b2b28d5ac6b78439e35586d", &std.fmt.bytesToHex(id, .lower));
}

test "merging is commutative and idempotent" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const mods = try f.mods(1, &.{Fixture.pk(f.theo)}, &.{});
    const issue = try f.post(f.juno, .issue, null, null, b64_title);
    const spam = try f.post(f.spam, .issue, null, null, b64_title);
    const c1 = try f.post(f.theo, .comment, issue.id, null, b64_hello);
    const c2 = try f.post(f.spam, .comment, issue.id, null, b64_hello);
    const c3 = try f.post(f.juno, .comment, spam.id, null, b64_hello);
    const items = [_][]const u8{
        issue.line,                         spam.line,                          c1.line, c2.line, c3.line,
        (try f.post(f.juno, .edit, issue.id, issue.id, b64_hello)).line,
        (try f.post(f.theo, .close, issue.id, null, "")).line,
        try f.hide(f.theo, &.{spam.id}),    try f.hide(f.owner, &.{ c2.id, spam.id }),
        try f.hide(f.juno, &.{issue.id}), // not a mod: dropped
        mods, // again
    };
    var prng: std.Random.DefaultPrng = .init(0xb22);
    const rand = prng.random();
    var first: ?[]const u8 = null;
    var order = items;
    for (0..40) |_| {
        rand.shuffle([]const u8, &order);
        var s = try f.apply(header ++ "\n", &.{mods});
        var i: usize = 0;
        while (i < order.len) {
            const n = rand.intRangeAtMost(usize, 1, 4);
            const batch = order[i..@min(order.len, i + n)];
            s = try f.apply(s, &.{try std.mem.concat(f.arena.allocator(), u8, batch)});
            if (rand.boolean()) s = try f.apply(s, &.{batch[0]});
            i += n;
        }
        if (first) |want| try testing.expectEqualStrings(want, s) else first = s;
    }
    try expectValid(f.params, first.?);
    try testing.expectEqualDeep(@as([]const []const u8, &.{ "close2", "comment2", "edit3", "issue3" }), try f.posts(first.?));
}

test "peers catch up with summaries and deltas" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const issue = try f.post(f.juno, .issue, null, null, b64_title);
    const peer_a = try f.apply(header ++ "\n", &.{ try f.mods(1, &.{Fixture.pk(f.theo)}, &.{}), issue.line, try f.hide(f.theo, &.{@splat(9)}) });
    var peer_b = try f.apply(header ++ "\n", &.{issue.line});
    const summary = (try t.summarize(Self, f.params, peer_b)).ok;
    const delta = (try t.delta(Self, f.params, peer_a, summary)).ok;
    peer_b = try f.apply(peer_b, &.{delta});
    try testing.expectEqualStrings(peer_a, peer_b);
}

test "states must be canonical" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const al = f.arena.allocator();
    const x = (try f.post(f.juno, .issue, null, null, b64_title)).line;
    const y = (try f.post(f.theo, .issue, null, null, b64_hello)).line;
    const good = try f.apply(header ++ "\n", &.{ x, y });
    try expectValid(f.params, good);
    const lo, const hi = if (std.mem.order(u8, x, y) == .lt) .{ x, y } else .{ y, x };
    for ([_][]const u8{
        try std.mem.concat(al, u8, &.{ header ++ "\n", hi, lo }), // unsorted
        try std.mem.concat(al, u8, &.{ header ++ "\n", lo, lo, hi }), // duplicate
        try std.mem.concat(al, u8, &.{ header ++ "\n", lo, hi, try f.hide(f.juno, &.{@splat(1)}) }), // a stranger's hide
        good[0 .. good.len - 1],
    }) |bad| try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, f.params, bad, .{})).ok);
}

test "numbers are at most 2^53 − 1: the page reads them exactly (HV-42)" {
    const f = try Fixture.init(0);
    defer f.deinit();
    const a = f.arena.allocator();
    const max = records.max_int;
    // 2^53 − 1 is kept: a post's time and nonce, the mods version
    const kept = try f.apply(empty_state, &.{
        try f.line(f.juno, .{ .post = .{ .author = Fixture.pk(f.juno), .time = max, .kind = .issue, .nonce = max, .text = b64_title } }),
        try f.mods(max, &.{}, &.{}),
    });
    try expectValid(f.params, kept);
    try testing.expectEqual(@as(usize, 2), (try parseState(a, kept)).len);
    // 2^53 and above aren't: sign won't, and the contract refuses them signed by hand
    const too_big = [_]Body{
        .{ .post = .{ .author = Fixture.pk(f.juno), .time = max + 1, .kind = .issue, .text = b64_title } },
        .{ .post = .{ .author = Fixture.pk(f.juno), .time = max + 2, .kind = .issue, .text = b64_title } }, // 9007199254740993: rounds in JavaScript
        .{ .post = .{ .author = Fixture.pk(f.juno), .time = std.math.maxInt(u64), .kind = .issue, .text = b64_title } },
        .{ .post = .{ .author = Fixture.pk(f.juno), .time = 5, .kind = .issue, .nonce = max + 1, .text = b64_title } },
        .{ .mods = .{ .version = max + 1 } },
    };
    for (too_big) |body| {
        const kp = if (body == .mods) f.owner else f.juno;
        try testing.expectError(error.InvalidRecord, sign(a, kp, f.params, body));
        const unsigned_part = try formatBody(a, body);
        const sig = try kp.sign(try signedMessage(a, f.params, unsigned_part), null);
        const raw = try std.fmt.allocPrint(a, "{s} {x}\n", .{ unsigned_part, &sig.toBytes() });
        try testing.expect((try t.update(Self, f.params, empty_state, &.{.{ .delta = raw }})) == .err);
        try testing.expectEqual(freenet.ValidateResult.invalid, (try t.validate(Self, f.params, try std.mem.concat(a, u8, &.{ empty_state, raw }), .{})).ok);
    }
}
