//! A repository's board of open runners (HV-130 step 2; HV-118 phase 2): the
//! records of the `ci-board` contract (src/contracts/ci_board.zig), shared
//! with `hive-runner`, which signs them (step 7). web/ciboard.js is the page's
//! twin; both run the vectors in testdata/ci_board_vectors.json
//! (tests/ciboard_test.js).
//!
//! **One board per repository.** Parameters: the hive's params (owner key ‖
//! name, records.zig), the same bytes as its `hive` contract's, which is
//! another contract (another code). Before posting its first result to a
//! repository that doesn't list it, an open runner signs a line in here, so a
//! page finds the repository's open runners with one get. Runners the
//! repository lists never need the board.
//!
//! State: "hive-ci-board-v1\n" followed by at most `max_runners` lines, each
//! ending in '\n', sorted bytewise:
//!
//!     runner <key> <seq> <platforms> <nonce> <sig>
//!     leave <key> <seq> <nonce> <sig>
//!
//! key        the runner's own key (64 lowercase hex), which signs the line
//! seq        1 to 2^53 − 1, the runner's counter: per key the highest wins,
//!            then `leave` (it takes out), then the smaller line
//! platforms  what it takes for this repository: 1 to `max_platforms` names,
//!            each `[a-z][a-z0-9_-]{0,31}` (runs.zig's rule: a new platform
//!            needs no new contract), sorted bytewise, no repeats, joined
//!            with ','
//! nonce      0 to 2^53 − 1, for the proof of work
//!
//! **Work:** BLAKE3 of the params ‖ the unsigned part starts with
//! `open_difficulty` zero bits (the meadow's 20: a few seconds for a native
//! runner). A `leave` carries work too (the design's line had none): without
//! it, free leave lines from throwaway keys could crowd out a real runner's
//! leave, and its older `runner` line would come back from a peer.
//!
//! **The cap** (`normalize`, a pure function of the records held, in any
//! order of arrival): per key the winner; then the `runner` winners by work
//! hash, lowest first (then the smaller line), at most `max_runners`; then the
//! `leave` winners the same way in the room left. A leave never pushes out a
//! runner. Pushing honest runners off costs real work per key: 64 keys, each
//! with a lower work hash than theirs (HV-130 Notes, "an arms race").
//!
//! The signature covers "hive-v1 ci-board <params hex>\n" followed by the line
//! up to the space before the signature, so a line can't be replayed on
//! another repository's board. The runner signs with its own key; the keeper
//! signs nothing here.

const std = @import("std");
const records = @import("records");
const ed25519 = @import("ed25519");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Blake3 = std.crypto.hash.Blake3;
pub const Key = records.Key;
pub const Sig = records.Sig;
pub const sig_hex_len = records.sig_hex_len;

pub const header = "hive-ci-board-v1";
pub const contract_type = "ci-board";
pub const empty_state = header ++ "\n";
/// Lines kept (runners first, then leaves).
pub const max_runners = 64;
/// Leading zero bits a line's work hash needs (the meadow's).
pub const open_difficulty = 20;
/// What `verify` asks: `open_difficulty`, but 8 bits in unit tests (they run
/// in Debug, where 20 bits is a second a line; the vectors, mkciboard and the
/// node check 20).
pub const difficulty: u32 = if (@import("builtin").is_test) 8 else open_difficulty;
pub const max_platforms = 8;
pub const max_platform = 32;
/// The longest line, without its '\n': a runner line with every platform at its longest.
pub const max_line = "runner ".len + 64 + 1 + 16 + 1 + max_platforms * (max_platform + 1) - 1 + 1 + 16 + 1 + sig_hex_len;
/// A full state's most bytes.
pub const max_state = empty_state.len + max_runners * (max_line + 1);

pub const Kind = enum { runner, leave };

pub const Body = struct {
    kind: Kind,
    key: Key,
    seq: u64,
    /// runner only: sorted, no repeats.
    platforms: []const []const u8 = &.{},
    nonce: u64 = 0,
};

pub const Record = struct {
    body: Body,
    sig: Sig,
    /// The whole line, without '\n'.
    line: []const u8,
    /// The work hash: the rank for the cap (lowest first).
    rank: [32]u8,

    pub fn unsigned(r: Record) []const u8 {
        return r.line[0 .. r.line.len - 1 - sig_hex_len];
    }
};

// ---- params -----------------------------------------------------------------------------

/// The board's params are the hive's (owner key ‖ name): its owner key.
pub fn checkParams(p: []const u8) error{InvalidParams}!Key {
    return records.checkParams(p);
}

// ---- fields ------------------------------------------------------------------------------

fn isLowerHex(s: []const u8) bool {
    for (s) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

/// `[a-z][a-z0-9_-]{0,31}` (runs.zig's).
pub fn validPlatform(s: []const u8) bool {
    if (s.len == 0 or s.len > max_platform or !(s[0] >= 'a' and s[0] <= 'z')) return false;
    for (s) |c| if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-' or c == '_')) return false;
    return true;
}

/// The fields' rules: seq and nonce in range; a runner's platforms 1 to 8, each valid, sorted, no repeats; a leave has none.
pub fn check(b: Body) error{InvalidRecord}!void {
    if (b.seq == 0 or b.seq > records.max_int or b.nonce > records.max_int) return error.InvalidRecord;
    switch (b.kind) {
        .leave => if (b.platforms.len != 0) return error.InvalidRecord,
        .runner => {
            if (b.platforms.len == 0 or b.platforms.len > max_platforms) return error.InvalidRecord;
            for (b.platforms, 0..) |p, i| {
                if (!validPlatform(p)) return error.InvalidRecord;
                if (i > 0 and std.mem.order(u8, b.platforms[i - 1], p) != .lt) return error.InvalidRecord;
            }
        },
    }
}

// ---- lines, work, signing ----------------------------------------------------------------

pub fn formatBody(gpa: Allocator, b: Body) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    const w = &out.writer;
    (switch (b.kind) {
        .leave => w.print("leave {x} {d} {d}", .{ &b.key, b.seq, b.nonce }),
        .runner => blk: {
            w.print("runner {x} {d} ", .{ &b.key, b.seq }) catch |e| break :blk e;
            for (b.platforms, 0..) |p, i| w.print("{s}{s}", .{ if (i > 0) "," else "", p }) catch |e| break :blk e;
            break :blk w.print(" {d}", .{b.nonce});
        },
    }) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

/// What a line's work and rank are counted on: BLAKE3 of the params ‖ its unsigned part.
pub fn workId(p: []const u8, unsigned_part: []const u8) [32]u8 {
    var h: Blake3 = .init(.{});
    h.update(p);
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

/// `b` with the first nonce (from `b.nonce`) whose work hash on board `p` has `bits` zero bits.
pub fn stamp(gpa: Allocator, p: []const u8, b: Body, bits: u32) !Body {
    var s = b;
    while (true) : (s.nonce += 1) {
        if (s.nonce > records.max_int) return error.NoNonce;
        const text = try formatBody(gpa, s);
        defer gpa.free(text);
        if (work(workId(p, text)) >= bits) return s;
    }
}

pub fn signedMessage(gpa: Allocator, p: []const u8, unsigned_part: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s} {s} {x}\n{s}", .{ records.domain, contract_type, p, unsigned_part });
}

/// A signed line (without '\n') by `key_pair`, whose key the body names. Checks the body first; the work is the caller's (`stamp`).
pub fn sign(gpa: Allocator, key_pair: Ed25519.KeyPair, p: []const u8, b: Body) ![]u8 {
    try check(b);
    if (!std.mem.eql(u8, &b.key, &key_pair.public_key.toBytes())) return error.WrongKey;
    const unsigned_part = try formatBody(gpa, b);
    const sig = try key_pair.sign(try signedMessage(gpa, p, unsigned_part), null);
    return std.fmt.allocPrint(gpa, "{s} {x}", .{ unsigned_part, &sig.toBytes() });
}

pub const VerifyError = error{ NotEnoughWork, BadSignature, OutOfMemory };

/// The line's work on board `p`, and its key's signature.
pub fn verify(gpa: Allocator, p: []const u8, rec: Record) VerifyError!void {
    if (work(rec.rank) < difficulty) return error.NotEnoughWork;
    const msg = try signedMessage(gpa, p, rec.unsigned());
    defer gpa.free(msg);
    ed25519.verifyStrict(rec.sig, rec.body.key, &.{msg}) catch return error.BadSignature;
}

// ---- parsing ---------------------------------------------------------------------------

pub const ParseError = error{ InvalidRecord, OutOfMemory };

/// One line of board `p` (its rank is the work hash on `p`).
pub fn parseLine(gpa: Allocator, p: []const u8, line: []const u8) ParseError!Record {
    if (line.len < sig_hex_len + 2 or line.len > max_line or line[line.len - sig_hex_len - 1] != ' ') return error.InvalidRecord;
    var sig: Sig = undefined;
    const sig_hex = line[line.len - sig_hex_len ..];
    if (!isLowerHex(sig_hex)) return error.InvalidRecord;
    _ = std.fmt.hexToBytes(&sig, sig_hex) catch return error.InvalidRecord;
    const text = line[0 .. line.len - sig_hex_len - 1];
    var it = std.mem.splitScalar(u8, text, ' ');
    const kind = std.meta.stringToEnum(Kind, it.next().?) orelse return error.InvalidRecord;
    var b: Body = .{ .kind = kind, .key = try records.key32(it.next()), .seq = try records.int(it.next()) };
    if (kind == .runner) {
        const list = it.next() orelse return error.InvalidRecord;
        var names: std.ArrayList([]const u8) = .empty;
        var pit = std.mem.splitScalar(u8, list, ',');
        while (pit.next()) |name| {
            if (names.items.len == max_platforms) return error.InvalidRecord;
            try names.append(gpa, name);
        }
        b.platforms = names.items;
    }
    b.nonce = try records.int(it.next());
    if (it.next() != null) return error.InvalidRecord;
    try check(b);
    const again = try formatBody(gpa, b); // canonical: lowercase hex, no leading zeros
    defer gpa.free(again);
    if (!std.mem.eql(u8, again, text)) return error.InvalidRecord;
    return .{ .body = b, .sig = sig, .line = line, .rank = workId(p, text) };
}

/// Lines ending in '\n', at most `max_runners` of them.
pub fn parseLines(gpa: Allocator, p: []const u8, text: []const u8) ParseError![]Record {
    var out: std.ArrayList(Record) = .empty;
    if (text.len == 0) return out.items;
    if (text[text.len - 1] != '\n') return error.InvalidRecord;
    var it = std.mem.splitScalar(u8, text[0 .. text.len - 1], '\n');
    while (it.next()) |line| {
        if (out.items.len == max_runners) return error.InvalidRecord;
        try out.append(gpa, try parseLine(gpa, p, line));
    }
    return out.items;
}

pub fn parseState(gpa: Allocator, p: []const u8, state: []const u8) error{ InvalidState, OutOfMemory }![]Record {
    const s = if (state.len == 0) empty_state else state;
    if (s.len > max_state or !std.mem.startsWith(u8, s, empty_state)) return error.InvalidState;
    return parseLines(gpa, p, s[empty_state.len..]) catch |err| switch (err) {
        error.InvalidRecord => error.InvalidState,
        error.OutOfMemory => error.OutOfMemory,
    };
}

// ---- normalize ---------------------------------------------------------------------------

fn lessLine(a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

/// Of two records of one key, which wins: the higher seq, then `leave`, then the smaller line.
pub fn wins(a: Record, b: Record) bool {
    if (a.body.seq != b.body.seq) return a.body.seq > b.body.seq;
    if (a.body.kind != b.body.kind) return a.body.kind == .leave;
    return lessLine(a.line, b.line);
}

/// For the cap: the lower work hash, then the smaller line.
pub fn ranksBefore(a: Record, b: Record) bool {
    return switch (std.mem.order(u8, &a.rank, &b.rank)) {
        .lt => true,
        .gt => false,
        .eq => lessLine(a.line, b.line),
    };
}

fn lessByKey(_: void, a: Record, b: Record) bool {
    return switch (std.mem.order(u8, &a.body.key, &b.body.key)) {
        .lt => true,
        .gt => false,
        .eq => wins(a, b), // the winner first, so it's the one kept
    };
}

fn lessByRank(_: void, a: Record, b: Record) bool {
    return ranksBefore(a, b);
}

fn lessByLine(_: void, a: Record, b: Record) bool {
    return lessLine(a.line, b.line);
}

/// Per key the winner; the runners ranked first, at most `cap`; leaves in the room left; sorted by line.
pub fn normalizeCapped(gpa: Allocator, all: []const Record, cap: usize) Allocator.Error![]Record {
    const sorted = try gpa.dupe(Record, all);
    defer gpa.free(sorted);
    std.mem.sort(Record, sorted, {}, lessByKey);
    var live: std.ArrayList(Record) = .empty;
    defer live.deinit(gpa);
    var gone: std.ArrayList(Record) = .empty;
    defer gone.deinit(gpa);
    for (sorted, 0..) |r, i| {
        if (i > 0 and std.mem.eql(u8, &sorted[i - 1].body.key, &r.body.key)) continue;
        try (if (r.body.kind == .runner) &live else &gone).append(gpa, r);
    }
    std.mem.sort(Record, live.items, {}, lessByRank);
    std.mem.sort(Record, gone.items, {}, lessByRank);
    var out: std.ArrayList(Record) = .empty;
    try out.appendSlice(gpa, live.items[0..@min(live.items.len, cap)]);
    try out.appendSlice(gpa, gone.items[0..@min(gone.items.len, cap - out.items.len)]);
    std.mem.sort(Record, out.items, {}, lessByLine);
    return out.items;
}

pub fn normalize(gpa: Allocator, all: []const Record) Allocator.Error![]Record {
    return normalizeCapped(gpa, all, max_runners);
}

pub fn serialize(gpa: Allocator, recs: []const Record) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    out.writer.writeAll(empty_state) catch return error.OutOfMemory;
    for (recs) |r| out.writer.print("{s}\n", .{r.line}) catch return error.OutOfMemory;
    return out.written();
}

// ---- tests -------------------------------------------------------------------------------

const testing = std.testing;

/// The vectors web/ciboard.js runs too: lines that parse or don't, work hashes, merges.
const vectors_json = @embedFile("testdata/ci_board_vectors.json");

const Vector = struct {
    name: []const u8,
    /// the board's params, hex
    params: []const u8,
    /// a parse case: the line, whether it's a record, and (if one) its work hash's zero bits
    line: ?[]const u8 = null,
    ok: ?bool = null,
    work: ?u32 = null,
    /// a merge case: lines (in this order), the cap, and the state's lines after
    lines: ?[]const []const u8 = null,
    cap: ?usize = null,
    out: ?[]const []const u8 = null,
};

test "the shared vectors (web/ciboard.js runs them too)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const vectors = try std.json.parseFromSliceLeaky([]const Vector, a, vectors_json, .{});
    try testing.expect(vectors.len >= 20);
    for (vectors) |v| {
        errdefer std.debug.print("vector: {s}\n", .{v.name});
        const p = try a.alloc(u8, v.params.len / 2);
        _ = try std.fmt.hexToBytes(p, v.params);
        if (v.line) |line| {
            const got = parseLine(a, p, line);
            if (got) |r| {
                try testing.expect(v.ok.?);
                if (v.work) |bits| try testing.expectEqual(bits, work(r.rank));
            } else |err| switch (err) {
                error.InvalidRecord => try testing.expect(!v.ok.?),
                else => |e| return e,
            }
            continue;
        }
        var recs: std.ArrayList(Record) = .empty;
        for (v.lines.?) |l| try recs.append(a, try parseLine(a, p, l));
        const kept = try normalizeCapped(a, recs.items, v.cap orelse max_runners);
        try testing.expectEqual(v.out.?.len, kept.len);
        for (v.out.?, kept) |want, got| try testing.expectEqualStrings(want, got.line);
        std.mem.reverse(Record, recs.items);
        const again = try normalizeCapped(a, recs.items, v.cap orelse max_runners);
        for (kept, again) |x, y| try testing.expectEqualStrings(x.line, y.line);
    }
}

test "lines round-trip, carry their work, and verify on their own board only" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const runner = records.testKeyPair(7);
    const k = runner.public_key.toBytes();
    const p = try records.hiveParams(a, records.testKeyPair(1).public_key.toBytes(), "hive");
    const body = try stamp(a, p, .{ .kind = .runner, .key = k, .seq = 3, .platforms = &.{ "linux-arm64", "linux-x86_64" } }, 12);
    const line = try sign(a, runner, p, body);
    const rec = try parseLine(a, p, line);
    try testing.expect(work(rec.rank) >= 12);
    try verify(a, p, rec);
    var weak = rec;
    weak.rank = @splat(0xff); // as if it had no work
    try testing.expectError(error.NotEnoughWork, verify(a, p, weak));
    // another board: another rank, and the signature doesn't hold
    const other = try records.hiveParams(a, records.testKeyPair(1).public_key.toBytes(), "other");
    var moved = try parseLine(a, other, line);
    moved.rank = @splat(0); // as if it had the work there
    try testing.expectError(error.BadSignature, verify(a, other, moved));
    var here = rec;
    here.rank = @splat(0);
    try verify(a, p, here);
    // the body's key must be the signer's; bodies that break the rules aren't signed
    try testing.expectError(error.WrongKey, sign(a, records.testKeyPair(8), p, body));
    try testing.expectError(error.InvalidRecord, sign(a, runner, p, .{ .kind = .runner, .key = k, .seq = 1, .platforms = &.{ "linux-x86_64", "linux-arm64" } }));
    try testing.expectError(error.InvalidRecord, sign(a, runner, p, .{ .kind = .runner, .key = k, .seq = 1 }));
    try testing.expectError(error.InvalidRecord, sign(a, runner, p, .{ .kind = .leave, .key = k, .seq = 0 }));
}

test "the longest line fits max_line" {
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
    const body = try formatBody(a, .{ .kind = .runner, .key = @splat(0xff), .seq = records.max_int, .platforms = &names, .nonce = records.max_int });
    try testing.expectEqual(max_line, body.len + 1 + sig_hex_len);
}
