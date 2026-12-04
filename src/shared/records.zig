//! Signed records of a hive, shared by the hive contract and the keeper
//! delegate (which builds and signs them).
//!
//! A record is one text line: fields separated by single spaces, the last one
//! the signature (128 lowercase hex). Every field has exactly one encoding:
//! a parsed record is formatted again and must give the same bytes, so equal
//! records are equal lines.
//!
//!     meta <version> <keepers> <retired> <about> <sig>
//!     ref  <name> <signer> <seq> <target> <sig>
//!     comb <signer> <n> <comb id> <covers> <sig>
//!     snap <signer> <target> <comb id> <sig>
//!     refs <signer> <gen> <entries> <sig>
//!
//! keepers  "-" or sorted, comma-separated public keys (64 hex)
//! retired  "-" or sorted, comma-separated "<key>:<cap>"
//! about    "-" or base64 (standard alphabet) of UTF-8 JSON, not interpreted here
//! name     a git ref: refs/heads/... or refs/tags/...
//! target   commit id: 40 hex (SHA-1) or 64 hex (SHA-256); all zeros deletes the ref
//! covers   "-" or sorted, comma-separated "<key>:<n>"
//! numbers  (version, seq, n, a cap) decimal, no leading zeros, at most 2^53 − 1
//!          (`max_int`: the page reads them with JavaScript's Number())
//! snap     a quick-browse snapshot of the commit `target` (a branch tip): a
//!          comb holding the commit, its trees and its small files (HV-09)
//! refs     a batch of refs (HV-185): one signer's moves of many refs at once,
//!          under one signature. `gen` is the signer's batch number (1 or more;
//!          a single `ref` line counts as gen 0), `entries` comma-separated
//!          "<name>:<seq>:<target>", strictly sorted by name (bytewise), at
//!          most `max_batch_entries`, at least one. A ref name never holds ':'
//!          or ',' (`validRefName`), so the fields split one way only.
//!
//! The signature covers "hive-v1 hive <hive params as hex>\n" followed by
//! the line up to (not including) the space before the signature: what the
//! keeper signs for contract type "hive" (keeper.zig). The hive's params are
//! in it, so a record can't be replayed in another hive (or another kind of
//! contract), and the first field names the kind, so it can't be replayed as
//! another kind.
//!
//! A `refs` batch is signed over "hive-v2 hive <hive params as hex>\n" and
//! its line instead (`batch_domain`). Keepers before HV-185 sign any line for
//! contract type "hive" that isn't a `ref` move or a compaction without a
//! question, and always under "hive-v1": under its own domain, a batch can
//! only come from a keeper that checks a batch's branch moves (HV-13) as it
//! checks a `ref`'s.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519; // signing (the keeper)
const ed25519 = @import("ed25519"); // verifying: std's rules, fast on wasm32 (HV-06)

pub const header = "hive-repo-v1";
pub const domain = "hive-v1";
/// What a `refs` batch is signed under (see the file comment).
pub const batch_domain = "hive-v2";
/// The keeper's contract type for hive records (keeper.zig, "Signing").
pub const contract_type = "hive";

pub const Key = [32]u8;
pub const Sig = [Ed25519.Signature.encoded_length]u8;
pub const sig_hex_len = 2 * @sizeOf(Sig);

pub const max_name = 64; // hive name
pub const max_keepers = 32;
pub const max_retired = 64;
pub const max_covers = 32;
pub const max_about = 4096;
pub const max_ref_name = 200;
/// The most entries one `refs` batch holds: a whole hive's (hive.zig
/// `max_ref_entries`), so one batch can hold every ref (a compaction).
pub const max_batch_entries = 8192;
/// The largest number any record carries (every contract's: hive, buzz,
/// meadow, honey, profile): 2^53 − 1, the largest integer JavaScript's
/// Number holds exactly. The page reads numbers with Number(), so a larger
/// one would read as another number there (HV-42, HV-43).
pub const max_int: u64 = (1 << 53) - 1;

pub const Retired = struct { key: Key, cap: u64 };
pub const Cover = struct { key: Key, n: u64 };

/// Hive settings. Signed by the owner only; the highest version wins.
pub const Meta = struct {
    version: u64,
    /// Keys that may move refs and add combs, besides the owner. Sorted.
    keepers: []const Key = &.{},
    /// Former keepers: their combs with n <= cap stay, nothing else. Sorted.
    retired: []const Retired = &.{},
    /// Base64 of a JSON object (description, default branch, ...); "" for none.
    about: []const u8 = "",
};

/// One slot per (name, signer); the highest seq wins.
pub const Ref = struct {
    name: []const u8,
    signer: Key,
    seq: u64,
    /// Lowercase hex, 40 or 64 characters.
    target: []const u8,

    pub fn deleted(r: Ref) bool {
        return std.mem.allEqual(u8, r.target, '0');
    }
};

/// A git bundle stored in a comb contract, added to the hive by `signer` as
/// that signer's `n`th. `covers` makes it a compacted comb: it holds
/// everything in the combs it covers (see hive.zig).
pub const Comb = struct {
    signer: Key,
    n: u64,
    id: [32]u8,
    covers: []const Cover = &.{},

    pub fn coverOf(c: Comb, key: Key) u64 {
        for (c.covers) |e| if (std.mem.eql(u8, &e.key, &key)) return e.n;
        return 0;
    }
};

/// A quick-browse snapshot (HV-09): a comb (content-addressed, like a push)
/// whose bundle holds the commit `target`, its trees and its small files, so
/// the page shows a branch without fetching its pushes. Not a push: nothing
/// lists it as one, and git never fetches it. The hive keeps it only while
/// `target` is a branch tip (hive.zig).
pub const Snap = struct {
    signer: Key,
    /// Lowercase hex, 40 or 64 characters.
    target: []const u8,
    id: [32]u8,
};

/// One ref in a `refs` batch: as a `Ref`, with the batch's signer.
pub const Entry = struct {
    name: []const u8,
    seq: u64,
    /// Lowercase hex, 40 or 64 characters; all zeros deletes the ref.
    target: []const u8,
};

/// A batch of refs (HV-185): one signer, one signature, many (name, seq,
/// target) entries sorted by name. Each entry is a move of the (name, signer)
/// slot, as a `Ref` is; hive.zig keeps a batch while one of its entries wins
/// its slot. `gen` breaks a tie of equal seqs in a slot: the higher gen wins,
/// so a compaction (a batch of every slot's winner, seqs kept) replaces the
/// batches before it.
pub const Refs = struct {
    signer: Key,
    gen: u64,
    entries: []const Entry,
};

pub const Body = union(enum) { meta: Meta, ref: Ref, comb: Comb, snap: Snap, refs: Refs };

pub const Record = struct {
    body: Body,
    sig: Sig,
    /// The whole line, without '\n'.
    line: []const u8,

    /// The signed part of the line.
    pub fn unsigned(r: Record) []const u8 {
        return r.line[0 .. r.line.len - 1 - sig_hex_len];
    }

    /// Who must have signed it; the owner for meta.
    pub fn signer(r: Record, owner: Key) Key {
        return switch (r.body) {
            .meta => owner,
            .ref => |x| x.signer,
            .comb => |x| x.signer,
            .snap => |x| x.signer,
            .refs => |x| x.signer,
        };
    }
};

// ---- hive parameters -------------------------------------------------------

/// Hive params: owner public key (32 bytes) ‖ hive name (see `validName`).
pub fn checkParams(params: []const u8) error{InvalidParams}!Key {
    if (params.len < 33 or !validName(params[32..])) return error.InvalidParams;
    return params[0..32].*;
}

/// A hive name: [a-z0-9][a-z0-9._-]{0,63}. It starts with a letter or digit,
/// so it never reads as an option ("-x") or a hidden or parent directory
/// (".x", "..") where the page puts it into a command or a path (HV-55).
pub fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > max_name) return false;
    switch (name[0]) {
        'a'...'z', '0'...'9' => {},
        else => return false,
    }
    for (name) |ch| switch (ch) {
        'a'...'z', '0'...'9', '.', '_', '-' => {},
        else => return false,
    };
    return true;
}

pub fn hiveParams(gpa: Allocator, owner: Key, name: []const u8) ![]u8 {
    const p = try std.mem.concat(gpa, u8, &.{ &owner, name });
    _ = try checkParams(p);
    return p;
}

// ---- formatting --------------------------------------------------------------

/// The unsigned part of a record's line.
pub fn formatBody(gpa: Allocator, body: Body) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    writeBody(&out.writer, body) catch return error.OutOfMemory; // the only way an allocating writer fails
    return out.toOwnedSlice();
}

fn writeBody(w: *std.Io.Writer, body: Body) std.Io.Writer.Error!void {
    switch (body) {
        .meta => |m| {
            try w.print("meta {d} ", .{m.version});
            if (m.keepers.len == 0) try w.writeByte('-');
            for (m.keepers, 0..) |k, i| try w.print("{s}{x}", .{ if (i > 0) "," else "", &k });
            try w.writeByte(' ');
            if (m.retired.len == 0) try w.writeByte('-');
            for (m.retired, 0..) |r, i| try w.print("{s}{x}:{d}", .{ if (i > 0) "," else "", &r.key, r.cap });
            try w.print(" {s}", .{if (m.about.len == 0) "-" else m.about});
        },
        .ref => |r| try w.print("ref {s} {x} {d} {s}", .{ r.name, &r.signer, r.seq, r.target }),
        .comb => |c| {
            try w.print("comb {x} {d} {x} ", .{ &c.signer, c.n, &c.id });
            if (c.covers.len == 0) try w.writeByte('-');
            for (c.covers, 0..) |e, i| try w.print("{s}{x}:{d}", .{ if (i > 0) "," else "", &e.key, e.n });
        },
        .snap => |x| try w.print("snap {x} {s} {x}", .{ &x.signer, x.target, &x.id }),
        .refs => |x| {
            try w.print("refs {x} {d} ", .{ &x.signer, x.gen });
            for (x.entries, 0..) |e, i| try w.print("{s}{s}:{d}:{s}", .{ if (i > 0) "," else "", e.name, e.seq, e.target });
        },
    }
}

/// The domain a record's signature is under: `batch_domain` for a `refs`
/// batch, `domain` for every other kind.
pub fn domainOf(unsigned_part: []const u8) []const u8 {
    return if (std.mem.startsWith(u8, unsigned_part, "refs ")) batch_domain else domain;
}

/// The bytes a record's signature covers.
pub fn signedMessage(gpa: Allocator, params: []const u8, unsigned_part: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s} {s} {x}\n{s}", .{ domainOf(unsigned_part), contract_type, params, unsigned_part });
}

/// Checks `body` (as `parseLine` would) and returns its signed line.
pub fn sign(gpa: Allocator, key_pair: Ed25519.KeyPair, params: []const u8, body: Body) ![]u8 {
    try checkBody(body);
    const unsigned_part = try formatBody(gpa, body);
    const sig = try key_pair.sign(try signedMessage(gpa, params, unsigned_part), null);
    return std.fmt.allocPrint(gpa, "{s} {x}", .{ unsigned_part, &sig.toBytes() });
}

pub fn verify(gpa: Allocator, params: []const u8, rec: Record, owner: Key) !bool {
    const msg = try signedMessage(gpa, params, rec.unsigned());
    ed25519.verifyStrict(rec.sig, rec.signer(owner), &.{msg}) catch return false;
    return true;
}

// ---- parsing -------------------------------------------------------------------

pub const ParseError = error{ InvalidRecord, OutOfMemory };

/// Parses one line (without '\n'). The signature is not checked.
pub fn parseLine(gpa: Allocator, line: []const u8) ParseError!Record {
    if (line.len < sig_hex_len + 2 or line[line.len - sig_hex_len - 1] != ' ') return error.InvalidRecord;
    var sig: Sig = undefined;
    const sig_hex = line[line.len - sig_hex_len ..];
    _ = std.fmt.hexToBytes(&sig, sig_hex) catch return error.InvalidRecord;
    if (!std.mem.eql(u8, sig_hex, &std.fmt.bytesToHex(sig, .lower))) return error.InvalidRecord;
    return .{ .body = try parseBody(gpa, line[0 .. line.len - sig_hex_len - 1]), .sig = sig, .line = line };
}

/// Parses the unsigned part of a line and checks it (`checkBody`). Only the
/// canonical encoding is accepted: uppercase hex, "+5", "0005", "1_0" etc.
/// don't round-trip.
pub fn parseBody(gpa: Allocator, text: []const u8) ParseError!Body {
    var it = std.mem.splitScalar(u8, text, ' ');
    const kind = it.next().?;
    const body: Body = if (std.mem.eql(u8, kind, "meta")) .{ .meta = .{
        .version = try int(it.next()),
        .keepers = try keyList(gpa, it.next()),
        .retired = try retiredList(gpa, it.next()),
        .about = blk: {
            const s = it.next() orelse return error.InvalidRecord;
            break :blk if (std.mem.eql(u8, s, "-")) "" else s;
        },
    } } else if (std.mem.eql(u8, kind, "ref")) .{ .ref = .{
        .name = it.next() orelse return error.InvalidRecord,
        .signer = try key32(it.next()),
        .seq = try int(it.next()),
        .target = it.next() orelse return error.InvalidRecord,
    } } else if (std.mem.eql(u8, kind, "comb")) .{ .comb = .{
        .signer = try key32(it.next()),
        .n = try int(it.next()),
        .id = try key32(it.next()),
        .covers = try coverList(gpa, it.next()),
    } } else if (std.mem.eql(u8, kind, "snap")) .{ .snap = .{
        .signer = try key32(it.next()),
        .target = it.next() orelse return error.InvalidRecord,
        .id = try key32(it.next()),
    } } else if (std.mem.eql(u8, kind, "refs")) .{ .refs = .{
        .signer = try key32(it.next()),
        .gen = try int(it.next()),
        .entries = try entryList(gpa, it.next()),
    } } else return error.InvalidRecord;
    if (it.next() != null) return error.InvalidRecord;

    checkBody(body) catch return error.InvalidRecord;
    if (!std.mem.eql(u8, try formatBody(gpa, body), text)) return error.InvalidRecord;
    return body;
}

/// Rules on field values that formatting doesn't enforce.
pub fn checkBody(body: Body) error{InvalidRecord}!void {
    switch (body) {
        .meta => |m| {
            if (m.version == 0 or m.version > max_int) return error.InvalidRecord;
            for (m.retired) |r| if (r.cap > max_int) return error.InvalidRecord;
            if (m.keepers.len > max_keepers or m.retired.len > max_retired) return error.InvalidRecord;
            if (!strictlySorted(Key, m.keepers, keyOfKey)) return error.InvalidRecord;
            if (!strictlySorted(Retired, m.retired, keyOfRetired)) return error.InvalidRecord;
            for (m.retired) |r| for (m.keepers) |k| if (std.mem.eql(u8, &r.key, &k)) return error.InvalidRecord;
            if (m.about.len > max_about) return error.InvalidRecord;
            if (m.about.len > 0) {
                if (m.about.len % 4 != 0) return error.InvalidRecord;
                for (m.about) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '+' or ch == '/' or ch == '=')) return error.InvalidRecord;
                var buf: [max_about]u8 = undefined;
                const n = std.base64.standard.Decoder.calcSizeForSlice(m.about) catch return error.InvalidRecord;
                std.base64.standard.Decoder.decode(buf[0..n], m.about) catch return error.InvalidRecord;
            }
        },
        .ref => |r| {
            if (r.seq == 0 or r.seq > max_int or !validRefName(r.name)) return error.InvalidRecord;
            if (!validTarget(r.target)) return error.InvalidRecord;
        },
        .comb => |c| {
            if (c.n == 0 or c.n > max_int or c.covers.len > max_covers) return error.InvalidRecord;
            for (c.covers) |e| if (e.n == 0 or e.n > max_int) return error.InvalidRecord;
            if (!strictlySorted(Cover, c.covers, keyOfCover)) return error.InvalidRecord;
            // A comb never covers itself, so covering is a strict order (hive.zig).
            if (c.coverOf(c.signer) >= c.n) return error.InvalidRecord;
        },
        .snap => |x| {
            if (!validTarget(x.target)) return error.InvalidRecord;
            if (std.mem.allEqual(u8, x.target, '0')) return error.InvalidRecord;
        },
        .refs => |x| {
            if (x.gen == 0 or x.gen > max_int) return error.InvalidRecord; // gen 0 is a single `ref` line's
            if (x.entries.len == 0 or x.entries.len > max_batch_entries) return error.InvalidRecord;
            for (x.entries, 0..) |e, i| {
                if (e.seq == 0 or e.seq > max_int or !validRefName(e.name) or !validTarget(e.target)) return error.InvalidRecord;
                if (i > 0 and std.mem.order(u8, x.entries[i - 1].name, e.name) != .lt) return error.InvalidRecord;
            }
        },
    }
}

/// A commit id: 40 or 64 lowercase hex.
fn validTarget(t: []const u8) bool {
    if (t.len != 40 and t.len != 64) return false;
    for (t) |ch| if (!std.ascii.isDigit(ch) and !(ch >= 'a' and ch <= 'f')) return false;
    return true;
}

/// refs/heads/<x> or refs/tags/<x>, in git's safe subset: [A-Za-z0-9._/-],
/// no empty, dot-led or dash-led component (a "-x" reads as an option in the
/// git commands the page shows; HV-54), no "..", no trailing ".lock".
pub fn validRefName(name: []const u8) bool {
    if (name.len > max_ref_name) return false;
    const rest = if (std.mem.startsWith(u8, name, "refs/heads/"))
        name["refs/heads/".len..]
    else if (std.mem.startsWith(u8, name, "refs/tags/"))
        name["refs/tags/".len..]
    else
        return false;
    if (rest.len == 0 or std.mem.indexOf(u8, rest, "..") != null or std.mem.endsWith(u8, rest, ".lock")) return false;
    var parts = std.mem.splitScalar(u8, rest, '/');
    while (parts.next()) |p| {
        if (p.len == 0 or p[0] == '.' or p[0] == '-' or p[p.len - 1] == '.') return false;
        for (p) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '_' or ch == '-')) return false;
    }
    return true;
}

/// Sorted by key, no duplicates.
fn strictlySorted(comptime T: type, items: []const T, comptime keyOf: fn (T) Key) bool {
    var i: usize = 1;
    while (i < items.len) : (i += 1) if (!lessKey(keyOf(items[i - 1]), keyOf(items[i]))) return false;
    return true;
}

fn keyOfKey(k: Key) Key {
    return k;
}

fn keyOfRetired(r: Retired) Key {
    return r.key;
}

fn keyOfCover(c: Cover) Key {
    return c.key;
}

pub fn lessKey(a: Key, b: Key) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}

/// A number field: decimal, at most `max_int` (HV-42). Leading zeros are the
/// caller's to refuse (records are formatted again and compared).
pub fn int(s: ?[]const u8) error{InvalidRecord}!u64 {
    const str = s orelse return error.InvalidRecord;
    if (str.len == 0 or str.len > 16) return error.InvalidRecord; // max_int has 16 digits
    for (str) |ch| if (!std.ascii.isDigit(ch)) return error.InvalidRecord;
    const n = std.fmt.parseInt(u64, str, 10) catch return error.InvalidRecord;
    return if (n > max_int) error.InvalidRecord else n;
}

pub fn key32(s: ?[]const u8) error{InvalidRecord}!Key {
    const str = s orelse return error.InvalidRecord;
    if (str.len != 64) return error.InvalidRecord;
    var k: Key = undefined;
    _ = std.fmt.hexToBytes(&k, str) catch return error.InvalidRecord;
    return k;
}

fn keyList(gpa: Allocator, s: ?[]const u8) ParseError![]const Key {
    const str = s orelse return error.InvalidRecord;
    if (std.mem.eql(u8, str, "-")) return &.{};
    var out: std.ArrayList(Key) = .empty;
    var it = std.mem.splitScalar(u8, str, ',');
    while (it.next()) |k| {
        if (out.items.len == max_keepers) return error.InvalidRecord;
        try out.append(gpa, try key32(k));
    }
    return out.items;
}

/// "<key>:<n>" lists (retired and covers have the same shape).
fn pairList(gpa: Allocator, s: ?[]const u8, max: usize) ParseError![]const Cover {
    const str = s orelse return error.InvalidRecord;
    if (std.mem.eql(u8, str, "-")) return &.{};
    var out: std.ArrayList(Cover) = .empty;
    var it = std.mem.splitScalar(u8, str, ',');
    while (it.next()) |item| {
        if (out.items.len == max or item.len < 66 or item[64] != ':') return error.InvalidRecord;
        try out.append(gpa, .{ .key = try key32(item[0..64]), .n = try int(item[65..]) });
    }
    return out.items;
}

fn retiredList(gpa: Allocator, s: ?[]const u8) ParseError![]const Retired {
    const pairs = try pairList(gpa, s, max_retired);
    const out = try gpa.alloc(Retired, pairs.len);
    for (pairs, out) |p, *r| r.* = .{ .key = p.key, .cap = p.n };
    return out;
}

/// A batch's "<name>:<seq>:<target>,..." (checked by `checkBody`).
fn entryList(gpa: Allocator, s: ?[]const u8) ParseError![]const Entry {
    const str = s orelse return error.InvalidRecord;
    var out: std.ArrayList(Entry) = .empty;
    var it = std.mem.splitScalar(u8, str, ',');
    while (it.next()) |item| {
        if (out.items.len == max_batch_entries) return error.InvalidRecord;
        var f = std.mem.splitScalar(u8, item, ':');
        const name = f.next().?;
        const seq = try int(f.next());
        const target = f.next() orelse return error.InvalidRecord;
        if (f.next() != null) return error.InvalidRecord;
        try out.append(gpa, .{ .name = name, .seq = seq, .target = target });
    }
    return out.items;
}

fn coverList(gpa: Allocator, s: ?[]const u8) ParseError![]const Cover {
    return pairList(gpa, s, max_covers);
}

// ---- tests ---------------------------------------------------------------------

/// `s` repeated `n` times, known at compile time (Zig 0.17 has no `**`).
pub inline fn repeat(comptime s: []const u8, comptime n: usize) *const [s.len * n]u8 {
    return &Repeated(s, n).value;
}

fn Repeated(comptime s: []const u8, comptime n: usize) type {
    return struct {
        const value: [s.len * n]u8 = blk: {
            var out: [s.len * n]u8 = undefined;
            for (0..n) |i| @memcpy(out[i * s.len ..][0..s.len], s);
            break :blk out;
        };
    };
}

const testing = std.testing;

pub fn testKeyPair(seed_byte: u8) Ed25519.KeyPair {
    return Ed25519.KeyPair.generateDeterministic(@splat(seed_byte)) catch unreachable;
}

test "records round-trip and verify" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = testKeyPair(1);
    const keeper = testKeyPair(2);
    const opk = owner.public_key.toBytes();
    const kpk = keeper.public_key.toBytes();
    const params = try hiveParams(a, opk, "hive");

    const cases = [_]struct { kp: Ed25519.KeyPair, body: Body }{
        .{ .kp = owner, .body = .{ .meta = .{ .version = 3, .keepers = &.{kpk}, .about = "eyJkIjoxfQ==" } } },
        .{ .kp = owner, .body = .{ .meta = .{ .version = 1 } } },
        .{ .kp = owner, .body = .{ .ref = .{ .name = "refs/heads/main", .signer = opk, .seq = 7, .target = "21ca17e5e6574a5ab26c2577aed2f0b2636f61bd" } } },
        .{ .kp = keeper, .body = .{ .comb = .{ .signer = kpk, .n = 9, .id = @splat(0xab), .covers = &.{.{ .key = kpk, .n = 8 }} } } },
        .{ .kp = keeper, .body = .{ .snap = .{ .signer = kpk, .target = "21ca17e5e6574a5ab26c2577aed2f0b2636f61bd", .id = @splat(0xcd) } } },
    };
    for (cases) |case| {
        const line = try sign(a, case.kp, params, case.body);
        const rec = try parseLine(a, line);
        try testing.expectEqualStrings(line, rec.line);
        try testing.expect(try verify(a, params, rec, opk));
    }
    // meta must come from the owner, a ref from its signer
    const forged_meta = try parseLine(a, try sign(a, keeper, params, .{ .meta = .{ .version = 9 } }));
    try testing.expect(!try verify(a, params, forged_meta, opk));
    const forged_ref = try parseLine(a, try sign(a, keeper, params, .{ .ref = .{ .name = "refs/heads/main", .signer = opk, .seq = 8, .target = repeat("00", 20) } }));
    try testing.expect(!try verify(a, params, forged_ref, opk));
}

test "a record signed for one hive doesn't verify in another" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = testKeyPair(1);
    const pk = owner.public_key.toBytes();
    const line = try sign(a, owner, try hiveParams(a, pk, "one"), .{ .meta = .{ .version = 1 } });
    const rec = try parseLine(a, line);
    try testing.expect(try verify(a, try hiveParams(a, pk, "one"), rec, pk));
    try testing.expect(!try verify(a, try hiveParams(a, pk, "two"), rec, pk));
}

test "only canonical encodings parse" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sig = repeat("0", sig_hex_len);
    const k = repeat("11", 32);
    const good = "ref refs/heads/main " ++ k ++ " 5 " ++ repeat("ab", 20) ++ " " ++ sig;
    _ = try parseLine(a, good);
    const bad = [_][]const u8{
        "ref refs/heads/main " ++ k ++ " 05 " ++ repeat("ab", 20) ++ " " ++ sig, // leading zero
        "ref refs/heads/main " ++ k ++ " +5 " ++ repeat("ab", 20) ++ " " ++ sig,
        "ref refs/heads/main " ++ k ++ " 0 " ++ repeat("ab", 20) ++ " " ++ sig, // seq 0
        "ref refs/heads/main " ++ k ++ " 5 " ++ repeat("AB", 20) ++ " " ++ sig, // uppercase
        "ref refs/heads/main " ++ k ++ " 5 " ++ repeat("ab", 21) ++ " " ++ sig, // 42 hex
        "ref refs/heads/main  " ++ k ++ " 5 " ++ repeat("ab", 20) ++ " " ++ sig, // double space
        "ref main " ++ k ++ " 5 " ++ repeat("ab", 20) ++ " " ++ sig, // not under refs/
        "snap " ++ k ++ " " ++ repeat("0", 40) ++ " " ++ k ++ " " ++ sig, // a snapshot of no commit
        "snap " ++ k ++ " " ++ repeat("AB", 20) ++ " " ++ k ++ " " ++ sig, // uppercase
        "snap " ++ k ++ " " ++ repeat("ab", 20) ++ " " ++ k ++ " x " ++ sig, // an extra field
        "ref refs/heads/../x " ++ k ++ " 5 " ++ repeat("ab", 20) ++ " " ++ sig,
        "ref refs/heads/-f " ++ k ++ " 5 " ++ repeat("ab", 20) ++ " " ++ sig, // reads as an option (HV-54)
        "ref refs/heads/a/-b " ++ k ++ " 5 " ++ repeat("ab", 20) ++ " " ++ sig,
        "ref refs/tags/-x " ++ k ++ " 5 " ++ repeat("ab", 20) ++ " " ++ sig,
        "meta 1 " ++ repeat("22", 32) ++ "," ++ k ++ " - - " ++ sig, // keepers unsorted
        "meta 1 " ++ k ++ " " ++ k ++ ":3 - " ++ sig, // keeper also retired
        "meta 1 - - not!base64 " ++ sig,
        "comb " ++ k ++ " 3 " ++ k ++ " " ++ k ++ ":3 " ++ sig, // covers itself
        "comb " ++ k ++ " 3 " ++ k ++ " - " ++ sig ++ " extra",
        "honey " ++ k ++ " " ++ sig,
    };
    for (bad) |line| try testing.expectError(error.InvalidRecord, parseLine(a, line));
}

test "refs batches (HV-185): round-trip, the batch domain, strict entries" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = testKeyPair(1);
    const opk = owner.public_key.toBytes();
    const params = try hiveParams(a, opk, "hive");
    const body: Body = .{ .refs = .{ .signer = opk, .gen = 3, .entries = &.{
        .{ .name = "refs/heads/main", .seq = 7, .target = repeat("ab", 20) },
        .{ .name = "refs/tags/v0.1.10", .seq = 1, .target = repeat("0", 40) },
        .{ .name = "refs/tags/v0.1.9", .seq = 2, .target = repeat("cd", 32) },
    } } };
    const line = try sign(a, owner, params, body);
    try testing.expect(std.mem.startsWith(u8, line, "refs "));
    const rec = try parseLine(a, line);
    try testing.expectEqualStrings(line, rec.line);
    try testing.expectEqual(@as(usize, 3), rec.body.refs.entries.len);
    try testing.expect(try verify(a, params, rec, opk));
    // signed under hive-v2, not hive-v1: a keeper that only knows hive-v1 can't make one
    const v1 = try std.fmt.allocPrint(a, "{s} {s} {x}\n{s}", .{ domain, contract_type, params, rec.unsigned() });
    const v1_sig = try owner.sign(v1, null);
    const v1_line = try std.fmt.allocPrint(a, "{s} {x}", .{ rec.unsigned(), &v1_sig.toBytes() });
    try testing.expect(!try verify(a, params, try parseLine(a, v1_line), opk));
    // and a single ref stays under hive-v1
    try testing.expectEqualStrings(domain, domainOf("ref refs/heads/main"));
    try testing.expectEqualStrings(batch_domain, domainOf("refs 00"));

    const sig = repeat("0", sig_hex_len);
    const k = repeat("11", 32);
    const t = repeat("ab", 20);
    _ = try parseLine(a, "refs " ++ k ++ " 1 refs/heads/a:1:" ++ t ++ ",refs/heads/b:2:" ++ t ++ " " ++ sig);
    const bad = [_][]const u8{
        "refs " ++ k ++ " 0 refs/heads/a:1:" ++ t ++ " " ++ sig, // gen 0 is a ref line's
        "refs " ++ k ++ " 01 refs/heads/a:1:" ++ t ++ " " ++ sig, // leading zero
        "refs " ++ k ++ " 1 refs/heads/a:0:" ++ t ++ " " ++ sig, // seq 0
        "refs " ++ k ++ " 1 refs/heads/a:01:" ++ t ++ " " ++ sig,
        "refs " ++ k ++ " 1 refs/heads/b:1:" ++ t ++ ",refs/heads/a:1:" ++ t ++ " " ++ sig, // unsorted
        "refs " ++ k ++ " 1 refs/heads/a:1:" ++ t ++ ",refs/heads/a:2:" ++ t ++ " " ++ sig, // a name twice
        "refs " ++ k ++ " 1 refs/heads/a:1:" ++ repeat("AB", 20) ++ " " ++ sig, // uppercase
        "refs " ++ k ++ " 1 refs/heads/a:1:" ++ repeat("ab", 21) ++ " " ++ sig, // 42 hex
        "refs " ++ k ++ " 1 refs/heads/a:1 " ++ sig, // no target
        "refs " ++ k ++ " 1 refs/heads/a:1:" ++ t ++ ":x " ++ sig,
        "refs " ++ k ++ " 1 refs/heads/a:1:" ++ t ++ ", " ++ sig, // an empty entry
        "refs " ++ k ++ " 1 ,refs/heads/a:1:" ++ t ++ " " ++ sig,
        "refs " ++ k ++ " 1 " ++ sig, // no entries
        "refs " ++ k ++ " 1  " ++ sig,
        "refs " ++ k ++ " 1 main:1:" ++ t ++ " " ++ sig, // not under refs/
        "refs " ++ k ++ " 1 refs/heads/-f:1:" ++ t ++ " " ++ sig, // reads as an option
        "refs " ++ k ++ " 1 refs/heads/a:1:" ++ t ++ " x " ++ sig, // an extra field
        "refs " ++ k ++ " refs/heads/a:1:" ++ t ++ " " ++ sig, // no gen
    };
    for (bad) |l| try testing.expectError(error.InvalidRecord, parseLine(a, l));

    // at most max_batch_entries
    var many: std.ArrayList(Entry) = .empty;
    for (0..max_batch_entries + 1) |i| try many.append(a, .{ .name = try std.fmt.allocPrint(a, "refs/tags/t{d:0>5}", .{i}), .seq = 1, .target = t });
    try testing.expectError(error.InvalidRecord, sign(a, owner, params, .{ .refs = .{ .signer = opk, .gen = 1, .entries = many.items } }));
    _ = try parseLine(a, try sign(a, owner, params, .{ .refs = .{ .signer = opk, .gen = 1, .entries = many.items[0..max_batch_entries] } }));
}

test "ref names" {
    for ([_][]const u8{ "refs/heads/main", "refs/tags/v1.0.2", "refs/heads/feature/hex-grid", "refs/heads/a_b-c", "refs/heads/a-b", "refs/heads/x/y-" }) |n|
        try testing.expect(validRefName(n));
    for ([_][]const u8{ "main", "refs/heads/", "refs/heads/.hidden", "refs/heads/x.lock", "refs/heads/a//b", "refs/heads/a b", "refs/remotes/x", "refs/heads/x.", "refs/heads/-f", "refs/tags/-x", "refs/heads/a/-b", "refs/heads/--upload-pack=x" }) |n|
        try testing.expect(!validRefName(n));
}

test "params" {
    const owner: Key = @splat(1);
    try testing.expectEqual(owner, try checkParams(&owner ++ "hive"));
    try testing.expectError(error.InvalidParams, checkParams(&owner));
    try testing.expectError(error.InvalidParams, checkParams(&owner ++ "Bee"));
    try testing.expectError(error.InvalidParams, checkParams(&owner ++ ".."));
    try testing.expectError(error.InvalidParams, checkParams(&owner ++ repeat("a", 65)));
    try testing.expectEqual(owner, try checkParams(&owner ++ repeat("a", 64)));
}

test "hive names start with a letter or digit (HV-55)" {
    for ([_][]const u8{ "hive", "a", "0x", "x-", "a.b", "x.y_z-1", "9", "a..b" }) |n| try testing.expect(validName(n));
    for ([_][]const u8{ "", "-x", "--bare", "-", ".x", ".", "..", "_x", "Bee", "a b", "a/b" }) |n| try testing.expect(!validName(n));
    const owner: Key = @splat(1);
    for ([_][]const u8{ "-x", "--bare", ".x", "_x" }) |n| {
        const p = try std.mem.concat(testing.allocator, u8, &.{ &owner, n });
        defer testing.allocator.free(p);
        try testing.expectError(error.InvalidParams, checkParams(p));
    }
}
