//! Seals and approvals (HV-191 step 3a; the format settled before the freeze in HV-199): the
//! records of the `seal` contract (src/contracts/seal.zig), one per repository and keeper.
//! web/seals.js (`HiveSeals`) is the page's twin; both run the vectors in
//! testdata/seal_vectors.json (tests/seal_test.js). The evidence a seal names and checking a seal
//! are src/shared/sealcheck.zig's, kept apart so the contract's code (and its address) doesn't
//! move when the checking does.
//!
//! **One contract per repository and keeper.** Parameters: the hive's params (owner key ‖ name,
//! records.zig) ‖ a keeper's key (32 bytes). Only that key signs its lines, so no stranger can
//! write or crowd a keeper's seals; whose contracts count is the reader's question (the owner's and
//! the hive meta's keepers', HV-191's design, section 5), as for `ci`.
//!
//! State: "hive-seal-v1\n" followed by at most `max_lines` lines, each ending in '\n', sorted
//! bytewise. **Every line has one shape**, so the contract keeps kinds it doesn't know yet:
//!
//!     <kind> <ref> <seq> <field>… <sig>
//!
//! kind      `[a-z][a-z0-9-]*`, at most `max_kind` characters
//! ref       the branch, a full ref name (records.validRefName): refs/heads/main
//! seq       1 to 2^53 − 1, decimal without leading zeros: the signer's clock when it signed,
//!           Unix milliseconds. A signer never goes back: when its clock reads at or below its
//!           last line's seq, it takes that seq + 1. Readers ignore a line more than a day ahead
//!           of their own clock (accepted.zig `max_ahead_ms`).
//! field     printable ASCII without spaces (0x21–0x7e), any number of them
//! sig       128 lowercase hex: Ed25519 by the params' key
//!
//! The whole line, without its '\n', is at most `max_line` bytes. The kinds this code knows
//! have fixed fields:
//!
//!     approve <ref> <seq> <commit> yes|no
//!     seal <ref> <seq> <commit> <base|-> <config> <evidence|-> <sig>
//!     override <ref> <seq> <commit> <reason|-> <sig>
//!
//! commit    40 or 64 lowercase hex. In `override` all zeros deletes the branch; never in the
//!           others.
//! yes|no    `approve`: "yes" approves `<commit>` for `<ref>`, "no" withdraws that approval
//! base      `seal`: the accepted tip the step starts from, or "-" when the branch had none
//! config    `seal`: the commit whose `.hive/policy` and `.hive/ci` the verdict read (the
//!           default branch's accepted tip then; on the default branch, `base`)
//! evidence  `seal`: "-" (the step needed nothing) or the evidence's chunk id (64 hex): a
//!           `chunk` contract (sealcheck.zig says what it holds)
//! reason    `override`: "-" or base64 (standard, canonical) of UTF-8 text, at most
//!           `max_reason` characters
//!
//! commit, base and config are of one length (a repository is SHA-1 or SHA-256 throughout).
//!
//! - `approve`: "I approve `<commit>` for `<ref>`" (yes) or "I no longer do" (no). A keeper
//!   approves several commits of a ref at once, each on its own: the approval of a commit stands
//!   while the newest line naming that commit says yes.
//! - `seal`: "the step `<base>` → `<commit>` of `<ref>` met the policy, on this evidence".
//! - `override`: "accept `<commit>` as `<ref>`, with nothing else". Only in the **owner's**
//!   contract (the params' key is the hive's owner): the contract refuses one anywhere else.
//! - Any other kind: kept as it is, signature checked, for readers that know it (a new meaning
//!   is a new kind, never new fields on a known one). Whose such lines count, and who may write
//!   them, is the reader's question.
//!
//! A line of a known kind must be exactly its shape (one spelling: no leading zeros, "-" where
//! a field is empty); a line of another kind only the common one.
//!
//! **Dropping** (`normalize`): a line ranks by its seq (higher first), then the smaller line.
//! Each `approve` line whose (ref, commit) has a line ranked above it goes; then per (kind, ref)
//! the first `keep(kind)` stay (`approve` `keep_approvals`, `seal` `keep_seals`, `override`
//! `keep_overrides`, any other `keep_other`); then of those the `max_lines` ranked first. A pure
//! function of every line seen, in any order of arrival (honey's lesson, HV-73): a line that fell
//! out has as many lines above it as it had, so it never ranks back in.
//!
//! The signature covers "hive-v1 seal <params hex>\n" followed by the line up to the space before
//! the signature, by the key in the params: the keeper's generic signing (DESIGN.md, "Generic
//! signing"), so no keeper change.

const std = @import("std");
const records = @import("records");
const ed25519 = @import("ed25519");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
pub const Key = records.Key;
pub const Sig = records.Sig;
pub const sig_hex_len = records.sig_hex_len;

pub const header = "hive-seal-v1";
pub const contract_type = "seal";
pub const empty_state = header ++ "\n";
/// Lines kept in all.
pub const max_lines = 1024;
/// Seals kept per ref: the newest checkpoints and the chain after them.
pub const keep_seals = 64;
/// Overrides kept per ref.
pub const keep_overrides = 16;
/// Approvals kept per ref, each of another commit: the newest 32 stay, one of every other
/// maintainer's waiting candidate in a full team (the owner and 32 keepers). An approval matters
/// only while its commit waits, and the oldest goes first.
pub const keep_approvals = 32;
/// Lines of a kind this code doesn't know kept per (kind, ref).
pub const keep_other = 16;
/// Longest kind word.
pub const max_kind = 32;
/// Longest `reason` (base64 characters, 288 bytes of text).
pub const max_reason = 384;
/// The longest line, without its '\n': room for kinds to come (an override, the longest known
/// line, is at most 805 bytes).
pub const max_line = 1024;
/// A full state's most bytes.
pub const max_state = empty_state.len + max_lines * (max_line + 1);

pub const Kind = enum {
    approve,
    seal,
    override,
    /// a kind this code doesn't know (`Entry.word` names it)
    other,

    /// How many lines of this kind stay per ref (per kind word, for `other`).
    pub fn keep(k: Kind) usize {
        return switch (k) {
            .approve => keep_approvals,
            .seal => keep_seals,
            .override => keep_overrides,
            .other => keep_other,
        };
    }
};

pub const Entry = struct {
    kind: Kind,
    /// `other`: the kind's word, as on the line
    word: []const u8 = "",
    ref: []const u8,
    seq: u64,
    /// Lowercase hex, 40 or 64 characters; all zeros only in `override` (the branch deleted).
    /// "" in `other`.
    commit: []const u8 = "",
    /// approve: "no", the approval of `commit` withdrawn
    withdrawn: bool = false,
    /// seal: the step's start; "" for none
    base: []const u8 = "",
    /// seal: where the policy and the job file were read
    config: []const u8 = "",
    /// seal: the evidence's chunk id
    evidence: ?[32]u8 = null,
    /// override: base64 of UTF-8 text; "" for none
    reason: []const u8 = "",
    /// other: the fields after seq, as on the line ("" for none)
    fields: []const u8 = "",

    /// An override that deletes the branch (its commit all zeros).
    pub fn none(e: Entry) bool {
        return e.kind == .override and isZeros(e.commit);
    }

    /// The kind's word on the line.
    pub fn kindWord(e: Entry) []const u8 {
        return if (e.kind == .other) e.word else @tagName(e.kind);
    }
};

pub const Record = struct {
    entry: Entry,
    sig: Sig,
    /// The whole line, without '\n'.
    line: []const u8,

    pub fn unsigned(r: Record) []const u8 {
        return r.line[0 .. r.line.len - 1 - sig_hex_len];
    }

    /// What its line competes with for room: "<kind> <ref>" (its first two words).
    pub fn group(r: Record) []const u8 {
        return groupOf(r.line);
    }
};

fn groupOf(line: []const u8) []const u8 {
    var spaces: usize = 0;
    for (line, 0..) |c, i| if (c == ' ') {
        spaces += 1;
        if (spaces == 2) return line[0..i];
    };
    return line;
}

// ---- params -----------------------------------------------------------------------------

/// A keeper's contract for a repository: the hive's params ‖ the keeper's key.
pub fn params(gpa: Allocator, hive_params: []const u8, keeper: Key) ![]u8 {
    _ = try records.checkParams(hive_params);
    return std.mem.concat(gpa, u8, &.{ hive_params, &keeper });
}

pub const Params = struct { hive: []const u8, owner: Key, keeper: Key };

pub fn checkParams(p: []const u8) error{InvalidParams}!Params {
    if (p.len < 33 + 32) return error.InvalidParams;
    const hive = p[0 .. p.len - 32];
    const owner = try records.checkParams(hive);
    return .{ .hive = hive, .owner = owner, .keeper = p[p.len - 32 ..][0..32].* };
}

// ---- fields ------------------------------------------------------------------------------

pub fn isLowerHex(s: []const u8) bool {
    for (s) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

pub fn validCommit(s: []const u8) bool {
    return (s.len == 40 or s.len == 64) and isLowerHex(s);
}

pub fn isZeros(s: []const u8) bool {
    for (s) |c| if (c != '0') return false;
    return true;
}

/// A kind's word: `[a-z][a-z0-9-]*`, at most `max_kind` characters.
pub fn validWord(s: []const u8) bool {
    if (s.len == 0 or s.len > max_kind or !(s[0] >= 'a' and s[0] <= 'z')) return false;
    for (s) |c| if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-')) return false;
    return true;
}

/// A field of the common shape: printable ASCII, no spaces, at least one character.
pub fn validField(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| if (c < 0x21 or c > 0x7e) return false;
    return true;
}

/// Standard base64 with padding, at most `max_reason` characters, that decodes
/// to UTF-8 and encodes back to itself (so one text has one spelling).
pub fn validReason(s: []const u8) bool {
    if (s.len == 0 or s.len > max_reason or s.len % 4 != 0) return false;
    for (s, 0..) |c, i| {
        const ok = std.ascii.isAlphanumeric(c) or c == '+' or c == '/' or (c == '=' and i + 2 >= s.len);
        if (!ok) return false;
    }
    var buf: [max_reason]u8 = undefined;
    const n = std.base64.standard.Decoder.calcSizeForSlice(s) catch return false;
    std.base64.standard.Decoder.decode(buf[0..n], s) catch return false;
    if (!std.unicode.utf8ValidateSlice(buf[0..n])) return false;
    var again: [max_reason]u8 = undefined;
    return std.mem.eql(u8, std.base64.standard.Encoder.encode(&again, buf[0..n]), s);
}

/// The fields' rules.
pub fn check(e: Entry) error{InvalidRecord}!void {
    if (!records.validRefName(e.ref)) return error.InvalidRecord;
    if (e.seq == 0 or e.seq > records.max_int) return error.InvalidRecord;
    if (e.kind != .other and (!validCommit(e.commit) or e.word.len != 0 or e.fields.len != 0)) return error.InvalidRecord;
    if (e.kind != .approve and e.withdrawn) return error.InvalidRecord;
    switch (e.kind) {
        .approve => if (isZeros(e.commit) or e.base.len != 0 or e.config.len != 0 or e.evidence != null or e.reason.len != 0) return error.InvalidRecord,
        .seal => {
            if (isZeros(e.commit) or e.reason.len != 0) return error.InvalidRecord;
            if (e.config.len != e.commit.len or !isLowerHex(e.config) or isZeros(e.config)) return error.InvalidRecord;
            if (e.base.len != 0 and (e.base.len != e.commit.len or !isLowerHex(e.base) or isZeros(e.base))) return error.InvalidRecord;
        },
        .override => {
            if (e.base.len != 0 or e.config.len != 0 or e.evidence != null) return error.InvalidRecord;
            if (e.reason.len != 0 and !validReason(e.reason)) return error.InvalidRecord;
        },
        .other => {
            if (!validWord(e.word) or std.meta.stringToEnum(Known, e.word) != null) return error.InvalidRecord;
            if (e.commit.len != 0 or e.base.len != 0 or e.config.len != 0 or e.evidence != null or e.reason.len != 0) return error.InvalidRecord;
            if (e.fields.len > 0) {
                var it = std.mem.splitScalar(u8, e.fields, ' ');
                while (it.next()) |f| if (!validField(f)) return error.InvalidRecord;
            }
        },
    }
}

/// The kinds with fields of their own.
const Known = enum { approve, seal, override };

// ---- lines -------------------------------------------------------------------------------

pub fn formatBody(gpa: Allocator, e: Entry) Allocator.Error![]u8 {
    return switch (e.kind) {
        .approve => std.fmt.allocPrint(gpa, "approve {s} {d} {s} {s}", .{ e.ref, e.seq, e.commit, if (e.withdrawn) "no" else "yes" }),
        .seal => blk: {
            var ev_hex: [64]u8 = undefined;
            const ev: []const u8 = if (e.evidence) |x| ev: {
                ev_hex = std.fmt.bytesToHex(x, .lower);
                break :ev &ev_hex;
            } else "-";
            break :blk std.fmt.allocPrint(gpa, "seal {s} {d} {s} {s} {s} {s}", .{ e.ref, e.seq, e.commit, if (e.base.len > 0) e.base else "-", e.config, ev });
        },
        .override => std.fmt.allocPrint(gpa, "override {s} {d} {s} {s}", .{ e.ref, e.seq, e.commit, if (e.reason.len > 0) e.reason else "-" }),
        .other => std.fmt.allocPrint(gpa, "{s} {s} {d}{s}{s}", .{ e.word, e.ref, e.seq, if (e.fields.len > 0) " " else "", e.fields }),
    };
}

pub fn signedMessage(gpa: Allocator, p: []const u8, unsigned_part: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s} {s} {x}\n{s}", .{ records.domain, contract_type, p, unsigned_part });
}

/// A signed line (without '\n'). Checks the entry first.
pub fn sign(gpa: Allocator, key_pair: Ed25519.KeyPair, p: []const u8, e: Entry) ![]u8 {
    try check(e);
    const unsigned_part = try formatBody(gpa, e);
    if (unsigned_part.len + 1 + sig_hex_len > max_line) return error.InvalidRecord;
    const sig = try key_pair.sign(try signedMessage(gpa, p, unsigned_part), null);
    return std.fmt.allocPrint(gpa, "{s} {x}", .{ unsigned_part, &sig.toBytes() });
}

/// Signed by the keeper the params name; an override only in the owner's own contract.
pub fn verify(gpa: Allocator, p: []const u8, rec: Record) Allocator.Error!bool {
    const ps = checkParams(p) catch return false;
    if (rec.entry.kind == .override and !std.mem.eql(u8, &ps.owner, &ps.keeper)) return false;
    const msg = try signedMessage(gpa, p, rec.unsigned());
    defer gpa.free(msg);
    ed25519.verifyStrict(rec.sig, ps.keeper, &.{msg}) catch return false;
    return true;
}

fn hexField(s: []const u8) error{InvalidRecord}![32]u8 {
    if (s.len != 64 or !isLowerHex(s)) return error.InvalidRecord;
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch return error.InvalidRecord;
    return out;
}

pub fn parseLine(gpa: Allocator, line: []const u8) error{ InvalidRecord, OutOfMemory }!Record {
    if (line.len < sig_hex_len + 2 or line.len > max_line or line[line.len - sig_hex_len - 1] != ' ') return error.InvalidRecord;
    var sig: Sig = undefined;
    const sig_hex = line[line.len - sig_hex_len ..];
    if (!isLowerHex(sig_hex)) return error.InvalidRecord;
    _ = std.fmt.hexToBytes(&sig, sig_hex) catch return error.InvalidRecord;
    const text = line[0 .. line.len - sig_hex_len - 1];
    // the common shape: a kind's word, a ref, a seq, then fields of printable ASCII
    var it = std.mem.splitScalar(u8, text, ' ');
    const word = it.next().?;
    if (!validWord(word)) return error.InvalidRecord;
    const ref = it.next() orelse return error.InvalidRecord;
    const seq_text = it.next() orelse return error.InvalidRecord;
    const fields_at = it.index;
    while (it.next()) |f| if (!validField(f)) return error.InvalidRecord;
    var e: Entry = .{ .kind = .other, .ref = ref, .seq = try records.int(seq_text) };
    var fs = std.mem.splitScalar(u8, if (fields_at) |i| text[i..] else "", ' ');
    if (std.meta.stringToEnum(Known, word)) |k| {
        e.commit = fs.next() orelse return error.InvalidRecord;
        switch (k) {
            .approve => {
                e.kind = .approve;
                const yes = fs.next() orelse return error.InvalidRecord;
                if (std.mem.eql(u8, yes, "no")) e.withdrawn = true else if (!std.mem.eql(u8, yes, "yes")) return error.InvalidRecord;
            },
            .seal => {
                e.kind = .seal;
                const base = fs.next() orelse return error.InvalidRecord;
                if (!std.mem.eql(u8, base, "-")) e.base = base;
                e.config = fs.next() orelse return error.InvalidRecord;
                const ev = fs.next() orelse return error.InvalidRecord;
                if (!std.mem.eql(u8, ev, "-")) e.evidence = try hexField(ev);
            },
            .override => {
                e.kind = .override;
                const reason = fs.next() orelse return error.InvalidRecord;
                if (!std.mem.eql(u8, reason, "-")) e.reason = reason;
            },
        }
        if (fs.next() != null) return error.InvalidRecord;
    } else {
        e.word = word;
        e.fields = if (fields_at) |i| text[i..] else "";
    }
    try check(e);
    const again = try formatBody(gpa, e); // canonical: no leading zeros, one spelling
    defer gpa.free(again);
    if (!std.mem.eql(u8, again, text)) return error.InvalidRecord;
    return .{ .entry = e, .sig = sig, .line = line };
}

/// Lines ending in '\n', at most `max_lines` of them.
pub fn parseLines(gpa: Allocator, text: []const u8) error{ InvalidRecord, OutOfMemory }![]Record {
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
    if (s.len > max_state or !std.mem.startsWith(u8, s, empty_state)) return error.InvalidState;
    return parseLines(gpa, s[empty_state.len..]) catch |err| switch (err) {
        error.InvalidRecord => error.InvalidState,
        error.OutOfMemory => error.OutOfMemory,
    };
}

// ---- normalize ---------------------------------------------------------------------------

/// Which ranks first: the higher seq, then the smaller line.
pub fn before(a: Record, b: Record) bool {
    if (a.entry.seq != b.entry.seq) return a.entry.seq > b.entry.seq;
    return std.mem.order(u8, a.line, b.line) == .lt;
}

fn lessLine(_: void, a: Record, b: Record) bool {
    return std.mem.order(u8, a.line, b.line) == .lt;
}

/// An approval's (ref, commit): "<ref> <commit>".
fn approvalKey(gpa: Allocator, e: Entry) Allocator.Error![]const u8 {
    return std.fmt.allocPrint(gpa, "{s} {s}", .{ e.ref, e.commit });
}

/// Each line once; each approval's (ref, commit) its line ranked first; per (kind, ref) the ranked
/// first that its kind keeps; of those the `cap` ranked first; sorted by line.
pub fn normalizeCapped(gpa: Allocator, all: []const Record, cap: usize) Allocator.Error![]Record {
    const ranked = try gpa.dupe(Record, all);
    defer gpa.free(ranked);
    std.mem.sort(Record, ranked, {}, struct {
        fn f(_: void, a: Record, b: Record) bool {
            return before(a, b);
        }
    }.f);
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var lines: std.StringHashMapUnmanaged(void) = .empty;
    defer lines.deinit(gpa);
    var groups: std.StringHashMapUnmanaged(usize) = .empty;
    defer groups.deinit(gpa);
    var approved: std.StringHashMapUnmanaged(void) = .empty;
    defer approved.deinit(gpa);
    var out: std.ArrayList(Record) = .empty;
    for (ranked) |r| {
        if (out.items.len == cap) break;
        if (lines.contains(r.line)) continue; // the same line twice
        try lines.put(gpa, r.line, {});
        var key: ?[]const u8 = null;
        if (r.entry.kind == .approve) {
            key = try approvalKey(arena.allocator(), r.entry);
            if (approved.contains(key.?)) continue; // a newer line names its commit
        }
        const g = try groups.getOrPut(gpa, r.group());
        if (!g.found_existing) g.value_ptr.* = 0;
        if (g.value_ptr.* == r.entry.kind.keep()) continue; // its ref has as many newer lines of its kind
        g.value_ptr.* += 1;
        if (key) |k| try approved.put(gpa, k, {});
        try out.append(gpa, r);
    }
    std.mem.sort(Record, out.items, {}, lessLine);
    return out.items;
}

pub fn normalize(gpa: Allocator, all: []const Record) Allocator.Error![]Record {
    return normalizeCapped(gpa, all, max_lines);
}

pub fn serialize(gpa: Allocator, recs: []const Record) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    out.writer.writeAll(empty_state) catch return error.OutOfMemory;
    for (recs) |r| out.writer.print("{s}\n", .{r.line}) catch return error.OutOfMemory;
    return out.written();
}

// ---- reading -----------------------------------------------------------------------------

/// The approvals standing in one keeper's records: per (ref, commit) the line ranked first, when
/// it says yes. Lines with a seq above `max_seq` are left out (a reader's clock, plus a day).
pub fn standing(gpa: Allocator, recs: []const Record, max_seq: u64) Allocator.Error![]const Record {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var top: std.StringArrayHashMapUnmanaged(Record) = .empty;
    for (recs) |r| {
        if (r.entry.kind != .approve or r.entry.seq > max_seq) continue;
        const g = try top.getOrPut(arena.allocator(), try approvalKey(arena.allocator(), r.entry));
        if (!g.found_existing or before(r, g.value_ptr.*)) g.value_ptr.* = r;
    }
    var out: std.ArrayList(Record) = .empty;
    for (top.values()) |r| if (!r.entry.withdrawn) try out.append(gpa, r);
    std.mem.sort(Record, out.items, {}, lessLine);
    return out.items;
}

/// Whether `commit`'s approval for `ref` stands in one keeper's records.
pub fn approves(gpa: Allocator, recs: []const Record, ref: []const u8, commit: []const u8) Allocator.Error!bool {
    for (try standing(gpa, recs, records.max_int)) |r| if (std.mem.eql(u8, r.entry.ref, ref) and std.mem.eql(u8, r.entry.commit, commit)) return true;
    return false;
}

// ---- tests -------------------------------------------------------------------------------

const testing = std.testing;

/// The vectors web/seals.js runs too: lines that parse or don't, merges, and
/// what each key signs (sealcheck.zig adds checks of whole seals).
const vectors_json = @embedFile("testdata/seal_vectors.json");

const LineVector = struct { name: []const u8, line: []const u8, ok: bool };
const MergeVector = struct { name: []const u8, lines: []const []const u8, cap: ?usize = null, out: []const []const u8 };
const SignedVector = struct { name: []const u8, params: []const u8, line: []const u8, ok: bool };
const Vectors = struct {
    lines: []const LineVector,
    merges: []const MergeVector,
    signed: []const SignedVector,
};

fn readVectors(a: Allocator) !Vectors {
    return std.json.parseFromSliceLeaky(Vectors, a, vectors_json, .{ .ignore_unknown_fields = true });
}

test "the shared vectors: lines (web/seals.js runs them too)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const v = try readVectors(a);
    try testing.expect(v.lines.len >= 30);
    for (v.lines) |x| {
        errdefer std.debug.print("vector: {s}\n", .{x.name});
        const got = if (parseLine(a, x.line)) |_| true else |err| switch (err) {
            error.InvalidRecord => false,
            else => |e| return e,
        };
        try testing.expectEqual(x.ok, got);
    }
}

test "the shared vectors: merges, in either order" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const v = try readVectors(a);
    try testing.expect(v.merges.len >= 8);
    for (v.merges) |m| {
        errdefer std.debug.print("vector: {s}\n", .{m.name});
        var recs: std.ArrayList(Record) = .empty;
        for (m.lines) |l| try recs.append(a, try parseLine(a, l));
        const kept = try normalizeCapped(a, recs.items, m.cap orelse max_lines);
        try testing.expectEqual(m.out.len, kept.len);
        for (m.out, kept) |want, got| try testing.expectEqualStrings(want, got.line);
        std.mem.reverse(Record, recs.items);
        const again = try normalizeCapped(a, recs.items, m.cap orelse max_lines);
        for (kept, again) |x, y| try testing.expectEqualStrings(x.line, y.line);
    }
}

test "the shared vectors: signatures, by the params' key, overrides only the owner's" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const v = try readVectors(a);
    try testing.expect(v.signed.len >= 5);
    for (v.signed) |s| {
        errdefer std.debug.print("vector: {s}\n", .{s.name});
        const p = try a.alloc(u8, s.params.len / 2);
        _ = try std.fmt.hexToBytes(p, s.params);
        try testing.expectEqual(s.ok, try verify(a, p, try parseLine(a, s.line)));
    }
}

const WeakVector = struct { name: []const u8, key: []const u8, sig: []const u8, message: []const u8 };

test "the shared vectors: signatures the strict check refuses (web/seals.js refuses them before WebCrypto)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const v = try std.json.parseFromSliceLeaky(struct { weak: []const WeakVector }, a, vectors_json, .{ .ignore_unknown_fields = true });
    try testing.expect(v.weak.len >= 10);
    for (v.weak, 0..) |w, i| {
        errdefer std.debug.print("vector: {s}\n", .{w.name});
        var key: [32]u8 = undefined;
        var sig: [64]u8 = undefined;
        _ = try std.fmt.hexToBytes(&key, w.key);
        _ = try std.fmt.hexToBytes(&sig, w.sig);
        const ok = if (ed25519.verifyStrict(sig, key, &.{w.message})) true else |_| false;
        // the last is the good signature they're bent from
        try testing.expectEqual(i == v.weak.len - 1, ok);
    }
}

test "lines round-trip and verify for their own params only" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = records.testKeyPair(1);
    const keeper = records.testKeyPair(2);
    const hive = try records.hiveParams(a, owner.public_key.toBytes(), "hive");
    const p = try params(a, hive, keeper.public_key.toBytes());
    const ps = try checkParams(p);
    try testing.expectEqualSlices(u8, hive, ps.hive);
    try testing.expectEqualSlices(u8, &keeper.public_key.toBytes(), &ps.keeper);
    const c = records.repeat("a", 40);
    const b = records.repeat("b", 40);
    for ([_]Entry{
        .{ .kind = .approve, .ref = "refs/heads/main", .seq = 5, .commit = c },
        .{ .kind = .approve, .ref = "refs/heads/main", .seq = 6, .commit = c, .withdrawn = true },
        .{ .kind = .other, .word = "vote", .ref = "refs/heads/main", .seq = 9, .fields = "x=1 {any}" },
        .{ .kind = .other, .word = "ping", .ref = "refs/tags/v1", .seq = 10 },
        .{ .kind = .seal, .ref = "refs/heads/main", .seq = 7, .commit = c, .base = b, .config = b, .evidence = @splat(0xab) },
        .{ .kind = .seal, .ref = "refs/heads/release/1.5", .seq = 8, .commit = c, .config = b },
    }) |e| {
        const line = try sign(a, keeper, p, e);
        const rec = try parseLine(a, line);
        try testing.expectEqualStrings(line, rec.line);
        try testing.expect(try verify(a, p, rec));
        // another keeper's params, another hive's
        try testing.expect(!try verify(a, try params(a, hive, records.testKeyPair(3).public_key.toBytes()), rec));
        try testing.expect(!try verify(a, try params(a, try records.hiveParams(a, owner.public_key.toBytes(), "other"), keeper.public_key.toBytes()), rec));
    }
    // an override verifies in the owner's contract only
    const ov: Entry = .{ .kind = .override, .ref = "refs/heads/main", .seq = 9, .commit = c, .reason = "aG90Zml4" };
    const op = try params(a, hive, owner.public_key.toBytes());
    try testing.expect(try verify(a, op, try parseLine(a, try sign(a, owner, op, ov))));
    try testing.expect(!try verify(a, p, try parseLine(a, try sign(a, keeper, p, ov))));
    // entries that break the rules aren't signed
    for ([_]Entry{
        .{ .kind = .seal, .ref = "refs/heads/main", .seq = 1, .commit = records.repeat("0", 40), .config = b },
        .{ .kind = .seal, .ref = "refs/heads/main", .seq = 1, .commit = c, .config = records.repeat("b", 64) },
        .{ .kind = .approve, .ref = "main", .seq = 1, .commit = c },
        .{ .kind = .approve, .ref = "refs/heads/main", .seq = 0, .commit = c },
        .{ .kind = .approve, .ref = "refs/heads/main", .seq = 1, .commit = records.repeat("0", 40) },
        .{ .kind = .seal, .ref = "refs/heads/main", .seq = 1, .commit = c, .config = b, .withdrawn = true },
        .{ .kind = .other, .word = "approve", .ref = "refs/heads/main", .seq = 1 },
        .{ .kind = .other, .word = "Vote", .ref = "refs/heads/main", .seq = 1 },
        .{ .kind = .other, .word = "vote", .ref = "refs/heads/main", .seq = 1, .fields = "two  spaces" },
        .{ .kind = .other, .word = "vote", .ref = "refs/heads/main", .seq = 1, .fields = "caf\xc3\xa9" },
        .{ .kind = .override, .ref = "refs/heads/main", .seq = 1, .commit = c, .reason = "not base64!" },
    }) |e| try testing.expectError(error.InvalidRecord, sign(a, keeper, p, e));
    try testing.expectError(error.InvalidParams, checkParams(hive));
}

test "the longest known line fits max_line, and no line is longer" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ref = try std.mem.concat(a, u8, &.{ "refs/heads/", records.repeat("r", records.max_ref_name - "refs/heads/".len) });
    try testing.expect(records.validRefName(ref));
    const ov: Entry = .{ .kind = .override, .ref = ref, .seq = records.max_int, .commit = records.repeat("f", 64), .reason = records.repeat("A", max_reason) };
    try testing.expectEqual(@as(usize, 805), (try formatBody(a, ov)).len + 1 + sig_hex_len);
    const seal: Entry = .{ .kind = .seal, .ref = ref, .seq = records.max_int, .commit = records.repeat("f", 64), .base = records.repeat("e", 64), .config = records.repeat("d", 64), .evidence = @splat(1) };
    try testing.expect((try formatBody(a, seal)).len + 1 + sig_hex_len <= max_line);
    // a kind to come fills the line to max_line, not a byte more
    const kp = records.testKeyPair(2);
    const p = try params(a, try records.hiveParams(a, records.testKeyPair(1).public_key.toBytes(), "hive"), kp.public_key.toBytes());
    const room = max_line - "x ".len - " 1 ".len - " ".len - ref.len - sig_hex_len;
    const zs = try a.alloc(u8, room + 1);
    @memset(zs, 'z');
    const fits: Entry = .{ .kind = .other, .word = "x", .ref = ref, .seq = 1, .fields = zs[0..room] };
    const line = try sign(a, kp, p, fits);
    try testing.expectEqual(max_line, line.len);
    _ = try parseLine(a, line);
    var over = fits;
    over.fields = zs;
    try testing.expectError(error.InvalidRecord, sign(a, kp, p, over));
    const long = try std.mem.concat(a, u8, &.{ line[0 .. line.len - sig_hex_len - 1], "z ", line[line.len - sig_hex_len ..] });
    try testing.expectError(error.InvalidRecord, parseLine(a, long));
}

test "approvals: several commits of a ref at once, each withdrawn on its own" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const kp = records.testKeyPair(2);
    const p = try params(a, try records.hiveParams(a, records.testKeyPair(1).public_key.toBytes(), "hive"), kp.public_key.toBytes());
    const c = records.repeat("c", 40);
    const d = records.repeat("d", 40);
    var recs: std.ArrayList(Record) = .empty;
    for ([_]Entry{
        .{ .kind = .approve, .ref = "refs/heads/main", .seq = 1, .commit = c },
        .{ .kind = .approve, .ref = "refs/heads/main", .seq = 2, .commit = d },
        .{ .kind = .approve, .ref = "refs/heads/dev", .seq = 3, .commit = c },
    }) |e| try recs.append(a, try parseLine(a, try sign(a, kp, p, e)));
    try testing.expect(try approves(a, recs.items, "refs/heads/main", c));
    try testing.expect(try approves(a, recs.items, "refs/heads/main", d));
    try testing.expectEqual(@as(usize, 3), (try normalize(a, recs.items)).len);
    // withdrawing c on main leaves d, and c on dev
    try recs.append(a, try parseLine(a, try sign(a, kp, p, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 4, .commit = c, .withdrawn = true })));
    try testing.expect(!try approves(a, recs.items, "refs/heads/main", c));
    try testing.expect(try approves(a, recs.items, "refs/heads/main", d));
    try testing.expect(try approves(a, recs.items, "refs/heads/dev", c));
    const kept = try normalize(a, recs.items);
    try testing.expectEqual(@as(usize, 3), kept.len); // the older yes of c on main went
    try testing.expect(!try approves(a, kept, "refs/heads/main", c));
    // a reader whose clock is before seq 4 doesn't see the withdrawal yet
    try testing.expectEqual(@as(usize, 3), (try standing(a, recs.items, 3)).len);
}
