//! CI's run results (HV-123; HV-118 phase 1, step 3): the records of the
//! `ci` contract (src/contracts/ci.zig), shared with `hive-runner` (HV-124),
//! which signs them. web/ci.js (`HiveCI.runs`) is the page's twin; both run
//! the vectors in testdata/ci_runs_vectors.json (tests/ci_test.js).
//!
//! **One contract per repository and runner.** Parameters: the hive's params
//! (owner key ‖ name, records.zig) ‖ the runner's own key (32 bytes, HV-124).
//! Only that key signs its lines, so nobody can write into a runner's results
//! but the runner, and a stranger's keys never take room from a trusted one:
//! the budget is per runner by construction. Whether a runner counts is the
//! reader's question (the default branch's `.hive/ci`, HV-122): the page
//! reads only the contracts of the runners that file lists (16 at most).
//!
//! State: "hive-ci-v1\n" followed by at most `max_runs` lines, each ending in
//! '\n', sorted bytewise, one per run:
//!
//!     run <commit> <job> <platform> <seq> <status> <started> <ended> <log> <ext> <sig>
//!
//! commit    the commit run: 40 or 64 lowercase hex (SHA-1 or SHA-256)
//! job       `[a-z][a-z0-9-]{0,31}`, as the job file names jobs
//! platform  `[a-z][a-z0-9_-]{0,31}`; the job file's names today
//!           (`linux-x86_64`, …), not a fixed list here, so a new platform
//!           needs no new contract
//! seq       1 to 2^53 − 1: the runner's own counter over all its lines,
//!           rising (`hive-runner` uses Unix milliseconds, or the last + 1)
//! status    queued | running | passed | failed | error | cancelled
//! started   Unix seconds the job started, 0 if it hasn't
//! ended     Unix seconds it ended, 0 if it hasn't
//! log       "-" or the log's chunk id (64 hex): the params of a `chunk`
//!           contract (src/contracts/chunk.zig) holding the log's text
//! ext       "-" or base64 (standard, canonical) of a UTF-8 JSON object, at
//!           most `max_ext` characters; not read here. Readers take the keys
//!           they know and skip the rest: `ref` (the branch, a full ref name),
//!           `pr` (a pull request's thread id, 64 hex), `note` (a short line,
//!           "3 of 120 tests failed"). A payment reference (HV-118 phase 3)
//!           will be a key of its own here, with no new contract.
//!
//! A run is (commit, job, platform). Per run the highest seq wins, then the
//! smaller line, so queued → running → passed is three lines of which the
//! last stays. The shape is checked: queued has no times; running has
//! `started`; passed and failed have both, `ended` ≥ `started`; error and
//! cancelled have `ended` (and `started` if the job got that far, then
//! `ended` ≥ `started`).
//!
//! **Dropping** (`normalize`): the `max_runs` runs whose winning lines have
//! the highest seq (then the smaller line) stay, the older ones go. It is a
//! pure function of every record seen, in any order of arrival (honey's
//! lesson, HV-73): a winner only rises, so a run that fell out never ranks
//! back in unless its runner signs a newer line. 1024 runs are about 170
//! commits of 3 jobs on 2 platforms; the page needs recent commits only.
//!
//! The signature covers "hive-v1 ci <params hex>\n" followed by the line up
//! to the space before the signature, so a result can't be replayed in
//! another repository or under another runner. The runner signs with its own
//! key (HV-124); the keeper signs nothing new.

const std = @import("std");
const records = @import("records");
const ed25519 = @import("ed25519");

const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
pub const Key = records.Key;
pub const Sig = records.Sig;
pub const sig_hex_len = records.sig_hex_len;

pub const header = "hive-ci-v1";
pub const contract_type = "ci";
pub const empty_state = header ++ "\n";
/// Runs kept per runner and repository.
pub const max_runs = 1024;
/// Longest `ext` (base64 characters, 384 bytes of JSON).
pub const max_ext = 512;
pub const max_job = 32;
pub const max_platform = 32;
/// The most bytes of a log a reader takes, and a runner writes (the tail of a longer one).
pub const max_log = 1024 * 1024;
/// The longest line, without its '\n'.
pub const max_line = "run ".len + 64 + 1 + max_job + 1 + max_platform + 1 + 16 + 1 + "cancelled".len + 1 + 16 + 1 + 16 + 1 + 64 + 1 + max_ext + 1 + sig_hex_len;
/// A full state's most bytes.
pub const max_state = empty_state.len + max_runs * (max_line + 1);

pub const Status = enum {
    queued,
    running,
    passed,
    failed,
    @"error",
    cancelled,

    /// The job is over.
    pub fn done(s: Status) bool {
        return switch (s) {
            .queued, .running => false,
            else => true,
        };
    }
};

pub const Run = struct {
    /// Lowercase hex, 40 or 64 characters.
    commit: []const u8,
    job: []const u8,
    platform: []const u8,
    seq: u64,
    status: Status,
    started: u64 = 0,
    ended: u64 = 0,
    /// The log's chunk id (a `chunk` contract's params).
    log: ?[32]u8 = null,
    /// Base64 of a JSON object; "" for none.
    ext: []const u8 = "",
};

pub const Record = struct {
    run: Run,
    sig: Sig,
    /// The whole line, without '\n'.
    line: []const u8,

    pub fn unsigned(r: Record) []const u8 {
        return r.line[0 .. r.line.len - 1 - sig_hex_len];
    }

    /// What makes it the same run as another: "run <commit> <job> <platform>".
    pub fn runId(r: Record) []const u8 {
        return runIdOf(r.line);
    }
};

/// "run <commit> <job> <platform>" of a canonical line (its first four words).
fn runIdOf(line: []const u8) []const u8 {
    var spaces: usize = 0;
    for (line, 0..) |c, i| if (c == ' ') {
        spaces += 1;
        if (spaces == 4) return line[0..i];
    };
    return line;
}

// ---- params -----------------------------------------------------------------------------

/// A runner's contract for a repository: the hive's params ‖ the runner's key.
pub fn params(gpa: Allocator, hive_params: []const u8, runner: Key) ![]u8 {
    _ = try records.checkParams(hive_params);
    return std.mem.concat(gpa, u8, &.{ hive_params, &runner });
}

pub const Params = struct { hive: []const u8, owner: Key, runner: Key };

pub fn checkParams(p: []const u8) error{InvalidParams}!Params {
    if (p.len < 33 + 32) return error.InvalidParams;
    const hive = p[0 .. p.len - 32];
    const owner = try records.checkParams(hive);
    return .{ .hive = hive, .owner = owner, .runner = p[p.len - 32 ..][0..32].* };
}

// ---- fields ------------------------------------------------------------------------------

fn isLowerHex(s: []const u8) bool {
    for (s) |c| switch (c) {
        '0'...'9', 'a'...'f' => {},
        else => return false,
    };
    return true;
}

pub fn validCommit(s: []const u8) bool {
    return (s.len == 40 or s.len == 64) and isLowerHex(s);
}

/// `[a-z][a-z0-9-]{0,31}`: the job file's job names (ci.zig).
pub fn validJob(s: []const u8) bool {
    if (s.len == 0 or s.len > max_job or !(s[0] >= 'a' and s[0] <= 'z')) return false;
    for (s) |c| if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-')) return false;
    return true;
}

/// `[a-z][a-z0-9_-]{0,31}`.
pub fn validPlatform(s: []const u8) bool {
    if (s.len == 0 or s.len > max_platform or !(s[0] >= 'a' and s[0] <= 'z')) return false;
    for (s) |c| if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-' or c == '_')) return false;
    return true;
}

/// Standard base64 with padding, at most `max_ext` characters, that decodes
/// and encodes back to itself (so one text has one spelling).
pub fn validExt(s: []const u8) bool {
    if (s.len == 0 or s.len > max_ext or s.len % 4 != 0) return false;
    for (s, 0..) |c, i| {
        const ok = std.ascii.isAlphanumeric(c) or c == '+' or c == '/' or (c == '=' and i + 2 >= s.len);
        if (!ok) return false;
    }
    var buf: [max_ext]u8 = undefined;
    const n = std.base64.standard.Decoder.calcSizeForSlice(s) catch return false;
    std.base64.standard.Decoder.decode(buf[0..n], s) catch return false;
    var again: [max_ext]u8 = undefined;
    return std.mem.eql(u8, std.base64.standard.Encoder.encode(&again, buf[0..n]), s);
}

/// The fields' rules, and the times each status has.
pub fn check(r: Run) error{InvalidRecord}!void {
    if (!validCommit(r.commit) or !validJob(r.job) or !validPlatform(r.platform)) return error.InvalidRecord;
    if (r.seq == 0 or r.seq > records.max_int or r.started > records.max_int or r.ended > records.max_int) return error.InvalidRecord;
    if (r.ext.len > 0 and !validExt(r.ext)) return error.InvalidRecord;
    const ok = switch (r.status) {
        .queued => r.started == 0 and r.ended == 0,
        .running => r.started > 0 and r.ended == 0,
        .passed, .failed => r.started > 0 and r.ended >= r.started,
        .@"error", .cancelled => r.ended > 0 and r.ended >= r.started,
    };
    if (!ok) return error.InvalidRecord;
}

// ---- lines -------------------------------------------------------------------------------

pub fn formatBody(gpa: Allocator, r: Run) Allocator.Error![]u8 {
    var log_hex: [64]u8 = undefined;
    const log: []const u8 = if (r.log) |l| blk: {
        log_hex = std.fmt.bytesToHex(l, .lower);
        break :blk &log_hex;
    } else "-";
    return std.fmt.allocPrint(gpa, "run {s} {s} {s} {d} {s} {d} {d} {s} {s}", .{
        r.commit, r.job, r.platform, r.seq, @tagName(r.status), r.started, r.ended, log, if (r.ext.len > 0) r.ext else "-",
    });
}

pub fn signedMessage(gpa: Allocator, p: []const u8, unsigned_part: []const u8) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s} {s} {x}\n{s}", .{ records.domain, contract_type, p, unsigned_part });
}

/// A signed line (without '\n'). Checks the run first.
pub fn sign(gpa: Allocator, key_pair: Ed25519.KeyPair, p: []const u8, r: Run) ![]u8 {
    try check(r);
    const unsigned_part = try formatBody(gpa, r);
    const sig = try key_pair.sign(try signedMessage(gpa, p, unsigned_part), null);
    return std.fmt.allocPrint(gpa, "{s} {x}", .{ unsigned_part, &sig.toBytes() });
}

/// Signed by the runner the params name.
pub fn verify(gpa: Allocator, p: []const u8, rec: Record) Allocator.Error!bool {
    const ps = checkParams(p) catch return false;
    const msg = try signedMessage(gpa, p, rec.unsigned());
    defer gpa.free(msg);
    ed25519.verifyStrict(rec.sig, ps.runner, &.{msg}) catch return false;
    return true;
}

pub fn parseLine(gpa: Allocator, line: []const u8) error{ InvalidRecord, OutOfMemory }!Record {
    if (line.len < sig_hex_len + 2 or line.len > max_line or line[line.len - sig_hex_len - 1] != ' ') return error.InvalidRecord;
    var sig: Sig = undefined;
    const sig_hex = line[line.len - sig_hex_len ..];
    _ = std.fmt.hexToBytes(&sig, sig_hex) catch return error.InvalidRecord;
    if (!isLowerHex(sig_hex)) return error.InvalidRecord;
    const text = line[0 .. line.len - sig_hex_len - 1];
    var it = std.mem.splitScalar(u8, text, ' ');
    if (!std.mem.eql(u8, it.next().?, "run")) return error.InvalidRecord;
    var r: Run = .{
        .commit = it.next() orelse return error.InvalidRecord,
        .job = it.next() orelse return error.InvalidRecord,
        .platform = it.next() orelse return error.InvalidRecord,
        .seq = try records.int(it.next()),
        .status = std.meta.stringToEnum(Status, it.next() orelse return error.InvalidRecord) orelse return error.InvalidRecord,
        .started = try records.int(it.next()),
        .ended = try records.int(it.next()),
    };
    const log = it.next() orelse return error.InvalidRecord;
    if (!std.mem.eql(u8, log, "-")) {
        if (log.len != 64 or !isLowerHex(log)) return error.InvalidRecord;
        var id: [32]u8 = undefined;
        _ = std.fmt.hexToBytes(&id, log) catch return error.InvalidRecord;
        r.log = id;
    }
    const ext = it.next() orelse return error.InvalidRecord;
    if (!std.mem.eql(u8, ext, "-")) r.ext = ext;
    if (it.next() != null) return error.InvalidRecord;
    try check(r);
    const again = try formatBody(gpa, r); // canonical: no leading zeros, one spelling
    defer gpa.free(again);
    if (!std.mem.eql(u8, again, text)) return error.InvalidRecord;
    return .{ .run = r, .sig = sig, .line = line };
}

/// Lines ending in '\n', at most `max_runs` of them.
pub fn parseLines(gpa: Allocator, text: []const u8) error{ InvalidRecord, OutOfMemory }![]Record {
    var out: std.ArrayList(Record) = .empty;
    if (text.len == 0) return out.items;
    if (text[text.len - 1] != '\n') return error.InvalidRecord;
    var it = std.mem.splitScalar(u8, text[0 .. text.len - 1], '\n');
    while (it.next()) |line| {
        if (out.items.len == max_runs) return error.InvalidRecord;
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

/// Which ranks first: the higher seq, then the smaller line. The winner of a
/// run, and among runs, who stays.
pub fn before(a: Record, b: Record) bool {
    if (a.run.seq != b.run.seq) return a.run.seq > b.run.seq;
    return std.mem.order(u8, a.line, b.line) == .lt;
}

fn lessLine(_: void, a: Record, b: Record) bool {
    return std.mem.order(u8, a.line, b.line) == .lt;
}

/// One line per run (the winner), the `cap` runs ranked first, sorted by line.
pub fn normalizeCapped(gpa: Allocator, all: []const Record, cap: usize) Allocator.Error![]Record {
    const ranked = try gpa.dupe(Record, all);
    defer gpa.free(ranked);
    std.mem.sort(Record, ranked, {}, struct {
        fn f(_: void, a: Record, b: Record) bool {
            return before(a, b);
        }
    }.f);
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    defer seen.deinit(gpa);
    var out: std.ArrayList(Record) = .empty;
    for (ranked) |r| {
        if (out.items.len == cap) break;
        const id = r.runId();
        if (seen.contains(id)) continue; // a lower line of a run kept already
        try seen.put(gpa, id, {});
        try out.append(gpa, r);
    }
    std.mem.sort(Record, out.items, {}, lessLine);
    return out.items;
}

pub fn normalize(gpa: Allocator, all: []const Record) Allocator.Error![]Record {
    return normalizeCapped(gpa, all, max_runs);
}

pub fn serialize(gpa: Allocator, recs: []const Record) Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    out.writer.writeAll(empty_state) catch return error.OutOfMemory;
    for (recs) |r| out.writer.print("{s}\n", .{r.line}) catch return error.OutOfMemory;
    return out.written();
}

// ---- tests -------------------------------------------------------------------------------

const testing = std.testing;

/// The vectors web/ci.js runs too: lines that parse or don't, and merges.
const vectors_json = @embedFile("testdata/ci_runs_vectors.json");

const Vector = struct {
    name: []const u8,
    /// a parse case: the line, and whether it's a record
    line: ?[]const u8 = null,
    ok: ?bool = null,
    /// a merge case: lines (in this order), the cap, and the state's lines after
    lines: ?[]const []const u8 = null,
    cap: ?usize = null,
    out: ?[]const []const u8 = null,
};

test "the shared vectors (web/ci.js runs them too)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const vectors = try std.json.parseFromSliceLeaky([]const Vector, a, vectors_json, .{});
    try testing.expect(vectors.len >= 30);
    for (vectors) |v| {
        errdefer std.debug.print("vector: {s}\n", .{v.name});
        if (v.line) |line| {
            const got = if (parseLine(a, line)) |_| true else |err| switch (err) {
                error.InvalidRecord => false,
                else => |e| return e,
            };
            try testing.expectEqual(v.ok.?, got);
            continue;
        }
        var recs: std.ArrayList(Record) = .empty;
        for (v.lines.?) |l| try recs.append(a, try parseLine(a, l));
        const kept = try normalizeCapped(a, recs.items, v.cap orelse max_runs);
        try testing.expectEqual(v.out.?.len, kept.len);
        for (v.out.?, kept) |want, got| try testing.expectEqualStrings(want, got.line);
        // and in reverse order: the same
        std.mem.reverse(Record, recs.items);
        const again = try normalizeCapped(a, recs.items, v.cap orelse max_runs);
        for (kept, again) |x, y| try testing.expectEqualStrings(x.line, y.line);
    }
}

test "lines round-trip and verify for their own params only" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const runner = records.testKeyPair(7);
    const hive = try records.hiveParams(a, records.testKeyPair(1).public_key.toBytes(), "hive");
    const p = try params(a, hive, runner.public_key.toBytes());
    const ps = try checkParams(p);
    try testing.expectEqualSlices(u8, hive, ps.hive);
    try testing.expectEqualSlices(u8, &runner.public_key.toBytes(), &ps.runner);
    const run: Run = .{ .commit = records.repeat("a", 40), .job = "test", .platform = "linux-x86_64", .seq = 5, .status = .passed, .started = 100, .ended = 160, .log = @splat(0xab), .ext = "eyJub3RlIjoib2sifQ==" };
    const line = try sign(a, runner, p, run);
    const rec = try parseLine(a, line);
    try testing.expectEqualStrings("run " ++ records.repeat("a", 40) ++ " test linux-x86_64", rec.runId());
    try testing.expect(try verify(a, p, rec));
    // another runner's params, another hive's
    const other = try params(a, hive, records.testKeyPair(8).public_key.toBytes());
    try testing.expect(!try verify(a, other, rec));
    const other_hive = try params(a, try records.hiveParams(a, records.testKeyPair(1).public_key.toBytes(), "other"), runner.public_key.toBytes());
    try testing.expect(!try verify(a, other_hive, rec));
    // a run that breaks the rules isn't signed
    try testing.expectError(error.InvalidRecord, sign(a, runner, p, .{ .commit = records.repeat("a", 40), .job = "test", .platform = "linux-x86_64", .seq = 1, .status = .queued, .started = 3 }));
    try testing.expectError(error.InvalidParams, checkParams(hive));
}

test "the longest line fits max_line" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const ext = records.repeat("A", max_ext);
    const run: Run = .{ .commit = records.repeat("f", 64), .job = records.repeat("j", max_job), .platform = records.repeat("p", max_platform), .seq = records.max_int, .status = .cancelled, .started = records.max_int, .ended = records.max_int, .log = @splat(1), .ext = ext };
    const body = try formatBody(a, run);
    try testing.expectEqual(max_line, body.len + 1 + sig_hex_len);
}
