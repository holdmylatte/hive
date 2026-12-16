//! mkseal: a test-only tool for the `seal` contract (HV-191 step 3a).
//!
//!     zig build mkseal -- <out dir>
//!
//! Writes <out dir>/seal/ with state.bin and params.bin (a full state for
//! `fdev publish`), delta.bin (one more line, for `fdev execute update`) and
//! over.bin (the adversarial update: `max_lines` new lines, every signature
//! checked, then the cap trims them back), and times validateState and
//! updateState natively; and <out dir>/small/, one line in another repository
//! (fdev's and the node's own time, and the node's compile, before a full one).
//! Every line is at its longest, `max_line` (HV-199): the owner's contract,
//! 64 branches with 200-character names, 16 lines each of a kind the contract
//! doesn't know (the longest lines it takes), the largest seqs.
//!
//!     zig build mkseal -- --vectors <file>
//!
//! Writes the signed parts of src/shared/testdata/seal_vectors.json: lines
//! and merges (with their expected results, written here by hand), the
//! signatures each key's params take, evidence texts and whole seals to
//! check, all made with the test keys, and every signature with its signer and
//! message (the JS tests' stand-in for Ed25519), so web/seals.js can be checked
//! against seals.zig and sealcheck.zig on real signatures. Each expected
//! result is checked here with the Zig code before it's written.
//!
//! (The build passes the compiled seal contract first, to print the key.)

const std = @import("std");
const freenet = @import("freenet");
const seals = @import("seals");
const sealcheck = @import("sealcheck");
const contract = @import("seal_contract");
const records = @import("records");
const runs = @import("runs");
const profile = @import("profile");
const policy = @import("policy");
const ed25519 = @import("ed25519");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Key = records.Key;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len == 4 and std.mem.eql(u8, args[2], "--vectors")) return vectors(arena, io, args[3]);
    if (args.len != 3) fatal("usage: zig build mkseal -- <out dir> | --vectors <file>", .{});
    const wasm = Io.Dir.cwd().readFileAlloc(io, args[1], arena, .limited(64 << 20)) catch |err| fatal("reading {s}: {t}", .{ args[1], err });
    try full(arena, io, wasm, args[2]);
}

// ---- a full state, for cost ----------------------------------------------------------------

fn full(arena: Allocator, io: Io, wasm: []const u8, out_dir: []const u8) !void {
    // the longest hive name, so the params (and the signed message) are at their longest
    var name: [records.max_name]u8 = @splat('x');
    _ = std.fmt.bufPrint(&name, "mkseal-", .{}) catch unreachable;
    const owner = records.testKeyPair(1);
    const hive = try records.hiveParams(arena, owner.public_key.toBytes(), &name);
    const params = try seals.params(arena, hive, owner.public_key.toBytes());
    const refs_n = seals.max_lines / seals.keep_other;

    // the state's lines, then one more (the delta), then max_lines newer ones (over.bin)
    var lines: std.ArrayList([]const u8) = .empty;
    var recs: std.ArrayList(seals.Record) = .empty;
    const total = 2 * seals.max_lines + 1;
    for (0..total) |i| {
        const ref = try longRef(arena, i % refs_n);
        const seq = records.max_int - total + i;
        // "<kind> <ref> <seq> <field> <sig>" filled to max_line: a field of what's left, numbered
        const head = std.fmt.count("x-longest {s} {d} ", .{ ref, seq });
        const field = try arena.alloc(u8, seals.max_line - head - 1 - records.sig_hex_len);
        @memset(field, 'z');
        _ = std.fmt.bufPrint(field, "{x:0>8}", .{i}) catch unreachable;
        const line = try seals.sign(arena, owner, params, .{ .kind = .other, .word = "x-longest", .ref = ref, .seq = seq, .fields = field });
        if (line.len != seals.max_line) fatal("internal error: a line of {d}, not {d}", .{ line.len, seals.max_line });
        try lines.append(arena, line);
        try recs.append(arena, try seals.parseLine(arena, line));
    }
    const kept = try seals.normalize(arena, recs.items[0..seals.max_lines]);
    if (kept.len != seals.max_lines) fatal("internal error: kept {d}", .{kept.len});
    const state = try seals.serialize(arena, kept);
    const delta = try std.fmt.allocPrint(arena, "{s}\n", .{lines.items[seals.max_lines]});
    var over: std.ArrayList(u8) = .empty;
    for (lines.items[seals.max_lines + 1 ..]) |l| try over.print(arena, "{s}\n", .{l});

    const cwd = Io.Dir.cwd();
    const path = try std.fmt.allocPrint(arena, "{s}/seal", .{out_dir});
    try cwd.createDirPath(io, path);
    var dir = try cwd.openDir(io, path, .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = "state.bin", .data = state });
    try dir.writeFile(io, .{ .sub_path = "params.bin", .data = params });
    try dir.writeFile(io, .{ .sub_path = "delta.bin", .data = delta });
    try dir.writeFile(io, .{ .sub_path = "over.bin", .data = over.items });

    // a small one in another repository: fdev's and the node's own time, and the node's compile of the code
    const small_hive = try records.hiveParams(arena, owner.public_key.toBytes(), "mkseal-small");
    const small_params = try seals.params(arena, small_hive, owner.public_key.toBytes());
    const small_line = try seals.sign(arena, owner, small_params, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 1, .commit = c40 });
    const small_path = try std.fmt.allocPrint(arena, "{s}/small", .{out_dir});
    try cwd.createDirPath(io, small_path);
    var small = try cwd.openDir(io, small_path, .{});
    defer small.close(io);
    try small.writeFile(io, .{ .sub_path = "state.bin", .data = try std.fmt.allocPrint(arena, "{s}{s}\n", .{ seals.empty_state, small_line }) });
    try small.writeFile(io, .{ .sub_path = "params.bin", .data = small_params });

    const key = freenet.types.contractInstanceId(wasm, params);
    var b58: [64]u8 = undefined;
    std.debug.print("seal key: {s}\n  {d} lines, {d} bytes (max_state {d}); delta {d} bytes; over.bin {d} lines, {d} bytes\n", .{ freenet.types.encodeBase58(&b58, &key), kept.len, state.len, seals.max_state, delta.len, seals.max_lines, over.items.len });
    try timeCalls(io, params, state, delta, over.items);
}

fn longRef(a: Allocator, i: usize) ![]const u8 {
    const ref = try a.alloc(u8, records.max_ref_name);
    @memset(ref, 'r');
    @memcpy(ref[0.."refs/heads/".len], "refs/heads/");
    _ = std.fmt.bufPrint(ref["refs/heads/".len..][0..4], "{d:0>4}", .{i}) catch unreachable;
    if (!records.validRefName(ref)) fatal("internal error: {s}", .{ref});
    return ref;
}

/// The fastest of five runs, in microseconds: validateState, updateState with the delta and with over.bin.
fn timeCalls(io: Io, params: []const u8, state: []const u8, delta: []const u8, over: []const u8) !void {
    var validate_us: i64 = std.math.maxInt(i64);
    var update_us: i64 = std.math.maxInt(i64);
    var over_us: i64 = std.math.maxInt(i64);
    for (0..5) |_| {
        var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
        defer arena.deinit();
        var c: freenet.Contract = .{ .allocator = arena.allocator(), .parameters = params };
        var t = Io.Timestamp.now(io, .awake);
        if (try contract.validateState(&c, state, .{}) != .valid) fatal("internal error: the state doesn't validate: {s}", .{c.failure orelse ""});
        validate_us = @min(validate_us, t.untilNow(io, .awake).toMicroseconds());
        for ([_][]const u8{ delta, over }, 0..) |bytes, which| {
            var enc: freenet.bincode.Writer = .init(arena.allocator());
            try enc.int(u64, 1);
            try enc.tag(1);
            try enc.bytes(bytes);
            var updates = try freenet.Updates.init(enc.items());
            t = Io.Timestamp.now(io, .awake);
            const res = contract.updateState(&c, state, &updates) catch |err| fatal("internal error: the update fails: {t} {s}", .{ err, c.failure orelse "" });
            const us = t.untilNow(io, .awake).toMicroseconds();
            if (res.new_state.len > seals.max_state) fatal("internal error: a state past max_state", .{});
            if (which == 0) update_us = @min(update_us, us) else over_us = @min(over_us, us);
        }
    }
    std.debug.print("  native: validateState {d} µs, updateState (1 new line) {d} µs, updateState (over.bin) {d} µs\n", .{ validate_us, update_us, over_us });
}

// ---- the vectors -----------------------------------------------------------------------------

const LineVector = struct { name: []const u8, line: []const u8, ok: bool };
const MergeVector = struct { name: []const u8, lines: []const []const u8, cap: ?usize = null, out: []const []const u8 };
const SignedVector = struct { name: []const u8, params: []const u8, line: []const u8, ok: bool };
const EvidenceVector = struct { name: []const u8, text: []const u8, ok: bool, skipped: usize = 0 };
const CheckVector = struct {
    name: []const u8,
    hive: []const u8,
    keeper: []const u8,
    seal: []const u8,
    evidence: ?[]const u8 = null,
    chunk: ?[]const u8 = null,
    policy: []const u8,
    ci_jobs: []const []const u8 = &.{},
    listed: []const []const u8 = &.{},
    paths: []const []const u8 = &.{},
    rewrite: bool = false,
    maintainers: []const []const u8 = &.{},
    want: []const u8,
    verdict: ?[]const []const u8 = null,
    /// what the reader sees live (sealcheck.Live, HV-199): a listed runner's lines, the maintainers' approve lines
    live_runs: []const LiveVector = &.{},
    live_approvals: []const LiveVector = &.{},
};
const LiveVector = struct { key: []const u8, line: []const u8 };
/// A signature the strict check refuses before its equation (HV-199): the page must refuse it too,
/// whatever the browser's Ed25519 would say.
const WeakVector = struct { name: []const u8, key: []const u8, sig: []const u8, message: []const u8 };

const sig_dummy = records.repeat("5", 128);
const c40 = records.repeat("c", 40);
const b40 = records.repeat("b", 40);
const d40 = records.repeat("d", 40);
const z40 = records.repeat("0", 40);
const c64 = records.repeat("c", 64);
const e64 = records.repeat("e", 64);

fn hexOf(a: Allocator, bytes: []const u8) ![]const u8 {
    const out = try a.alloc(u8, bytes.len * 2);
    for (bytes, 0..) |x, i| _ = std.fmt.bufPrint(out[2 * i ..][0..2], "{x:0>2}", .{x}) catch unreachable;
    return out;
}

fn keyHex(a: Allocator, kp: Ed25519.KeyPair) ![]const u8 {
    return a.dupe(u8, &std.fmt.bytesToHex(kp.public_key.toBytes(), .lower));
}

fn dummy(a: Allocator, body: []const u8) ![]const u8 {
    return std.fmt.allocPrint(a, "{s} {s}", .{ body, sig_dummy });
}

fn lineCases(a: Allocator) ![]const LineVector {
    const L = LineVector;
    var out: std.ArrayList(L) = .empty;
    const cases = [_]struct { []const u8, []const u8, bool }{
        .{ "approve", "approve refs/heads/main 1 " ++ c40 ++ " yes", true },
        .{ "approve: withdrawn (no)", "approve refs/heads/main 2 " ++ c40 ++ " no", true },
        .{ "approve: all zeros", "approve refs/heads/main 2 " ++ z40 ++ " yes", false },
        .{ "approve: neither yes nor no", "approve refs/heads/main 2 " ++ c40 ++ " maybe", false },
        .{ "approve: YES", "approve refs/heads/main 2 " ++ c40 ++ " YES", false },
        .{ "approve: no yes or no", "approve refs/heads/main 1 " ++ c40, false },
        .{ "approve: a SHA-256 commit", "approve refs/heads/main 3 " ++ c64 ++ " yes", true },
        .{ "approve: a tag's ref", "approve refs/tags/v1.5.0 3 " ++ c40 ++ " yes", true },
        .{ "approve: a ref in a folder", "approve refs/heads/release/1.5 3 " ++ c40 ++ " yes", true },
        .{ "approve: a short ref", "approve main 1 " ++ c40 ++ " yes", false },
        .{ "approve: a ref with ..", "approve refs/heads/a..b 1 " ++ c40 ++ " yes", false },
        .{ "approve: seq 0", "approve refs/heads/main 0 " ++ c40 ++ " yes", false },
        .{ "approve: seq with a leading zero", "approve refs/heads/main 01 " ++ c40 ++ " yes", false },
        .{ "approve: seq 2^53 - 1", "approve refs/heads/main 9007199254740991 " ++ c40 ++ " yes", true },
        .{ "approve: seq 2^53", "approve refs/heads/main 9007199254740992 " ++ c40 ++ " yes", false },
        .{ "approve: an uppercase commit", "approve refs/heads/main 1 " ++ records.repeat("C", 40) ++ " yes", false },
        .{ "approve: a 39-digit commit", "approve refs/heads/main 1 " ++ records.repeat("c", 39) ++ " yes", false },
        .{ "approve: a field too many", "approve refs/heads/main 1 " ++ c40 ++ " yes -", false },
        .{ "seal", "seal refs/heads/main 4 " ++ c40 ++ " " ++ b40 ++ " " ++ b40 ++ " " ++ e64, true },
        .{ "seal: no base, no evidence", "seal refs/heads/main 4 " ++ c40 ++ " - " ++ d40 ++ " -", true },
        .{ "seal: SHA-256 throughout", "seal refs/heads/main 4 " ++ c64 ++ " " ++ records.repeat("b", 64) ++ " " ++ records.repeat("b", 64) ++ " -", true },
        .{ "seal: an all-zeros commit", "seal refs/heads/main 4 " ++ z40 ++ " " ++ b40 ++ " " ++ b40 ++ " -", false },
        .{ "seal: an all-zeros base", "seal refs/heads/main 4 " ++ c40 ++ " " ++ z40 ++ " " ++ b40 ++ " -", false },
        .{ "seal: an all-zeros config", "seal refs/heads/main 4 " ++ c40 ++ " " ++ b40 ++ " " ++ z40 ++ " -", false },
        .{ "seal: a SHA-256 config for a SHA-1 commit", "seal refs/heads/main 4 " ++ c40 ++ " " ++ b40 ++ " " ++ records.repeat("b", 64) ++ " -", false },
        .{ "seal: a SHA-256 base for a SHA-1 commit", "seal refs/heads/main 4 " ++ c40 ++ " " ++ records.repeat("b", 64) ++ " " ++ b40 ++ " -", false },
        .{ "seal: no config", "seal refs/heads/main 4 " ++ c40 ++ " " ++ b40 ++ " - -", false },
        .{ "seal: a 63-digit evidence", "seal refs/heads/main 4 " ++ c40 ++ " " ++ b40 ++ " " ++ b40 ++ " " ++ records.repeat("e", 63), false },
        .{ "seal: an uppercase evidence", "seal refs/heads/main 4 " ++ c40 ++ " " ++ b40 ++ " " ++ b40 ++ " " ++ records.repeat("E", 64), false },
        .{ "seal: a field missing", "seal refs/heads/main 4 " ++ c40 ++ " " ++ b40 ++ " " ++ b40, false },
        .{ "override", "override refs/heads/main 5 " ++ c40 ++ " aG90Zml4", true },
        .{ "override: no reason", "override refs/heads/main 5 " ++ c40 ++ " -", true },
        .{ "override: deleting the branch (all zeros)", "override refs/heads/main 5 " ++ z40 ++ " -", true },
        .{ "override: a reason without its padding", "override refs/heads/main 5 " ++ c40 ++ " QQ", false },
        .{ "override: a reason that isn't UTF-8", "override refs/heads/main 5 " ++ c40 ++ " /w==", false },
        .{ "override: an overlong UTF-8 reason", "override refs/heads/main 5 " ++ c40 ++ " wIA=", false },
        .{ "override: a surrogate in the reason", "override refs/heads/main 5 " ++ c40 ++ " 7aCA", false },
        .{ "override: a four-byte character (a bee)", "override refs/heads/main 5 " ++ c40 ++ " 8J+QnQ==", true },
        .{ "override: the longest reason", "override refs/heads/main 5 " ++ c40 ++ " " ++ records.repeat("A", 384), true },
        .{ "override: a reason too long", "override refs/heads/main 5 " ++ c40 ++ " " ++ records.repeat("A", 388), false },
        .{ "a kind this code doesn't know: kept", "vote refs/heads/main 5 " ++ c40, true },
        .{ "a kind this code doesn't know, no fields", "note refs/tags/v1 5", true },
        .{ "a kind this code doesn't know, any printable fields", "review-v2 refs/heads/main 5 model=x;score:9/10 {\"a\":[1]} ~", true },
        .{ "a kind called other", "other refs/heads/main 5 x", true },
        .{ "a kind's word of 32 characters", records.repeat("k", 32) ++ " refs/heads/main 5", true },
        .{ "a kind's word of 33 characters", records.repeat("k", 33) ++ " refs/heads/main 5", false },
        .{ "a kind's word with a capital", "Vote refs/heads/main 5 x", false },
        .{ "a kind's word starting with a digit", "2fa refs/heads/main 5 x", false },
        .{ "a kind's word starting with -", "-x refs/heads/main 5 x", false },
        .{ "a kind's word with _", "my_kind refs/heads/main 5 x", false },
        .{ "a kind this code doesn't know: a short ref", "vote main 5 x", false },
        .{ "a kind this code doesn't know: seq 0", "vote refs/heads/main 0 x", false },
        .{ "a kind this code doesn't know: seq with a leading zero", "vote refs/heads/main 05 x", false },
        .{ "a kind this code doesn't know: no seq", "vote refs/heads/main", false },
        .{ "a kind this code doesn't know: a byte past ASCII", "vote refs/heads/main 5 caf\xc3\xa9", false },
        .{ "a kind this code doesn't know: a control character", "vote refs/heads/main 5 a\x7fb", false },
        .{ "a kind this code doesn't know: a tab", "vote refs/heads/main 5 a\tb", false },
        .{ "a kind this code doesn't know: two spaces", "vote refs/heads/main 5 a  b", false },
        .{ "a kind this code doesn't know: a space at the end", "vote refs/heads/main 5 a ", false },
        .{ "a known kind's word with other fields", "seal refs/heads/main 4 " ++ c40, false },
        .{ "two spaces", "approve  refs/heads/main 1 " ++ c40 ++ " yes", false },
    };
    for (cases) |x| try out.append(a, .{ .name = x[0], .line = try dummy(a, x[1]), .ok = x[2] });
    try out.append(a, .{ .name = "an uppercase signature", .line = "approve refs/heads/main 1 " ++ c40 ++ " yes " ++ records.repeat("A", 128), .ok = false });
    try out.append(a, .{ .name = "a short signature", .line = "approve refs/heads/main 1 " ++ c40 ++ " yes " ++ records.repeat("5", 126), .ok = false });
    try out.append(a, .{ .name = "no signature", .line = "approve refs/heads/main 1 " ++ c40 ++ " yes", .ok = false });
    // max_line, and one byte more
    const ref = "refs/heads/main";
    const fill = seals.max_line - "x ".len - ref.len - " 5 ".len - 1 - records.sig_hex_len;
    try out.append(a, .{ .name = "a line of max_line bytes", .line = try dummy(a, try std.fmt.allocPrint(a, "x {s} 5 {s}", .{ ref, records.repeat("f", fill) })), .ok = true });
    try out.append(a, .{ .name = "a line of max_line + 1 bytes", .line = try dummy(a, try std.fmt.allocPrint(a, "x {s} 5 {s}", .{ ref, records.repeat("f", fill + 1) })), .ok = false });
    // checked here: the expectations are this file's, not the parser's
    for (out.items) |v| {
        const got = if (seals.parseLine(a, v.line)) |_| true else |_| false;
        if (got != v.ok) fatal("line vector \"{s}\": parseLine says {}", .{ v.name, got });
    }
    return out.items;
}

fn approveLine(a: Allocator, ref: []const u8, seq: u64, commit: []const u8) ![]const u8 {
    return dummy(a, try std.fmt.allocPrint(a, "approve {s} {d} {s} yes", .{ ref, seq, commit }));
}

fn withdrawLine(a: Allocator, ref: []const u8, seq: u64, commit: []const u8) ![]const u8 {
    return dummy(a, try std.fmt.allocPrint(a, "approve {s} {d} {s} no", .{ ref, seq, commit }));
}

fn otherLine(a: Allocator, word: []const u8, ref: []const u8, seq: u64) ![]const u8 {
    return dummy(a, try std.fmt.allocPrint(a, "{s} {s} {d} f{d}", .{ word, ref, seq, seq }));
}

fn sealLine(a: Allocator, ref: []const u8, seq: u64) ![]const u8 {
    return dummy(a, try std.fmt.allocPrint(a, "seal {s} {d} {s} {s} {s} -", .{ ref, seq, c40, b40, b40 }));
}

fn overrideLine(a: Allocator, ref: []const u8, seq: u64) ![]const u8 {
    return dummy(a, try std.fmt.allocPrint(a, "override {s} {d} {s} -", .{ ref, seq, c40 }));
}

fn sortedLines(a: Allocator, xs: []const []const u8) ![]const []const u8 {
    const out = try a.dupe([]const u8, xs);
    std.mem.sort([]const u8, out, {}, struct {
        fn f(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.lessThan(u8, x, y);
        }
    }.f);
    return out;
}

fn mergeCases(a: Allocator) ![]const MergeVector {
    var out: std.ArrayList(MergeVector) = .empty;
    const main_ref = "refs/heads/main";
    const rel = "refs/heads/rel";
    {
        const x = try approveLine(a, main_ref, 1, c40);
        const y = try approveLine(a, main_ref, 3, d40);
        const z = try approveLine(a, rel, 2, c40);
        try out.append(a, .{ .name = "approvals: of several commits side by side", .lines = try a.dupe([]const u8, &.{ x, y, z }), .out = try sortedLines(a, &.{ x, y, z }) });
    }
    {
        const x = try approveLine(a, main_ref, 1, c40);
        const y = try withdrawLine(a, main_ref, 2, c40);
        const z = try approveLine(a, main_ref, 1, d40);
        try out.append(a, .{ .name = "approvals: a newer line of the same commit takes its place", .lines = try a.dupe([]const u8, &.{ x, y, z }), .out = try sortedLines(a, &.{ y, z }) });
    }
    {
        const x = try approveLine(a, main_ref, 5, c40);
        const y = try withdrawLine(a, main_ref, 5, c40);
        try out.append(a, .{ .name = "approvals: a tie in seq goes to the smaller line (no before yes)", .lines = try a.dupe([]const u8, &.{ x, y }), .out = try a.dupe([]const u8, &.{y}) });
    }
    {
        var in: std.ArrayList([]const u8) = .empty;
        var kept: std.ArrayList([]const u8) = .empty;
        for (0..seals.keep_approvals + 2) |i| {
            const l = try approveLine(a, main_ref, i + 1, try std.fmt.allocPrint(a, "{x:0>40}", .{i + 1}));
            try in.append(a, l);
            if (i >= 2) try kept.append(a, l);
        }
        try out.append(a, .{ .name = "approvals: the newest 32 commits per branch stay", .lines = in.items, .out = try sortedLines(a, kept.items) });
    }
    {
        const x10 = try approveLine(a, main_ref, 10, c40);
        const w9 = try withdrawLine(a, main_ref, 9, c40);
        const d8 = try approveLine(a, main_ref, 8, d40);
        try out.append(a, .{ .name = "approvals: an older line of a commit takes none of the cap's", .lines = try a.dupe([]const u8, &.{ d8, w9, x10 }), .cap = 2, .out = try sortedLines(a, &.{ x10, d8 }) });
    }
    {
        var in: std.ArrayList([]const u8) = .empty;
        var kept: std.ArrayList([]const u8) = .empty;
        for (0..seals.keep_other + 2) |i| {
            const l = try otherLine(a, "vote", main_ref, i + 1);
            try in.append(a, l);
            if (i >= 2) try kept.append(a, l);
        }
        const n = try otherLine(a, "note", main_ref, 1);
        try in.append(a, n);
        try kept.append(a, n);
        try out.append(a, .{ .name = "a kind this code doesn't know: the newest 16 per kind and branch stay", .lines = in.items, .out = try sortedLines(a, kept.items) });
    }
    {
        const x = try approveLine(a, main_ref, 1, c40);
        try out.append(a, .{ .name = "the same line twice is kept once", .lines = try a.dupe([]const u8, &.{ x, x }), .out = try a.dupe([]const u8, &.{x}) });
    }
    {
        const x = try approveLine(a, main_ref, 1, c40);
        const y = try sealLine(a, main_ref, 2);
        const z = try overrideLine(a, main_ref, 3);
        try out.append(a, .{ .name = "kinds don't share a branch's room", .lines = try a.dupe([]const u8, &.{ z, y, x }), .out = try sortedLines(a, &.{ x, y, z }) });
    }
    {
        var in: std.ArrayList([]const u8) = .empty;
        var kept: std.ArrayList([]const u8) = .empty;
        for (0..seals.keep_seals + 2) |i| {
            const l = try sealLine(a, main_ref, i + 1);
            try in.append(a, l);
            if (i >= 2) try kept.append(a, l);
        }
        try in.append(a, try sealLine(a, rel, 1));
        try kept.append(a, in.items[in.items.len - 1]);
        try out.append(a, .{ .name = "seals: the newest 64 per branch stay", .lines = in.items, .out = try sortedLines(a, kept.items) });
    }
    {
        var in: std.ArrayList([]const u8) = .empty;
        var kept: std.ArrayList([]const u8) = .empty;
        for (0..seals.keep_overrides + 2) |i| {
            const l = try overrideLine(a, main_ref, i + 1);
            try in.append(a, l);
            if (i >= 2) try kept.append(a, l);
        }
        try out.append(a, .{ .name = "overrides: the newest 16 per branch stay", .lines = in.items, .out = try sortedLines(a, kept.items) });
    }
    {
        var in: std.ArrayList([]const u8) = .empty;
        for (0..5) |i| try in.append(a, try approveLine(a, try std.fmt.allocPrint(a, "refs/heads/b{d}", .{i}), i + 1, c40));
        try out.append(a, .{ .name = "past the cap the highest seqs stay", .lines = in.items, .cap = 3, .out = try sortedLines(a, in.items[2..]) });
    }
    {
        // a kind's room full: its next line takes none of the cap's
        var in: std.ArrayList([]const u8) = .empty;
        for (0..seals.keep_overrides) |i| try in.append(a, try overrideLine(a, main_ref, 100 + i));
        const late = try overrideLine(a, main_ref, 50);
        const r8 = try approveLine(a, rel, 8, c40);
        try in.append(a, late);
        try in.append(a, r8);
        try out.append(a, .{ .name = "a line its branch has no room for takes none of the cap's", .lines = in.items, .cap = seals.keep_overrides + 1, .out = try sortedLines(a, try std.mem.concat(a, []const u8, &.{ in.items[0..seals.keep_overrides], &.{r8} })) });
    }
    for (out.items) |v| {
        var recs: std.ArrayList(seals.Record) = .empty;
        for (v.lines) |l| try recs.append(a, try seals.parseLine(a, l));
        const kept = try seals.normalizeCapped(a, recs.items, v.cap orelse seals.max_lines);
        if (kept.len != v.out.len) fatal("merge vector \"{s}\": kept {d}, not {d}", .{ v.name, kept.len, v.out.len });
        for (kept, v.out) |k, w| if (!std.mem.eql(u8, k.line, w)) fatal("merge vector \"{s}\": kept {s}", .{ v.name, k.line });
    }
    return out.items;
}

/// Every signature the vectors hold, with its signer and the exact message signed: the JS tests'
/// stand-in for Ed25519 (JavaScriptCore has none) answers yes only to these, so web/seals.js must
/// form the same messages.
const SigVector = struct { key: []const u8, sig: []const u8, message: []const u8 };
var signatures: std.ArrayList(SigVector) = .empty;
var sig_arena: Allocator = undefined;

fn record(kp: Ed25519.KeyPair, message: []const u8, line: []const u8) ![]const u8 {
    try signatures.append(sig_arena, .{ .key = try keyHex(sig_arena, kp), .sig = line[line.len - records.sig_hex_len ..], .message = message });
    return line;
}

fn signSeal(a: Allocator, kp: Ed25519.KeyPair, p: []const u8, e: seals.Entry) ![]const u8 {
    const line = try seals.sign(a, kp, p, e);
    return record(kp, try seals.signedMessage(a, p, line[0 .. line.len - 1 - records.sig_hex_len]), line);
}

fn signRun(a: Allocator, kp: Ed25519.KeyPair, p: []const u8, r: runs.Run) ![]const u8 {
    const line = try runs.sign(a, kp, p, r);
    return record(kp, try runs.signedMessage(a, p, line[0 .. line.len - 1 - records.sig_hex_len]), line);
}

fn signProfile(a: Allocator, kp: Ed25519.KeyPair, x: profile.Profile) ![]const u8 {
    const line = try profile.sign(a, kp, x);
    const pk = kp.public_key.toBytes();
    return record(kp, try profile.signedMessage(a, &pk, line[0 .. line.len - 1 - records.sig_hex_len]), line);
}

const Keys = struct {
    owner: Ed25519.KeyPair,
    keeper: Ed25519.KeyPair,
    keeper2: Ed25519.KeyPair,
    stranger: Ed25519.KeyPair,
    r1: Ed25519.KeyPair,
    r2: Ed25519.KeyPair,
    r3: Ed25519.KeyPair,
    r4: Ed25519.KeyPair,
    p1: Ed25519.KeyPair,
    p2: Ed25519.KeyPair,

    fn init() Keys {
        const t = records.testKeyPair;
        return .{ .owner = t(1), .keeper = t(2), .keeper2 = t(3), .stranger = t(4), .r1 = t(7), .r2 = t(8), .r3 = t(9), .r4 = t(10), .p1 = t(11), .p2 = t(12) };
    }
};

fn signedCases(a: Allocator, k: Keys, hive: []const u8) ![]const SignedVector {
    const kp = try seals.params(a, hive, k.keeper.public_key.toBytes());
    const op = try seals.params(a, hive, k.owner.public_key.toBytes());
    const other = try seals.params(a, try records.hiveParams(a, k.owner.public_key.toBytes(), "other"), k.keeper.public_key.toBytes());
    const ap: seals.Entry = .{ .kind = .approve, .ref = "refs/heads/main", .seq = 1, .commit = c40 };
    const vote: seals.Entry = .{ .kind = .other, .word = "vote", .ref = "refs/heads/main", .seq = 4, .fields = "x=1" };
    const sl: seals.Entry = .{ .kind = .seal, .ref = "refs/heads/main", .seq = 2, .commit = c40, .base = b40, .config = b40, .evidence = @splat(0xee) };
    const ov: seals.Entry = .{ .kind = .override, .ref = "refs/heads/main", .seq = 3, .commit = c40, .reason = "aG90Zml4" };
    const out = [_]SignedVector{
        .{ .name = "a keeper's approval, in their contract", .params = try hexOf(a, kp), .line = try signSeal(a, k.keeper, kp, ap), .ok = true },
        .{ .name = "a keeper's approval, read as the owner's", .params = try hexOf(a, op), .line = try signSeal(a, k.keeper, kp, ap), .ok = false },
        .{ .name = "a keeper's seal, in their contract", .params = try hexOf(a, kp), .line = try signSeal(a, k.keeper, kp, sl), .ok = true },
        .{ .name = "a keeper's seal, read in another repository", .params = try hexOf(a, other), .line = try signSeal(a, k.keeper, kp, sl), .ok = false },
        .{ .name = "the owner's override, in their contract", .params = try hexOf(a, op), .line = try signSeal(a, k.owner, op, ov), .ok = true },
        .{ .name = "a keeper's override, in their contract: only the owner overrides", .params = try hexOf(a, kp), .line = try signSeal(a, k.keeper, kp, ov), .ok = false },
        .{ .name = "a stranger's approval in a keeper's contract", .params = try hexOf(a, kp), .line = try signSeal(a, k.stranger, kp, ap), .ok = false },
        .{ .name = "a keeper's withdrawal, in their contract", .params = try hexOf(a, kp), .line = try signSeal(a, k.keeper, kp, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 5, .commit = c40, .withdrawn = true }), .ok = true },
        .{ .name = "a keeper's line of a kind this code doesn't know, in their contract", .params = try hexOf(a, kp), .line = try signSeal(a, k.keeper, kp, vote), .ok = true },
        .{ .name = "a keeper's line of a kind this code doesn't know, read as the owner's", .params = try hexOf(a, op), .line = try signSeal(a, k.keeper, kp, vote), .ok = false },
    };
    for (out) |v| {
        const p = try a.alloc(u8, v.params.len / 2);
        _ = try std.fmt.hexToBytes(p, v.params);
        if (try seals.verify(a, p, try seals.parseLine(a, v.line)) != v.ok) fatal("signed vector \"{s}\"", .{v.name});
    }
    return a.dupe(SignedVector, &out);
}

/// The test keys' signed lines, for evidence and checks.
const Maker = struct {
    a: Allocator,
    k: Keys,
    hive: []const u8,

    fn run(m: Maker, kp: Ed25519.KeyPair, commit: []const u8, job: []const u8, platform: []const u8, status: runs.Status, seq: u64) ![]const u8 {
        const p = try runs.params(m.a, m.hive, kp.public_key.toBytes());
        const started: u64 = if (status == .queued) 0 else 1000;
        const ended: u64 = if (status == .queued or status == .running) 0 else 1060;
        return signRun(m.a, kp, p, .{ .commit = commit, .job = job, .platform = platform, .seq = seq, .status = status, .started = started, .ended = ended });
    }

    fn approve(m: Maker, kp: Ed25519.KeyPair, ref: []const u8, commit: []const u8) ![]const u8 {
        return m.approveAt(kp, ref, commit, 100, false);
    }

    fn approveAt(m: Maker, kp: Ed25519.KeyPair, ref: []const u8, commit: []const u8, seq: u64, withdrawn: bool) ![]const u8 {
        const p = try seals.params(m.a, m.hive, kp.public_key.toBytes());
        return signSeal(m.a, kp, p, .{ .kind = .approve, .ref = ref, .seq = seq, .commit = commit, .withdrawn = withdrawn });
    }

    fn withdraw(m: Maker, kp: Ed25519.KeyPair, ref: []const u8, commit: []const u8) ![]const u8 {
        const p = try seals.params(m.a, m.hive, kp.public_key.toBytes());
        return signSeal(m.a, kp, p, .{ .kind = .approve, .ref = ref, .seq = 101, .commit = commit, .withdrawn = true });
    }

    fn profileLine(m: Maker, kp: Ed25519.KeyPair, json: []const u8) ![]const u8 {
        const b64 = try m.a.alloc(u8, std.base64.standard.Encoder.calcSize(json.len));
        _ = std.base64.standard.Encoder.encode(b64, json);
        return signProfile(m.a, kp, .{ .version = 1, .about = b64 });
    }

    /// A runner's card naming its owner.
    fn card(m: Maker, runner: Ed25519.KeyPair, owner: Ed25519.KeyPair) ![]const u8 {
        return m.profileLine(runner, try std.fmt.allocPrint(m.a, "{{\"runner\":{{\"owner\":\"{s}\",\"label\":\"ci\"}}}}", .{try keyHex(m.a, owner)}));
    }

    /// A person listing runners.
    fn lists(m: Maker, person: Ed25519.KeyPair, runner_hexes: []const []const u8) ![]const u8 {
        var w: std.Io.Writer.Allocating = .init(m.a);
        try w.writer.writeAll("{\"name\":\"p\",\"runners\":[");
        for (runner_hexes, 0..) |r, i| try w.writer.print("{s}\"{s}\"", .{ if (i > 0) "," else "", r });
        try w.writer.writeAll("]}");
        return m.profileLine(person, w.written());
    }

    /// A seal naming `evidence`'s chunk: the BLAKE3 of the chunk state holding it (sealcheck.chunkOf).
    fn seal(m: Maker, kp: Ed25519.KeyPair, commit: []const u8, evidence: ?[]const u8) ![]const u8 {
        return m.sealNaming(kp, commit, if (evidence) |e| (try sealcheck.chunkOf(m.a, e)).id else null);
    }

    fn sealNaming(m: Maker, kp: Ed25519.KeyPair, commit: []const u8, id: ?[32]u8) ![]const u8 {
        const p = try seals.params(m.a, m.hive, kp.public_key.toBytes());
        return signSeal(m.a, kp, p, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 200, .commit = commit, .base = b40, .config = b40, .evidence = id });
    }
};

fn blake(bytes: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(bytes, &out, .{});
    return out;
}

fn evidenceText(a: Allocator, commit: []const u8, items: []const sealcheck.Item) ![]const u8 {
    return sealcheck.write(a, .{ .ref = "refs/heads/main", .commit = commit, .base = b40, .config = b40 }, items) catch |e| fatal("evidence: {t}", .{e});
}

fn item(kind: sealcheck.Kind, kp: Ed25519.KeyPair, line: []const u8) sealcheck.Item {
    return .{ .kind = kind, .key = kp.public_key.toBytes(), .line = line };
}

fn evidenceCases(a: Allocator, m: Maker) ![]const EvidenceVector {
    const k = m.k;
    const run1 = try m.run(k.r1, c40, "test", "linux-arm64", .passed, 1);
    const ap = try m.approve(k.keeper, "refs/heads/main", c40);
    const pr = try m.card(k.r1, k.p1);
    const good = try evidenceText(a, c40, &.{ item(.run, k.r1, run1), item(.approve, k.keeper, ap), item(.profile, k.r1, pr) });
    const head = "hive-v1 evidence\nstep refs/heads/main " ++ c40 ++ " " ++ b40 ++ " " ++ b40 ++ "\n";
    const run_item = try std.fmt.allocPrint(a, "run {s} {s}\n", .{ try keyHex(a, k.r1), run1 });
    const ap_item = try std.fmt.allocPrint(a, "approve {s} {s}\n", .{ try keyHex(a, k.keeper), ap });
    const out = [_]EvidenceVector{
        .{ .name = "only the step", .text = head, .ok = true },
        .{ .name = "no base", .text = "hive-v1 evidence\nstep refs/heads/main " ++ c40 ++ " - " ++ b40 ++ "\n", .ok = true },
        .{ .name = "a run, an approval and a profile, sorted", .text = good, .ok = true },
        .{ .name = "items out of order", .text = try std.mem.concat(a, u8, &.{ head, run_item, ap_item }), .ok = false },
        .{ .name = "an item twice", .text = try std.mem.concat(a, u8, &.{ head, run_item, run_item }), .ok = false },
        .{ .name = "an item of a kind this reader doesn't know: skipped", .text = try std.mem.concat(a, u8, &.{ head, "cert-v2 anything at all\n", run_item }), .ok = true, .skipped = 1 },
        .{ .name = "an item whose kind isn't a word", .text = try std.mem.concat(a, u8, &.{ head, "Cert anything\n" }), .ok = false },
        .{ .name = "no step", .text = "hive-v1 evidence\n", .ok = false },
        .{ .name = "a step with an all-zeros commit", .text = "hive-v1 evidence\nstep refs/heads/main " ++ z40 ++ " " ++ b40 ++ " " ++ b40 ++ "\n", .ok = false },
        .{ .name = "a step with a field too many", .text = "hive-v1 evidence\nstep refs/heads/main " ++ c40 ++ " " ++ b40 ++ " " ++ b40 ++ " -\n", .ok = false },
        .{ .name = "no final newline", .text = head[0 .. head.len - 1], .ok = false },
        .{ .name = "another header", .text = "hive-v2 evidence\nstep refs/heads/main " ++ c40 ++ " " ++ b40 ++ " " ++ b40 ++ "\n", .ok = false },
        .{ .name = "a run item with an uppercase key", .text = try std.mem.concat(a, u8, &.{ head, "run ", records.repeat("A", 64), " ", run1, "\n" }), .ok = false },
        .{ .name = "a run item that isn't a run's line", .text = try std.mem.concat(a, u8, &.{ head, "run ", try keyHex(a, k.r1), " ", ap, "\n" }), .ok = false },
        .{ .name = "an approve item holding a seal's line", .text = try std.mem.concat(a, u8, &.{ head, "approve ", try keyHex(a, k.keeper), " ", try m.seal(k.keeper, c40, null), "\n" }), .ok = false },
        .{ .name = "an approve item that withdraws", .text = try std.mem.concat(a, u8, &.{ head, "approve ", try keyHex(a, k.keeper), " ", try m.withdraw(k.keeper, "refs/heads/main", c40), "\n" }), .ok = false },
        .{ .name = "a byte past ASCII in an item of a kind this reader doesn't know", .text = try std.mem.concat(a, u8, &.{ head, "cert caf\xc3\xa9\n" }), .ok = false },
        .{ .name = "a lone byte past ASCII", .text = try std.mem.concat(a, u8, &.{ head, "cert \xfe\n" }), .ok = false },
        .{ .name = "a tab", .text = try std.mem.concat(a, u8, &.{ head, "cert a\tb\n" }), .ok = false },
        .{ .name = "a carriage return", .text = try std.mem.concat(a, u8, &.{ head, "cert a\r\n" }), .ok = false },
    };
    for (out) |v| {
        const got = if (sealcheck.parse(a, v.text)) |e| e.skipped == v.skipped else |_| false;
        if (got != v.ok) fatal("evidence vector \"{s}\"", .{v.name});
    }
    return a.dupe(EvidenceVector, &out);
}

const default_policy =
    \\rule docs/**
    \\  passes: 1
    \\rule src/**
    \\  passes: 2 independent
    \\  maintainers: 2
    \\rule *
    \\  passes: 1
    \\  maintainers: 1
    \\
;

fn checkCases(a: Allocator, m: Maker) ![]const CheckVector {
    const k = m.k;
    const hx = struct {
        fn f(al: Allocator, kp: Ed25519.KeyPair) []const u8 {
            return keyHex(al, kp) catch unreachable;
        }
    }.f;
    const hive_hex = try hexOf(a, m.hive);
    const listed = try a.dupe([]const u8, &.{ hx(a, k.r1), hx(a, k.r2), hx(a, k.r3) });
    const maint = try a.dupe([]const u8, &.{ hx(a, k.owner), hx(a, k.keeper), hx(a, k.keeper2) });
    const jobs: []const []const u8 = &.{"test"};
    const r1p = try m.run(k.r1, c40, "test", "linux-arm64", .passed, 1);
    const r2p = try m.run(k.r2, c40, "test", "linux-arm64", .passed, 1);
    const r3p = try m.run(k.r3, c40, "test", "linux-arm64", .passed, 1);
    const r4p = try m.run(k.r4, c40, "test", "linux-arm64", .passed, 1);
    const links = [_]sealcheck.Item{
        item(.profile, k.r1, try m.card(k.r1, k.p1)),
        item(.profile, k.p1, try m.lists(k.p1, &.{hx(a, k.r1)})),
        item(.profile, k.r2, try m.card(k.r2, k.p2)),
        item(.profile, k.p2, try m.lists(k.p2, &.{hx(a, k.r2)})),
    };
    const apK = item(.approve, k.keeper, try m.approve(k.keeper, "refs/heads/main", c40));
    const apK2 = item(.approve, k.keeper2, try m.approve(k.keeper2, "refs/heads/main", c40));

    var out: std.ArrayList(CheckVector) = .empty;
    const Case = struct {
        name: []const u8,
        items: ?[]const sealcheck.Item,
        paths: []const []const u8,
        want: []const u8,
        policy: []const u8 = default_policy,
        rewrite: bool = false,
        seal: ?[]const u8 = null,
        /// other evidence text given than the items' (its chunk built from it)
        evidence: ?[]const u8 = null,
        /// the seal names the chunk of what's given, not the items'
        names_given: bool = false,
        /// a chunk state given as it is (not built from a text)
        chunk: ?[]const u8 = null,
        give_evidence: bool = true,
        /// live lines (HV-199): runs, approvals
        live_runs: []const sealcheck.Item = &.{},
        live_approvals: []const sealcheck.Item = &.{},
    };
    // HV-199: profile JSON as both readers take it (a key given twice: the last; not UTF-8, a lone
    // surrogate, a byte-order mark: unreadable, so the runner isn't linked)
    const p1hex = hx(a, k.p1);
    const p2hex = hx(a, k.p2);
    const cardJson = struct {
        fn f(mk: Maker, runner: Ed25519.KeyPair, json: []const u8) sealcheck.Item {
            return item(.profile, runner, mk.profileLine(runner, json) catch |e| fatal("profile: {t}", .{e}));
        }
    }.f;
    const r1_r3 = [_]sealcheck.Item{ item(.run, k.r1, r1p), item(.run, k.r3, r3p), apK, apK2, links[1] };
    const withCard = struct {
        fn f(al: Allocator, base: []const sealcheck.Item, c: sealcheck.Item) []const sealcheck.Item {
            return std.mem.concat(al, sealcheck.Item, &.{ base, &.{c} }) catch unreachable;
        }
    }.f;
    const dup_last = cardJson(m, k.r1, try std.fmt.allocPrint(a, "{{\"runner\":{{\"owner\":\"{s}\"}},\"runner\":{{\"owner\":\"{s}\",\"label\":\"ci\"}}}}", .{ p2hex, p1hex }));
    const dup_first = cardJson(m, k.r1, try std.fmt.allocPrint(a, "{{\"runner\":{{\"owner\":\"{s}\"}},\"runner\":{{\"owner\":\"{s}\",\"label\":\"ci\"}}}}", .{ p1hex, p2hex }));
    const not_utf8 = cardJson(m, k.r1, try std.fmt.allocPrint(a, "{{\"runner\":{{\"owner\":\"{s}\",\"label\":\"c\xffi\"}}}}", .{p1hex}));
    const lone = cardJson(m, k.r1, try std.fmt.allocPrint(a, "{{\"runner\":{{\"owner\":\"{s}\",\"label\":\"c\\ud800i\"}}}}", .{p1hex}));
    const pair = cardJson(m, k.r1, try std.fmt.allocPrint(a, "{{\"runner\":{{\"owner\":\"{s}\",\"label\":\"c\\ud83d\\ude00i\"}}}}", .{p1hex}));
    const bom = cardJson(m, k.r1, try std.fmt.allocPrint(a, "\xef\xbb\xbf{{\"runner\":{{\"owner\":\"{s}\",\"label\":\"ci\"}}}}", .{p1hex}));
    // HV-199: live lines
    const r1fail2 = item(.run, k.r1, try m.run(k.r1, c40, "test", "linux-arm64", .failed, 2));
    const r1other2 = item(.run, k.r1, try m.run(k.r1, c40, "test", "linux-x86_64", .failed, 2));
    const r1running2 = item(.run, k.r1, try m.run(k.r1, c40, "test", "linux-arm64", .running, 2));
    const r1pass2 = item(.run, k.r1, try m.run(k.r1, c40, "test", "linux-arm64", .passed, 2));
    const r4fail = item(.run, k.r4, try m.run(k.r4, c40, "test", "linux-arm64", .failed, 2));
    const r1fail1 = item(.run, k.r1, try m.run(k.r1, c40, "test", "linux-arm64", .failed, 1));
    const kNo101 = item(.approve, k.keeper, try m.approveAt(k.keeper, "refs/heads/main", c40, 101, true));
    const kYes102 = item(.approve, k.keeper, try m.approveAt(k.keeper, "refs/heads/main", c40, 102, false));
    const kNo99 = item(.approve, k.keeper, try m.approveAt(k.keeper, "refs/heads/main", c40, 99, true));
    const kNoOther = item(.approve, k.keeper, try m.approveAt(k.keeper, "refs/heads/main", d40, 105, true));
    const live_unmet = "newer results or a withdrawn approval don't meet the policy";
    const two_linked = try std.mem.concat(a, sealcheck.Item, &.{ &.{ item(.run, k.r1, r1p), item(.run, k.r2, r2p), apK, apK2 }, &links });
    // the ninth runner a person lists isn't linked
    var nine: std.ArrayList([]const u8) = .empty;
    for (0..8) |i| try nine.append(a, try std.fmt.allocPrint(a, "{x:0>64}", .{i + 1}));
    try nine.append(a, hx(a, k.r1));
    const cases = [_]Case{
        .{ .name = "a docs change: one pass from a listed runner", .items = &.{item(.run, k.r1, r1p)}, .paths = &.{"docs/a.md"}, .want = "ok" },
        .{ .name = "a change that needs nothing, and no evidence", .items = null, .paths = &.{"docs/a.md"}, .policy = "rule *\n", .want = "ok" },
        .{ .name = "no evidence, but the change needs a pass", .items = null, .paths = &.{"docs/a.md"}, .want = "its evidence doesn't meet the policy" },
        .{ .name = "a src change: two passes of two owners, two maintainers", .items = two_linked, .paths = &.{"src/x.zig"}, .want = "ok" },
        .{ .name = "a src change: a linked runner and an unlinked one are two owners", .items = &.{ item(.run, k.r1, r1p), item(.run, k.r3, r3p), apK, apK2, links[0], links[1] }, .paths = &.{"src/x.zig"}, .want = "ok" },
        .{ .name = "a src change: no profiles, so both runners are one owner (unlinked)", .items = &.{ item(.run, k.r1, r1p), item(.run, k.r2, r2p), apK, apK2 }, .paths = &.{"src/x.zig"}, .want = "its evidence doesn't meet the policy" },
        .{ .name = "the ninth runner a person lists isn't linked", .items = &.{ item(.run, k.r1, r1p), item(.run, k.r3, r3p), apK, apK2, links[0], item(.profile, k.p1, try m.lists(k.p1, nine.items)) }, .paths = &.{"src/x.zig"}, .want = "its evidence doesn't meet the policy" },
        .{ .name = "a runner .hive/ci doesn't list counts for nothing", .items = &.{item(.run, k.r4, r4p)}, .paths = &.{"docs/a.md"}, .want = "its evidence doesn't meet the policy" },
        .{ .name = "a failure on another platform: no pass", .items = &.{ item(.run, k.r1, r1p), item(.run, k.r1, try m.run(k.r1, c40, "test", "linux-x86_64", .failed, 2)) }, .paths = &.{"docs/a.md"}, .want = "its evidence doesn't meet the policy" },
        .{ .name = "a re-run: the newest line of a run wins", .items = &.{ item(.run, k.r1, try m.run(k.r1, c40, "test", "linux-arm64", .failed, 1)), item(.run, k.r1, try m.run(k.r1, c40, "test", "linux-arm64", .passed, 2)) }, .paths = &.{"docs/a.md"}, .want = "ok" },
        .{ .name = "an approval by a key that isn't a maintainer counts for nothing", .items = &.{ item(.run, k.r1, r1p), item(.approve, k.stranger, try m.approve(k.stranger, "refs/heads/main", c40)) }, .paths = &.{"README.md"}, .want = "its evidence doesn't meet the policy" },
        .{ .name = "a maintainer's approval", .items = &.{ item(.run, k.r1, r1p), apK }, .paths = &.{"README.md"}, .want = "ok" },
        .{ .name = "an approval of another commit", .items = &.{ item(.run, k.r1, r1p), item(.approve, k.keeper, try m.approve(k.keeper, "refs/heads/main", d40)) }, .paths = &.{"README.md"}, .want = "an approval in its evidence is of another commit or branch" },
        .{ .name = "an approval for another branch", .items = &.{ item(.run, k.r1, r1p), item(.approve, k.keeper, try m.approve(k.keeper, "refs/heads/dev", c40)) }, .paths = &.{"README.md"}, .want = "an approval in its evidence is of another commit or branch" },
        .{ .name = "a run of another commit", .items = &.{item(.run, k.r1, try m.run(k.r1, d40, "test", "linux-arm64", .passed, 1))}, .paths = &.{"docs/a.md"}, .want = "a run in its evidence is of another commit" },
        .{ .name = "a run signed by another runner", .items = &.{item(.run, k.r1, r2p)}, .paths = &.{"docs/a.md"}, .want = "a run in its evidence isn't signed by its runner" },
        .{ .name = "a profile signed by another key", .items = &.{ item(.run, k.r1, r1p), item(.profile, k.r1, try m.card(k.r2, k.p1)) }, .paths = &.{"docs/a.md"}, .want = "a profile in its evidence isn't signed by its key" },
        .{ .name = "an approval signed by another keeper", .items = &.{ item(.run, k.r1, r1p), item(.approve, k.keeper, apK2.line) }, .paths = &.{"README.md"}, .want = "an approval in its evidence isn't signed by its keeper" },
        .{ .name = "a change to .hive takes the strictest rule", .items = two_linked, .paths = &.{".hive/ci"}, .want = "ok" },
        .{ .name = "a rewrite takes the strictest rule", .items = &.{ item(.run, k.r1, r1p), apK }, .paths = &.{"docs/a.md"}, .rewrite = true, .want = "its evidence doesn't meet the policy" },
        .{ .name = "a policy with nothing to go by: two maintainers", .items = &.{ apK, apK2 }, .paths = &.{"docs/a.md"}, .policy = "branches: main\n", .want = "ok" },
        .{ .name = "evidence named but not given", .items = &.{item(.run, k.r1, r1p)}, .paths = &.{"docs/a.md"}, .give_evidence = false, .want = "its evidence wasn't given" },
        .{ .name = "evidence of another step", .items = &.{item(.run, k.r1, r1p)}, .paths = &.{"docs/a.md"}, .evidence = try evidenceText(a, d40, &.{}), .names_given = true, .want = "its evidence is another step's" },
        .{ .name = "evidence that isn't evidence", .items = &.{item(.run, k.r1, r1p)}, .paths = &.{"docs/a.md"}, .evidence = "hello\n", .names_given = true, .want = "its evidence isn't evidence" },
        .{ .name = "evidence with a byte past ASCII", .items = &.{item(.run, k.r1, r1p)}, .paths = &.{"docs/a.md"}, .evidence = try std.mem.concat(a, u8, &.{ try evidenceText(a, c40, &.{item(.run, k.r1, r1p)}), "zz caf\xc3\xa9\n" }), .names_given = true, .want = "its evidence isn't evidence" },
        .{ .name = "evidence that isn't the chunk the seal names", .items = &.{item(.run, k.r1, r1p)}, .paths = &.{"docs/a.md"}, .evidence = try evidenceText(a, c40, &.{}), .want = "its evidence isn't the chunk it names" },
        .{ .name = "the evidence's text named by its own hash, not its chunk's", .items = &.{item(.run, k.r1, r1p)}, .paths = &.{"docs/a.md"}, .chunk = "raw", .want = "its evidence isn't a chunk" },
        .{ .name = "a seal signed by another keeper", .items = &.{item(.run, k.r1, r1p)}, .paths = &.{"docs/a.md"}, .seal = "keeper2", .want = "its signature doesn't check" },
        .{ .name = "an approval's line, not a seal's", .items = null, .paths = &.{"docs/a.md"}, .seal = "approve", .want = "not a seal's line" },
        // HV-199: profile JSON
        .{ .name = "profile JSON: a key given twice, the last links the runner", .items = withCard(a, &r1_r3, dup_last), .paths = &.{"src/x.zig"}, .want = "ok" },
        .{ .name = "profile JSON: a key given twice, the last names someone who doesn't list it", .items = withCard(a, &r1_r3, dup_first), .paths = &.{"src/x.zig"}, .want = "its evidence doesn't meet the policy" },
        .{ .name = "profile JSON: a byte that isn't UTF-8 makes it unreadable", .items = withCard(a, &r1_r3, not_utf8), .paths = &.{"src/x.zig"}, .want = "its evidence doesn't meet the policy" },
        .{ .name = "profile JSON: a lone surrogate escape makes it unreadable", .items = withCard(a, &r1_r3, lone), .paths = &.{"src/x.zig"}, .want = "its evidence doesn't meet the policy" },
        .{ .name = "profile JSON: an escaped surrogate pair is fine", .items = withCard(a, &r1_r3, pair), .paths = &.{"src/x.zig"}, .want = "ok" },
        .{ .name = "profile JSON: a byte-order mark makes it unreadable", .items = withCard(a, &r1_r3, bom), .paths = &.{"src/x.zig"}, .want = "its evidence doesn't meet the policy" },
        // HV-199: what's live
        .{ .name = "live: the same run failed since", .items = &.{item(.run, k.r1, r1p)}, .paths = &.{"docs/a.md"}, .live_runs = &.{ item(.run, k.r1, r1p), r1fail2 }, .want = live_unmet },
        .{ .name = "live: a failure on another platform since", .items = &.{item(.run, k.r1, r1p)}, .paths = &.{"docs/a.md"}, .live_runs = &.{r1other2}, .want = live_unmet },
        .{ .name = "live: a re-run under way takes nothing away", .items = &.{item(.run, k.r1, r1p)}, .paths = &.{"docs/a.md"}, .live_runs = &.{r1running2}, .want = "ok" },
        .{ .name = "live: an older line than the evidence's changes nothing", .items = &.{r1pass2}, .paths = &.{"docs/a.md"}, .live_runs = &.{r1fail1}, .want = "ok" },
        .{ .name = "live: a pass since doesn't make up for the evidence", .items = &.{r1fail1}, .paths = &.{"docs/a.md"}, .live_runs = &.{r1pass2}, .want = "its evidence doesn't meet the policy" },
        .{ .name = "live: a runner .hive/ci doesn't list changes nothing", .items = &.{item(.run, k.r1, r1p)}, .paths = &.{"docs/a.md"}, .live_runs = &.{r4fail}, .want = "ok" },
        .{ .name = "live: an approval withdrawn since", .items = &.{ item(.run, k.r1, r1p), apK }, .paths = &.{"README.md"}, .live_approvals = &.{ apK, kNo101 }, .want = live_unmet },
        .{ .name = "live: an approval withdrawn and given again", .items = &.{ item(.run, k.r1, r1p), apK }, .paths = &.{"README.md"}, .live_approvals = &.{ kNo101, kYes102 }, .want = "ok" },
        .{ .name = "live: a withdrawal older than the approval copied", .items = &.{ item(.run, k.r1, r1p), apK }, .paths = &.{"README.md"}, .live_approvals = &.{kNo99}, .want = "ok" },
        .{ .name = "live: a withdrawal of another commit", .items = &.{ item(.run, k.r1, r1p), apK }, .paths = &.{"README.md"}, .live_approvals = &.{kNoOther}, .want = "ok" },
    };
    for (cases) |cs| {
        const ev: ?[]const u8 = if (cs.items) |its| try evidenceText(a, c40, its) else null;
        // a state that isn't a chunk: the evidence's text itself, named by its BLAKE3
        const raw_chunk: ?[]const u8 = if (cs.chunk != null) ev.? else null;
        // the seal names the evidence it was made with (or what's given); a vector may then give other text
        var seal_line = if (raw_chunk) |x| try m.sealNaming(k.keeper, c40, blake(x)) else if (cs.names_given) try m.seal(k.keeper, c40, cs.evidence) else try m.seal(k.keeper, c40, ev);
        if (cs.seal) |which| {
            if (std.mem.eql(u8, which, "keeper2")) {
                // signed by keeper2 in keeper's params: checked as keeper's
                const p = try seals.params(a, m.hive, k.keeper.public_key.toBytes());
                seal_line = try signSeal(a, k.keeper2, p, (try seals.parseLine(a, seal_line)).entry);
            } else seal_line = apK.line;
        }
        const given: ?[]const u8 = if (!cs.give_evidence or raw_chunk != null) null else cs.evidence orelse ev;
        var v: CheckVector = .{
            .name = cs.name,
            .hive = hive_hex,
            .keeper = hx(a, k.keeper),
            .seal = seal_line,
            .evidence = given,
            .chunk = if (raw_chunk) |x| try hexOf(a, x) else null,
            .policy = cs.policy,
            .ci_jobs = jobs,
            .listed = listed,
            .paths = cs.paths,
            .rewrite = cs.rewrite,
            .maintainers = maint,
            .want = cs.want,
            .live_runs = try liveVectors(a, cs.live_runs),
            .live_approvals = try liveVectors(a, cs.live_approvals),
        };
        var live_runs: std.ArrayList(sealcheck.LiveRun) = .empty;
        for (cs.live_runs) |x| try live_runs.append(a, .{ .runner = x.key, .rec = try runs.parseLine(a, x.line) });
        var live_aps: std.ArrayList(sealcheck.LiveApproval) = .empty;
        for (cs.live_approvals) |x| try live_aps.append(a, .{ .keeper = x.key, .rec = try seals.parseLine(a, x.line) });
        // checked here with the Zig code: the expected result is this file's
        const r = try sealcheck.check(a, .{
            .hive = m.hive,
            .keeper = k.keeper.public_key.toBytes(),
            .seal = v.seal,
            .chunk = try sealcheck.chunkFor(a, v.evidence, v.chunk),
            .policy = try policy.parse(a, v.policy),
            .ci_jobs = v.ci_jobs,
            .listed = try keysOf(a, v.listed),
            .paths = v.paths,
            .rewrite = v.rewrite,
            .maintainers = try keysOf(a, v.maintainers),
            .live = .{ .runs = live_runs.items, .approvals = live_aps.items },
        });
        const got = if (r.ok) "ok" else r.why;
        if (!std.mem.eql(u8, got, cs.want)) fatal("check vector \"{s}\": {s}", .{ cs.name, got });
        if (r.verdict) |vd| v.verdict = try policy.verdictText(a, vd);
        try out.append(a, v);
    }
    return out.items;
}

fn liveVectors(a: Allocator, items: []const sealcheck.Item) ![]const LiveVector {
    const out = try a.alloc(LiveVector, items.len);
    for (items, out) |x, *v| v.* = .{ .key = try a.dupe(u8, &std.fmt.bytesToHex(x.key, .lower)), .line = x.line };
    return out;
}

fn hexBytes(comptime n: usize, comptime text: []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

/// HV-199: signatures verifyStrict refuses before its equation, each with a real key and message
/// where the case doesn't swap them. Checked here: each fails.
fn weakCases(a: Allocator, m: Maker) ![]const WeakVector {
    const kp = m.k.keeper;
    const p = try seals.params(a, m.hive, kp.public_key.toBytes());
    const line = try seals.sign(a, kp, p, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 7, .commit = c40 });
    const msg = try seals.signedMessage(a, p, line[0 .. line.len - 1 - records.sig_hex_len]);
    var good: [64]u8 = undefined;
    _ = try std.fmt.hexToBytes(&good, line[line.len - records.sig_hex_len ..]);
    const key = kp.public_key.toBytes();
    ed25519.verifyStrict(good, key, &.{msg}) catch fatal("the good signature", .{});
    // 2^255 - 19 (p), little-endian
    const p_le = hexBytes(32, "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f");
    // the group's order L, little-endian
    const l_le = hexBytes(32, "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
    const identity = hexBytes(32, "0100000000000000000000000000000000000000000000000000000000000000");
    const minus_one = hexBytes(32, "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"); // y = p - 1: (0, -1), order 2
    const x0_sign = hexBytes(32, "0100000000000000000000000000000000000000000000000000000000000080"); // y = 1, x = 0 with the sign bit
    const order8a = hexBytes(32, "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"); // of order 8
    const order8b = hexBytes(32, "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"); // of order 8
    const off_curve = hexBytes(32, "0200000000000000000000000000000000000000000000000000000000000000"); // y = 2: no x
    const Case = struct { name: []const u8, key: [32]u8, sig: [64]u8 };
    const with = struct {
        fn r(g: [64]u8, x: [32]u8) [64]u8 {
            var o = g;
            o[0..32].* = x;
            return o;
        }
        fn s(g: [64]u8, x: [32]u8) [64]u8 {
            var o = g;
            o[32..64].* = x;
            return o;
        }
    };
    var s_plus_l = good;
    {
        // S + L: the same scalar mod L, not canonical
        var carry: u16 = 0;
        for (0..32) |i| {
            const sum: u16 = @as(u16, good[32 + i]) + l_le[i] + carry;
            s_plus_l[32 + i] = @truncate(sum);
            carry = sum >> 8;
        }
    }
    const cases = [_]Case{
        .{ .name = "S is L", .key = key, .sig = with.s(good, l_le) },
        .{ .name = "S plus L (the same scalar, not canonical)", .key = key, .sig = s_plus_l },
        .{ .name = "a key with y = p (not canonical)", .key = p_le, .sig = good },
        .{ .name = "the identity as the key", .key = identity, .sig = good },
        .{ .name = "the point of order 2 as the key", .key = minus_one, .sig = good },
        .{ .name = "a key with x = 0 and the sign bit set", .key = x0_sign, .sig = good },
        .{ .name = "a key of order 8", .key = order8a, .sig = good },
        .{ .name = "another key of order 8", .key = order8b, .sig = good },
        .{ .name = "a key off the curve", .key = off_curve, .sig = good },
        .{ .name = "R with y = p (not canonical)", .key = key, .sig = with.r(good, p_le) },
        .{ .name = "R the identity", .key = key, .sig = with.r(good, identity) },
        .{ .name = "R the point of order 2", .key = key, .sig = with.r(good, minus_one) },
        .{ .name = "R off the curve", .key = key, .sig = with.r(good, off_curve) },
        .{ .name = "R with x = 0 and the sign bit set", .key = key, .sig = with.r(good, x0_sign) },
    };
    var out: std.ArrayList(WeakVector) = .empty;
    for (cases) |c| {
        if (ed25519.verifyStrict(c.sig, c.key, &.{msg})) fatal("weak vector \"{s}\" verifies", .{c.name}) else |_| {}
        try out.append(a, .{ .name = c.name, .key = try a.dupe(u8, &std.fmt.bytesToHex(c.key, .lower)), .sig = try a.dupe(u8, &std.fmt.bytesToHex(c.sig, .lower)), .message = msg });
    }
    // the good one last, as a control (and listed for the stand-in WebCrypto)
    try out.append(a, .{ .name = "the good signature", .key = try a.dupe(u8, &std.fmt.bytesToHex(key, .lower)), .sig = try a.dupe(u8, &std.fmt.bytesToHex(good, .lower)), .message = msg });
    return out.items;
}

fn keysOf(a: Allocator, list: []const []const u8) ![]const Key {
    const out = try a.alloc(Key, list.len);
    for (list, out) |s, *x| _ = try std.fmt.hexToBytes(x, s);
    return out;
}

fn vectors(arena: Allocator, io: Io, out_path: []const u8) !void {
    const k: Keys = .init();
    const hive = try records.hiveParams(arena, k.owner.public_key.toBytes(), "hive");
    const m: Maker = .{ .a = arena, .k = k, .hive = hive };
    sig_arena = arena;
    const all = .{
        .lines = try lineCases(arena),
        .merges = try mergeCases(arena),
        .signed = try signedCases(arena, k, hive),
        .evidence = try evidenceCases(arena, m),
        .checks = try checkCases(arena, m),
        .weak = try weakCases(arena, m),
        .signatures = signatures.items,
    };
    const text = try std.fmt.allocPrint(arena, "{f}\n", .{std.json.fmt(all, .{ .whitespace = .indent_1 })});
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = out_path, .data = text });
    std.debug.print("wrote {s}: {d} lines, {d} merges, {d} signed, {d} evidence, {d} checks\n", .{ out_path, all.lines.len, all.merges.len, all.signed.len, all.evidence.len, all.checks.len });
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("mkseal: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}
