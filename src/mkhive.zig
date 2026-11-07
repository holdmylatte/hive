//! mkhive: a test-only tool that signs a hive state of a given size with a
//! throwaway key, for measuring the hive contract's cost on a node (HV-06).
//!
//!     zig build mkhive -- <out dir> <combs> <refs> [<covers>]
//!
//! Writes state.bin and params.bin (for `fdev publish`) and delta.bin (one
//! signed ref that moves the first branch, for an update), and times the
//! contract's validateState and updateState natively.
//!
//! <covers> (0, or 2 to 32) gives every comb that many covers entries, built
//! so that no comb covers another but each check fails only on the last
//! entry: the worst case of `hive.normalize`'s covered-comb pass, which a
//! keeper could produce on purpose. The hive gets <covers> - 1 made-up
//! keepers for it, since only known keys count (hive.zig).
//!
//! (The build passes the compiled hive contract first, to print the key.)

const std = @import("std");
const freenet = @import("freenet");
const hive = @import("hive.zig");
const records = @import("records.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;

const usage = "usage: zig build mkhive -- <out dir> <combs> <refs> [<covers>]";

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 5 and args.len != 6) fatal(usage, .{});
    const cwd = Io.Dir.cwd();

    const wasm = cwd.readFileAlloc(io, args[1], arena, .limited(64 << 20)) catch |err| fatal("reading {s}: {t}", .{ args[1], err });
    const out_dir = args[2];
    const n_combs = count(args[3], hive.max_comb_lines, "combs");
    const n_refs = count(args[4], hive.max_ref_lines, "refs");
    const n_covers = if (args.len == 6) count(args[5], records.max_covers, "covers") else 0;
    if (n_covers == 1) fatal("<covers> must be 0 or 2 to {d}: one entry (the signer's own) makes every comb cover the ones before it", .{records.max_covers});

    const owner = records.testKeyPair(0x42);
    const owner_pk = owner.public_key.toBytes();
    // one hive (key) per shape, so each publish is a fresh contract, not a merge
    const name = try std.fmt.allocPrint(arena, "mkhive-{d}-{d}-{d}", .{ n_combs, n_refs, n_covers });
    const params = try records.hiveParams(arena, owner_pk, name);

    var text: std.Io.Writer.Allocating = .init(arena);
    const w = &text.writer;
    // the made-up covers keys are keepers: only combs whose covers keys are all
    // known cover anything (hive.zig), so this is a hive with that many keepers
    const keepers = try arena.alloc(records.Key, if (n_covers == 0) 0 else n_covers - 1);
    for (keepers[0 .. keepers.len -| 1], 0..) |*k, m| k.* = @splat(@intCast(m + 1));
    if (keepers.len > 0) keepers[keepers.len - 1] = @splat(0xff);
    try w.print("{s}\n", .{try records.sign(arena, owner, params, .{ .meta = .{
        .version = 1,
        .keepers = keepers, // sorted: 0x01.., 0x02.., ..., 0xff..
        .about = "eyJkZXNjcmlwdGlvbiI6Im1raGl2ZSB0ZXN0IGhpdmUifQ==", // {"description":"mkhive test hive"}
    } })});
    for (0..n_refs) |i| try w.print("{s}\n", .{try records.sign(arena, owner, params, .{ .ref = .{
        .name = try std.fmt.allocPrint(arena, "refs/heads/branch-{d:0>4}", .{i}),
        .signer = owner_pk,
        .seq = 1,
        .target = try commitId(arena, i),
    } })});
    for (0..n_combs) |i| try w.print("{s}\n", .{try records.sign(arena, owner, params, .{ .comb = .{
        .signer = owner_pk,
        .n = i + 2, // see worstCovers: the signer's own entry needs n >= 2
        .id = freenet.types.blake3(&.{ "mkhive comb", std.mem.asBytes(&i) }),
        .covers = try worstCovers(arena, owner_pk, i, n_combs, n_covers),
    } })});

    // normalize: the canonical state, exactly as the contract stores it
    const recs = try hive.parseLines(arena, text.written());
    const state = try hive.serialize(arena, try hive.normalize(arena, owner_pk, recs));
    const kept = try hive.parseState(arena, state);
    if (kept.len != recs.len) fatal("internal error: normalize kept {d} of {d} records", .{ kept.len, recs.len });

    const delta = try std.fmt.allocPrint(arena, "{s}\n", .{try records.sign(arena, owner, params, .{ .ref = .{
        .name = if (n_refs > 0) "refs/heads/branch-0000" else "refs/heads/main",
        .signer = owner_pk,
        .seq = 2,
        .target = try commitId(arena, 1_000_000),
    } })});

    try cwd.createDirPath(io, out_dir);
    var dir = try cwd.openDir(io, out_dir, .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = "state.bin", .data = state });
    try dir.writeFile(io, .{ .sub_path = "params.bin", .data = params });
    try dir.writeFile(io, .{ .sub_path = "delta.bin", .data = delta });

    const key = freenet.types.contractInstanceId(wasm, params);
    var b58: [64]u8 = undefined;
    std.debug.print("hive key:   {s}\nrecords:    1 meta, {d} refs, {d} combs with {d} covers each ({d} signatures)\nstate:      {d} bytes\n", .{
        freenet.types.encodeBase58(&b58, &key), n_refs, n_combs, n_covers, recs.len, state.len,
    });

    // native cost, for the Wasm/native ratio: best of a few runs
    const validate_us = try best(io, params, state, delta, .validate);
    const update_us = try best(io, params, state, delta, .update);
    std.debug.print("native:     validateState {d} µs, updateState (1 new ref) {d} µs\n", .{ validate_us, update_us });
    std.debug.print("wrote {s}/state.bin, params.bin and delta.bin\n", .{out_dir});
}

/// Covers entries for comb `i` of `total` (n = i + 2), `k` of them:
///
/// - the signer's own, at n - 1 = i + 1: a later comb j passes the first check
///   of `hive.covers` (its own entry, j + 1, is >= i + 2) and an earlier one fails it;
/// - k - 2 made-up keys at i + 1: later combs pass these too;
/// - the largest key, all 0xff, at total - i: later combs fail here, last.
///
/// So no comb covers another, and every later-vs-earlier check walks the whole list.
fn worstCovers(gpa: Allocator, signer: records.Key, i: usize, total: usize, k: usize) ![]const records.Cover {
    if (k == 0) return &.{};
    var out: std.ArrayList(records.Cover) = .empty;
    try out.append(gpa, .{ .key = signer, .n = i + 1 });
    for (0..k - 2) |m| try out.append(gpa, .{ .key = @splat(@intCast(m + 1)), .n = i + 1 });
    try out.append(gpa, .{ .key = @splat(0xff), .n = total - i });
    std.mem.sort(records.Cover, out.items, {}, struct {
        fn lt(_: void, a: records.Cover, b: records.Cover) bool {
            return records.lessKey(a.key, b.key);
        }
    }.lt);
    return out.items;
}

/// A made-up SHA-1 commit id (40 hex).
fn commitId(gpa: Allocator, i: usize) ![]const u8 {
    const h = freenet.types.blake3(&.{ "mkhive commit", std.mem.asBytes(&i) });
    return std.fmt.allocPrint(gpa, "{x}", .{h[0..20]});
}

const Call = enum { validate, update };

/// The fastest of five runs of one contract call, in microseconds.
fn best(io: Io, params: []const u8, state: []const u8, delta: []const u8, call: Call) !i64 {
    var fastest: i64 = std.math.maxInt(i64);
    for (0..5) |_| {
        var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
        defer arena.deinit();
        var c: freenet.Contract = .{ .allocator = arena.allocator(), .parameters = params };

        // the node's encoding of one delta update: count, tag, bytes
        var enc: freenet.bincode.Writer = .init(arena.allocator());
        try enc.int(u64, 1);
        try enc.tag(1);
        try enc.bytes(delta);

        const start = Io.Timestamp.now(io, .awake);
        switch (call) {
            .validate => if (try hive.validateState(&c, state, .{}) != .valid) fatal("internal error: the state doesn't validate", .{}),
            .update => {
                var updates = try freenet.Updates.init(enc.items());
                _ = hive.updateState(&c, state, &updates) catch |err| fatal("internal error: the update fails: {t} {s}", .{ err, c.failure orelse "" });
            },
        }
        fastest = @min(fastest, start.untilNow(io, .awake).toMicroseconds());
    }
    return fastest;
}

fn count(arg: []const u8, max: usize, what: []const u8) usize {
    const n = std.fmt.parseInt(usize, arg, 10) catch fatal("<{s}> must be a number: {s}", .{ what, arg });
    if (n > max) fatal("<{s}> is at most {d}", .{ what, max });
    return n;
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("mkhive: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}
