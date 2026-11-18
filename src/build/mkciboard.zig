//! mkciboard: a test-only tool that signs a full ci-board state with
//! throwaway runner keys, for measuring the contract's cost (HV-130 step 2), as
//! mkshards does for the meadow's shards.
//!
//!     zig build mkciboard -- <out dir>
//!
//! Writes <out dir>/board/ with state.bin and params.bin (for `fdev
//! publish`), delta.bin (one more runner, for `fdev execute update`) and
//! over.bin (the adversarial update: a delta of `max_runners` new runners,
//! every line new, so every signature and work hash is checked, then the cap
//! trims them back to 64), and times validateState and updateState natively.
//! Every line is at its longest: 8 platforms of 32 characters, the largest seq
//! and nonce digits the work leaves, real proof of work at `open_difficulty`.
//!
//! On a node: `fdev publish --code zig-out/bin/ci-board.wasm --parameters
//! <dir>/params.bin contract --state <dir>/state.bin`, then `fdev execute
//! update <key> <dir>/delta.bin`.
//!
//! (The build passes the compiled ci-board contract first, to print the key.)

const std = @import("std");
const freenet = @import("freenet");
const board = @import("ciboard");
const contract = @import("ci_board_contract");
const records = @import("records");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 3) fatal("usage: zig build mkciboard -- <out dir>", .{});
    const wasm = Io.Dir.cwd().readFileAlloc(io, args[1], arena, .limited(64 << 20)) catch |err| fatal("reading {s}: {t}", .{ args[1], err });
    const out_dir = args[2];

    // the longest hive name, so the params (and the signed message) are at their longest
    var name: [records.max_name]u8 = @splat('x');
    _ = std.fmt.bufPrint(&name, "mkciboard-", .{}) catch unreachable;
    const params = try records.hiveParams(arena, keyPair(1, 0).public_key.toBytes(), &name);

    var platforms: [board.max_platforms][]const u8 = undefined;
    for (&platforms, 0..) |*p, i| {
        const s = try arena.alloc(u8, board.max_platform);
        @memset(s, 'p');
        s[board.max_platform - 1] = 'a' + @as(u8, @intCast(i));
        p.* = s;
    }

    const n = 2 * board.max_runners + 1; // the state's, the delta's one, the adversarial delta's
    const kps = try arena.alloc(Ed25519.KeyPair, n);
    const bodies = try arena.alloc(board.Body, n);
    for (kps, bodies, 0..) |*kp, *b, i| {
        kp.* = keyPair(2, i);
        // seq: 16 digits, the most a line has
        b.* = .{ .kind = .runner, .key = kp.public_key.toBytes(), .seq = records.max_int - i, .platforms = &platforms, .nonce = 1_000_000_000_000_000 };
    }
    std.debug.print("ci-board: proof of work for {d} runners ({d} bits each)…\n", .{ n, board.open_difficulty });
    const start = Io.Timestamp.now(io, .awake);
    var next: std.atomic.Value(usize) = .init(0);
    const cores = std.Thread.getCpuCount() catch 4;
    const threads = try arena.alloc(std.Thread, cores);
    for (threads) |*t| t.* = try std.Thread.spawn(.{}, stampAll, .{ params, bodies, &next });
    for (threads) |t| t.join();
    std.debug.print("  {d:.1} s on {d} threads\n", .{ @as(f64, @floatFromInt(start.untilNow(io, .awake).toMilliseconds())) / 1000, cores });

    var recs: std.ArrayList(board.Record) = .empty;
    var lines: std.ArrayList([]const u8) = .empty;
    for (kps, bodies) |kp, b| {
        const line = try board.sign(arena, kp, params, b);
        const r = try board.parseLine(arena, params, line);
        board.verify(arena, params, r) catch |err| fatal("internal error: a record doesn't verify: {t}", .{err});
        try recs.append(arena, r);
        try lines.append(arena, line);
    }
    // the state: the 64 best ranked of the first 65, so the 65th line, the delta, is new to it
    const kept = try board.normalize(arena, recs.items[0 .. board.max_runners + 1]);
    if (kept.len != board.max_runners) fatal("internal error: kept {d}", .{kept.len});
    const state = try board.serialize(arena, kept);
    var extra: ?[]const u8 = null;
    for (lines.items[0 .. board.max_runners + 1]) |l| {
        for (kept) |r| {
            if (std.mem.eql(u8, r.line, l)) break;
        } else extra = l;
    }
    const delta = try std.fmt.allocPrint(arena, "{s}\n", .{extra.?});
    var over: std.ArrayList(u8) = .empty;
    for (lines.items[board.max_runners + 1 ..][0..board.max_runners]) |l| try over.print(arena, "{s}\n", .{l});

    const cwd = Io.Dir.cwd();
    const path = try std.fmt.allocPrint(arena, "{s}/board", .{out_dir});
    try cwd.createDirPath(io, path);
    var dir = try cwd.openDir(io, path, .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = "state.bin", .data = state });
    try dir.writeFile(io, .{ .sub_path = "params.bin", .data = params });
    try dir.writeFile(io, .{ .sub_path = "delta.bin", .data = delta });
    try dir.writeFile(io, .{ .sub_path = "over.bin", .data = over.items });

    const key = freenet.types.contractInstanceId(wasm, params);
    var b58: [64]u8 = undefined;
    std.debug.print("board key: {s}\n  {d} runners, {d} bytes (max_state {d}); delta {d} bytes; over.bin {d} lines, {d} bytes\n", .{ freenet.types.encodeBase58(&b58, &key), kept.len, state.len, board.max_state, delta.len, board.max_runners, over.items.len });
    try timeCalls(io, params, state, delta, over.items);
}

fn stampAll(params: []const u8, bodies: []board.Body, next: *std.atomic.Value(usize)) void {
    var buf: [board.max_line]u8 = undefined;
    while (true) {
        const i = next.fetchAdd(1, .monotonic);
        if (i >= bodies.len) return;
        const b = &bodies[i];
        while (true) : (b.nonce += 1) {
            var w: std.Io.Writer = .fixed(&buf);
            w.print("runner {x} {d} ", .{ &b.key, b.seq }) catch unreachable;
            for (b.platforms, 0..) |p, k| w.print("{s}{s}", .{ if (k > 0) "," else "", p }) catch unreachable;
            w.print(" {d}", .{b.nonce}) catch unreachable;
            if (board.work(board.workId(params, w.buffered())) >= board.open_difficulty) break;
        }
    }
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
            if (res.new_state.len > board.max_state) fatal("internal error: a state past max_state", .{});
            if (which == 0) update_us = @min(update_us, us) else over_us = @min(over_us, us);
        }
    }
    std.debug.print("  native: validateState {d} µs, updateState (1 new runner) {d} µs, updateState (over.bin) {d} µs\n", .{ validate_us, update_us, over_us });
}

fn keyPair(kind: u8, i: usize) Ed25519.KeyPair {
    var seed: [32]u8 = @splat(0x6c);
    seed[0] = kind;
    std.mem.writeInt(u64, seed[1..9], i, .little);
    return Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("mkciboard: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}
