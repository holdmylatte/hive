//! mkciwanted: a test-only tool that signs a full ci-wanted shard with
//! throwaway keys, for measuring the contract's cost (HV-130 step 3), as
//! mkshards and mkciboard do.
//!
//!     zig build mkciwanted -- <out dir>
//!
//! Writes <out dir>/shard/ with state.bin and params.bin (for `fdev publish`),
//! delta.bin (one more post, for `fdev execute update`) and over.bin (the
//! adversarial update: `max_posts` new posts, every line new, so every
//! signature and work hash is checked, then the budget trims them all away),
//! and times validateState and updateState natively. The state is shard 0 of
//! 16, everything at its longest: `max_posts` posts (32 owners, 16
//! repositories each, the owner's own post, names of 64 characters, 8
//! platforms of 32 characters, a 256-character about, real proof of work at
//! `open_difficulty`), `max_moderation` unhide records by the mods (the
//! longest moderation line), and a mods record of `max_mods` mods and
//! `max_kept` ids.
//!
//! Proof of work: about 1,000 posts, a couple of minutes on every core.
//!
//! On a node: `fdev publish --code zig-out/bin/ci-wanted.wasm --parameters
//! <dir>/params.bin contract --state <dir>/state.bin`, then `fdev execute
//! update <key> <dir>/delta.bin`.
//!
//! (The build passes the compiled ci-wanted contract first, to print the key.)

const std = @import("std");
const freenet = @import("freenet");
const wanted = @import("ciwanted");
const contract = @import("ci_wanted_contract");
const records = @import("records");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Key = records.Key;

const count = wanted.shard_count;
const index = 0;
const period = 692;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 3) fatal("usage: zig build mkciwanted -- <out dir>", .{});
    const wasm = Io.Dir.cwd().readFileAlloc(io, args[1], arena, .limited(64 << 20)) catch |err| fatal("reading {s}: {t}", .{ args[1], err });
    const out_dir = args[2];

    const owner = keyPair(1, 0);
    const params = wanted.shardParams(owner.public_key.toBytes(), period, count, index);
    const p = try wanted.checkParams(&params);

    var platforms: [wanted.max_platforms][]const u8 = undefined;
    for (&platforms, 0..) |*pl, i| {
        const s = try arena.alloc(u8, wanted.max_platform);
        @memset(s, 'p');
        s[wanted.max_platform - 1] = 'a' + @as(u8, @intCast(i));
        pl.* = s;
    }
    const about_bytes: [wanted.max_about]u8 = @splat('A');
    const about: []const u8 = &about_bytes;

    // the mods: 32 keys and 512 kept ids (of nothing: their cost is the lookup)
    var mods: [wanted.max_mods]Ed25519.KeyPair = undefined;
    var mod_keys: [wanted.max_mods]Key = undefined;
    for (&mods, 0..) |*kp, i| kp.* = keyPair(2, i);
    for (&mod_keys, mods) |*k, kp| k.* = kp.public_key.toBytes();
    std.mem.sort(Key, &mod_keys, {}, struct {
        fn f(_: void, a: Key, b: Key) bool {
            return records.lessKey(a, b);
        }
    }.f);
    const kept = try arena.alloc(wanted.Id, wanted.max_kept);
    for (kept, 0..) |*id, i| {
        id.* = @splat(0);
        std.mem.writeInt(u32, id[4..8], @intCast(i), .big);
    }
    const mods_line = try wanted.sign(arena, owner, &params, .{ .kind = .mods, .seq = records.max_int, .mods = &mod_keys, .kept = kept });

    // posts: the full budget, one more for the delta, and the adversarial delta's
    const n_full = wanted.max_posts + 1;
    const n_over = wanted.max_posts;
    const n = n_full + n_over;
    const owners = try keysInShard(arena, 4, (n + wanted.max_per_owner - 1) / wanted.max_per_owner);
    const bodies = try arena.alloc(wanted.Body, n);
    for (bodies, 0..) |*b, i| {
        const o = owners[i / wanted.max_per_owner];
        b.* = .{
            .kind = .want,
            .hive = try records.hiveParams(arena, o.public_key.toBytes(), try longestName(arena, i)),
            .signer = o.public_key.toBytes(),
            .seq = records.max_int - i,
            .platforms = &platforms,
            .need = wanted.max_need,
            .nonce = 1_000_000_000_000_000,
            .about = about,
        };
    }
    std.debug.print("ci-wanted: proof of work for {d} posts ({d} bits each)…\n", .{ n, wanted.open_difficulty });
    const start = Io.Timestamp.now(io, .awake);
    var next: std.atomic.Value(usize) = .init(0);
    const cores = std.Thread.getCpuCount() catch 4;
    const threads = try arena.alloc(std.Thread, cores);
    for (threads) |*t| t.* = try std.Thread.spawn(.{}, stampAll, .{ &params, bodies, &next });
    for (threads) |t| t.join();
    std.debug.print("  {d:.1} s on {d} threads\n", .{ @as(f64, @floatFromInt(start.untilNow(io, .awake).toMilliseconds())) / 1000, cores });

    var recs: std.ArrayList(wanted.Record) = .empty;
    var lines: std.ArrayList([]const u8) = .empty;
    for (bodies, 0..) |b, i| {
        const line = try wanted.sign(arena, owners[i / wanted.max_per_owner], &params, b);
        const r = try wanted.parseLine(arena, &params, line);
        wanted.verify(arena, p, &params, r) catch |err| fatal("internal error: a post doesn't verify: {t}", .{err});
        try recs.append(arena, r);
        try lines.append(arena, line);
    }

    // moderation: max_moderation unhides by the mods, of made-up repositories of this shard's owners
    var moderation: std.ArrayList(wanted.Record) = .empty;
    const targets = try keysInShard(arena, 5, wanted.max_moderation / wanted.max_per_owner);
    for (0..wanted.max_moderation) |i| {
        const m = mods[i % wanted.max_mods];
        const t = targets[i / wanted.max_per_owner];
        const hive = try records.hiveParams(arena, t.public_key.toBytes(), try longestName(arena, 10_000 + i));
        const line = try wanted.sign(arena, m, &params, .{ .kind = .unhide, .signer = m.public_key.toBytes(), .hive = hive, .seq = records.max_int });
        try moderation.append(arena, try wanted.parseLine(arena, &params, line));
    }

    // the state: the mods record, the moderation, and the best ranked max_posts of the first n_full posts
    var all: std.ArrayList(wanted.Record) = .empty;
    try all.append(arena, try wanted.parseLine(arena, &params, mods_line));
    try all.appendSlice(arena, moderation.items);
    try all.appendSlice(arena, recs.items[0..n_full]);
    const kept_recs = try wanted.normalize(arena, p, all.items);
    if (kept_recs.len != wanted.max_lines) fatal("internal error: kept {d} lines, not {d}", .{ kept_recs.len, wanted.max_lines });
    const state = try wanted.serialize(arena, kept_recs);
    var extra: ?[]const u8 = null;
    for (lines.items[0..n_full]) |l| {
        for (kept_recs) |r| {
            if (std.mem.eql(u8, r.line, l)) break;
        } else extra = l;
    }
    const delta = try std.fmt.allocPrint(arena, "{s}\n", .{extra.?});
    var over: std.ArrayList(u8) = .empty;
    for (lines.items[n_full..]) |l| try over.print(arena, "{s}\n", .{l});

    const cwd = Io.Dir.cwd();
    const path = try std.fmt.allocPrint(arena, "{s}/shard", .{out_dir});
    try cwd.createDirPath(io, path);
    var dir = try cwd.openDir(io, path, .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = "state.bin", .data = state });
    try dir.writeFile(io, .{ .sub_path = "params.bin", .data = &params });
    try dir.writeFile(io, .{ .sub_path = "delta.bin", .data = delta });
    try dir.writeFile(io, .{ .sub_path = "over.bin", .data = over.items });

    const key = freenet.types.contractInstanceId(wasm, &params);
    var b58: [64]u8 = undefined;
    std.debug.print("shard key: {s}\n  {d} lines, {d} bytes (max_state {d}); delta {d} bytes; over.bin {d} lines, {d} bytes\n", .{ freenet.types.encodeBase58(&b58, &key), kept_recs.len, state.len, wanted.max_state, delta.len, n_over, over.items.len });
    try timeCalls(io, &params, state, delta, over.items);
}

/// A hive name of 64 characters, distinct for each `i`.
fn longestName(gpa: Allocator, i: usize) ![]const u8 {
    const name = try gpa.alloc(u8, records.max_name);
    @memset(name, 'x');
    _ = std.fmt.bufPrint(name, "mkciwanted-{d}-", .{i}) catch unreachable;
    return name;
}

fn stampAll(params: []const u8, bodies: []wanted.Body, next: *std.atomic.Value(usize)) void {
    var buf: [wanted.max_post_line]u8 = undefined;
    while (true) {
        const i = next.fetchAdd(1, .monotonic);
        if (i >= bodies.len) return;
        const b = &bodies[i];
        while (true) : (b.nonce += 1) {
            var w: std.Io.Writer = .fixed(&buf);
            w.print("want {x} {x} {d} ", .{ b.hive, &b.signer, b.seq }) catch unreachable;
            for (b.platforms, 0..) |pl, k| w.print("{s}{s}", .{ if (k > 0) "," else "", pl }) catch unreachable;
            w.print(" {d} {d} {s}", .{ b.need, b.nonce, b.about }) catch unreachable;
            if (wanted.work(wanted.workId(params, w.buffered())) >= wanted.open_difficulty) break;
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
            if (res.new_state.len > wanted.max_state) fatal("internal error: a state past max_state", .{});
            if (which == 0) update_us = @min(update_us, us) else over_us = @min(over_us, us);
        }
    }
    std.debug.print("  native: validateState {d} µs, updateState (1 new post) {d} µs, updateState (over.bin) {d} µs\n", .{ validate_us, update_us, over_us });
}

/// `n` keys whose shard among `count` is `index`.
fn keysInShard(gpa: Allocator, kind: u8, n: usize) ![]Ed25519.KeyPair {
    const out = try gpa.alloc(Ed25519.KeyPair, n);
    var i: usize = 0;
    var found: usize = 0;
    while (found < n) : (i += 1) {
        const kp = keyPair(kind, i);
        if (wanted.shardOf(kp.public_key.toBytes(), count) == index) {
            out[found] = kp;
            found += 1;
        }
    }
    return out;
}

fn keyPair(kind: u8, i: usize) Ed25519.KeyPair {
    var seed: [32]u8 = @splat(0x7d);
    seed[0] = kind;
    std.mem.writeInt(u64, seed[1..9], i, .little);
    return Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("mkciwanted: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}
