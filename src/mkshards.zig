//! mkshards: a test-only tool that signs full meadow-shard states with
//! throwaway keys, for measuring the contract's cost on a node (HV-77), as
//! mkcost (HV-39) does for the meadow.
//!
//!     zig build mkshards -- <out dir>
//!
//! Writes, under <out dir>, two directories with state.bin, params.bin (for
//! `fdev publish`) and delta.bin (one more listing, for `fdev execute
//! update`), and times validateState and updateState natively:
//!
//!   shard-listings/  shard 0 of 16, its budget all listings: `budget` of
//!                    them, `max_per_owner` per owner key, every hive name
//!                    and `about` at its longest, each with real proof of work;
//!                    a mods record of `max_mods` mods and `max_kept` ids.
//!                    Also over.bin: the adversarial update, a delta of
//!                    `max_lines` new listings (every line new, so every
//!                    signature and work hash is checked, then the budget
//!                    trims them all away).
//!   shard-banned/    the other mix, in series 1 (another contract): `max_moderation` bans by the mods (of
//!                    keys listing nothing) and the `min_listings` listings
//!                    left, with the same mods record.
//!
//! Proof of work: about 3,000 listings at `open_difficulty` bits, about three
//! billion BLAKE3 hashes, on every core; a minute or two.
//!
//! On a node (DESIGN.md, "Contract cost"): `fdev publish --code
//! zig-out/bin/meadow-shard.wasm --parameters <dir>/params.bin contract
//! --state <dir>/state.bin`, then `fdev execute update <key> <dir>/delta.bin`.
//!
//! (The build passes the compiled meadow-shard contract first, to print the keys.)

const std = @import("std");
const freenet = @import("freenet");
const shard = @import("meadow_shard.zig");
const records = @import("records.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Key = records.Key;

const count = 16;
const index = 0;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 3) fatal("usage: zig build mkshards -- <out dir>", .{});
    const wasm = Io.Dir.cwd().readFileAlloc(io, args[1], arena, .limited(64 << 20)) catch |err| fatal("reading {s}: {t}", .{ args[1], err });
    const out_dir = args[2];

    const owner = keyPair(6, 0);
    const params = shard.shardParams(owner.public_key.toBytes(), 0, count, index);
    // the other mix in series 1: another contract, so both go on one node
    const params_b = shard.shardParams(owner.public_key.toBytes(), 1, count, index);
    const about = try longestAbout(arena);

    // the mods: 32 keys and 512 kept ids (of nothing: their cost is the lookup)
    var mods: [shard.max_mods]Ed25519.KeyPair = undefined;
    var mod_keys: [shard.max_mods]Key = undefined;
    for (&mods, 0..) |*kp, i| kp.* = keyPair(7, i);
    for (&mod_keys, mods) |*k, kp| k.* = kp.public_key.toBytes();
    std.mem.sort(Key, &mod_keys, {}, struct {
        fn f(_: void, a: Key, b: Key) bool {
            return records.lessKey(a, b);
        }
    }.f);
    const kept = try arena.alloc(shard.Id, shard.max_kept);
    for (kept, 0..) |*id, i| {
        id.* = @splat(0);
        std.mem.writeInt(u32, id[4..8], @intCast(i), .big);
    }
    const gen = shard.generationParams(owner.public_key.toBytes(), count);
    const mods_line = try shard.sign(arena, owner, &gen, .{ .kind = .mods, .seq = 1, .mods = &mod_keys, .kept = kept });

    // listings: the full budget, one more for the delta, the mix's, and the adversarial delta's
    const n_full = shard.budget + 1;
    const n_over = shard.max_lines;
    const owners_full = (n_full + shard.max_per_owner - 1) / shard.max_per_owner;
    const owners_over = (n_over + shard.max_per_owner - 1) / shard.max_per_owner;
    const kps_full = try keysInShard(arena, 4, owners_full);
    const kps_over = try keysInShard(arena, 5, owners_over);
    const full = try listingBodies(arena, kps_full, n_full, about, 0);
    const over = try listingBodies(arena, kps_over, n_over, about, 100_000);
    const mix = try listingBodies(arena, kps_full, shard.min_listings + 1, about, 0);
    const all = try std.mem.concat(arena, shard.Body, &.{ full, over });

    std.debug.print("meadow-shard: proof of work for {d} listings ({d} bits each)…\n", .{ all.len, shard.open_difficulty });
    const start = Io.Timestamp.now(io, .awake);
    var next: std.atomic.Value(usize) = .init(0);
    const cores = std.Thread.getCpuCount() catch 4;
    const threads = try arena.alloc(std.Thread, cores);
    for (threads) |*t| t.* = try std.Thread.spawn(.{}, stampAll, .{ &params, all, &next });
    for (threads) |t| t.join();
    next = .init(0);
    for (threads) |*t| t.* = try std.Thread.spawn(.{}, stampAll, .{ &params_b, mix, &next });
    for (threads) |t| t.join();
    std.debug.print("  {d:.1} s on {d} threads\n", .{ @as(f64, @floatFromInt(start.untilNow(io, .awake).toMilliseconds())) / 1000, cores });

    var full_lines: std.ArrayList([]const u8) = .empty;
    for (all[0..n_full], 0..) |b, i| try full_lines.append(arena, try shard.sign(arena, kps_full[i / shard.max_per_owner], &params, b));
    var over_lines: std.ArrayList(u8) = .empty;
    for (all[n_full..], 0..) |b, i| try over_lines.print(arena, "{s}\n", .{try shard.sign(arena, kps_over[i / shard.max_per_owner], &params, b)});

    // 1. the budget all listings, the mods record
    {
        var lines: std.ArrayList([]const u8) = .empty;
        try lines.append(arena, mods_line);
        try lines.appendSlice(arena, full_lines.items[0..shard.budget]);
        try finish(arena, io, wasm, out_dir, "shard-listings", &params, lines.items, full_lines.items[shard.budget], over_lines.items, shard.budget + 1);
    }
    // 2. 768 bans by the mods, 512 listings
    {
        var lines: std.ArrayList([]const u8) = .empty;
        try lines.append(arena, mods_line);
        const banned = try keysInShard(arena, 8, shard.max_moderation);
        for (banned, 0..) |kp, i| {
            const by = mods[i % mods.len];
            try lines.append(arena, try shard.sign(arena, by, &params_b, .{ .kind = .ban, .signer = by.public_key.toBytes(), .key = kp.public_key.toBytes(), .seq = 1 }));
        }
        var mix_lines: std.ArrayList([]const u8) = .empty;
        for (mix, 0..) |b, i| try mix_lines.append(arena, try shard.sign(arena, kps_full[i / shard.max_per_owner], &params_b, b));
        try lines.appendSlice(arena, mix_lines.items[0..shard.min_listings]);
        try finish(arena, io, wasm, out_dir, "shard-banned", &params_b, lines.items, mix_lines.items[shard.min_listings], null, shard.max_moderation + shard.min_listings + 1);
    }
}

fn listingBodies(arena: Allocator, kps: []const Ed25519.KeyPair, n: usize, about: []const u8, first: usize) ![]shard.Body {
    const bodies = try arena.alloc(shard.Body, n);
    for (bodies, 0..) |*b, i| b.* = .{
        .kind = .list,
        .hive = try hiveParamsFor(arena, kps[i / shard.max_per_owner].public_key.toBytes(), first + i),
        .seq = 1,
        .about = about,
    };
    return bodies;
}

/// `n` throwaway keys of `kind` that belong to the shard.
fn keysInShard(arena: Allocator, kind: u8, n: usize) ![]Ed25519.KeyPair {
    const out = try arena.alloc(Ed25519.KeyPair, n);
    var i: usize = 0;
    for (out) |*kp| {
        while (true) : (i += 1) {
            const k = keyPair(kind, i);
            if (shard.shardOf(k.public_key.toBytes(), count) == index) {
                kp.* = k;
                i += 1;
                break;
            }
        }
    }
    return out;
}

fn stampAll(params: []const u8, bodies: []shard.Body, next: *std.atomic.Value(usize)) void {
    var buf: [1200]u8 = undefined;
    while (true) {
        const i = next.fetchAdd(1, .monotonic);
        if (i >= bodies.len) return;
        const b = &bodies[i];
        const head = std.fmt.bufPrint(&buf, "list {x} {d} ", .{ b.hive, b.seq }) catch unreachable;
        var nonce: u64 = 0;
        while (true) : (nonce += 1) {
            const tail = std.fmt.bufPrint(buf[head.len..], "{d} {s}", .{ nonce, b.about }) catch unreachable;
            if (shard.work(shard.workId(params, buf[0 .. head.len + tail.len])) >= shard.open_difficulty) break;
        }
        b.nonce = nonce;
    }
}

/// `lines`: the state's signed records (all kept); `extra` the delta's one listing; `over` the adversarial delta.
fn finish(arena: Allocator, io: Io, wasm: []const u8, out_dir: []const u8, name: []const u8, params: []const u8, lines: []const []const u8, extra: []const u8, over: ?[]const u8, want: usize) !void {
    const p = try shard.checkParams(params);
    var recs: std.ArrayList(shard.Record) = .empty;
    for (lines) |line| {
        const r = try shard.parseLine(arena, line);
        shard.verify(arena, p, params, r) catch |err| fatal("internal error: a {s} record doesn't verify: {t}", .{ name, err });
        try recs.append(arena, r);
    }
    const kept = try shard.normalize(arena, p, recs.items);
    if (kept.len != recs.items.len or kept.len != want) fatal("internal error: {s} kept {d} of {d}", .{ name, kept.len, recs.items.len });
    var state: std.Io.Writer.Allocating = .init(arena);
    try state.writer.print("{s}\n", .{shard.header});
    for (kept) |r| try state.writer.print("{s}\n", .{r.line});
    const delta = try std.fmt.allocPrint(arena, "{s}\n", .{extra});

    const cwd = Io.Dir.cwd();
    const path = try std.fmt.allocPrint(arena, "{s}/{s}", .{ out_dir, name });
    try cwd.createDirPath(io, path);
    var dir = try cwd.openDir(io, path, .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = "state.bin", .data = state.written() });
    try dir.writeFile(io, .{ .sub_path = "params.bin", .data = params });
    try dir.writeFile(io, .{ .sub_path = "delta.bin", .data = delta });
    if (over) |o| try dir.writeFile(io, .{ .sub_path = "over.bin", .data = o });

    const key = freenet.types.contractInstanceId(wasm, params);
    var b58: [64]u8 = undefined;
    std.debug.print("{s} key: {s}\n  {d} records, {d} bytes (+ {d} in the delta{s})\n", .{ name, freenet.types.encodeBase58(&b58, &key), kept.len, state.written().len, delta.len, if (over != null) ", over.bin too" else "" });
    try timeCalls(io, params, state.written(), delta, over);
}

/// The fastest of five runs, in microseconds: validateState, updateState with
/// the delta, and with the adversarial delta.
fn timeCalls(io: Io, params: []const u8, state: []const u8, delta: []const u8, over: ?[]const u8) !void {
    var validate_us: i64 = std.math.maxInt(i64);
    var update_us: i64 = std.math.maxInt(i64);
    var over_us: i64 = std.math.maxInt(i64);
    for (0..5) |_| {
        var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
        defer arena.deinit();
        var c: freenet.Contract = .{ .allocator = arena.allocator(), .parameters = params };
        var t = Io.Timestamp.now(io, .awake);
        if (try shard.validateState(&c, state, .{}) != .valid) fatal("internal error: the state doesn't validate: {s}", .{c.failure orelse ""});
        validate_us = @min(validate_us, t.untilNow(io, .awake).toMicroseconds());
        for ([_]?[]const u8{ delta, over }, 0..) |d, which| {
            const bytes = d orelse continue;
            var enc: freenet.bincode.Writer = .init(arena.allocator());
            try enc.int(u64, 1);
            try enc.tag(1);
            try enc.bytes(bytes);
            var updates = try freenet.Updates.init(enc.items());
            t = Io.Timestamp.now(io, .awake);
            const res = shard.updateState(&c, state, &updates) catch |err| fatal("internal error: the update fails: {t} {s}", .{ err, c.failure orelse "" });
            _ = res;
            const us = t.untilNow(io, .awake).toMicroseconds();
            if (which == 0) update_us = @min(update_us, us) else over_us = @min(over_us, us);
        }
    }
    std.debug.print("  native: validateState {d} µs, updateState (1 new listing) {d} µs", .{ validate_us, update_us });
    if (over != null) std.debug.print(", updateState (over.bin) {d} µs", .{over_us});
    std.debug.print("\n", .{});
}

// ---- helpers ---------------------------------------------------------------------------

fn keyPair(kind: u8, i: usize) Ed25519.KeyPair {
    var seed: [32]u8 = @splat(0x6b);
    seed[0] = kind;
    std.mem.writeInt(u64, seed[1..9], i, .little);
    return Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
}

/// A hive of `owner` whose name is the longest allowed (64 characters).
fn hiveParamsFor(arena: Allocator, owner: Key, i: usize) ![]u8 {
    var name: [records.max_name]u8 = @splat('x');
    _ = std.fmt.bufPrint(&name, "mkshards-{d:0>6}-", .{i}) catch unreachable;
    return records.hiveParams(arena, owner, &name);
}

/// The longest `about`: base64 of 384 bytes of JSON, `max_about` characters.
fn longestAbout(arena: Allocator) ![]u8 {
    const json_len = shard.max_about / 4 * 3;
    const json = try arena.alloc(u8, json_len);
    const head = "{\"description\":\"";
    @memcpy(json[0..head.len], head);
    @memset(json[head.len .. json_len - 2], 'a');
    @memcpy(json[json_len - 2 ..], "\"}");
    const out = try arena.alloc(u8, std.base64.standard.Encoder.calcSize(json_len));
    _ = std.base64.standard.Encoder.encode(out, json);
    return out;
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("mkshards: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}
