//! mkcost: a test-only tool that signs full honey and meadow states with
//! throwaway keys, for measuring those contracts' cost on a node (HV-39), as
//! mkhive (HV-06) and mkbuzz (HV-29) do for the hive and buzz contracts.
//!
//!     zig build mkcost -- <out dir> [<records>]
//!
//! Writes three directories under <out dir>, each with state.bin, params.bin
//! (for `fdev publish`) and delta.bin (one more record, for `fdev execute
//! update`), and times validateState and updateState natively:
//!
//!   honey/           `max_voters` votes, one per key, for a hive whose name is
//!                    the longest (so the signed message is too)
//!   meadow-moderated/ `max_hives` listings in a moderated meadow (HV-63),
//!                    `max_per_owner` per owner key, every hive name and
//!                    `about` at its longest, each with real proof of work
//!                    (`open_difficulty` bits: about a billion BLAKE3 hashes
//!                    in all, spread over every core; a few minutes); and its
//!                    moderation full: a mods record of `max_mods` mods and
//!                    `max_moderation` kept ids, and `max_moderation` bans
//!                    signed by the mods (of keys listing nothing, so the
//!                    listings stay)
//!   meadow-curated/  `max_hives` includes by one curator, as long
//!
//! <records> (default: the cap) makes smaller states, to see how cost grows
//! and to measure a node's own overhead. Each size is its own contract (the
//! honey's hive name, the curator key and the moderated meadow's series follow
//! it), so several sizes can be published to one node.
//!
//! On a node (DESIGN.md, "Contract cost"): `fdev publish --code
//! zig-out/bin/<honey|meadow>.wasm --parameters <dir>/params.bin contract
//! --state <dir>/state.bin`, then `fdev execute update <key> <dir>/delta.bin`.
//!
//! (The build passes the compiled honey and meadow contracts first, to print the keys.)

const std = @import("std");
const freenet = @import("freenet");
const honey = @import("honey.zig");
const meadow = @import("meadow.zig");
const records = @import("records.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Key = records.Key;

const usage = "usage: zig build mkcost -- <out dir> [<records>]";

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 4 and args.len != 5) fatal(usage, .{});
    const cwd = Io.Dir.cwd();
    const honey_wasm = cwd.readFileAlloc(io, args[1], arena, .limited(64 << 20)) catch |err| fatal("reading {s}: {t}", .{ args[1], err });
    const meadow_wasm = cwd.readFileAlloc(io, args[2], arena, .limited(64 << 20)) catch |err| fatal("reading {s}: {t}", .{ args[2], err });
    const out_dir = args[3];
    const n = if (args.len == 5) count(args[4]) else meadow.max_hives;
    if (n > honey.max_voters or n > meadow.max_hives) fatal("<records> is at most {d}", .{@min(honey.max_voters, meadow.max_hives)});

    try makeHoney(arena, io, honey_wasm, out_dir, n);
    try makeCurated(arena, io, meadow_wasm, out_dir, n);
    try makeModerated(arena, io, meadow_wasm, out_dir, n);
}

// ---- honey ---------------------------------------------------------------------------

fn makeHoney(arena: Allocator, io: Io, wasm: []const u8, out_dir: []const u8, n: usize) !void {
    const params = try hiveParamsFor(arena, keyPair(0, 0).public_key.toBytes(), n); // each size its own contract
    var text: std.Io.Writer.Allocating = .init(arena);
    for (0..n) |i| {
        const kp = keyPair(1, i);
        try text.writer.print("{s}\n", .{try honey.sign(arena, kp, params, .{ .key = kp.public_key.toBytes(), .seq = 1, .on = true })});
    }
    var recs: std.ArrayList(honey.Record) = .empty;
    var lines = std.mem.splitScalar(u8, text.written()[0 .. text.written().len - 1], '\n');
    while (lines.next()) |line| try recs.append(arena, try honey.parseLine(arena, line));
    const kept = try honey.normalize(arena, recs.items);
    if (kept.len != n) fatal("internal error: honey kept {d} of {d}", .{ kept.len, n });
    const state = try joinLines(arena, honey.header, kept, struct {
        fn line(r: honey.Record) []const u8 {
            return r.line;
        }
    }.line);
    const extra = keyPair(1, 100_000);
    const delta = try std.fmt.allocPrint(arena, "{s}\n", .{try honey.sign(arena, extra, params, .{ .key = extra.public_key.toBytes(), .seq = 1, .on = true })});

    try write(io, out_dir, "honey", state, params, delta);
    printKey("honey", wasm, params);
    std.debug.print("  {d} votes, {d} bytes (+ {d} in the delta)\n", .{ n, state.len, delta.len });
    try timeCalls(io, honey, params, state, delta);
}

// ---- curated meadow --------------------------------------------------------------------

fn makeCurated(arena: Allocator, io: Io, wasm: []const u8, out_dir: []const u8, n: usize) !void {
    const curator = keyPair(2, n); // each size its own contract
    const params = meadow.curatedParams(curator.public_key.toBytes());
    const about = try longestAbout(arena);
    var lines: std.ArrayList([]const u8) = .empty;
    for (0..n + 1) |i| {
        // one owner key per 16 hives, as in the open meadow (a curated meadow has no per-owner cap)
        const hive = try hiveParamsFor(arena, keyPair(3, i / meadow.max_per_owner).public_key.toBytes(), i);
        try lines.append(arena, try meadow.sign(arena, curator, &params, .{ .kind = .include, .hive = hive, .seq = 1, .about = about }));
    }
    try finishMeadow(arena, io, wasm, out_dir, "meadow-curated", &params, lines.items);
}

// ---- moderated meadow ------------------------------------------------------------------

fn makeModerated(arena: Allocator, io: Io, wasm: []const u8, out_dir: []const u8, n: usize) !void {
    const owner = keyPair(6, 0);
    const params = meadow.moderatedParams(owner.public_key.toBytes(), @intCast(n % 256)); // each size its own contract (the series)
    const about = try longestAbout(arena);
    const owners = (n + 1 + meadow.max_per_owner - 1) / meadow.max_per_owner;
    const kps = try arena.alloc(Ed25519.KeyPair, owners);
    for (kps, 0..) |*kp, i| kp.* = keyPair(4, i);
    const bodies = try arena.alloc(meadow.Body, n + 1); // the last one is the delta's
    for (bodies, 0..) |*b, i| b.* = .{
        .kind = .list,
        .hive = try hiveParamsFor(arena, kps[i / meadow.max_per_owner].public_key.toBytes(), i),
        .seq = 1,
        .about = about,
    };

    // proof of work on every core
    std.debug.print("moderated meadow: proof of work for {d} records ({d} bits each)…\n", .{ bodies.len, meadow.open_difficulty });
    const start = Io.Timestamp.now(io, .awake);
    var next: std.atomic.Value(usize) = .init(0);
    const cores = std.Thread.getCpuCount() catch 4;
    const threads = try arena.alloc(std.Thread, cores);
    for (threads) |*t| t.* = try std.Thread.spawn(.{}, stampAll, .{ &params, bodies, &next });
    for (threads) |t| t.join();
    const secs = @as(f64, @floatFromInt(start.untilNow(io, .awake).toMilliseconds())) / 1000;
    var tries: u64 = 0;
    for (bodies) |b| tries += b.nonce + 1;
    std.debug.print("  {d} hashes in {d:.1} s on {d} threads ({d:.0} k/s per thread)\n", .{ tries, secs, cores, @as(f64, @floatFromInt(tries)) / secs / @as(f64, @floatFromInt(cores)) / 1000 });

    var lines: std.ArrayList([]const u8) = .empty;
    // moderation, in proportion to the listings: full at the cap
    const m = n * meadow.max_moderation / meadow.max_hives;
    var mods: [meadow.max_mods]Ed25519.KeyPair = undefined;
    var mod_keys: [meadow.max_mods]Key = undefined;
    for (&mods, 0..) |*kp, i| kp.* = keyPair(7, i);
    for (&mod_keys, mods) |*k, kp| k.* = kp.public_key.toBytes();
    std.mem.sort(Key, &mod_keys, {}, struct {
        fn f(_: void, a: Key, b: Key) bool {
            return records.lessKey(a, b);
        }
    }.f);
    const kept = try arena.alloc(meadow.Id, m);
    for (kept, 0..) |*id, i| {
        id.* = @splat(0);
        std.mem.writeInt(u32, id[4..8], @intCast(i), .big); // ids of nothing: their cost is the lookup
    }
    try lines.append(arena, try meadow.sign(arena, owner, &params, .{ .kind = .mods, .seq = 1, .mods = &mod_keys, .kept = kept }));
    for (0..m) |i| {
        const by = mods[i % mods.len];
        try lines.append(arena, try meadow.sign(arena, by, &params, .{ .kind = .ban, .signer = by.public_key.toBytes(), .key = keyPair(8, i).public_key.toBytes(), .seq = 1 }));
    }
    for (bodies, 0..) |b, i| try lines.append(arena, try meadow.sign(arena, kps[i / meadow.max_per_owner], &params, b));
    try finishMeadow(arena, io, wasm, out_dir, "meadow-moderated", &params, lines.items);
}

fn stampAll(params: []const u8, bodies: []meadow.Body, next: *std.atomic.Value(usize)) void {
    var buf: [1200]u8 = undefined;
    while (true) {
        const i = next.fetchAdd(1, .monotonic);
        if (i >= bodies.len) return;
        const b = &bodies[i];
        // "list <hive> <seq> " then the nonce, then " <about>"
        const head = std.fmt.bufPrint(&buf, "list {x} {d} ", .{ b.hive, b.seq }) catch unreachable;
        var nonce: u64 = 0;
        while (true) : (nonce += 1) {
            const tail = std.fmt.bufPrint(buf[head.len..], "{d} {s}", .{ nonce, b.about }) catch unreachable;
            if (meadow.work(meadow.workId(params, buf[0 .. head.len + tail.len])) >= meadow.open_difficulty) break;
        }
        b.nonce = nonce;
    }
}

/// `lines`: signed records, the last one the delta.
fn finishMeadow(arena: Allocator, io: Io, wasm: []const u8, out_dir: []const u8, name: []const u8, params: []const u8, lines: []const []const u8) !void {
    const p = try meadow.checkParams(params);
    var recs: std.ArrayList(meadow.Record) = .empty;
    for (lines[0 .. lines.len - 1]) |line| {
        const r = try meadow.parseLine(arena, line);
        meadow.verify(arena, p, params, r) catch |err| fatal("internal error: a {s} record doesn't verify: {t}", .{ name, err });
        try recs.append(arena, r);
    }
    const kept = try meadow.normalize(arena, p, recs.items);
    if (kept.len != recs.items.len) fatal("internal error: {s} kept {d} of {d}", .{ name, kept.len, recs.items.len });
    const state = try joinLines(arena, meadow.header, kept, struct {
        fn line(r: meadow.Record) []const u8 {
            return r.line;
        }
    }.line);
    const delta = try std.fmt.allocPrint(arena, "{s}\n", .{lines[lines.len - 1]});

    try write(io, out_dir, name, state, params, delta);
    printKey(name, wasm, params);
    std.debug.print("  {d} records, {d} bytes (+ {d} in the delta)\n", .{ kept.len, state.len, delta.len });
    try timeCalls(io, meadow, params, state, delta);
}

// ---- helpers ---------------------------------------------------------------------------

/// A deterministic throwaway key: `kind` and `i` in the seed.
fn keyPair(kind: u8, i: usize) Ed25519.KeyPair {
    var seed: [32]u8 = @splat(0x5a);
    seed[0] = kind;
    std.mem.writeInt(u64, seed[1..9], i, .little);
    return Ed25519.KeyPair.generateDeterministic(seed) catch unreachable;
}

/// A hive of `owner` whose name is the longest allowed (64 characters).
fn hiveParamsFor(arena: Allocator, owner: Key, i: usize) ![]u8 {
    var name: [records.max_name]u8 = @splat('x');
    _ = std.fmt.bufPrint(&name, "mkcost-{d:0>6}-", .{i}) catch unreachable;
    return records.hiveParams(arena, owner, &name);
}

/// The longest `about`: base64 of 384 bytes of JSON, `max_about` characters.
fn longestAbout(arena: Allocator) ![]u8 {
    const json_len = meadow.max_about / 4 * 3;
    const json = try arena.alloc(u8, json_len);
    const head = "{\"description\":\"";
    @memcpy(json[0..head.len], head);
    @memset(json[head.len .. json_len - 2], 'a');
    @memcpy(json[json_len - 2 ..], "\"}");
    const out = try arena.alloc(u8, std.base64.standard.Encoder.calcSize(json_len));
    _ = std.base64.standard.Encoder.encode(out, json);
    if (out.len != meadow.max_about) fatal("internal error: about is {d} characters", .{out.len});
    return out;
}

fn joinLines(arena: Allocator, header: []const u8, recs: anytype, comptime lineOf: anytype) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(arena);
    try out.writer.print("{s}\n", .{header});
    for (recs) |r| try out.writer.print("{s}\n", .{lineOf(r)});
    return out.written();
}

fn write(io: Io, out_dir: []const u8, name: []const u8, state: []const u8, params: []const u8, delta: []const u8) !void {
    const cwd = Io.Dir.cwd();
    var path_buf: [4096]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ out_dir, name });
    try cwd.createDirPath(io, path);
    var dir = try cwd.openDir(io, path, .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = "state.bin", .data = state });
    try dir.writeFile(io, .{ .sub_path = "params.bin", .data = params });
    try dir.writeFile(io, .{ .sub_path = "delta.bin", .data = delta });
}

fn printKey(name: []const u8, wasm: []const u8, params: []const u8) void {
    const key = freenet.types.contractInstanceId(wasm, params);
    var b58: [64]u8 = undefined;
    std.debug.print("{s} key: {s}\n", .{ name, freenet.types.encodeBase58(&b58, &key) });
}

/// The fastest of five runs of validateState, and of updateState with the delta, in microseconds.
fn timeCalls(io: Io, comptime contract: type, params: []const u8, state: []const u8, delta: []const u8) !void {
    var validate_us: i64 = std.math.maxInt(i64);
    var update_us: i64 = std.math.maxInt(i64);
    for (0..5) |_| {
        var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
        defer arena.deinit();
        var c: freenet.Contract = .{ .allocator = arena.allocator(), .parameters = params };
        var t = Io.Timestamp.now(io, .awake);
        if (try contract.validateState(&c, state, .{}) != .valid) fatal("internal error: the state doesn't validate: {s}", .{c.failure orelse ""});
        validate_us = @min(validate_us, t.untilNow(io, .awake).toMicroseconds());

        var enc: freenet.bincode.Writer = .init(arena.allocator());
        try enc.int(u64, 1);
        try enc.tag(1);
        try enc.bytes(delta);
        var updates = try freenet.Updates.init(enc.items());
        t = Io.Timestamp.now(io, .awake);
        _ = contract.updateState(&c, state, &updates) catch |err| fatal("internal error: the update fails: {t} {s}", .{ err, c.failure orelse "" });
        update_us = @min(update_us, t.untilNow(io, .awake).toMicroseconds());
    }
    std.debug.print("  native: validateState {d} µs, updateState (1 new record) {d} µs\n", .{ validate_us, update_us });
}

fn count(arg: []const u8) usize {
    return std.fmt.parseInt(usize, arg, 10) catch fatal("<records> must be a number: {s}", .{arg});
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("mkcost: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}
