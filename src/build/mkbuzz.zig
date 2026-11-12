//! mkbuzz: a test-only tool that signs a full buzz state with throwaway keys,
//! for measuring the buzz contract's cost on a node (HV-29), as mkhive does
//! for the hive (HV-06).
//!
//!     zig build mkbuzz -- <out dir> [<posts> <hides>]
//!
//! By default the state is at every limit of src/contracts/buzz.zig at once: a mods
//! record with 32 mods and 192 bans (the longest), `max_hides` hides of 64
//! ids each, and `max_posts` - 1 posts (32 issues, the rest comments in their
//! threads) by eight authors, their text sized so the state is just under
//! 2 MiB with the delta. Writes state.bin and params.bin (for `fdev publish`)
//! and delta.bin (one more post: the last one that fits), and times
//! validateState and updateState natively.
//!
//! On a node (DESIGN.md, "Contract cost"): `fdev publish --code
//! zig-out/bin/buzz.wasm --parameters <dir>/params.bin contract --state
//! <dir>/state.bin`, then `fdev execute update <key> <dir>/delta.bin`.
//!
//! (The build passes the compiled buzz contract first, to print the key.)

const std = @import("std");
const freenet = @import("freenet");
const buzz = @import("buzz");
const records = @import("records");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Key = records.Key;
const Id = [32]u8;

const usage = "usage: zig build mkbuzz -- <out dir> [<posts> <hides>]";
const authors = 8;
const issues = 32;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 3 and args.len != 5) fatal(usage, .{});
    const cwd = Io.Dir.cwd();

    const wasm = cwd.readFileAlloc(io, args[1], arena, .limited(64 << 20)) catch |err| fatal("reading {s}: {t}", .{ args[1], err });
    const out_dir = args[2];
    const n_posts = if (args.len == 5) count(args[3], buzz.max_posts - 1, "posts") else buzz.max_posts - 1;
    const n_hides = if (args.len == 5) count(args[4], buzz.max_hides, "hides") else buzz.max_hides;
    if (n_posts < issues) fatal("<posts> is at least {d}", .{issues});

    const owner = records.testKeyPair(0x42);
    const owner_pk = owner.public_key.toBytes();
    const name = try std.fmt.allocPrint(arena, "mkbuzz-{d}-{d}", .{ n_posts, n_hides });
    const params = try buzz.buzzParams(arena, try records.hiveParams(arena, owner_pk, name), 0, 0);
    var writers: [authors]std.crypto.sign.Ed25519.KeyPair = undefined;
    for (&writers, 0..) |*kp, i| kp.* = records.testKeyPair(@intCast(0x60 + i));

    var text: std.Io.Writer.Allocating = .init(arena);
    const w = &text.writer;

    // mods: 32 mods, 192 bans, none of them the writers
    const mods = try arena.alloc(Key, buzz.max_mods);
    for (mods, 0..) |*k, i| k.* = madeUpKey(0x01, i);
    const banned = try arena.alloc(Key, buzz.max_banned);
    for (banned, 0..) |*k, i| k.* = madeUpKey(0x80, i);
    try w.print("{s}\n", .{try buzz.sign(arena, owner, params, .{ .mods = .{ .version = 1, .mods = mods, .banned = banned } })});

    // hides by the owner, 64 made-up ids each (posts that aren't there: they cost the same to check)
    for (0..n_hides) |h| {
        const ids = try arena.alloc(Id, buzz.max_hide_ids);
        for (ids, 0..) |*x, j| x.* = freenet.types.blake3(&.{ "mkbuzz hide", std.mem.asBytes(&h), std.mem.asBytes(&j) });
        std.mem.sort(Id, ids, {}, struct {
            fn lt(_: void, a: Id, b: Id) bool {
                return records.lessKey(a, b);
            }
        }.lt);
        try w.print("{s}\n", .{try buzz.sign(arena, owner, params, .{ .hide = .{ .signer = owner_pk, .reason = .spam, .ids = ids } })});
    }

    // posts: their text fills what's left of 2 MiB (with room for the delta)
    // a post's line without its text: a comment, the longest kind ("post <key> <time> comment <id> - 0 " + " <sig>\n")
    const per_post_overhead = (try buzz.formatBody(arena, .{ .post = .{ .author = owner_pk, .time = 1_700_000_000, .kind = .comment, .thread = @splat(0), .text = "QUFB" } })).len - 4 + 2 + records.sig_hex_len;
    const left = buzz.max_state -| (buzz.header.len + 1 + text.written().len);
    const text_len = @min(buzz.max_post, (left / (n_posts + 1) -| per_post_overhead) / 4 * 4);
    const body = try arena.alloc(u8, text_len);
    for (0..text_len / 4) |i| @memcpy(body[i * 4 ..][0..4], "QUFB");
    var threads: [issues]Id = undefined;
    for (0..n_posts) |i| {
        const kp = writers[i % authors];
        const opens = i < issues;
        const post: buzz.Post = .{
            .author = kp.public_key.toBytes(),
            .time = 1_700_000_000 + i,
            .kind = if (opens) .issue else .comment,
            .thread = if (opens) null else threads[i % issues],
            .text = body,
        };
        const line = try buzz.sign(arena, kp, params, .{ .post = post });
        if (opens) threads[i] = buzz.postId(line[0 .. line.len - 1 - records.sig_hex_len]);
        try w.print("{s}\n", .{line});
    }

    // normalize: the canonical state, as the contract stores it
    const recs = try buzz.parseLines(arena, text.written());
    const state = try buzz.serialize(arena, try buzz.normalize(arena, owner_pk, recs));
    const kept = try buzz.parseState(arena, state);
    if (kept.len != recs.len) fatal("internal error: normalize kept {d} of {d} records", .{ kept.len, recs.len });

    const delta = try std.fmt.allocPrint(arena, "{s}\n", .{try buzz.sign(arena, writers[0], params, .{ .post = .{
        .author = writers[0].public_key.toBytes(),
        .time = 1_800_000_000,
        .kind = .comment,
        .thread = threads[0],
        .text = body,
    } })});
    if (state.len + delta.len > buzz.max_state) fatal("internal error: {d} bytes with the delta, over {d}", .{ state.len + delta.len, buzz.max_state });

    try cwd.createDirPath(io, out_dir);
    var dir = try cwd.openDir(io, out_dir, .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = "state.bin", .data = state });
    try dir.writeFile(io, .{ .sub_path = "params.bin", .data = params });
    try dir.writeFile(io, .{ .sub_path = "delta.bin", .data = delta });

    const key = freenet.types.contractInstanceId(wasm, params);
    var b58: [64]u8 = undefined;
    std.debug.print("buzz key:   {s}\nrecords:    1 mods ({d} mods, {d} bans), {d} hides of {d} ids, {d} posts of {d} text bytes ({d} signatures)\nstate:      {d} bytes (+ {d} in the delta; limit {d})\n", .{
        freenet.types.encodeBase58(&b58, &key), mods.len, banned.len, n_hides, buzz.max_hide_ids, n_posts, text_len, recs.len, state.len, delta.len, buzz.max_state,
    });

    const validate_us = try best(io, params, state, delta, .validate);
    const update_us = try best(io, params, state, delta, .update);
    std.debug.print("native:     validateState {d} µs, updateState (1 new post) {d} µs\n", .{ validate_us, update_us });
    std.debug.print("wrote {s}/state.bin, params.bin and delta.bin\n", .{out_dir});
}

/// Sorted made-up keys: `first` in byte 0, `i` in byte 1.
fn madeUpKey(first: u8, i: usize) Key {
    var k: Key = @splat(0x33);
    k[0] = first + @as(u8, @intCast(i / 256));
    k[1] = @intCast(i % 256);
    return k;
}

const Call = enum { validate, update };

/// The fastest of five runs of one contract call, in microseconds.
fn best(io: Io, params: []const u8, state: []const u8, delta: []const u8, call: Call) !i64 {
    var fastest: i64 = std.math.maxInt(i64);
    for (0..5) |_| {
        var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
        defer arena.deinit();
        var c: freenet.Contract = .{ .allocator = arena.allocator(), .parameters = params };

        var enc: freenet.bincode.Writer = .init(arena.allocator());
        try enc.int(u64, 1);
        try enc.tag(1);
        try enc.bytes(delta);

        const start = Io.Timestamp.now(io, .awake);
        switch (call) {
            .validate => if (try buzz.validateState(&c, state, .{}) != .valid) fatal("internal error: the state doesn't validate", .{}),
            .update => {
                var updates = try freenet.Updates.init(enc.items());
                _ = buzz.updateState(&c, state, &updates) catch |err| fatal("internal error: the update fails: {t} {s}", .{ err, c.failure orelse "" });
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
    std.debug.print("mkbuzz: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}
