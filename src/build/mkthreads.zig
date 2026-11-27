//! mkthreads: a test-only tool that signs a full buzz-thread part and a
//! full buzz-index part with throwaway keys, for measuring the contracts'
//! cost on a node (HV-73), as mkbuzz does for the buzz (HV-29).
//!
//!     zig build mkthreads -- <out dir>
//!
//! Each state is at every limit of its contract at once, with the delta
//! adding its last records:
//!
//! - thread/: a mods record with 32 mods and 192 bans (the longest), 64
//!   hides of 64 ids, and 767 posts (the opening post, then comments) by
//!   eight authors, their text sized so the state is just under 2 MiB with
//!   the delta (one more comment): 833 signatures in all.
//! - index/: the same mods record, 32 hides of 64 ids, 447 opens by 14
//!   authors (32 each at most) with a head each, and 64 orphan heads by the
//!   owner, every field at its longest (24 tags, a 256-byte title); 96
//!   edited titles by the threads' authors and 16 other kinds by the owner,
//!   1 KiB each (HV-160, HV-174); and 128 links (HV-167) by the same 14: 64
//!   from the writer's own thread here (ranked above strangers', HV-174),
//!   64 from another repository with a 64-letter name and a 16-letter
//!   relation; the delta is one more open and its head: every cap at once,
//!   max_lines (1233) signatures in all.
//!
//! Writes state.bin, params.bin, delta.bin and key.txt (base58) in each,
//! and times validateState and updateState natively. Also over.bin (HV-73
//! step 3b): an adversarial delta at the update limits (a full state's
//! lines, under a state's bytes), every record new, signed and dated 1970
//! by strangers, so applying it to state.bin verifies every line and then
//! trims: the costliest update a peer can send. For the index (HV-174) it
//! holds strangers' titles and other kinds (verified, then dropped), copies
//! of the writers' own links (each signer's its own) and new links, and
//! opens with their heads for the rest.
//!
//! On a node (DESIGN.md, "Issues past the buzz's limit"): `fdev publish
//! --code zig-out/bin/buzz-thread.wasm --parameters <dir>/thread/params.bin
//! contract --state <dir>/thread/state.bin`, then `fdev execute update
//! <key> <dir>/thread/delta.bin`; the same for buzz-index.

const std = @import("std");
const freenet = @import("freenet");
const thread = @import("thread");
const index = @import("index");
const L = @import("buzzlines");
const records = @import("records");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Key = records.Key;
const Id = [32]u8;

const usage = "usage: zig build mkthreads -- <out dir>";

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 4) fatal(usage, .{});
    const cwd = Io.Dir.cwd();
    const thread_wasm = cwd.readFileAlloc(io, args[1], arena, .limited(64 << 20)) catch |err| fatal("reading {s}: {t}", .{ args[1], err });
    const index_wasm = cwd.readFileAlloc(io, args[2], arena, .limited(64 << 20)) catch |err| fatal("reading {s}: {t}", .{ args[2], err });
    const out_dir = args[3];

    const owner = records.testKeyPair(0x43);
    const owner_pk = owner.public_key.toBytes();
    const buzz = try L.buzzParams(arena, try records.hiveParams(arena, owner_pk, "mkthreads"), 0, 0);

    // mods: 32 mods, 192 bans, none of them the writers; the buzz's own record
    const mods = try arena.alloc(Key, L.max_mods);
    for (mods, 0..) |*k, i| k.* = madeUpKey(0x01, i);
    const banned = try arena.alloc(Key, L.max_banned);
    for (banned, 0..) |*k, i| k.* = madeUpKey(0x80, i);
    const mods_body: L.Mods = .{ .version = 1, .mods = mods, .banned = banned };

    try cwd.createDirPath(io, out_dir);
    var dir = try cwd.openDir(io, out_dir, .{});
    defer dir.close(io);

    // ---- a thread part ----
    {
        const authors = 8;
        var writers: [authors]Ed25519.KeyPair = undefined;
        for (&writers, 0..) |*kp, i| kp.* = records.testKeyPair(@intCast(0x60 + i));
        const n_posts = thread.max_posts - 1;

        // the text: what's left of 2 MiB after mods and hides, over every post (and the delta)
        var head_text: std.Io.Writer.Allocating = .init(arena);
        const pre_params = try thread.threadParams(arena, buzz, @splat(0), 0);
        try head_text.writer.print("{s}\n", .{try thread.sign(arena, owner, pre_params, .{ .mods = mods_body })});
        for (0..thread.max_hides) |h| try head_text.writer.print("{s}\n", .{try thread.sign(arena, owner, pre_params, .{ .hide = .{ .signer = owner_pk, .reason = .spam, .ids = try madeUpIds(arena, "mkthreads thread hide", h) } })});
        const per_post_overhead = (try thread.formatBody(arena, .{ .post = .{ .author = owner_pk, .time = 1_700_000_000, .kind = .comment, .thread = @splat(0), .text = "QUFB" } })).len - 4 + 2 + records.sig_hex_len;
        const left = thread.max_state -| (thread.header.len + 1 + head_text.written().len);
        const text_len = @min(L.max_post, (left / (n_posts + 1) -| per_post_overhead) / 4 * 4);
        const body = try arena.alloc(u8, text_len);
        for (0..text_len / 4) |i| @memcpy(body[i * 4 ..][0..4], "QUFB");

        // the opening post names the thread: its id, which doesn't depend on the params
        const opening: L.Post = .{ .author = writers[0].public_key.toBytes(), .time = 1_700_000_000, .kind = .issue, .text = body };
        const thread_id = L.recordId(try thread.formatBody(arena, .{ .post = opening }));
        const params = try thread.threadParams(arena, buzz, thread_id, 0);

        var text: std.Io.Writer.Allocating = .init(arena);
        const w = &text.writer;
        try w.print("{s}\n", .{try thread.sign(arena, owner, params, .{ .mods = mods_body })});
        for (0..thread.max_hides) |h| try w.print("{s}\n", .{try thread.sign(arena, owner, params, .{ .hide = .{ .signer = owner_pk, .reason = .spam, .ids = try madeUpIds(arena, "mkthreads thread hide", h) } })});
        try w.print("{s}\n", .{try thread.sign(arena, writers[0], params, .{ .post = opening })});
        for (1..n_posts) |i| {
            const kp = writers[i % authors];
            try w.print("{s}\n", .{try thread.sign(arena, kp, params, .{ .post = .{ .author = kp.public_key.toBytes(), .time = 1_700_000_000 + i, .kind = .comment, .thread = thread_id, .text = body } })});
        }
        const recs = try thread.parseLines(arena, text.written());
        const state = try thread.serialize(arena, try thread.normalize(arena, owner_pk, recs));
        if ((try thread.parseState(arena, state)).len != recs.len) fatal("internal error: normalize dropped a thread record", .{});
        const delta = try std.fmt.allocPrint(arena, "{s}\n", .{try thread.sign(arena, writers[1], params, .{ .post = .{
            .author = writers[1].public_key.toBytes(),
            .time = 1_800_000_000,
            .kind = .comment,
            .thread = thread_id,
            .text = body,
        } })});
        if (state.len + delta.len > thread.max_state) fatal("internal error: {d} bytes with the delta, over {d}", .{ state.len + delta.len, thread.max_state });
        // over.bin: 833 new comments dated 1970 by 8 strangers, under 2 MiB
        var over: std.Io.Writer.Allocating = .init(arena);
        {
            const n = thread.max_lines;
            const each = (thread.max_update - 4096) / n;
            const over_len = @min(L.max_post, (each -| per_post_overhead) / 4 * 4);
            const over_body = body[0..@min(body.len, over_len)];
            for (0..n) |i| {
                const kp = records.testKeyPair(@intCast(0xa0 + i % 8));
                try over.writer.print("{s}\n", .{try thread.sign(arena, kp, params, .{ .post = .{ .author = kp.public_key.toBytes(), .time = i, .kind = .comment, .thread = thread_id, .text = over_body } })});
            }
            if (over.written().len > thread.max_update) fatal("internal error: over.bin is {d} bytes", .{over.written().len});
        }
        const key = try write(io, dir, "thread", thread_wasm, params, state, delta);
        try dir.writeFile(io, .{ .sub_path = "thread/over.bin", .data = over.written() });
        std.debug.print("buzz-thread key: {s}\n  records: 1 mods ({d} mods, {d} bans), {d} hides of {d} ids, {d} posts of {d} text bytes, + 1 post in the delta ({d} signatures)\n  state:   {d} bytes (+ {d} in the delta; limit {d})\n", .{
            key, mods.len, banned.len, thread.max_hides, L.max_hide_ids, n_posts, text_len, recs.len + 1, state.len, delta.len, thread.max_state,
        });
        try timeIt(thread, io, params, state, delta);
        std.debug.print("  over.bin: {d} new lines, {d} bytes\n", .{ thread.max_lines, over.written().len });
        try timeIt(thread, io, params, state, over.written());
    }

    // ---- an index part ----
    {
        const authors = 14; // 32 opens each: 448
        var writers: [authors]Ed25519.KeyPair = undefined;
        for (&writers, 0..) |*kp, i| kp.* = records.testKeyPair(@intCast(0x70 + i));
        const params = try index.indexParams(arena, buzz, 0);
        var tags: [index.max_tags]u16 = undefined;
        for (&tags, 0..) |*x, i| x.* = @intCast(index.max_tag_id - index.max_tags + 1 + i);
        const raw: [index.max_title]u8 = @splat('x');
        const title = try arena.alloc(u8, std.base64.standard.Encoder.calcSize(index.max_title));
        _ = std.base64.standard.Encoder.encode(title, &raw);

        var text: std.Io.Writer.Allocating = .init(arena);
        const w = &text.writer;
        try w.print("{s}\n", .{try index.sign(arena, owner, params, .{ .mods = mods_body })});
        for (0..index.max_hides) |h| try w.print("{s}\n", .{try index.sign(arena, owner, params, .{ .hide = .{ .signer = owner_pk, .reason = .@"off-topic", .ids = try madeUpIds(arena, "mkthreads index hide", h) } })});
        const n_opens = index.max_opens - 1;
        var delta_text: std.Io.Writer.Allocating = .init(arena);
        for (0..n_opens + 1) |i| {
            const kp = writers[i % authors];
            const th = freenet.types.blake3(&.{ "mkthreads thread", std.mem.asBytes(&i) });
            const out = if (i == n_opens) &delta_text.writer else w;
            try out.print("{s}\n", .{try index.sign(arena, kp, params, .{ .open = .{ .author = kp.public_key.toBytes(), .time = records.max_int - 1000 + i, .kind = .pollen, .thread = th, .nonce = records.max_int, .tags = &tags, .title = title } })});
            try out.print("{s}\n", .{try index.sign(arena, kp, params, .{ .head = .{ .signer = kp.public_key.toBytes(), .thread = th, .seq = records.max_int, .status = .merged, .tags = &tags } })});
        }
        for (0..index.max_orphans) |i| {
            const th = freenet.types.blake3(&.{ "mkthreads old thread", std.mem.asBytes(&i) });
            try w.print("{s}\n", .{try index.sign(arena, owner, params, .{ .head = .{ .signer = owner_pk, .thread = th, .seq = records.max_int, .status = .merged, .tags = &tags } })});
        }
        // HV-160, HV-174: 128 titles by the threads' authors, 32 other kinds by the owner, at their longest
        for (0..index.max_titles) |i| {
            const kp = writers[i % authors];
            const th = freenet.types.blake3(&.{ "mkthreads thread", std.mem.asBytes(&i) });
            try w.print("{s}\n", .{try index.sign(arena, kp, params, .{ .title = .{ .signer = kp.public_key.toBytes(), .thread = th, .seq = records.max_int, .title = title } })});
        }
        for (0..index.max_others) |i| try w.print("{s}\n", .{try index.sign(arena, owner, params, .{ .other = .{ .kind = "zzzzzzzzzzzzzzzz", .signer = owner_pk, .rest = try otherRest(arena, i) } })});
        // HV-167: 128 links (HV-174) by the writers: the first 64 from the writer's own thread
        // here (ranked above strangers'), the rest at their longest, from another repository
        const from: index.From = .{ .owner = madeUpKey(0xfe, 0), .name = records.repeat("n", records.max_name) };
        const rel = records.repeat("z", index.max_rel);
        const own_links = index.max_links / 2;
        var state_links: [index.max_links]index.Link = undefined;
        for (0..index.max_links) |i| {
            const kp = writers[i % authors];
            const to = freenet.types.blake3(&.{ "mkthreads thread", std.mem.asBytes(&i) });
            state_links[i] = if (i < own_links)
                .{ .signer = kp.public_key.toBytes(), .time = records.max_int - 1000 + i, .thread = to, .to = freenet.types.blake3(&.{ "mkthreads thread", std.mem.asBytes(&(i + 1)) }) }
            else
                .{ .signer = kp.public_key.toBytes(), .time = records.max_int - 1000 + i, .from = from, .thread = freenet.types.blake3(&.{"mkthreads linking thread"}), .to = to, .rel = rel, .nonce = records.max_int };
            try w.print("{s}\n", .{try index.sign(arena, kp, params, .{ .link = state_links[i] })});
        }
        const recs = try index.parseLines(arena, text.written());
        const state = try index.serialize(arena, try index.normalize(arena, owner_pk, recs));
        if ((try index.parseState(arena, state)).len != recs.len) fatal("internal error: normalize dropped an index record", .{});
        const delta = delta_text.written();
        const all = try index.serialize(arena, try index.normalize(arena, owner_pk, try std.mem.concat(arena, index.Record, &.{ recs, try index.parseLines(arena, delta) })));
        if ((try index.parseState(arena, all)).len != recs.len + 2) fatal("internal error: the delta doesn't fit", .{});
        if (all.len > index.max_state) fatal("internal error: {d} bytes with the delta, over {d}", .{ all.len, index.max_state });
        // over.bin: a full state's lines but one, every one new, signed and dated 1970 by
        // strangers: 192 links, 128 titles and 32 other kinds (verified, then dropped:
        // not the authors', not a keeper's), and opens with a head each for the rest
        var over: std.Io.Writer.Allocating = .init(arena);
        const over_opens = (index.max_lines - 1 - index.max_links - index.max_titles - index.max_others) / 2;
        for (0..index.max_titles) |i| {
            const kp = records.testKeyPair(@intCast(0xc0 + i % 16));
            const th = freenet.types.blake3(&.{ "mkthreads thread", std.mem.asBytes(&i) });
            try over.writer.print("{s}\n", .{try index.sign(arena, kp, params, .{ .title = .{ .signer = kp.public_key.toBytes(), .thread = th, .seq = records.max_int, .title = title } })});
        }
        for (0..index.max_others) |i| {
            const kp = records.testKeyPair(@intCast(0xe0 + i % 16));
            try over.writer.print("{s}\n", .{try index.sign(arena, kp, params, .{ .other = .{ .kind = "zzzzzzzzzzzzzzzz", .signer = kp.public_key.toBytes(), .rest = try otherRest(arena, i) } })});
        }
        // links: the first 64 copies of the writers' own (each signer's its own), the rest new
        for (0..index.max_links) |i| {
            const kp = records.testKeyPair(@intCast(0xd0 + i % 16));
            const to = freenet.types.blake3(&.{ "mkthreads over link", std.mem.asBytes(&i) });
            var x: index.Link = if (i < own_links) state_links[i] else .{ .signer = undefined, .time = i, .from = from, .thread = to, .to = freenet.types.blake3(&.{ "mkthreads thread", std.mem.asBytes(&i) }), .rel = rel, .nonce = records.max_int };
            x.signer = kp.public_key.toBytes();
            x.time = i;
            try over.writer.print("{s}\n", .{try index.sign(arena, kp, params, .{ .link = x })});
        }
        for (0..over_opens) |i| {
            const kp = records.testKeyPair(@intCast(0xb0 + i % 16));
            const th = freenet.types.blake3(&.{ "mkthreads over", std.mem.asBytes(&i) });
            try over.writer.print("{s}\n", .{try index.sign(arena, kp, params, .{ .open = .{ .author = kp.public_key.toBytes(), .time = i, .kind = .pollen, .thread = th, .nonce = records.max_int, .tags = &tags, .title = title } })});
            try over.writer.print("{s}\n", .{try index.sign(arena, kp, params, .{ .head = .{ .signer = kp.public_key.toBytes(), .thread = th, .seq = records.max_int, .status = .merged, .tags = &tags } })});
        }
        if (over.written().len > index.max_update) fatal("internal error: over.bin is {d} bytes", .{over.written().len});
        const key = try write(io, dir, "index", index_wasm, params, state, delta);
        try dir.writeFile(io, .{ .sub_path = "index/over.bin", .data = over.written() });
        std.debug.print("buzz-index key: {s}\n  records: 1 mods, {d} hides of {d} ids, {d} opens and their heads, {d} orphan heads, {d} titles, {d} other kinds, {d} links, + 1 open and its head in the delta ({d} signatures; max_lines {d})\n  state:   {d} bytes ({d} with the delta; limit {d})\n", .{
            key, index.max_hides, L.max_hide_ids, n_opens, index.max_orphans, index.max_titles, index.max_others, index.max_links, recs.len + 2, index.max_lines, state.len, all.len, index.max_state,
        });
        try timeIt(index, io, params, state, delta);
        std.debug.print("  over.bin: {d} new lines, {d} bytes\n", .{ over_opens * 2 + index.max_links + index.max_titles + index.max_others, over.written().len });
        try timeIt(index, io, params, state, over.written());
    }
    std.debug.print("wrote {s}/thread and {s}/index: state.bin, params.bin, delta.bin, over.bin, key.txt\n", .{ out_dir, out_dir });
}

fn write(io: Io, dir: Io.Dir, sub: []const u8, wasm: []const u8, params: []const u8, state: []const u8, delta: []const u8) ![]const u8 {
    try dir.createDirPath(io, sub);
    var d = try dir.openDir(io, sub, .{});
    defer d.close(io);
    try d.writeFile(io, .{ .sub_path = "state.bin", .data = state });
    try d.writeFile(io, .{ .sub_path = "params.bin", .data = params });
    try d.writeFile(io, .{ .sub_path = "delta.bin", .data = delta });
    const key = freenet.types.contractInstanceId(wasm, params);
    var b58: [64]u8 = undefined;
    const s = freenet.types.encodeBase58(&b58, &key);
    try d.writeFile(io, .{ .sub_path = "key.txt", .data = s });
    return std.heap.page_allocator.dupe(u8, s);
}

/// HV-174: an other kind's fields at their longest (the unsigned part 1 KiB), the `i`th.
fn otherRest(arena: Allocator, i: usize) ![]const u8 {
    const rest = try arena.alloc(u8, index.max_other_line - "zzzzzzzzzzzzzzzz ".len - 64 - 1);
    @memset(rest, 'q');
    rest[0] = 'a' + @as(u8, @intCast(i / 26));
    rest[1] = 'a' + @as(u8, @intCast(i % 26));
    return rest;
}

/// Sorted made-up keys: `first` in byte 0, `i` in byte 1.
fn madeUpKey(first: u8, i: usize) Key {
    var k: Key = @splat(0x33);
    k[0] = first + @as(u8, @intCast(i / 256));
    k[1] = @intCast(i % 256);
    return k;
}

/// 64 sorted made-up ids (records that aren't there: they cost the same to check).
fn madeUpIds(arena: Allocator, label: []const u8, h: usize) ![]const Id {
    const ids = try arena.alloc(Id, L.max_hide_ids);
    for (ids, 0..) |*x, j| x.* = freenet.types.blake3(&.{ label, std.mem.asBytes(&h), std.mem.asBytes(&j) });
    std.mem.sort(Id, ids, {}, struct {
        fn lt(_: void, a: Id, b: Id) bool {
            return records.lessKey(a, b);
        }
    }.lt);
    return ids;
}

/// The fastest of five runs of validateState and updateState (the delta), natively.
fn timeIt(comptime C: type, io: Io, params: []const u8, state: []const u8, delta: []const u8) !void {
    var best: [2]i64 = .{ std.math.maxInt(i64), std.math.maxInt(i64) };
    for (0..2) |call| for (0..5) |_| {
        var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
        defer arena.deinit();
        var c: freenet.Contract = .{ .allocator = arena.allocator(), .parameters = params };
        var enc: freenet.bincode.Writer = .init(arena.allocator());
        try enc.int(u64, 1);
        try enc.tag(1);
        try enc.bytes(delta);
        const start = Io.Timestamp.now(io, .awake);
        if (call == 0) {
            if (try C.validateState(&c, state, .{}) != .valid) fatal("internal error: the state doesn't validate", .{});
        } else {
            var updates = try freenet.Updates.init(enc.items());
            _ = C.updateState(&c, state, &updates) catch |err| fatal("internal error: the update fails: {t} {s}", .{ err, c.failure orelse "" });
        }
        best[call] = @min(best[call], start.untilNow(io, .awake).toMicroseconds());
    };
    std.debug.print("  native:  validateState {d} µs, updateState (the delta) {d} µs\n", .{ best[0], best[1] });
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("mkthreads: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}
