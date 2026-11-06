//! mkcomb: turns a git bundle into a comb (state, parameters, key), ready
//! for `fdev publish`. The page does the same in the browser; this is for
//! testing on a node and for scripts.
//!
//!     zig build mkcomb -- <bundle> <out dir>
//!
//! (The build passes the compiled comb contract first, to print the key.)

const std = @import("std");
const freenet = @import("freenet");
const comb = @import("comb.zig");

const Io = std.Io;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 4) fatal("usage: zig build mkcomb -- <bundle> <out dir>", .{});
    const cwd = Io.Dir.cwd();

    const wasm = cwd.readFileAlloc(io, args[1], arena, .limited(64 << 20)) catch |err| fatal("reading {s}: {t}", .{ args[1], err });
    const bundle = cwd.readFileAlloc(io, args[2], arena, .limited(comb.max_bundle + 1)) catch |err| switch (err) {
        error.StreamTooLong => fatal("{s} is over {d} MiB: split the push into several bundles", .{ args[2], comb.max_bundle >> 20 }),
        else => fatal("reading {s}: {t}", .{ args[2], err }),
    };
    const parsed = comb.parseBundle(arena, bundle) catch |err| fatal("{s} isn't a bundle a comb can hold: {t}", .{ args[2], err });

    const state = try comb.buildState(arena, bundle);
    _ = comb.check(arena, state, comb.max_bundle) catch |err| fatal("internal error: the comb doesn't check out: {t}", .{err});
    const params = freenet.types.blake3(&.{state});
    const key = freenet.types.contractInstanceId(wasm, &params);
    var b58: [64]u8 = undefined;

    try cwd.createDirPath(io, args[3]);
    var dir = try cwd.openDir(io, args[3], .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = "state.bin", .data = state });
    try dir.writeFile(io, .{ .sub_path = "params.bin", .data = &params });

    std.debug.print("comb id:  {x}\ncomb key: {s}\nbundle:   v{d}, {t}, {d} objects, {d} prerequisites\n", .{
        &params, freenet.types.encodeBase58(&b58, &key), parsed.version, parsed.format, parsed.objects, parsed.prerequisites.len,
    });
    for (parsed.refs) |r| std.debug.print("ref:      {s} {s}\n", .{ r.name, r.target });

    // native cost of the contract's check, for comparison with a node (BH-06)
    var c: freenet.Contract = .{ .allocator = arena, .parameters = &params };
    const start = Io.Timestamp.now(io, .awake);
    if (try comb.validateState(&c, state, .{}) != .valid) fatal("internal error: the comb doesn't validate", .{});
    std.debug.print("native:   validateState {d} ms\n", .{start.untilNow(io, .awake).toMilliseconds()});
    std.debug.print("wrote {s}/state.bin and params.bin\n", .{args[3]});
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("mkcomb: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}
