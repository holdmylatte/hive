//! mkchunk: turns a file of up to 20 MiB into a chunk (state, parameters,
//! key), ready for `fdev publish` (HV-112). The git helper makes a push's
//! chunks itself; this is for measuring the contract on a node.
//!
//!     zig build mkchunk -- <file> <out dir>
//!
//! (The build passes the compiled chunk contract first, to print the key.)

const std = @import("std");
const freenet = @import("freenet");
const chunks = @import("chunks");
const chunk_contract = @import("chunk_contract");

const Io = std.Io;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 4) fatal("usage: zig build mkchunk -- <file> <out dir>", .{});
    const cwd = Io.Dir.cwd();

    const wasm = cwd.readFileAlloc(io, args[1], arena, .limited(64 << 20)) catch |err| fatal("reading {s}: {t}", .{ args[1], err });
    const bytes = cwd.readFileAlloc(io, args[2], arena, .limited(chunks.max_chunk + 1)) catch |err| switch (err) {
        error.StreamTooLong => fatal("{s} is over {d} MiB: a chunk holds no more", .{ args[2], chunks.max_chunk >> 20 }),
        else => fatal("reading {s}: {t}", .{ args[2], err }),
    };
    const state = try chunks.buildState(arena, bytes);
    _ = chunks.checkState(arena, state) catch |err| fatal("the chunk doesn't check out: {t}", .{err});
    const params = freenet.types.blake3(&.{state});
    const key = freenet.types.contractInstanceId(wasm, &params);
    var b58: [64]u8 = undefined;

    try cwd.createDirPath(io, args[3]);
    var dir = try cwd.openDir(io, args[3], .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = "state.bin", .data = state });
    try dir.writeFile(io, .{ .sub_path = "params.bin", .data = &params });
    std.debug.print("chunk id:  {x}\nchunk key: {s}\nbytes:     {d} (a state of {d})\n", .{ &params, freenet.types.encodeBase58(&b58, &key), bytes.len, state.len });

    // native cost of the contract's check, for comparison with a node (as mkcomb, HV-06)
    var c: freenet.Contract = .{ .allocator = arena, .parameters = &params };
    const start = Io.Timestamp.now(io, .awake);
    if (try chunk_contract.validateState(&c, state, .{}) != .valid) fatal("internal error: the chunk doesn't validate", .{});
    std.debug.print("native:    validateState {d} ms\n", .{start.untilNow(io, .awake).toMilliseconds()});
    std.debug.print("wrote {s}/state.bin and params.bin\n", .{args[3]});
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("mkchunk: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}
