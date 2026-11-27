//! HV-170: `mkxz <in> <out>` packs a contract's code for the git helper and
//! hive-runner to embed (src/shared/wasmxz.zig): freenet-zig's xzCompress,
//! deterministic, so the helper's binaries build byte for byte as before
//! (HV-64). It unpacks the result with std's decoder and fails unless that
//! gives the input back, so a program never embeds code that would come out
//! different.

const std = @import("std");
const freenet = @import("freenet");
const wasmxz = @import("wasmxz");

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 3) fatal("usage: mkxz <in> <out>", .{});
    const cwd = std.Io.Dir.cwd();
    const data = cwd.readFileAlloc(io, args[1], arena, .limited(64 << 20)) catch |err| fatal("reading {s}: {t}", .{ args[1], err });
    if (data.len == 0) fatal("{s} is empty", .{args[1]});
    const xz = try freenet.webapp.xzCompress(arena, data);
    const back = wasmxz.unpack(arena, xz) catch |err| fatal("{s}: its .xz doesn't unpack ({t})", .{ args[1], err });
    if (!std.mem.eql(u8, back, data)) fatal("{s}: its .xz unpacks to other bytes", .{args[1]});
    cwd.writeFile(io, .{ .sub_path = args[2], .data = xz }) catch |err| fatal("writing {s}: {t}", .{ args[2], err });
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("mkxz: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}
