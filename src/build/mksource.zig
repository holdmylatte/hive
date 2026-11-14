//! mksource: a source archive (HV-104) from a directory, ready for `fdev
//! publish`: state.bin, params.bin, and key.txt with its key and URL. For
//! tests; `git hive source <tag>` makes one from a tag.
//!
//!     zig build mksource -- <out dir> <name> <tag> <dir>
//!
//! Regular files (0755 when executable) and symbolic links, as git would
//! hold them; `.git` is skipped. (The build passes the compiled source
//! contract first, to print the key.)

const std = @import("std");
const freenet = @import("freenet");
const source = @import("source");

const Io = std.Io;

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 6) fatal("usage: zig build mksource -- <out dir> <name> <tag> <dir>", .{});
    const cwd = Io.Dir.cwd();
    const wasm = try cwd.readFileAlloc(io, args[1], arena, .limited(64 << 20));
    const out_path = args[2];

    var root = cwd.openDir(io, args[5], .{ .iterate = true }) catch |err| fatal("{s}: {t}", .{ args[5], err });
    defer root.close(io);
    var entries: std.ArrayList(source.Entry) = .empty;
    var walker = try root.walk(arena);
    while (try walker.next(io)) |e| {
        if (std.mem.eql(u8, e.path, ".git") or std.mem.startsWith(u8, e.path, ".git/")) continue;
        const path = try arena.dupe(u8, e.path);
        switch (e.kind) {
            .file => {
                const st = try root.statFile(io, path, .{});
                const data = try root.readFileAlloc(io, path, arena, .limited(source.max_archive));
                const exec = @intFromEnum(st.permissions) & 0o100 != 0;
                try entries.append(arena, .{ .path = path, .kind = if (exec) .executable else .file, .data = data });
            },
            .sym_link => {
                var buf: [4096]u8 = undefined;
                const n = try root.readLink(io, path, &buf);
                try entries.append(arena, .{ .path = path, .kind = .symlink, .data = try arena.dupe(u8, buf[0..n]) });
            },
            else => {},
        }
    }
    const built = source.build(arena, args[3], args[4], entries.items) catch |err| fatal("{t}", .{err});
    const params = freenet.types.blake3(&.{built.state});
    const id = freenet.types.contractInstanceId(wasm, &params);
    var b58: [64]u8 = undefined;
    const key = freenet.types.encodeBase58(&b58, &id);

    try cwd.createDirPath(io, out_path);
    var out = try cwd.openDir(io, out_path, .{});
    defer out.close(io);
    try out.writeFile(io, .{ .sub_path = "state.bin", .data = built.state });
    try out.writeFile(io, .{ .sub_path = "params.bin", .data = &params });
    const text = try std.fmt.allocPrint(arena, "key {s}\nfile {s}\nurl /v1/contract/web/{s}/{s}\nsize {d}\n", .{ key, built.file, key, built.file, built.size });
    try out.writeFile(io, .{ .sub_path = "key.txt", .data = text });
    std.debug.print("{s}", .{text});
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("mksource: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}
