//! HV-170: a contract's code, embedded xz-compressed in the git helper and
//! hive-runner and unpacked the first time it's used.
//!
//! The tools archive holds six helpers and three runners, uncompressed (a
//! stored .xz: archive.zig says why), and every helper carried the code of
//! the eight contracts it puts (1.27 MB), every runner six (0.73 MB). Packed
//! by `src/build/mkxz.zig` (freenet-zig's deterministic LZMA2 encoder, checked
//! against std's decoder there), they take about a quarter of that. The code
//! that comes out is the contract's byte for byte, so its hash, and every
//! contract id made from it, is what it was.
//!
//! Neither program uses threads, so a plain global is enough.

const std = @import("std");

pub const Lazy = struct {
    /// the .xz from mkxz
    xz: []const u8,
    bytes: ?[]const u8 = null,

    /// The contract's code, unpacked once for the life of the process.
    pub fn get(self: *Lazy) []const u8 {
        if (self.bytes) |b| return b;
        const b = unpack(std.heap.page_allocator, self.xz) catch |err|
            std.debug.panic("a contract's code built into this program doesn't unpack ({t})", .{err});
        self.bytes = b;
        return b;
    }
};

/// The data inside an .xz stream (std's decoder; the stream's CRC32 is checked).
pub fn unpack(gpa: std.mem.Allocator, xz: []const u8) ![]u8 {
    var in: std.Io.Reader = .fixed(xz);
    var dec = try std.compress.xz.Decompress.init(&in, gpa, &.{});
    defer dec.deinit();
    return dec.reader.allocRemaining(gpa, .unlimited);
}

test "unpack: what freenet-zig's xzCompress packed" {
    const freenet = @import("freenet");
    const a = std.testing.allocator;
    const line = "(module (func (export \"validate_state\")))\n";
    var data: [line.len * 500]u8 = undefined;
    for (0..500) |i| @memcpy(data[i * line.len ..][0..line.len], line);
    const xz = try freenet.webapp.xzCompress(a, &data);
    defer a.free(xz);
    try std.testing.expect(xz.len < data.len / 4);
    const back = try unpack(a, xz);
    defer a.free(back);
    try std.testing.expectEqualStrings(&data, back);
    var lazy: Lazy = .{ .xz = xz };
    try std.testing.expectEqualStrings(&data, lazy.get());
    try std.testing.expectEqual(lazy.get().ptr, lazy.get().ptr); // once
}
