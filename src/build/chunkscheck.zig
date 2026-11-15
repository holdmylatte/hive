//! `zig build chunks-check -- <dir>`: reads the cases in <dir>/cases.txt with
//! src/shared/chunks.zig and parity.zig and writes what they make of each, a
//! line per case, to <dir>/zig.txt. tests/chunks_test.js wrote the cases
//! (thousands of manifests bent a little, made from a seed) and, to
//! <dir>/page.txt, what web/chunks.js and web/parity.js make of them;
//! tests/run-jsc.sh compares the two files (`zig build test-web`).
//!
//! The page and the git helper must read the same manifests, refuse the same
//! ones, and make the same bytes (a chunk's id is BLAKE3 of its state, and
//! the ids stand in the manifest), and the format freezes with its first
//! release: the pinned vectors in both test files say they agree on a few
//! texts, this says it for many.
//!
//! A case, and its line in zig.txt:
//!
//!     M <manifest text, hex>     ok <SHA-256 of the text written again> <SHA-256 of its manifest bundle>
//!                                no                      (a reader refuses it)
//!     B <a comb's bundle, hex>   text <SHA-256 of the manifest inside>
//!                                null                    (not a manifest's bundle)
//!                                no                      (one, but refused)
//!     S <seed> <bytes>           <the id of the chunk with these bytes: BLAKE3 hex of its state>
//!     P <seed> <bytes>,<bytes>…  <SHA-256 of the group's P> <SHA-256 of its Q>
//!     G                          <SHA-256 of every group of 1 to 4096 chunks, as "n:first+len,…\n">
//!     C <bundle> <index> <size>  <the bundle's chunks> <the index's> <SHA-256 of their lengths, as "len,…;len,…">
//!                                no                      (too big for a push)
//!
//! `S` and `P` make their bytes from the seed: `bytesOf`.

const std = @import("std");
const freenet = @import("freenet");
const chunks = @import("chunks");
const parity = @import("parity");

const Allocator = std.mem.Allocator;

pub fn main(init: std.process.Init) !void {
    const gpa = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(gpa);
    if (args.len != 2) {
        std.debug.print("usage: chunks-check <dir>\n", .{});
        std.process.exit(2);
    }
    const cwd = std.Io.Dir.cwd();
    const cases = try cwd.readFileAlloc(io, try std.fmt.allocPrint(gpa, "{s}/cases.txt", .{args[1]}), gpa, .limited(256 << 20));
    var out: std.Io.Writer.Allocating = .init(gpa);
    var scratch: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    var lines = std.mem.splitScalar(u8, cases, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        _ = scratch.reset(.retain_capacity);
        const a = scratch.allocator();
        const rest = if (line.len > 2) line[2..] else "";
        switch (line[0]) {
            'M' => {
                const text = try unhex(a, rest);
                if (chunks.parse(a, text)) |m| {
                    const again = try chunks.write(a, m);
                    try out.writer.print("ok {s} {s}\n", .{ &sha256(again), &sha256(try chunks.manifestBundle(a, text)) });
                } else |err| switch (err) {
                    error.InvalidManifest => try out.writer.writeAll("no\n"),
                    error.OutOfMemory => return err,
                }
            },
            'B' => {
                if (chunks.manifestOf(a, try unhex(a, rest))) |found| {
                    if (found) |text| try out.writer.print("text {s}\n", .{&sha256(text)}) else try out.writer.writeAll("null\n");
                } else |err| switch (err) {
                    error.InvalidManifest => try out.writer.writeAll("no\n"),
                    error.OutOfMemory => return err,
                }
            },
            'S' => {
                var words = std.mem.splitScalar(u8, rest, ' ');
                const seed = try std.fmt.parseInt(usize, words.next().?, 10);
                const len = try std.fmt.parseInt(usize, words.next().?, 10);
                const state = try chunks.buildState(a, try bytesOf(a, seed, len));
                try out.writer.print("{x}\n", .{&freenet.types.blake3(&.{state})});
            },
            'P' => {
                var words = std.mem.splitScalar(u8, rest, ' ');
                const seed = try std.fmt.parseInt(usize, words.next().?, 10);
                var lens: std.ArrayList(usize) = .empty;
                var longest: usize = 0;
                var it = std.mem.splitScalar(u8, words.next().?, ',');
                while (it.next()) |n| {
                    try lens.append(a, try std.fmt.parseInt(usize, n, 10));
                    longest = @max(longest, lens.items[lens.items.len - 1]);
                }
                const acc: parity.Acc = try .init(a, longest);
                for (lens.items, 0..) |len, place| acc.add(place, try bytesOf(a, seed + place, len));
                try out.writer.print("{s} {s}\n", .{ &sha256(acc.p), &sha256(acc.q) });
            },
            'G' => {
                var text: std.Io.Writer.Allocating = .init(a);
                for (1..chunks.max_chunks + 1) |n| {
                    try text.writer.print("{d}:", .{n});
                    for (0..chunks.groupCount(n)) |g| {
                        const gr = chunks.group(n, g);
                        for (gr.first..gr.first + gr.len) |i| if (chunks.groupOf(n, i) != g) return error.GroupOfDisagrees;
                        try text.writer.print("{d}+{d},", .{ gr.first, gr.len });
                    }
                    try text.writer.writeByte('\n');
                }
                try out.writer.print("{s}\n", .{&sha256(text.written())});
            },
            'C' => {
                var words = std.mem.splitScalar(u8, rest, ' ');
                const bundle_len = try std.fmt.parseInt(u64, words.next().?, 10);
                const index_len = try std.fmt.parseInt(u64, words.next().?, 10);
                const size = try std.fmt.parseInt(u64, words.next().?, 10);
                if (chunks.cut(bundle_len, index_len, size)) |c| {
                    var text: std.Io.Writer.Allocating = .init(a);
                    inline for (.{ c.bundle, c.index }, 0..) |p, k| {
                        if (k == 1) try text.writer.writeByte(';');
                        for (0..p.count) |i| {
                            if (i > 0) try text.writer.writeByte(',');
                            try text.writer.print("{d}", .{p.len(i)});
                        }
                    }
                    try out.writer.print("{d} {d} {s}\n", .{ c.bundle.count, c.index.count, &sha256(text.written()) });
                } else try out.writer.writeAll("no\n");
            },
            else => return error.UnknownCase,
        }
    }
    try cwd.writeFile(io, .{ .sub_path = try std.fmt.allocPrint(gpa, "{s}/zig.txt", .{args[1]}), .data = out.written() });
}

/// `len` bytes from `seed` (tests/chunks_test.js makes the same; parity.zig's testChunk).
fn bytesOf(a: Allocator, seed: usize, len: usize) ![]u8 {
    const bytes = try a.alloc(u8, len);
    for (bytes, 0..) |*o, j| o.* = @truncate(seed * 31 + j * 7 + (j >> 3) * (seed + 1) + 1);
    return bytes;
}

fn unhex(a: Allocator, hex: []const u8) ![]u8 {
    const bytes = try a.alloc(u8, hex.len / 2);
    return std.fmt.hexToBytes(bytes, hex);
}

fn sha256(bytes: []const u8) [64]u8 {
    var sum: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &sum, .{});
    return std.fmt.bytesToHex(sum, .lower);
}
