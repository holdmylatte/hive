//! Chunked pushes (HV-112): a push over a comb's 20 MiB is one git bundle cut
//! by bytes into chunks, each in its own immutable `chunk` contract
//! (src/contracts/chunk.zig), and listed in the hive by a manifest that is an
//! ordinary comb. So a commit or a file of any size goes in, as one push line.
//!
//! **A chunk's state** is freenet-zig's web-app layout, like a comb's:
//!
//!     [u64 BE 0: no metadata][u64 BE archive length][archive]
//!     archive = stored .xz around a strict ustar tar (archive.zig) of exactly
//!               index.html  the pinned page `chunk.html` (no scripts)
//!               chunk       the bytes, 1 to `max_chunk` of them
//!
//!     http://127.0.0.1:7509/v1/contract/web/<chunk key>/chunk
//!
//! Its id is BLAKE3 of the state (the contract's parameters). The contract
//! checks the layout, the page and the size, nothing about the bytes: they
//! mean something only next to the other chunks of their push.
//!
//! **The manifest** is the blob a manifest comb holds. The comb's bundle is a
//! real, self-consistent git bundle, always version 2 (SHA-1), whatever the
//! repository's format: no prerequisites, one ref, `refs/hive/chunks`, naming
//! the pack's only object, that blob (`manifestBundle`). The comb contract
//! takes it as any bundle. The blob:
//!
//!     hive-chunks-v1
//!     bundle <bytes> <BLAKE3 hex of the whole bundle>
//!     index <bytes> <BLAKE3 hex of the pack index>
//!     chunk <chunk id hex> <bytes>      the bundle's bytes, in order (1 or more)
//!     ichunk <chunk id hex> <bytes>     the pack index's bytes, in order (1 or more)
//!     (an empty line)
//!     <the big bundle's own header, verbatim, through its "\n\n">
//!
//! The big bundle is what git would write: `# v2 git bundle` (or v3 with
//! `@object-format=sha256`), prerequisites, refs, an empty line, then a
//! self-contained pack. The index is git's .idx version 2 for that pack
//! (`git index-pack`; packindex.zig for the layout, with the 64-bit offset
//! table past 2 GiB). The header is repeated in the manifest so a reader
//! orders pushes by prerequisites and lists refs without fetching a chunk.
//!
//! Numbers are decimal, no leading zeros; ids and hashes 64 lowercase hex;
//! one space between words; every line ends in "\n". A chunk is 1 byte to
//! `max_chunk`, the lists hold `max_chunks` lines together, and the lengths
//! add up to the totals. A reader checks every chunk against its id and
//! length as it reads it, then the total's BLAKE3, and that the bundle's
//! first bytes are the header given (`parse` checks the manifest itself).

const std = @import("std");
const freenet = @import("freenet");
const archive = @import("archive");
const packindex = @import("packindex");

const Allocator = std.mem.Allocator;

// ---- a chunk's state (the chunk contract) -------------------------------------------

/// The page every chunk holds, so a chunk can't carry a web app of its own.
pub const page = @embedFile("chunk.html");
/// A chunk's bytes at most: a comb's limit, whose larger check (HV-06) stays
/// well within a contract call's 5 s on slow cores. Part of the contract.
pub const max_chunk = 20 * 1024 * 1024;
/// The size the git helper cuts at (HV-112's measurement; not part of the contract).
pub const default_chunk = 4 * 1024 * 1024;

pub const StateError = error{ InvalidState, InvalidArchive, TooLarge, OutOfMemory };

/// The bytes inside a chunk state, checked as the contract checks it.
pub fn checkState(gpa: Allocator, state: []const u8) StateError![]const u8 {
    return checkStateMax(gpa, state, max_chunk);
}

fn checkStateMax(gpa: Allocator, state: []const u8, max: usize) StateError![]const u8 {
    const parsed = freenet.webapp.parseState(state) catch return error.InvalidState;
    if (parsed.metadata.len != 0) return error.InvalidState;
    const files = archive.unpackUpTo(gpa, parsed.archive, max + page.len + 64 * 1024, 2) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidArchive,
    };
    if (files.len != 2) return error.InvalidArchive;
    const index = archive.find(files, "index.html") orelse return error.InvalidArchive;
    if (!std.mem.eql(u8, index.data, page)) return error.InvalidArchive;
    const chunk = archive.find(files, "chunk") orelse return error.InvalidArchive;
    if (chunk.data.len == 0) return error.InvalidArchive;
    if (chunk.data.len > max) return error.TooLarge;
    return chunk.data;
}

/// The state for a chunk's `bytes` (the page builds the same in JS). Its id is BLAKE3 of the result.
pub fn buildState(gpa: Allocator, bytes: []const u8) Allocator.Error![]u8 {
    const xz = try archive.pack(gpa, &.{
        .{ .name = "index.html", .data = page },
        .{ .name = "chunk", .data = bytes },
    });
    return freenet.webapp.buildState(gpa, "", xz);
}

// ---- the manifest ---------------------------------------------------------------------

pub const magic = "hive-chunks-v1\n";
/// The ref a manifest comb's bundle names, and nothing else.
pub const manifest_ref = "refs/hive/chunks";
/// `chunk` and `ichunk` lines together, at most.
pub const max_chunks = 4096;
/// The big bundle's header at most (comb.zig max_header).
pub const max_header = 1024 * 1024;
/// A manifest's text at most: a line is under 96 bytes.
pub const max_manifest = max_header + max_chunks * 96 + 1024;

pub const Piece = struct { id: [32]u8, len: u64 };

pub const Manifest = struct {
    bundle_len: u64,
    bundle_hash: [32]u8,
    index_len: u64,
    index_hash: [32]u8,
    /// the bundle's bytes, in order
    chunks: []const Piece,
    /// the pack index's bytes, in order
    ichunks: []const Piece,
    /// the bundle's header, through its "\n\n"
    header: []const u8,

    /// Object ids (hex) the receiving repository must already have: the header's "-<id>" lines.
    pub fn prerequisites(m: Manifest, gpa: Allocator) Allocator.Error![]const []const u8 {
        var out: std.ArrayList([]const u8) = .empty;
        var lines = std.mem.splitScalar(u8, m.header[0 .. m.header.len - 2], '\n');
        while (lines.next()) |line| if (line.len > 1 and line[0] == '-') {
            const sp = std.mem.indexOfScalar(u8, line, ' ') orelse line.len;
            try out.append(gpa, line[1..sp]);
        };
        return out.items;
    }
};

pub const ManifestError = error{ InvalidManifest, OutOfMemory };

/// Whether `m` is one `parse` gives: the rules at the top.
pub fn valid(m: Manifest) bool {
    if (!validHeader(m.header)) return false;
    if (m.chunks.len == 0 or m.ichunks.len == 0 or m.chunks.len + m.ichunks.len > max_chunks) return false;
    var total: u64 = 0;
    for (m.chunks) |p| {
        if (p.len == 0 or p.len > max_chunk) return false;
        total += p.len;
    }
    if (total != m.bundle_len or m.header.len >= m.bundle_len) return false;
    total = 0;
    for (m.ichunks) |p| {
        if (p.len == 0 or p.len > max_chunk) return false;
        total += p.len;
    }
    return total == m.index_len;
}

/// A git bundle's header: its first line, no empty line before its end.
fn validHeader(h: []const u8) bool {
    if (h.len > max_header or h.len < "# v2 git bundle\n\n".len) return false;
    if (!std.mem.startsWith(u8, h, "# v2 git bundle\n") and !std.mem.startsWith(u8, h, "# v3 git bundle\n")) return false;
    return std.mem.indexOf(u8, h, "\n\n") == h.len - 2;
}

/// The manifest's text.
pub fn write(gpa: Allocator, m: Manifest) ManifestError![]u8 {
    if (!valid(m)) return error.InvalidManifest;
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(gpa, magic);
    try out.print(gpa, "bundle {d} {x}\n", .{ m.bundle_len, &m.bundle_hash });
    try out.print(gpa, "index {d} {x}\n", .{ m.index_len, &m.index_hash });
    for (m.chunks) |p| try out.print(gpa, "chunk {x} {d}\n", .{ &p.id, p.len });
    for (m.ichunks) |p| try out.print(gpa, "ichunk {x} {d}\n", .{ &p.id, p.len });
    try out.append(gpa, '\n');
    try out.appendSlice(gpa, m.header);
    return out.toOwnedSlice(gpa);
}

/// Reads a manifest's text, with every check at the top. `header` points into `text`.
pub fn parse(gpa: Allocator, text: []const u8) ManifestError!Manifest {
    if (text.len > max_manifest or !std.mem.startsWith(u8, text, magic)) return error.InvalidManifest;
    var pos: usize = magic.len;
    const bundle = try totalLine(text, &pos, "bundle ");
    const index = try totalLine(text, &pos, "index ");
    var chunks: std.ArrayList(Piece) = .empty;
    var ichunks: std.ArrayList(Piece) = .empty;
    while (true) {
        const end = std.mem.indexOfScalarPos(u8, text, pos, '\n') orelse return error.InvalidManifest;
        const line = text[pos..end];
        pos = end + 1;
        if (line.len == 0) break;
        if (chunks.items.len + ichunks.items.len == max_chunks) return error.InvalidManifest;
        if (std.mem.startsWith(u8, line, "chunk ")) {
            if (ichunks.items.len > 0) return error.InvalidManifest; // the bundle's first
            try chunks.append(gpa, try pieceOf(line["chunk ".len..]));
        } else if (std.mem.startsWith(u8, line, "ichunk ")) {
            try ichunks.append(gpa, try pieceOf(line["ichunk ".len..]));
        } else return error.InvalidManifest;
    }
    const m: Manifest = .{
        .bundle_len = bundle.len,
        .bundle_hash = bundle.id,
        .index_len = index.len,
        .index_hash = index.id,
        .chunks = chunks.items,
        .ichunks = ichunks.items,
        .header = text[pos..],
    };
    if (!valid(m)) return error.InvalidManifest;
    return m;
}

/// "<prefix><bytes> <hash hex>\n" at `pos`.
fn totalLine(text: []const u8, pos: *usize, prefix: []const u8) error{InvalidManifest}!Piece {
    const end = std.mem.indexOfScalarPos(u8, text, pos.*, '\n') orelse return error.InvalidManifest;
    const line = text[pos.*..end];
    pos.* = end + 1;
    if (!std.mem.startsWith(u8, line, prefix)) return error.InvalidManifest;
    const rest = line[prefix.len..];
    const sp = std.mem.indexOfScalar(u8, rest, ' ') orelse return error.InvalidManifest;
    return .{ .len = try number(rest[0..sp]), .id = try hash(rest[sp + 1 ..]) };
}

/// "<id hex> <bytes>"
fn pieceOf(rest: []const u8) error{InvalidManifest}!Piece {
    if (rest.len < 66 or rest[64] != ' ') return error.InvalidManifest;
    return .{ .id = try hash(rest[0..64]), .len = try number(rest[65..]) };
}

fn hash(hex: []const u8) error{InvalidManifest}![32]u8 {
    if (hex.len != 64) return error.InvalidManifest;
    for (hex) |c| if (!std.ascii.isDigit(c) and !(c >= 'a' and c <= 'f')) return error.InvalidManifest;
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return error.InvalidManifest;
    return out;
}

/// Decimal, no sign, no leading zero, at most what `max_chunks` chunks hold.
fn number(digits: []const u8) error{InvalidManifest}!u64 {
    if (digits.len == 0 or digits.len > 12 or digits[0] == '0') return error.InvalidManifest;
    var n: u64 = 0;
    for (digits) |c| {
        if (!std.ascii.isDigit(c)) return error.InvalidManifest;
        n = n * 10 + (c - '0');
    }
    if (n > @as(u64, max_chunks) * max_chunk) return error.InvalidManifest;
    return n;
}

// ---- the manifest's bundle ------------------------------------------------------------

const bundle_v2 = "# v2 git bundle\n";
/// A manifest bundle's header is this long: the first line, a SHA-1 in hex, " refs/hive/chunks", "\n\n".
const manifest_header_len = bundle_v2.len + 40 + 1 + manifest_ref.len + 2;

/// The git bundle a manifest comb holds for the manifest `text`: one ref,
/// `refs/hive/chunks`, naming a blob with the text, the pack's only object.
/// The same bytes for the same text (the blob is deflated as stored blocks).
pub fn manifestBundle(gpa: Allocator, text: []const u8) Allocator.Error![]u8 {
    const id = packindex.objectId(.sha1, .{ .kind = .blob, .data = text });
    var out: std.ArrayList(u8) = .empty;
    try out.print(gpa, bundle_v2 ++ "{x} " ++ manifest_ref ++ "\n\n", .{id[0..20]});
    const pack_start = out.items.len;
    try out.appendSlice(gpa, "PACK" ++ "\x00\x00\x00\x02" ++ "\x00\x00\x00\x01");
    // the object's header: its kind (3, a blob) and size, 4 bits then 7 at a time
    var size: u64 = text.len;
    var first: u8 = (3 << 4) | @as(u8, @intCast(size & 15));
    size >>= 4;
    while (true) {
        try out.append(gpa, if (size > 0) first | 0x80 else first);
        if (size == 0) break;
        first = @intCast(size & 0x7f);
        size >>= 7;
    }
    // zlib: stored deflate blocks, then Adler-32
    try out.appendSlice(gpa, &.{ 0x78, 0x01 });
    var rest = text;
    while (true) {
        const n: u16 = @intCast(@min(rest.len, 0xffff));
        const last = n == rest.len;
        var head: [5]u8 = undefined;
        head[0] = @intFromBool(last);
        std.mem.writeInt(u16, head[1..3], n, .little);
        std.mem.writeInt(u16, head[3..5], ~n, .little);
        try out.appendSlice(gpa, &head);
        try out.appendSlice(gpa, rest[0..n]);
        rest = rest[n..];
        if (last) break;
    }
    var adler: [4]u8 = undefined;
    std.mem.writeInt(u32, &adler, std.hash.Adler32.hash(text), .big);
    try out.appendSlice(gpa, &adler);
    const sum = packindex.ObjectFormat.sha1.hash(&.{out.items[pack_start..]});
    try out.appendSlice(gpa, sum[0..20]);
    return out.toOwnedSlice(gpa);
}

/// The manifest's text when `bundle` (a comb's push.bundle) is a manifest's,
/// null when it's any other bundle; error.InvalidManifest when it names
/// `refs/hive/chunks` alone but isn't one blob with that id.
pub fn manifestOf(gpa: Allocator, bundle: []const u8) ManifestError!?[]const u8 {
    if (bundle.len <= manifest_header_len or !std.mem.startsWith(u8, bundle, bundle_v2)) return null;
    if (!std.mem.eql(u8, bundle[bundle_v2.len + 40 .. manifest_header_len], " " ++ manifest_ref ++ "\n\n")) return null;
    var id: [32]u8 = @splat(0);
    const hex = bundle[bundle_v2.len..][0..40];
    for (hex) |c| if (!std.ascii.isDigit(c) and !(c >= 'a' and c <= 'f')) return error.InvalidManifest;
    _ = std.fmt.hexToBytes(id[0..20], hex) catch return error.InvalidManifest;
    const pack = bundle[manifest_header_len..];
    if (pack.len > max_manifest + 64 * 1024 or pack.len < 12 + 20) return error.InvalidManifest;
    if (std.mem.readInt(u32, pack[8..12], .big) != 1) return error.InvalidManifest;
    var known: packindex.Objects = .empty;
    _ = packindex.indexPack(gpa, .sha1, pack, &known) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidManifest,
    };
    const obj = known.get(id) orelse return error.InvalidManifest;
    if (obj.kind != .blob or obj.data.len > max_manifest) return error.InvalidManifest;
    return obj.data;
}

// ---- tests ------------------------------------------------------------------------------

const testing = std.testing;

/// `s`, `n` times (tests).
fn rep(comptime s: []const u8, comptime n: usize) *const [s.len * n]u8 {
    const S = struct {
        const value: [s.len * n]u8 = blk: {
            @setEvalBranchQuota(10 * s.len * n + 1000);
            var out: [s.len * n]u8 = undefined;
            for (0..n) |i| @memcpy(out[i * s.len ..][0..s.len], s);
            break :blk out;
        };
    };
    return &S.value;
}

test "a chunk's state: its bytes back, and what the contract refuses" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][]const u8{ "x", "some bytes of a pack \x00\xff", rep("a", 70_000) }) |bytes| {
        const state = try buildState(a, bytes);
        try testing.expectEqualSlices(u8, bytes, try checkState(a, state));
    }
    // pinned: the page's twin makes the same state, so the same id (it moves only with chunk.html or the layout)
    try testing.expectEqualStrings("c831c8926c45960db8c47b09cbf24c6ce3b38f716c6094861635a82b307d860c", &std.fmt.bytesToHex(freenet.types.blake3(&.{try buildState(a, "one chunk")}), .lower));
    const pg: archive.File = .{ .name = "index.html", .data = page };
    const ch: archive.File = .{ .name = "chunk", .data = "bytes" };
    const bad = [_][]const u8{
        try freenet.webapp.buildState(a, "", try archive.pack(a, &.{ .{ .name = "index.html", .data = "<script>evil()</script>" }, ch })), // another page
        try freenet.webapp.buildState(a, "", try archive.pack(a, &.{ pg, ch, .{ .name = "x.js", .data = "1" } })), // an extra file
        try freenet.webapp.buildState(a, "", try archive.pack(a, &.{ pg, .{ .name = "push.bundle", .data = "bytes" } })), // another name
        try freenet.webapp.buildState(a, "", try archive.pack(a, &.{pg})), // no chunk
        try freenet.webapp.buildState(a, "", try archive.pack(a, &.{ch})), // no page
        try freenet.webapp.buildState(a, "", try archive.pack(a, &.{ pg, .{ .name = "chunk", .data = "" } })), // empty
        try freenet.webapp.buildState(a, "meta", try archive.pack(a, &.{ pg, ch })), // metadata
        "garbage",
        "",
    };
    for (bad) |state| try testing.expect(std.meta.isError(checkState(a, state)));
    // the size limit
    const state = try buildState(a, "12345");
    _ = try checkStateMax(a, state, 5);
    try testing.expectError(error.TooLarge, checkStateMax(a, state, 4));
}

const test_header = "# v2 git bundle\n-8fcd742f2ef96c4ebc389edbdc3b47fe43abfa60 a commit\n563842c21154856dbef8b0b1f08f5c4dbc168695 refs/heads/main\n\n";

fn testManifest() Manifest {
    return .{
        .bundle_len = 4096 + 4096 + 100,
        .bundle_hash = @splat(0xb1),
        .index_len = 1100,
        .index_hash = @splat(0x1d),
        .chunks = &.{ .{ .id = @splat(1), .len = 4096 }, .{ .id = @splat(2), .len = 4096 }, .{ .id = @splat(3), .len = 100 } },
        .ichunks = &.{.{ .id = @splat(4), .len = 1100 }},
        .header = test_header,
    };
}

test "a manifest: written and read back, its text as documented" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const text = try write(a, testManifest());
    try testing.expectEqualStrings("hive-chunks-v1\n" ++
        "bundle 8292 " ++ rep("b1", 32) ++ "\n" ++
        "index 1100 " ++ rep("1d", 32) ++ "\n" ++
        "chunk " ++ rep("01", 32) ++ " 4096\n" ++
        "chunk " ++ rep("02", 32) ++ " 4096\n" ++
        "chunk " ++ rep("03", 32) ++ " 100\n" ++
        "ichunk " ++ rep("04", 32) ++ " 1100\n" ++
        "\n" ++ test_header, text);
    const m = try parse(a, text);
    try testing.expectEqual(@as(u64, 8292), m.bundle_len);
    try testing.expectEqual(@as(usize, 3), m.chunks.len);
    try testing.expectEqual(@as(u64, 100), m.chunks[2].len);
    try testing.expectEqual(@as([32]u8, @splat(4)), m.ichunks[0].id);
    try testing.expectEqualStrings(test_header, m.header);
    try testing.expectEqualStrings(text, try write(a, m));
    const pre = try m.prerequisites(a);
    try testing.expectEqual(@as(usize, 1), pre.len);
    try testing.expectEqualStrings("8fcd742f2ef96c4ebc389edbdc3b47fe43abfa60", pre[0]);
    // a sha256 repository's header
    var m256 = testManifest();
    m256.header = "# v3 git bundle\n@object-format=sha256\n" ++ "8137d2c1ea2e7d70ce5da3a2f5625b98f9e3cedb4afd350a511f64e29f1b9d8f refs/heads/main\n\n";
    _ = try parse(a, try write(a, m256));
}

test "a manifest: what a reader refuses" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const good = try write(a, testManifest());
    const replace = struct {
        fn f(al: Allocator, text: []const u8, from: []const u8, to: []const u8) []const u8 {
            std.debug.assert(std.mem.indexOf(u8, text, from) != null);
            return std.mem.replaceOwned(u8, al, text, from, to) catch unreachable;
        }
    }.f;
    const bad = [_][]const u8{
        "",
        replace(a, good, "hive-chunks-v1\n", "hive-chunks-v2\n"),
        replace(a, good, "bundle 8292", "bundle 8293"), // the chunks don't add up to it
        replace(a, good, "index 1100", "index 1099"),
        replace(a, good, "bundle 8292", "bundle 08292"), // a leading zero
        replace(a, good, "bundle 8292", "bundle +8292"),
        replace(a, good, "bundle 8292 ", "bundle 8292  "), // two spaces
        replace(a, good, rep("b1", 32), rep("B1", 32)), // uppercase
        replace(a, good, rep("b1", 32), rep("b1", 31)), // a short hash
        replace(a, good, "chunk " ++ rep("03", 32) ++ " 100\n", "chunk " ++ rep("03", 32) ++ " 0\n"), // an empty chunk
        replace(a, good, " 4096\nchunk " ++ "02", " 4096 \nchunk " ++ "02"), // a trailing space
        replace(a, good, "chunk " ++ rep("03", 32) ++ " 100\n", "part " ++ rep("03", 32) ++ " 100\n"), // another word
        replace(a, good, "ichunk " ++ rep("04", 32) ++ " 1100\n", ""), // no index chunks
        replace(a, good, "ichunk " ++ rep("04", 32) ++ " 1100\n", "ichunk " ++ rep("04", 32) ++ " 1100\nchunk " ++ rep("05", 32) ++ " 1\n"), // a bundle chunk after the index's
        replace(a, good, "\n\n# v2 git bundle", "\n# v2 git bundle"), // no empty line before the header
        replace(a, good, "# v2 git bundle", "# v4 git bundle"),
        good[0 .. good.len - 1], // the header's end cut
        try std.mem.concat(a, u8, &.{ good, "PACK" }), // something after the header
        replace(a, good, "refs/heads/main\n\n", "refs/heads/main\n\nrefs\n\n"), // two empty lines
    };
    for (bad) |text| try testing.expectError(error.InvalidManifest, parse(a, text));

    // a chunk over the contract's cap, too many chunks, no chunks, a header as long as the bundle
    var m = testManifest();
    m.chunks = &.{.{ .id = @splat(1), .len = max_chunk + 1 }};
    m.bundle_len = max_chunk + 1;
    try testing.expectError(error.InvalidManifest, write(a, m));
    const many = try a.alloc(Piece, max_chunks);
    @memset(many, .{ .id = @splat(9), .len = 200 });
    m = testManifest();
    m.chunks = many;
    m.bundle_len = max_chunks * 200;
    try testing.expectError(error.InvalidManifest, write(a, m)); // with the index's one, over max_chunks
    m.chunks = many[0 .. max_chunks - 1];
    m.bundle_len = (max_chunks - 1) * 200;
    _ = try parse(a, try write(a, m));
    m = testManifest();
    m.chunks = &.{};
    m.bundle_len = 0;
    try testing.expectError(error.InvalidManifest, write(a, m));
    m = testManifest();
    m.chunks = &.{.{ .id = @splat(1), .len = test_header.len }};
    m.bundle_len = test_header.len;
    try testing.expectError(error.InvalidManifest, write(a, m));
}

test "a manifest's bundle: one blob under refs/hive/chunks, read back; other bundles aren't manifests" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const small = try write(a, testManifest());
    // one past a stored block's 65535 bytes too
    const many = try a.alloc(Piece, 1200);
    @memset(many, .{ .id = @splat(7), .len = 10 });
    var big_m = testManifest();
    big_m.chunks = many;
    big_m.bundle_len = 12_000;
    const big = try write(a, big_m);
    try testing.expect(big.len > 0xffff);
    // pinned (and made the same way outside Zig; real git verifies and unbundles it): the page's twin makes these bytes
    const pinned = try manifestBundle(a, small);
    try testing.expect(std.mem.startsWith(u8, pinned, "# v2 git bundle\n6ed9976679dc4af160c33f6629c5bc1fe3d3e095 refs/hive/chunks\n\nPACK"));
    try testing.expectEqual(@as(usize, 718), pinned.len);
    var sha: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(pinned, &sha, .{});
    try testing.expectEqualStrings("868688b1bbf03f0815f2a1541884f082e8825d4c296b13aaa94e578a98bc8e0b", &std.fmt.bytesToHex(sha, .lower));
    for ([_][]const u8{ small, big }) |text| {
        const bundle = try manifestBundle(a, text);
        try testing.expect(std.mem.startsWith(u8, bundle, "# v2 git bundle\n"));
        try testing.expectEqualStrings(text, (try manifestOf(a, bundle)).?);
        try testing.expectEqualSlices(u8, bundle, try manifestBundle(a, text)); // the same bytes each time
        // a bit flipped in the blob: the pack's checksum, or the blob's id, no longer fits
        const flipped = try a.dupe(u8, bundle);
        flipped[manifest_header_len + 40] ^= 1;
        try testing.expectError(error.InvalidManifest, manifestOf(a, flipped));
        // the ref names another object
        const other = try a.dupe(u8, bundle);
        other[bundle_v2.len] = if (other[bundle_v2.len] == '0') '1' else '0';
        try testing.expectError(error.InvalidManifest, manifestOf(a, other));
    }
    // git's own bundles, and a push that names the ref among others
    const testdata = @import("testdata");
    try testing.expect(try manifestOf(a, testdata.sha1_bundle) == null);
    try testing.expect(try manifestOf(a, testdata.sha256_bundle) == null);
    try testing.expect(try manifestOf(a, "# v2 git bundle\n563842c21154856dbef8b0b1f08f5c4dbc168695 refs/heads/main\n\nPACK") == null);
    try testing.expect(try manifestOf(a, "") == null);
}

test "a manifest's comb is one the comb contract takes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const comb = @import("comb");
    const bundle = try manifestBundle(a, try write(a, testManifest()));
    var known: packindex.Objects = .empty;
    const idx = try packindex.indexPack(a, .sha1, bundle[manifest_header_len..], &known);
    const state = try comb.buildState(a, bundle, idx);
    const b = try comb.check(a, state, comb.max_bundle);
    try testing.expectEqual(@as(usize, 0), b.prerequisites.len);
    try testing.expectEqual(@as(usize, 1), b.refs.len);
    try testing.expectEqualStrings(manifest_ref, b.refs[0].name);
    try testing.expectEqual(@as(u32, 1), b.objects);
}
