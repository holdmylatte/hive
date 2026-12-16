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
//!     parity <chunk id hex> <bytes>     parity chunks (HV-115): none, or 2 per group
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
//!
//! **Line kinds a reader doesn't know are skipped** (HV-115), so a later kind
//! doesn't break installed readers. After the `index` line and before the
//! empty line, a line is `<kind>` or `<kind> <anything but a line end>`; a
//! kind is a lowercase letter, then lowercase letters, digits or "-". The
//! kinds known here keep their exact shape and order (`chunk` lines, then
//! `ichunk`, then `parity`; `bundle` and `index` once, at the top); lines of
//! other kinds may stand anywhere among them and mean nothing to this reader.
//! A line that doesn't start with a kind is refused. The whole text is
//! `max_manifest` at most, which leaves about 500 KiB for kinds to come.
//! A change a reader must not skip gets another first line (`hive-chunks-v2`):
//! this reader refuses it, and says a newer Hive made the push (`newer`).
//!
//! **Parity** (HV-115): a chunked push needs every chunk, and a node drops
//! what nobody reads. So the `chunk` and `ichunk` lines, taken together in
//! the manifest's order (the data chunks, n of them), are cut into groups of
//! at most `group_data` (8), and each group gets `group_parity` (2) parity
//! chunks: any 2 of a group's chunks, data or parity, can be rebuilt from the
//! others. A parity chunk is an ordinary chunk (the same contract), named on
//! a `parity` line: the first group's P, its Q, the second group's P, …
//!
//!   - The groups (`group`): ceil(n / 8) of them, as even as possible: every
//!     group has floor(n / groups) chunks, and the first n mod groups have
//!     one more. So 9 chunks are 5 + 4, never 8 + 1, and 17 are 6 + 6 + 5.
//!   - The maths (parity.zig; web/parity.js is its twin): RAID-6's P and Q
//!     over GF(2^8) with polynomial 0x11d and generator 2. For a group's
//!     chunks d0, d1, … each byte of P is d0 ⊕ d1 ⊕ …, and of Q is
//!     d0 ⊕ 2·d1 ⊕ 4·d2 ⊕ … (2^i·d_i). A shorter chunk counts as padded with
//!     zeros, and P and Q are as long as the group's longest chunk.
//!   - A manifest has no `parity` lines (a push from before HV-115) or
//!     exactly 2 per group, each with its group's longest length.
//!
//! Nobody reads parity unless a chunk is missing. A reader that rebuilds a
//! chunk checks it against its id in the manifest before using it or putting
//! it back.
//!
//! **The cut** (`cut`) is a writer's rule and no part of the format: a reader
//! places a byte by the sums of the lines' lengths and takes any cut, so the
//! rule may change in any release. The git helper and the page (web/chunks.js
//! `cut`) follow the same one, so the same bundle makes the same chunks and
//! the same manifest from both. Every group gets 2 parity chunks as long as
//! its longest chunk, so chunks of one size in full groups cost a quarter of
//! the push, and anything else costs more (a 30 MiB push cut at 4 MiB is 9
//! chunks in groups of 5 and 4: 16 MiB of parity). So:
//!
//!   - n, the data chunks, is the fewest that hold the bundle and the index
//!     at `default_chunk` (4 MiB) a chunk, raised to a multiple of 8: full
//!     groups (and `max_chunks` at most);
//!   - s is the least chunk size at which the bundle and the index fit n
//!     chunks: ceil(bundle / s) + ceil(index / s) <= n. The index gets
//!     ceil(index / s) chunks and the bundle the rest (never more chunks than
//!     it has bytes);
//!   - each of the two is cut as evenly as possible: `count` chunks of
//!     floor(total / count) bytes, the first total mod count a byte longer.
//!
//! No chunk is over 4 MiB, until a push is too big for 4,096 of them (16
//! GiB): then they are as big as it takes, to the contract's 20 MiB. 30 MiB
//! with an index of 100 KiB is 15 chunks of 2 MiB and the index's one, and 8
//! MiB of parity; parity is 25 to 29% of a push of any size.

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
/// A chunk's bytes at most as a push is cut (`cut`; HV-112's measurement; not part of the contract).
pub const default_chunk = 4 * 1024 * 1024;

pub const StateError = error{ InvalidState, InvalidArchive, TooLarge, OutOfMemory };

/// The bytes inside a chunk state, checked as the contract checks it.
pub fn checkState(gpa: Allocator, state: []const u8) StateError![]const u8 {
    return checkStateMax(gpa, state, max_chunk);
}

/// The bytes inside a chunk state when there are at most `max` of them (TooLarge past it): a
/// reader that wants less than a chunk can hold (a seal's evidence, HV-199) unpacks no more.
pub fn checkStateUpTo(gpa: Allocator, state: []const u8, max: usize) StateError![]const u8 {
    return checkStateMax(gpa, state, @min(max, max_chunk));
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
/// HV-115: a group of data chunks is this many at most, and has this many parity chunks.
pub const group_data = 8;
pub const group_parity = 2;
/// `parity` lines at most.
pub const max_parity = group_parity * ((max_chunks + group_data - 1) / group_data);
/// A manifest's text at most: the header, the lines known here (each under
/// 96 bytes, about 490 KiB of them) and room for kinds to come.
pub const max_manifest = 2 * 1024 * 1024;

comptime {
    std.debug.assert(max_header + (max_chunks + max_parity) * 96 + 256 * 1024 <= max_manifest);
}

/// How many groups `n` data chunks are cut into (HV-115).
pub fn groupCount(n: usize) usize {
    return (n + group_data - 1) / group_data;
}

pub const Group = struct {
    /// the group's first data chunk, counting `chunk` then `ichunk` lines from 0
    first: usize,
    len: usize,
};

/// Group `g` of `n` data chunks: as even as possible, the bigger ones first.
pub fn group(n: usize, g: usize) Group {
    const count = groupCount(n);
    std.debug.assert(g < count);
    const base = n / count;
    const extra = n % count;
    return .{ .first = g * base + @min(g, extra), .len = base + @intFromBool(g < extra) };
}

/// The group data chunk `i` of `n` is in.
pub fn groupOf(n: usize, i: usize) usize {
    std.debug.assert(i < n);
    const count = groupCount(n);
    const base = n / count;
    const extra = n % count;
    const big = extra * (base + 1); // the chunks in the groups with one more
    return if (i < big) i / (base + 1) else extra + (i - big) / base;
}

/// How one stream's bytes (a bundle's, an index's) are cut: into `count`
/// chunks as even as possible, the first `total % count` a byte longer.
pub const Pieces = struct {
    total: u64,
    count: usize,

    /// Chunk `i`'s bytes.
    pub fn len(p: Pieces, i: usize) u64 {
        std.debug.assert(i < p.count);
        return p.total / p.count + @intFromBool(i < p.total % p.count);
    }

    /// The longest chunk's bytes (the first's).
    pub fn longest(p: Pieces) u64 {
        return p.len(0);
    }
};

pub const Cut = struct {
    bundle: Pieces,
    index: Pieces,

    /// The data chunks in all.
    pub fn count(c: Cut) usize {
        return c.bundle.count + c.index.count;
    }

    pub fn longest(c: Cut) u64 {
        return @max(c.bundle.longest(), c.index.longest());
    }
};

/// How many chunks of `size` bytes at most hold `total` bytes.
fn chunksFor(total: u64, size: u64) u64 {
    return total / size + @intFromBool(total % size != 0);
}

/// How a push is cut into chunks ("The cut" at the top; a writer's rule, not
/// the format's): a bundle of `bundle_len` bytes and its index of `index_len`,
/// in chunks of `size` bytes at most (`default_chunk`; bigger only when the
/// push wouldn't fit `max_chunks` otherwise). Full groups of chunks as equal
/// as can be, so parity (HV-115) weighs a quarter and little more. Null when
/// the push is too big for `max_chunks` chunks of `max_chunk`.
pub fn cut(bundle_len: u64, index_len: u64, size: u64) ?Cut {
    std.debug.assert(bundle_len > 0 and index_len > 0 and size > 0 and size <= max_chunk);
    const fewest = chunksFor(bundle_len, size) + chunksFor(index_len, size);
    const n: u64 = @min(max_chunks, group_data * ((fewest + group_data - 1) / group_data));
    if (chunksFor(bundle_len, max_chunk) + chunksFor(index_len, max_chunk) > n) return null;
    // the least size at which both fit n chunks
    var lo: u64 = 1;
    var hi: u64 = max_chunk;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (chunksFor(bundle_len, mid) + chunksFor(index_len, mid) <= n) hi = mid else lo = mid + 1;
    }
    const ni = chunksFor(index_len, lo);
    return .{
        .bundle = .{ .total = bundle_len, .count = @intCast(@min(n - ni, bundle_len)) },
        .index = .{ .total = index_len, .count = @intCast(ni) },
    };
}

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
    /// HV-115: each group's P and Q, in the groups' order; empty for a push without parity
    parity: []const Piece = &.{},
    /// the bundle's header, through its "\n\n"
    header: []const u8,

    /// How many data chunks: the bundle's and the index's.
    pub fn dataCount(m: Manifest) usize {
        return m.chunks.len + m.ichunks.len;
    }

    /// Data chunk `i`, counting the bundle's, then the index's, from 0.
    pub fn data(m: Manifest, i: usize) Piece {
        return if (i < m.chunks.len) m.chunks[i] else m.ichunks[i - m.chunks.len];
    }

    /// The longest chunk of group `g`: its parity chunks' length.
    pub fn groupLen(m: Manifest, g: usize) u64 {
        const gr = group(m.dataCount(), g);
        var longest: u64 = 0;
        for (gr.first..gr.first + gr.len) |i| longest = @max(longest, m.data(i).len);
        return longest;
    }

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
    if (total != m.index_len) return false;
    // HV-115: no parity, or each group's P and Q, as long as the group's longest chunk
    if (m.parity.len == 0) return true;
    if (m.parity.len != group_parity * groupCount(m.dataCount())) return false;
    for (m.parity, 0..) |p, i| if (p.len != m.groupLen(i / group_parity)) return false;
    return true;
}

/// A git bundle's header, through its "\n\n", line by line as comb.zig's
/// `parseBundle` reads one (HV-141): v2 or v3; capabilities first (v3 only,
/// object-format only); then prerequisites; then at least one ref; every id
/// lowercase hex of the format's length; ref names without spaces or control
/// characters. What git and Hive write always passes; a header naming
/// `HEAD` or a ref instead of an id doesn't (a reader would let git resolve
/// it in the reader's own repository). The manifest format is unchanged,
/// and the chunk contract doesn't read headers: this is the readers' check.
/// No count limit: a big push's header may name more refs than a comb's 4096.
fn validHeader(h: []const u8) bool {
    if (h.len > max_header or h.len < "# v2 git bundle\n\n".len) return false;
    if (std.mem.indexOf(u8, h, "\n\n") != h.len - 2) return false;
    var lines = std.mem.splitScalar(u8, h[0 .. h.len - 2], '\n');
    const first = lines.next().?;
    const v3 = std.mem.eql(u8, first, "# v3 git bundle");
    if (!v3 and !std.mem.eql(u8, first, "# v2 git bundle")) return false;
    var hex_len: usize = 40;
    var capability = false;
    var prerequisites: usize = 0;
    var refs: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) return false;
        switch (line[0]) {
            '@' => {
                if (!v3 or capability or prerequisites + refs > 0) return false;
                if (std.mem.eql(u8, line, "@object-format=sha1")) {
                    hex_len = 40;
                } else if (std.mem.eql(u8, line, "@object-format=sha256")) {
                    hex_len = 64;
                } else return false;
                capability = true;
            },
            '-' => {
                if (refs > 0 or line.len < 1 + hex_len or !lowerHex(line[1 .. 1 + hex_len])) return false;
                if (line.len > 1 + hex_len and line[1 + hex_len] != ' ') return false;
                prerequisites += 1;
            },
            else => {
                if (line.len < hex_len + 2 or line[hex_len] != ' ' or !lowerHex(line[0..hex_len])) return false;
                for (line[hex_len + 1 ..]) |ch| if (ch <= ' ' or ch == 0x7f) return false;
                refs += 1;
            },
        }
    }
    return refs > 0;
}

/// Whether `s` is lowercase hex (an object id as git writes one).
pub fn lowerHex(s: []const u8) bool {
    for (s) |ch| if (!std.ascii.isDigit(ch) and !(ch >= 'a' and ch <= 'f')) return false;
    return true;
}

/// Whether `text` is a manifest in a later format than this reader knows
/// (another `hive-chunks-v…` first line): refused by `parse`, and worth
/// saying so, because the answer is to update, not that the push is broken.
pub fn newer(text: []const u8) bool {
    return std.mem.startsWith(u8, text, magic[0 .. magic.len - 2]) and !std.mem.startsWith(u8, text, magic);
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
    for (m.parity) |p| try out.print(gpa, "parity {x} {d}\n", .{ &p.id, p.len });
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
    var parity: std.ArrayList(Piece) = .empty;
    while (true) {
        const end = std.mem.indexOfScalarPos(u8, text, pos, '\n') orelse return error.InvalidManifest;
        const line = text[pos..end];
        pos = end + 1;
        if (line.len == 0) break;
        const kind = line[0 .. std.mem.indexOfScalar(u8, line, ' ') orelse line.len];
        if (!validKind(kind)) return error.InvalidManifest;
        if (std.mem.eql(u8, kind, "chunk")) {
            if (ichunks.items.len + parity.items.len > 0) return error.InvalidManifest; // the bundle's first
            if (chunks.items.len == max_chunks) return error.InvalidManifest;
            try chunks.append(gpa, try pieceOf(line[kind.len..]));
        } else if (std.mem.eql(u8, kind, "ichunk")) {
            if (parity.items.len > 0) return error.InvalidManifest;
            if (chunks.items.len + ichunks.items.len == max_chunks) return error.InvalidManifest;
            try ichunks.append(gpa, try pieceOf(line[kind.len..]));
        } else if (std.mem.eql(u8, kind, "parity")) {
            if (parity.items.len == max_parity) return error.InvalidManifest;
            try parity.append(gpa, try pieceOf(line[kind.len..]));
        } else if (std.mem.eql(u8, kind, "bundle") or std.mem.eql(u8, kind, "index")) {
            return error.InvalidManifest; // the totals stand once, at the top
        } // else HV-115: a kind this reader doesn't know: skipped
    }
    const m: Manifest = .{
        .bundle_len = bundle.len,
        .bundle_hash = bundle.id,
        .index_len = index.len,
        .index_hash = index.id,
        .chunks = chunks.items,
        .ichunks = ichunks.items,
        .parity = parity.items,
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

/// A line's kind (HV-115): a lowercase letter, then lowercase letters, digits or "-".
fn validKind(kind: []const u8) bool {
    if (kind.len == 0 or !std.ascii.isLower(kind[0])) return false;
    for (kind) |c| if (!std.ascii.isLower(c) and !std.ascii.isDigit(c) and c != '-') return false;
    return true;
}

/// " <id hex> <bytes>": a line after its kind.
fn pieceOf(rest: []const u8) error{InvalidManifest}!Piece {
    if (rest.len < 67 or rest[0] != ' ' or rest[65] != ' ') return error.InvalidManifest;
    return .{ .id = try hash(rest[1..65]), .len = try number(rest[66..]) };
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
        replace(a, good, "chunk " ++ rep("03", 32) ++ " 100\n", "part " ++ rep("03", 32) ++ " 100\n"), // another kind is skipped (HV-115): the chunks no longer add up
        replace(a, good, "ichunk " ++ rep("04", 32) ++ " 1100\n", ""), // no index chunks
        replace(a, good, "ichunk " ++ rep("04", 32) ++ " 1100\n", "ichunk " ++ rep("04", 32) ++ " 1100\nchunk " ++ rep("05", 32) ++ " 1\n"), // a bundle chunk after the index's
        replace(a, good, "\n\n# v2 git bundle", "\n# v2 git bundle"), // no empty line before the header
        replace(a, good, "# v2 git bundle", "# v4 git bundle"),
        good[0 .. good.len - 1], // the header's end cut
        try std.mem.concat(a, u8, &.{ good, "PACK" }), // something after the header
        replace(a, good, "refs/heads/main\n\n", "refs/heads/main\n\nrefs\n\n"), // two empty lines
    };
    for (bad) |text| try testing.expectError(error.InvalidManifest, parse(a, text));
    // a later format is refused too, and known for what it is
    try testing.expect(newer(bad[1]) and newer("hive-chunks-v10\n") and newer("hive-chunks-v"));
    try testing.expect(!newer(good) and !newer("") and !newer("hive-chunks\n") and !newer(bad[2]));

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

test "HV-141: a manifest's bundle header is read as comb.zig reads one; a name for an id is refused" {
    const id1 = rep("8f", 20);
    const id2 = rep("56", 20);
    const id256 = rep("a1", 32);
    const good = [_][]const u8{
        test_header,
        "# v2 git bundle\n" ++ id1 ++ " refs/heads/main\n\n",
        "# v2 git bundle\n-" ++ id1 ++ "\n" ++ id2 ++ " refs/heads/main\n" ++ id2 ++ " refs/tags/v1\n\n", // a prerequisite without a comment
        "# v3 git bundle\n@object-format=sha256\n-" ++ id256 ++ " a commit\n" ++ id256 ++ " refs/heads/main\n\n",
        "# v3 git bundle\n@object-format=sha1\n" ++ id1 ++ " refs/heads/main\n\n",
        "# v3 git bundle\n" ++ id1 ++ " refs/heads/main\n\n", // v3 without a capability: SHA-1
    };
    for (good) |h| try testing.expect(validHeader(h));
    const bad = [_][]const u8{
        "# v2 git bundle\nHEAD x\n\n", // a name git would resolve in the reader's repository (the review's M2)
        "# v2 git bundle\nrefs/heads/main x\n\n",
        "# v2 git bundle\n" ++ id1 ++ " refs/heads/main\nHEAD x\n\n", // one honest line doesn't carry a bad one
        "# v2 git bundle\n-HEAD\n" ++ id1 ++ " refs/heads/main\n\n",
        "# v2 git bundle\n-" ++ rep("8F", 20) ++ "\n" ++ id1 ++ " refs/heads/main\n\n", // uppercase
        "# v2 git bundle\n" ++ id256 ++ " refs/heads/main\n\n", // a SHA-256 id in a SHA-1 bundle
        "# v3 git bundle\n@object-format=sha256\n" ++ id1 ++ " refs/heads/main\n\n",
        "# v2 git bundle\n\n", // no ref
        "# v2 git bundle\n-" ++ id1 ++ " a commit\n\n", // prerequisites alone
        "# v2 git bundle\n" ++ id1 ++ " refs/heads/main\n-" ++ id2 ++ "\n\n", // a prerequisite after a ref
        "# v2 git bundle\n@object-format=sha1\n" ++ id1 ++ " refs/heads/main\n\n", // a capability in v2
        "# v3 git bundle\n@filter=blob:none\n" ++ id1 ++ " refs/heads/main\n\n",
        "# v3 git bundle\n" ++ id1 ++ " refs/heads/main\n@object-format=sha1\n\n", // a capability after a ref
        "# v2 git bundle\n" ++ id1 ++ " refs/heads/a b\n\n", // a space in a ref name
        "# v2 git bundle\n" ++ id1 ++ " refs/heads/a\x1b[2J\n\n", // a control character
        "# v2 git bundle\n" ++ id1 ++ "  refs/heads/main\n\n",
        "# v2 git bundle\n" ++ id1 ++ " \n\n", // no name
        "# v2 git bundle\n-" ++ id1 ++ "x\n" ++ id2 ++ " refs/heads/main\n\n", // an id run on
    };
    for (bad) |h| {
        if (validHeader(h)) std.debug.print("taken: {s}\n", .{h});
        try testing.expect(!validHeader(h));
    }
    // and through a whole manifest: parse refuses one whose header names HEAD
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const text = try write(a, testManifest());
    const forged = try std.mem.replaceOwned(u8, a, text, "563842c21154856dbef8b0b1f08f5c4dbc168695 refs/heads/main", "HEAD " ++ rep("x", 51));
    try testing.expect(forged.len == text.len);
    try testing.expectError(error.InvalidManifest, parse(a, forged));
}

test "HV-115: line kinds a reader doesn't know are skipped; a known kind's shape stays strict" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const good = try write(a, testManifest());
    const insert = struct {
        /// `line` before the first line that starts with `before`.
        fn f(al: Allocator, text: []const u8, before: []const u8, line: []const u8) []const u8 {
            const at = std.mem.indexOf(u8, text, before).?;
            return std.mem.concat(al, u8, &.{ text[0..at], line, text[at..] }) catch unreachable;
        }
    }.f;
    // anywhere after the index line and before the empty line: read as if they weren't there
    const skipped = [_][]const u8{
        insert(a, good, "chunk " ++ rep("01", 32), "layout commits-first\n"), // before the chunks
        insert(a, good, "chunk " ++ rep("02", 32), "note between two chunks\n"),
        insert(a, good, "ichunk ", "parity2 " ++ rep("0a", 32) ++ " 4096 16 4\n"), // between the bundle's and the index's
        insert(a, good, "\n# v2 git bundle", "later\n"), // a kind alone, last
        insert(a, good, "\n# v2 git bundle", "x-1 \xff\x00 any bytes  but a line end \n"),
        insert(a, good, "\n# v2 git bundle", "chunks " ++ rep("05", 32) ++ " 1\n"), // not "chunk": another kind
        insert(a, insert(a, good, "ichunk ", "a 1\nb 2\n"), "\n# v2 git bundle", "c 3\n"),
    };
    for (skipped) |text| {
        const m = try parse(a, text);
        try testing.expectEqualStrings(good, try write(a, m));
    }
    // not a kind, a kind in the wrong place, or a known kind out of shape: refused
    const bad = [_][]const u8{
        insert(a, good, "ichunk ", " chunk " ++ rep("05", 32) ++ " 1\n"), // starts with a space
        insert(a, good, "ichunk ", "Chunk " ++ rep("05", 32) ++ " 1\n"), // uppercase
        insert(a, good, "ichunk ", "chunk\t" ++ rep("05", 32) ++ " 1\n"), // a tab, not a space
        insert(a, good, "ichunk ", "2fast 1\n"), // starts with a digit
        insert(a, good, "ichunk ", "-x\n"),
        insert(a, good, "ichunk ", "note: text\n"), // ":" isn't part of a kind
        insert(a, good, "ichunk ", "chunk\n"), // a known kind, alone
        insert(a, good, "ichunk ", "chunk " ++ rep("05", 32) ++ "\n"), // without its length
        insert(a, good, "ichunk ", "ichunk " ++ rep("05", 32) ++ " 1 extra\n"),
        insert(a, good, "\n# v2 git bundle", "parity\n"),
        insert(a, good, "\n# v2 git bundle", "parity " ++ rep("0g", 32) ++ " 4096\n"), // not hex
        insert(a, good, "ichunk ", "bundle 8292 " ++ rep("b1", 32) ++ "\n"), // the totals stand once
        insert(a, good, "ichunk ", "index 1100 " ++ rep("1d", 32) ++ "\n"),
        insert(a, good, "bundle ", "note first\n"), // before the totals
        insert(a, good, "index ", "note second\n"),
        insert(a, good, "\n# v2 git bundle", "\rnote\n"),
    };
    for (bad) |text| try testing.expectError(error.InvalidManifest, parse(a, text));
    // room for kinds to come, up to max_manifest
    const filler = "future " ++ rep("z", 88) ++ "\n";
    var long: std.ArrayList(u8) = .empty;
    const at = std.mem.indexOf(u8, good, "\n# v2 git bundle").?;
    try long.appendSlice(a, good[0..at]);
    while (long.items.len + filler.len + (good.len - at) <= max_manifest) try long.appendSlice(a, filler);
    try long.appendSlice(a, good[at..]);
    try testing.expect(long.items.len > 1024 * 1024);
    _ = try parse(a, long.items);
    try long.insertSlice(a, at, filler);
    try testing.expectError(error.InvalidManifest, parse(a, long.items)); // over max_manifest
}

test "HV-115: groups of at most 8 data chunks, as even as possible (pinned)" {
    // n data chunks -> the groups' sizes
    const want = [_]struct { n: usize, sizes: []const usize }{
        .{ .n = 1, .sizes = &.{1} },
        .{ .n = 2, .sizes = &.{2} },
        .{ .n = 8, .sizes = &.{8} },
        .{ .n = 9, .sizes = &.{ 5, 4 } },
        .{ .n = 15, .sizes = &.{ 8, 7 } },
        .{ .n = 16, .sizes = &.{ 8, 8 } },
        .{ .n = 17, .sizes = &.{ 6, 6, 5 } },
        .{ .n = 23, .sizes = &.{ 8, 8, 7 } },
        .{ .n = 53, .sizes = &.{ 8, 8, 8, 8, 7, 7, 7 } }, // freenet-core's main: 52 + 1
        .{ .n = 4096, .sizes = &@as([512]usize, @splat(8)) },
    };
    for (want) |w| {
        try testing.expectEqual(w.sizes.len, groupCount(w.n));
        var first: usize = 0;
        for (w.sizes, 0..) |len, g| {
            try testing.expectEqual(Group{ .first = first, .len = len }, group(w.n, g));
            for (first..first + len) |i| try testing.expectEqual(g, groupOf(w.n, i));
            first += len;
        }
        try testing.expectEqual(w.n, first);
    }
    // every n: the groups cover 0..n in order, none over 8, none of one chunk past n = 1, sizes a chunk apart at most
    for (1..max_chunks + 1) |n| {
        const count = groupCount(n);
        var next: usize = 0;
        var smallest: usize = group_data;
        var biggest: usize = 0;
        for (0..count) |g| {
            const gr = group(n, g);
            try testing.expectEqual(next, gr.first);
            next += gr.len;
            smallest = @min(smallest, gr.len);
            biggest = @max(biggest, gr.len);
        }
        try testing.expectEqual(n, next);
        try testing.expect(biggest <= group_data and biggest - smallest <= 1);
        try testing.expect(n == 1 or smallest >= 2);
    }
    try testing.expectEqual(@as(usize, 1024), max_parity);
}

/// The bytes of parity a push cut as `c` gets: 2 chunks a group, as long as its longest.
fn testParityOf(c: Cut) u64 {
    const n = c.count();
    var total: u64 = 0;
    for (0..groupCount(n)) |g| {
        const gr = group(n, g);
        var longest: u64 = 0;
        for (gr.first..gr.first + gr.len) |i| {
            longest = @max(longest, if (i < c.bundle.count) c.bundle.len(i) else c.index.len(i - c.bundle.count));
        }
        total += group_parity * longest;
    }
    return total;
}

test "the cut: full groups of chunks as equal as can be (pinned; web/chunks.js makes the same)" {
    const mib = 1024 * 1024;
    // bundle, index, the most a chunk is -> the bundle's chunks, the index's, their longest, the parity's bytes
    const want = [_]struct { b: u64, i: u64, size: u64 = default_chunk, nb: usize, ni: usize, bl: u64, il: u64, parity: u64 }{
        .{ .b = 21 * mib, .i = 102_400, .nb = 7, .ni = 1, .bl = 3 * mib, .il = 102_400, .parity = 6 * mib },
        .{ .b = 30 * mib, .i = 102_400, .nb = 15, .ni = 1, .bl = 2 * mib, .il = 102_400, .parity = 8 * mib }, // at 4 MiB: 9 chunks, 16 MiB
        .{ .b = 80 * mib, .i = 102_400, .nb = 23, .ni = 1, .bl = 3_647_221, .il = 102_400, .parity = 21_883_326 },
        .{ .b = 206 * mib, .i = 102_400, .nb = 55, .ni = 1, .bl = 3_927_394, .il = 102_400, .parity = 54_983_514 }, // freenet-core's main
        .{ .b = 24 * mib, .i = 7 * mib, .nb = 6, .ni = 2, .bl = 4 * mib, .il = 3_670_016, .parity = 8 * mib }, // a big index takes its share
        .{ .b = 20 * mib + 1, .i = 1100, .nb = 7, .ni = 1, .bl = 2_995_932, .il = 1100, .parity = 5_991_864 }, // the smallest chunked push
        .{ .b = 10_152, .i = 20, .size = 64, .nb = 159, .ni = 1, .bl = 64, .il = 20, .parity = 2554 },
        .{ .b = 1000, .i = 1000, .size = 100, .nb = 12, .ni = 12, .bl = 84, .il = 84, .parity = 502 },
        .{ .b = 5, .i = 3, .size = 1000, .nb = 5, .ni = 3, .bl = 1, .il = 1, .parity = 2 }, // fewer bytes than 8 chunks
        .{ .b = 2, .i = 1, .nb = 2, .ni = 1, .bl = 1, .il = 1, .parity = 2 },
        // past 16 GiB: 4,096 chunks, as big as it takes
        .{ .b = 17 * 1024 * mib, .i = 300 * mib, .nb = 4026, .ni = 70, .bl = 4_533_933, .il = 4_493_898, .parity = 4_642_106_004 },
        .{ .b = 79 * 1024 * mib, .i = 900 * mib, .nb = 4050, .ni = 46, .bl = 20_944_594, .il = 20_515_618, .parity = 21_442_974_088 },
    };
    for (want) |w| {
        const c = cut(w.b, w.i, w.size).?;
        try testing.expectEqual(w.nb, c.bundle.count);
        try testing.expectEqual(w.ni, c.index.count);
        try testing.expectEqual(w.bl, c.bundle.longest());
        try testing.expectEqual(w.il, c.index.longest());
        try testing.expectEqual(@max(w.bl, w.il), c.longest());
        try testing.expectEqual(w.parity, testParityOf(c));
    }
    try testing.expectEqual(@as(?Cut, null), cut(80 * 1024 * mib, mib, default_chunk)); // over 4,096 chunks of 20 MiB
    try testing.expectEqual(@as(usize, max_chunks - 1), cut(80 * 1024 * mib - max_chunk, mib, default_chunk).?.bundle.count);

    // many sizes: the chunks add up, none is empty or over the size, the groups are full, parity is 25 to 29%
    var prng: std.Random.DefaultPrng = .init(0x48565f31);
    const r = prng.random();
    for (0..20_000) |_| {
        const b = r.intRangeAtMost(u64, 20 * mib + 1, ([_]u64{ 40, 100, 400, 4000, 16_000 })[r.uintLessThan(usize, 5)] * mib);
        const i = r.intRangeAtMost(u64, 1100, @max(1101, b / ([_]u64{ 3, 10, 50, 300, 2000 })[r.uintLessThan(usize, 5)]));
        const c = cut(b, i, default_chunk).?;
        inline for (.{ c.bundle, c.index }) |p| {
            var sum: u64 = 0;
            for (0..p.count) |k| sum += p.len(k);
            try testing.expectEqual(p.total, sum);
            try testing.expect(p.len(p.count - 1) >= 1 and p.longest() - p.len(p.count - 1) <= 1);
        }
        try testing.expectEqual(b, c.bundle.total);
        try testing.expectEqual(i, c.index.total);
        try testing.expect(c.count() % group_data == 0 and c.count() <= max_chunks);
        if (chunksFor(b, default_chunk) + chunksFor(i, default_chunk) <= max_chunks) {
            try testing.expect(c.longest() <= default_chunk);
        } else {
            try testing.expect(c.count() == max_chunks and c.longest() <= max_chunk);
        }
        const parity = testParityOf(c);
        try testing.expect(parity * 4 >= b + i and parity * 100 <= (b + i) * 29);
    }
}

test "HV-115: a manifest with parity: its text as documented, and what a reader refuses" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // 9 bundle chunks and 1 of the index: groups of 5 and 5; the second holds the short last chunk and the index's
    const data = try a.alloc(Piece, 9);
    for (data, 0..) |*p, i| p.* = .{ .id = @splat(@intCast(0x10 + i)), .len = 4096 };
    data[8].len = 100;
    var m: Manifest = .{
        .bundle_len = 8 * 4096 + 100,
        .bundle_hash = @splat(0xb1),
        .index_len = 1100,
        .index_hash = @splat(0x1d),
        .chunks = data,
        .ichunks = &.{.{ .id = @splat(4), .len = 1100 }},
        .parity = &.{
            .{ .id = @splat(0xa0), .len = 4096 }, .{ .id = @splat(0xa1), .len = 4096 },
            .{ .id = @splat(0xa2), .len = 4096 }, .{ .id = @splat(0xa3), .len = 4096 },
        },
        .header = test_header,
    };
    const text = try write(a, m);
    try testing.expect(std.mem.endsWith(u8, text, "chunk " ++ rep("18", 32) ++ " 100\n" ++
        "ichunk " ++ rep("04", 32) ++ " 1100\n" ++
        "parity " ++ rep("a0", 32) ++ " 4096\n" ++
        "parity " ++ rep("a1", 32) ++ " 4096\n" ++
        "parity " ++ rep("a2", 32) ++ " 4096\n" ++
        "parity " ++ rep("a3", 32) ++ " 4096\n" ++
        "\n" ++ test_header));
    const back = try parse(a, text);
    try testing.expectEqual(@as(usize, 4), back.parity.len);
    try testing.expectEqual(@as([32]u8, @splat(0xa3)), back.parity[3].id);
    try testing.expectEqual(@as(usize, 10), back.dataCount());
    try testing.expectEqual(@as(u64, 1100), back.data(9).len);
    try testing.expectEqual(@as(u64, 4096), back.groupLen(1));
    try testing.expectEqualStrings(text, try write(a, back));
    // a group whose longest chunk is the short one: its parity is that long
    var small = testManifest(); // 4096, 4096, 100 and the index's 1100: one group
    small.parity = &.{ .{ .id = @splat(0xa0), .len = 4096 }, .{ .id = @splat(0xa1), .len = 4096 } };
    _ = try parse(a, try write(a, small));
    small.chunks = &.{.{ .id = @splat(1), .len = 8292 }};
    small.parity = &.{ .{ .id = @splat(0xa0), .len = 8292 }, .{ .id = @splat(0xa1), .len = 8292 } };
    _ = try parse(a, try write(a, small));

    const replace = struct {
        fn f(al: Allocator, t: []const u8, from: []const u8, to: []const u8) []const u8 {
            std.debug.assert(std.mem.indexOf(u8, t, from) != null);
            return std.mem.replaceOwned(u8, al, t, from, to) catch unreachable;
        }
    }.f;
    const p0 = "parity " ++ rep("a0", 32) ++ " 4096\n";
    const p3 = "parity " ++ rep("a3", 32) ++ " 4096\n";
    const bad = [_][]const u8{
        replace(a, text, p3, ""), // 3 of the 4
        replace(a, text, p3, p3 ++ p3), // 5
        replace(a, text, p0, "parity " ++ rep("a0", 32) ++ " 4095\n"), // not its group's longest
        replace(a, text, p3, "parity " ++ rep("a3", 32) ++ " 1100\n"),
        replace(a, text, p0, ""), // a parity line before the index's chunks
        replace(a, replace(a, text, p0, ""), "ichunk ", p0 ++ "ichunk "),
        replace(a, text, p3, p3 ++ "chunk " ++ rep("05", 32) ++ " 1\n"), // a chunk after parity
        replace(a, text, p3, "parity " ++ rep("a3", 32) ++ " 04096\n"),
        replace(a, text, p3, "parity  " ++ rep("a3", 32) ++ " 4096\n"),
    };
    for (bad) |t| try testing.expectError(error.InvalidManifest, parse(a, t));
    m.parity = m.parity[0..2];
    try testing.expectError(error.InvalidManifest, write(a, m));
    // without parity lines it stays valid (HV-112's pushes)
    m.parity = &.{};
    try testing.expectEqual(@as(usize, 0), (try parse(a, try write(a, m))).parity.len);
    // the most parity lines a manifest can have
    const many = try a.alloc(Piece, max_chunks - 1);
    @memset(many, .{ .id = @splat(9), .len = 200 });
    const par = try a.alloc(Piece, max_parity);
    @memset(par, .{ .id = @splat(8), .len = 200 });
    m = testManifest();
    m.chunks = many;
    m.bundle_len = (max_chunks - 1) * 200;
    m.ichunks = &.{.{ .id = @splat(4), .len = 200 }};
    m.index_len = 200;
    m.parity = par;
    const most = try write(a, m);
    try testing.expect(most.len < max_manifest);
    try testing.expectEqual(@as(usize, max_parity), (try parse(a, most)).parity.len);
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
        // no pack after the header (web/chunks.js refuses it too: tests/chunks_check.js found it didn't)
        const unsigned = try a.dupe(u8, bundle);
        unsigned[manifest_header_len] = 'Q';
        try testing.expectError(error.InvalidManifest, manifestOf(a, unsigned));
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
