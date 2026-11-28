//! HV-114: fetches that take part of a hive's pushes: `git clone --depth N`,
//! `git fetch --depth N` / `--deepen N` / `--unshallow`, and
//! `--filter=blob:none` with the single objects git then asks for by id.
//!
//! Plain git, nothing forced: `git clone hive://…` with no flags is a full
//! clone, made as before (remote.zig `fetch`: every push, unbundled whole).
//! This file is what the helper does instead when git asked for less (or the
//! repository already is a shallow one):
//!
//! - **The objects come out of the pushes one at a time.** A push stored in
//!   chunks (HV-112) lists its pack's index (the manifest's `ichunk`s, git's
//!   own .idx), so an object's bytes are a range of the bundle and only the
//!   chunks they lie in are read: each checked against its id in the
//!   manifest, asked for again when the node doesn't find it (HV-85), rebuilt
//!   from its group's parity chunks and put back when it stays missing
//!   (HV-115). They are written at their place in a sparse file,
//!   `$GIT_DIR/hive/<remote>/lean/<push>.part`, with a note of which are
//!   there (`.have`), beside the push's manifest and index: a later fetch, a
//!   lazy fetch of one file, `--unshallow` and a full fetch read them from
//!   there, not from the node again. A plain comb (up to 20 MiB) is one
//!   contract and comes whole (`.bundle`, with its own `push.idx`).
//! - **Pushes are opened newest first, and only as far as needed:** an object
//!   is looked for in the pushes opened so far, and one more is opened when
//!   it isn't there. A `--depth 1` clone of a repository whose history is one
//!   big push and a few small ones reads the small ones, the big one's index
//!   and the chunks its tip lies in.
//! - **What is taken** (`Walk`): from the tips git asked for, commits to the
//!   depth asked (or until one the repository has), each new commit's trees,
//!   and its files unless the filter is `blob:none`; then, for each of those,
//!   the objects its delta chain rests on. A commit, tree or file the
//!   repository already has is not read again.
//! - **How it is installed** (`writePack`): the entries are copied as they
//!   are in the pushes' packs, in the packs' order, into one new pack: no
//!   object is inflated to be deflated again (a delta against an earlier
//!   entry gets its new distance), and `git index-pack` checks every one,
//!   with `--promisor` under a filter, as git needs for a partial clone.
//! - **`$GIT_DIR/shallow`** is this helper's to write (gitremote-helpers:
//!   git only passes `option depth`): the commits whose parents were left
//!   out, as git's own servers would name them (`shallowAfter`).
//!
//! Memory: a pack index is searched on disk unless it's small; an object's
//! content is held only for commits and trees (a bounded cache of delta
//! bases); a file's bytes go from the sparse file to the new pack through a
//! fixed buffer. What grows with the fetch is one 32-byte id per object
//! taken, as in git.
//!
//! git must not fetch lazily while this runs (a helper asking git whether an
//! object is here would start another helper for it, which would ask again):
//! every git command of such a fetch runs in an environment where nothing is
//! fetched for it (remote.zig `quietEnv`: GIT_NO_LAZY_FETCH for git 2.45 and
//! later; for an earlier git a variable that makes the helper it starts
//! fetch nothing). With an earlier git and a partial clone, each such
//! question would still cost a process, so the repository's objects are
//! listed once instead (`Have`). A fetch of whole pushes asks its questions
//! the same way (`Ctx.probe_env`).

const std = @import("std");
const programs = @import("programs.zig"); // HV-173: programs started by absolute path
const freenet = @import("freenet");
const archive = @import("archive");
const chunks = @import("chunks");
const packindex = @import("packindex");
const remote = @import("remote.zig");
const chunk_cache = @import("cache.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ctx = remote.Ctx;

/// What git asked of this fetch (`option` lines).
pub const Options = struct {
    /// `--depth N` (`option depth N`); `--unshallow` is `unshallow_depth`. Null: not asked (or 0).
    depth: ?u32 = null,
    /// `--deepen N`: the depth counts from the repository's shallow commits.
    deepen_relative: bool = false,
    /// `--filter=blob:none`: no files but those asked for by id.
    blobless: bool = false,
};

/// git's "infinite" depth: `git fetch --unshallow`.
pub const unshallow_depth = 0x7fffffff;

/// One `fetch <id> <name>` line: a ref's tip, or (name = id) one object git lacks.
pub const Want = struct { id: []const u8, name: []const u8 };

pub const Id = [32]u8;

pub fn idOf(hex: []const u8) ?Id {
    if (hex.len != 40 and hex.len != 64) return null;
    var id: Id = @splat(0);
    _ = std.fmt.hexToBytes(id[0 .. hex.len / 2], hex) catch return null;
    return id;
}

// ---- a pack index on disk ------------------------------------------------------------

/// git's .idx version 2 (packindex.zig for the layout), searched where it
/// lies: on disk, or in memory when it's small.
pub const Idx = struct {
    file: ?Io.File = null,
    mem: ?[]const u8 = null,
    n: u64,
    hl: usize,
    fanout: [256]u32,

    const head = 8 + 256 * 4;
    /// An index this small is read whole (about 9,000 objects).
    pub const small = 256 * 1024;

    pub fn open(gpa: Allocator, io: Io, dir: Io.Dir, path: []const u8, hl: usize, in_memory: bool) !Idx {
        const f = try dir.openFile(io, path, .{});
        var open_file: ?Io.File = f;
        errdefer if (open_file) |o| o.close(io);
        const len = try f.length(io);
        if (len < head + 2 * hl) return error.InvalidIndex;
        var x: Idx = .{ .n = 0, .hl = hl, .fanout = undefined };
        if (in_memory and len <= small) {
            const all = try gpa.alloc(u8, @intCast(len));
            if (try f.readPositionalAll(io, all, 0) != all.len) return error.InvalidIndex;
            x.mem = all;
            f.close(io);
            open_file = null;
        } else x.file = f;
        var hb: [head]u8 = undefined;
        const h = try x.bytes(io, 0, &hb);
        if (!std.mem.eql(u8, h[0..4], packindex.magic) or std.mem.readInt(u32, h[4..8], .big) != 2) return error.InvalidIndex;
        var prev: u32 = 0;
        for (&x.fanout, 0..) |*fo, b| {
            fo.* = std.mem.readInt(u32, h[8 + 4 * b ..][0..4], .big);
            if (fo.* < prev) return error.InvalidIndex;
            prev = fo.*;
        }
        x.n = prev;
        if (len < head + x.n * (hl + 8) + 2 * hl) return error.InvalidIndex;
        return x;
    }

    fn bytes(x: *const Idx, io: Io, at: u64, buf: []u8) ![]const u8 {
        if (x.mem) |m| {
            if (at + buf.len > m.len) return error.InvalidIndex;
            return m[@intCast(at)..][0..buf.len];
        }
        if (try x.file.?.readPositionalAll(io, buf, at) != buf.len) return error.InvalidIndex;
        return buf;
    }

    /// Where object `id` (its first `hl` bytes) starts in the pack, if the pack has it.
    pub fn find(x: *const Idx, io: Io, id: []const u8) !?u64 {
        const b = id[0];
        var lo: u64 = if (b == 0) 0 else x.fanout[b - 1];
        var hi: u64 = x.fanout[b];
        var nb: [32]u8 = undefined;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            const name = try x.bytes(io, head + mid * x.hl, nb[0..x.hl]);
            switch (std.mem.order(u8, name, id[0..x.hl])) {
                .lt => lo = mid + 1,
                .gt => hi = mid,
                .eq => {
                    var ob: [8]u8 = undefined;
                    const off_at = head + x.n * (x.hl + 4);
                    const v = std.mem.readInt(u32, (try x.bytes(io, off_at + mid * 4, ob[0..4]))[0..4], .big);
                    if (v & 0x8000_0000 == 0) return v;
                    // past 2 GiB: the 64-bit table
                    const at = off_at + x.n * 4 + @as(u64, v & 0x7fff_ffff) * 8;
                    return std.mem.readInt(u64, (try x.bytes(io, at, &ob))[0..8], .big);
                },
            }
        }
        return null;
    }
};

// ---- an entry of a pack ----------------------------------------------------------------

/// The head of a pack entry: its kind and size, and what a delta rests on.
pub const Entry = struct {
    /// 1 commit, 2 tree, 3 blob, 4 tag, 6 a delta against an earlier entry, 7 against an object by id
    kind: u3,
    /// the object's size, or the delta's
    size: u64,
    base: Base = .none,
    /// the bytes of the kind and size
    size_len: u8,
    /// those and the base's: where the zlib stream starts
    head_len: u8,

    pub const Base = union(enum) { none, ofs: u64, ref: Id };

    /// The entry at `off` of a pack, from the pack's bytes there (48 are enough).
    pub fn parse(buf: []const u8, off: u64, hl: usize) error{InvalidPack}!Entry {
        var pos: usize = 0;
        if (buf.len == 0) return error.InvalidPack;
        var c = buf[pos];
        pos += 1;
        const kind: u3 = @truncate(c >> 4);
        var size: u64 = c & 15;
        var shift: u6 = 4;
        while (c & 0x80 != 0) {
            if (pos >= buf.len or shift > 57) return error.InvalidPack;
            c = buf[pos];
            pos += 1;
            size |= @as(u64, c & 0x7f) << shift;
            shift += 7;
        }
        var e: Entry = .{ .kind = kind, .size = size, .size_len = @intCast(pos), .head_len = 0 };
        switch (kind) {
            1...4 => {},
            6 => {
                if (pos >= buf.len) return error.InvalidPack;
                c = buf[pos];
                pos += 1;
                var back: u64 = c & 0x7f;
                while (c & 0x80 != 0) {
                    if (pos >= buf.len or back > (1 << 56)) return error.InvalidPack;
                    c = buf[pos];
                    pos += 1;
                    back = ((back + 1) << 7) | (c & 0x7f);
                }
                if (back == 0 or back > off) return error.InvalidPack;
                e.base = .{ .ofs = off - back };
            },
            7 => {
                if (pos + hl > buf.len) return error.InvalidPack;
                var id: Id = @splat(0);
                @memcpy(id[0..hl], buf[pos..][0..hl]);
                e.base = .{ .ref = id };
                pos += hl;
            },
            else => return error.InvalidPack,
        }
        e.head_len = @intCast(pos);
        return e;
    }
};

/// The bytes of a delta's distance back to its base (git's offset encoding).
pub fn encodeBack(buf: *[10]u8, back: u64) []const u8 {
    var v = back;
    var i: usize = buf.len - 1;
    buf[i] = @intCast(v & 0x7f);
    while (true) {
        v >>= 7;
        if (v == 0) break;
        v -= 1;
        i -= 1;
        buf[i] = 0x80 | @as(u8, @intCast(v & 0x7f));
    }
    return buf[i..];
}

// ---- the pushes, as packs read in part ------------------------------------------------

pub const Loc = struct { pack: u32, off: u64 };

const Lazy = struct {
    m: chunks.Manifest,
    /// chunk i of the bundle is bytes starts[i] to starts[i + 1]
    starts: []const u64,
    /// '1' for each chunk in the sparse file
    have: []u8,
    have_path: []const u8,
    /// chunks read from the node by this run
    fetched: usize = 0,
    fetched_bytes: u64 = 0,
};

const Pack = struct {
    comb: Id,
    file: Io.File,
    /// the pack's first byte in the bundle, and where its objects end (its checksum follows)
    start: u64,
    end: u64,
    idx: Idx,
    lazy: ?Lazy = null,
};

pub const Object = struct { kind: packindex.Kind, data: []const u8 };

/// The hive's pushes as one object store, opened as objects are looked for.
pub const Store = struct {
    ctx: *Ctx,
    gpa: Allocator,
    io: Io,
    /// $GIT_DIR/hive/<remote>/lean
    dir: []const u8,
    hl: usize,
    /// the pushes not opened yet, the first to open first
    todo: []const Id,
    next: usize = 0,
    packs: std.ArrayList(*Pack) = .empty,
    /// a push's state, a chunk: one at a time (HV-49)
    scratch: remote.Scratch,
    /// chunks rebuilt from parity, until the next chunk is asked for
    heal: std.heap.ArenaAllocator,
    /// commits' and trees' contents, as delta bases: emptied when it's over `cache_most`
    cache_arena: std.heap.ArenaAllocator,
    cache: std.AutoHashMapUnmanaged(Loc, Object) = .empty,
    /// each entry's length in its pack, once it's been inflated
    lens: std.AutoHashMapUnmanaged(Loc, u64) = .empty,
    /// pushes the node doesn't have, and those that don't read
    missing: std.ArrayList(remote.Missing) = .empty,
    unreadable: usize = 0,
    idx_in_memory: usize = 0,
    /// plain combs read from the node by this run, and their bytes
    combs_read: usize = 0,
    combs_bytes: u64 = 0,

    const cache_most = 48 * 1024 * 1024;

    pub fn init(ctx: *Ctx, todo: []const Id, hl: usize) !Store {
        const dir = try std.fmt.allocPrint(ctx.gpa, "{s}/lean", .{try remote.cacheDir(ctx)});
        try Io.Dir.cwd().createDirPath(ctx.io, dir);
        return .{
            .ctx = ctx,
            .gpa = ctx.gpa,
            .io = ctx.io,
            .dir = dir,
            .hl = hl,
            .todo = todo,
            .scratch = .init(ctx),
            .heal = .init(std.heap.page_allocator),
            .cache_arena = .init(std.heap.page_allocator),
        };
    }

    pub fn deinit(s: *Store) void {
        for (s.packs.items) |p| {
            p.file.close(s.io);
            if (p.idx.file) |f| f.close(s.io);
        }
        s.scratch.deinit();
        s.heal.deinit();
        s.cache_arena.deinit();
    }

    fn path(s: *Store, id: Id, ext: []const u8) ![]const u8 {
        return std.fmt.allocPrint(s.gpa, "{s}/{x}.{s}", .{ s.dir, &id, ext });
    }

    /// Where object `id` is: in a push opened already, else in the next ones, opened until one has it.
    pub fn find(s: *Store, id: Id) !?Loc {
        var i: usize = 0;
        while (true) {
            while (i < s.packs.items.len) : (i += 1)
                if (try s.packs.items[i].idx.find(s.io, id[0..s.hl])) |off| return .{ .pack = @intCast(i), .off = off };
            if (!try s.openNext()) return null;
        }
    }

    /// Opens the next push that can be had; false when there are no more.
    fn openNext(s: *Store) !bool {
        while (s.next < s.todo.len) {
            const id = s.todo[s.next];
            s.next += 1;
            if (try s.open(id)) return true;
        }
        return false;
    }

    fn exists(s: *Store, p: []const u8) bool {
        Io.Dir.cwd().access(s.io, p, .{}) catch return false;
        return true;
    }

    /// A name for `p` while it's written: another helper may be writing the same file (two lazy fetches at once).
    fn tmpName(s: *Store, p: []const u8) ![]const u8 {
        var r: [6]u8 = undefined;
        s.io.random(&r);
        return std.fmt.allocPrint(s.gpa, "{s}.{x}.new", .{ p, &r });
    }

    /// Writes `data` as file `p`, whole or not at all.
    fn writeWhole(s: *Store, p: []const u8, data: []const u8) !void {
        const cwd = Io.Dir.cwd();
        const tmp = try s.tmpName(p);
        try cwd.writeFile(s.io, .{ .sub_path = tmp, .data = data });
        try cwd.rename(tmp, cwd, p, s.io);
    }

    /// A comb's state from the node, asked again when it isn't found (HV-85) and then put again (HV-107).
    fn combState(s: *Store, id: Id) !?remote.Found {
        const sub = s.scratch.fresh();
        if (try remote.stateOf(sub, "comb", remote.embedded.comb.get(), &id)) |f| return f;
        if (s.ctx.source != .node) return null;
        for (remote.retry_waits_s, 1..) |wait, round| {
            if (round > remote.retryRounds()) break;
            remote.progress("hive: push {x}… {s}, asking again ({d} of {d})…", .{ id[0..6], remote.notYet(), round, remote.retryRounds() });
            s.io.sleep(.fromSeconds(wait), .awake) catch {};
            const again = s.scratch.fresh();
            if (try remote.stateOf(again, "comb", remote.embedded.comb.get(), &id)) |f| {
                if (f.code == null) remote.reputComb(again, &id, f.state);
                return f;
            }
        }
        return null;
    }

    /// Opens push `id` for reading in part: from this directory if it was
    /// opened before, else from the node. False (and noted) when the node
    /// doesn't have it or it doesn't read.
    fn open(s: *Store, id: Id) !bool {
        const manifest_path = try s.path(id, "manifest");
        const bundle_path = try s.path(id, "bundle");
        const idx_path = try s.path(id, "idx");
        const cwd = Io.Dir.cwd();
        if (cwd.readFileAlloc(s.io, manifest_path, s.gpa, .limited(chunks.max_manifest))) |text| {
            if (chunks.parse(s.gpa, text)) |m| return s.openChunked(id, m) else |_| {}
        } else |_| {}
        if (s.exists(bundle_path) and s.exists(idx_path)) return s.openPlain(id, bundle_path, idx_path);

        const found = try s.combState(id) orelse {
            remote.warn("push {x} isn't on your node or the network: skipped", .{id[0..6]});
            try s.missing.append(s.gpa, .{ .id = id });
            return false;
        };
        const a = s.scratch.arena.allocator();
        const files = blk: {
            const parsed = freenet.webapp.parseState(found.state) catch break :blk null;
            break :blk archive.unpack(a, parsed.archive, 64 << 20) catch null;
        } orelse {
            remote.warn("push {x} doesn't read as a comb: skipped", .{id[0..6]});
            s.unreadable += 1;
            return false;
        };
        const bundle = (archive.find(files, "push.bundle") orelse {
            s.unreadable += 1;
            return false;
        }).data;
        const manifest = chunks.manifestOf(a, bundle) catch {
            remote.warn("push {x} names chunks but doesn't read as a chunked push: skipped", .{id[0..6]});
            s.unreadable += 1;
            return false;
        };
        if (manifest) |text| {
            const kept = try s.gpa.dupe(u8, text);
            const m = chunks.parse(s.gpa, kept) catch {
                if (chunks.newer(text))
                    remote.warn("push {x} is stored in a way this git helper doesn't read yet: a newer Hive made it. Update the helper (git hive update), then try again", .{id[0..6]})
                else
                    remote.warn("push {x} names chunks but its list of them doesn't read: skipped", .{id[0..6]});
                s.unreadable += 1;
                return false;
            };
            try s.writeWhole(manifest_path, kept);
            return s.openChunked(id, m);
        }
        const idx = (archive.find(files, "push.idx") orelse {
            s.unreadable += 1;
            return false;
        }).data;
        s.combs_read += 1;
        s.combs_bytes += bundle.len;
        try s.writeWhole(idx_path, idx);
        try s.writeWhole(bundle_path, bundle);
        return s.openPlain(id, bundle_path, idx_path);
    }

    fn openIdx(s: *Store, idx_path: []const u8) !Idx {
        const x = try Idx.open(s.gpa, s.io, Io.Dir.cwd(), idx_path, s.hl, s.idx_in_memory < 64 * 1024 * 1024);
        if (x.mem) |m| s.idx_in_memory += m.len;
        return x;
    }

    fn openPlain(s: *Store, id: Id, bundle_path: []const u8, idx_path: []const u8) !bool {
        const cwd = Io.Dir.cwd();
        const f = try cwd.openFile(s.io, bundle_path, .{});
        errdefer f.close(s.io);
        const len = try f.length(s.io);
        // the header ends at the first empty line
        // (in the scratch memory: the helper's own allocator never frees, and this is up to 1 MiB a push)
        _ = s.scratch.fresh();
        const hb = try s.scratch.arena.allocator().alloc(u8, @intCast(@min(len, chunks.max_header + 64)));
        if (try f.readPositionalAll(s.io, hb, 0) != hb.len) return error.ShortPack;
        const end = std.mem.indexOf(u8, hb, "\n\n") orelse {
            remote.warn("push {x} doesn't read as a git bundle: skipped", .{id[0..6]});
            s.unreadable += 1;
            f.close(s.io);
            return false;
        };
        const start: u64 = end + 2;
        if (len < start + 12 + s.hl) {
            s.unreadable += 1;
            f.close(s.io);
            return false;
        }
        const p = try s.gpa.create(Pack);
        p.* = .{ .comb = id, .file = f, .start = start, .end = len - s.hl, .idx = s.openIdx(idx_path) catch {
            remote.warn("push {x}: its pack index doesn't read: skipped", .{id[0..6]});
            s.unreadable += 1;
            f.close(s.io);
            return false;
        } };
        try s.packs.append(s.gpa, p);
        return true;
    }

    fn openChunked(s: *Store, id: Id, m: chunks.Manifest) !bool {
        const cwd = Io.Dir.cwd();
        const part_path = try s.path(id, "part");
        const have_path = try s.path(id, "have");
        const idx_path = try s.path(id, "idx");
        const n = m.chunks.len;
        const starts = try s.gpa.alloc(u64, n + 1);
        starts[0] = 0;
        for (m.chunks, 0..) |c, i| starts[i + 1] = starts[i] + c.len;
        const have = try s.gpa.alloc(u8, n);
        @memset(have, '0');
        // the sparse file and its note go together: a note without its file means nothing
        const file = if (cwd.openFile(s.io, part_path, .{ .mode = .read_write })) |f| blk: {
            const noted = cwd.readFileAlloc(s.io, have_path, s.gpa, .limited(1 << 20)) catch "";
            if (noted.len == n and try f.length(s.io) == m.bundle_len) @memcpy(have, noted) else try f.setLength(s.io, m.bundle_len);
            break :blk f;
        } else |_| blk: {
            const f = try cwd.createFile(s.io, part_path, .{ .read = true });
            try f.setLength(s.io, m.bundle_len);
            break :blk f;
        };
        errdefer file.close(s.io);
        if (m.bundle_len < m.header.len + 12 + s.hl) return error.InvalidPack;
        const p = try s.gpa.create(Pack);
        p.* = .{ .comb = id, .file = file, .start = m.header.len, .end = m.bundle_len - s.hl, .idx = undefined, .lazy = .{ .m = m, .starts = starts, .have = have, .have_path = have_path } };

        if (!s.exists(idx_path)) {
            remote.progress("hive: push {x}… is stored in {d} chunks: reading the list of its objects ({d} KiB)…", .{ id[0..6], n, m.index_len >> 10 });
            const tmp = try s.tmpName(idx_path);
            const out = try cwd.createFile(s.io, tmp, .{});
            var ok = false;
            defer if (!ok) cwd.deleteFile(s.io, tmp) catch {};
            {
                defer out.close(s.io);
                var wbuf: [64 * 1024]u8 = undefined;
                var fw = out.writer(s.io, &wbuf);
                var hasher = std.crypto.hash.Blake3.init(.{});
                // HV-179: the index's chunks are all needed: asked for a few at a time first
                var want: std.ArrayList(usize) = .empty;
                for (0..m.ichunks.len) |j| try want.append(s.gpa, n + j);
                try remote.readAhead(&s.scratch, id, m, want.items, true);
                for (0..m.ichunks.len) |j| {
                    const bytes = try s.dataChunk(p, n + j);
                    hasher.update(bytes);
                    try fw.interface.writeAll(bytes);
                }
                try fw.interface.flush();
                var sum: [32]u8 = undefined;
                hasher.final(&sum);
                if (!std.mem.eql(u8, &sum, &m.index_hash)) {
                    remote.warn("push {x}: its index chunks together aren't the index it lists: skipped", .{id[0..6]});
                    s.unreadable += 1;
                    file.close(s.io);
                    return false;
                }
            }
            try cwd.rename(tmp, cwd, idx_path, s.io);
            ok = true;
        }
        p.idx = s.openIdx(idx_path) catch {
            remote.warn("push {x}: its pack index doesn't read: skipped", .{id[0..6]});
            cwd.deleteFile(s.io, idx_path) catch {};
            s.unreadable += 1;
            file.close(s.io);
            return false;
        };
        try s.packs.append(s.gpa, p);
        return true;
    }

    /// A chunk from the node, checked against its id and length; null when the node doesn't find it.
    fn chunkNow(s: *Store, piece: chunks.Piece) !?[]const u8 {
        _ = s.scratch.fresh();
        var reader: remote.ChunkReader = .{ .ctx = s.ctx };
        return remote.ChunkReader.read(&reader, s.scratch.arena.allocator(), piece);
    }

    /// Data chunk `i` of `p`'s push (the bundle's, then the index's), from
    /// the node: asked again when it isn't found (and then put again), then
    /// rebuilt from its group's parity and put back. The bytes last until
    /// the next chunk is asked for. Ends the fetch when it can't be had.
    fn dataChunk(s: *Store, p: *Pack, i: usize) ![]const u8 {
        const lz = &p.lazy.?;
        const m = lz.m;
        const piece = m.data(i);
        const of = m.chunks.len;
        _ = s.heal.reset(.retain_capacity);
        if (i < of)
            remote.progress("hive: push {x}…: fetching chunk {d} of {d} ({d} KiB)…", .{ p.comb[0..6], i + 1, of, piece.len >> 10 })
        else
            remote.progress("hive: push {x}…: fetching index chunk {d} of {d}…", .{ p.comb[0..6], i - of + 1, m.ichunks.len });
        // HV-179: a first ask of `first_ask_s`; a chunk that doesn't come is rebuilt from its group
        // at once (its other chunks and parity, asked for a few at a time), before the full asks below
        try remote.readAhead(&s.scratch, p.comb, m, &.{i}, true);
        if (try s.chunkNow(piece)) |b| {
            lz.fetched += 1;
            lz.fetched_bytes += b.len;
            return b;
        }
        if (s.ctx.source == .node) for (remote.retry_waits_s, 1..) |wait, round| {
            if (round > remote.retryRounds()) break;
            remote.progress("hive: push {x}…: a chunk {s}, asking again ({d} of {d})…", .{ p.comb[0..6], if (remote.transients > 0) "wasn't read yet" else "wasn't found yet", round, remote.retryRounds() });
            s.io.sleep(.fromSeconds(wait), .awake) catch {};
            if (try s.chunkNow(piece)) |b| {
                // HV-107: found only when asked again: put it once more, so the next reader finds it at once
                const state = try chunks.buildState(s.scratch.arena.allocator(), b);
                switch (s.ctx.source) {
                    .dir => {},
                    .node => |c| c.put(s.scratch.arena.allocator(), remote.embedded.chunk.get(), &piece.id, state) catch |err| remote.warn("couldn't put chunk {x} again ({t}); the fetch goes on", .{ piece.id[0..6], err }),
                }
                lz.fetched += 1;
                lz.fetched_bytes += b.len;
                return b;
            }
        };
        const name = if (i < of) try std.fmt.allocPrint(s.gpa, "chunk {d} of {d}", .{ i + 1, of }) else try std.fmt.allocPrint(s.gpa, "index chunk {d} of {d}", .{ i - of + 1, m.ichunks.len });
        if (m.parity.len == 0)
            remote.fatal("push {x}: its {s} ({x}) wasn't found on your node or the network. Try again in a minute: the network may not have answered yet. If it stays missing, whoever pushed it (or anyone whose node has it) can put it back with git hive reseed, and a maintainer with a full clone can store the repository again with git hive compact --full", .{ p.comb[0..6], name, piece.id[0..6] });
        const g = chunks.groupOf(m.dataCount(), i);
        const gr = chunks.group(m.dataCount(), g);
        switch (try remote.rebuildGroup(&s.scratch, p.comb, m, g, s.heal.allocator())) {
            .lost => |names| remote.fatal("push {x}: its {s} weren't found on your node or the network: parity rebuilds 2 chunks of a group, not more. Try again in a minute: the network may not have answered yet. If they stay missing, whoever pushed them (or anyone whose node has them) can put them back with git hive reseed, and a maintainer with a full clone can store the repository again with git hive compact --full", .{ p.comb[0..6], names }),
            .unreadable => remote.fatal("push {x}: its {s} is missing and its parity chunks don't rebuild it", .{ p.comb[0..6], name }),
            .rebuilt => |all| {
                var mine: ?[]const u8 = null;
                for (all) |r| {
                    if (r.place >= gr.len) continue; // a parity chunk, made again and put back
                    const di = gr.first + r.place;
                    if (di == i) mine = r.bytes else if (di < of and lz.have[di] != '1') try s.keep(p, di, r.bytes);
                }
                if (mine) |b| return b;
                // (it was missing a moment ago and is there now)
                return try s.chunkNow(piece) orelse remote.fatal("push {x}: its {s} comes and goes on your node: try again", .{ p.comb[0..6], name });
            },
        }
    }

    /// Writes bundle chunk `i` at its place in the sparse file and notes it.
    fn keep(s: *Store, p: *Pack, i: usize, bytes: []const u8) !void {
        const lz = &p.lazy.?;
        try p.file.writePositionalAll(s.io, bytes, lz.starts[i]);
        lz.have[i] = '1';
        try Io.Dir.cwd().writeFile(s.io, .{ .sub_path = lz.have_path, .data = lz.have });
    }

    /// The chunk of `lz` that holds bundle byte `at`.
    fn chunkAt(lz: *const Lazy, at: u64) usize {
        var lo: usize = 0;
        var hi: usize = lz.starts.len - 1;
        while (lo + 1 < hi) {
            const mid = lo + (hi - lo) / 2;
            if (lz.starts[mid] <= at) lo = mid else hi = mid;
        }
        return lo;
    }

    /// How far a read at bundle byte `at` may go without asking the node for a chunk: at least 1 byte.
    fn hereTo(p: *const Pack, at: u64) u64 {
        const lz = &(p.lazy orelse return p.end + 64);
        var i = chunkAt(lz, at);
        var to = lz.starts[i + 1];
        while (i + 1 < lz.have.len and lz.have[i + 1] == '1') {
            i += 1;
            to = lz.starts[i + 1];
        }
        return to;
    }

    /// Bytes `at` to `at + buf.len` of `p`'s bundle, its chunks fetched first if they aren't here.
    pub fn read(s: *Store, p: *Pack, at: u64, buf: []u8) !void {
        if (buf.len == 0) return;
        if (p.lazy) |*lz| {
            var i = chunkAt(lz, at);
            while (i < lz.have.len and lz.starts[i] < at + buf.len) : (i += 1) {
                if (lz.have[i] == '1') continue;
                const bytes = try s.dataChunk(p, i);
                try s.keep(p, i, bytes);
            }
        }
        if (try p.file.readPositionalAll(s.io, buf, at) != buf.len) return error.ShortPack;
    }

    /// The head of the entry at `loc`.
    pub fn entry(s: *Store, loc: Loc) !Entry {
        const p = s.packs.items[loc.pack];
        const at = p.start + loc.off;
        if (at >= p.end) return error.InvalidPack;
        var buf: [48]u8 = undefined;
        // (not past the chunk it starts in, when the next one isn't here: an entry's head is rarely cut in two)
        var n: usize = @intCast(@min(buf.len, p.end - at, hereTo(p, at) - at));
        try s.read(p, at, buf[0..n]);
        return Entry.parse(buf[0..n], loc.off, s.hl) catch |err| {
            const more: usize = @intCast(@min(buf.len, p.end - at));
            if (more == n) return err;
            n = more;
            try s.read(p, at, buf[0..n]);
            return Entry.parse(buf[0..n], loc.off, s.hl);
        };
    }

    /// Inflates the entry at `loc` into `dest` (exactly `e.size` bytes), or
    /// nowhere when `dest` is null; notes and gives the entry's length in its pack.
    fn inflate(s: *Store, loc: Loc, e: Entry, dest: ?[]u8) !u64 {
        const p = s.packs.items[loc.pack];
        const from = p.start + loc.off + e.head_len;
        var rbuf: [16 * 1024]u8 = undefined;
        var pr: PackReader = .init(s, p, from, &rbuf);
        var window: [std.compress.flate.max_window_len]u8 = undefined;
        var z: std.compress.flate.Decompress = .init(&pr.interface, .zlib, &window);
        if (dest) |d| {
            if (d.len != e.size) return error.InvalidPack;
            z.reader.readSliceAll(d) catch return pr.err orelse error.InvalidPack;
            const rest = z.reader.discardRemaining() catch return pr.err orelse error.InvalidPack;
            if (rest != 0) return error.InvalidPack;
        } else {
            const n = z.reader.discardRemaining() catch return pr.err orelse error.InvalidPack;
            if (n != e.size) return error.InvalidPack;
        }
        const len = e.head_len + (pr.pos - from) - pr.interface.bufferedLen();
        try s.lens.put(s.gpa, loc, len);
        return len;
    }

    /// The kind of the object at `loc`, from the heads of its delta chain: nothing is inflated.
    pub fn kindOf(s: *Store, loc: Loc) !packindex.Kind {
        var cur = loc;
        var steps: usize = 0;
        while (true) : (steps += 1) {
            if (steps > 4096) return error.InvalidPack;
            const e = try s.entry(cur);
            cur = switch (e.base) {
                .none => return @fromBackingInt(@intCast(e.kind)),
                .ofs => |o| .{ .pack = cur.pack, .off = o },
                .ref => |id| try s.find(id) orelse return error.MissingBase,
            };
        }
    }

    /// The length of the entry at `loc` in its pack.
    pub fn entryLen(s: *Store, loc: Loc, e: Entry) !u64 {
        if (s.lens.get(loc)) |l| return l;
        return s.inflate(loc, e, null);
    }

    /// The object at `loc`, its deltas applied. For commits, trees and tags:
    /// the content lasts until the next call.
    pub fn object(s: *Store, loc: Loc) !Object {
        if (s.cache_arena.queryCapacity() > cache_most) {
            s.cache.clearRetainingCapacity();
            _ = s.cache_arena.reset(.free_all);
        }
        const a = s.cache_arena.allocator();
        const Link = struct { loc: Loc, e: Entry };
        var chain: std.ArrayList(Link) = .empty;
        defer chain.deinit(s.gpa);
        var cur = loc;
        var obj: Object = undefined;
        while (true) {
            if (s.cache.get(cur)) |o| {
                obj = o;
                break;
            }
            const e = try s.entry(cur);
            switch (e.base) {
                .none => {
                    const data = try a.alloc(u8, std.math.cast(usize, e.size) orelse return error.InvalidPack);
                    _ = try s.inflate(cur, e, data);
                    obj = .{ .kind = @fromBackingInt(@intCast(e.kind)), .data = data };
                    try s.cache.put(s.gpa, cur, obj);
                    break;
                },
                .ofs => |o| {
                    try chain.append(s.gpa, .{ .loc = cur, .e = e });
                    cur = .{ .pack = cur.pack, .off = o };
                },
                .ref => |id| {
                    try chain.append(s.gpa, .{ .loc = cur, .e = e });
                    cur = try s.find(id) orelse return error.MissingBase;
                },
            }
            if (chain.items.len > 4096) return error.InvalidPack;
        }
        var i = chain.items.len;
        while (i > 0) {
            i -= 1;
            const l = chain.items[i];
            const delta = try a.alloc(u8, std.math.cast(usize, l.e.size) orelse return error.InvalidPack);
            _ = try s.inflate(l.loc, l.e, delta);
            obj = .{ .kind = obj.kind, .data = try packindex.applyDelta(a, obj.data, delta) };
            try s.cache.put(s.gpa, l.loc, obj);
        }
        return obj;
    }
};

/// A pack's bytes from one place on, as a stream: chunks are fetched as the
/// reading reaches them, never ahead of it.
const PackReader = struct {
    store: *Store,
    pack: *Pack,
    pos: u64,
    err: ?anyerror = null,
    interface: Io.Reader,

    fn init(store: *Store, pack: *Pack, pos: u64, buffer: []u8) PackReader {
        return .{ .store = store, .pack = pack, .pos = pos, .interface = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 } };
    }

    fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const self: *PackReader = @alignCast(@fieldParentPtr("interface", r));
        if (self.pos >= self.pack.end) return error.EndOfStream;
        const dest = limit.slice(try w.writableSliceGreedy(1));
        const to = @min(self.pack.end, Store.hereTo(self.pack, self.pos));
        const n: usize = @intCast(@min(dest.len, to - self.pos));
        self.store.read(self.pack, self.pos, dest[0..n]) catch |err| {
            self.err = err;
            return error.ReadFailed;
        };
        self.pos += n;
        w.advance(n);
        return n;
    }
};

// ---- what the repository has -----------------------------------------------------------

/// Whether the repository has an object, asked of one `git cat-file
/// --batch-check` for the whole fetch. A repository with no objects (a
/// clone that's just begun) isn't asked at all. In a partial clone with a
/// git before 2.45 (which fetches what it's asked about, and can't be told
/// not to) the repository's objects are listed once instead, and the
/// answers come from that list.
pub const Have = struct {
    ctx: *Ctx,
    hl: usize,
    empty: bool,
    child: ?std.process.Child = null,
    /// git's answers, read through `rbuf`: set up at the first question, when this struct is where it stays
    reader: Io.File.Reader = undefined,
    reading: bool = false,
    rbuf: []u8 = &.{},
    /// (tests) what the repository has, instead of asking git
    known: ?*const std.AutoHashMapUnmanaged(Id, void) = null,
    /// every object of the repository, listed once (see above)
    listed: ?*const std.AutoHashMapUnmanaged(Id, void) = null,

    pub fn init(ctx: *Ctx, hl: usize) !Have {
        var h: Have = .{ .ctx = ctx, .hl = hl, .empty = false };
        const counts = (try remote.gitTry(ctx, &.{ "count-objects", "-v" })) orelse "";
        h.empty = std.mem.indexOf(u8, counts, "count: 0\n") != null and std.mem.indexOf(u8, counts, "in-pack: 0\n") != null and std.mem.indexOf(u8, counts, "alternate:") == null;
        if (h.empty) return h;
        if (try remote.partialClone(ctx) and !try gitAtLeast(ctx, 2, 45)) {
            const set = try ctx.gpa.create(std.AutoHashMapUnmanaged(Id, void));
            set.* = .empty;
            var lines = std.mem.tokenizeAny(u8, try remote.gitOut(ctx, &.{ "cat-file", "--batch-all-objects", "--batch-check=%(objectname)" }), "\r\n");
            while (lines.next()) |l| if (idOf(l)) |id| try set.put(ctx.gpa, id, {});
            h.listed = set;
            return h;
        }
        const argv = try remote.gitArgv(ctx, &.{ "cat-file", "--batch-check" });
        h.child = try programs.spawn(ctx.io, .{ .argv = argv, .environ_map = ctx.env, .stdin = .pipe, .stdout = .pipe, .stderr = .ignore });
        h.rbuf = try ctx.gpa.alloc(u8, 64 * 1024);
        return h;
    }

    /// For a repository known to have nothing (tests).
    pub fn nothing(ctx: *Ctx, hl: usize) Have {
        return .{ .ctx = ctx, .hl = hl, .empty = true };
    }

    /// Whether git is version `major`.`minor` or later ("git version 2.54.0 …").
    fn gitAtLeast(ctx: *Ctx, major: u32, minor: u32) !bool {
        if (ctx.env.get("HIVE_TEST_OLD_GIT") != null) return false;
        const text = (try remote.gitTry(ctx, &.{"version"})) orelse return false;
        return versionAtLeast(text, major, minor);
    }

    pub fn deinit(h: *Have) void {
        if (h.child) |*c| c.kill(h.ctx.io);
    }

    /// `out[i]`: whether the repository has `ids[i]`.
    pub fn has(h: *Have, ids: []const Id, out: []bool) !void {
        if (h.empty) return @memset(out, false);
        if (h.known orelse h.listed) |k| {
            for (ids, out) |id, *o| o.* = k.contains(id);
            return;
        }
        const io = h.ctx.io;
        const c = &h.child.?;
        if (!h.reading) {
            h.reader = c.stdout.?.readerStreaming(io, h.rbuf);
            h.reading = true;
        }
        var at: usize = 0;
        var buf: [256 * 65]u8 = undefined;
        while (at < ids.len) {
            const n = @min(256, ids.len - at);
            var w: Io.Writer = .fixed(&buf);
            for (ids[at..][0..n]) |id| {
                w.print("{x}\n", .{id[0..h.hl]}) catch unreachable;
            }
            try c.stdin.?.writeStreamingAll(io, w.buffered());
            for (0..n) |i| {
                const line = try h.reader.interface.takeDelimiter('\n') orelse return error.GitEnded;
                out[at + i] = !std.mem.endsWith(u8, line, " missing");
            }
            at += n;
        }
    }

    pub fn hasOne(h: *Have, id: Id) !bool {
        var out: [1]bool = undefined;
        try h.has(&.{id}, &out);
        return out[0];
    }

    /// An object the repository has, read from it (never fetched): null when it
    /// isn't here, or (tests) when git isn't asked.
    pub fn read(h: *Have, id: Id) !?Object {
        if (h.empty or h.known != null) return null;
        const gpa = h.ctx.gpa;
        const hex = try std.fmt.allocPrint(gpa, "{x}", .{id[0..h.hl]});
        const kind_text = remote.trimLine(try remote.gitTry(h.ctx, &.{ "cat-file", "-t", hex }) orelse return null);
        const kind = std.meta.stringToEnum(packindex.Kind, kind_text) orelse return null;
        const data = try remote.gitTry(h.ctx, &.{ "cat-file", kind_text, hex }) orelse return null;
        return .{ .kind = kind, .data = data };
    }
};

// ---- what a fetch takes -----------------------------------------------------------------

pub fn versionAtLeast(text: []const u8, major: u32, minor: u32) bool {
    var words = std.mem.tokenizeAny(u8, text, " \r\n");
    while (words.next()) |w| {
        if (w.len == 0 or !std.ascii.isDigit(w[0])) continue;
        var parts = std.mem.splitScalar(u8, w, '.');
        const ma = std.fmt.parseInt(u32, parts.next() orelse return false, 10) catch return false;
        const mi = std.fmt.parseInt(u32, parts.next() orelse "0", 10) catch 0;
        return ma > major or (ma == major and mi >= minor);
    }
    return false;
}

/// How deep a commit may still be followed: the levels below it.
const forever = std.math.maxInt(u32);

/// A commit's tree and parents, from its content.
pub const Commit = struct {
    tree: Id,
    parents: []const Id,

    pub fn parse(gpa: Allocator, data: []const u8) !Commit {
        var tree: ?Id = null;
        var parents: std.ArrayList(Id) = .empty;
        var lines = std.mem.splitScalar(u8, data, '\n');
        while (lines.next()) |line| {
            if (line.len == 0) break;
            if (std.mem.startsWith(u8, line, "tree ")) tree = idOf(line[5..]) orelse return error.InvalidObject;
            if (std.mem.startsWith(u8, line, "parent ")) try parents.append(gpa, idOf(line[7..]) orelse return error.InvalidObject);
        }
        return .{ .tree = tree orelse return error.InvalidObject, .parents = parents.items };
    }
};

/// What a tag object names.
fn tagTarget(data: []const u8) ?Id {
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) break;
        if (std.mem.startsWith(u8, line, "object ")) return idOf(line[7..]);
    }
    return null;
}

/// The commits the repository holds without their parents, after a fetch.
/// `old`: the ones before it; `expanded`: commits whose parents the fetch
/// followed; `edge`: commits the fetch stopped at, by depth, with their
/// parents; `reached`: every commit the fetch came to. As git's servers
/// tell it: an old one whose parents were followed is no longer shallow; a
/// commit at the depth asked is, when it has a parent the fetch didn't
/// come to.
pub fn shallowAfter(gpa: Allocator, old: []const Id, expanded: *const std.AutoHashMapUnmanaged(Id, void), edge: *const std.AutoHashMapUnmanaged(Id, []const Id), reached: *const std.AutoHashMapUnmanaged(Id, u32)) ![]const Id {
    var out: std.AutoArrayHashMapUnmanaged(Id, void) = .empty;
    for (old) |id| if (!expanded.contains(id)) try out.put(gpa, id, {});
    var it = edge.iterator();
    while (it.next()) |e| {
        if (expanded.contains(e.key_ptr.*)) continue;
        for (e.value_ptr.*) |p| if (!reached.contains(p)) {
            try out.put(gpa, e.key_ptr.*, {});
            break;
        };
    }
    const ids = try gpa.dupe(Id, out.keys());
    std.mem.sort(Id, ids, {}, struct {
        fn lt(_: void, a: Id, b: Id) bool {
            return std.mem.order(u8, &a, &b) == .lt;
        }
    }.lt);
    return ids;
}

const Walk = struct {
    s: *Store,
    have: *Have,
    gpa: Allocator,
    opts: Options,
    format: packindex.ObjectFormat,
    /// trees and files looked at
    seen: std.AutoHashMapUnmanaged(Id, void) = .empty,
    /// entries to copy, and which are in already
    take: std.ArrayList(Loc) = .empty,
    taken: std.AutoHashMapUnmanaged(Loc, void) = .empty,
    /// commits come to, with the most levels still allowed below each
    reached: std.AutoHashMapUnmanaged(Id, u32) = .empty,
    expanded: std.AutoHashMapUnmanaged(Id, void) = .empty,
    edge: std.AutoHashMapUnmanaged(Id, []const Id) = .empty,
    here: std.AutoHashMapUnmanaged(Id, bool) = .empty,
    shallow_old: std.AutoHashMapUnmanaged(Id, void) = .empty,
    queue: std.ArrayList(Item) = .empty,
    trees: std.ArrayList(Id) = .empty,
    blobs: std.ArrayList(Id) = .empty,
    counts: struct { commits: usize = 0, trees: usize = 0, blobs: usize = 0, tags: usize = 0 } = .{},

    const Item = struct { id: Id, left: u32 };

    /// The object `id`, from the pushes, checked against its id. Ends the fetch when no push has it.
    fn objectOf(w: *Walk, id: Id) !struct { loc: Loc, obj: Object } {
        const loc = try w.s.find(id) orelse w.lost(id);
        const obj = w.s.object(loc) catch |err| switch (err) {
            error.MissingBase => w.lost(id),
            else => |e| return e,
        };
        const got = packindex.objectId(w.format, .{ .kind = obj.kind, .data = obj.data });
        if (!std.mem.eql(u8, got[0..w.s.hl], id[0..w.s.hl]))
            remote.fatal("push {x}: its index names an object that isn't there ({x}): the push is damaged", .{ w.s.packs.items[loc.pack].comb[0..6], id[0..6] });
        return .{ .loc = loc, .obj = obj };
    }

    fn lost(w: *Walk, id: Id) noreturn {
        const why = remote.fetchFailure(w.gpa, w.s.missing.items, w.s.unreadable, 0) catch "the hive's pushes don't hold all of its branches' commits";
        remote.fatal("{s} (object {x} is in none of the pushes read)", .{ why, id[0..w.s.hl] });
    }

    /// Takes the entry at `loc` and the entries its delta chain rests on.
    fn takeEntry(w: *Walk, loc: Loc) !void {
        var cur = loc;
        while (true) {
            if ((try w.taken.getOrPut(w.gpa, cur)).found_existing) return;
            try w.take.append(w.gpa, cur);
            const e = try w.s.entry(cur);
            cur = switch (e.base) {
                .none => return,
                .ofs => |o| .{ .pack = cur.pack, .off = o },
                // (a base no push has is one the repository must have: index-pack --fix-thin says if not)
                .ref => |id| try w.s.find(id) orelse return,
            };
        }
    }

    fn isHere(w: *Walk, ids: []const Id) !void {
        var ask: std.ArrayList(Id) = .empty;
        defer ask.deinit(w.gpa);
        for (ids) |id| if (!w.here.contains(id)) try ask.append(w.gpa, id);
        if (ask.items.len == 0) return;
        const out = try w.gpa.alloc(bool, ask.items.len);
        defer w.gpa.free(out);
        try w.have.has(ask.items, out);
        for (ask.items, out) |id, h| try w.here.put(w.gpa, id, h);
    }

    /// One thing git asked for: a commit to walk from, a tag (taken, then
    /// what it names), a tree, or a file (taken whatever the filter: git
    /// asked for it by id).
    fn want(w: *Walk, id: Id, left: u32) !void {
        var cur = id;
        while (true) {
            // what the repository has isn't read from the pushes again: a commit is walked from
            // (its own parents may be wanted), a tag leads on, a tree or file is done
            try w.isHere(&.{cur});
            if (w.here.get(cur).?) if (try w.have.read(cur)) |local| switch (local.kind) {
                .commit => return w.queue.append(w.gpa, .{ .id = cur, .left = left }),
                .tree, .blob => return,
                .tag => {
                    cur = tagTarget(local.data) orelse return error.InvalidObject;
                    continue;
                },
            };
            // a file is taken as it lies in its push: its kind is in its entry's head, and it isn't inflated here
            const at = try w.s.find(cur) orelse w.lost(cur);
            const kind = w.s.kindOf(at) catch |err| switch (err) {
                error.MissingBase => w.lost(cur),
                else => |e| return e,
            };
            if (kind == .blob) {
                if (!(try w.seen.getOrPut(w.gpa, cur)).found_existing) {
                    w.counts.blobs += 1;
                    try w.takeEntry(at);
                }
                return;
            }
            const got = try w.objectOf(cur);
            switch (got.obj.kind) {
                .commit => return w.queue.append(w.gpa, .{ .id = cur, .left = left }),
                .tree => {
                    if (!(try w.seen.getOrPut(w.gpa, cur)).found_existing) try w.trees.append(w.gpa, cur);
                    return;
                },
                .blob => unreachable,
                .tag => {
                    if (!w.taken.contains(got.loc) and !try w.have.hasOne(cur)) {
                        w.counts.tags += 1;
                        try w.takeEntry(got.loc);
                    }
                    cur = tagTarget(got.obj.data) orelse return error.InvalidObject;
                },
            }
        }
    }

    /// The commits: from the queue, a round at a time (one question to git a
    /// round). `through`: follow the parents of commits the repository has
    /// (an absolute depth: the boundary is counted from the tips);
    /// `deepen`: follow the parents of its shallow commits, this many
    /// levels (null: not at all, they stay the boundary).
    fn commits(w: *Walk, through: bool, deepen: ?u32) !void {
        var at: usize = 0;
        var ids: std.ArrayList(Id) = .empty;
        defer ids.deinit(w.gpa);
        while (at < w.queue.items.len) {
            const round_end = w.queue.items.len;
            ids.clearRetainingCapacity();
            for (w.queue.items[at..round_end]) |it| try ids.append(w.gpa, it.id);
            try w.isHere(ids.items);
            while (at < round_end) : (at += 1) {
                const it = w.queue.items[at];
                const gop = try w.reached.getOrPut(w.gpa, it.id);
                if (gop.found_existing and gop.value_ptr.* >= it.left) continue;
                gop.value_ptr.* = it.left;
                const present = w.here.get(it.id).?;
                const was_shallow = w.shallow_old.contains(it.id);
                if (present and !through and !(was_shallow and deepen != null)) continue;
                // (a tip that is itself a shallow commit of the repository: deepened as far as was asked, not to the root)
                const left = if (present and !through) @min(it.left, deepen.?) else it.left;
                // a commit the repository has is read from it; one it lacks, from the pushes, and taken with its tree
                const local: ?Object = if (present) try w.have.read(it.id) else null;
                const c = if (local) |l| blk: {
                    if (l.kind != .commit) return error.InvalidObject;
                    break :blk try Commit.parse(w.gpa, l.data);
                } else blk: {
                    const got = try w.objectOf(it.id);
                    if (got.obj.kind != .commit) return error.InvalidObject;
                    const parsed = try Commit.parse(w.gpa, got.obj.data);
                    if (!present and !w.taken.contains(got.loc)) {
                        w.counts.commits += 1;
                        try w.takeEntry(got.loc);
                        if (!(try w.seen.getOrPut(w.gpa, parsed.tree)).found_existing) try w.trees.append(w.gpa, parsed.tree);
                    }
                    break :blk parsed;
                };
                if (left == 0) {
                    if (c.parents.len > 0) try w.edge.put(w.gpa, it.id, c.parents);
                    continue;
                }
                try w.expanded.put(w.gpa, it.id, {});
                _ = w.edge.remove(it.id);
                for (c.parents) |p| try w.queue.append(w.gpa, .{ .id = p, .left = if (left == forever) forever else left - 1 });
            }
        }
    }

    /// The trees under `w.trees`, a level at a time, and their files.
    fn treesAndBlobs(w: *Walk) !void {
        var level = w.trees;
        w.trees = .empty;
        var next: std.ArrayList(Id) = .empty;
        while (level.items.len > 0) {
            try w.isHere(level.items);
            for (level.items) |id| {
                if (w.here.get(id).?) continue;
                const got = try w.objectOf(id);
                if (got.obj.kind != .tree) return error.InvalidObject;
                w.counts.trees += 1;
                try w.takeEntry(got.loc);
                // <mode> <name>\0<id>
                const data = got.obj.data;
                var i: usize = 0;
                while (i < data.len) {
                    const sp = std.mem.indexOfScalarPos(u8, data, i, ' ') orelse return error.InvalidObject;
                    const nul = std.mem.indexOfScalarPos(u8, data, sp, 0) orelse return error.InvalidObject;
                    if (nul + 1 + w.s.hl > data.len) return error.InvalidObject;
                    const mode = data[i..sp];
                    var child: Id = @splat(0);
                    @memcpy(child[0..w.s.hl], data[nul + 1 ..][0..w.s.hl]);
                    i = nul + 1 + w.s.hl;
                    if (std.mem.eql(u8, mode, "160000")) continue; // a submodule's commit: not this repository's
                    const is_tree = std.mem.eql(u8, mode, "40000");
                    if (!is_tree and w.opts.blobless) continue;
                    if ((try w.seen.getOrPut(w.gpa, child)).found_existing) continue;
                    try (if (is_tree) &next else &w.blobs).append(w.gpa, child);
                }
            }
            level.clearRetainingCapacity();
            std.mem.swap(std.ArrayList(Id), &level, &next);
        }
        try w.isHere(w.blobs.items);
        for (w.blobs.items) |id| {
            if (w.here.get(id).?) continue;
            const loc = try w.s.find(id) orelse w.lost(id);
            w.counts.blobs += 1;
            try w.takeEntry(loc);
        }
        w.blobs.clearRetainingCapacity();
    }
};

// ---- the new pack ------------------------------------------------------------------------

const Hasher = union(enum) {
    sha1: std.crypto.hash.Sha1,
    sha256: std.crypto.hash.sha2.Sha256,

    fn update(h: *Hasher, b: []const u8) void {
        switch (h.*) {
            inline else => |*x| x.update(b),
        }
    }
};

/// Writes the entries `take` (sorted here by pack and place) as one pack at
/// `out_path`: each copied as it is, a delta against an earlier entry with
/// its new distance. Its length.
fn writePack(s: *Store, take: []Loc, out_path: []const u8) !u64 {
    const io = s.io;
    std.mem.sort(Loc, take, {}, struct {
        fn lt(_: void, a: Loc, b: Loc) bool {
            return if (a.pack != b.pack) a.pack < b.pack else a.off < b.off;
        }
    }.lt);
    const new_off = try s.gpa.alloc(u64, take.len);
    defer s.gpa.free(new_off);
    const file = try Io.Dir.cwd().createFile(io, out_path, .{});
    defer file.close(io);
    var wbuf: [64 * 1024]u8 = undefined;
    var fw = file.writer(io, &wbuf);
    var hasher: Hasher = if (s.hl == 32) .{ .sha256 = .init(.{}) } else .{ .sha1 = .init(.{}) };
    var pos: u64 = 0;
    const put = struct {
        fn f(w: *Io.Writer, h: *Hasher, at: *u64, b: []const u8) !void {
            h.update(b);
            try w.writeAll(b);
            at.* += b.len;
        }
    }.f;
    var head: [12]u8 = undefined;
    @memcpy(head[0..4], "PACK");
    std.mem.writeInt(u32, head[4..8], 2, .big);
    std.mem.writeInt(u32, head[8..12], std.math.cast(u32, take.len) orelse return error.TooManyObjects, .big);
    try put(&fw.interface, &hasher, &pos, &head);
    const copy = try s.gpa.alloc(u8, 256 * 1024);
    defer s.gpa.free(copy);
    for (take, 0..) |loc, i| {
        const p = s.packs.items[loc.pack];
        const e = try s.entry(loc);
        const len = try s.entryLen(loc, e);
        new_off[i] = pos;
        var from = p.start + loc.off;
        var left = len;
        if (e.base == .ofs) {
            // the base is an earlier entry of the same pack: taken with it (`takeEntry`), so written before
            const want: Loc = .{ .pack = loc.pack, .off = e.base.ofs };
            var lo: usize = 0;
            var hi: usize = i;
            while (lo < hi) {
                const mid = lo + (hi - lo) / 2;
                if (take[mid].pack < want.pack or (take[mid].pack == want.pack and take[mid].off < want.off)) lo = mid + 1 else hi = mid;
            }
            if (lo >= i or take[lo].pack != want.pack or take[lo].off != want.off) return error.InvalidPack;
            var sb: [16]u8 = undefined;
            try s.read(p, from, sb[0..e.size_len]);
            try put(&fw.interface, &hasher, &pos, sb[0..e.size_len]);
            var bb: [10]u8 = undefined;
            try put(&fw.interface, &hasher, &pos, encodeBack(&bb, new_off[i] - new_off[lo]));
            from += e.head_len;
            left -= e.head_len;
        }
        while (left > 0) {
            const n: usize = @intCast(@min(copy.len, left));
            try s.read(p, from, copy[0..n]);
            try put(&fw.interface, &hasher, &pos, copy[0..n]);
            from += n;
            left -= n;
        }
    }
    var sum: [32]u8 = undefined;
    switch (hasher) {
        .sha1 => |*h| h.final(sum[0..20]),
        .sha256 => |*h| h.final(&sum),
    }
    try fw.interface.writeAll(sum[0..s.hl]);
    try fw.interface.flush();
    return pos + s.hl;
}

// ---- $GIT_DIR/shallow --------------------------------------------------------------------

fn shallowPath(ctx: *Ctx) ![]const u8 {
    const git_dir = ctx.env.get("GIT_DIR") orelse remote.fatal("GIT_DIR isn't set: git runs this helper, not people", .{});
    return std.fmt.allocPrint(ctx.gpa, "{s}/shallow", .{git_dir});
}

/// The repository's shallow commits ($GIT_DIR/shallow), none for a whole one.
pub fn readShallow(ctx: *Ctx) ![]const Id {
    const text = Io.Dir.cwd().readFileAlloc(ctx.io, try shallowPath(ctx), ctx.gpa, .limited(64 << 20)) catch |err| switch (err) {
        error.FileNotFound => return &.{},
        else => |e| return e,
    };
    var out: std.ArrayList(Id) = .empty;
    var lines = std.mem.tokenizeAny(u8, text, "\r\n");
    while (lines.next()) |l| if (idOf(l)) |id| try out.append(ctx.gpa, id);
    return out.items;
}

/// Writes $GIT_DIR/shallow, or removes it when no commit is shallow any more.
pub fn writeShallow(ctx: *Ctx, ids: []const Id, hl: usize) !void {
    const cwd = Io.Dir.cwd();
    const p = try shallowPath(ctx);
    if (ids.len == 0) {
        cwd.deleteFile(ctx.io, p) catch |err| switch (err) {
            error.FileNotFound => {},
            else => |e| return e,
        };
        return;
    }
    var text: std.ArrayList(u8) = .empty;
    for (ids) |id| try text.print(ctx.gpa, "{x}\n", .{id[0..hl]});
    const tmp = try std.fmt.allocPrint(ctx.gpa, "{s}.hive", .{p});
    try cwd.writeFile(ctx.io, .{ .sub_path = tmp, .data = text.items });
    try cwd.rename(tmp, cwd, p, ctx.io);
}

/// After a whole fetch asked to unshallow (remote.zig): a shallow commit
/// stays one only while a parent of it is missing. Those left (none: the
/// repository is whole, and `shallow` is gone).
pub fn unshallowWhole(ctx: *Ctx) !usize {
    const old = try readShallow(ctx);
    if (old.len == 0) return 0;
    const hl: usize = if (std.mem.eql(u8, remote.trimLine((try remote.gitTry(ctx, &.{ "rev-parse", "--show-object-format" })) orelse ""), "sha256")) 32 else 20;
    var quiet = ctx.*; // (asking only: nothing is fetched for these questions)
    quiet.env = ctx.probe_env orelse try remote.quietEnv(ctx);
    var have: Have = try .init(&quiet, hl);
    defer have.deinit();
    var left: std.ArrayList(Id) = .empty;
    for (old) |id| {
        const hex = try std.fmt.allocPrint(ctx.gpa, "{x}", .{id[0..hl]});
        const data = try remote.gitTry(&quiet, &.{ "cat-file", "commit", hex }) orelse continue;
        const c = Commit.parse(ctx.gpa, data) catch continue;
        for (c.parents) |p| if (!try have.hasOne(p)) {
            try left.append(ctx.gpa, id);
            break;
        };
    }
    try writeShallow(ctx, left.items, hl);
    return left.items.len;
}

// ---- the fetch ---------------------------------------------------------------------------

/// What `gather` took.
pub const Gathered = struct {
    objects: usize = 0,
    pack_len: u64 = 0,
    commits: usize = 0,
    trees: usize = 0,
    blobs: usize = 0,
    /// the repository's shallow commits from here on (sorted); meaningful when a depth was asked
    shallow: []const Id = &.{},
};

/// Reads what `wants` and `opts` ask for out of `store`, leaving out what
/// `have` says the repository holds, and writes it as one pack at
/// `pack_path` (no file when nothing is taken). `old`: the repository's
/// shallow commits.
pub fn gather(store: *Store, have: *Have, opts: Options, wants: []const Id, old: []const Id, pack_path: []const u8) !Gathered {
    const gpa = store.gpa;
    var w: Walk = .{ .s = store, .have = have, .gpa = gpa, .opts = opts, .format = if (store.hl == 32) .sha256 else .sha1 };
    for (old) |id| try w.shallow_old.put(gpa, id, {});
    const all = opts.depth != null and opts.depth.? >= unshallow_depth;
    const absolute = opts.depth != null and !all and !opts.deepen_relative;
    const relative = opts.depth != null and !all and opts.deepen_relative;

    const tip_left: u32 = if (absolute) opts.depth.? - 1 else forever;
    try w.isHere(wants); // one question for all of them: a checkout asks for a thousand files at once
    for (wants) |id| try w.want(id, tip_left);
    if (relative or all) for (old) |id| try w.queue.append(gpa, .{ .id = id, .left = if (all) forever else opts.depth.? });
    try w.commits(absolute, if (all) forever else if (relative) opts.depth.? else null);
    try w.treesAndBlobs();

    var got: Gathered = .{ .objects = w.take.items.len, .commits = w.counts.commits, .trees = w.counts.trees, .blobs = w.counts.blobs };
    if (w.take.items.len > 0) got.pack_len = try writePack(store, w.take.items, pack_path);
    got.shallow = if (opts.depth != null) try shallowAfter(gpa, old, &w.expanded, &w.edge, &w.reached) else old;
    return got;
}

/// A fetch that takes part of the hive's pushes (see the top of this file).
/// `pushes`: the hive's listed pushes, in the hive's order.
pub fn fetch(ctx: *Ctx, opts: Options, wants: []const Want, pushes: []const Id) !void {
    const gpa = ctx.gpa;
    const io = ctx.io;
    const cwd = Io.Dir.cwd();
    if (wants.len == 0) return;
    const hl = wants[0].id.len / 2;
    if (hl != 20 and hl != 32) remote.fatal("git asked for {s}, which isn't an object id", .{wants[0].id});
    // no git command of this fetch may start a fetch of its own
    try remote.makeQuiet(ctx.env);
    ctx.probe_env = null;

    // newest first: what a shallow or new fetch wants is mostly in the last pushes
    const todo = try gpa.alloc(Id, pushes.len);
    for (pushes, 0..) |id, i| todo[pushes.len - 1 - i] = id;
    var store: Store = try .init(ctx, todo, hl);
    defer store.deinit();
    var have: Have = try .init(ctx, hl);
    defer have.deinit();
    const ids = try gpa.alloc(Id, wants.len);
    for (wants, ids) |wt, *id| id.* = idOf(wt.id) orelse remote.fatal("git asked for {s}, which isn't an object id", .{wt.id});
    const old = try readShallow(ctx);

    forgetUnlisted(ctx, store.dir, pushes);
    remote.progress("hive: reading what was asked for from the hive's pushes…", .{});
    var rnd: [6]u8 = undefined;
    io.random(&rnd);
    const pack_path = try std.fmt.allocPrint(gpa, "{s}/fetch-{x}.pack", .{ try remote.cacheDir(ctx), &rnd });
    defer cwd.deleteFile(io, pack_path) catch {};
    const got = try gather(&store, &have, opts, ids, old, pack_path);
    if (got.objects > 0) {
        remote.progress("hive: {d} objects ({d} KiB) taken: git checks them…", .{ got.objects, got.pack_len >> 10 });
        const f = try cwd.openFile(io, pack_path, .{});
        defer f.close(io);
        const argv = try remote.gitArgv(ctx, if (opts.blobless) &.{ "index-pack", "--stdin", "--fix-thin", "--promisor" } else &.{ "index-pack", "--stdin", "--fix-thin" });
        var child = try programs.spawn(io, .{ .argv = argv, .environ_map = ctx.env, .stdin = .{ .file = f }, .stdout = .ignore, .stderr = .inherit });
        defer child.kill(io);
        if (!(try child.wait(io)).success()) remote.fatal("git index-pack refused the objects read from the hive's pushes (it said why above)", .{});
    }
    if (opts.depth != null) try writeShallow(ctx, got.shallow, hl);
    // HV-121: what was taken is in; the chunks read are in this repository's sparse files now, not needed in the user's cache
    for (store.packs.items) |p| if (p.lazy) |lz| chunk_cache.drop(io, try chunk_cache.piecesOf(gpa, lz.m));

    // what it cost, for whoever watches
    var chunks_read: usize = 0;
    var chunks_all: usize = 0;
    var bytes: u64 = store.combs_bytes;
    var all_bytes: u64 = 0;
    for (store.packs.items) |p| if (p.lazy) |lz| {
        chunks_read += lz.fetched;
        chunks_all += lz.m.dataCount();
        bytes += lz.fetched_bytes;
        all_bytes += lz.m.bundle_len + lz.m.index_len;
    };
    if (chunks_all > 0)
        remote.progress("hive: took {d} commits, {d} trees and {d} files: read {d} of the {d} chunks of the pushes stored in chunks, {d} KiB in all (of {d} MiB)", .{ got.commits, got.trees, got.blobs, chunks_read, chunks_all, bytes >> 10, all_bytes >> 20 })
    else
        remote.progress("hive: took {d} commits, {d} trees and {d} files", .{ got.commits, got.trees, got.blobs });
}

/// Whole-mode's side of the sparse files (remote.zig `loadChunks`): bundle
/// chunk `i` of push `id` if an earlier fetch left it here, checked against
/// the manifest's id for it.
pub fn keptChunk(ctx: *Ctx, a: Allocator, id: Id, m: chunks.Manifest, i: usize) !?[]const u8 {
    const cwd = Io.Dir.cwd();
    const dir = try std.fmt.allocPrint(a, "{s}/lean", .{try remote.cacheDir(ctx)});
    const have = cwd.readFileAlloc(ctx.io, try std.fmt.allocPrint(a, "{s}/{x}.have", .{ dir, &id }), a, .limited(1 << 20)) catch return null;
    if (have.len != m.chunks.len or have[i] != '1') return null;
    const f = cwd.openFile(ctx.io, try std.fmt.allocPrint(a, "{s}/{x}.part", .{ dir, &id }), .{}) catch return null;
    defer f.close(ctx.io);
    var at: u64 = 0;
    for (m.chunks[0..i]) |c| at += c.len;
    const buf = try a.alloc(u8, @intCast(m.chunks[i].len));
    if (try f.readPositionalAll(ctx.io, buf, at) != buf.len) return null;
    const state = try chunks.buildState(a, buf);
    if (!std.mem.eql(u8, &freenet.types.blake3(&.{state}), &m.chunks[i].id)) return null;
    return buf;
}

/// Removes what was kept of pushes the hive no longer lists (a compaction
/// covered them): their objects are in the push that replaced them.
fn forgetUnlisted(ctx: *Ctx, dir: []const u8, pushes: []const Id) void {
    var d = Io.Dir.cwd().openDir(ctx.io, dir, .{ .iterate = true }) catch return;
    defer d.close(ctx.io);
    var gone: std.ArrayList([]const u8) = .empty;
    var it = d.iterate();
    while (it.next(ctx.io) catch return) |e| {
        if (e.kind != .file) continue;
        const listed = if (e.name.len > 64) blk: {
            const id = idOf(e.name[0..64]) orelse break :blk false;
            for (pushes) |p| if (std.mem.eql(u8, &p, &id)) break :blk true;
            break :blk false;
        } else false;
        if (!listed) gone.append(ctx.gpa, ctx.gpa.dupe(u8, e.name) catch return) catch return;
    }
    for (gone.items) |name| d.deleteFile(ctx.io, name) catch {};
}

/// A push unbundled whole needs nothing here any more.
pub fn forget(ctx: *Ctx, id: Id) void {
    const cwd = Io.Dir.cwd();
    const dir = std.fmt.allocPrint(ctx.gpa, "{s}/lean", .{remote.cacheDir(ctx) catch return}) catch return;
    for ([_][]const u8{ "part", "have", "idx", "manifest", "bundle" }) |ext| {
        const p = std.fmt.allocPrint(ctx.gpa, "{s}/{x}.{s}", .{ dir, &id, ext }) catch return;
        cwd.deleteFile(ctx.io, p) catch {};
    }
}

// ---- tests -------------------------------------------------------------------------------

const testing = std.testing;
const rep = @import("records").repeat;

/// A pack made by hand, for tests here and in remote.zig: entries with
/// stored (uncompressed) zlib streams, so their bytes are what they hold.
pub const TestPack = struct {
    gpa: Allocator,
    bytes: std.ArrayList(u8) = .empty,
    count: u32 = 0,

    pub fn init(gpa: Allocator) !TestPack {
        var t: TestPack = .{ .gpa = gpa };
        try t.bytes.appendSlice(gpa, "PACK\x00\x00\x00\x02\x00\x00\x00\x00");
        return t;
    }

    fn head(t: *TestPack, kind: u3, size: usize) !void {
        var c: u8 = (@as(u8, kind) << 4) | @as(u8, @intCast(size & 15));
        var rest = size >> 4;
        while (rest > 0) {
            try t.bytes.append(t.gpa, c | 0x80);
            c = @intCast(rest & 0x7f);
            rest >>= 7;
        }
        try t.bytes.append(t.gpa, c);
    }

    fn stored(t: *TestPack, data: []const u8) !void {
        try t.bytes.appendSlice(t.gpa, &.{ 0x78, 0x01 });
        var at: usize = 0;
        while (true) {
            const n = @min(data.len - at, 60000);
            const last = at + n == data.len;
            try t.bytes.append(t.gpa, @intFromBool(last));
            var lens: [4]u8 = undefined;
            std.mem.writeInt(u16, lens[0..2], @intCast(n), .little);
            std.mem.writeInt(u16, lens[2..4], ~@as(u16, @intCast(n)), .little);
            try t.bytes.appendSlice(t.gpa, &lens);
            try t.bytes.appendSlice(t.gpa, data[at..][0..n]);
            at += n;
            if (last) break;
        }
        var sum: [4]u8 = undefined;
        std.mem.writeInt(u32, &sum, std.hash.Adler32.hash(data), .big);
        try t.bytes.appendSlice(t.gpa, &sum);
    }

    /// A whole object; its id and where its entry starts.
    pub fn add(t: *TestPack, kind: packindex.Kind, data: []const u8) !struct { id: Id, off: u64 } {
        const off = t.bytes.items.len;
        try t.head(@backingInt(kind), data.len);
        try t.stored(data);
        t.count += 1;
        return .{ .id = packindex.objectId(.sha1, .{ .kind = kind, .data = data }), .off = off };
    }

    /// `base ‖ tail` as a delta against the entry at `base_off`, or (with `by_id`) against the object `by_id`.
    pub fn addDelta(t: *TestPack, kind: packindex.Kind, base: []const u8, base_off: u64, by_id: ?Id, tail: []const u8) !struct { id: Id, off: u64 } {
        std.debug.assert(base.len > 0 and base.len < 256 and tail.len > 0 and tail.len < 128 and base.len + tail.len < 128 * 128);
        const off = t.bytes.items.len;
        var delta: std.ArrayList(u8) = .empty;
        defer delta.deinit(t.gpa);
        for ([_]usize{ base.len, base.len + tail.len }) |n| {
            if (n < 128) try delta.append(t.gpa, @intCast(n)) else try delta.appendSlice(t.gpa, &.{ @intCast(0x80 | (n & 0x7f)), @intCast(n >> 7) });
        }
        try delta.appendSlice(t.gpa, &.{ 0x90, @intCast(base.len) }); // copy the base
        try delta.append(t.gpa, @intCast(tail.len));
        try delta.appendSlice(t.gpa, tail);
        if (by_id) |id| {
            try t.head(7, delta.items.len);
            try t.bytes.appendSlice(t.gpa, id[0..20]);
        } else {
            try t.head(6, delta.items.len);
            var bb: [10]u8 = undefined;
            try t.bytes.appendSlice(t.gpa, encodeBack(&bb, off - base_off));
        }
        try t.stored(delta.items);
        t.count += 1;
        const whole = try std.mem.concat(t.gpa, u8, &.{ base, tail });
        defer t.gpa.free(whole);
        return .{ .id = packindex.objectId(.sha1, .{ .kind = kind, .data = whole }), .off = off };
    }

    /// The pack, its count and checksum set.
    pub fn finish(t: *TestPack) ![]const u8 {
        std.mem.writeInt(u32, t.bytes.items[8..12], t.count, .big);
        var sum: [20]u8 = undefined;
        std.crypto.hash.Sha1.hash(t.bytes.items, &sum, .{});
        try t.bytes.appendSlice(t.gpa, &sum);
        return t.bytes.items;
    }
};

/// A tree's content from (mode, name, id) entries, already in git's order.
pub fn testTree(gpa: Allocator, entries: []const struct { []const u8, []const u8, Id }) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (entries) |e| {
        try out.print(gpa, "{s} {s}\x00", .{ e[0], e[1] });
        try out.appendSlice(gpa, e[2][0..20]);
    }
    return out.items;
}

pub fn testCommit(gpa: Allocator, tree: Id, parents: []const Id, msg: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.print(gpa, "tree {x}\n", .{tree[0..20]});
    for (parents) |p| try out.print(gpa, "parent {x}\n", .{p[0..20]});
    try out.print(gpa, "author A <a@example.invalid> 1 +0000\ncommitter A <a@example.invalid> 1 +0000\n\n{s}\n", .{msg});
    return out.items;
}

/// Three commits, each changing `f` (a delta chain) and a folder's file, with a tag on the first.
pub const TestRepo = struct {
    pack: []const u8,
    commits: [3]Id,
    trees: [3]Id,
    subtrees: [3]Id,
    files: [3]Id,
    notes: [3]Id,
    tag: Id,
    count: u32,

    pub fn make(gpa: Allocator) !TestRepo {
        var t: TestPack = try .init(gpa);
        var r: TestRepo = undefined;
        // the newest file whole, the older ones as deltas of it (as git lays files out), all before the trees
        const f3 = "the file, as it is in the third commit: " ++ rep("0123456789abcdef", 12);
        const b3 = try t.add(.blob, f3);
        const b2 = try t.addDelta(.blob, f3, b3.off, null, " (the second)");
        const f2 = f3 ++ " (the second)";
        const b1 = try t.addDelta(.blob, f2, b2.off, null, " (the first)");
        r.files = .{ b1.id, b2.id, b3.id };
        var parent: ?Id = null;
        for (0..3) |i| {
            const note = try t.add(.blob, try std.fmt.allocPrint(gpa, "note {d}\n" ++ rep("a line of the note\n", 20), .{i}));
            r.notes[i] = note.id;
            const sub = try t.add(.tree, try testTree(gpa, &.{.{ "100644", "note.txt", note.id }}));
            r.subtrees[i] = sub.id;
            const tree = try t.add(.tree, try testTree(gpa, &.{ .{ "100644", "f", r.files[i] }, .{ "40000", "notes", sub.id } }));
            r.trees[i] = tree.id;
            const c = try t.add(.commit, try testCommit(gpa, tree.id, if (parent) |p| &.{p} else &.{}, "a commit"));
            r.commits[i] = c.id;
            parent = c.id;
        }
        const tag = try t.add(.tag, try std.fmt.allocPrint(gpa, "object {x}\ntype commit\ntag v1\ntagger A <a@example.invalid> 1 +0000\n\nthe first\n", .{r.commits[0][0..20]}));
        r.tag = tag.id;
        r.pack = try t.finish();
        r.count = t.count;
        return r;
    }
};

/// The ids in a pack `gather` wrote, sorted, from its index (which checks every object and delta).
pub fn testIds(gpa: Allocator, pack: []const u8) ![]const Id {
    var known: packindex.Objects = .empty;
    const idx = try packindex.indexPack(gpa, .sha1, pack, &known);
    const n = std.mem.readInt(u32, idx[8 + 255 * 4 ..][0..4], .big);
    const out = try gpa.alloc(Id, n);
    for (out, 0..) |*id, i| {
        id.* = @splat(0);
        @memcpy(id[0..20], idx[Idx.head + i * 20 ..][0..20]);
    }
    return out;
}

pub fn testSorted(gpa: Allocator, ids: []const Id) ![]const Id {
    const out = try gpa.dupe(Id, ids);
    std.mem.sort(Id, out, {}, struct {
        fn lt(_: void, a: Id, b: Id) bool {
            return std.mem.order(u8, &a, &b) == .lt;
        }
    }.lt);
    return out;
}

test "an entry's head, and a delta's distance back" {
    var t: TestPack = try .init(testing.allocator);
    defer t.bytes.deinit(testing.allocator);
    const data = rep("x", 300);
    const a = try t.add(.blob, data);
    const d = try t.addDelta(.blob, rep("y", 200), a.off, null, "z");
    const r = try t.addDelta(.blob, rep("y", 200), 0, a.id, "z");
    const e = try Entry.parse(t.bytes.items[a.off..][0..@min(48, t.bytes.items.len - a.off)], a.off, 20);
    try testing.expectEqual(@as(u3, 3), e.kind);
    try testing.expectEqual(@as(u64, 300), e.size);
    try testing.expectEqual(Entry.Base.none, e.base);
    try testing.expectEqual(@as(u8, 2), e.head_len);
    const ed = try Entry.parse(t.bytes.items[d.off..][0..24], d.off, 20);
    try testing.expectEqual(@as(u3, 6), ed.kind);
    try testing.expectEqual(a.off, ed.base.ofs);
    try testing.expectEqual(ed.size_len + 2, ed.head_len); // the distance (over 127) is two bytes
    const er = try Entry.parse(t.bytes.items[r.off..][0..24], r.off, 20);
    try testing.expectEqual(a.id, er.base.ref);
    try testing.expectEqual(er.size_len + 20, er.head_len);
    // cut short, an unknown kind, a distance past the pack's start
    try testing.expectError(error.InvalidPack, Entry.parse(t.bytes.items[r.off..][0..10], r.off, 20));
    try testing.expectError(error.InvalidPack, Entry.parse(&.{0x50}, 12, 20));
    try testing.expectError(error.InvalidPack, Entry.parse(t.bytes.items[d.off..][0..24], 5, 20));
    // every distance comes back as it went in
    var bb: [10]u8 = undefined;
    for ([_]u64{ 1, 127, 128, 16511, 16512, 2113663, 2113664, 1 << 33, (1 << 40) + 12345 }) |back| {
        const enc = encodeBack(&bb, back);
        var buf: [16]u8 = undefined;
        buf[0] = 0x60 | 1;
        @memcpy(buf[1..][0..enc.len], enc);
        const got = try Entry.parse(buf[0 .. 1 + enc.len], back + 7, 20);
        try testing.expectEqual(@as(u64, 7), got.base.ofs);
    }
}

test "an index searched in memory and on disk, with offsets past 2 GiB" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    // 600 ids, every third with an offset in the 64-bit table
    const n = 600;
    const ids = try a.alloc([20]u8, n);
    for (ids, 0..) |*id, i| std.crypto.hash.Sha1.hash(std.mem.asBytes(&@as(u32, @intCast(i))), id, .{});
    std.mem.sort([20]u8, ids, {}, struct {
        fn lt(_: void, x: [20]u8, y: [20]u8) bool {
            return std.mem.order(u8, &x, &y) == .lt;
        }
    }.lt);
    var idx: std.ArrayList(u8) = .empty;
    try idx.appendSlice(a, packindex.magic ++ "\x00\x00\x00\x02");
    var k: usize = 0;
    for (0..256) |b| {
        while (k < n and ids[k][0] == b) k += 1;
        try idx.appendSlice(a, &std.mem.toBytes(std.mem.nativeToBig(u32, @intCast(k))));
    }
    for (ids) |id| try idx.appendSlice(a, &id);
    try idx.appendNTimes(a, 0, n * 4); // CRCs
    var big: std.ArrayList(u64) = .empty;
    for (0..n) |i| {
        if (i % 3 == 0) {
            try idx.appendSlice(a, &std.mem.toBytes(std.mem.nativeToBig(u32, 0x8000_0000 | @as(u32, @intCast(big.items.len)))));
            try big.append(a, (3 << 30) + @as(u64, i) * 1000);
        } else try idx.appendSlice(a, &std.mem.toBytes(std.mem.nativeToBig(u32, @intCast(12 + i * 100))));
    }
    for (big.items) |o| try idx.appendSlice(a, &std.mem.toBytes(std.mem.nativeToBig(u64, o)));
    try idx.appendNTimes(a, 0, 40);
    try tmp.dir.writeFile(io, .{ .sub_path = "x.idx", .data = idx.items });
    for ([_]bool{ true, false }) |in_memory| {
        var x = try Idx.open(a, io, tmp.dir, "x.idx", 20, in_memory);
        defer if (x.file) |f| f.close(io);
        try testing.expectEqual(in_memory, x.mem != null);
        try testing.expectEqual(@as(u64, n), x.n);
        for (ids, 0..) |id, i| {
            const want: u64 = if (i % 3 == 0) (3 << 30) + @as(u64, i) * 1000 else 12 + i * 100;
            try testing.expectEqual(@as(?u64, want), try x.find(io, &id));
        }
        var none: [20]u8 = ids[17];
        none[19] ^= 1;
        try testing.expectEqual(@as(?u64, null), try x.find(io, &none));
        try testing.expectEqual(@as(?u64, null), try x.find(io, &@as([20]u8, @splat(0))));
        try testing.expectEqual(@as(?u64, null), try x.find(io, &@as([20]u8, @splat(0xff))));
    }
    // not an index; one cut short
    try tmp.dir.writeFile(io, .{ .sub_path = "bad.idx", .data = idx.items[0 .. idx.items.len - 2000] });
    try testing.expectError(error.InvalidIndex, Idx.open(a, io, tmp.dir, "bad.idx", 20, true));
    idx.items[0] = 'x';
    try tmp.dir.writeFile(io, .{ .sub_path = "bad.idx", .data = idx.items });
    try testing.expectError(error.InvalidIndex, Idx.open(a, io, tmp.dir, "bad.idx", 20, false));
}

test "the shallow commits after a fetch" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const id = struct {
        fn f(n: u8) Id {
            return @splat(n);
        }
    }.f;
    var expanded: std.AutoHashMapUnmanaged(Id, void) = .empty;
    var edge: std.AutoHashMapUnmanaged(Id, []const Id) = .empty;
    var reached: std.AutoHashMapUnmanaged(Id, u32) = .empty;
    // a clone of depth 1 at commit 9 is deepened by 2: 9 and 8 were followed, 7 is where it stopped, 6 wasn't come to
    try expanded.put(a, id(9), {});
    try expanded.put(a, id(8), {});
    try edge.put(a, id(7), &.{id(6)});
    for ([_]u8{ 9, 8, 7 }) |n| try reached.put(a, id(n), 0);
    try testing.expectEqualSlices(Id, &.{id(7)}, try shallowAfter(a, &.{id(9)}, &expanded, &edge, &reached));
    // an old shallow commit on another branch that this fetch didn't come to stays
    try testing.expectEqualSlices(Id, &.{ id(3), id(7) }, try shallowAfter(a, &.{ id(9), id(3) }, &expanded, &edge, &reached));
    // the commit it stopped at has its parent after all (another branch brought it): not shallow
    try reached.put(a, id(6), 1);
    try testing.expectEqualSlices(Id, &.{}, try shallowAfter(a, &.{id(9)}, &expanded, &edge, &reached));
    // a merge is shallow when one parent is left out
    try edge.put(a, id(20), &.{ id(6), id(21) });
    try testing.expectEqualSlices(Id, &.{id(20)}, try shallowAfter(a, &.{}, &expanded, &edge, &reached));
}

test "a commit's tree and parents" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const t: Id = idOf(rep("aa", 20)).?;
    const p1: Id = idOf(rep("bb", 20)).?;
    const p2: Id = idOf(rep("cc", 20)).?;
    const c = try Commit.parse(a, try testCommit(a, t, &.{ p1, p2 }, "parent " ++ rep("dd", 20)));
    try testing.expectEqual(t, c.tree);
    try testing.expectEqualSlices(Id, &.{ p1, p2 }, c.parents); // (not the line in the message)
    try testing.expectError(error.InvalidObject, Commit.parse(a, "author x\n\nno tree\n"));
    try testing.expect(idOf("abc") == null and idOf(rep("zz", 20)) == null);
    try testing.expectEqual(@as(u8, 0xab), idOf(rep("ab", 32)).?[31]);
}

test "what a fetch takes from a push: a depth, deepening, no files, a tag, one file" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var env: std.process.Environ.Map = .init(a);
    const git_dir = try std.fmt.allocPrint(a, ".zig-cache/tmp/{s}/repo.git", .{&tmp.sub_path});
    try env.put("GIT_DIR", git_dir);
    var ctx: Ctx = .{ .gpa = a, .io = io, .env = &env, .remote = "origin", .params = "", .owner = @splat(0), .source = .{ .dir = tmp.dir }, .hashes = "" };

    // a plain push, as an earlier fetch left it in the cache: its bundle and its index
    const r = try TestRepo.make(a);
    const push: Id = @splat(7);
    var known: packindex.Objects = .empty;
    const idx = try packindex.indexPack(a, .sha1, r.pack, &known);
    const header = try std.fmt.allocPrint(a, "# v2 git bundle\n{x} refs/heads/main\n\n", .{r.commits[2][0..20]});
    const lean = try std.fmt.allocPrint(a, "{s}/hive/origin/lean", .{git_dir});
    try Io.Dir.cwd().createDirPath(io, lean);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/{x}.bundle", .{ lean, &push }), .data = try std.mem.concat(a, u8, &.{ header, r.pack }) });
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.allocPrint(a, "{s}/{x}.idx", .{ lean, &push }), .data = idx });
    const out = try std.fmt.allocPrint(a, "{s}/fetch.pack", .{git_dir});

    const Case = struct {
        opts: Options,
        want: Id,
        have: []const Id = &.{},
        old: []const Id = &.{},
        ids: []const Id,
        shallow: []const Id = &.{},
    };
    const tip = [_]Id{ r.commits[2], r.trees[2], r.subtrees[2], r.notes[2], r.files[2] };
    const cases = [_]Case{
        // --depth 1: the tip's commit, trees and files; the commit is shallow
        .{ .opts = .{ .depth = 1 }, .want = r.commits[2], .ids = &tip, .shallow = &.{r.commits[2]} },
        // --depth 2: one more commit; its file is a delta of the tip's
        .{ .opts = .{ .depth = 2 }, .want = r.commits[2], .ids = &(tip ++ [_]Id{ r.commits[1], r.trees[1], r.subtrees[1], r.notes[1], r.files[1] }), .shallow = &.{r.commits[1]} },
        // a depth past the root: everything, and nothing is shallow
        .{ .opts = .{ .depth = 9 }, .want = r.commits[2], .ids = &(r.commits ++ r.trees ++ r.subtrees ++ r.notes ++ r.files) },
        // from a clone of depth 1, --deepen 1: the second commit, with the tip's file again as its file's base
        .{ .opts = .{ .depth = 1, .deepen_relative = true }, .want = r.commits[2], .have = &tip, .old = &.{r.commits[2]}, .ids = &.{ r.commits[1], r.trees[1], r.subtrees[1], r.notes[1], r.files[1], r.files[2] }, .shallow = &.{r.commits[1]} },
        // the same asked as --depth 2
        .{ .opts = .{ .depth = 2 }, .want = r.commits[2], .have = &tip, .old = &.{r.commits[2]}, .ids = &.{ r.commits[1], r.trees[1], r.subtrees[1], r.notes[1], r.files[1], r.files[2] }, .shallow = &.{r.commits[1]} },
        // a plain fetch in that shallow clone: it has the tip, nothing is read, the boundary stays
        .{ .opts = .{}, .want = r.commits[2], .have = &tip, .old = &.{r.commits[2]}, .ids = &.{}, .shallow = &.{r.commits[2]} },
        // --depth 1 in a clone that has more: the boundary moves up, nothing is read
        .{ .opts = .{ .depth = 1 }, .want = r.commits[2], .have = &(r.commits ++ r.trees ++ r.subtrees ++ r.notes ++ r.files), .ids = &.{}, .shallow = &.{r.commits[2]} },
        // --filter=blob:none: every commit and tree, no file
        .{ .opts = .{ .blobless = true }, .want = r.commits[2], .ids = &(r.commits ++ r.trees ++ r.subtrees) },
        // then one file asked for by id: it, and what its deltas rest on
        .{ .opts = .{ .blobless = true }, .want = r.files[0], .have = &(r.commits ++ r.trees ++ r.subtrees), .ids = &r.files },
        // --unshallow under a filter: the commits and trees behind the boundary
        .{ .opts = .{ .depth = unshallow_depth, .blobless = true }, .want = r.commits[2], .have = &.{ r.commits[2], r.trees[2], r.subtrees[2] }, .old = &.{r.commits[2]}, .ids = &.{ r.commits[1], r.trees[1], r.subtrees[1], r.commits[0], r.trees[0], r.subtrees[0] } },
        // a tag: itself, then what it names
        .{ .opts = .{}, .want = r.tag, .ids = &.{ r.tag, r.commits[0], r.trees[0], r.subtrees[0], r.notes[0], r.files[0], r.files[1], r.files[2] } },
    };
    for (cases, 0..) |c, n| {
        errdefer std.debug.print("case {d}\n", .{n});
        var store: Store = try .init(&ctx, &.{push}, 20);
        defer store.deinit();
        var set: std.AutoHashMapUnmanaged(Id, void) = .empty;
        for (c.have) |id| try set.put(a, id, {});
        var have: Have = .{ .ctx = &ctx, .hl = 20, .empty = false, .known = &set };
        Io.Dir.cwd().deleteFile(io, out) catch {};
        const got = try gather(&store, &have, c.opts, &.{c.want}, c.old, out);
        try testing.expectEqual(c.ids.len, got.objects);
        if (c.ids.len > 0) {
            const pack = try Io.Dir.cwd().readFileAlloc(io, out, a, .limited(1 << 20));
            try testing.expectEqualSlices(Id, try testSorted(a, c.ids), try testIds(a, pack));
            try testing.expectEqual(@as(u64, pack.len), got.pack_len);
        } else try testing.expectError(error.FileNotFound, Io.Dir.cwd().access(io, out, .{}));
        try testing.expectEqualSlices(Id, try testSorted(a, c.shallow), got.shallow);
    }
}

test "git's version, for what it can be told" {
    try testing.expect(versionAtLeast("git version 2.54.0 (Apple Git-157)\n", 2, 45));
    try testing.expect(versionAtLeast("git version 2.45.0\n", 2, 45));
    try testing.expect(!versionAtLeast("git version 2.43.0\n", 2, 45));
    try testing.expect(!versionAtLeast("git version 2.39.5.windows.1\n", 2, 45));
    try testing.expect(versionAtLeast("git version 3.0.0-rc1\n", 2, 45));
    try testing.expect(!versionAtLeast("no number here", 2, 45));
}
