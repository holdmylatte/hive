//! `git hive reseed` (HV-89): puts a repository's contracts back on the
//! network from your node, as they are.
//!
//!     git hive reseed [--dry-run] [<remote> | hive://<owner>/<name>]
//!
//! With nothing named it reseeds origin, or (HV-137) the clone's only
//! hive:// remote when origin isn't one (a clone from GitHub with the hive
//! as a second remote), as `git hive compact` picks it.
//!
//! A put refreshes a contract on every node on its way, and nothing else puts
//! a lost push back (HV-87, HV-107): only a node that still has it can. So
//! this reads each of the repository's contracts from your node and puts it
//! again: the hive, each push and snapshot it lists (pushes a compaction
//! covered aren't listed, so they're skipped; a chunked push, HV-112, is
//! its manifest comb and then every chunk it names, the pack index's and
//! (HV-115) the parity chunks too, a line each; a chunk your node doesn't
//! have is rebuilt from the rest of its group and put, when at most 2 of
//! the group are missing), the buzz, the parts of the
//! list of issues, every thread's parts, the pushes open pull requests
//! pushed with refs/for name (HV-91: nothing lists those until a keeper
//! merges them), and the honey. Profiles aren't
//! included. Anyone whose node has the data can run it: a put of what a
//! contract already holds needs no key.
//!
//! Without subscribe (HV-107): a subscription is a share of the node's
//! renewal budget, which every app on the node shares, and it ends with this
//! program anyway. One put at a time, a second apart (`pause_s`), so a big
//! repository doesn't crowd the node's other work or its neighbours.
//!
//! Reading: a plain get, which fetches from the network what your node
//! doesn't hold (still worth putting again: the put refreshes it on its way).
//! The hive and pushes wait `hive.timeout` as a clone does; the buzz, the
//! list's parts, threads and honey wait 8 s, as `git hive mcp` and the page
//! read what may not exist. No HV-85 retries: a node that doesn't have a
//! push can't put it back. Contracts only an earlier release's code holds
//! (HV-31) are found but not put: this build doesn't have that code, and the
//! page moves them (Move it).
//!
//! Each contract gets a line on stdout: re-put (or "would put" with
//! --dry-run), rebuilt (HV-115: a chunk made again from its group's parity;
//! "would rebuild"), missing ("your node doesn't have it either"), none (an
//! optional one that may never have existed), older, or failed (why). Then a
//! total. Progress goes to stderr. It exits 1 if a put failed.

const std = @import("std");
const freenet = @import("freenet");
const records = @import("records");
const hive = @import("hive");
const views = @import("views");
const index_c = @import("index");
const thread_c = @import("thread");
const L = @import("buzzlines");
const chunks = @import("chunks");
const parity = @import("parity");
const remote = @import("remote.zig");
const compact = @import("compact.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Client = freenet.client.Client;

const hashes_txt = @embedFile("hashes.txt");

/// Seconds between two puts: a put of a 20 MiB push goes to several nodes,
/// and the node's own work (other apps' requests, its subscription renewals)
/// gets a turn in between. Small next to a big push's upload.
pub const pause_s = 1;

/// How long a read waits: `required` (the hive, its pushes) `hive.timeout`,
/// `optional` (what may not exist) 8 s.
pub const Wait = enum { required, optional };
const optional_s = 8;

pub const Read = union(enum) { state: []u8, missing, failed: []const u8 };

/// Where states come from and go: the node, or a test's map.
pub const Store = struct {
    ptr: *anyopaque,
    getFn: *const fn (ptr: *anyopaque, a: Allocator, id: [32]u8, wait: Wait) Allocator.Error!Read,
    /// null when put, else why not
    putFn: *const fn (ptr: *anyopaque, a: Allocator, wasm: []const u8, params: []const u8, state: []const u8) Allocator.Error!?[]const u8,
    pauseFn: *const fn (ptr: *anyopaque) void,

    fn get(s: Store, a: Allocator, id: [32]u8, wait: Wait) Allocator.Error!Read {
        return s.getFn(s.ptr, a, id, wait);
    }
    fn put(s: Store, a: Allocator, wasm: []const u8, params: []const u8, state: []const u8) Allocator.Error!?[]const u8 {
        return s.putFn(s.ptr, a, wasm, params, state);
    }
    fn pause(s: Store) void {
        s.pauseFn(s.ptr);
    }
};

pub const Options = struct {
    dry_run: bool = false,
    /// release/hashes.txt: earlier releases' hive and comb code (tests give their own)
    hashes: []const u8 = hashes_txt,
    /// progress lines on stderr
    progress: bool = false,
};

pub const Tally = struct {
    /// re-put (or would be, with --dry-run), and their bytes
    put: usize = 0,
    bytes: u64 = 0,
    /// HV-115: of those, chunks your node didn't have, rebuilt from parity
    rebuilt: usize = 0,
    missing: usize = 0,
    none: usize = 0,
    older: usize = 0,
    failed: usize = 0,
};

/// One contract to put again.
const What = struct {
    label: []const u8,
    wasm: []const u8,
    params: []const u8,
    wait: Wait,
    /// hashes.txt's module name, to look at earlier releases' addresses (hive, comb)
    module: ?[]const u8 = null,
    /// may never have existed (a buzz, honey, a later part): "none", not "missing"
    maybe_none: bool = false,
    /// HV-115: a chunk of a push with parity: when it's missing, no line and
    /// no count yet (`Run.was_missing` says so): its group may rebuild it
    quiet_missing: bool = false,
};

const Run = struct {
    gpa: Allocator,
    store: Store,
    opts: Options,
    out: *Io.Writer,
    tally: Tally = .{},
    /// whether the last `one` with `quiet_missing` found nothing
    was_missing: bool = false,

    /// Reads `w` and puts it again; its state (allocated from `a`), or null.
    fn one(r: *Run, a: Allocator, w: What) !?[]u8 {
        r.was_missing = false;
        if (r.opts.progress) std.debug.print("hive: {s}…\n", .{w.label});
        var read = try r.store.get(a, freenet.types.contractInstanceId(w.wasm, w.params), w.wait);
        var older = false;
        if (read == .missing) if (w.module) |m| {
            for (try remote.olderCodes(a, r.opts.hashes, m, freenet.types.codeHash(w.wasm))) |code| {
                const got = try r.store.get(a, freenet.types.blake3(&.{ &code, w.params }), .optional);
                if (got == .state) {
                    read = got;
                    older = true;
                    break;
                }
            }
        };
        var size: [16]u8 = undefined;
        switch (read) {
            .missing => {
                if (w.quiet_missing) {
                    r.was_missing = true;
                } else if (w.maybe_none) {
                    r.tally.none += 1;
                    try r.line("none", w.label, "not on your node or the network: there may be none");
                } else {
                    r.tally.missing += 1;
                    try r.line("missing", w.label, "your node doesn't have it either");
                }
                return null;
            },
            .failed => |why| {
                r.tally.failed += 1;
                try r.line("failed", w.label, why);
                return null;
            },
            .state => |st| {
                if (older) {
                    r.tally.older += 1;
                    try r.line("older", w.label, "in an earlier release's contract, which this build can't put: open the repository in Hive's page to move it (Move it)");
                    return st;
                }
                if (!r.opts.dry_run) {
                    if (r.tally.put > 0) r.store.pause();
                    if (try r.store.put(a, w.wasm, w.params, st)) |why| {
                        r.tally.failed += 1;
                        try r.line("failed", w.label, why);
                        return st;
                    }
                }
                r.tally.put += 1;
                r.tally.bytes += st.len;
                try r.line(if (r.opts.dry_run) "would put" else "re-put", w.label, fmtSize(&size, st.len));
                return st;
            },
        }
    }

    /// A push (or snapshot) comb `id`, and when it's a chunked push's manifest
    /// (HV-112) each chunk it names: the bundle's, then the pack index's.
    /// `scratch` holds one contract's state at a time.
    fn push(r: *Run, scratch: *std.heap.ArenaAllocator, what: []const u8, id: [32]u8) !void {
        _ = scratch.reset(.free_all);
        const a = scratch.allocator();
        const label = try std.fmt.allocPrint(a, "{s} {x}", .{ what, id[0..3] });
        const state = try r.one(a, .{ .label = label, .wasm = remote.embedded.comb.get(), .params = &id, .wait = .required, .module = "comb" }) orelse return;
        const bundle = remote.bundleOf(a, state) catch return;
        const text = (chunks.manifestOf(a, bundle) catch null) orelse return;
        // the manifest outlives the scratch memory its chunks are read into
        const m = chunks.parse(r.gpa, try r.gpa.dupe(u8, text)) catch {
            try r.line("note", label, if (chunks.newer(text))
                "it's stored in a way this git helper doesn't read yet (a newer Hive made it: git hive update): its chunks aren't put"
            else
                "it names chunks, but its list of them doesn't read: its chunks aren't put");
            return;
        };
        const total = m.chunks.len + m.ichunks.len;
        if (m.parity.len > 0) return r.groups(scratch, what, id, m);
        var n: usize = 0;
        for ([_][]const chunks.Piece{ m.chunks, m.ichunks }) |pieces| for (pieces) |piece| {
            n += 1;
            _ = scratch.reset(.free_all);
            const b = scratch.allocator();
            const chunk_label = try std.fmt.allocPrint(b, "{s} {x}, chunk {d} of {d}", .{ what, id[0..3], n, total });
            _ = try r.one(b, .{ .label = chunk_label, .wasm = remote.embedded.chunk.get(), .params = &piece.id, .wait = .required, .module = "chunk" });
        };
    }

    /// HV-115: the chunks of a chunked push that lists parity, a group at a
    /// time: its data chunks, then its two parity chunks, each put again as
    /// any chunk; then those the node didn't have are rebuilt from the rest
    /// of the group (read once more, one in memory at a time), checked
    /// against their ids and put: 2 of a group at most.
    fn groups(r: *Run, scratch: *std.heap.ArenaAllocator, what: []const u8, id: [32]u8, m: chunks.Manifest) !void {
        const total = m.dataCount();
        var keep: std.heap.ArenaAllocator = .init(std.heap.page_allocator); // a group's labels, and what's rebuilt
        defer keep.deinit();
        for (0..chunks.groupCount(total)) |g| {
            _ = keep.reset(.free_all);
            const k = keep.allocator();
            const gr = chunks.group(total, g);
            var missing: std.ArrayList(usize) = .empty; // places in the group
            const labels = try k.alloc([]const u8, gr.len + chunks.group_parity);
            for (labels, 0..) |*label, place| {
                label.* = if (place < gr.len)
                    try std.fmt.allocPrint(k, "{s} {x}, chunk {d} of {d}", .{ what, id[0..3], gr.first + place + 1, total })
                else
                    try std.fmt.allocPrint(k, "{s} {x}, parity chunk {d} of {d}", .{ what, id[0..3], g * chunks.group_parity + (place - gr.len) + 1, m.parity.len });
                _ = scratch.reset(.free_all);
                const piece = parity.pieceAt(m, g, place);
                _ = try r.one(scratch.allocator(), .{ .label = label.*, .wasm = remote.embedded.chunk.get(), .params = &piece.id, .wait = .required, .module = "chunk", .quiet_missing = true });
                if (r.was_missing) try missing.append(k, place);
            }
            if (missing.items.len == 0) continue;
            var why: []const u8 = "your node doesn't have it either, and its group's parity can't rebuild it: more than 2 of the group are missing";
            if (missing.items.len <= chunks.group_parity) {
                if (r.opts.progress) std.debug.print("hive: rebuilding {s} from its group's parity…\n", .{labels[missing.items[0]]});
                var reader: GroupReader = .{ .store = r.store };
                switch (try parity.repairGroup(k, scratch, m, g, .{ .ptr = &reader, .readFn = GroupReader.read })) {
                    .rebuilt => |all| {
                        var size: [16]u8 = undefined;
                        for (all) |c| {
                            _ = scratch.reset(.free_all);
                            const a = scratch.allocator();
                            const state = try chunks.buildState(a, c.bytes);
                            if (!r.opts.dry_run) {
                                if (r.tally.put > 0) r.store.pause();
                                if (try r.store.put(a, remote.embedded.chunk.get(), &c.piece.id, state)) |failed| {
                                    r.tally.failed += 1;
                                    try r.line("failed", labels[c.place], try std.fmt.allocPrint(a, "rebuilt from its group's parity, but {s}", .{failed}));
                                    continue;
                                }
                            }
                            r.tally.put += 1;
                            r.tally.rebuilt += 1;
                            r.tally.bytes += state.len;
                            try r.line(if (r.opts.dry_run) "would rebuild" else "rebuilt", labels[c.place], try std.fmt.allocPrint(a, "your node didn't have it: made again from its group's parity, {s}", .{fmtSize(&size, state.len)}));
                        }
                        // (one that was missing a moment ago and is there now: the next run puts it)
                        continue;
                    },
                    .lost => {},
                    .mismatch => why = "your node doesn't have it either, and its group's parity chunks don't rebuild it: they aren't this push's",
                }
            }
            for (missing.items) |place| {
                r.tally.missing += 1;
                try r.line("missing", labels[place], why);
            }
        }
    }

    fn line(r: *Run, status: []const u8, label: []const u8, detail: []const u8) !void {
        try r.out.print("{s: <9}  {s} ({s})\n", .{ status, label, detail });
        try r.out.flush();
    }
};

/// HV-115: how `parity.repairGroup` reads a chunk here: from the store, checked
/// against its id and length. One that isn't there, can't be read or is wrong
/// counts as missing.
const GroupReader = struct {
    store: Store,

    fn read(ptr: *anyopaque, a: Allocator, piece: chunks.Piece) anyerror!?[]const u8 {
        const g: *GroupReader = @ptrCast(@alignCast(ptr));
        const state = switch (try g.store.get(a, freenet.types.contractInstanceId(remote.embedded.chunk.get(), &piece.id), .required)) {
            .state => |st| st,
            .missing, .failed => return null,
        };
        if (!std.mem.eql(u8, &freenet.types.blake3(&.{state}), &piece.id)) return null;
        const bytes = chunks.checkState(a, state) catch return null;
        return if (bytes.len == piece.len) bytes else null;
    }
};

/// "512 B", "2.1 KiB", "19.8 MiB".
fn fmtSize(buf: *[16]u8, n: u64) []const u8 {
    if (n < 1024) return std.fmt.bufPrint(buf, "{d} B", .{n}) catch unreachable;
    const kib = @as(f64, @floatFromInt(n)) / 1024;
    if (kib < 1024) return std.fmt.bufPrint(buf, "{d:.1} KiB", .{kib}) catch unreachable;
    return std.fmt.bufPrint(buf, "{d:.1} MiB", .{kib / 1024}) catch unreachable;
}

/// Puts the repository with hive `params` again, from `store`: see the top.
/// error.NoHive when neither your node nor the network has the hive.
pub fn run(gpa: Allocator, store: Store, opts: Options, params: []const u8, out: *Io.Writer) !Tally {
    var r: Run = .{ .gpa = gpa, .store = store, .opts = opts, .out = out };
    // each contract's state only while it's handled (a push or a chunk may be 20 MiB)
    var scratch: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer scratch.deinit();

    const hive_state = try r.one(gpa, .{ .label = "hive", .wasm = remote.embedded.hive.get(), .params = params, .wait = .required, .module = "hive" }) orelse
        return if (r.tally.failed > 0) error.HiveUnread else error.NoHive;
    const recs = hive.parseState(gpa, hive_state) catch return error.BadHive;

    // its pushes, then its snapshots, each once
    var seen: std.AutoHashMapUnmanaged([32]u8, void) = .empty;
    for ([_]std.meta.Tag(records.Body){ .comb, .snap }) |kind| for (recs) |rec| {
        if (rec.body != kind) continue;
        const id = if (kind == .snap) rec.body.snap.id else rec.body.comb.id;
        if ((try seen.getOrPut(gpa, id)).found_existing) continue;
        try r.push(&scratch, if (kind == .snap) "snapshot" else "push", id);
    };

    // the buzz (HV-08): the hive's params with its about's difficulty and series
    var about: views.About = .{};
    for (recs) |rec| if (rec.body == .meta) {
        about = views.decodeAbout(gpa, rec.body.meta.about) catch about;
    };
    const bp = try std.mem.concat(gpa, u8, &.{ params, &.{ if (about.buzz) |b| b.difficulty else 0, if (about.buzz) |b| b.series else 0 } });
    _ = scratch.reset(.free_all);
    _ = try r.one(scratch.allocator(), .{ .label = "buzz (issues before HV-73, moderators)", .wasm = remote.embedded.buzz.get(), .params = bp, .wait = .optional, .maybe_none = true });

    // the list of issues' parts (HV-73), part 0, 1, … while the one read is full; the threads they list
    var threads: std.ArrayList(views.Id) = .empty;
    var part: u32 = 0;
    while (part <= 0xffff) : (part += 1) {
        _ = scratch.reset(.free_all);
        const a = scratch.allocator();
        const ip = index_c.indexParams(a, bp, @intCast(part)) catch break;
        const label = try std.fmt.allocPrint(a, "list of issues, part {d}", .{part + 1});
        const st = try r.one(a, .{ .label = label, .wasm = remote.embedded.index.get(), .params = ip, .wait = .optional, .maybe_none = true }) orelse break;
        const v = views.readIndexPart(a, st, @intCast(part)) catch break;
        for (v.opens) |o| if (for (threads.items) |t| {
            if (std.mem.eql(u8, &t, &o.thread)) break false;
        } else true) try threads.append(gpa, o.thread);
        if (!v.full) break;
    }
    // HV-91: the pushes open pull requests pushed with refs/for name: nothing lists them until a
    // keeper merges, so nothing else keeps them findable
    var keepers: std.ArrayList(records.Key) = .empty;
    for (recs) |rec| if (rec.body == .meta) try keepers.appendSlice(gpa, rec.body.meta.keepers);
    const owner = params[0..32].*;
    var pr_combs: std.ArrayList([32]u8) = .empty;
    var thread_mem: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
    defer thread_mem.deinit();
    for (threads.items, 1..) |id, n| {
        _ = thread_mem.reset(.free_all);
        var posts: std.ArrayList(views.Post) = .empty;
        var tp: u32 = 0;
        while (tp <= 0xff) : (tp += 1) {
            const a = thread_mem.allocator();
            const params_ = thread_c.threadParams(a, bp, id, @intCast(tp)) catch break;
            const label = if (tp == 0)
                try std.fmt.allocPrint(a, "thread {x} ({d} of {d})", .{ id[0..3], n, threads.items.len })
            else
                try std.fmt.allocPrint(a, "thread {x}, part {d}", .{ id[0..3], tp + 1 });
            // part 0 is put with its open: a thread the list names without one was lost
            const st = try r.one(a, .{ .label = label, .wasm = remote.embedded.thread.get(), .params = params_, .wait = .optional, .maybe_none = tp > 0 }) orelse break;
            const v = views.readThreadPart(a, st) catch break;
            try posts.appendSlice(a, v.posts);
            if (!v.full) break;
        }
        const a = thread_mem.allocator();
        const ths = views.threads(a, .{}, posts.items, .{ .owner = owner, .keepers = keepers.items, .labels = &.{} }) catch continue;
        for (ths) |t| if (t.kind == .pollen and t.status == .open) if (t.text.pushed) |pu| for (pu.combs) |hex| {
            var cid: [32]u8 = undefined;
            _ = std.fmt.hexToBytes(&cid, hex) catch continue;
            if (seen.contains(cid)) continue; // listed already (merged into another branch, say)
            try seen.put(gpa, cid, {});
            try pr_combs.append(gpa, cid);
        };
    }
    for (pr_combs.items) |cid| try r.push(&scratch, "pull request push", cid);

    _ = scratch.reset(.free_all);
    _ = try r.one(scratch.allocator(), .{ .label = "honey (stars)", .wasm = remote.embedded.honey.get(), .params = params, .wait = .optional, .maybe_none = true });

    var size: [16]u8 = undefined;
    const t = r.tally;
    if (opts.dry_run) {
        try out.print("Would put {d} contract{s} again, {s} in all.", .{ t.put, plural(t.put), fmtSize(&size, t.bytes) });
    } else try out.print("Put {d} contract{s} again, {s} in all.", .{ t.put, plural(t.put), fmtSize(&size, t.bytes) });
    if (t.rebuilt > 0) try out.print(" {d} of them {s} from parity.", .{ t.rebuilt, if (opts.dry_run) "would be rebuilt" else "rebuilt" });
    if (t.missing > 0) try out.print(" {d} your node doesn't have either: whoever has them on their node (whoever pushed them, say) can run git hive reseed too.", .{t.missing});
    if (t.older > 0) try out.print(" {d} in an earlier release's contract: Hive's page moves them.", .{t.older});
    if (t.failed > 0) try out.print(" {d} failed.", .{t.failed});
    try out.writeAll("\n");
    try out.flush();
    return t;
}

fn plural(n: usize) []const u8 {
    return if (n == 1) "" else "s";
}

// ---- the node ------------------------------------------------------------------------

const NodeStore = struct {
    gpa: Allocator,
    io: Io,
    /// host:port
    addr: []const u8,
    timeout_s: i64,
    client: ?Client = null,

    fn store(n: *NodeStore) Store {
        return .{ .ptr = n, .getFn = get, .putFn = put, .pauseFn = pause };
    }

    fn connect(n: *NodeStore) *Client {
        if (n.client) |*cl| return cl;
        const colon = std.mem.lastIndexOfScalar(u8, n.addr, ':') orelse fatal("hive.node is host:port, not {s}", .{n.addr});
        const port = std.fmt.parseInt(u16, n.addr[colon + 1 ..], 10) catch fatal("hive.node is host:port, not {s}", .{n.addr});
        n.client = Client.connectWith(n.gpa, n.io, n.addr[0..colon], port, .{ .timeout = .fromSeconds(n.timeout_s), .empty_is_missing = true }) catch |err| switch (err) {
            error.Timeout => fatal("the Freenet node at {s} didn't answer in {d} s. Is it running? (git config hive.timeout <seconds> waits longer)", .{ n.addr, n.timeout_s }),
            else => fatal("can't reach your Freenet node at {s} ({t}). Is it running? (git config hive.node <host:port> to use another)", .{ n.addr, err }),
        };
        return &n.client.?;
    }

    /// A connection that timed out or failed is given up (freenet-zig).
    fn drop(n: *NodeStore) void {
        if (n.client) |*cl| cl.close();
        n.client = null;
    }

    fn get(ptr: *anyopaque, a: Allocator, id: [32]u8, wait: Wait) Allocator.Error!Read {
        const n: *NodeStore = @ptrCast(@alignCast(ptr));
        var tries: usize = 0;
        var round: usize = 0; // HV-120: asks again after a read the network failed
        while (true) : (tries += 1) {
            const cl = n.connect();
            const secs = if (wait == .optional) @min(optional_s, n.timeout_s) else n.timeout_s;
            cl.timeout = .fromSeconds(secs);
            if (cl.get(a, id)) |st| {
                return if (st) |s| .{ .state = s } else .missing;
            } else |err| {
                const why = try a.dupe(u8, cl.lastError());
                const transient = err == error.NodeError and cl.lastErrorTransient();
                n.drop();
                switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    // what may not exist: as the page and `git hive mcp` read it
                    error.Timeout => return if (wait == .optional) .missing else .{ .failed = try std.fmt.allocPrint(a, "your node didn't answer in {d} s (git config hive.timeout <seconds> waits longer)", .{secs}) },
                    error.NodeError => if (transient and round < remote.transient_waits_s.len - 2) {
                        remote.progress("hive: your node couldn't read it from the network this time ({s}); asking again in {d} s…", .{ why, remote.transient_waits_s[round] });
                        n.io.sleep(.fromSeconds(remote.transient_waits_s[round]), .awake) catch {};
                        round += 1;
                        continue;
                    } else if (transient) {
                        return .{ .failed = try std.fmt.allocPrint(a, "your node couldn't read it from the network ({s}): try again in a minute", .{why}) };
                    } else return .{ .failed = try std.fmt.allocPrint(a, "your node refused to read it: {s}", .{why}) },
                    else => if (tries > 0) return .{ .failed = try std.fmt.allocPrint(a, "lost the connection to your node ({t})", .{err}) },
                }
            }
        }
    }

    fn put(ptr: *anyopaque, a: Allocator, wasm: []const u8, params: []const u8, state: []const u8) Allocator.Error!?[]const u8 {
        const n: *NodeStore = @ptrCast(@alignCast(ptr));
        var tries: usize = 0;
        while (true) : (tries += 1) {
            const cl = n.connect();
            cl.timeout = .fromSeconds(n.timeout_s);
            // HV-107: no subscribe (see the top)
            cl.put(a, wasm, params, state) catch |err| {
                const why = try a.dupe(u8, cl.lastError());
                n.drop();
                switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.NodeError => return try std.fmt.allocPrint(a, "your node refused it: {s}", .{why}),
                    error.Timeout => return try std.fmt.allocPrint(a, "your node didn't answer in {d} s (git config hive.timeout <seconds> waits longer)", .{n.timeout_s}),
                    else => if (tries > 0) return try std.fmt.allocPrint(a, "lost the connection to your node ({t})", .{err}) else continue,
                }
            };
            return null;
        }
    }

    fn pause(ptr: *anyopaque) void {
        const n: *NodeStore = @ptrCast(@alignCast(ptr));
        n.io.sleep(.fromSeconds(pause_s), .awake) catch {};
    }
};

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("fatal: hive: " ++ fmt ++ "\n", args);
    std.process.exit(128);
}

/// Its refusals when no remote here is a hive (HV-137): it runs outside a clone too.
pub const reseed_words: compact.Words = .{
    .name_it = "name the hive's remote, git hive reseed <remote>, or its address, git hive reseed hive://<owner>/<name>",
    .none = " (no hive:// remote here)",
};

const usage = "usage: git hive reseed [--dry-run] [<remote> | hive://<owner>/<name>]";

/// `git hive reseed …`: `args` after "reseed".
pub fn command(gpa: Allocator, io: Io, env: *std.process.Environ.Map, args: []const []const u8) !void {
    var dry_run = false;
    var target: ?[]const u8 = null;
    for (args) |arg| {
        if (std.mem.eql(u8, arg, "--dry-run") or std.mem.eql(u8, arg, "-n")) {
            dry_run = true;
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            std.debug.print("{s}\nPuts a repository's contracts (its hive, pushes, issues and stars) back on the network from your node, one at a time.\n--dry-run lists them with their sizes and puts nothing. With no remote named it uses origin, or the clone's only hive:// remote when origin isn't one.\n", .{usage});
            return;
        } else if (arg.len > 0 and arg[0] == '-' or target != null) {
            fatal("{s}", .{usage});
        } else target = arg;
    }
    const url = if (target != null and std.mem.startsWith(u8, target.?, "hive://")) target.? else blk: {
        // a remote: as named, else origin, else the clone's only hive one (HV-137, as compact's HV-134)
        const remotes = try compact.listRemotes(gpa, io, env);
        const name = switch (try compact.pickRemoteFor(gpa, remotes, target, reseed_words)) {
            .use => |n| n,
            .picked => |n| n: {
                compact.sayPicked(remotes, n);
                break :n n;
            },
            .refuse => |why| fatal("{s}", .{why}),
        };
        break :blk compact.urlOf(remotes, name).?;
    };
    const where = remote.parseUrl(url) catch fatal("{s} isn't a hive address (hive://<owner key>/<hive name>)", .{url});
    const params = records.hiveParams(gpa, where.owner, where.name) catch fatal("{s}: hive names are 1 to 64 of a-z, 0-9, . _ -, starting with a letter or digit", .{url});

    var ns: NodeStore = .{
        .gpa = gpa,
        .io = io,
        .addr = try remote.gitConfig(gpa, io, "hive.node") orelse "127.0.0.1:7509",
        .timeout_s = try remote.timeoutSeconds(gpa, io, env),
    };
    defer ns.drop();
    var b58: [64]u8 = undefined;
    std.debug.print("hive: {s} hive://{s}/{s} from your node at {s}{s}\n", .{
        if (dry_run) "listing what reseed would put of" else "putting again",
        freenet.types.encodeBase58(&b58, &where.owner),
        where.name,
        ns.addr,
        if (dry_run) " (--dry-run: nothing is put)" else ", one contract at a time",
    });

    var buf: [4096]u8 = undefined;
    var stdout = Io.File.stdout().writerStreaming(io, &buf);
    const tally = run(gpa, ns.store(), .{ .dry_run = dry_run, .progress = true }, params, &stdout.interface) catch |err| switch (err) {
        error.NoHive => fatal("no hive {s} by that owner on your node or the network: nothing to put", .{where.name}),
        error.HiveUnread => fatal("couldn't read the hive from your node (above): nothing put", .{}),
        error.BadHive => fatal("the hive's state doesn't parse: is this build older than the hive's contract?", .{}),
        else => |e| return e,
    };
    if (tally.failed > 0) std.process.exit(1);
}

// ---- tests ---------------------------------------------------------------------------

/// States by contract id in memory; puts are recorded.
const MapStore = struct {
    a: Allocator,
    states: std.AutoHashMapUnmanaged([32]u8, []const u8) = .empty,
    puts: std.ArrayList([32]u8) = .empty,
    refuse: ?[32]u8 = null,
    pauses: usize = 0,

    fn store(m: *MapStore) Store {
        return .{ .ptr = m, .getFn = get, .putFn = put, .pauseFn = pause };
    }
    fn add(m: *MapStore, wasm: []const u8, params: []const u8, state: []const u8) !void {
        try m.states.put(m.a, freenet.types.contractInstanceId(wasm, params), state);
    }
    fn get(ptr: *anyopaque, a: Allocator, id: [32]u8, _: Wait) Allocator.Error!Read {
        const m: *MapStore = @ptrCast(@alignCast(ptr));
        return if (m.states.get(id)) |s| .{ .state = try a.dupe(u8, s) } else .missing;
    }
    fn put(ptr: *anyopaque, _: Allocator, wasm: []const u8, params: []const u8, _: []const u8) Allocator.Error!?[]const u8 {
        const m: *MapStore = @ptrCast(@alignCast(ptr));
        const id = freenet.types.contractInstanceId(wasm, params);
        if (m.refuse) |r| if (std.mem.eql(u8, &r, &id)) return "your node refused it: no";
        try m.puts.append(m.a, id);
        return null;
    }
    fn pause(ptr: *anyopaque) void {
        const m: *MapStore = @ptrCast(@alignCast(ptr));
        m.pauses += 1;
    }
};

test "reseed: the hive, its pushes and snapshots once each, the list's parts, threads and honey; missing, none, older and failed" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = records.testKeyPair(1);
    const opk = owner.public_key.toBytes();
    const params = try records.hiveParams(a, opk, "x");
    const push_a: [32]u8 = @splat(1);
    const push_b: [32]u8 = @splat(2); // on no node
    const push_old: [32]u8 = @splat(3); // at an earlier release's address
    const snap: [32]u8 = @splat(4);
    var state: std.ArrayList(u8) = .empty;
    try state.appendSlice(a, records.header ++ "\n");
    for ([_]records.Body{
        .{ .comb = .{ .signer = opk, .n = 1, .id = push_a } },
        .{ .comb = .{ .signer = opk, .n = 2, .id = push_b } },
        .{ .comb = .{ .signer = opk, .n = 3, .id = push_old } },
        .{ .snap = .{ .signer = opk, .target = records.repeat("a", 40), .id = snap } },
        .{ .snap = .{ .signer = opk, .target = records.repeat("b", 40), .id = push_a } }, // listed twice: put once
    }) |body| try state.print(a, "{s}\n", .{try records.sign(a, owner, params, body)});

    var m: MapStore = .{ .a = a };
    try m.add(remote.embedded.hive.get(), params, state.items);
    try m.add(remote.embedded.comb.get(), &push_a, "push a");
    try m.add(remote.embedded.comb.get(), &snap, "a snapshot");
    const old_comb: [32]u8 = @splat(0x33);
    try m.states.put(a, freenet.types.blake3(&.{ &old_comb, &push_old }), "an old push");
    const hashes = try std.fmt.allocPrint(a, "previous comb {x} an earlier release\n", .{&old_comb});

    // the list's part 0 with one thread, whose part 0 holds its posts; no buzz, no honey
    const bp = try std.mem.concat(a, u8, &.{ params, &.{ 0, 0 } });
    const ip = try index_c.indexParams(a, bp, 0);
    const thread: views.Id = @splat(9);
    const open = try index_c.stamp(a, ip, .{ .author = opk, .time = 1, .kind = .issue, .thread = thread, .title = "dA==" });
    // HV-91: an open pull request pushed with refs/for, naming a push nothing lists (and push a, listed)
    const pr_push: [32]u8 = @splat(7);
    const pr_json = "{\"title\":\"t\",\"body\":\"b\",\"from\":{\"combs\":[\"" ++ records.repeat("07", 32) ++ "\",\"" ++ records.repeat("01", 32) ++ "\"],\"tip\":\"" ++ records.repeat("a", 40) ++ "\",\"topic\":\"\"},\"into\":\"refs/heads/main\"}";
    const pr_text = try a.alloc(u8, std.base64.standard.Encoder.calcSize(pr_json.len));
    const pr_post: L.Post = .{ .author = opk, .time = 2, .kind = .pollen, .text = std.base64.standard.Encoder.encode(pr_text, pr_json) };
    const pr_id = L.recordId(try thread_c.formatBody(a, .{ .post = pr_post }));
    const pr_params = try thread_c.threadParams(a, bp, pr_id, 0);
    try m.add(remote.embedded.thread.get(), pr_params, try std.fmt.allocPrint(a, "{s}\n{s}\n", .{ thread_c.header, try thread_c.sign(a, owner, pr_params, .{ .post = pr_post }) }));
    try m.add(remote.embedded.comb.get(), &pr_push, "a pull request's push");
    const pr_open = try index_c.stamp(a, ip, .{ .author = opk, .time = 2, .kind = .pollen, .thread = pr_id, .title = "dA==" });
    const index_state = try std.fmt.allocPrint(a, "{s}\n{s}\n{s}\n", .{ index_c.header, try index_c.sign(a, owner, ip, .{ .open = open }), try index_c.sign(a, owner, ip, .{ .open = pr_open }) });
    try m.add(remote.embedded.index.get(), ip, index_state);
    try m.add(remote.embedded.thread.get(), try thread_c.threadParams(a, bp, thread, 0), thread_c.header ++ "\n");
    // the snapshot's put is refused
    m.refuse = freenet.types.contractInstanceId(remote.embedded.comb.get(), &snap);

    var out: Io.Writer.Allocating = .init(a);
    const t = try run(a, m.store(), .{ .hashes = hashes }, params, &out.writer);
    const text = out.written();
    try std.testing.expectEqual(@as(usize, 6), t.put); // hive, push a, the list's part 1, the two threads, the pull request's push
    try std.testing.expectEqual(@as(usize, 1), t.missing); // push b
    try std.testing.expectEqual(@as(usize, 1), t.older);
    try std.testing.expectEqual(@as(usize, 1), t.failed); // the snapshot
    try std.testing.expectEqual(@as(usize, 2), t.none); // buzz, honey
    try std.testing.expectEqual(@as(usize, 6), m.puts.items.len);
    try std.testing.expectEqual(@as(usize, 6), m.pauses); // between puts, none before the first
    try std.testing.expectEqual(freenet.types.contractInstanceId(remote.embedded.hive.get(), params), m.puts.items[0]);
    for ([_][]const u8{
        "re-put     hive (",
        "re-put     push 010101 (6 B)",
        "missing    push 020202 (your node doesn't have it either)",
        "older      push 030303 (in an earlier release's contract",
        "failed     snapshot 040404 (your node refused it: no)",
        "none       buzz (issues before HV-73, moderators) (not on your node",
        "re-put     list of issues, part 1 (",
        "re-put     thread 090909 (",
        "re-put     pull request push 070707 (21 B)",
        "none       honey (stars) (",
        "Put 6 contracts again,",
        "1 your node doesn't have either",
        "1 in an earlier release's contract",
        "1 failed.",
    }) |want| if (std.mem.indexOf(u8, text, want) == null) {
        std.debug.print("missing {s} in:\n{s}\n", .{ want, text });
        return error.TestUnexpectedResult;
    };
    // push a is put once though it's listed twice
    try std.testing.expectEqual(@as(usize, 1), std.mem.count(u8, text, "push 010101"));

    // --dry-run: the same reads, nothing put
    var m2 = m;
    m2.puts = .empty;
    m2.pauses = 0;
    var out2: Io.Writer.Allocating = .init(a);
    const t2 = try run(a, m2.store(), .{ .hashes = hashes, .dry_run = true }, params, &out2.writer);
    try std.testing.expectEqual(@as(usize, 0), m2.puts.items.len + m2.pauses);
    try std.testing.expectEqual(@as(usize, 7), t2.put); // the refused snapshot is listed too
    try std.testing.expect(std.mem.indexOf(u8, out2.written(), "would put  push 010101 (6 B)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out2.written(), "Would put 7 contracts again,") != null);

    // no hive: nothing to do
    var empty: MapStore = .{ .a = a };
    var out3: Io.Writer.Allocating = .init(a);
    try std.testing.expectError(error.NoHive, run(a, empty.store(), .{}, params, &out3.writer));
}

test "reseed: a chunked push is its manifest and every chunk it names (HV-112)" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = records.testKeyPair(1);
    const opk = owner.public_key.toBytes();
    const params = try records.hiveParams(a, opk, "x");

    // a bundle of 3 chunks and an index of 1; the second bundle chunk is on no node
    const header = "# v2 git bundle\n" ++ records.repeat("a", 40) ++ " refs/heads/main\n\n";
    const bundle_bytes = header ++ "PACK and the rest of it";
    const idx_bytes = "an index";
    var m: MapStore = .{ .a = a };
    var pieces: std.ArrayList(chunks.Piece) = .empty;
    var pos: usize = 0;
    while (pos < bundle_bytes.len) : (pos += 40) {
        const part = bundle_bytes[pos..@min(pos + 40, bundle_bytes.len)];
        const st = try chunks.buildState(a, part);
        const cid = freenet.types.blake3(&.{st});
        if (pieces.items.len != 1) try m.add(remote.embedded.chunk.get(), &cid, st);
        try pieces.append(a, .{ .id = cid, .len = part.len });
    }
    try std.testing.expectEqual(@as(usize, 3), pieces.items.len);
    const idx_state = try chunks.buildState(a, idx_bytes);
    const idx_id = freenet.types.blake3(&.{idx_state});
    try m.add(remote.embedded.chunk.get(), &idx_id, idx_state);
    const text = try chunks.write(a, .{
        .bundle_len = bundle_bytes.len,
        .bundle_hash = freenet.types.blake3(&.{bundle_bytes}),
        .index_len = idx_bytes.len,
        .index_hash = freenet.types.blake3(&.{idx_bytes}),
        .chunks = pieces.items,
        .ichunks = &.{.{ .id = idx_id, .len = idx_bytes.len }},
        .header = header,
    });
    // the manifest's comb, as the helper stores it (remote.zig combState)
    const manifest_bundle = try chunks.manifestBundle(a, text);
    var known: @import("packindex").Objects = .empty;
    const idx = try @import("packindex").indexPack(a, .sha1, manifest_bundle[std.mem.indexOf(u8, manifest_bundle, "\n\n").? + 2 ..], &known);
    const comb_state = try freenet.webapp.buildState(a, "", try @import("archive").pack(a, &.{
        .{ .name = "index.html", .data = "the page" },
        .{ .name = "push.bundle", .data = manifest_bundle },
        .{ .name = "push.idx", .data = idx },
    }));
    const push_id = freenet.types.blake3(&.{comb_state});
    try m.add(remote.embedded.comb.get(), &push_id, comb_state);
    const state = try std.fmt.allocPrint(a, records.header ++ "\n{s}\n", .{try records.sign(a, owner, params, .{ .comb = .{ .signer = opk, .n = 1, .id = push_id } })});
    try m.add(remote.embedded.hive.get(), params, state);

    var out: Io.Writer.Allocating = .init(a);
    const t = try run(a, m.store(), .{ .hashes = "" }, params, &out.writer);
    const got = out.written();
    try std.testing.expectEqual(@as(usize, 5), t.put); // the hive, the manifest, two bundle chunks, the index's
    try std.testing.expectEqual(@as(usize, 1), t.missing); // the second bundle chunk
    var short: [6]u8 = undefined;
    _ = try std.fmt.bufPrint(&short, "{x}", .{push_id[0..3]});
    for ([_][]const u8{
        try std.fmt.allocPrint(a, "re-put     push {s} (", .{&short}),
        try std.fmt.allocPrint(a, "re-put     push {s}, chunk 1 of 4 (", .{&short}),
        try std.fmt.allocPrint(a, "missing    push {s}, chunk 2 of 4 (your node doesn't have it either)", .{&short}),
        try std.fmt.allocPrint(a, "re-put     push {s}, chunk 3 of 4 (", .{&short}),
        try std.fmt.allocPrint(a, "re-put     push {s}, chunk 4 of 4 (", .{&short}),
        "Put 5 contracts again,",
    }) |want| if (std.mem.indexOf(u8, got, want) == null) {
        std.debug.print("missing {s} in:\n{s}\n", .{ want, got });
        return error.TestUnexpectedResult;
    };
    try std.testing.expect(for (m.puts.items) |id| {
        if (std.mem.eql(u8, &id, &freenet.types.contractInstanceId(remote.embedded.chunk.get(), &idx_id))) break true;
    } else false);
}

test "reseed: parity chunks are put too, and a chunk the node lost is rebuilt from its group (HV-115)" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = records.testKeyPair(1);
    const opk = owner.public_key.toBytes();
    const params = try records.hiveParams(a, opk, "x");

    // a bundle of 9 chunks and an index of 1: 10 data chunks, groups of 5 and 5, 4 parity chunks
    const header = "# v2 git bundle\n" ++ records.repeat("a", 40) ++ " refs/heads/main\n\n";
    const size = 64;
    const bundle_bytes = try a.alloc(u8, 8 * size + 30);
    for (bundle_bytes, 0..) |*c, i| c.* = @truncate(i *% 29 +% (i >> 6) *% 7 +% 5);
    @memcpy(bundle_bytes[0..header.len], header);
    const idx_bytes = "an index of the pack";
    var data: std.ArrayList([]const u8) = .empty;
    var pos: usize = 0;
    while (pos < bundle_bytes.len) : (pos += size) try data.append(a, bundle_bytes[pos..@min(pos + size, bundle_bytes.len)]);
    try data.append(a, idx_bytes);
    var m: MapStore = .{ .a = a };
    var pieces: std.ArrayList(chunks.Piece) = .empty;
    var states: std.ArrayList([]const u8) = .empty; // data chunks 1 to 10, then parity chunks 1 to 4
    for (data.items) |part| {
        const st = try chunks.buildState(a, part);
        try pieces.append(a, .{ .id = freenet.types.blake3(&.{st}), .len = part.len });
        try states.append(a, st);
    }
    var par: std.ArrayList(chunks.Piece) = .empty;
    for (0..2) |g| {
        const gr = chunks.group(10, g);
        const acc: parity.Acc = try .init(a, size);
        for (0..gr.len) |place| acc.add(place, data.items[gr.first + place]);
        for ([_][]u8{ acc.p, acc.q }) |buf| {
            const st = try chunks.buildState(a, buf);
            try par.append(a, .{ .id = freenet.types.blake3(&.{st}), .len = size });
            try states.append(a, st);
        }
    }
    const all = try std.mem.concat(a, chunks.Piece, &.{ pieces.items, par.items });
    // on the node: all but chunk 2 and parity chunk 2 (group 1: both rebuilt), and chunks 6, 7 and 9 (group 2: too many)
    for (all, 0..) |pc, i| {
        if (i == 1 or i == 11 or i == 5 or i == 6 or i == 8) continue;
        try m.add(remote.embedded.chunk.get(), &pc.id, states.items[i]);
    }
    const text = try chunks.write(a, .{
        .bundle_len = bundle_bytes.len,
        .bundle_hash = freenet.types.blake3(&.{bundle_bytes}),
        .index_len = idx_bytes.len,
        .index_hash = freenet.types.blake3(&.{idx_bytes}),
        .chunks = pieces.items[0..9],
        .ichunks = pieces.items[9..],
        .parity = par.items,
        .header = header,
    });
    const manifest_bundle = try chunks.manifestBundle(a, text);
    var known: @import("packindex").Objects = .empty;
    const idx = try @import("packindex").indexPack(a, .sha1, manifest_bundle[std.mem.indexOf(u8, manifest_bundle, "\n\n").? + 2 ..], &known);
    const comb_state = try freenet.webapp.buildState(a, "", try @import("archive").pack(a, &.{
        .{ .name = "index.html", .data = "the page" },
        .{ .name = "push.bundle", .data = manifest_bundle },
        .{ .name = "push.idx", .data = idx },
    }));
    const push_id = freenet.types.blake3(&.{comb_state});
    try m.add(remote.embedded.comb.get(), &push_id, comb_state);
    const state = try std.fmt.allocPrint(a, records.header ++ "\n{s}\n", .{try records.sign(a, owner, params, .{ .comb = .{ .signer = opk, .n = 1, .id = push_id } })});
    try m.add(remote.embedded.hive.get(), params, state);

    var out: Io.Writer.Allocating = .init(a);
    const t = try run(a, m.store(), .{ .hashes = "" }, params, &out.writer);
    const got = out.written();
    // the hive, the manifest, 6 data and 3 parity chunks there, and 2 rebuilt
    try std.testing.expectEqual(@as(usize, 2 + 6 + 3 + 2), t.put);
    try std.testing.expectEqual(@as(usize, 2), t.rebuilt);
    try std.testing.expectEqual(@as(usize, 3), t.missing);
    try std.testing.expectEqual(@as(usize, 0), t.failed);
    var short: [6]u8 = undefined;
    _ = try std.fmt.bufPrint(&short, "{x}", .{push_id[0..3]});
    var at: usize = 0;
    for ([_][]const u8{
        try std.fmt.allocPrint(a, "re-put     push {s}, chunk 1 of 10 (", .{&short}),
        try std.fmt.allocPrint(a, "re-put     push {s}, chunk 5 of 10 (", .{&short}),
        try std.fmt.allocPrint(a, "re-put     push {s}, parity chunk 1 of 4 (", .{&short}),
        try std.fmt.allocPrint(a, "rebuilt    push {s}, chunk 2 of 10 (your node didn't have it: made again from its group's parity, ", .{&short}),
        try std.fmt.allocPrint(a, "rebuilt    push {s}, parity chunk 2 of 4 (your node didn't have it: made again from its group's parity, ", .{&short}),
        try std.fmt.allocPrint(a, "re-put     push {s}, chunk 8 of 10 (", .{&short}),
        try std.fmt.allocPrint(a, "re-put     push {s}, chunk 10 of 10 (", .{&short}),
        try std.fmt.allocPrint(a, "re-put     push {s}, parity chunk 4 of 4 (", .{&short}),
        try std.fmt.allocPrint(a, "missing    push {s}, chunk 6 of 10 (your node doesn't have it either, and its group's parity can't rebuild it: more than 2 of the group are missing)", .{&short}),
        try std.fmt.allocPrint(a, "missing    push {s}, chunk 7 of 10 (", .{&short}),
        try std.fmt.allocPrint(a, "missing    push {s}, chunk 9 of 10 (", .{&short}),
        "Put 13 contracts again,",
        " 2 of them rebuilt from parity. 3 your node doesn't have either",
    }) |want| {
        at = std.mem.indexOfPos(u8, got, at, want) orelse {
            std.debug.print("missing (or out of order) {s} in:\n{s}\n", .{ want, got });
            return error.TestUnexpectedResult;
        };
    }
    // the rebuilt ones were put under their own ids: the states the manifest names
    for ([_]usize{ 1, 11 }) |i| try std.testing.expect(for (m.puts.items) |id| {
        if (std.mem.eql(u8, &id, &freenet.types.contractInstanceId(remote.embedded.chunk.get(), &all[i].id))) break true;
    } else false);
    for ([_]usize{ 5, 6, 8 }) |i| try std.testing.expect(for (m.puts.items) |id| {
        if (std.mem.eql(u8, &id, &freenet.types.contractInstanceId(remote.embedded.chunk.get(), &all[i].id))) break false;
    } else true);

    // --dry-run: read and rebuilt to say so, nothing put
    var m2 = m;
    m2.puts = .empty;
    var out2: Io.Writer.Allocating = .init(a);
    const t2 = try run(a, m2.store(), .{ .hashes = "", .dry_run = true }, params, &out2.writer);
    try std.testing.expectEqual(@as(usize, 0), m2.puts.items.len);
    try std.testing.expectEqual(@as(usize, 2), t2.rebuilt);
    try std.testing.expect(std.mem.indexOf(u8, out2.written(), try std.fmt.allocPrint(a, "would rebuild  push {s}, chunk 2 of 10 (", .{&short})) != null);
    try std.testing.expect(std.mem.indexOf(u8, out2.written(), " 2 of them would be rebuilt from parity.") != null);
}

test "reseed's remote: origin, else the clone's only hive remote, as compact picks it (HV-137)" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const hv = "hive://7J1fJevnSjgovwroYUD2HVz132QHJ3UfyC7fm2nQRd2v/freenet-core";
    const gh = "https://github.com/freenet/freenet-core.git";
    const Pick = compact.Pick;
    const pick = struct {
        fn f(al: Allocator, remotes: []const compact.RemoteUrl, given: ?[]const u8) !Pick {
            return compact.pickRemoteFor(al, remotes, given, reseed_words);
        }
    }.f;
    try std.testing.expectEqualDeep(Pick{ .use = "origin" }, try pick(a, &.{ .{ .name = "origin", .url = hv }, .{ .name = "test", .url = hv } }, null));
    try std.testing.expectEqualDeep(Pick{ .picked = "hive" }, try pick(a, &.{ .{ .name = "origin", .url = gh }, .{ .name = "hive", .url = hv } }, null));
    try std.testing.expectEqualDeep(Pick{ .use = "hive" }, try pick(a, &.{ .{ .name = "origin", .url = gh }, .{ .name = "hive", .url = hv } }, "hive"));
    try std.testing.expectEqualStrings("remote origin is " ++ gh ++ ", not a hive address: name the hive's remote, git hive reseed <remote>, or its address, git hive reseed hive://<owner>/<name> (hive remotes here: hive, test)", (try pick(a, &.{ .{ .name = "origin", .url = gh }, .{ .name = "hive", .url = hv }, .{ .name = "test", .url = hv } }, null)).refuse);
    // outside a clone: no remotes at all
    try std.testing.expectEqualStrings("there's no remote origin here: name the hive's remote, git hive reseed <remote>, or its address, git hive reseed hive://<owner>/<name> (no hive:// remote here)", (try pick(a, &.{}, null)).refuse);
}

test "sizes" {
    var b: [16]u8 = undefined;
    try std.testing.expectEqualStrings("512 B", fmtSize(&b, 512));
    try std.testing.expectEqualStrings("2.0 KiB", fmtSize(&b, 2048));
    try std.testing.expectEqualStrings("19.8 MiB", fmtSize(&b, 20_761_804));
}
