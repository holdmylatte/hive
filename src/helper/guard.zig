//! HV-191 step 4: the git helper and `git hive mcp` follow a repository's
//! merge policy (`.hive/policy`): what readers take as a guarded branch is its
//! accepted tip (src/shared/accepted.zig, web/accepted.js's twin), and a push
//! to one is a candidate in the pusher's `hive/next/<branch>` slot.
//!
//! - `list` (clone, fetch, the check before a push) advertises each guarded
//!   branch at its accepted tip, leaves out one the owner's override deleted,
//!   and the candidates' `refs/heads/hive/next/*` only under `refs/hive/next/`
//!   (fetched when asked: `git fetch <remote> refs/hive/next/main`). A
//!   repository with no `hive/next` slot uses no policy, for `list`, without
//!   reading a file (accepted.zig's `look_for_policy`).
//! - A push to a guarded branch moves the pusher's slot of
//!   `hive/next/<branch>` instead (remote.zig `push`), signs their `approve`
//!   of it into their seal contract (a push counts as their approval), and
//!   says what it still needs.
//! - After a push, and after a fetch when this machine signs for a
//!   maintainer, a step that met the policy is sealed (`sealMet`), as a
//!   maintainer's page does: its evidence in a chunk, the seal in the signer's
//!   seal contract, the contract's branch moved to it when that's a
//!   fast-forward; on the owner's machine, the checkpoint.
//! - `git hive policy [<branch>] [--seal] [<remote>]` and
//!   `git hive approve <branch> [<commit>] [<remote>]`.
//!
//! Reads: git objects from the local repository (never fetched lazily), else
//! from the hive's pushes (partial.zig's Store); seal, ci and profile
//! contracts and evidence chunks wait `remote.optional_s` at most.

const std = @import("std");
const freenet = @import("freenet");
const records = @import("records");
const hive = @import("hive");
const policy = @import("policy");
const seals = @import("seals");
const sealcheck = @import("sealcheck");
const runs = @import("runs");
const profile = @import("profile");
const chunks = @import("chunks");
pub const accepted = @import("accepted");
const codes = @import("contract_codes");
const remote = @import("remote.zig");
const partial = @import("partial.zig");
const embedded = @import("embedded.zig");
const programs = @import("programs.zig");
const compact = @import("compact.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Ctx = remote.Ctx;
const Key = records.Key;

const fatal = remote.fatal;
const warn = remote.warn;
const progress = remote.progress;

pub fn idOf(code: [32]u8, params: []const u8) [32]u8 {
    return freenet.types.blake3(&.{ &code, params });
}

// ---- what the accepted tip reads ---------------------------------------------------------

/// A seal contract as read (HV-199): not there (empty) told from no answer (unknown).
pub const Got = union(enum) { state: []const u8, missing, unread };

/// How a reader gets what accepted.zig asks for: contracts that may not be
/// there (null: not there, or no answer in time) and git objects.
pub const Net = struct {
    ctx: *anyopaque,
    get: *const fn (ctx: *anyopaque, a: Allocator, id: [32]u8) ?[]const u8,
    object: *const fn (ctx: *anyopaque, a: Allocator, id: []const u8) ?accepted.Object,
    /// a maintainer's seal contract; `patient`: the owner's, waited for longer
    seal: *const fn (ctx: *anyopaque, a: Allocator, id: [32]u8, patient: bool) Got,
};

/// accepted.Io over a `Net`: the maintainers' seal contracts, the listed
/// runners' `ci` contracts and profiles, evidence chunks.
const NetIo = struct {
    net: Net,
    hive_params: []const u8,
    owner: Key,

    fn io(n: *NetIo) accepted.Io {
        return .{ .ctx = n, .object = object, .seals = sealsOf, .evidence = evidence, .runs = runsOf, .owners = owners };
    }

    fn self(ctx: *anyopaque) *NetIo {
        return @ptrCast(@alignCast(ctx));
    }

    fn object(ctx: *anyopaque, a: Allocator, id: []const u8) anyerror!?accepted.Object {
        const n = self(ctx);
        return n.net.object(n.net.ctx, a, id);
    }

    fn sealsOf(ctx: *anyopaque, a: Allocator, k: Key) anyerror!?[]const seals.Record {
        const n = self(ctx);
        const st = switch (n.net.seal(n.net.ctx, a, idOf(codes.seal, try seals.params(a, n.hive_params, k)), std.mem.eql(u8, &k, &n.owner))) {
            .state => |x| x,
            .missing => return &.{},
            .unread => return null, // HV-199: unknown, not empty
        };
        // a state the contract wouldn't hold (it keeps kinds this helper doesn't know): not read,
        // rather than read as empty
        return seals.parseState(a, st) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidState => null,
        };
    }

    /// The chunk's state as the node gives it: sealcheck.check checks it's the one the seal names.
    fn evidence(ctx: *anyopaque, a: Allocator, id: [32]u8) anyerror!?[]const u8 {
        const n = self(ctx);
        return n.net.get(n.net.ctx, a, idOf(codes.chunk, &id));
    }

    fn runsOf(ctx: *anyopaque, a: Allocator, listed: []const Key) anyerror![]const accepted.RunLine {
        const n = self(ctx);
        var out: std.ArrayList(accepted.RunLine) = .empty;
        for (listed) |k| {
            const st = n.net.get(n.net.ctx, a, idOf(codes.ci, try runs.params(a, n.hive_params, k))) orelse continue;
            const recs = runs.parseState(a, st) catch continue;
            for (recs) |r| try out.append(a, .{ .runner = k, .rec = r });
        }
        return out.items;
    }

    fn profileOf(n: *NetIo, a: Allocator, k: Key) ?profile.Record {
        const st = n.net.get(n.net.ctx, a, idOf(codes.profile, &k)) orelse return null;
        const rec = (profile.parseState(a, st) catch return null) orelse return null;
        return if (profile.verify(a, k, rec) catch false) rec else null;
    }

    fn owners(ctx: *anyopaque, a: Allocator, runners: []const Key) anyerror![]const accepted.Owned {
        const n = self(ctx);
        var out: std.ArrayList(accepted.Owned) = .empty;
        for (runners) |k| {
            const card = n.profileOf(a, k) orelse continue;
            const owner = sealcheck.cardOwner(a, card) orelse continue;
            const theirs = n.profileOf(a, owner) orelse continue;
            if (!sealcheck.listsRunner(a, theirs, k)) continue;
            const lines = try a.dupe(sealcheck.Item, &.{
                .{ .kind = .profile, .key = k, .line = card.line },
                .{ .kind = .profile, .key = owner, .line = theirs.line },
            });
            try out.append(a, .{ .runner = k, .owner = owner, .lines = lines });
        }
        return out.items;
    }
};

/// A repository's guarded branches as read now.
pub const Reading = struct {
    st: accepted.State,
    /// the default branch's short name
    default_branch: []const u8,

    pub fn res(r: Reading) accepted.Result {
        return r.st.result;
    }

    /// HV-199: the default branch's place unknown because a seal contract wasn't read (the owner's,
    /// or a maintainer's before any seal): which branches are guarded isn't known either.
    pub fn defaultUnread(r: Reading) bool {
        const d = r.st.result.branch(r.default_branch) orelse return false;
        return d.unknown == .unread;
    }

    /// The guarded branch `ref` (refs/heads/…) is, when the policy guards it and it has a reading.
    pub fn guarded(r: Reading, ref: []const u8) ?*const accepted.Branch {
        const name = accepted.guardedName(r.st.result, ref, r.default_branch) orelse return null;
        return r.st.result.branch(name);
    }
};

/// The accepted tips of `recs`' guarded branches. Use an arena.
pub fn compute(a: Allocator, net: Net, recs: []const records.Record, owner: Key, hive_params: []const u8, default_branch: []const u8, look: bool, now_ms: u64) !Reading {
    const n = try a.create(NetIo);
    n.* = .{ .net = net, .hive_params = hive_params, .owner = owner };
    const st = try accepted.compute(a, .{
        .owner = owner,
        .maintainers = try accepted.maintainersOf(a, recs, owner),
        .default_branch = default_branch,
        .records = recs,
        .hive_params = hive_params,
        .io = n.io(),
        .now_ms = now_ms,
        .look_for_policy = look,
    });
    return .{ .st = st, .default_branch = default_branch };
}

// ---- git objects -------------------------------------------------------------------------

/// `git cat-file --batch`, one object at a time.
pub const Batch = struct {
    io: Io,
    child: std.process.Child,
    reader: Io.File.Reader = undefined,
    reading: bool = false,
    rbuf: []u8,
    broken: bool = false,

    /// `git <pre…> cat-file --batch` in `env`.
    pub fn start(gpa: Allocator, io: Io, pre: []const []const u8, env: *const std.process.Environ.Map) !Batch {
        const argv = try std.mem.concat(gpa, []const u8, &.{ &.{"git"}, pre, &.{ "cat-file", "--batch" } });
        const child = try programs.spawn(io, .{ .argv = argv, .environ_map = env, .stdin = .pipe, .stdout = .pipe, .stderr = .ignore });
        return .{ .io = io, .child = child, .rbuf = try gpa.alloc(u8, 64 * 1024) };
    }

    pub fn deinit(b: *Batch) void {
        b.child.kill(b.io);
    }

    /// The object, or null when the repository doesn't have it.
    pub fn read(b: *Batch, a: Allocator, id: []const u8) ?accepted.Object {
        if (b.broken) return null;
        return b.ask(a, id) catch {
            b.broken = true;
            return null;
        };
    }

    fn ask(b: *Batch, a: Allocator, id: []const u8) !?accepted.Object {
        if (!b.reading) {
            b.reader = b.child.stdout.?.readerStreaming(b.io, b.rbuf);
            b.reading = true;
        }
        var line_buf: [80]u8 = undefined;
        const line = try std.fmt.bufPrint(&line_buf, "{s}\n", .{id});
        try b.child.stdin.?.writeStreamingAll(b.io, line);
        const r = &b.reader.interface;
        const head = try r.takeDelimiter('\n') orelse return error.GitEnded;
        if (std.mem.endsWith(u8, head, " missing") or std.mem.endsWith(u8, head, " ambiguous")) return null;
        var words = std.mem.splitScalar(u8, head, ' ');
        _ = words.next();
        const kind = std.meta.stringToEnum(accepted.ObjectKind, words.next() orelse return error.BadBatch) orelse return error.BadBatch;
        const size = try std.fmt.parseInt(usize, words.next() orelse return error.BadBatch, 10);
        const data = try r.readAllocAll(a, size);
        _ = try r.takeByte(); // the newline after it
        return .{ .kind = kind, .data = data };
    }
};

/// The helper's reads: this repository's objects (asked without a lazy
/// fetch), else the hive's pushes (newest first); contracts briefly.
pub const Local = struct {
    ctx: *Ctx,
    batch: ?Batch = null,
    started: bool = false,
    store: ?partial.Store = null,
    /// read the pushes for an object this repository lacks
    pushes: bool,
    combs: []const partial.Id,
    hl: usize,

    pub fn init(ctx: *Ctx, recs: []const records.Record, refs: []const hive.Effective, pushes: bool) !*Local {
        const l = try ctx.gpa.create(Local);
        var ids: std.ArrayList(partial.Id) = .empty;
        var i = recs.len;
        while (i > 0) {
            i -= 1;
            const r = recs[i];
            if (r.body != .comb) continue;
            const dup = for (ids.items) |x| {
                if (std.mem.eql(u8, &x, &r.body.comb.id)) break true;
            } else false;
            if (!dup) try ids.append(ctx.gpa, r.body.comb.id);
        }
        const hl: usize = if (refs.len > 0) refs[0].target.len / 2 else 20;
        l.* = .{ .ctx = ctx, .pushes = pushes, .combs = ids.items, .hl = hl };
        return l;
    }

    pub fn deinit(l: *Local) void {
        if (l.batch) |*b| b.deinit();
        if (l.store) |*s| s.deinit();
    }

    pub fn net(l: *Local) Net {
        return .{ .ctx = l, .get = get, .object = object, .seal = seal };
    }

    fn seal(ctx: *anyopaque, _: Allocator, id: [32]u8, patient: bool) Got {
        const l = self(ctx);
        const got = remote.probeRead(l.ctx, id, if (patient) remote.owner_seal_s else remote.optional_s) catch return .unread;
        return switch (got) {
            .state => |x| .{ .state = x },
            .missing => .missing,
            .timed_out => .unread,
        };
    }

    fn self(ctx: *anyopaque) *Local {
        return @ptrCast(@alignCast(ctx));
    }

    fn get(ctx: *anyopaque, _: Allocator, id: [32]u8) ?[]const u8 {
        const l = self(ctx);
        return remote.quickRead(l.ctx, id) catch null;
    }

    fn object(ctx: *anyopaque, a: Allocator, id: []const u8) ?accepted.Object {
        const l = self(ctx);
        if (!l.started) {
            l.started = true;
            if (l.ctx.env.get("GIT_DIR") != null or l.ctx.probe_env != null) {
                const env = remote.quietEnv(l.ctx) catch null;
                if (env) |e| l.batch = Batch.start(l.ctx.gpa, l.ctx.io, &.{}, e) catch null;
            }
        }
        if (l.batch) |*b| if (b.read(a, id)) |o| return o;
        if (!l.pushes or id.len != l.hl * 2) return null;
        const pid = partial.idOf(id) orelse return null;
        if (l.store == null) l.store = partial.Store.init(l.ctx, l.combs, l.hl) catch return null;
        const s = &l.store.?;
        const loc = (s.find(pid) catch return null) orelse return null;
        const o = s.object(loc) catch return null;
        const kind: accepted.ObjectKind = switch (o.kind) {
            .commit => .commit,
            .tree => .tree,
            .blob => .blob,
            .tag => .tag,
        };
        return .{ .kind = kind, .data = a.dupe(u8, o.data) catch return null };
    }
};

/// The default branch's short name (the meta's, else main).
pub fn defaultName(gpa: Allocator, recs: []const records.Record) ![]const u8 {
    return (try remote.defaultBranch(gpa, recs))["refs/heads/".len..];
}

pub const Look = enum {
    /// `list`: a repository without a `hive/next` slot uses no policy
    list,
    /// a push: its default branch's `.hive/policy` is looked for in this repository's objects
    push,
    /// `git hive policy`, `git hive approve`: looked for, the pushes read if need be
    full,
};

/// The helper's reading of the hive's guarded branches, or null when it uses no policy.
pub fn read(ctx: *Ctx, recs: []const records.Record, look: Look) !?Reading {
    const marked = accepted.hasNextSlot(recs);
    if (look == .list and !marked) return null;
    const refs = try hive.effectiveRefs(ctx.gpa, recs);
    const l = try Local.init(ctx, recs, refs, marked or look == .full);
    const r = try compute(ctx.gpa, l.net(), recs, ctx.owner, ctx.params, try defaultName(ctx.gpa, recs), look != .list, nowMs(ctx.io));
    if (!r.st.result.on) {
        l.deinit();
        return null;
    }
    return r;
}

/// What `list` advertises: each ref's target, guarded branches at their
/// accepted tips (one the owner's override deleted left out), `hive/next/*`
/// as `refs/hive/next/*`.
pub fn advertised(gpa: Allocator, r: ?Reading, refs: []const hive.Effective) ![]const hive.Effective {
    const g = r orelse return refs;
    var out: std.ArrayList(hive.Effective) = .empty;
    // HV-199: the default branch unknown (the owner's seal contract not read): which branches the
    // policy guards isn't known either, so no branch is listed (a fetch leaves them where they were)
    const blind = g.defaultUnread();
    for (refs) |x| {
        if (blind and std.mem.startsWith(u8, x.name, "refs/heads/")) continue;
        if (std.mem.startsWith(u8, x.name, accepted.next_prefix)) {
            var y = x;
            y.name = try std.fmt.allocPrint(gpa, "refs/hive/next/{s}", .{x.name[accepted.next_prefix.len..]});
            try out.append(gpa, y);
            continue;
        }
        if (g.guarded(x.name)) |b| {
            // HV-199: where it is isn't known now: left out, so a fetch leaves it at its last known tip
            if (b.unknown != .none) continue;
            if (b.start == null) {
                try out.append(gpa, x); // no reading of it: as it is (a new branch)
                continue;
            }
            const tip = b.accepted orelse continue;
            var y = x;
            y.target = tip;
            try out.append(gpa, y);
            continue;
        }
        try out.append(gpa, x);
    }
    for (g.st.result.branches) |b| {
        const tip = b.accepted orelse continue;
        if (remote.tipOf(refs, b.ref) == null and accepted.guardedName(g.st.result, b.ref, g.default_branch) != null)
            try out.append(gpa, .{ .name = b.ref, .target = tip, .signer = @splat(0), .seq = 0 });
    }
    return out.items;
}

/// One line for `list` to say, when a guarded branch isn't where the contract has it or has candidates waiting.
pub fn sayList(r: Reading) void {
    if (r.defaultUnread()) {
        const d = r.st.result.branch(r.default_branch).?;
        warn("no branch was listed: {s}, so where the merge policy has them isn't known now. A fetch leaves them where they were: try again in a minute (git hive policy).", .{d.why});
        return;
    }
    for (r.st.result.branches) |b| {
        if (b.unknown != .none) {
            warn("{s} wasn't listed: {s} (git hive policy {s}). A fetch leaves it where it was.", .{ b.name, b.why, b.name });
            continue;
        }
        const tip = b.accepted orelse continue;
        var waiting: usize = 0;
        for (b.candidates) |c| if (!std.mem.eql(u8, c.commit, tip)) {
            waiting += 1;
        };
        const moved = if (b.raw) |raw| !std.mem.eql(u8, raw, tip) else false;
        if (!moved and waiting == 0) continue;
        if (waiting == 0) {
            progress("hive: {s} is at {s}, the newest commit that met the repository's merge policy (git hive policy {s})", .{ b.name, short(tip), b.name });
        } else progress("hive: {s} is at {s}, the newest commit that met the repository's merge policy; {d} waiting (git hive policy {s})", .{ b.name, short(tip), waiting, b.name });
    }
}

pub fn short(id: []const u8) []const u8 {
    return id[0..@min(7, id.len)];
}

// ---- signing into the seal contract ------------------------------------------------------

/// The clock, Unix ms: a seal record's seq (seals.zig), and what readers hold seqs against.
pub fn nowMs(io: Io) u64 {
    return @intCast(@max(0, @divTrunc(Io.Timestamp.now(io, .real).nanoseconds, std.time.ns_per_ms)));
}

/// A seq for this machine's seal records: Unix ms, above `mine`'s (a signer never goes back).
pub fn sealSeq(io: Io, mine: []const seals.Record) u64 {
    var top: u64 = 0;
    for (mine) |r| top = @max(top, r.entry.seq);
    return @max(nowMs(io), top + 1);
}

/// The signer's seal contract for this hive as it is now (empty when it isn't there). One it
/// can't read stops the signing: a seq picked without its lines could rank below them.
fn mySeals(ctx: *Ctx, me: Key) ![]const seals.Record {
    const st = try remote.quickRead(ctx, idOf(codes.seal, try seals.params(ctx.gpa, ctx.params, me))) orelse return &.{};
    return seals.parseState(ctx.gpa, st) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidState => fatal("your node's copy of your seal contract can't be read; nothing was signed", .{}),
    };
}

/// Signs `entries` (their seq set here) as `signer` and puts them in the signer's own seal contract; their lines.
pub fn putSealLines(ctx: *Ctx, signer: remote.Signer, entries: []seals.Entry) ![]const []const u8 {
    const gpa = ctx.gpa;
    const c = switch (ctx.source) {
        .node => |c| c,
        .dir => fatal("HIVE_STATES_DIR is read-only", .{}),
    };
    const p = try seals.params(gpa, ctx.params, signer.me);
    const had = try mySeals(ctx, signer.me);
    var seq = sealSeq(ctx.io, had);
    var lines: std.ArrayList([]const u8) = .empty;
    var recs: std.ArrayList(seals.Record) = .empty;
    try recs.appendSlice(gpa, had);
    for (entries) |*e| {
        e.seq = seq;
        seq += 1;
        const line = try signSeal(ctx, signer, p, e.*);
        try lines.append(gpa, line);
        try recs.append(gpa, seals.parseLine(gpa, line) catch fatal("Hive's keeper on your node signed something else than the seal record asked for", .{}));
    }
    const state = try seals.serialize(gpa, try seals.normalize(gpa, recs.items));
    c.put(gpa, embedded.seal.get(), p, state) catch |err| switch (err) {
        error.NodeError => fatal("your node refused your seal contract's update: {s}", .{c.lastError()}),
        error.Timeout => fatal("your node didn't take your seal contract's update in time", .{}),
        else => |e| return e,
    };
    return lines.items;
}

fn signSeal(ctx: *Ctx, signer: remote.Signer, p: []const u8, e: seals.Entry) ![]const u8 {
    const gpa = ctx.gpa;
    const c = signer.keeper orelse return seals.sign(gpa, signer.kp, p, e);
    const unsigned = try seals.formatBody(gpa, e);
    // the keeper's generic signing (DESIGN.md "Generic signing"): it doesn't ask
    const req = try std.fmt.allocPrint(gpa, "sign\n{s}\n{x}\n{s}", .{ seals.contract_type, p, unsigned });
    const line = try remote.keeperSign(c, ctx, signer.kp, req, .{ .what = "confirm Hive's question", .asks = false, .approve = "Sign" }) orelse
        fatal("Hive's keeper on your node didn't sign the seal record", .{});
    if (!std.mem.startsWith(u8, line, unsigned) or line.len != unsigned.len + 1 + records.sig_hex_len)
        fatal("Hive's keeper on your node signed something else than the seal record asked for", .{});
    return line;
}

// ---- sealing what's met ------------------------------------------------------------------

/// Whether a maintainer's machine has something to seal in `r` (`sealMet` would do something for `me`).
pub fn sealable(r: Reading, me: ?Key, owner: Key) bool {
    for (r.st.result.branches) |b| {
        if (b.step) |s| if (!s.rewrite) return true;
        if (me) |m| if (std.mem.eql(u8, &m, &owner) and ownerOwes(b, owner)) return true;
    }
    return false;
}

/// The owner's machine owes branch `b` a checkpoint (as the page's sealMet). HV-199: keepers'
/// seals and no checkpoint: the contract's branch, as at the policy's first start.
fn ownerOwes(b: accepted.Branch, owner: Key) bool {
    if (b.unknown == .no_checkpoint) return b.raw != null;
    if (b.unknown != .none) return false;
    if (b.accepted == null or b.step != null or b.why.len > 0) return false;
    const start = b.start orelse return false;
    const last: ?accepted.Sealed = if (b.chain.len > 0) b.chain[b.chain.len - 1] else null;
    if ((start.by == .owner or start.by == .override) and last == null) return false;
    if (last) |l| if (std.mem.eql(u8, &l.keeper, &owner)) return false;
    return true;
}

/// Seals each step that met the policy (only `only`'s when given; a rewrite only then), and on the
/// owner's machine writes the checkpoint, as a maintainer's page does. What it sealed, as lines to say.
pub fn sealMet(ctx: *Ctx, signer: remote.Signer, r: Reading, only: ?[]const u8) ![]const []const u8 {
    const gpa = ctx.gpa;
    var said: std.ArrayList([]const u8) = .empty;
    const is_owner = std.mem.eql(u8, &signer.me, &ctx.owner);
    // HV-199: the other guarded branches first, the default branch last: a branch's seals name a
    // policy the default branch accepted, so the owner's checkpoints of them come before it moves
    var order: std.ArrayList(accepted.Branch) = .empty;
    for (r.st.result.branches) |b| if (!std.mem.eql(u8, b.name, r.default_branch)) try order.append(gpa, b);
    for (r.st.result.branches) |b| if (std.mem.eql(u8, b.name, r.default_branch)) try order.append(gpa, b);
    for (order.items) |b| {
        if (only) |o| if (!std.mem.eql(u8, o, b.name)) continue;
        if (b.step) |step| if (!step.rewrite or only != null) {
            try sealStep(ctx, signer, b, step, only != null);
            try said.append(gpa, try std.fmt.allocPrint(gpa, "sealed {s} at {s}: it met the repository's policy", .{ b.name, short(step.commit) }));
            continue;
        };
        if (!is_owner or !ownerOwes(b, ctx.owner)) continue;
        try ownerCheckpoint(ctx, signer, r, b);
        try said.append(gpa, try std.fmt.allocPrint(gpa, "sealed {s} at {s} as its owner (a checkpoint)", .{ b.name, short(b.accepted orelse b.raw.?) }));
    }
    return said.items;
}

/// One met step: its evidence copied into a chunk, the seal, the contract's branch moved to it
/// when that's a fast-forward from where it is (or `explicit`: then the keeper may ask).
fn sealStep(ctx: *Ctx, signer: remote.Signer, b: accepted.Branch, step: accepted.Step, explicit: bool) !void {
    const gpa = ctx.gpa;
    var evidence: ?[32]u8 = null;
    if (step.verdict.items.len > 0) {
        const text = try sealcheck.write(gpa, .{ .ref = b.ref, .commit = step.commit, .base = step.base, .config = step.config }, step.items);
        const state = try chunks.buildState(gpa, text);
        const id = freenet.types.blake3(&.{state});
        progress("hive: storing the evidence {s} met…", .{short(step.commit)});
        try ctx.putChunk(&id, state);
        evidence = id;
    }
    var entries = [_]seals.Entry{.{ .kind = .seal, .ref = b.ref, .seq = 0, .commit = step.commit, .base = step.base, .config = step.config, .evidence = evidence }};
    progress("hive: sealing {s} at {s}…", .{ b.name, short(step.commit) });
    _ = try putSealLines(ctx, signer, &entries);
    // the contract's branch follows (older pages and helpers read it)
    const raw = b.raw;
    var ff = raw == null or std.mem.eql(u8, raw.?, step.base) or std.mem.eql(u8, raw.?, step.commit);
    if (!ff) ff = try remote.gitOk(ctx, &.{ "merge-base", "--is-ancestor", raw.?, step.commit });
    if (raw != null and std.mem.eql(u8, raw.?, step.commit)) return;
    if (!ff and !explicit) return;
    try moveRefs(ctx, signer, &.{.{ .name = b.ref, .target = step.commit }}, ff);
}

/// The owner's checkpoint: the chain's last step sealed by the owner, or the first policy's start;
/// and, when no key has a `hive/next` slot yet, the owner's own slot as the mark that the repository uses a policy.
fn ownerCheckpoint(ctx: *Ctx, signer: remote.Signer, r: Reading, b: accepted.Branch) !void {
    const last: ?accepted.Sealed = if (b.chain.len > 0) b.chain[b.chain.len - 1] else null;
    // HV-199: no checkpoint yet (keepers sealed, nobody checkpointed): the contract's branch
    const at = b.accepted orelse b.raw.?;
    var entries = [_]seals.Entry{if (last) |l|
        .{ .kind = .seal, .ref = b.ref, .seq = 0, .commit = l.rec.entry.commit, .base = l.rec.entry.base, .config = l.rec.entry.config, .evidence = l.rec.entry.evidence }
    else
        .{ .kind = .seal, .ref = b.ref, .seq = 0, .commit = at, .base = "", .config = r.st.result.config orelse at }};
    progress("hive: sealing {s} at {s} as its owner…", .{ b.name, short(at) });
    _ = try putSealLines(ctx, signer, &entries);
    ctx.recs = null;
    const recs = try remote.hiveRecords(ctx);
    if (!accepted.hasNextSlot(recs)) {
        const name = try std.fmt.allocPrint(ctx.gpa, "{s}{s}", .{ accepted.next_prefix, b.name });
        moveRefs(ctx, signer, &.{.{ .name = name, .target = at }}, true) catch |err| warn("couldn't mark that the repository uses a policy ({t}): Hive's page does it when you open it", .{err});
    }
}

/// Moves refs as one signed batch into the hive contract, planned from a fresh read.
fn moveRefs(ctx: *Ctx, signer: remote.Signer, moves: []const remote.RefMove, checked: bool) !void {
    const gpa = ctx.gpa;
    ctx.recs = null;
    const recs = try remote.hiveRecords(ctx);
    const refs = try hive.effectiveRefs(gpa, recs);
    switch (try remote.planRefs(gpa, recs, signer.me, moves)) {
        .full => |f| {
            warn("couldn't move {s}: the hive's refs are full ({t})", .{ remote.shortRef(moves[0].name), f.err });
            return;
        },
        .ok => |pl| {
            var checks: std.ArrayList(remote.EntryCheck) = .empty;
            for (moves) |m| try checks.append(gpa, .{ .name = m.name, .tip = remote.tipOf(refs, m.name), .checked = checked });
            const line = try signer.signRefs(ctx, pl.body, checks.items);
            try ctx.updateHive(try std.fmt.allocPrint(gpa, "{s}\n", .{line}));
            ctx.recs = null;
        },
    }
}

/// This machine's signer for a maintainer, without making a device key or saying anything: null when it isn't one.
pub fn quietSigner(ctx: *Ctx, recs: []const records.Record) ?remote.Signer {
    const kp = (remote.readDeviceKey(ctx.gpa, ctx.io, ctx.env) catch return null) orelse return null;
    const device = kp.public_key.toBytes();
    const user: ?Key = switch (ctx.source) {
        .node => |c| remote.pairedKey(c, ctx.gpa, kp) catch null,
        .dir => return null,
    };
    if (user) |u| if (remote.isKeeper(ctx.gpa, recs, ctx.owner, u)) return .{ .me = u, .kp = kp, .keeper = ctx.source.node };
    if (remote.isKeeper(ctx.gpa, recs, ctx.owner, device)) return .{ .me = device, .kp = kp };
    return null;
}

/// After a fetch (`list` read the policy): a maintainer's machine seals what met it, as their page would.
pub fn sealAfterFetch(ctx: *Ctx, r: Reading) void {
    sealAfterFetchOr(ctx, r) catch |err| warn("couldn't seal what met the repository's policy ({t}): Hive's page or the next push does", .{err});
}

fn sealAfterFetchOr(ctx: *Ctx, r: Reading) !void {
    if (!sealable(r, null, ctx.owner) and !sealable(r, ctx.owner, ctx.owner)) return;
    const recs = try remote.hiveRecords(ctx);
    const signer = quietSigner(ctx, recs) orelse return;
    if (!sealable(r, signer.me, ctx.owner)) return;
    for (try sealMet(ctx, signer, r, null)) |line| progress("hive: {s}", .{line});
}

// ---- a push to a guarded branch ----------------------------------------------------------

/// What a push said about guarded branches, after it was kept: each candidate's
/// approval signed, then the policy read again and what met it sealed.
pub fn afterPush(ctx: *Ctx, signer: remote.Signer, pushed: []const Pushed, touched_default: bool, was_on: bool) void {
    afterPushOr(ctx, signer, pushed, touched_default, was_on) catch |err| warn("the push is in, but sealing or approving it failed ({t}): Hive's page does it when a maintainer opens the repository", .{err});
}

/// A candidate a push moved: the branch git asked for, and the commit.
pub const Pushed = struct { ref: []const u8, commit: []const u8 };

fn afterPushOr(ctx: *Ctx, signer: remote.Signer, pushed: []const Pushed, touched_default: bool, was_on: bool) !void {
    const gpa = ctx.gpa;
    if (pushed.len > 0) {
        const entries = try gpa.alloc(seals.Entry, pushed.len);
        for (pushed, entries) |p, *e| e.* = .{ .kind = .approve, .ref = p.ref, .seq = 0, .commit = p.commit };
        progress("hive: signing your approval of what you pushed…", .{});
        _ = try putSealLines(ctx, signer, entries);
    }
    if (!was_on and !touched_default and pushed.len == 0) return;
    ctx.recs = null;
    const recs = try remote.hiveRecords(ctx);
    const r = try read(ctx, recs, .push) orelse return;
    for (pushed) |p| {
        const b = r.guarded(p.ref) orelse continue;
        const tip = b.accepted orelse continue;
        if (std.mem.eql(u8, tip, p.commit)) continue; // met: sealed below
        const cand = for (b.candidates) |c| {
            if (std.mem.eql(u8, c.commit, p.commit)) break c;
        } else null;
        const words: []const u8 = if (cand) |c|
            (if (c.why.len > 0) c.why else if (c.words.len > 0) try std.mem.join(gpa, ", ", c.words) else "the evidence on the network now")
        else
            "a newer candidate is waiting";
        warn("{s} stays at {s} until this meets the repository's policy: {s}. Follow it: git hive policy {s}", .{ b.name, short(tip), words, b.name });
    }
    for (try sealMet(ctx, signer, r, null)) |line| progress("hive: {s}", .{line});
}

// ---- git hive policy, git hive approve ---------------------------------------------------

const policy_usage = "usage: git hive policy [<branch>] [--seal] [<remote>]";
const approve_usage = "usage: git hive approve <branch> [<commit>] [<remote>]";

/// A command's clone and remote: its context.
fn open(gpa: Allocator, io: Io, env: *std.process.Environ.Map, given: ?[]const u8) !*Ctx {
    if (env.get("HIVE_STATES_DIR") != null) fatal("HIVE_STATES_DIR is read-only: this needs your node", .{});
    const genv = try gpa.create(std.process.Environ.Map);
    genv.* = try env.clone(gpa);
    const git_dir = blk: {
        const r = try programs.run(gpa, io, .{ .argv = &.{ "git", "rev-parse", "--absolute-git-dir" }, .environ_map = genv });
        if (!r.term.success()) fatal("not in a git repository: run it in a clone of the repository (git clone hive://<owner>/<name>)", .{});
        break :blk std.mem.trim(u8, r.stdout, " \r\n");
    };
    try genv.put("GIT_DIR", git_dir);
    const remotes = try compact.listRemotes(gpa, io, genv);
    const name = switch (try compact.pickRemote(gpa, remotes, given)) {
        .use => |n| n,
        .picked => |n| blk: {
            compact.sayPicked(remotes, n);
            break :blk n;
        },
        .refuse => |why| fatal("{s}", .{why}),
    };
    const where = remote.parseUrl(compact.urlOf(remotes, name).?) catch unreachable;
    const params = records.hiveParams(gpa, where.owner, where.name) catch fatal("that remote's hive name isn't one", .{});
    const client = try gpa.create(freenet.client.Client);
    client.* = try remote.connectNode(gpa, io, genv);
    const ctx = try gpa.create(Ctx);
    ctx.* = .{ .gpa = gpa, .io = io, .env = genv, .remote = name, .params = params, .owner = where.owner, .name = where.name, .source = .{ .node = client } };
    return ctx;
}

fn isRemoteArg(gpa: Allocator, io: Io, env: *std.process.Environ.Map, arg: []const u8) bool {
    const r = programs.run(gpa, io, .{ .argv = &.{ "git", "config", "--get", std.fmt.allocPrint(gpa, "remote.{s}.url", .{arg}) catch return false }, .environ_map = env }) catch return false;
    return r.term.success() and std.mem.startsWith(u8, std.mem.trim(u8, r.stdout, " \r\n"), "hive://");
}

/// `git hive policy [<branch>] [--seal] [<remote>]`: each guarded branch's accepted tip, how it
/// got there, the candidates and what they miss. `--seal`: seals the branch's met step now (a
/// rewrite too: the keeper may ask about moving the branch back).
pub fn policyCommand(gpa: Allocator, io: Io, env: *std.process.Environ.Map, args: []const []const u8) !void {
    var branch: ?[]const u8 = null;
    var remote_name: ?[]const u8 = null;
    var seal = false;
    for (args) |a| {
        if (std.mem.eql(u8, a, "--seal")) {
            seal = true;
        } else if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            std.debug.print("{s}\n", .{policy_usage});
            return;
        } else if (std.mem.startsWith(u8, a, "-")) {
            fatal("{s}", .{policy_usage});
        } else if (branch == null and !isRemoteArg(gpa, io, env, a)) {
            branch = a;
        } else if (remote_name == null) {
            remote_name = a;
        } else fatal("{s}", .{policy_usage});
    }
    if (seal and branch == null) fatal("--seal seals one branch: git hive policy <branch> --seal", .{});
    const ctx = try open(gpa, io, env, remote_name);
    const recs = try remote.hiveRecords(ctx);
    progress("hive: reading the repository's merge policy, its seals and evidence…", .{});
    const r = try read(ctx, recs, .full) orelse {
        std.debug.print("{s} has no merge policy: no .hive/policy on its default branch, {s}.\n", .{ ctx.name, try defaultName(gpa, recs) });
        return;
    };
    var out: std.ArrayList(u8) = .empty;
    try describe(gpa, &out, r, branch);
    std.debug.print("{s}", .{out.items});
    if (seal) {
        const signer = try remote.chooseSigner(ctx, recs, false) orelse fatal("only a maintainer of the repository seals", .{});
        const b = r.st.result.branch(branch.?) orelse fatal("{s} isn't a branch the policy guards", .{branch.?});
        if (b.step == null) fatal("nothing of {s}'s met the policy and waits to be sealed", .{b.name});
        for (try sealMet(ctx, signer, r, b.name)) |line| progress("hive: {s}", .{line});
    }
}

/// The text `git hive policy` prints (and MCP's repo tool shows).
pub fn describe(gpa: Allocator, out: *std.ArrayList(u8), r: Reading, only: ?[]const u8) !void {
    const res = r.st.result;
    if (r.defaultUnread()) {
        try out.appendSlice(gpa, "Merge policy: unknown now (the default branch's place couldn't be read)\n");
    } else if (res.file) |f| {
        try out.print(gpa, "Merge policy: .hive/policy at {s} (the default branch's accepted tip)\n", .{short(res.config.?)});
        if (f.problems.len > 0) try out.print(gpa, "  it has {d} problem{s}: the strictest rule guards every path\n", .{ f.problems.len, if (f.problems.len == 1) "" else "s" });
    } else try out.appendSlice(gpa, "Merge policy: none at the default branch's accepted tip now (the policy was taken out): the branches stay where it left them\n");
    var any = false;
    for (res.branches) |b| {
        if (only) |o| if (!std.mem.eql(u8, o, b.name)) continue;
        any = true;
        try out.print(gpa, "\n{s}\n", .{b.name});
        // HV-199: where it is isn't known now (stale, never wrong)
        if (b.unknown != .none) {
            try out.print(gpa, "  unknown now: {s}\n", .{b.why});
            if (b.unknown == .unread) try out.appendSlice(gpa, "  Hive lists no branch until it's read: try again in a minute\n");
            if (b.raw) |raw| try out.print(gpa, "  in the repository's contract: {s} (older Hive versions show this)\n", .{short(raw)});
            continue;
        }
        const start = b.start orelse {
            try out.appendSlice(gpa, "  no such branch yet\n");
            continue;
        };
        const tip = b.accepted orelse {
            try out.appendSlice(gpa, "  deleted by the owner's override\n");
            continue;
        };
        try out.print(gpa, "  accepted tip: {s}", .{tip});
        if (b.step != null and std.mem.eql(u8, b.step.?.commit, tip)) {
            try out.appendSlice(gpa, " (met the policy now, not sealed yet)\n");
        } else if (b.chain.len > 0) {
            try out.print(gpa, " (sealed by {s})\n", .{try keyShort(gpa, b.chain[b.chain.len - 1].keeper)});
        } else if (start.by == .override) {
            try out.print(gpa, " (the owner's override{s})\n", .{try overrideNote(gpa, start.rec)});
        } else try out.print(gpa, " ({s})\n", .{switch (start.by) {
            .owner => "sealed by the owner",
            .override => unreachable,
            .quorum => "sealed by a quorum of maintainers",
            .seals => "a base enough maintainers sealed steps from, before any checkpoint",
            .bootstrap => "where the branch was when the policy came in",
        }});
        if (b.raw) |raw| if (!std.mem.eql(u8, raw, tip)) {
            var direct = false;
            for (b.candidates) |c| if (std.mem.eql(u8, c.commit, raw)) for (c.from) |f| {
                if (f.kind == .direct) direct = true;
            };
            try out.print(gpa, "  in the repository's contract: {s} (older Hive versions show this{s})\n", .{ short(raw), if (direct) ": it was moved there directly, by an earlier version of Hive or a key outside the policy" else "" });
        };
        if (b.why.len > 0) try out.print(gpa, "  stops short: {s}\n", .{b.why});
        for (b.candidates) |c| {
            if (std.mem.eql(u8, c.commit, tip)) continue;
            var from: std.ArrayList(u8) = .empty;
            for (c.from, 0..) |f, i| try from.print(gpa, "{s}{s}{s}", .{ if (i > 0) ", " else "", try keyShort(gpa, f.signer), if (f.kind == .direct) " (moved the branch directly)" else "" });
            try out.print(gpa, "  waiting: {s} from {s}{s}\n", .{ short(c.commit), from.items, if (c.rewrite) ", rewrites the branch" else "" });
            if (c.why.len > 0) {
                try out.print(gpa, "    can't be judged: {s}\n", .{c.why});
            } else if (c.picked) |p| {
                if (!std.mem.eql(u8, p, c.commit)) try out.print(gpa, "    {s} of it met the policy\n", .{short(p)});
            }
            if (c.verdict) |v| if (!v.met) for (c.words) |w| try out.print(gpa, "    needs {s}\n", .{w});
        }
    }
    if (!any) if (only) |o| try out.print(gpa, "\n{s} isn't a branch the policy guards\n", .{o});
}

/// ", <time>: “<reason>”" for an override's record (seq as Unix ms, the reason as text), each part only when it reads.
fn overrideNote(gpa: Allocator, rec: ?seals.Record) ![]const u8 {
    const r = rec orelse return "";
    var out: std.ArrayList(u8) = .empty;
    const ms = r.entry.seq;
    if (ms > 1_000_000_000_000 and ms < 100_000_000_000_000) {
        const es: std.time.epoch.EpochSeconds = .{ .secs = ms / 1000 };
        const day = es.getEpochDay().calculateYearDay();
        const md = day.calculateMonthDay();
        try out.print(gpa, ", {d}-{d:0>2}-{d:0>2}", .{ day.year, md.month.numeric(), md.day_index + 1 });
    }
    if (r.entry.reason.len > 0) {
        const D = std.base64.standard.Decoder;
        if (D.calcSizeForSlice(r.entry.reason)) |n| {
            const text = try gpa.alloc(u8, n);
            if (D.decode(text, r.entry.reason)) |_| {
                if (std.unicode.utf8ValidateSlice(text)) try out.print(gpa, ": \u{201C}{s}\u{201D}", .{text});
            } else |_| {}
        } else |_| {}
    }
    return out.items;
}

fn keyShort(gpa: Allocator, k: Key) ![]const u8 {
    var b58: [64]u8 = undefined;
    const t = freenet.types.encodeBase58(&b58, &k);
    return std.fmt.allocPrint(gpa, "{s}…", .{t[0..@min(8, t.len)]});
}

/// `git hive approve <branch> [<commit>] [<remote>]`: a maintainer's approval of `<commit>` (the
/// branch's one waiting candidate when not given) for `<branch>`, in their seal contract; then
/// what it made met is sealed.
pub fn approveCommand(gpa: Allocator, io: Io, env: *std.process.Environ.Map, args: []const []const u8) !void {
    var words: std.ArrayList([]const u8) = .empty;
    for (args) |a| {
        if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            std.debug.print("{s}\n", .{approve_usage});
            return;
        }
        if (std.mem.startsWith(u8, a, "-")) fatal("{s}", .{approve_usage});
        try words.append(gpa, a);
    }
    if (words.items.len == 0 or words.items.len > 3) fatal("{s}", .{approve_usage});
    const branch = words.items[0];
    var commit_arg: ?[]const u8 = null;
    var remote_name: ?[]const u8 = null;
    if (words.items.len == 3) {
        commit_arg = words.items[1];
        remote_name = words.items[2];
    } else if (words.items.len == 2) {
        if (isRemoteArg(gpa, io, env, words.items[1])) remote_name = words.items[1] else commit_arg = words.items[1];
    }
    const ctx = try open(gpa, io, env, remote_name);
    const recs = try remote.hiveRecords(ctx);
    const signer = try remote.chooseSigner(ctx, recs, false) orelse fatal("only the repository's owner or a maintainer approves a merge", .{});
    const r = try read(ctx, recs, .full) orelse fatal("{s} has no merge policy: nothing to approve", .{ctx.name});
    const b = r.st.result.branch(branch) orelse fatal("{s} isn't a branch the policy guards", .{branch});
    const commit = if (commit_arg) |c| try resolveCommit(ctx, c) else blk: {
        var only: ?[]const u8 = null;
        for (b.candidates) |c| {
            if (b.accepted != null and std.mem.eql(u8, c.commit, b.accepted.?)) continue;
            if (only != null) fatal("{s} has more than one candidate waiting: name the commit (git hive policy {s} lists them)", .{ branch, branch });
            only = c.commit;
        }
        break :blk only orelse fatal("{s} has no candidate waiting: name the commit to approve", .{branch});
    };
    var entries = [_]seals.Entry{.{ .kind = .approve, .ref = b.ref, .seq = 0, .commit = commit }};
    _ = try putSealLines(ctx, signer, &entries);
    progress("hive: approved {s} for {s}", .{ short(commit), branch });
    ctx.recs = null;
    const again = try read(ctx, try remote.hiveRecords(ctx), .full) orelse return;
    for (try sealMet(ctx, signer, again, null)) |line| progress("hive: {s}", .{line});
    if (again.st.result.branch(branch)) |nb| if (nb.accepted) |tip| if (!std.mem.eql(u8, tip, commit)) {
        for (nb.candidates) |c| if (std.mem.eql(u8, c.commit, commit) and c.words.len > 0)
            progress("hive: {s} still needs {s}", .{ short(commit), try std.mem.join(gpa, ", ", c.words) });
    };
}

/// A commit named on the command line: this repository's, or a full id.
fn resolveCommit(ctx: *Ctx, arg: []const u8) ![]const u8 {
    if (try remote.gitTry(ctx, &.{ "rev-parse", "--verify", "--quiet", try std.fmt.allocPrint(ctx.gpa, "{s}^{{commit}}", .{arg}) })) |out| return remote.trimLine(out);
    if ((arg.len == 40 or arg.len == 64) and seals.isLowerHex(arg)) return arg;
    fatal("{s} isn't a commit here: fetch first, or give its full id", .{arg});
}

test "HV-199: list leaves out a guarded branch whose place isn't known; with the owner's seals unread, every branch" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const c0 = records.repeat("a", 40);
    const c1 = records.repeat("b", 40);
    const refs = [_]hive.Effective{
        .{ .name = "refs/heads/main", .target = c1, .signer = @splat(1), .seq = 2 },
        .{ .name = "refs/heads/release/1", .target = c1, .signer = @splat(1), .seq = 2 },
        .{ .name = "refs/heads/topic", .target = c1, .signer = @splat(1), .seq = 2 },
        .{ .name = "refs/tags/v1", .target = c0, .signer = @splat(1), .seq = 1 },
    };
    var branches = [_]accepted.Branch{
        .{ .name = "main", .ref = "refs/heads/main", .raw = c1, .accepted = c0, .start = .{ .commit = c0, .by = .owner, .keeper = @splat(1) } },
        .{ .name = "release/1", .ref = "refs/heads/release/1", .raw = c1, .unknown = .no_checkpoint, .why = "no checkpoint yet" },
    };
    var r: Reading = .{ .st = .{ .reader = undefined, .result = .{ .on = true, .file = try policy.parse(a, "branches: main release/*\nrule *\n"), .branches = &branches } }, .default_branch = "main" };
    var names: std.ArrayList([]const u8) = .empty;
    for (try advertised(a, r, &refs)) |x| try names.append(a, try std.fmt.allocPrint(a, "{s} {s}", .{ x.name, x.target[0..1] }));
    try std.testing.expectEqualStrings("refs/heads/main a,refs/heads/topic b,refs/tags/v1 a", try std.mem.join(a, ",", names.items));
    // the owner's seal contract unread: the default branch unknown, so which are guarded isn't known: tags only
    branches[0] = .{ .name = "main", .ref = "refs/heads/main", .raw = c1, .unknown = .unread, .why = "the owner's seal contract couldn't be read" };
    r.st.result.branches = branches[0..1];
    names.clearRetainingCapacity();
    for (try advertised(a, r, &refs)) |x| try names.append(a, x.name);
    try std.testing.expectEqualStrings("refs/tags/v1", try std.mem.join(a, ",", names.items));
}
