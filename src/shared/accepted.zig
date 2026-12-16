//! The accepted tip of a repository's guarded branches (HV-191 step 4): what
//! every up-to-date reader takes as the branch, worked out from public data
//! alone. The Zig twin of web/accepted.js (`HiveAccepted.compute`, step 3b),
//! for the git helper (`list`, `push`, `git hive policy`), `git hive mcp` and
//! hive-runner. The design is HV-191's task file ("Design", section 4);
//! DESIGN.md "The accepted tip".
//!
//!   1. Start: the newest checkpoint of the branch (a seal or override in the
//!      owner's seal contract, or the same step sealed by a quorum of keepers:
//!      `quorumNeed`). Without one and without any seal: the contract's branch
//!      (the bootstrap: today's trust, once). Without one but with seals: a
//!      base a quorum sealed steps from, never one keeper's (HV-199); else the
//!      branch is unknown (`Unknown.no_checkpoint`).
//!   2. Seals after it: each step checked from its own evidence copy and what's
//!      live of it (sealcheck.check, `Input.live`: newer results, withdrawn
//!      approvals); a step that doesn't check ends the chain there. Of
//!      the commits reached, one another was reached through never wins: the
//!      tip is the newest end of the seals (HV-199), and only ends that don't
//!      build on each other (forks) are told apart by their last seal's seq.
//!   3. Live candidates: every maintainer's `hive/next/<branch>` slot, and the
//!      contract's branch when it isn't the sealed tip (a direct move by an
//!      earlier Hive or a key outside the policy). Judged by policy.verdict
//!      against the sealed tip with the evidence on the network now; the newest
//!      one met is the accepted tip.
//!
//! A seal record's seq is its signer's clock (Unix ms, seals.zig): a record
//! more than `max_ahead_ms` ahead of the reader's clock (`Input.now_ms`) is
//! left out until it isn't.
//!
//! Stale, never wrong: whatever can't be read or checked leaves the branch at
//! the last tip that could, and says why. A seal contract that didn't answer
//! is unread, not empty (HV-199): the owner's leaves every branch unknown
//! (`Unknown.unread`), for the caller to keep what it had. Pure apart from `Io` (the caller's
//! reads: git objects, seal, ci and profile contracts, evidence chunks), so
//! the tests below run it over objects and contracts held in memory.
//!
//! One difference from the page: `Input.look_for_policy` false (the helper's
//! `list`) takes a repository without any `hive/next/*` slot as using no
//! policy without reading its default branch's files. The answer is the
//! page's in every case but one: an owner's first checkpoint whose mark (the
//! owner's hive/next slot) couldn't be signed. Pushes and the other readers
//! look.

const std = @import("std");
const records = @import("records");
const hive = @import("hive");
const policy = @import("policy");
const seals = @import("seals");
const sealcheck = @import("sealcheck");
const runs = @import("runs");
const ci = @import("ci");

const Allocator = std.mem.Allocator;
pub const Key = records.Key;

/// The candidates' refs: `refs/heads/hive/next/<branch>`, one slot per maintainer.
pub const next_prefix = "refs/heads/" ++ policy.next_prefix;
/// Commits a candidate is walked back to the accepted tip, at most (HV-13's proof limit).
pub const max_walk = 2000;
/// Seals followed per branch, at most (64 a keeper, the owner and 32 keepers).
pub const max_edges = 64 * 33;
/// How far ahead of the reader's clock a seal record's seq may be and still count: a day.
pub const max_ahead_ms: u64 = 24 * 60 * 60 * 1000;

// ---- what the caller reads ---------------------------------------------------------------

pub const ObjectKind = enum { commit, tree, blob, tag };
pub const Object = struct { kind: ObjectKind, data: []const u8 };

/// A line of a listed runner's `ci` contract.
pub const RunLine = struct { runner: Key, rec: runs.Record };

/// A runner's owner when its card and their profile name each other (the
/// two-way link), with the two profiles' lines a seal copies; null owner: not linked.
pub const Owned = struct { runner: Key, owner: ?Key = null, lines: []const sealcheck.Item = &.{} };

/// The caller's reads. Each returns what it found; null (or nothing) when it
/// isn't there or can't be read now: the answer is then stale, never wrong.
pub const Io = struct {
    ctx: *anyopaque,
    /// a git object by its id (40 or 64 lowercase hex)
    object: *const fn (ctx: *anyopaque, a: Allocator, id: []const u8) anyerror!?Object,
    /// a maintainer's `seal` contract, its records; null when it wasn't read
    seals: *const fn (ctx: *anyopaque, a: Allocator, keeper: Key) anyerror!?[]const seals.Record,
    /// an evidence chunk's state by its id, as the node gives it (sealcheck.check checks it's that chunk)
    evidence: *const fn (ctx: *anyopaque, a: Allocator, id: [32]u8) anyerror!?[]const u8,
    /// every line of these runners' `ci` contracts
    runs: *const fn (ctx: *anyopaque, a: Allocator, listed: []const Key) anyerror![]const RunLine,
    /// these runners' owners, linked both ways
    owners: *const fn (ctx: *anyopaque, a: Allocator, runners: []const Key) anyerror![]const Owned,
    /// seals checked before (a cache the caller keeps: a checked seal never changes)
    recall: ?*const fn (ctx: *anyopaque, key: []const u8) ?bool = null,
    remember: ?*const fn (ctx: *anyopaque, key: []const u8, ok: bool) void = null,
};

pub const Input = struct {
    owner: Key,
    /// the owner and the keepers not retired (hive.zig's meta)
    maintainers: []const Key,
    /// the default branch's short name ("main")
    default_branch: []const u8,
    /// the hive contract's records (normalized)
    records: []const records.Record,
    /// the hive's params (owner key ‖ name)
    hive_params: []const u8,
    io: Io,
    /// the reader's clock, Unix ms: seal records further ahead than `max_ahead_ms` don't count
    now_ms: u64,
    /// read the default branch's `.hive/policy` when no hive/next slot says the repository uses one
    look_for_policy: bool = true,
};

// ---- what it gives -----------------------------------------------------------------------

pub const By = enum {
    /// a seal in the owner's own contract
    owner,
    /// the owner's override
    override,
    /// the same step sealed by enough keepers
    quorum,
    /// no checkpoint: a base enough keepers sealed steps from (HV-199: never one keeper's word)
    seals,
    /// no seal at all: the contract's branch, trusted once
    bootstrap,
};

/// Why a branch has no reading (HV-199): stale, never wrong; the caller keeps what it had.
pub const Unknown = enum {
    none,
    /// a seal contract it needs couldn't be read (no answer in time, or not a state this reader
    /// takes): the owner's, or with no seal seen any maintainer's (theirs could be there)
    unread,
    /// keepers sealed steps, but there's no checkpoint yet and no base enough of them agree on:
    /// the owner's page or helper makes the first one (`Branch.raw` is what it would take)
    no_checkpoint,
};

/// Evidence chunks a reading may fail to get (none there, too big) before it stops asking: a
/// keeper's seals naming chunks that aren't there can't make every reader wait 8 s for each.
pub const max_evidence_misses = 16;

pub const Start = struct { commit: ?[]const u8, by: By, keeper: Key, rec: ?seals.Record = null };

/// A seal and whose contract it's in.
pub const Sealed = struct { keeper: Key, rec: seals.Record };

/// The policy and job file at a commit.
pub const Config = struct {
    commit: []const u8,
    /// null: no `.hive/policy` there
    file: ?policy.File,
    ci_file: ?ci.File,
    /// the valid job file's jobs (what `jobs: all` means) and listed runners
    jobs: []const []const u8,
    listed: []const Key,
};

/// What a maintainer could seal now: the step from the sealed tip to a met candidate.
pub const Step = struct {
    base: []const u8,
    commit: []const u8,
    config: []const u8,
    verdict: policy.Verdict,
    /// what the seal's evidence copies
    items: []const sealcheck.Item,
    rewrite: bool,
    paths: []const []const u8,
};

pub const From = struct {
    signer: Key,
    kind: enum { next, direct },
    seq: u64,
};

pub const Candidate = struct {
    commit: []const u8,
    from: []const From,
    met: bool = false,
    verdict: ?policy.Verdict = null,
    /// what it lacks, in words (policy.missingWords)
    words: []const []const u8 = &.{},
    /// it doesn't descend from the sealed tip
    rewrite: bool = false,
    /// why it couldn't be judged
    why: []const u8 = "",
    /// the commit of its line that met the policy (itself, or one before it with evidence of its own)
    picked: ?[]const u8 = null,
};

pub const Branch = struct {
    name: []const u8,
    ref: []const u8,
    /// the contract's target, and who moved it there
    raw: ?[]const u8 = null,
    raw_signer: ?Key = null,
    /// what readers take as the branch; null: none (no such branch, or deleted by the owner's override)
    accepted: ?[]const u8 = null,
    start: ?Start = null,
    /// the end of the checked seal chain
    sealed: ?[]const u8 = null,
    chain: []const Sealed = &.{},
    step: ?Step = null,
    candidates: []const Candidate = &.{},
    /// why it stops short, when something couldn't be read or checked
    why: []const u8 = "",
    /// the policy it's guarded by now (the default branch's accepted tip's)
    cfg: ?Config = null,
    /// no reading at all, and why (HV-199): `accepted` is null, and isn't a deletion
    unknown: Unknown = .none,
};

pub const Approval = struct { ref: []const u8, keeper: Key, commit: []const u8, rec: seals.Record };

pub const Result = struct {
    /// the repository uses a policy (a hive/next slot, or a `.hive/policy` on its default branch)
    on: bool = false,
    /// its default branch's `.hive/policy` couldn't be read to tell (`look_for_policy`)
    unknown: bool = false,
    /// the policy at the default branch's accepted tip (null: none)
    file: ?policy.File = null,
    /// where that is
    config: ?[]const u8 = null,
    ci_jobs: []const []const u8 = &.{},
    listed: []const Key = &.{},
    branches: []Branch = &.{},
    approvals: []const Approval = &.{},
    /// the maintainers whose seal contracts couldn't be read (HV-199): their seals, approvals and
    /// withdrawals aren't seen; the owner's among them leaves every branch unknown
    unread: []const Key = &.{},

    pub fn branch(r: Result, name: []const u8) ?*const Branch {
        for (r.branches) |*b| if (std.mem.eql(u8, b.name, name)) return b;
        return null;
    }
};

// ---- the work ----------------------------------------------------------------------------

const Unread = error{Unread};

fn isZeros(s: []const u8) bool {
    return seals.isZeros(s);
}

fn hexKey(a: Allocator, k: Key) ![]const u8 {
    return a.dupe(u8, &std.fmt.bytesToHex(k, .lower));
}

fn hasKey(list: []const Key, k: Key) bool {
    for (list) |x| if (std.mem.eql(u8, &x, &k)) return true;
    return false;
}

fn lessText(_: void, x: []const u8, y: []const u8) bool {
    return std.mem.lessThan(u8, x, y);
}

/// A commit's tree and parents (hex).
const Commit = struct { tree: []const u8, parents: []const []const u8 };

fn parseCommit(a: Allocator, data: []const u8) !Commit {
    var tree: ?[]const u8 = null;
    var parents: std.ArrayList([]const u8) = .empty;
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) break;
        if (std.mem.startsWith(u8, line, "tree ")) tree = line[5..];
        if (std.mem.startsWith(u8, line, "parent ")) try parents.append(a, line[7..]);
    }
    return .{ .tree = tree orelse return error.InvalidObject, .parents = parents.items };
}

/// A tree's entry by name: its mode and id (hex).
const TreeEntry = struct { mode: []const u8, id: []const u8 };

pub const File = struct { binary: bool, text: []const u8 };

const Reader = struct {
    a: Allocator,
    in: Input,
    io: Io,
    maintainers: []const Key,
    maintainers_hex: []const []const u8,
    /// object id length in bytes: from the first commit read
    id_len: usize = 20,
    commits: std.StringHashMapUnmanaged(Commit) = .empty,
    configs: std.StringHashMapUnmanaged(?Config) = .empty,
    checks: std.StringHashMapUnmanaged(SealCheck) = .empty,
    sigs: std.StringHashMapUnmanaged(bool) = .empty,
    sealed_by: std.AutoHashMapUnmanaged(Key, []const seals.Record) = .empty,
    runs_cache: std.StringHashMapUnmanaged([]const RunLine) = .empty,
    owners_cache: std.StringHashMapUnmanaged([]const Owned) = .empty,
    approvals: std.ArrayList(Approval) = .empty,
    default_chain: std.StringHashMapUnmanaged(void) = .empty,
    /// maintainers whose seal contracts weren't read
    unread: std.ArrayList(Key) = .empty,
    /// evidence chunks asked for that weren't there or were too big (`max_evidence_misses`)
    evidence_misses: usize = 0,

    fn ownerUnread(r: *Reader) bool {
        return hasKey(r.unread.items, r.in.owner);
    }

    fn object(r: *Reader, id: []const u8) !?Object {
        return r.io.object(r.io.ctx, r.a, id);
    }

    fn commit(r: *Reader, id: []const u8) !Commit {
        if (r.commits.get(id)) |c| return c;
        const o = try r.object(id) orelse return error.Unread;
        if (o.kind != .commit) return error.Unread;
        const c = parseCommit(r.a, o.data) catch return error.Unread;
        r.id_len = c.tree.len / 2;
        try r.commits.put(r.a, try r.a.dupe(u8, id), c);
        return c;
    }

    fn tree(r: *Reader, id: []const u8) ![]const u8 {
        const o = try r.object(id) orelse return error.Unread;
        if (o.kind != .tree) return error.Unread;
        return o.data;
    }

    /// The entry `name` of tree `id`, or null.
    fn entryOf(r: *Reader, id: []const u8, name: []const u8) !?TreeEntry {
        const data = try r.tree(id);
        const hl = id.len / 2;
        var i: usize = 0;
        while (i < data.len) {
            const sp = std.mem.indexOfScalarPos(u8, data, i, ' ') orelse return error.Unread;
            const nul = std.mem.indexOfScalarPos(u8, data, sp + 1, 0) orelse return error.Unread;
            if (nul + 1 + hl > data.len) return error.Unread;
            if (std.mem.eql(u8, data[sp + 1 .. nul], name))
                return .{ .mode = data[i..sp], .id = try std.fmt.allocPrint(r.a, "{x}", .{data[nul + 1 .. nul + 1 + hl]}) };
            i = nul + 1 + hl;
        }
        return null;
    }

    /// The file at `path` in `commit_id`, or null when it has none (a folder there, a link, nothing).
    fn fileAt(r: *Reader, commit_id: []const u8, path: []const u8) !?File {
        const c = try r.commit(commit_id);
        var at = c.tree;
        var parts = std.mem.splitScalar(u8, path, '/');
        while (parts.next()) |part| {
            const e = try r.entryOf(at, part) orelse return null;
            if (parts.peek() == null) {
                if (std.mem.eql(u8, e.mode, "40000") or std.mem.eql(u8, e.mode, "160000")) return null;
                const o = try r.object(e.id) orelse return error.Unread;
                if (o.kind != .blob) return null;
                return .{ .binary = std.mem.indexOfScalar(u8, o.data, 0) != null, .text = o.data };
            }
            if (!std.mem.eql(u8, e.mode, "40000")) return null;
            at = e.id;
        }
        return null;
    }

    const Walk = struct { found: bool, chain: []const []const u8 = &.{}, over: bool = false };

    /// From `tip` back to `base`: `chain` the first-parent commits from `tip`
    /// (first) down to but not including `base`, when `base` is on that line;
    /// `found` whether `base` is an ancestor by any parent; `over` when the walk
    /// stopped at `max_walk` commits before it could tell.
    fn walkTo(r: *Reader, tip: []const u8, base: []const u8) !Walk {
        if (std.mem.eql(u8, tip, base)) return .{ .found = true };
        var chain: std.ArrayList([]const u8) = .empty;
        var id: ?[]const u8 = tip;
        var on_line = false;
        var i: usize = 0;
        while (i < max_walk) : (i += 1) {
            const cur = id orelse break;
            if (std.mem.eql(u8, cur, base)) {
                on_line = true;
                break;
            }
            try chain.append(r.a, cur);
            const c = try r.commit(cur);
            id = if (c.parents.len > 0) c.parents[0] else null;
        }
        if (on_line) return .{ .found = true, .chain = chain.items };
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        try seen.put(r.a, tip, {});
        var queue: std.ArrayList([]const u8) = .empty;
        try queue.append(r.a, tip);
        var head: usize = 0;
        while (head < queue.items.len) {
            if (seen.count() > max_walk) return .{ .found = false, .over = true };
            const c = try r.commit(queue.items[head]);
            head += 1;
            for (c.parents) |p| {
                if (std.mem.eql(u8, p, base)) return .{ .found = true };
                if (!seen.contains(p)) {
                    try seen.put(r.a, p, {});
                    try queue.append(r.a, p);
                }
            }
        }
        return .{ .found = false };
    }

    /// The policy and job file at `commit_id`; null when they can't be read.
    fn configOf(r: *Reader, commit_id: []const u8) !?Config {
        if (r.configs.get(commit_id)) |c| return c;
        const got: ?Config = r.configAt(commit_id) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => null,
        };
        try r.configs.put(r.a, commit_id, got);
        return got;
    }

    fn configAt(r: *Reader, commit_id: []const u8) !Config {
        const pf = try r.fileAt(commit_id, policy.path);
        const cf = try r.fileAt(commit_id, ci.path);
        const file: ?policy.File = if (pf) |f| try policy.parse(r.a, if (f.binary) "\x00" else f.text) else null;
        const cfile: ?ci.File = if (cf) |f| (if (f.binary) null else try ci.parse(r.a, f.text)) else null;
        var jobs: std.ArrayList([]const u8) = .empty;
        var listed: std.ArrayList(Key) = .empty;
        if (cfile) |x| if (x.valid()) {
            for (x.jobs) |j| try jobs.append(r.a, j.name);
            for (x.runners) |k| try listed.append(r.a, k.key);
        };
        return .{ .commit = commit_id, .file = file, .ci_file = cfile, .jobs = jobs.items, .listed = listed.items };
    }

    const Change = struct { paths: []const []const u8 = &.{}, rewrite: bool = false, chain: []const []const u8 = &.{}, why: []const u8 = "" };

    fn readTree(ctx: *const anyopaque, id: []const u8) anyerror!?[]const u8 {
        const r: *Reader = @ptrCast(@alignCast(@constCast(ctx)));
        const hex = try std.fmt.allocPrint(r.a, "{x}", .{id});
        const o = try r.object(hex) orelse return null;
        return if (o.kind == .tree) o.data else null;
    }

    /// The change `base` (null: none) → `commit_id`: its paths and whether it rewrites, or why not.
    fn changeOf(r: *Reader, base: ?[]const u8, commit_id: []const u8) !Change {
        const w: Walk = if (base) |b| (r.walkTo(commit_id, b) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .why = "part of its history isn't on the network" },
        }) else .{ .found = true };
        if (w.over) return .{ .why = try std.fmt.allocPrint(r.a, "it is more than {d} commits from the accepted tip", .{max_walk}) };
        const new_tree = (r.commit(commit_id) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .why = "part of its history isn't on the network" },
        }).tree;
        const old_tree: ?[]const u8 = if (base) |b| (r.commit(b) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .why = "part of its history isn't on the network" },
        }).tree else null;
        var old_raw: ?[]u8 = null;
        if (old_tree) |t| {
            old_raw = try r.a.alloc(u8, t.len / 2);
            _ = std.fmt.hexToBytes(old_raw.?, t) catch return .{ .why = "part of its files isn't on the network" };
        }
        const new_raw = try r.a.alloc(u8, new_tree.len / 2);
        _ = std.fmt.hexToBytes(new_raw, new_tree) catch return .{ .why = "part of its files isn't on the network" };
        const diff = policy.changedPaths(r.a, .{ .ctx = r, .readFn = readTree }, new_raw.len, old_raw, new_raw) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return .{ .why = "part of its files isn't on the network" },
        };
        if (diff.missing != null) return .{ .why = "part of its files isn't on the network" };
        return .{ .paths = diff.paths, .rewrite = !w.found, .chain = w.chain };
    }

    fn recordsOf(r: *Reader, k: Key) []const seals.Record {
        return r.sealed_by.get(k) orelse &.{};
    }

    fn sealParams(r: *Reader, k: Key) ![]const u8 {
        return seals.params(r.a, r.in.hive_params, k);
    }

    /// A seal record's signature (kept for the run).
    fn verified(r: *Reader, k: Key, rec: seals.Record) !bool {
        const key = try std.fmt.allocPrint(r.a, "sig {x} {s}", .{ &k, rec.line });
        if (r.sigs.get(key)) |ok| return ok;
        const ok = try seals.verify(r.a, try r.sealParams(k), rec);
        try r.sigs.put(r.a, key, ok);
        return ok;
    }

    fn runsFor(r: *Reader, listed: []const Key) ![]const RunLine {
        const key = try keysKey(r.a, listed);
        if (r.runs_cache.get(key)) |x| return x;
        const got: []const RunLine = if (listed.len == 0) &.{} else r.io.runs(r.io.ctx, r.a, listed) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => &.{},
        };
        try r.runs_cache.put(r.a, key, got);
        return got;
    }

    fn ownersFor(r: *Reader, runners: []const Key) ![]const Owned {
        const key = try keysKey(r.a, runners);
        if (r.owners_cache.get(key)) |x| return x;
        const got: []const Owned = if (runners.len == 0) &.{} else r.io.owners(r.io.ctx, r.a, runners) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => &.{},
        };
        try r.owners_cache.put(r.a, key, got);
        return got;
    }

    fn ownerOf(owners: []const Owned, k: Key) ?Owned {
        for (owners) |o| if (std.mem.eql(u8, &o.runner, &k)) return o;
        return null;
    }

    const Judged = struct { verdict: policy.Verdict, words: []const []const u8, items: []const sealcheck.Item };

    /// A candidate's verdict against its base under `cfg`, with the evidence on the network now.
    fn judge(r: *Reader, ref: []const u8, commit_id: []const u8, cfg: Config, change: Change) !Judged {
        const all = try r.runsFor(cfg.listed);
        const owners = try r.ownersFor(cfg.listed);
        // per run (runner, job, platform) the newest line
        var newest: std.StringArrayHashMapUnmanaged(RunLine) = .empty;
        var with_runs: std.ArrayList(Key) = .empty;
        for (all) |x| {
            if (!std.mem.eql(u8, x.rec.run.commit, commit_id)) continue;
            if (!hasKey(with_runs.items, x.runner)) try with_runs.append(r.a, x.runner);
            const id = try std.fmt.allocPrint(r.a, "{x} {s}", .{ &x.runner, x.rec.runId() });
            const g = try newest.getOrPut(r.a, id);
            if (!g.found_existing or runs.before(x.rec, g.value_ptr.rec)) g.value_ptr.* = x;
        }
        var endorsers: std.ArrayList([]const u8) = .empty;
        var items: std.ArrayList(sealcheck.Item) = .empty;
        // what a seal copies, in the page's order: the runs, the approvals, the profiles linking runners to owners
        for (newest.values()) |x| try items.append(r.a, .{ .kind = .run, .key = x.runner, .line = x.rec.line });
        for (r.approvals.items) |ap| {
            if (!std.mem.eql(u8, ap.ref, ref) or !std.mem.eql(u8, ap.commit, commit_id)) continue;
            try endorsers.append(r.a, try hexKey(r.a, ap.keeper));
            try items.append(r.a, .{ .kind = .approve, .key = ap.keeper, .line = ap.rec.line });
        }
        var runners: std.ArrayList(policy.Runner) = .empty;
        for (cfg.listed) |k| {
            const o = ownerOf(owners, k);
            try runners.append(r.a, .{ .key = try hexKey(r.a, k), .listed = true, .owner = if (o) |x| (if (x.owner) |ok| try hexKey(r.a, ok) else null) else null });
        }
        var run_list: std.ArrayList(policy.Run) = .empty;
        for (newest.values()) |x| try run_list.append(r.a, .{ .runner = try hexKey(r.a, x.runner), .job = x.rec.run.job, .platform = x.rec.run.platform, .status = @tagName(x.rec.run.status) });
        for (with_runs.items) |k| if (ownerOf(owners, k)) |o| try items.appendSlice(r.a, o.lines);
        const ev: policy.Evidence = .{
            .ci_jobs = cfg.jobs,
            .runners = runners.items,
            .runs = run_list.items,
            .maintainers = r.maintainers_hex,
            .endorsers = endorsers.items,
        };
        const v = try policy.verdict(r.a, cfg.file.?, change.paths, change.rewrite, ev);
        return .{ .verdict = v, .words = try policy.missingWords(r.a, v), .items = items.items };
    }

    const SealCheck = struct { ok: ?bool, why: []const u8 = "" };

    /// What the network shows now of a sealed step (sealcheck.Live, HV-199): the listed runners'
    /// lines of the commit, and every read maintainer's approve lines of the ref and commit.
    fn liveOf(r: *Reader, ref: []const u8, commit_id: []const u8, listed: []const Key) !sealcheck.Live {
        var lr: std.ArrayList(sealcheck.LiveRun) = .empty;
        for (try r.runsFor(listed)) |x| if (std.mem.eql(u8, x.rec.run.commit, commit_id)) try lr.append(r.a, .{ .runner = x.runner, .rec = x.rec });
        var la: std.ArrayList(sealcheck.LiveApproval) = .empty;
        for (r.maintainers) |k| for (r.recordsOf(k)) |rec| {
            if (rec.entry.kind != .approve or !std.mem.eql(u8, rec.entry.ref, ref) or !std.mem.eql(u8, rec.entry.commit, commit_id)) continue;
            try la.append(r.a, .{ .keeper = k, .rec = rec });
        };
        return .{ .runs = lr.items, .approvals = la.items };
    }

    /// Whether a seal holds (cached by its line, keeper, the maintainers it was checked for, the
    /// default branch's chain, and what's live of it: a newer result or a withdrawal is another check).
    fn sealHolds(r: *Reader, k: Key, rec: seals.Record, default_branch: bool) !SealCheck {
        const s = rec.entry;
        if (s.base.len == 0) return .{ .ok = false, .why = "it names no base" };
        // on the default branch the policy is the step's base's; on another guarded branch a commit the default branch accepted
        const config_ok = if (default_branch) std.mem.eql(u8, s.config, s.base) else r.default_chain.contains(s.config);
        if (!config_ok) return .{ .ok = false, .why = "its policy isn't one the default branch accepted" };
        const cfg = try r.configOf(s.config) orelse return .{ .ok = null, .why = "its policy isn't on the network" };
        const live = try r.liveOf(s.ref, s.commit, cfg.listed);

        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update(&k);
        h.update(rec.line);
        for (r.maintainers) |m| h.update(&m);
        if (default_branch) h.update("d") else {
            var keys: std.ArrayList([]const u8) = .empty;
            var it = r.default_chain.keyIterator();
            while (it.next()) |x| try keys.append(r.a, x.*);
            std.sort.pdq([]const u8, keys.items, {}, lessText);
            for (keys.items) |x| h.update(x);
        }
        // what's live, in a fixed order
        var lines: std.ArrayList([]const u8) = .empty;
        for (live.runs) |x| try lines.append(r.a, try std.fmt.allocPrint(r.a, "r {x} {s}", .{ &x.runner, x.rec.line }));
        for (live.approvals) |x| try lines.append(r.a, try std.fmt.allocPrint(r.a, "a {x} {s}", .{ &x.keeper, x.rec.line }));
        std.sort.pdq([]const u8, lines.items, {}, lessText);
        for (lines.items) |x| {
            h.update(x);
            h.update("\n");
        }
        const key = try std.fmt.allocPrint(r.a, "seal {x}", .{&h.finalResult()});
        if (r.checks.get(key)) |c| return c;
        if (r.io.recall) |f| if (f(r.io.ctx, key)) |ok| return .{ .ok = ok, .why = if (ok) "" else "it didn't hold when checked before" };
        const got = try r.sealCheck(k, rec, cfg, live);
        // kept for this reading either way: one that couldn't be checked isn't asked for again in it
        try r.checks.put(r.a, key, got);
        if (got.ok) |ok| if (r.io.remember) |f| f(r.io.ctx, key, ok);
        return got;
    }

    fn sealCheck(r: *Reader, k: Key, rec: seals.Record, cfg: Config, live: sealcheck.Live) !SealCheck {
        const s = rec.entry;
        const change = try r.changeOf(s.base, s.commit);
        if (change.why.len > 0) return .{ .ok = null, .why = change.why };
        const file = cfg.file orelse {
            // nothing guarded then: only its signature
            const sig = try r.verified(k, rec);
            return .{ .ok = sig, .why = if (sig) "" else "its signature doesn't check" };
        };
        var chunk: ?[]const u8 = null;
        if (s.evidence) |id| {
            if (r.evidence_misses >= max_evidence_misses) return .{ .ok = null, .why = "too many seals' evidence couldn't be read in this reading" };
            chunk = r.io.evidence(r.io.ctx, r.a, id) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => null,
            };
            if (chunk == null) {
                r.evidence_misses += 1;
                return .{ .ok = null, .why = "its evidence isn't on the network" };
            }
            if (chunk.?.len > sealcheck.max_state) r.evidence_misses += 1;
        }
        const res = try sealcheck.check(r.a, .{
            .hive = r.in.hive_params,
            .keeper = k,
            .seal = rec.line,
            .chunk = chunk,
            .policy = file,
            .ci_jobs = cfg.jobs,
            .listed = cfg.listed,
            .paths = change.paths,
            .rewrite = change.rewrite,
            .maintainers = r.maintainers,
            .live = live,
        });
        return .{ .ok = res.ok, .why = res.why };
    }

    /// How many keepers a quorum takes (HV-199): two at least, and the `maintainers:` of the
    /// strictest rule of each policy their seals name (each one read) and of `floor` (the policy
    /// in force: the default branch's accepted tip's, or on the default branch its owner's newest
    /// checkpoint's), so keepers can't name a looser policy than the one they'd have to meet.
    fn quorumNeed(r: *Reader, group: []const Sealed, floor: ?Config) !usize {
        var need: usize = 2;
        for (group) |x| if (try r.configOf(x.rec.entry.config)) |cfg| if (cfg.file) |f| {
            need = @max(need, (try f.strictest(r.a, .none)).maintainers);
        };
        if (floor) |cfg| if (cfg.file) |f| {
            need = @max(need, (try f.strictest(r.a, .none)).maintainers);
        };
        return need;
    }

    /// Of `group` (seals of one ref grouped by a commit), one per keeper whose signature checks and
    /// whose seal's config can be read (on the default branch: its base, as a seal of it must name).
    fn quorumOf(r: *Reader, group: []const Sealed, default_branch: bool) ![]const Sealed {
        var ok: std.ArrayList(Sealed) = .empty;
        for (group) |x| {
            if (hasKey(r.unread.items, x.keeper)) continue;
            const dup = for (ok.items) |y| {
                if (std.mem.eql(u8, &x.keeper, &y.keeper)) break true;
            } else false;
            if (dup) continue;
            if (default_branch and !std.mem.eql(u8, x.rec.entry.config, x.rec.entry.base)) continue;
            if (try r.configOf(x.rec.entry.config) == null) continue;
            if (try r.verified(x.keeper, x.rec)) try ok.append(r.a, x);
        }
        return ok.items;
    }

    const Target = struct { commit: []const u8, from: std.ArrayList(From) = .empty };

    const Met = struct {
        commit: []const u8,
        chain: []const []const u8,
        seq: u64,
        verdict: policy.Verdict,
        items: []const sealcheck.Item,
        rewrite: bool,
        paths: []const []const u8,
    };

    /// A branch's accepted tip: its start, the seals after it, then (under `cfg_now`) the live candidates.
    fn branchOf(r: *Reader, name: []const u8, is_default: bool, winners: []const hive.Effective, effective: []const hive.Effective, cfg_in: ?Config) !Branch {
        const ref = try std.fmt.allocPrint(r.a, "refs/heads/{s}", .{name});
        var b: Branch = .{ .name = name, .ref = ref };
        const raw: ?hive.Effective = for (effective) |e| {
            if (std.mem.eql(u8, e.name, ref)) break e;
        } else null;
        if (raw) |x| {
            b.raw = x.target;
            b.raw_signer = x.signer;
        }
        // the owner's seal contract unread: its checkpoints and overrides unseen, no start can be
        // trusted (HV-199): stale, never wrong; the caller keeps what it had
        if (r.ownerUnread()) {
            b.unknown = .unread;
            b.why = "the owner's seal contract couldn't be read";
            return b;
        }
        // 1. checkpoints: the owner's seals and overrides, a quorum's seals
        var all: std.ArrayList(Sealed) = .empty;
        for (r.maintainers) |k| for (r.recordsOf(k)) |rec| {
            if (!std.mem.eql(u8, rec.entry.ref, ref)) continue;
            if (rec.entry.kind == .seal or (rec.entry.kind == .override and std.mem.eql(u8, &k, &r.in.owner))) try all.append(r.a, .{ .keeper = k, .rec = rec });
        };
        var checkpoints: std.ArrayList(Sealed) = .empty;
        var owner_top: ?Sealed = null;
        var by_commit: std.StringArrayHashMapUnmanaged(std.ArrayList(Sealed)) = .empty;
        var by_base: std.StringArrayHashMapUnmanaged(std.ArrayList(Sealed)) = .empty;
        for (all.items) |x| {
            if (std.mem.eql(u8, &x.keeper, &r.in.owner)) {
                if (try r.verified(x.keeper, x.rec)) {
                    try checkpoints.append(r.a, x);
                    if (owner_top == null or seals.before(x.rec, owner_top.?.rec)) owner_top = x;
                }
                continue;
            }
            if (x.rec.entry.kind != .seal) continue;
            const g = try by_commit.getOrPut(r.a, x.rec.entry.commit);
            if (!g.found_existing) g.value_ptr.* = .empty;
            try g.value_ptr.append(r.a, x);
            if (x.rec.entry.base.len == 0) continue;
            const gb = try by_base.getOrPut(r.a, x.rec.entry.base);
            if (!gb.found_existing) gb.value_ptr.* = .empty;
            try gb.value_ptr.append(r.a, x);
        }
        // the policy a quorum must meet at least: the one in force (another guarded branch: the
        // default branch's accepted tip's; the default branch: its owner's newest checkpoint's)
        var floor: ?Config = cfg_in;
        if (is_default) if (owner_top) |t| if (!t.rec.entry.none()) {
            floor = try r.configOf(t.rec.entry.commit);
        };
        for (by_commit.values()) |group| {
            const ok = try r.quorumOf(group.items, is_default);
            if (ok.len < 2 or ok.len < try r.quorumNeed(ok, floor)) continue;
            var top = ok[0];
            for (ok[1..]) |x| if (!seals.before(top.rec, x.rec)) {
                top = x;
            };
            try checkpoints.append(r.a, top);
        }
        var top: ?Sealed = null;
        for (checkpoints.items) |x| if (top == null or !seals.before(top.?.rec, x.rec)) {
            top = x;
        };
        if (top) |t| {
            if (t.rec.entry.none()) {
                b.start = .{ .commit = null, .by = .override, .keeper = t.keeper, .rec = t.rec };
                b.why = "deleted by the owner's override";
                return b;
            }
            b.start = .{ .commit = t.rec.entry.commit, .by = if (t.rec.entry.kind == .override) .override else if (std.mem.eql(u8, &t.keeper, &r.in.owner)) .owner else .quorum, .keeper = t.keeper, .rec = t.rec };
        } else if (by_commit.count() == 0) {
            // no seal at all: the contract's branch, trusted once (the policy's beginning); not while
            // a maintainer's seals can't be seen, which may be there
            if (r.unread.items.len > 0) {
                b.unknown = .unread;
                b.why = "it has no checkpoint, and a maintainer's seal contract couldn't be read";
                return b;
            }
            if (raw) |x| {
                b.start = .{ .commit = x.target, .by = .bootstrap, .keeper = x.signer };
            } else return b; // no such branch
        } else {
            // keepers sealed steps but nobody checkpointed: a base enough of them sealed from (the
            // earliest such), never one keeper's (HV-199: one key could name any commit as a base)
            var best: ?Sealed = null;
            for (by_base.values()) |group| {
                const ok = try r.quorumOf(group.items, is_default);
                if (ok.len < 2 or ok.len < try r.quorumNeed(ok, floor)) continue;
                var oldest = ok[0];
                for (ok[1..]) |x| if (seals.before(oldest.rec, x.rec)) {
                    oldest = x;
                };
                if (best == null or seals.before(best.?.rec, oldest.rec)) best = oldest;
            }
            const s0 = best orelse {
                b.unknown = .no_checkpoint;
                b.why = "keepers sealed it, but it has no checkpoint yet: the owner's page or helper makes one";
                return b;
            };
            b.start = .{ .commit = s0.rec.entry.base, .by = .seals, .keeper = s0.keeper, .rec = s0.rec };
        }
        // 2. the seals after it, breadth first from the start: each commit reached once, by the
        // first seal from a reached commit that holds. A commit another was reached through is built
        // on, so it isn't the tip; of the ends (forks), the one whose last seal ranks first.
        var edges: std.ArrayList(Sealed) = .empty;
        for (all.items) |s| if (s.rec.entry.kind == .seal and edges.items.len < max_edges) try edges.append(r.a, s);
        const start_commit = b.start.?.commit.?;
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        try seen.put(r.a, start_commit, {});
        const Node = struct { commit: []const u8, path: []const Sealed };
        var queue: std.ArrayList(Node) = .empty;
        try queue.append(r.a, .{ .commit = start_commit, .path = &.{} });
        var head: usize = 0;
        while (head < queue.items.len) {
            const at = queue.items[head];
            head += 1;
            for (edges.items) |s| {
                if (!std.mem.eql(u8, s.rec.entry.base, at.commit) or seen.contains(s.rec.entry.commit)) continue;
                const c = try r.sealHolds(s.keeper, s.rec, is_default);
                if (c.ok != true) {
                    if (c.ok == null and b.why.len == 0) b.why = try std.fmt.allocPrint(r.a, "a seal of {s} couldn't be checked: {s}", .{ s.rec.entry.commit[0..7], c.why });
                    continue;
                }
                try seen.put(r.a, s.rec.entry.commit, {});
                try queue.append(r.a, .{ .commit = s.rec.entry.commit, .path = try std.mem.concat(r.a, Sealed, &.{ at.path, &.{s} }) });
            }
        }
        // built on: every reached commit's parent in the seals
        var built_on: std.StringHashMapUnmanaged(void) = .empty;
        for (queue.items[1..]) |n| try built_on.put(r.a, n.path[n.path.len - 1].rec.entry.base, {});
        var best_commit: []const u8 = start_commit;
        var best_path: []const Sealed = &.{};
        var best_last: ?Sealed = null;
        for (queue.items[1..]) |n| {
            if (built_on.contains(n.commit)) continue;
            const last = n.path[n.path.len - 1];
            if (best_last == null or seals.before(last.rec, best_last.?.rec)) {
                best_commit = n.commit;
                best_path = n.path;
                best_last = last;
            }
        }
        b.sealed = best_commit;
        b.chain = best_path;
        b.accepted = best_commit;

        // the default branch's policy is the one at its own sealed tip
        var cfg_now = cfg_in;
        if (is_default) {
            const got = try r.configOf(best_commit);
            if (got == null) {
                if (b.why.len == 0) b.why = "its .hive/policy isn't on the network";
                return b;
            }
            cfg_now = got.?;
        }
        b.cfg = cfg_now;
        const cfg = cfg_now orelse return b;
        if (cfg.file == null) return b;

        // 3. live candidates against the sealed tip
        var targets: std.ArrayList(Target) = .empty;
        const next_ref = try std.fmt.allocPrint(r.a, "{s}{s}", .{ next_prefix, name });
        const Add = struct {
            fn add(rr: *Reader, list: *std.ArrayList(Target), sealed: []const u8, c: []const u8, from: From) !void {
                if (isZeros(c) or std.mem.eql(u8, c, sealed)) return;
                for (list.items) |*t| if (std.mem.eql(u8, t.commit, c)) return t.from.append(rr.a, from);
                var t: Target = .{ .commit = c };
                try t.from.append(rr.a, from);
                try list.append(rr.a, t);
            }
        };
        for (winners) |w| if (std.mem.eql(u8, w.name, next_ref) and hasKey(r.maintainers, w.signer))
            try Add.add(r, &targets, best_commit, w.target, .{ .signer = w.signer, .kind = .next, .seq = w.seq });
        if (raw) |x| try Add.add(r, &targets, best_commit, x.target, .{ .signer = x.signer, .kind = .direct, .seq = x.seq });

        var cands: std.ArrayList(Candidate) = .empty;
        var met: std.ArrayList(Met) = .empty;
        const listed_runs = try r.runsFor(cfg.listed);
        for (targets.items) |t| {
            const change = try r.changeOf(best_commit, t.commit);
            var cand: Candidate = .{ .commit = t.commit, .from = t.from.items };
            if (change.why.len > 0) {
                cand.why = change.why;
                try cands.append(r.a, cand);
                continue;
            }
            // a candidate the sealed tip already holds (a slot left behind after a later step was
            // sealed) waits for nothing: judged as a rewrite it would take the branch back
            if (change.rewrite) {
                const back = r.walkTo(best_commit, t.commit) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => Walk{ .found = false },
                };
                if (back.found) continue;
            }
            cand.rewrite = change.rewrite;
            // the target, then the commits on its first-parent line that have evidence of their own
            var ids: std.ArrayList([]const u8) = .empty;
            try ids.append(r.a, t.commit);
            if (!change.rewrite and change.chain.len > 1) for (change.chain[1..]) |id| {
                const has_runs = for (listed_runs) |x| {
                    if (std.mem.eql(u8, x.rec.run.commit, id)) break true;
                } else false;
                const approved = for (r.approvals.items) |ap| {
                    if (std.mem.eql(u8, ap.ref, ref) and std.mem.eql(u8, ap.commit, id)) break true;
                } else false;
                if (has_runs or approved) try ids.append(r.a, id);
            };
            for (ids.items) |id| {
                const ch = if (std.mem.eql(u8, id, t.commit)) change else try r.changeOf(best_commit, id);
                if (ch.why.len > 0) continue;
                const j = try r.judge(ref, id, cfg, ch);
                if (std.mem.eql(u8, id, t.commit)) {
                    cand.verdict = j.verdict;
                    cand.words = j.words;
                    cand.met = j.verdict.met;
                }
                if (j.verdict.met) {
                    cand.picked = id;
                    var seq: u64 = 0;
                    for (t.from.items) |f| seq = @max(seq, f.seq);
                    try met.append(r.a, .{ .commit = id, .chain = change.chain, .seq = seq, .verdict = j.verdict, .items = j.items, .rewrite = ch.rewrite, .paths = ch.paths });
                    break;
                }
            }
            try cands.append(r.a, cand);
        }
        b.candidates = cands.items;
        if (met.items.len > 0) {
            // the newest: one built on the others wins, then the newest move, then the smaller id
            const Score = struct {
                fn of(all_met: []const Met, m: Met) usize {
                    var n: usize = 0;
                    for (all_met) |o| {
                        if (std.mem.eql(u8, o.commit, m.commit)) continue;
                        for (m.chain) |c| if (std.mem.eql(u8, c, o.commit)) {
                            n += 1;
                            break;
                        };
                    }
                    return n;
                }
            };
            var best = met.items[0];
            var best_score = Score.of(met.items, best);
            for (met.items[1..]) |m| {
                const s = Score.of(met.items, m);
                const better = s > best_score or (s == best_score and (m.seq > best.seq or (m.seq == best.seq and std.mem.lessThan(u8, m.commit, best.commit))));
                if (better) {
                    best = m;
                    best_score = s;
                }
            }
            b.accepted = best.commit;
            b.step = .{ .base = best_commit, .commit = best.commit, .config = cfg.commit, .verdict = best.verdict, .items = best.items, .rewrite = best.rewrite, .paths = best.paths };
        }
        return b;
    }
};

fn keysKey(a: Allocator, keys: []const Key) ![]const u8 {
    const hexes = try a.alloc([]const u8, keys.len);
    for (keys, hexes) |k, *h| h.* = try hexKey(a, k);
    std.sort.pdq([]const u8, hexes, {}, lessText);
    return std.mem.join(a, ",", hexes);
}

/// Every slot's winner (deletions too): per (signer, name) the highest seq.
pub fn slotWinners(a: Allocator, recs: []const records.Record) ![]const hive.Effective {
    const cands = try hive.refCandidates(a, recs); // by name, then signer, each slot's winner first
    var out: std.ArrayList(hive.Effective) = .empty;
    for (cands, 0..) |x, i| {
        if (i > 0 and std.mem.eql(u8, &cands[i - 1].signer, &x.signer) and std.mem.eql(u8, cands[i - 1].name, x.name)) continue;
        try out.append(a, .{ .name = x.name, .target = x.target, .signer = x.signer, .seq = x.seq });
    }
    return out.items;
}

/// Whether any key holds a `hive/next/*` slot: the repository uses a policy (a deleted slot still counts).
pub fn hasNextSlot(recs: []const records.Record) bool {
    for (recs) |r| switch (r.body) {
        .ref => |x| if (std.mem.startsWith(u8, x.name, next_prefix)) return true,
        .refs => |x| for (x.entries) |e| if (std.mem.startsWith(u8, e.name, next_prefix)) return true,
        else => {},
    };
    return false;
}

/// The owner and the meta's keepers (not the retired ones).
pub fn maintainersOf(a: Allocator, recs: []const records.Record, owner: Key) ![]const Key {
    var out: std.ArrayList(Key) = .empty;
    try out.append(a, owner);
    for (recs) |r| if (r.body == .meta) for (r.body.meta.keepers) |k| if (!hasKey(out.items, k)) try out.append(a, k);
    return out.items;
}

/// A reading of a repository's guarded branches, for `preview` after `compute`.
pub const State = struct {
    reader: *Reader,
    result: Result,
};

/// Works out every guarded branch's accepted tip. Use an arena: everything returned points into it.
pub fn compute(a: Allocator, in: Input) !State {
    const r = try a.create(Reader);
    var maintainers: std.ArrayList(Key) = .empty;
    for (in.maintainers) |k| if (!hasKey(maintainers.items, k)) try maintainers.append(a, k);
    const hexes = try a.alloc([]const u8, maintainers.items.len);
    for (maintainers.items, hexes) |k, *h| h.* = try hexKey(a, k);
    r.* = .{ .a = a, .in = in, .io = in.io, .maintainers = maintainers.items, .maintainers_hex = hexes };
    var out: Result = .{};

    const winners = try slotWinners(a, in.records);
    const effective = try hive.effectiveRefs(a, in.records);
    const default_ref = try std.fmt.allocPrint(a, "refs/heads/{s}", .{in.default_branch});
    const raw_default: ?hive.Effective = for (effective) |e| {
        if (std.mem.eql(u8, e.name, default_ref)) break e;
    } else null;
    var has_next = false;
    for (winners) |w| if (std.mem.startsWith(u8, w.name, next_prefix)) {
        has_next = true;
    };
    var raw_policy = false;
    if (raw_default) |d| if (!has_next) {
        if (!in.look_for_policy) return .{ .reader = r, .result = out };
        const f = r.fileAt(d.target, policy.path) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                out.unknown = true;
                return .{ .reader = r, .result = out };
            },
        };
        raw_policy = f != null;
    };
    if (!has_next and !raw_policy) return .{ .reader = r, .result = out }; // no policy, no candidates
    out.on = true;

    // each maintainer's seal records, those further ahead of this reader's clock than a day left
    // out; one that couldn't be read is unread, not empty (HV-199)
    const max_seq = in.now_ms +| max_ahead_ms;
    for (r.maintainers) |k| {
        const got = in.io.seals(in.io.ctx, a, k) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => null,
        };
        if (got) |recs| {
            var now: std.ArrayList(seals.Record) = .empty;
            for (recs) |rec| if (rec.entry.seq <= max_seq) try now.append(a, rec);
            try r.sealed_by.put(a, k, now.items);
        } else try r.unread.append(a, k);
    }
    out.unread = r.unread.items;
    // the approvals standing now: per maintainer, ref and commit, the newest line says yes
    for (r.maintainers) |k| for (try seals.standing(a, r.recordsOf(k), max_seq)) |rec|
        try r.approvals.append(a, .{ .ref = rec.entry.ref, .keeper = k, .commit = rec.entry.commit, .rec = rec });
    out.approvals = r.approvals.items;

    // the default branch first: its accepted tip holds the policy for every guarded branch
    var branches: std.ArrayList(Branch) = .empty;
    const def = try r.branchOf(in.default_branch, true, winners, effective, null);
    try branches.append(a, def);
    if (def.start) |s| if (s.commit) |c| try r.default_chain.put(a, c, {});
    for (def.chain) |s| try r.default_chain.put(a, s.rec.entry.commit, {});
    if (def.accepted) |c| try r.default_chain.put(a, c, {});
    out.config = def.accepted;
    const cfg: ?Config = if (def.accepted) |c| try r.configOf(c) else null;
    if (cfg) |x| {
        out.file = x.file;
        out.ci_jobs = x.jobs;
        out.listed = x.listed;
    }
    if (out.file) |f| {
        var names: std.ArrayList([]const u8) = .empty;
        const Names = struct {
            fn add(aa: Allocator, list: *std.ArrayList([]const u8), n: []const u8) !void {
                for (list.items) |x| if (std.mem.eql(u8, x, n)) return;
                try list.append(aa, n);
            }
        };
        for (effective) |e| if (std.mem.startsWith(u8, e.name, "refs/heads/") and !std.mem.startsWith(u8, e.name, next_prefix)) try Names.add(a, &names, e.name["refs/heads/".len..]);
        for (winners) |w| if (std.mem.startsWith(u8, w.name, next_prefix)) try Names.add(a, &names, w.name[next_prefix.len..]);
        std.sort.pdq([]const u8, names.items, {}, lessText);
        var now = cfg.?;
        now.commit = def.accepted.?;
        for (names.items) |n| {
            if (std.mem.eql(u8, n, in.default_branch) or !f.guards(n, in.default_branch)) continue;
            try branches.append(a, try r.branchOf(n, false, winners, effective, now));
        }
    }
    out.branches = branches.items;
    return .{ .reader = r, .result = out };
}

/// What a commit would need to become branch `name`'s accepted tip now (a pull request's tip, say).
pub const Preview = struct {
    /// the accepted tip has it already
    merged: bool = false,
    verdict: ?policy.Verdict = null,
    words: []const []const u8 = &.{},
    rewrite: bool = false,
    why: []const u8 = "",
    /// a candidate holds it
    waiting: ?Candidate = null,
};

/// Null when `name` isn't guarded (or has no accepted tip).
pub fn preview(st: State, name: []const u8, commit_id: []const u8) !?Preview {
    const r = st.reader;
    const b = st.result.branch(name) orelse return null;
    const accepted = b.accepted orelse return null;
    const cfg = b.cfg orelse return null;
    if (cfg.file == null) return null;
    var p: Preview = .{};
    for (b.candidates) |c| if (std.mem.eql(u8, c.commit, commit_id)) {
        p.waiting = c;
    };
    const had = std.mem.eql(u8, commit_id, accepted) or ((r.walkTo(accepted, commit_id) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => Reader.Walk{ .found = false },
    }).found);
    if (had) return .{ .merged = true };
    const change = try r.changeOf(accepted, commit_id);
    if (change.why.len > 0) {
        p.why = change.why;
        return p;
    }
    const j = try r.judge(b.ref, commit_id, cfg, change);
    p.verdict = j.verdict;
    p.words = j.words;
    p.rewrite = change.rewrite;
    return p;
}

/// A guarded branch's short name for `ref` ("refs/heads/main" → "main") when the policy guards it, else null.
pub fn guardedName(res: Result, ref: []const u8, default_branch: []const u8) ?[]const u8 {
    if (!res.on) return null;
    const f = res.file orelse return null;
    if (!std.mem.startsWith(u8, ref, "refs/heads/")) return null;
    const name = ref["refs/heads/".len..];
    return if (f.guards(name, default_branch)) name else null;
}

// ---- tests -------------------------------------------------------------------------------

const testing = std.testing;
const Ed25519 = std.crypto.sign.Ed25519;

/// Objects and contracts held in memory: a tiny repository and the network around it.
const Fake = struct {
    a: Allocator,
    objects: std.StringHashMapUnmanaged(Object) = .empty,
    seal_states: std.AutoHashMapUnmanaged(Key, []const seals.Record) = .empty,
    chunks: std.AutoHashMapUnmanaged([32]u8, []const u8) = .empty,
    run_lines: std.ArrayList(RunLine) = .empty,
    /// keys whose seal contracts don't answer
    unread: std.ArrayList(Key) = .empty,

    /// a tree's entry: name, id (hex), whether it's a folder
    const TE = struct { []const u8, []const u8, bool };

    fn put(f: *Fake, kind: ObjectKind, data: []const u8) ![]const u8 {
        var h = std.crypto.hash.Sha1.init(.{});
        h.update(try std.fmt.allocPrint(f.a, "{s} {d}\x00", .{ @tagName(kind), data.len }));
        h.update(data);
        const id = try std.fmt.allocPrint(f.a, "{x}", .{&h.finalResult()});
        try f.objects.put(f.a, id, .{ .kind = kind, .data = data });
        return id;
    }

    fn blob(f: *Fake, text: []const u8) ![]const u8 {
        return f.put(.blob, text);
    }

    /// A tree of (name, id, is_tree) entries, sorted as git sorts them here (no names that differ only by "/").
    fn treeOf(f: *Fake, entries: []const TE) ![]const u8 {
        var out: std.ArrayList(u8) = .empty;
        const sorted_entries = try f.a.dupe(TE, entries);
        std.sort.pdq(TE, sorted_entries, {}, struct {
            fn less(_: void, x: TE, y: TE) bool {
                return std.mem.lessThan(u8, x[0], y[0]);
            }
        }.less);
        for (sorted_entries) |e| {
            var raw: [20]u8 = undefined;
            _ = try std.fmt.hexToBytes(&raw, e[1]);
            try out.print(f.a, "{s} {s}\x00", .{ if (e[2]) "40000" else "100644", e[0] });
            try out.appendSlice(f.a, &raw);
        }
        return f.put(.tree, out.items);
    }

    /// A commit whose tree holds `.hive/policy`, `.hive/ci` and the files given.
    fn commitOf(f: *Fake, pol: []const u8, ci_text: []const u8, files: []const struct { []const u8, []const u8 }, parents: []const []const u8, msg: []const u8) ![]const u8 {
        const hive_dir = try f.treeOf(&.{ .{ "policy", try f.blob(pol), false }, .{ "ci", try f.blob(ci_text), false } });
        var entries: std.ArrayList(TE) = .empty;
        try entries.append(f.a, .{ ".hive", hive_dir, true });
        for (files) |x| try entries.append(f.a, .{ x[0], try f.blob(x[1]), false });
        const t = try f.treeOf(entries.items);
        var text: std.ArrayList(u8) = .empty;
        try text.print(f.a, "tree {s}\n", .{t});
        for (parents) |p| try text.print(f.a, "parent {s}\n", .{p});
        try text.print(f.a, "author Bee <bee@example.invalid> 1700000000 +0000\ncommitter Bee <bee@example.invalid> 1700000000 +0000\n\n{s}\n", .{msg});
        return f.put(.commit, text.items);
    }

    fn io(f: *Fake) Io {
        return .{ .ctx = f, .object = object, .seals = sealsOf, .evidence = evidenceOf, .runs = runsOf, .owners = ownersOf };
    }

    fn object(ctx: *anyopaque, _: Allocator, id: []const u8) anyerror!?Object {
        const f: *Fake = @ptrCast(@alignCast(ctx));
        return f.objects.get(id);
    }
    fn sealsOf(ctx: *anyopaque, _: Allocator, k: Key) anyerror!?[]const seals.Record {
        const f: *Fake = @ptrCast(@alignCast(ctx));
        if (hasKey(f.unread.items, k)) return null;
        return f.seal_states.get(k) orelse &.{};
    }

    /// A commit of these files alone (no `.hive`).
    fn plainCommit(f: *Fake, files: []const struct { []const u8, []const u8 }, parents: []const []const u8, msg: []const u8) ![]const u8 {
        var entries: std.ArrayList(TE) = .empty;
        for (files) |x| try entries.append(f.a, .{ x[0], try f.blob(x[1]), false });
        const t = try f.treeOf(entries.items);
        var text: std.ArrayList(u8) = .empty;
        try text.print(f.a, "tree {s}\n", .{t});
        for (parents) |p| try text.print(f.a, "parent {s}\n", .{p});
        try text.print(f.a, "author Bee <bee@example.invalid> 1700000000 +0000\ncommitter Bee <bee@example.invalid> 1700000000 +0000\n\n{s}\n", .{msg});
        return f.put(.commit, text.items);
    }
    fn evidenceOf(ctx: *anyopaque, _: Allocator, id: [32]u8) anyerror!?[]const u8 {
        const f: *Fake = @ptrCast(@alignCast(ctx));
        return f.chunks.get(id);
    }

    /// Puts an evidence text's chunk; its id.
    fn addEvidence(f: *Fake, text: []const u8) ![32]u8 {
        const ch = try sealcheck.chunkOf(f.a, text);
        try f.chunks.put(f.a, ch.id, ch.state);
        return ch.id;
    }
    fn runsOf(ctx: *anyopaque, _: Allocator, _: []const Key) anyerror![]const RunLine {
        const f: *Fake = @ptrCast(@alignCast(ctx));
        return f.run_lines.items;
    }
    fn ownersOf(_: *anyopaque, _: Allocator, _: []const Key) anyerror![]const Owned {
        return &.{};
    }

    fn addSeal(f: *Fake, kp: Ed25519.KeyPair, hive_params: []const u8, e: seals.Entry) !seals.Record {
        const k = kp.public_key.toBytes();
        const line = try seals.sign(f.a, kp, try seals.params(f.a, hive_params, k), e);
        const rec = try seals.parseLine(f.a, line);
        const had = f.seal_states.get(k) orelse &.{};
        try f.seal_states.put(f.a, k, try std.mem.concat(f.a, seals.Record, &.{ had, &.{rec} }));
        return rec;
    }

    fn addRun(f: *Fake, kp: Ed25519.KeyPair, hive_params: []const u8, commit_id: []const u8, status: runs.Status, seq: u64) !void {
        const k = kp.public_key.toBytes();
        const line = try runs.sign(f.a, kp, try runs.params(f.a, hive_params, k), .{ .commit = commit_id, .job = "test", .platform = "linux-x86_64", .seq = seq, .status = status, .started = if (status == .queued) 0 else 10, .ended = if (status == .queued or status == .running) 0 else 20 });
        try f.run_lines.append(f.a, .{ .runner = k, .rec = try runs.parseLine(f.a, line) });
    }
};

/// A hive's records: refs signed by `kp` (one `ref` record each).
fn refRecords(a: Allocator, kp: Ed25519.KeyPair, hive_params: []const u8, moves: []const struct { []const u8, []const u8, u64 }) ![]const records.Record {
    var out: std.ArrayList(records.Record) = .empty;
    for (moves) |m| {
        const line = try records.sign(a, kp, hive_params, .{ .ref = .{ .name = m[0], .signer = kp.public_key.toBytes(), .seq = m[2], .target = m[1] } });
        try out.append(a, try records.parseLine(a, line));
    }
    return out.items;
}

const World = struct {
    a: Allocator,
    fake: *Fake,
    owner: Ed25519.KeyPair,
    runner: Ed25519.KeyPair,
    params: []const u8,
    c0: []const u8,
    c1: []const u8,
    ci_text: []const u8,
};

fn world(a: Allocator, pol: []const u8) !World {
    const fake = try a.create(Fake);
    fake.* = .{ .a = a };
    const owner = records.testKeyPair(1);
    const runner = records.testKeyPair(7);
    const params = try records.hiveParams(a, owner.public_key.toBytes(), "hive");
    const ci_text = try std.fmt.allocPrint(a, "runners:\n  {x}  # the test runner\njob test\n  platforms: linux-x86_64\n  run: make test\n", .{&runner.public_key.toBytes()});
    const c0 = try fake.commitOf(pol, ci_text, &.{.{ "a.md", "a\n" }}, &.{}, "first");
    const c1 = try fake.commitOf(pol, ci_text, &.{.{ "a.md", "a, better\n" }}, &.{c0}, "better");
    return .{ .a = a, .fake = fake, .owner = owner, .runner = runner, .params = params, .c0 = c0, .c1 = c1, .ci_text = ci_text };
}

fn input(w: World, recs: []const records.Record) Input {
    return .{ .owner = w.owner.public_key.toBytes(), .maintainers = &.{w.owner.public_key.toBytes()}, .default_branch = "main", .records = recs, .hive_params = w.params, .io = w.fake.io(), .now_ms = test_now };
}

const policy_text = "rule *\n  passes: 1\n  maintainers: 1\n";
/// The tests' clock: their seqs (1, 2, …) are long past.
const test_now: u64 = 1_800_000_000_000;

test "no policy and no candidates: nothing guarded" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const w = try world(a, policy_text);
    // without `look_for_policy` a repository without a hive/next slot reads as using none
    const recs = try refRecords(a, w.owner, w.params, &.{.{ "refs/heads/main", w.c0, 1 }});
    var in = input(w, recs);
    in.look_for_policy = false;
    try testing.expect(!(try compute(a, in)).result.on);
    // looking, its `.hive/policy` says it does: main is the contract's (the bootstrap)
    in.look_for_policy = true;
    const st = try compute(a, in);
    try testing.expect(st.result.on);
    const b = st.result.branch("main").?;
    try testing.expectEqualStrings(w.c0, b.accepted.?);
    try testing.expectEqual(By.bootstrap, b.start.?.by);
}

test "a candidate waits for its pass, then is the accepted tip; a seal carries it after" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const w = try world(a, policy_text);
    const me = w.owner.public_key.toBytes();
    // the owner's checkpoint at c0, the candidate c1 in hive/next/main, the owner's approval of it
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 1, .commit = w.c0, .config = w.c0 });
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 2, .commit = w.c1 });
    const recs = try refRecords(a, w.owner, w.params, &.{ .{ "refs/heads/main", w.c0, 1 }, .{ "refs/heads/hive/next/main", w.c1, 1 } });
    var st = try compute(a, input(w, recs));
    var b = st.result.branch("main").?;
    try testing.expectEqual(By.owner, b.start.?.by);
    try testing.expectEqualStrings(w.c0, b.accepted.?);
    try testing.expectEqual(@as(usize, 1), b.candidates.len);
    try testing.expect(!b.candidates[0].met);
    try testing.expectEqualStrings("1 pass of every job: have 0", b.candidates[0].words[0]);
    try testing.expect(b.step == null);

    // the runner passes it: met, the step ready to seal
    try w.fake.addRun(w.runner, w.params, w.c1, .passed, 1);
    st = try compute(a, input(w, recs));
    b = st.result.branch("main").?;
    try testing.expectEqualStrings(w.c1, b.accepted.?);
    const step = b.step.?;
    try testing.expectEqualStrings(w.c0, step.base);
    try testing.expectEqual(@as(usize, 2), step.items.len); // the run and the approval

    // a keeper seals it (its evidence in a chunk), then the run ages out: the seal alone carries it
    const keeper = records.testKeyPair(2);
    const both = [_]Key{ me, keeper.public_key.toBytes() };
    var in2 = input(w, recs);
    in2.maintainers = &both;
    const text = try sealcheck.write(a, .{ .ref = "refs/heads/main", .commit = w.c1, .base = w.c0, .config = w.c0 }, step.items);
    const id = try w.fake.addEvidence(text);
    _ = try w.fake.addSeal(keeper, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 3, .commit = w.c1, .base = w.c0, .config = w.c0, .evidence = id });
    w.fake.run_lines.clearRetainingCapacity();
    st = try compute(a, in2);
    b = st.result.branch("main").?;
    try testing.expectEqual(By.owner, b.start.?.by);
    try testing.expectEqualStrings(w.c1, b.accepted.?);
    try testing.expectEqualStrings(w.c1, b.sealed.?);
    try testing.expectEqual(@as(usize, 1), b.chain.len);
    try testing.expect(b.step == null);

    // a seal whose evidence isn't on the network leaves main where it could be checked: stale, never wrong
    w.fake.chunks.clearRetainingCapacity();
    st = try compute(a, in2);
    b = st.result.branch("main").?;
    try testing.expectEqualStrings(w.c0, b.accepted.?);
    try testing.expect(std.mem.indexOf(u8, b.why, "evidence isn't on the network") != null);

    // the owner's own seal of a step is a checkpoint: no chain to check
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 4, .commit = w.c1, .base = w.c0, .config = w.c0, .evidence = id });
    st = try compute(a, in2);
    b = st.result.branch("main").?;
    try testing.expectEqualStrings(w.c1, b.accepted.?);
    try testing.expectEqual(@as(usize, 0), b.chain.len);

    // a slot left behind at c0, which the sealed tip holds: nothing waits, main stays
    const behind = try refRecords(a, w.owner, w.params, &.{ .{ "refs/heads/main", w.c1, 2 }, .{ "refs/heads/hive/next/main", w.c0, 2 } });
    var in3 = input(w, behind);
    in3.maintainers = &both;
    st = try compute(a, in3);
    b = st.result.branch("main").?;
    try testing.expectEqualStrings(w.c1, b.accepted.?);
    try testing.expectEqual(@as(usize, 0), b.candidates.len);
    try testing.expect(b.step == null);
}

test "a direct move of main by a key outside the policy is only a candidate" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const w = try world(a, policy_text);
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 1, .commit = w.c0, .config = w.c0 });
    // main moved straight to c1 (an earlier helper), the repository marked by the owner's slot
    const recs = try refRecords(a, w.owner, w.params, &.{ .{ "refs/heads/main", w.c1, 2 }, .{ "refs/heads/hive/next/main", w.c0, 1 } });
    const st = try compute(a, input(w, recs));
    const b = st.result.branch("main").?;
    try testing.expectEqualStrings(w.c1, b.raw.?);
    try testing.expectEqualStrings(w.c0, b.accepted.?);
    try testing.expectEqual(@as(usize, 1), b.candidates.len);
    try testing.expect(b.candidates[0].from[0].kind == .direct);
    // a pull request's tip it doesn't have: what it would need
    const p = (try preview(st, "main", w.c1)).?;
    try testing.expect(!p.merged and p.verdict != null and !p.verdict.?.met);
    try testing.expect((try preview(st, "main", w.c0)).?.merged);
    try testing.expectEqualStrings("main", guardedName(st.result, "refs/heads/main", "main").?);
    try testing.expect(guardedName(st.result, "refs/heads/topic", "main") == null);
}

test "the owner's override deletes a branch for readers; a rewrite needs the strictest rule" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const w = try world(a, "branches: main release/*\nrule *\n  maintainers: 1\n");
    const zeros = records.repeat("0", 40);
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 1, .commit = w.c0, .config = w.c0 });
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .override, .ref = "refs/heads/release/1", .seq = 2, .commit = zeros });
    // a rewrite candidate (c2 doesn't descend from c1): needs the strictest rule, which is maintainers 1
    const c2 = try w.fake.commitOf("branches: main release/*\nrule *\n  maintainers: 1\n", w.ci_text, &.{.{ "a.md", "other\n" }}, &.{}, "rewrite");
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 3, .commit = c2 });
    const recs = try refRecords(a, w.owner, w.params, &.{ .{ "refs/heads/main", w.c0, 1 }, .{ "refs/heads/release/1", w.c1, 1 }, .{ "refs/heads/hive/next/main", c2, 1 } });
    const st = try compute(a, input(w, recs));
    const rel = st.result.branch("release/1").?;
    try testing.expect(rel.accepted == null);
    try testing.expectEqual(By.override, rel.start.?.by);
    const b = st.result.branch("main").?;
    try testing.expectEqualStrings(c2, b.accepted.?);
    try testing.expect(b.step.?.rewrite);
    try testing.expectEqual(policy.Strict.rewrite, b.step.?.verdict.need.strict);
}

test "the tip is the end of the seals: a seal another builds on never wins by its seq; a seq a day ahead doesn't count" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pol = "rule *\n";
    const w = try world(a, pol);
    const c2 = try w.fake.commitOf(pol, w.ci_text, &.{.{ "a.md", "a, best\n" }}, &.{w.c1}, "best");
    const fork = try w.fake.commitOf(pol, w.ci_text, &.{.{ "a.md", "a fork\n" }}, &.{w.c0}, "fork");
    const k1 = records.testKeyPair(2);
    const k2 = records.testKeyPair(3);
    const keys = [_]Key{ w.owner.public_key.toBytes(), k1.public_key.toBytes(), k2.public_key.toBytes() };
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 1, .commit = w.c0, .config = w.c0 });
    // k1 seals c0 → c1 with a seq near the end of the day ahead; k2 builds on it with an ordinary one
    _ = try w.fake.addSeal(k1, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = test_now + max_ahead_ms - 5, .commit = w.c1, .base = w.c0, .config = w.c0 });
    _ = try w.fake.addSeal(k2, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 3, .commit = c2, .base = w.c1, .config = w.c1 });
    const recs = try refRecords(a, w.owner, w.params, &.{ .{ "refs/heads/main", w.c0, 1 }, .{ "refs/heads/hive/next/main", w.c0, 1 } });
    var in = input(w, recs);
    in.maintainers = &keys;
    var st = try compute(a, in);
    var b = st.result.branch("main").?;
    try testing.expectEqualStrings(c2, b.accepted.?);
    try testing.expectEqual(@as(usize, 2), b.chain.len);
    // a fork from c0, sealed further ahead than a day: left out
    _ = try w.fake.addSeal(k2, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = test_now + max_ahead_ms + 1, .commit = fork, .base = w.c0, .config = w.c0 });
    st = try compute(a, in);
    b = st.result.branch("main").?;
    try testing.expectEqualStrings(c2, b.accepted.?);
    // the next day it counts: a true fork, told apart by its last seal's seq, so it wins
    in.now_ms = test_now + 2;
    st = try compute(a, in);
    b = st.result.branch("main").?;
    try testing.expectEqualStrings(fork, b.accepted.?);
}

test "a maintainer's approvals of two commits both stand; withdrawing one leaves the other" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pol = "rule *\n  maintainers: 2\n";
    const w = try world(a, pol);
    const other = try w.fake.commitOf(pol, w.ci_text, &.{.{ "b.md", "b\n" }}, &.{w.c0}, "another pull request");
    const k1 = records.testKeyPair(2);
    const keys = [_]Key{ w.owner.public_key.toBytes(), k1.public_key.toBytes() };
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 1, .commit = w.c0, .config = w.c0 });
    // the owner's candidate c1, approved by the owner (their push) and k1, who then approves another commit too
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 2, .commit = w.c1 });
    _ = try w.fake.addSeal(k1, w.params, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 3, .commit = w.c1 });
    _ = try w.fake.addSeal(k1, w.params, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 4, .commit = other });
    const recs = try refRecords(a, w.owner, w.params, &.{ .{ "refs/heads/main", w.c0, 1 }, .{ "refs/heads/hive/next/main", w.c1, 1 } });
    var in = input(w, recs);
    in.maintainers = &keys;
    var st = try compute(a, in);
    try testing.expectEqual(@as(usize, 3), st.result.approvals.len);
    try testing.expectEqualStrings(w.c1, st.result.branch("main").?.accepted.?);
    // k1 withdraws c1 (and only c1): c1 waits again, the approval of the other commit stands
    _ = try w.fake.addSeal(k1, w.params, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 5, .commit = w.c1, .withdrawn = true });
    st = try compute(a, in);
    try testing.expectEqual(@as(usize, 2), st.result.approvals.len);
    const b = st.result.branch("main").?;
    try testing.expectEqualStrings(w.c0, b.accepted.?);
    try testing.expectEqualStrings("2 maintainers: have 1", b.candidates[0].words[0]);
}

test "HV-199: one keeper's seal never sets the start; a base a quorum sealed from does" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pol = "rule *\n";
    const w = try world(a, pol);
    const evil = try w.fake.commitOf(pol, w.ci_text, &.{.{ "a.md", "evil\n" }}, &.{}, "evil");
    const k1 = records.testKeyPair(2);
    const k2 = records.testKeyPair(3);
    const keys = [_]Key{ w.owner.public_key.toBytes(), k1.public_key.toBytes(), k2.public_key.toBytes() };
    // no checkpoint; one keeper (a leaked key, say) seals a step from a commit of its choosing, the oldest seq there is
    _ = try w.fake.addSeal(k1, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 1, .commit = evil, .base = evil, .config = evil });
    const recs = try refRecords(a, w.owner, w.params, &.{ .{ "refs/heads/main", w.c0, 1 }, .{ "refs/heads/hive/next/main", w.c0, 1 } });
    var in = input(w, recs);
    in.maintainers = &keys;
    var st = try compute(a, in);
    var b = st.result.branch("main").?;
    try testing.expect(b.accepted == null);
    try testing.expect(b.start == null);
    try testing.expectEqual(Unknown.no_checkpoint, b.unknown);
    // two keepers sealed steps from c0: that's where it starts, and their chain follows
    _ = try w.fake.addSeal(k1, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 5, .commit = w.c1, .base = w.c0, .config = w.c0 });
    _ = try w.fake.addSeal(k2, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 6, .commit = w.c1, .base = w.c0, .config = w.c0 });
    st = try compute(a, in);
    b = st.result.branch("main").?;
    try testing.expectEqual(Unknown.none, b.unknown);
    try testing.expectEqualStrings(w.c1, b.accepted.?);
    // the owner's checkpoint: from then on it starts there whatever the keepers sealed
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 7, .commit = w.c0, .config = w.c0 });
    st = try compute(a, in);
    b = st.result.branch("main").?;
    try testing.expectEqual(By.owner, b.start.?.by);
    try testing.expectEqualStrings(w.c0, b.start.?.commit.?);
}

test "HV-199: the owner's seal contract unread leaves every branch unknown, not a keeper's" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pol = policy_text;
    const w = try world(a, pol);
    const evil = try w.fake.commitOf(pol, w.ci_text, &.{.{ "a.md", "evil\n" }}, &.{}, "evil");
    const k1 = records.testKeyPair(2);
    const keys = [_]Key{ w.owner.public_key.toBytes(), k1.public_key.toBytes() };
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 2, .commit = w.c0, .config = w.c0 });
    _ = try w.fake.addSeal(k1, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 1, .commit = evil, .base = evil, .config = evil });
    const recs = try refRecords(a, w.owner, w.params, &.{ .{ "refs/heads/main", evil, 2 }, .{ "refs/heads/hive/next/main", w.c0, 1 } });
    var in = input(w, recs);
    in.maintainers = &keys;
    var st = try compute(a, in);
    try testing.expectEqualStrings(w.c0, st.result.branch("main").?.accepted.?);
    // the owner's contract doesn't answer: unknown (the caller keeps what it had), never evil
    try w.fake.unread.append(a, w.owner.public_key.toBytes());
    st = try compute(a, in);
    var b = st.result.branch("main").?;
    try testing.expect(b.accepted == null);
    try testing.expectEqual(Unknown.unread, b.unknown);
    try testing.expectEqual(@as(usize, 1), st.result.unread.len);
    // a keeper's that doesn't answer: their seals aren't seen, the owner's checkpoint still is
    w.fake.unread.clearRetainingCapacity();
    try w.fake.unread.append(a, k1.public_key.toBytes());
    st = try compute(a, in);
    b = st.result.branch("main").?;
    try testing.expectEqualStrings(w.c0, b.accepted.?);
    // with no seal seen at all and a maintainer unread, not even the bootstrap: their seals may be there
    w.fake.seal_states.clearRetainingCapacity();
    st = try compute(a, in);
    try testing.expectEqual(Unknown.unread, st.result.branch("main").?.unknown);
}

test "HV-199: two keepers can't checkpoint by naming a looser policy than the one in force" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const pol = "rule *\n  maintainers: 3\n";
    const w = try world(a, pol);
    const loose = try w.fake.plainCommit(&.{.{ "a.md", "before the policy\n" }}, &.{}, "no policy here");
    const next = try w.fake.plainCommit(&.{.{ "a.md", "theirs\n" }}, &.{loose}, "theirs");
    const k1 = records.testKeyPair(2);
    const k2 = records.testKeyPair(3);
    const keys = [_]Key{ w.owner.public_key.toBytes(), k1.public_key.toBytes(), k2.public_key.toBytes() };
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 1, .commit = w.c0, .config = w.c0 });
    // both seal a step whose config (its base) has no policy: a quorum of two would do under it
    _ = try w.fake.addSeal(k1, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 5, .commit = next, .base = loose, .config = loose });
    _ = try w.fake.addSeal(k2, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 6, .commit = next, .base = loose, .config = loose });
    const recs = try refRecords(a, w.owner, w.params, &.{ .{ "refs/heads/main", w.c0, 1 }, .{ "refs/heads/hive/next/main", w.c0, 1 } });
    var in = input(w, recs);
    in.maintainers = &keys;
    const st = try compute(a, in);
    const b = st.result.branch("main").?;
    // the owner's checkpoint's policy wants three: two keepers aren't a quorum
    try testing.expectEqual(By.owner, b.start.?.by);
    try testing.expectEqualStrings(w.c0, b.accepted.?);
}

test "HV-199: a sealed step judged with what's live: a newer failure or a withdrawal undoes it, a re-run under way doesn't" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const w = try world(a, policy_text);
    const k1 = records.testKeyPair(2);
    const keys = [_]Key{ w.owner.public_key.toBytes(), k1.public_key.toBytes() };
    _ = try w.fake.addSeal(w.owner, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 1, .commit = w.c0, .config = w.c0 });
    // k1's seal of c0 → c1 copies a pass and their own approval
    const ap = try w.fake.addSeal(k1, w.params, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 2, .commit = w.c1 });
    try w.fake.addRun(w.runner, w.params, w.c1, .passed, 1);
    const pass = w.fake.run_lines.items[0];
    const text = try sealcheck.write(a, .{ .ref = "refs/heads/main", .commit = w.c1, .base = w.c0, .config = w.c0 }, &.{
        .{ .kind = .run, .key = pass.runner, .line = pass.rec.line },
        .{ .kind = .approve, .key = k1.public_key.toBytes(), .line = ap.line },
    });
    const id = try w.fake.addEvidence(text);
    _ = try w.fake.addSeal(k1, w.params, .{ .kind = .seal, .ref = "refs/heads/main", .seq = 3, .commit = w.c1, .base = w.c0, .config = w.c0, .evidence = id });
    const recs = try refRecords(a, w.owner, w.params, &.{ .{ "refs/heads/main", w.c1, 2 }, .{ "refs/heads/hive/next/main", w.c0, 1 } });
    var in = input(w, recs);
    in.maintainers = &keys;
    var st = try compute(a, in);
    try testing.expectEqualStrings(w.c1, st.result.branch("main").?.accepted.?);
    // the runner's newer line failed it (the sealer left nothing out then, but the runner says so now)
    try w.fake.addRun(w.runner, w.params, w.c1, .failed, 2);
    st = try compute(a, in);
    var b = st.result.branch("main").?;
    try testing.expectEqualStrings(w.c0, b.sealed.?);
    // a re-run under way takes nothing away; the failure is gone from the contract
    w.fake.run_lines.items.len = 1;
    try w.fake.addRun(w.runner, w.params, w.c1, .running, 3);
    st = try compute(a, in);
    try testing.expectEqualStrings(w.c1, st.result.branch("main").?.sealed.?);
    // k1 withdraws the approval their seal copied
    _ = try w.fake.addSeal(k1, w.params, .{ .kind = .approve, .ref = "refs/heads/main", .seq = 4, .commit = w.c1, .withdrawn = true });
    st = try compute(a, in);
    b = st.result.branch("main").?;
    try testing.expectEqualStrings(w.c0, b.sealed.?);
}

test {
    _ = sealcheck;
}
