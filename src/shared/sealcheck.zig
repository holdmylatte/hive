//! A seal's evidence, and checking a seal (HV-191 step 3a). A seal (seals.zig)
//! says "the step `<base>` → `<commit>` of `<ref>` met the policy" and names a
//! `chunk` holding a copy of everything the verdict used, each item signed by
//! whoever made it, so a reader can check the step again when the runs it
//! counted have long aged out of the runners' `ci` contracts (1024 runs each,
//! DESIGN.md "Dropping"). web/seals.js (`HiveSeals.evidence`, `check`) is the
//! page's twin; both run testdata/seal_vectors.json's "evidence" and "checks".
//!
//! **The evidence** is the chunk's whole text, lines ending in '\n':
//!
//!     hive-v1 evidence
//!     step <ref> <commit> <base> <config>         the seal's own fields ("-": no base)
//!     run <runner key hex> <line>                  a line of that runner's `ci` contract (runs.zig)
//!     approve <keeper key hex> <line>              a "yes" `approve` line of that keeper's `seal` contract
//!     profile <key hex> <line>                     that key's `profile` line (profile.zig)
//!
//! The first two lines in that order, then the items sorted bytewise, each
//! once, at most `max_items` and `max_bytes` in all. Every byte is printable
//! ASCII (0x20–0x7e) or '\n', so every reader reads the same text from the
//! same bytes (every item's line is ASCII already). Every item is checked
//! alone, against the hive's params and its key: a run line verifies as
//! "hive-v1 ci <hive params ‖ runner key hex>", an approval as "hive-v1 seal
//! <hive params ‖ keeper key hex>", a profile as "hive-v1 profile <key hex>".
//! An item of a kind this reader doesn't know is skipped (`[a-z][a-z0-9-]*`
//! then a space: HV-193's reviews will be a kind of their own), so old
//! readers read new evidence; a known item that doesn't parse or verify
//! makes the evidence invalid (a sealer's mistake, not a reader's guess).
//!
//! **What a sealer copies**: every passing listed runner's newest line of
//! each job the rule needs, on every platform, for the sealed commit; the
//! approvals of that commit for that ref; the profiles that link those
//! runners to their owners both ways (the runner's card names the owner, the
//! owner's profile lists the runner), as web/profile.js `ownerOfRunner`.
//! Profiles are copied, not looked up again, so the link is the one the
//! verdict saw.
//!
//! **The chunk**: the evidence is the bytes inside a `chunk` contract's state
//! (chunks.zig `buildState`), and the seal names that state's BLAKE3, the
//! chunk's id. `check` takes the state as the node gave it and checks both,
//! so a node, a cache or a test can't hand it other evidence than the seal's.
//!
//! **Checking a seal** (`check`) needs nothing that expires: the seal's line,
//! the evidence chunk's state, the policy and the job file read at the seal's
//! `config` commit (from git), the paths the step changes (`policy.changedPaths`
//! from `base` to `commit`, from git) and whose approvals count. It verifies
//! the seal's signature, reads the evidence, matches its step with the seal's,
//! checks every item, and runs `policy.verdict` on what's left.
//!
//! What a seal proves: the runs and approvals it copies were signed; not that
//! nothing was left out. A sealer could copy a runner's "passed" and leave out
//! its later "failed" of the same commit (a flaky job re-run), or an approval
//! withdrawn since. So a reader passes what it still sees (`Input.live`, HV-199):
//! the listed runners' lines of the commit and the maintainers' approve lines
//! of it. The seal holds when its evidence meets the policy alone and still
//! does with the newer final results and withdrawals merged in; what's live
//! only takes away. Once the results have aged out of the runners' contracts,
//! the copy is all there is: then checkpoints (a seal by the owner, or by as
//! many keepers as the policy's `maintainers:`) limit what one keeper's seals
//! can do, and the owner's client judges the chain live before it copies it
//! as a checkpoint.

const std = @import("std");
const records = @import("records");
const runs = @import("runs");
const seals = @import("seals");
const policy = @import("policy");
const profile = @import("profile");
const chunks = @import("chunks");

const Allocator = std.mem.Allocator;
pub const Key = records.Key;

pub const header = "hive-v1 evidence";
/// The most bytes of an evidence chunk.
pub const max_bytes = 256 * 1024;
/// The most items (lines after the step).
pub const max_items = 1024;
/// Runners a person's profile lists that count (web/profile.js MAX_RUNNERS).
pub const max_profile_runners = 8;

pub const Step = struct {
    ref: []const u8,
    commit: []const u8,
    /// "" for none
    base: []const u8 = "",
    config: []const u8,
};

pub const Kind = enum { run, approve, profile };

/// An item to copy: its kind, whose key, and the line as its contract holds it.
pub const Item = struct { kind: Kind, key: Key, line: []const u8 };

fn stepLine(gpa: Allocator, s: Step) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "step {s} {s} {s} {s}", .{ s.ref, s.commit, if (s.base.len > 0) s.base else "-", s.config });
}

fn itemLine(gpa: Allocator, it: Item) Allocator.Error![]u8 {
    return std.fmt.allocPrint(gpa, "{s} {x} {s}", .{ @tagName(it.kind), &it.key, it.line });
}

fn lessText(_: void, x: []const u8, y: []const u8) bool {
    return std.mem.lessThan(u8, x, y);
}

/// The evidence's text: the step, then the items sorted, each once.
pub fn write(gpa: Allocator, step: Step, items: []const Item) (Allocator.Error || error{TooBig})![]u8 {
    var lines: std.ArrayList([]const u8) = .empty;
    for (items) |it| try lines.append(gpa, try itemLine(gpa, it));
    std.mem.sort([]const u8, lines.items, {}, lessText);
    var out: std.Io.Writer.Allocating = .init(gpa);
    const w = &out.writer;
    w.print("{s}\n{s}\n", .{ header, try stepLine(gpa, step) }) catch return error.OutOfMemory;
    var count: usize = 0;
    for (lines.items, 0..) |l, i| {
        if (i > 0 and std.mem.eql(u8, l, lines.items[i - 1])) continue;
        count += 1;
        w.print("{s}\n", .{l}) catch return error.OutOfMemory;
    }
    if (count > max_items or out.written().len > max_bytes) return error.TooBig;
    if (!isText(out.written())) return error.TooBig; // an item that isn't ASCII: no evidence holds it
    return out.written();
}

pub const Parsed = struct {
    step: Step,
    runs: []const struct { runner: Key, rec: runs.Record },
    approvals: []const struct { keeper: Key, rec: seals.Record },
    profiles: []const struct { key: Key, rec: profile.Record },
    /// items of kinds this reader doesn't know, skipped
    skipped: usize,
};

fn validKindWord(s: []const u8) bool {
    if (s.len == 0 or !(s[0] >= 'a' and s[0] <= 'z')) return false;
    for (s) |c| if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-')) return false;
    return true;
}

fn keyField(s: []const u8) ?Key {
    if (s.len != 64 or !seals.isLowerHex(s)) return null;
    var k: Key = undefined;
    _ = std.fmt.hexToBytes(&k, s) catch return null;
    return k;
}

/// Every byte printable ASCII or '\n'.
pub fn isText(text: []const u8) bool {
    for (text) |c| if (c != '\n' and (c < 0x20 or c > 0x7e)) return false;
    return true;
}

/// Reads an evidence text; its items' signatures aren't checked here (`check` does).
pub fn parse(gpa: Allocator, text: []const u8) (Allocator.Error || error{InvalidEvidence})!Parsed {
    if (text.len > max_bytes or text.len == 0 or text[text.len - 1] != '\n' or !isText(text)) return error.InvalidEvidence;
    var lines = std.mem.splitScalar(u8, text[0 .. text.len - 1], '\n');
    if (!std.mem.eql(u8, lines.next().?, header)) return error.InvalidEvidence;
    const step_line = lines.next() orelse return error.InvalidEvidence;
    var sw = std.mem.splitScalar(u8, step_line, ' ');
    if (!std.mem.eql(u8, sw.next().?, "step")) return error.InvalidEvidence;
    var step: Step = .{ .ref = sw.next() orelse return error.InvalidEvidence, .commit = sw.next() orelse return error.InvalidEvidence, .config = "" };
    const base = sw.next() orelse return error.InvalidEvidence;
    if (!std.mem.eql(u8, base, "-")) step.base = base;
    step.config = sw.next() orelse return error.InvalidEvidence;
    if (sw.next() != null) return error.InvalidEvidence;
    // the step's fields are a seal's
    seals.check(.{ .kind = .seal, .ref = step.ref, .seq = 1, .commit = step.commit, .base = step.base, .config = step.config }) catch return error.InvalidEvidence;
    if (!std.mem.eql(u8, try stepLine(gpa, step), step_line)) return error.InvalidEvidence;

    var out_runs: std.ArrayList(@typeInfo(@FieldType(Parsed, "runs")).pointer.child) = .empty;
    var out_approvals: std.ArrayList(@typeInfo(@FieldType(Parsed, "approvals")).pointer.child) = .empty;
    var out_profiles: std.ArrayList(@typeInfo(@FieldType(Parsed, "profiles")).pointer.child) = .empty;
    var skipped: usize = 0;
    var previous: ?[]const u8 = null;
    var count: usize = 0;
    while (lines.next()) |line| {
        count += 1;
        if (count > max_items) return error.InvalidEvidence;
        // sorted, each once: one evidence, one text, one chunk
        if (previous) |p| if (!std.mem.lessThan(u8, p, line)) return error.InvalidEvidence;
        previous = line;
        const sp = std.mem.indexOfScalar(u8, line, ' ') orelse return error.InvalidEvidence;
        if (!validKindWord(line[0..sp])) return error.InvalidEvidence;
        const kind = std.meta.stringToEnum(Kind, line[0..sp]) orelse {
            skipped += 1;
            continue;
        };
        const rest = line[sp + 1 ..];
        if (rest.len < 66 or rest[64] != ' ') return error.InvalidEvidence;
        const key = keyField(rest[0..64]) orelse return error.InvalidEvidence;
        const l = rest[65..];
        switch (kind) {
            .run => try out_runs.append(gpa, .{ .runner = key, .rec = runs.parseLine(gpa, l) catch |e| switch (e) {
                error.InvalidRecord => return error.InvalidEvidence,
                else => |x| return x,
            } }),
            .approve => {
                const rec = seals.parseLine(gpa, l) catch |e| switch (e) {
                    error.InvalidRecord => return error.InvalidEvidence,
                    else => |x| return x,
                };
                if (rec.entry.kind != .approve or rec.entry.withdrawn) return error.InvalidEvidence;
                try out_approvals.append(gpa, .{ .keeper = key, .rec = rec });
            },
            .profile => try out_profiles.append(gpa, .{ .key = key, .rec = profile.parseLine(gpa, l) catch |e| switch (e) {
                error.InvalidRecord => return error.InvalidEvidence,
                else => |x| return x,
            } }),
        }
    }
    return .{ .step = step, .runs = out_runs.items, .approvals = out_approvals.items, .profiles = out_profiles.items, .skipped = skipped };
}

// ---- checking ----------------------------------------------------------------------------

pub const Input = struct {
    /// the hive's params (owner key ‖ name)
    hive: []const u8,
    /// whose `seal` contract the seal is from
    keeper: Key,
    /// the seal's line, as the contract holds it (no '\n')
    seal: []const u8,
    /// the evidence chunk's state (the `chunk` contract's, as the node gave it), when the seal names one
    chunk: ?[]const u8 = null,
    /// `.hive/policy` at the seal's config
    policy: policy.File,
    /// `.hive/ci`'s jobs at the seal's config (what `jobs: all` means)
    ci_jobs: []const []const u8 = &.{},
    /// the runners `.hive/ci` lists at the seal's config: only they count
    listed: []const Key = &.{},
    /// the paths the step changes (policy.changedPaths, base → commit)
    paths: []const []const u8 = &.{},
    /// the commit doesn't descend from the base
    rewrite: bool = false,
    /// whose approvals count: the owner and the keepers
    maintainers: []const Key = &.{},
    /// what the network shows now, when a reader can see it (HV-199): it can only take away
    live: Live = .{},
};

/// A line of a listed runner's `ci` contract, as the network has it now.
pub const LiveRun = struct { runner: Key, rec: runs.Record };
/// A maintainer's `approve` line ("yes" or "no"), as their seal contract has it now.
pub const LiveApproval = struct { keeper: Key, rec: seals.Record };

/// What a reader sees live of a sealed step (HV-199): the listed runners' lines of the sealed
/// commit, and the maintainers' `approve` lines of the sealed ref and commit. A seal holds only
/// when its evidence meets the policy alone, and still does with these merged in: per run the
/// newest final line (passed or failed; queued and running are a re-run under way, which takes
/// nothing away until it ends), a copied approval left out when a newer line of the same
/// maintainer, ref and commit withdraws it. Live lines never add what the evidence lacked.
pub const Live = struct {
    runs: []const LiveRun = &.{},
    approvals: []const LiveApproval = &.{},
};

pub const Result = struct {
    /// the seal holds: its signature, its evidence, and the evidence meets the policy
    ok: bool,
    /// why not, in words
    why: []const u8 = "",
    /// the verdict on the evidence, when it could be read
    verdict: ?policy.Verdict = null,
    /// the seal, when its line could be read
    seal: ?seals.Entry = null,
};

fn hexKey(gpa: Allocator, k: Key) Allocator.Error![]const u8 {
    return gpa.dupe(u8, &std.fmt.bytesToHex(k, .lower));
}

fn hasKey(list: []const Key, k: Key) bool {
    for (list) |x| if (std.mem.eql(u8, &x, &k)) return true;
    return false;
}

/// A profile's about as JSON; null when it has none or it isn't an object. Read as the page's
/// JSON.parse reads it (HV-199, web/seals.js aboutOf): a key twice takes the last; bytes that
/// aren't UTF-8 (a byte-order mark too) or an escape that isn't a whole character make it none.
pub fn aboutOf(gpa: Allocator, rec: profile.Record) ?std.json.ObjectMap {
    const about = rec.profile.about;
    if (about.len == 0) return null;
    const n = std.base64.standard.Decoder.calcSizeForSlice(about) catch return null;
    const buf = gpa.alloc(u8, n) catch return null;
    std.base64.standard.Decoder.decode(buf, about) catch return null;
    return aboutText(gpa, buf);
}

/// A profile's about JSON as both readers take it (HV-199): UTF-8 or nothing, a key given twice is
/// the last (as JSON.parse), a lone surrogate escape or a byte-order mark unreadable (as web/seals.js).
pub fn aboutText(gpa: Allocator, buf: []const u8) ?std.json.ObjectMap {
    if (!std.unicode.utf8ValidateSlice(buf)) return null;
    const v = std.json.parseFromSliceLeaky(std.json.Value, gpa, buf, .{ .duplicate_field_behavior = .use_last }) catch return null;
    return if (v == .object) v.object else null;
}

fn isKeyHex(v: std.json.Value) bool {
    return v == .string and v.string.len == 64 and seals.isLowerHex(v.string);
}

/// The owner a runner's card names (its profile's `runner.owner`), or null.
pub fn cardOwner(gpa: Allocator, card: profile.Record) ?Key {
    const card_about = aboutOf(gpa, card) orelse return null;
    const c = card_about.get("runner") orelse return null;
    if (c != .object) return null;
    const ov = c.object.get("owner") orelse return null;
    if (!isKeyHex(ov)) return null;
    return keyField(ov.string).?;
}

/// Whether `person`'s profile lists `runner` among its first eight (`runners`).
pub fn listsRunner(gpa: Allocator, person: profile.Record, runner: Key) bool {
    const owner_about = aboutOf(gpa, person) orelse return false;
    const list = owner_about.get("runners") orelse return false;
    if (list != .array) return false;
    const mine = std.fmt.bytesToHex(runner, .lower);
    var seen: std.ArrayList([]const u8) = .empty;
    for (list.array.items) |x| {
        if (seen.items.len == max_profile_runners) break;
        if (!isKeyHex(x)) continue;
        const dup = for (seen.items) |s| {
            if (std.mem.eql(u8, s, x.string)) break true;
        } else false;
        if (dup) continue;
        seen.append(gpa, x.string) catch return false;
        if (std.mem.eql(u8, x.string, &mine)) return true;
    }
    return false;
}

/// The runner's owner when both profiles say so (web/profile.js ownerOfRunner):
/// its card names them, and their profile lists it among its first eight.
fn ownerOf(gpa: Allocator, profiles: std.AutoHashMapUnmanaged(Key, profile.Record), runner: Key) ?Key {
    const owner = cardOwner(gpa, profiles.get(runner) orelse return null) orelse return null;
    return if (listsRunner(gpa, profiles.get(owner) orelse return null, runner)) owner else null;
}

/// A hive's params ‖ a key: a runner's `ci` or a keeper's `seal` params (the hive's checked already).
fn keyed(gpa: Allocator, hive: []const u8, key: Key) Allocator.Error![]const u8 {
    return std.mem.concat(gpa, u8, &.{ hive, &key });
}

pub const Unwrapped = union(enum) {
    /// the bytes inside: the evidence's text, still to be parsed
    text: []const u8,
    /// its BLAKE3 isn't the id the seal names
    other_chunk,
    /// not a chunk's state
    not_a_chunk,
    /// more than evidence can be (`max_state`, or bytes inside past `max_bytes`)
    too_big,
};

/// The longest chunk state that can hold evidence: `max_bytes`, the chunk's page and the
/// archive around them. A longer one is refused before it's hashed or unpacked (HV-199).
pub const max_state = max_bytes + 64 * 1024;

/// The evidence inside the chunk state a seal names by `id`.
pub fn evidenceIn(gpa: Allocator, id: [32]u8, state: []const u8) Allocator.Error!Unwrapped {
    if (state.len > max_state) return .too_big;
    var h: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(state, &h, .{});
    if (!std.mem.eql(u8, &h, &id)) return .other_chunk;
    const bytes = chunks.checkStateUpTo(gpa, state, max_bytes) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.TooLarge => return .too_big,
        else => return .not_a_chunk,
    };
    return .{ .text = bytes };
}

/// A chunk's state for an evidence text, and its id (what a sealer puts and names).
pub fn chunkOf(gpa: Allocator, text: []const u8) Allocator.Error!struct { state: []const u8, id: [32]u8 } {
    const state = try chunks.buildState(gpa, text);
    var id: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(state, &id, .{});
    return .{ .state = state, .id = id };
}

fn bad(why: []const u8, entry: ?seals.Entry) Result {
    return .{ .ok = false, .why = why, .seal = entry };
}

/// Whether a seal holds. Use an arena: everything returned points into it.
pub fn check(gpa: Allocator, in: Input) Allocator.Error!Result {
    const rec = seals.parseLine(gpa, in.seal) catch |e| switch (e) {
        error.InvalidRecord => return bad("not a seal's line", null),
        else => |x| return x,
    };
    const s = rec.entry;
    if (s.kind != .seal) return bad("not a seal's line", null);
    const p = seals.params(gpa, in.hive, in.keeper) catch |e| switch (e) {
        error.InvalidParams => return bad("not a hive's params", s),
        else => |x| return x,
    };
    if (!try seals.verify(gpa, p, rec)) return bad("its signature doesn't check", s);

    var ev: policy.Evidence = .{ .ci_jobs = in.ci_jobs };
    var maintainers: std.ArrayList([]const u8) = .empty;
    for (in.maintainers) |k| try maintainers.append(gpa, try hexKey(gpa, k));
    ev.maintainers = maintainers.items;

    // what the evidence counts: per run (runner, job, platform) the newest line; the approvals
    var newest: std.StringArrayHashMapUnmanaged(LiveRun) = .empty;
    var approvals: std.ArrayList(LiveApproval) = .empty;
    var profiles: std.AutoHashMapUnmanaged(Key, profile.Record) = .empty;
    if (s.evidence == null) {
        if (in.chunk != null) return bad("it names no evidence, but some was given", s);
    } else {
        const state = in.chunk orelse return bad("its evidence wasn't given", s);
        const text = switch (try evidenceIn(gpa, s.evidence.?, state)) {
            .text => |x| x,
            .other_chunk => return bad("its evidence isn't the chunk it names", s),
            .not_a_chunk => return bad("its evidence isn't a chunk", s),
            .too_big => return bad("its evidence is too big", s),
        };
        const e = parse(gpa, text) catch |err| switch (err) {
            error.InvalidEvidence => return bad("its evidence isn't evidence", s),
            else => |x| return x,
        };
        const same = std.mem.eql(u8, e.step.ref, s.ref) and std.mem.eql(u8, e.step.commit, s.commit) and
            std.mem.eql(u8, e.step.base, s.base) and std.mem.eql(u8, e.step.config, s.config);
        if (!same) return bad("its evidence is another step's", s);

        // profiles first: they link runners to owners
        for (e.profiles) |x| {
            if (!try profile.verify(gpa, x.key, x.rec)) return bad("a profile in its evidence isn't signed by its key", s);
            if (profiles.contains(x.key)) return bad("its evidence has two profiles of one key", s);
            try profiles.put(gpa, x.key, x.rec);
        }

        // runs: the listed runners', of the sealed commit; per run the newest line
        for (e.runs) |x| {
            if (!try runs.verify(gpa, try keyed(gpa, in.hive, x.runner), x.rec)) return bad("a run in its evidence isn't signed by its runner", s);
            if (!std.mem.eql(u8, x.rec.run.commit, s.commit)) return bad("a run in its evidence is of another commit", s);
            if (!hasKey(in.listed, x.runner)) continue; // a runner `.hive/ci` doesn't list counts for nothing
            const id = try std.fmt.allocPrint(gpa, "{x} {s}", .{ &x.runner, x.rec.runId() });
            const g = try newest.getOrPut(gpa, id);
            if (!g.found_existing or runs.before(x.rec, g.value_ptr.rec)) g.value_ptr.* = .{ .runner = x.runner, .rec = x.rec };
        }

        // approvals of the sealed commit for the sealed ref, by those whose approvals count
        for (e.approvals) |x| {
            if (!try seals.verify(gpa, try keyed(gpa, in.hive, x.keeper), x.rec)) return bad("an approval in its evidence isn't signed by its keeper", s);
            if (!std.mem.eql(u8, x.rec.entry.ref, s.ref) or !std.mem.eql(u8, x.rec.entry.commit, s.commit)) return bad("an approval in its evidence is of another commit or branch", s);
            if (hasKey(in.maintainers, x.keeper)) try approvals.append(gpa, .{ .keeper = x.keeper, .rec = x.rec });
        }
    }
    try fill(gpa, &ev, newest.values(), approvals.items, profiles);
    const v = try policy.verdict(gpa, in.policy, in.paths, in.rewrite, ev);
    if (!v.met) return .{ .ok = false, .why = "its evidence doesn't meet the policy", .verdict = v, .seal = s };
    if (in.live.runs.len == 0 and in.live.approvals.len == 0) return .{ .ok = true, .verdict = v, .seal = s };

    // what's live can only take away: a newer final result of a run, a copied approval withdrawn since
    var now = try newest.clone(gpa);
    for (in.live.runs) |x| {
        if (x.rec.run.status != .passed and x.rec.run.status != .failed) continue;
        if (!std.mem.eql(u8, x.rec.run.commit, s.commit) or !hasKey(in.listed, x.runner)) continue;
        const id = try std.fmt.allocPrint(gpa, "{x} {s}", .{ &x.runner, x.rec.runId() });
        const g = try now.getOrPut(gpa, id);
        if (!g.found_existing or runs.before(x.rec, g.value_ptr.rec)) g.value_ptr.* = x;
    }
    var standing: std.ArrayList(LiveApproval) = .empty;
    for (approvals.items) |x| {
        var top = x.rec;
        for (in.live.approvals) |l| {
            if (!std.mem.eql(u8, &l.keeper, &x.keeper) or l.rec.entry.kind != .approve) continue;
            if (!std.mem.eql(u8, l.rec.entry.ref, s.ref) or !std.mem.eql(u8, l.rec.entry.commit, s.commit)) continue;
            if (seals.before(l.rec, top)) top = l.rec;
        }
        if (!top.entry.withdrawn) try standing.append(gpa, x);
    }
    var ev_now: policy.Evidence = .{ .ci_jobs = in.ci_jobs, .maintainers = ev.maintainers };
    try fill(gpa, &ev_now, now.values(), standing.items, profiles);
    const v_now = try policy.verdict(gpa, in.policy, in.paths, in.rewrite, ev_now);
    if (!v_now.met) return .{ .ok = false, .why = "newer results or a withdrawn approval don't meet the policy", .verdict = v_now, .seal = s };
    return .{ .ok = true, .verdict = v_now, .seal = s };
}

/// The verdict's evidence from what's counted: the runs (their runners, linked to owners by
/// the evidence's profiles) and the approvals.
fn fill(gpa: Allocator, ev: *policy.Evidence, counted: []const LiveRun, approvals: []const LiveApproval, profiles: std.AutoHashMapUnmanaged(Key, profile.Record)) Allocator.Error!void {
    var run_list: std.ArrayList(policy.Run) = .empty;
    var runner_list: std.ArrayList(policy.Runner) = .empty;
    for (counted) |x| {
        const key = try hexKey(gpa, x.runner);
        try run_list.append(gpa, .{ .runner = key, .job = x.rec.run.job, .platform = x.rec.run.platform, .status = @tagName(x.rec.run.status) });
        const known = for (runner_list.items) |r| {
            if (std.mem.eql(u8, r.key, key)) break true;
        } else false;
        if (!known) try runner_list.append(gpa, .{ .key = key, .owner = if (ownerOf(gpa, profiles, x.runner)) |o| try hexKey(gpa, o) else null });
    }
    var endorsers: std.ArrayList([]const u8) = .empty;
    for (approvals) |x| try endorsers.append(gpa, try hexKey(gpa, x.keeper));
    ev.runs = run_list.items;
    ev.runners = runner_list.items;
    ev.endorsers = endorsers.items;
}

// ---- tests -------------------------------------------------------------------------------

const testing = std.testing;
const vectors_json = @embedFile("testdata/seal_vectors.json");

const EvidenceVector = struct { name: []const u8, text: []const u8, ok: bool, skipped: usize = 0 };
const CheckVector = struct {
    name: []const u8,
    hive: []const u8,
    keeper: []const u8,
    seal: []const u8,
    /// the evidence's text: its chunk state is built from it (chunks.zig buildState)
    evidence: ?[]const u8 = null,
    /// or the chunk state itself, in hex (one that isn't a chunk, say)
    chunk: ?[]const u8 = null,
    policy: []const u8,
    ci_jobs: []const []const u8 = &.{},
    listed: []const []const u8 = &.{},
    paths: []const []const u8 = &.{},
    rewrite: bool = false,
    maintainers: []const []const u8 = &.{},
    /// "ok", or the reason it doesn't hold
    want: []const u8,
    /// policy.verdictText of the verdict, when there is one
    verdict: ?[]const []const u8 = null,
    /// what the reader sees live (HV-199)
    live_runs: []const LiveVector = &.{},
    live_approvals: []const LiveVector = &.{},
};
const LiveVector = struct { key: []const u8, line: []const u8 };
const Vectors = struct { evidence: []const EvidenceVector, checks: []const CheckVector };

/// A vector's chunk state: given in hex, or built from its text.
pub fn chunkFor(a: Allocator, text: ?[]const u8, hex: ?[]const u8) !?[]const u8 {
    if (hex) |h| {
        const out = try a.alloc(u8, h.len / 2);
        _ = try std.fmt.hexToBytes(out, h);
        return out;
    }
    return if (text) |t| (try chunkOf(a, t)).state else null;
}

fn keyOf(s: []const u8) !Key {
    return keyField(s) orelse error.TestUnexpectedResult;
}

fn keysOf(a: Allocator, list: []const []const u8) ![]const Key {
    const out = try a.alloc(Key, list.len);
    for (list, out) |s, *k| k.* = try keyOf(s);
    return out;
}

test "the shared vectors: evidence texts (web/seals.js reads them too)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const v = try std.json.parseFromSliceLeaky(Vectors, a, vectors_json, .{ .ignore_unknown_fields = true });
    try testing.expect(v.evidence.len >= 10);
    for (v.evidence) |x| {
        errdefer std.debug.print("vector: {s}\n", .{x.name});
        if (parse(a, x.text)) |e| {
            try testing.expect(x.ok);
            try testing.expectEqual(x.skipped, e.skipped);
        } else |err| switch (err) {
            error.InvalidEvidence => try testing.expect(!x.ok),
            else => |e| return e,
        }
    }
}

test "the shared vectors: whole seals checked (web/seals.js checks them too)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const v = try std.json.parseFromSliceLeaky(Vectors, a, vectors_json, .{ .ignore_unknown_fields = true });
    try testing.expect(v.checks.len >= 12);
    for (v.checks) |c| {
        errdefer std.debug.print("vector: {s}\n", .{c.name});
        const hive = try a.alloc(u8, c.hive.len / 2);
        _ = try std.fmt.hexToBytes(hive, c.hive);
        var live_runs: std.ArrayList(LiveRun) = .empty;
        for (c.live_runs) |x| try live_runs.append(a, .{ .runner = try keyOf(x.key), .rec = try runs.parseLine(a, x.line) });
        var live_aps: std.ArrayList(LiveApproval) = .empty;
        for (c.live_approvals) |x| try live_aps.append(a, .{ .keeper = try keyOf(x.key), .rec = try seals.parseLine(a, x.line) });
        const r = try check(a, .{
            .hive = hive,
            .keeper = try keyOf(c.keeper),
            .seal = c.seal,
            .chunk = try chunkFor(a, c.evidence, c.chunk),
            .policy = try policy.parse(a, c.policy),
            .ci_jobs = c.ci_jobs,
            .listed = try keysOf(a, c.listed),
            .paths = c.paths,
            .rewrite = c.rewrite,
            .maintainers = try keysOf(a, c.maintainers),
            .live = .{ .runs = live_runs.items, .approvals = live_aps.items },
        });
        try testing.expectEqualStrings(c.want, if (r.ok) "ok" else r.why);
        if (c.verdict) |want| {
            const got = try policy.verdictText(a, r.verdict orelse return error.TestUnexpectedResult);
            try testing.expectEqual(want.len, got.len);
            for (want, got) |x, y| try testing.expectEqualStrings(x, y);
        } else try testing.expect(r.verdict == null);
    }
}

test "profile JSON: a key given twice is the last; a lone surrogate or a byte-order mark is unreadable" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const k = "1111111111111111111111111111111111111111111111111111111111111111";
    const dup = aboutText(a, "{\"runner\":{\"owner\":\"2222222222222222222222222222222222222222222222222222222222222222\"},\"runner\":{\"owner\":\"" ++ k ++ "\"}}");
    try testing.expectEqualStrings(k, dup.?.get("runner").?.object.get("owner").?.string);
    try testing.expect(aboutText(a, "{\"name\":\"a\\ud800b\"}") == null);
    try testing.expect(aboutText(a, "\xef\xbb\xbf{\"name\":\"a\"}") == null);
    try testing.expect(aboutText(a, "{\"name\":\"\xff\"}") == null);
    try testing.expect(aboutText(a, "{\"name\":\"a\\ud83d\\ude00b\"}") != null);
}

test "evidence is the bytes in the chunk the seal names, and only ASCII" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const text = "hive-v1 evidence\nstep refs/heads/main " ++ records.repeat("c", 40) ++ " - " ++ records.repeat("b", 40) ++ "\n";
    const ch = try chunkOf(a, text);
    try testing.expectEqualStrings(text, (try evidenceIn(a, ch.id, ch.state)).text);
    // another chunk's id, the text itself named by its own hash, a state cut short
    const other = try chunkOf(a, text ++ "x");
    try testing.expect(try evidenceIn(a, other.id, ch.state) == .other_chunk);
    var raw_id: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(text, &raw_id, .{});
    try testing.expect(try evidenceIn(a, raw_id, text) == .not_a_chunk);
    const short = ch.state[0 .. ch.state.len - 1];
    var short_id: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(short, &short_id, .{});
    try testing.expect(try evidenceIn(a, short_id, short) == .not_a_chunk);
    // a byte past ASCII anywhere: not evidence (a page decoding it as UTF-8 would read another text)
    try testing.expectError(error.InvalidEvidence, parse(a, text ++ "cert caf\xc3\xa9\n"));
    try testing.expectError(error.InvalidEvidence, parse(a, text ++ "cert \xff\n"));
    try testing.expectError(error.InvalidEvidence, parse(a, text ++ "cert a\tb\n"));
    _ = try parse(a, text ++ "cert ~ok~\n");
}

test "write gives what parse reads: sorted, once each, the step first" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const owner = records.testKeyPair(1);
    const runner = records.testKeyPair(7);
    const hive = try records.hiveParams(a, owner.public_key.toBytes(), "hive");
    const c = records.repeat("c", 40);
    const rp = try runs.params(a, hive, runner.public_key.toBytes());
    const r1 = try runs.sign(a, runner, rp, .{ .commit = c, .job = "test", .platform = "linux-arm64", .seq = 2, .status = .passed, .started = 10, .ended = 20 });
    const r2 = try runs.sign(a, runner, rp, .{ .commit = c, .job = "lint", .platform = "linux-arm64", .seq = 3, .status = .passed, .started = 10, .ended = 20 });
    const rk = runner.public_key.toBytes();
    const step: Step = .{ .ref = "refs/heads/main", .commit = c, .base = records.repeat("b", 40), .config = records.repeat("b", 40) };
    const text = try write(a, step, &.{ .{ .kind = .run, .key = rk, .line = r1 }, .{ .kind = .run, .key = rk, .line = r2 }, .{ .kind = .run, .key = rk, .line = r1 } });
    const e = try parse(a, text);
    try testing.expectEqual(@as(usize, 2), e.runs.len);
    try testing.expectEqualStrings("lint", e.runs[0].rec.run.job); // sorted: "run <key> run <commit> lint" first
    try testing.expectEqualStrings(c, e.step.commit);
    // too many items
    var many: std.ArrayList(Item) = .empty;
    for (0..max_items + 1) |i| try many.append(a, .{ .kind = .run, .key = rk, .line = try runs.sign(a, runner, rp, .{ .commit = c, .job = "test", .platform = "linux-arm64", .seq = i + 1, .status = .queued }) });
    try testing.expectError(error.TooBig, write(a, step, many.items));
}

test {
    _ = seals;
}
