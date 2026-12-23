//! CI's exchange (HV-130 step 5; HV-118 phase 2): when a stranger's result
//! counts, a runner's global trust score, the minutes a person earns and
//! spends, and the reads both stand on. Pure functions over parsed runs, no
//! I/O: the page (step 6) and `hive-runner` (step 7) read the same contracts
//! by the same rules and give these the same inputs, so every reader gets the
//! same answers. web/exchange.js (`HiveExchange`) is the twin; both run the
//! vectors in testdata/exchange_vectors.json (tests/exchange_test.js).
//!
//! A result is a ci contract's run (runs.zig) with where it came from: the
//! hive ("<owner base58>/<name>", as runner cards' `served`), its owner, and
//! the runner. Keys are strings compared bytewise (hex in real use). A run is
//! (hive, commit, job, platform); only `passed` and `failed` say anything.
//!
//! **Same bits as the JavaScript.** The score uses only + − × ÷ and √ on f64
//! (IEEE, correctly rounded in both), its own e^−x (`expNeg`: no library exp,
//! whose last bits differ between engines), sums in one fixed order, and
//! rounds once at the end. Minutes are integers (vCPU-seconds).
//!
//! The input structs' fields are named as the vectors' JSON (and the
//! JavaScript) name them, so std.json reads the vectors straight into them.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Blake3 = std.crypto.hash.Blake3;

// ---- the rules' numbers (tunable with a site and runner update; no contract) ----

/// What a score reads (design 5's bounded neighbourhood).
pub const plan = struct {
    /// a runner's repositories read for its score
    pub const step1_repos = 8;
    /// the runners it agreed with most, read one step further
    pub const step2_runners = 4;
    /// and of each of those, its first repositories
    pub const step2_repos = 2;
    /// gets per score at most
    pub const max_gets = 120;
    /// gets at once
    pub const in_flight = 4;
    /// a repository that doesn't answer in time is left out (and named)
    pub const answer_seconds = 8;
};
/// Agreements counted per repository owner.
pub const cap_per_owner = 10;
/// Evidence an anchor has of its own, times its seed weight.
const self_anchor = 5.0;
const step2_weight = 0.5;
/// Evidence for 1 − 1/e of the way.
const scale = 20.0;
/// Wilson's 95% (z and z², each written out so both languages use the same double).
const z = 1.96;
const z2 = 3.8416;
const age_days = 30.0;
/// The balance's window.
pub const window_seconds = 90 * 86400;
/// hive-runner's `--cpus` default; a claim past 64 is 64.
const default_cpus = 2;
const max_cpus = 64;
/// HV-145: a result whose end is more than this ahead of the reader's clock earns and spends nothing.
pub const max_ahead_seconds = 86400;
/// Minutes: ci.zig's default_timeout, for a job whose file isn't known.
const default_timeout = 60;

pub const Outcome = enum { passed, failed };

pub fn outcome(status: []const u8) ?Outcome {
    if (std.mem.eql(u8, status, "passed")) return .passed;
    if (std.mem.eql(u8, status, "failed")) return .failed;
    return null;
}

pub const Result = struct {
    hive: []const u8,
    hiveOwner: []const u8 = "",
    runner: []const u8,
    commit: []const u8,
    job: []const u8,
    platform: []const u8,
    status: []const u8,
    started: i64 = 0,
    ended: i64 = 0,
    cpus: ?i64 = null,
};

/// Whether two results agree: null when they aren't the same run or one says nothing.
pub fn agree(a: Result, b: Result) ?bool {
    const eql = std.mem.eql;
    if (!eql(u8, a.hive, b.hive) or !eql(u8, a.commit, b.commit) or !eql(u8, a.job, b.job) or !eql(u8, a.platform, b.platform)) return null;
    const x = outcome(a.status) orelse return null;
    const y = outcome(b.status) orelse return null;
    return x == y;
}

/// An anchor's seed weight by how many distinct meadow owners list it.
pub fn seedWeight(owners: usize) f64 {
    return if (owners >= 3) 1 else if (owners == 2) 0.8 else if (owners == 1) 0.5 else 0;
}

/// e^(−x) for x ≥ 0 with + − × ÷ only: Taylor at x/256 (Horner, 12 terms), squared 8 times.
pub fn expNeg(x: f64) f64 {
    if (!(x > 0)) return 1;
    if (x >= 64) return 0;
    const y = x / 256;
    var t: f64 = 1;
    var k: f64 = 12;
    while (k >= 1) : (k -= 1) t = 1 - (y * t) / k;
    for (0..8) |_| t = t * t;
    return t;
}

/// Wilson's lower bound (95%) of `a` agreements in `n` comparisons; 0 for none.
pub fn wilson(a: usize, n: usize) f64 {
    if (n == 0) return 0;
    const af: f64 = @floatFromInt(a);
    const nf: f64 = @floatFromInt(n);
    const p = af / nf;
    const centre = p + z2 / (2 * nf);
    const margin = z * @sqrt((p * (1 - p)) / nf + z2 / (4 * nf * nf));
    const lb = (centre - margin) / (1 + z2 / nf);
    return if (lb > 0) lb else 0;
}

fn lessStr(a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn contains(list: []const []const u8, s: []const u8) bool {
    for (list) |x| if (std.mem.eql(u8, x, s)) return true;
    return false;
}

// ---- when a result counts (design 4) ----

pub const Open = struct { agree: u32, score: u32, platforms: ?[]const []const u8 = null };
pub const Owner = struct { runner: []const u8, owner: []const u8 };
pub const Score = struct { runner: []const u8, score: u32 };
pub const Said = struct { runner: []const u8, status: []const u8 };

pub const ConfirmInput = struct {
    /// the default branch's `runners:`
    listed: []const []const u8 = &.{},
    /// its `open:`, or null
    open: ?Open = null,
    platform: []const u8,
    hiveOwner: []const u8,
    maintainers: []const []const u8 = &.{},
    /// runners' owners, linked both ways (web/profile.js ownerOfRunner)
    owners: []const Owner = &.{},
    /// strangers' scores (`score`)
    scores: []const Score = &.{},
    /// one run's results
    results: []const Said = &.{},
};

pub const State = enum { none, confirmed, unconfirmed, disputed };
pub const Role = struct { runner: []const u8, role: []const u8 };
pub const Confirmed = struct { state: State, outcome: ?Outcome, roles: []Role };

fn lessSaid(_: void, a: Said, b: Said) bool {
    return switch (std.mem.order(u8, a.runner, b.runner)) {
        .lt => true,
        .gt => false,
        .eq => lessStr(a.status, b.status),
    };
}

fn lessRole(_: void, a: Role, b: Role) bool {
    return lessStr(a.runner, b.runner);
}

fn lookup(comptime T: type, list: []const T, runner: []const u8) ?T {
    // the last entry for a runner wins, as a JavaScript Map built from the list
    var found: ?T = null;
    for (list) |x| if (std.mem.eql(u8, x.runner, runner)) {
        found = x;
    };
    return found;
}

/// One run's results and what counts of them. Listed runners count on their
/// own (phase 1); if they disagree, disputed. Otherwise strangers count when
/// the file has `open:` for the platform: those scoring at least `score`, not
/// the repository owner's or a maintainer's, one voice per linked owner and
/// one for every unlinked runner together. `agree` voices on one side confirm
/// it; any counted voice on the other side then makes it disputed. Roles:
/// listed, counted, disputes, agrees, outvoted, ineligible, unconfirmed,
/// none (no outcome).
pub fn confirm(gpa: Allocator, input: ConfirmInput) Allocator.Error!Confirmed {
    const res = try gpa.dupe(Said, input.results);
    std.mem.sort(Said, res, {}, lessSaid);
    var roles: std.StringArrayHashMapUnmanaged([]const u8) = .empty;
    for (res) |r| if (outcome(r.status) == null) try roles.put(gpa, r.runner, "none");

    var said: std.ArrayList(Said) = .empty;
    for (res) |r| if (outcome(r.status) != null) try said.append(gpa, r);
    if (said.items.len == 0) return done(gpa, &roles, .none, null);

    var from_listed: std.ArrayList(Said) = .empty;
    var strangers: std.ArrayList(Said) = .empty;
    for (said.items) |r| try (if (contains(input.listed, r.runner)) &from_listed else &strangers).append(gpa, r);

    if (from_listed.items.len > 0) {
        const first = outcome(from_listed.items[0].status).?;
        var split = false;
        for (from_listed.items) |r| {
            try roles.put(gpa, r.runner, "listed");
            if (outcome(r.status).? != first) split = true;
        }
        if (split) {
            for (strangers.items) |r| try roles.put(gpa, r.runner, "unconfirmed");
            return done(gpa, &roles, .disputed, null);
        }
        for (strangers.items) |r| try roles.put(gpa, r.runner, if (outcome(r.status).? == first) "agrees" else "outvoted");
        return done(gpa, &roles, .confirmed, first);
    }

    const open = input.open;
    const takes = if (open) |o| (if (o.platforms) |ps| contains(ps, input.platform) else true) else false;
    if (!takes) {
        for (strangers.items) |r| try roles.put(gpa, r.runner, "unconfirmed");
        return done(gpa, &roles, .unconfirmed, null);
    }
    const o = open.?;
    const Ctx = struct {
        input: ConfirmInput,
        o: Open,
        fn ownerOf(c: @This(), runner: []const u8) []const u8 {
            return if (lookup(Owner, c.input.owners, runner)) |x| x.owner else "";
        }
        fn eligible(c: @This(), runner: []const u8) bool {
            const s = if (lookup(Score, c.input.scores, runner)) |x| x.score else 0;
            const owner = c.ownerOf(runner);
            const keeper = owner.len > 0 and (std.mem.eql(u8, owner, c.input.hiveOwner) or contains(c.input.maintainers, owner));
            return s >= c.o.score and !keeper;
        }
    };
    const ctx: Ctx = .{ .input = input, .o = o };
    var passed: std.StringArrayHashMapUnmanaged(void) = .empty;
    var failed: std.StringArrayHashMapUnmanaged(void) = .empty;
    for (strangers.items) |r| if (ctx.eligible(r.runner)) {
        try (if (outcome(r.status).? == .passed) &passed else &failed).put(gpa, ctx.ownerOf(r.runner), {});
    };
    const p = passed.count();
    const f = failed.count();
    var state: State = .unconfirmed;
    var out: ?Outcome = null;
    if (p >= o.agree or f >= o.agree) {
        if (p > 0 and f > 0) state = .disputed else {
            state = .confirmed;
            out = if (p > 0) .passed else .failed;
        }
    }
    for (strangers.items) |r| {
        const same = out != null and outcome(r.status).? == out.?;
        const role: []const u8 = if (!ctx.eligible(r.runner))
            (if (state == .confirmed) (if (same) "agrees" else "outvoted") else "ineligible")
        else switch (state) {
            .confirmed => if (same) "counted" else "disputes",
            .disputed => "disputes",
            else => "unconfirmed",
        };
        try roles.put(gpa, r.runner, role);
    }
    return done(gpa, &roles, state, out);
}

fn done(gpa: Allocator, roles: *std.StringArrayHashMapUnmanaged([]const u8), state: State, out: ?Outcome) Allocator.Error!Confirmed {
    const list = try gpa.alloc(Role, roles.count());
    for (roles.keys(), roles.values(), list) |k, v, *r| r.* = .{ .runner = k, .role = v };
    std.mem.sort(Role, list, {}, lessRole);
    return .{ .state = state, .outcome = out, .roles = list };
}

// ---- the score (design 5) ----

pub const Anchor = struct { runner: []const u8, owners: []const []const u8 = &.{} };

pub const ScoreInput = struct {
    subject: []const u8,
    now: i64 = 0,
    /// runners listed by public-meadow repositories, with the distinct owners listing them
    anchors: []const Anchor = &.{},
    owners: []const Owner = &.{},
    /// the subject's step-1 repositories (`firstRepos`)
    repos1: []const []const u8 = &.{},
    /// every result the neighbourhood's reads gave
    results: []const Result = &.{},
};

pub const Scored = struct {
    /// 0–100
    score: u32,
    /// the evidence × 1000, rounded
    e1000: i64,
    agreements: usize,
    disagreements: usize,
    /// the step-2 runners chosen
    step2: []const []const u8,
    /// HV-145: the oldest time others vouch the runner was there (seconds), else `now`; its age
    firstSeen: i64,
};

const Run = struct {
    hive: []const u8,
    hive_owner: []const u8,
    /// runner -> outcome; null where a runner gave two outcomes (said nothing)
    said: std.StringArrayHashMapUnmanaged(?Outcome) = .empty,
    /// HV-145: runner -> its earliest time on this run (`started`, else `ended`), where it gave one
    at: std.StringArrayHashMapUnmanaged(i64) = .empty,

    fn get(r: Run, runner: []const u8) ?Outcome {
        return r.said.get(runner) orelse null;
    }
};

const Contrib = struct { hive_owner: []const u8, weight: f64, run: []const u8, other: []const u8 };

fn lessContrib(_: void, a: Contrib, b: Contrib) bool {
    switch (std.mem.order(u8, a.hive_owner, b.hive_owner)) {
        .lt => return true,
        .gt => return false,
        .eq => {},
    }
    if (a.weight != b.weight) return a.weight > b.weight;
    switch (std.mem.order(u8, a.run, b.run)) {
        .lt => return true,
        .gt => return false,
        .eq => {},
    }
    return lessStr(a.other, b.other);
}

const Capped = struct { sum: f64, kept: usize };

/// Keeps at most `cap_per_owner` contributions per repository owner (heaviest first) and sums them in one order.
fn capped(contribs: []Contrib) Capped {
    std.mem.sort(Contrib, contribs, {}, lessContrib);
    var sum: f64 = 0;
    var kept: usize = 0;
    var owner: ?[]const u8 = null;
    var n: usize = 0;
    for (contribs) |c| {
        if (owner == null or !std.mem.eql(u8, owner.?, c.hive_owner)) {
            owner = c.hive_owner;
            n = 0;
        }
        if (n == cap_per_owner) continue;
        n += 1;
        kept += 1;
        sum = sum + c.weight;
    }
    return .{ .sum = sum, .kept = kept };
}

const Neighbourhood = struct {
    gpa: Allocator,
    input: ScoreInput,
    ids: [][]const u8,
    runs: std.StringHashMapUnmanaged(Run),

    fn w(n: *const Neighbourhood, runner: []const u8) f64 {
        var found: ?Anchor = null;
        for (n.input.anchors) |a| if (std.mem.eql(u8, a.runner, runner)) {
            found = a;
        };
        const a = found orelse return 0;
        var distinct: usize = 0;
        for (a.owners, 0..) |o, i| {
            if (!contains(a.owners[0..i], o)) distinct += 1;
        }
        return seedWeight(distinct);
    }

    fn ownerOf(n: *const Neighbourhood, runner: []const u8) []const u8 {
        return if (lookup(Owner, n.input.owners, runner)) |x| x.owner else "";
    }

    fn sameOwner(n: *const Neighbourhood, x: []const u8, y: []const u8) bool {
        const o = n.ownerOf(x);
        return o.len > 0 and std.mem.eql(u8, o, n.ownerOf(y));
    }

    /// Whether the anchors in a run (but `x`, and not of x's owner) disagree among themselves.
    fn anchorsSplit(n: *const Neighbourhood, run: Run, x: []const u8) bool {
        var seen: ?Outcome = null;
        for (run.said.keys(), run.said.values()) |k, v| {
            const o = v orelse continue;
            if (std.mem.eql(u8, k, x) or n.w(k) == 0 or n.sameOwner(k, x)) continue;
            if (seen != null and seen.? != o) return true;
            seen = o;
        }
        return false;
    }

    /// Step 1 of runner x: its contributions with anchors, and its disagreements with them.
    fn step1(n: *const Neighbourhood, x: []const u8, contribs: *std.ArrayList(Contrib)) Allocator.Error!usize {
        var d: usize = 0;
        for (n.ids) |id| {
            const run = n.runs.get(id).?;
            const mine = run.get(x) orelse continue;
            if (n.anchorsSplit(run, x)) continue;
            for (run.said.keys(), run.said.values()) |k, v| {
                const o = v orelse continue;
                if (std.mem.eql(u8, k, x) or n.w(k) == 0 or n.sameOwner(k, x)) continue;
                if (o == mine) {
                    try contribs.append(n.gpa, .{ .hive_owner = run.hive_owner, .weight = n.w(k), .run = id, .other = k });
                } else d += 1;
            }
        }
        return d;
    }

    /// HV-145: the oldest time others vouch `x` was there: over the runs where an anchor (not of
    /// x's owner, the anchors not split) or a counted step-2 runner gave x's outcome, the later of
    /// x's own time there and the earliest such runner's, the oldest of those; else `now`. A
    /// runner's own times alone never make it older (a new key could sign `started=1`).
    fn firstSeen(n: *const Neighbourhood, x: []const u8, vouching: []const []const u8) i64 {
        var first = n.input.now;
        for (n.ids) |id| {
            const run = n.runs.get(id).?;
            const mine = run.get(x) orelse continue;
            if (n.anchorsSplit(run, x)) continue;
            var other: ?i64 = null;
            for (run.said.keys(), run.said.values()) |k, v| {
                const o = v orelse continue;
                if (o != mine or std.mem.eql(u8, k, x) or n.sameOwner(k, x)) continue;
                if (n.w(k) == 0 and !contains(vouching, k)) continue;
                const t = run.at.get(k) orelse continue;
                if (other == null or t < other.?) other = t;
            }
            const t = @max(other orelse continue, run.at.get(x) orelse 0);
            if (t < first) first = t;
        }
        return first;
    }

    fn strength(n: *const Neighbourhood, x: []const u8) Allocator.Error!f64 {
        var contribs: std.ArrayList(Contrib) = .empty;
        const d = try n.step1(x, &contribs);
        const c = capped(contribs.items);
        const e = self_anchor * n.w(x) + c.sum;
        const total = c.kept + d;
        const q = if (total > 0) wilson(c.kept, total) else if (n.w(x) > 0) @as(f64, 1) else 0;
        return (1 - expNeg(e / scale)) * q;
    }
};

const Together = struct { runner: []const u8, count: usize };

fn lessTogether(_: void, a: Together, b: Together) bool {
    if (a.count != b.count) return a.count > b.count;
    return lessStr(a.runner, b.runner);
}

/// A runner's global trust score over a neighbourhood the readers fetched by
/// `plan`'s rules. Anchors: runners listed by public-meadow repositories,
/// weighted by distinct listing owners. Step 1: agreements with anchors (not
/// of the subject's own linked owner; a run where the other anchors disagree
/// among themselves counts for nobody). Step 2: the `plan.step2_runners`
/// non-anchors it agreed with most in repos1, each at half weight times its
/// own step-1 strength. At most `cap_per_owner` agreements per repository
/// owner. score = 100 × (1 − e^(−E/20)) × Wilson × (0.5 + 0.5 × min(1, days/30)).
pub fn score(gpa: Allocator, input: ScoreInput) Allocator.Error!Scored {
    var runs: std.StringHashMapUnmanaged(Run) = .empty;
    var ids: std.ArrayList([]const u8) = .empty;
    for (input.results) |r| {
        const o = outcome(r.status) orelse continue;
        const id = try std.fmt.allocPrint(gpa, "{s} {s} {s} {s}", .{ r.hive, r.commit, r.job, r.platform });
        const got = try runs.getOrPut(gpa, id);
        if (!got.found_existing) {
            got.value_ptr.* = .{ .hive = r.hive, .hive_owner = r.hiveOwner };
            try ids.append(gpa, id);
        }
        got.value_ptr.hive_owner = r.hiveOwner; // the last result's, as the JavaScript's
        const slot = try got.value_ptr.said.getOrPut(gpa, r.runner);
        slot.value_ptr.* = if (slot.found_existing and (slot.value_ptr.* == null or slot.value_ptr.*.? != o)) null else o;
        const t = if (r.started > 0) r.started else r.ended;
        if (t > 0) {
            const at = try got.value_ptr.at.getOrPut(gpa, r.runner);
            if (!at.found_existing or t < at.value_ptr.*) at.value_ptr.* = t;
        }
    }
    std.mem.sort([]const u8, ids.items, {}, struct {
        fn less(_: void, a: []const u8, b: []const u8) bool {
            return lessStr(a, b);
        }
    }.less);
    const n: Neighbourhood = .{ .gpa = gpa, .input = input, .ids = ids.items, .runs = runs };
    const subject = input.subject;

    // step 2's runners: non-anchors it agreed with most in its step-1 repositories
    var together: std.StringArrayHashMapUnmanaged(usize) = .empty;
    for (n.ids) |id| {
        const run = runs.get(id).?;
        if (!contains(input.repos1, run.hive)) continue;
        const mine = run.get(subject) orelse continue;
        for (run.said.keys(), run.said.values()) |k, v| {
            const o = v orelse continue;
            if (std.mem.eql(u8, k, subject) or n.w(k) != 0 or n.sameOwner(k, subject) or o != mine) continue;
            const slot = try together.getOrPut(gpa, k);
            slot.value_ptr.* = if (slot.found_existing) slot.value_ptr.* + 1 else 1;
        }
    }
    const ranked = try gpa.alloc(Together, together.count());
    for (together.keys(), together.values(), ranked) |k, v, *t| t.* = .{ .runner = k, .count = v };
    std.mem.sort(Together, ranked, {}, lessTogether);
    const step2 = try gpa.alloc([]const u8, @min(ranked.len, plan.step2_runners));
    for (step2, ranked[0..step2.len]) |*s, t| s.* = t.runner;

    var contribs: std.ArrayList(Contrib) = .empty;
    var d = try n.step1(subject, &contribs);
    var vouching: std.ArrayList([]const u8) = .empty; // HV-145: the step-2 runners that count
    for (step2) |s| {
        const st = try n.strength(s);
        if (!(st > 0)) continue;
        try vouching.append(gpa, s);
        for (n.ids) |id| {
            const run = runs.get(id).?;
            const mine = run.get(subject) orelse continue;
            const theirs = run.get(s) orelse continue;
            if (n.anchorsSplit(run, subject)) continue;
            if (theirs == mine) {
                try contribs.append(gpa, .{ .hive_owner = run.hive_owner, .weight = step2_weight * st, .run = id, .other = s });
            } else d += 1;
        }
    }
    const c = capped(contribs.items);
    const e = self_anchor * n.w(subject) + c.sum;
    const total = c.kept + d;
    const q = if (total > 0) wilson(c.kept, total) else if (n.w(subject) > 0) @as(f64, 1) else 0;
    const first = n.firstSeen(subject, vouching.items);
    const seconds: f64 = @floatFromInt(@max(0, input.now - first));
    const days = seconds / 86400;
    const age = 0.5 + 0.5 * @min(1, days / age_days);
    const raw = (1 - expNeg(e / scale)) * q * age;
    const points = @floor(raw * 100 + 0.5);
    return .{
        .score = @intFromFloat(@max(0, @min(100, points))),
        .e1000 = @intFromFloat(@floor(e * 1000 + 0.5)),
        .agreements = c.kept,
        .disagreements = d,
        .step2 = step2,
        .firstSeen = first,
    };
}

// ---- what reads a score needs (design 5's bounded neighbourhood) ----

const Ordered = struct { hive: []const u8, order: [32]u8 };

fn lessOrdered(_: void, a: Ordered, b: Ordered) bool {
    return switch (std.mem.order(u8, &a.order, &b.order)) {
        .lt => true,
        .gt => false,
        .eq => lessStr(a.hive, b.hive),
    };
}

/// A runner's repositories in the order every reader reads them: its card's
/// `served`, kept to those in the public meadow, without repeats, by
/// BLAKE3(runner key ‖ hive), lowest first; the first `count`.
pub fn reposOf(gpa: Allocator, runner_key_hex: []const u8, served: []const []const u8, meadow: []const []const u8, count: usize) error{ OutOfMemory, InvalidKey }![]const []const u8 {
    if (runner_key_hex.len != 64) return error.InvalidKey;
    var key: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&key, runner_key_hex) catch return error.InvalidKey;
    var list: std.ArrayList(Ordered) = .empty;
    for (served, 0..) |h, i| {
        if (contains(served[0..i], h) or !contains(meadow, h)) continue;
        var hasher = Blake3.init(.{});
        hasher.update(&key);
        hasher.update(h);
        var order: [32]u8 = undefined;
        hasher.final(&order);
        try list.append(gpa, .{ .hive = h, .order = order });
    }
    std.mem.sort(Ordered, list.items, {}, lessOrdered);
    const out = try gpa.alloc([]const u8, @min(list.items.len, count));
    for (out, list.items[0..out.len]) |*o, x| o.* = x.hive;
    return out;
}

pub fn firstRepos(gpa: Allocator, runner_key_hex: []const u8, served: []const []const u8, meadow: []const []const u8) ![]const []const u8 {
    return reposOf(gpa, runner_key_hex, served, meadow, plan.step1_repos);
}

pub fn secondRepos(gpa: Allocator, runner_key_hex: []const u8, served: []const []const u8, meadow: []const []const u8) ![]const []const u8 {
    return reposOf(gpa, runner_key_hex, served, meadow, plan.step2_repos);
}

/// Gets one repository costs: its hive, its default branch's `.hive/ci`, and
/// the ci contracts of the runner and each listed runner.
pub fn repoGets(listed: usize, runner_listed: bool) usize {
    return 2 + 1 + listed - @intFromBool(runner_listed);
}

pub const RepoGets = struct { hive: []const u8, gets: usize };

/// Of repositories in reading order, the ones read within `plan.max_gets`
/// (stops at the first that doesn't fit).
pub fn withinBudget(gpa: Allocator, repos: []const RepoGets) Allocator.Error![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var total: usize = 0;
    for (repos) |r| {
        if (total + r.gets > plan.max_gets) break;
        total += r.gets;
        try out.append(gpa, r.hive);
    }
    return out.items;
}

// ---- minutes (design 6) ----

pub const Timed = struct { runner: []const u8, status: []const u8, started: i64 = 0, ended: i64 = 0, cpus: ?i64 = null };
pub const RunSecondsInput = struct {
    outcome: []const u8,
    /// the reader's clock (seconds); 0: none (no end is clamped)
    now: i64 = 0,
    /// the job's `timeout:` in minutes; 60 if 0
    timeout: i64 = 0,
    results: []const Timed = &.{},
};
/// `ended`: the runner's end, at most `now` (HV-145), which the balance's window goes by.
fn claimedCpus(r: Timed) i64 {
    return if (r.cpus) |c| (if (c >= 1) @min(c, max_cpus) else default_cpus) else default_cpus;
}

pub const Spent = struct { runner: []const u8, vcpuSeconds: i64, ended: i64 = 0 };

fn lessSpent(_: void, a: Spent, b: Spent) bool {
    return lessStr(a.runner, b.runner);
}

/// A confirmed run's vCPU-seconds per runner that gave `outcome`: (ended −
/// started), capped at twice the fastest agreeing run and at the job's
/// timeout, times the VM's CPUs (`ext.cpus`; 2 if missing, at most 64), but
/// HV-145: never more CPUs than another agreeing run claims, the most of
/// theirs (a runner's own claim alone earns no more than the others back; a
/// low claim from one of them doesn't pull the rest down). Each end is at most
/// `now`, and a result whose end is more than a day ahead of `now` takes no
/// part (its runner gets nothing).
pub fn runSeconds(gpa: Allocator, input: RunSecondsInput) Allocator.Error![]Spent {
    var agreeing: std.ArrayList(Timed) = .empty;
    for (input.results) |r| {
        if (!std.mem.eql(u8, r.status, input.outcome) or r.ended < r.started) continue;
        if (input.now > 0 and r.ended > input.now + max_ahead_seconds) continue;
        var x = r;
        if (input.now > 0) x.ended = @min(x.ended, input.now);
        if (x.ended < x.started) continue;
        try agreeing.append(gpa, x);
    }
    if (agreeing.items.len == 0) return &.{};
    var fastest = agreeing.items[0].ended - agreeing.items[0].started;
    for (agreeing.items) |r| fastest = @min(fastest, r.ended - r.started);
    const timeout = if (input.timeout != 0) input.timeout else default_timeout;
    const cap = @min(2 * fastest, timeout * 60);
    const out = try gpa.alloc(Spent, agreeing.items.len);
    for (agreeing.items, out, 0..) |r, *o, i| {
        var others: ?i64 = null; // the most CPUs another agreeing run claims
        for (agreeing.items, 0..) |x, j| if (j != i) {
            others = @max(others orelse 0, claimedCpus(x));
        };
        const cpus = if (others) |m| @min(claimedCpus(r), m) else claimedCpus(r);
        o.* = .{ .runner = r.runner, .vcpuSeconds = @min(r.ended - r.started, cap) * cpus, .ended = r.ended };
    }
    std.mem.sort(Spent, out, {}, lessSpent);
    return out;
}

pub const Entry = struct {
    runnerOwner: []const u8 = "",
    hiveOwner: []const u8 = "",
    maintainers: []const []const u8 = &.{},
    confirmed: bool = false,
    ended: i64 = 0,
    vcpuSeconds: i64 = 0,
};
pub const BalanceInput = struct { person: []const u8, now: i64 = 0, entries: []const Entry = &.{} };
pub const Balance = struct { earned: i64, spent: i64, balance: i64, balanceMinutes: i64 };

/// A person's minutes over the last 90 days, in vCPU-seconds. An entry is an
/// exchange run when it's confirmed, its runner is linked to an owner, and
/// that owner is neither the repository's owner nor a maintainer: it earns its
/// runner's owner and spends the repository's owner. Your own repositories,
/// unlinked runners and unconfirmed runs: nothing either way.
pub fn balance(input: BalanceInput) Balance {
    var earned: i64 = 0;
    var spent: i64 = 0;
    const since = input.now - window_seconds;
    for (input.entries) |e| {
        if (!e.confirmed or e.runnerOwner.len == 0 or e.ended < since) continue;
        if (std.mem.eql(u8, e.runnerOwner, e.hiveOwner) or contains(e.maintainers, e.runnerOwner)) continue;
        if (std.mem.eql(u8, e.runnerOwner, input.person)) earned += e.vcpuSeconds;
        if (std.mem.eql(u8, e.hiveOwner, input.person)) spent += e.vcpuSeconds;
    }
    const b = earned - spent;
    return .{ .earned = earned, .spent = spent, .balance = b, .balanceMinutes = @divTrunc(b, 60) };
}

// ---- tests -------------------------------------------------------------------------------

const testing = std.testing;

/// The vectors web/exchange.js runs too (made from its answers; see the task file's Step 5).
const vectors_json = @embedFile("testdata/exchange_vectors.json");

const Vectors = struct {
    expNeg: []const struct { name: []const u8, x: f64, want: f64 },
    wilson: []const struct { name: []const u8, a: usize, n: usize, want: f64 },
    confirm: []const struct {
        name: []const u8,
        input: ConfirmInput,
        want: struct { state: []const u8, outcome: ?[]const u8, roles: []const Role },
    },
    score: []const struct {
        name: []const u8,
        input: ScoreInput,
        want: struct { score: u32, e1000: i64, agreements: usize, disagreements: usize, step2: []const []const u8, firstSeen: i64 },
    },
    repos: []const struct { name: []const u8, runner: []const u8, served: []const []const u8, meadow: []const []const u8, n: usize, want: []const []const u8 },
    repoGets: []const struct { name: []const u8, listed: usize, runnerListed: bool, want: usize },
    budget: []const struct { name: []const u8, repos: []const RepoGets, want: []const []const u8 },
    runSeconds: []const struct { name: []const u8, input: RunSecondsInput, want: []const Spent },
    balance: []const struct { name: []const u8, input: BalanceInput, want: Balance },
};

fn expectStrings(want: []const []const u8, got: []const []const u8) !void {
    try testing.expectEqual(want.len, got.len);
    for (want, got) |w, g| try testing.expectEqualStrings(w, g);
}

test "the shared vectors (web/exchange.js gives the same answers)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const v = try std.json.parseFromSliceLeaky(Vectors, a, vectors_json, .{});
    for (v.expNeg) |x| {
        errdefer std.debug.print("vector: {s}\n", .{x.name});
        try testing.expectEqual(x.want, expNeg(x.x));
    }
    for (v.wilson) |x| {
        errdefer std.debug.print("vector: {s}\n", .{x.name});
        try testing.expectEqual(x.want, wilson(x.a, x.n));
    }
    try testing.expect(v.confirm.len >= 12 and v.score.len >= 12);
    for (v.confirm) |x| {
        errdefer std.debug.print("vector: {s}\n", .{x.name});
        const got = try confirm(a, x.input);
        try testing.expectEqualStrings(x.want.state, @tagName(got.state));
        if (x.want.outcome) |o| try testing.expectEqualStrings(o, @tagName(got.outcome.?)) else try testing.expect(got.outcome == null);
        try testing.expectEqual(x.want.roles.len, got.roles.len);
        for (x.want.roles, got.roles) |w, g| {
            try testing.expectEqualStrings(w.runner, g.runner);
            try testing.expectEqualStrings(w.role, g.role);
        }
    }
    for (v.score) |x| {
        errdefer std.debug.print("vector: {s}\n", .{x.name});
        const got = try score(a, x.input);
        try testing.expectEqual(x.want.score, got.score);
        try testing.expectEqual(x.want.e1000, got.e1000);
        try testing.expectEqual(x.want.agreements, got.agreements);
        try testing.expectEqual(x.want.disagreements, got.disagreements);
        try expectStrings(x.want.step2, got.step2);
        try testing.expectEqual(x.want.firstSeen, got.firstSeen);
    }
    for (v.repos) |x| {
        errdefer std.debug.print("vector: {s}\n", .{x.name});
        try expectStrings(x.want, try reposOf(a, x.runner, x.served, x.meadow, x.n));
    }
    for (v.repoGets) |x| try testing.expectEqual(x.want, repoGets(x.listed, x.runnerListed));
    for (v.budget) |x| {
        errdefer std.debug.print("vector: {s}\n", .{x.name});
        try expectStrings(x.want, try withinBudget(a, x.repos));
    }
    for (v.runSeconds) |x| {
        errdefer std.debug.print("vector: {s}\n", .{x.name});
        const got = try runSeconds(a, x.input);
        try testing.expectEqual(x.want.len, got.len);
        for (x.want, got) |w, g| {
            try testing.expectEqualStrings(w.runner, g.runner);
            try testing.expectEqual(w.vcpuSeconds, g.vcpuSeconds);
            try testing.expectEqual(w.ended, g.ended);
        }
    }
    for (v.balance) |x| {
        errdefer std.debug.print("vector: {s}\n", .{x.name});
        try testing.expectEqual(x.want, balance(x.input));
    }
}

test "the design's claims hold, whatever the vectors say" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // sock puppets agreeing only with each other: 0
    var results: std.ArrayList(Result) = .empty;
    for (0..30) |i| for ([_][]const u8{ "P1", "P2", "P3" }) |p| {
        try results.append(a, .{ .hive = "x/p", .hiveOwner = "x", .runner = p, .commit = try std.fmt.allocPrint(a, "c{d}", .{i}), .job = "test", .platform = "linux-x86_64", .status = "passed" });
    };
    const puppets = try score(a, .{ .subject = "P1", .now = 100 * 86400, .anchors = &.{.{ .runner = "A", .owners = &.{ "o1", "o2", "o3" } }}, .repos1 = &.{"x/p"}, .results = results.items });
    try testing.expectEqual(@as(u32, 0), puppets.score);
    // HV-145: puppets signing started=1 among themselves are seen now, not at 1
    var old: std.ArrayList(Result) = .empty;
    for (results.items) |r| {
        var x = r;
        x.started = 1;
        try old.append(a, x);
    }
    const aged = try score(a, .{ .subject = "P1", .now = 100 * 86400, .anchors = &.{.{ .runner = "A", .owners = &.{ "o1", "o2", "o3" } }}, .repos1 = &.{"x/p"}, .results = old.items });
    try testing.expectEqual(@as(i64, 100 * 86400), aged.firstSeen);
    // e^-x is close to the real one
    try testing.expectApproxEqRel(@exp(-@as(f64, 2.5)), expNeg(2.5), 1e-12);
    try testing.expectApproxEqRel(@exp(-@as(f64, 30)), expNeg(30), 1e-9);
    // self-dealing earns nothing
    const own = balance(.{ .person = "me", .now = 1000, .entries = &.{.{ .runnerOwner = "me", .hiveOwner = "me", .confirmed = true, .ended = 999, .vcpuSeconds = 600 }} });
    try testing.expectEqual(@as(i64, 0), own.balance);
}
