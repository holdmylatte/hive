//! A repository's merge policy, `.hive/policy` (HV-191 step 2a): what a change
//! to a guarded branch needs before readers take it as the branch, per path.
//! Read by the helper, the runner and the MCP and, through web/policy.js, the
//! page; both must read a file alike, so they share the vectors in
//! testdata/policy_vectors.json (tests/policy_test.js runs the same ones).
//!
//!     # comments: a line starting with #, or " #" after a value
//!     branches: main release/*
//!
//!     rule docs/** *.md
//!       passes: 1
//!     rule src/contracts/** src/shared/** build.zig build.zig.zon
//!       passes: 2 independent
//!       jobs: test
//!       reviews: 2 models: 2
//!       maintainers: 2
//!     rule *
//!       passes: 1
//!       maintainers: 1
//!
//! - `branches:` (at most once, its names on the same line): the branches the
//!   policy guards, names or globs. The default branch is always guarded (the
//!   policy itself lives there), and `hive/next/…` never is (those are the
//!   candidates).
//! - `rule <glob>…`: the paths it covers. Its fields, indented: `passes: <n>
//!   [independent]` (1 to 16 listed runners passed it; `independent`: from
//!   different runner owners), `jobs: <job>…` (which jobs must pass; default:
//!   every job in `.hive/ci`), `platforms: <platform>…` (each must pass on at
//!   least one counted runner), `reviews: <n> [models: <m>]` (1 to 16 reviews,
//!   by at least m models: unmet until review jobs exist, HV-193),
//!   `maintainers: <n>` (1 to 32 maintainers, a push counting as its pusher's).
//!   A rule with no fields needs nothing.
//! - Globs, as git's ignore files: `*` doesn't cross `/`, `**` (alone between
//!   slashes) does; a glob without a `/` matches a name at any depth
//!   (`*.md`, `build.zig`), one with a `/` is anchored at the root (`docs/**`,
//!   `/README.md`); a glob that names a folder covers what's in it, and a
//!   trailing `/` matches only folders. No `!`, `?`, `[`, `]` or `\`.
//! - Per changed path the **first** rule that matches; a change needs the
//!   **strictest** of the rules its paths hit, field by field (each number's
//!   maximum, `independent` if any says so, the union of jobs and platforms).
//! - The **strictest rule** (every rule combined) is what a change needs when
//!   it touches `.hive/` (so a push can't loosen the policy or drop a job), a
//!   path no rule covers, rewrites history, or is over `max_paths` paths.
//! - Anything else is an error naming its line. **A file with errors guards
//!   every change with its strictest rule**, never nothing: a typo mustn't
//!   unguard `main`. When not even one requirement can be read (no rules, too
//!   big, not text), a change is **locked**: it needs two maintainers when the
//!   repository has two keepers, else the owner's override.
//!
//! The policy is read only from the default branch's accepted tip, never from
//! a candidate or a pull request (HV-191's design, "`.hive/policy`").

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const path = ".hive/policy";
/// The jobs, platforms and job names of `.hive/ci` (ci.zig), repeated so this
/// module stands alone; tests check they agree.
pub const platform_names = [_][]const u8{ "linux-x86_64", "linux-arm64", "macos-arm64", "windows-x86_64" };
pub const max_bytes = 16 * 1024;
pub const max_line = 1024;
pub const max_rules = 64;
pub const max_globs = 32;
pub const max_branches = 32;
pub const max_jobs = 32;
pub const max_problems = 20;
pub const max_passes = 16;
pub const max_reviews = 16;
pub const max_maintainers = 32;
/// A change over this many paths needs the strictest rule (the verdict's cap).
pub const max_paths = 10_000;
/// Candidates for a guarded branch (HV-191 call 1): never guarded themselves.
pub const next_prefix = "hive/next/";

pub const Problem = struct { line: u32, message: []const u8 };

/// A path or branch glob, read: its parts, and how it's anchored.
pub const Glob = struct {
    text: []const u8,
    /// `**` first when it matches at any depth (no `/` in it)
    parts: []const []const u8,
    /// a trailing `/`: only what's inside a folder of that name
    folder_only: bool,
};

/// Why a change needs the strictest rule.
pub const Strict = enum {
    none,
    errors,
    unreadable,
    rewrite,
    too_many,
    hive,
    unmatched,

    pub fn text(s: Strict) []const u8 {
        return switch (s) {
            .none => "",
            .errors => "errors",
            .unreadable => "unreadable",
            .rewrite => "rewrite",
            .too_many => "too-many",
            .hive => "hive",
            .unmatched => "unmatched",
        };
    }
};

/// What a rule, or a change, needs.
pub const Need = struct {
    passes: u8 = 0,
    independent: bool = false,
    /// every job in `.hive/ci` (a rule with `passes:` and no `jobs:`)
    all_jobs: bool = false,
    /// sorted; empty when `all_jobs` or no `passes:`
    jobs: []const []const u8 = &.{},
    /// in `platform_names`' order
    platforms: []const []const u8 = &.{},
    reviews: u8 = 0,
    models: u8 = 0,
    maintainers: u8 = 0,
    /// nothing could be read: two maintainers when there are two keepers, else the owner's override
    locked: bool = false,
    /// why this is the strictest rule, when it is
    strict: Strict = .none,

    pub fn empty(n: Need) bool {
        return !n.locked and n.passes == 0 and n.reviews == 0 and n.maintainers == 0 and n.platforms.len == 0;
    }
};

pub const Rule = struct {
    line: u32,
    globs: []const Glob,
    need: Need,
};

pub const File = struct {
    /// the `branches:` globs; empty: the default branch only
    branches: []const Glob,
    branches_line: u32,
    rules: []const Rule,
    /// sorted by line (0: the whole file); empty when the file is valid
    problems: []const Problem,
    /// what's allowed but likely a mistake (no catch-all, a rule that never applies)
    warnings: []const Problem,
    /// too big or not text: nothing in it counts
    unreadable: bool,

    pub fn valid(f: File) bool {
        return f.problems.len == 0;
    }

    /// Whether the policy guards `branch`: the default branch always,
    /// `hive/next/…` never, else as `branches:` says.
    pub fn guards(f: File, branch: []const u8, default_branch: []const u8) bool {
        if (std.mem.startsWith(u8, branch, next_prefix)) return false;
        if (std.mem.eql(u8, branch, default_branch)) return true;
        for (f.branches) |g| if (matchBranch(g, branch)) return true;
        return false;
    }

    /// The first rule that covers `p`, by index; null when none does.
    pub fn ruleFor(f: File, p: []const u8) ?usize {
        if (f.unreadable) return null;
        for (f.rules, 0..) |r, i| for (r.globs) |g| if (matchPath(g, p)) return i;
        return null;
    }

    /// Every rule combined, field by field; locked when nothing can be read,
    /// or the file has errors and what's left asks nothing.
    pub fn strictest(f: File, a: Allocator, why: Strict) !Need {
        if (f.unreadable or f.rules.len == 0) return .{ .locked = true, .strict = why };
        var n: Need = .{};
        for (f.rules) |r| n = try combine(a, n, r.need);
        if (!f.valid() and n.empty()) return .{ .locked = true, .strict = why };
        n.strict = why;
        return n;
    }

    /// What a change of `paths` needs (a rename: both paths). `rewrite`: the
    /// candidate doesn't descend from the accepted tip.
    pub fn need(f: File, a: Allocator, paths: []const []const u8, rewrite: bool) !Need {
        if (f.unreadable) return f.strictest(a, .unreadable);
        if (!f.valid()) return f.strictest(a, .errors);
        if (rewrite) return f.strictest(a, .rewrite);
        if (paths.len > max_paths) return f.strictest(a, .too_many);
        for (paths) |p| if (inHive(p)) return f.strictest(a, .hive);
        var n: Need = .{};
        for (paths) |p| {
            const i = f.ruleFor(p) orelse return f.strictest(a, .unmatched);
            n = try combine(a, n, f.rules[i].need);
        }
        return n;
    }
};

/// `.hive` itself, or anything in it.
pub fn inHive(p: []const u8) bool {
    return std.mem.eql(u8, p, ".hive") or std.mem.startsWith(u8, p, ".hive/");
}

/// Field by field: each number's maximum, `independent` if either, the union of jobs and platforms.
pub fn combine(a: Allocator, x: Need, y: Need) !Need {
    if (x.locked or y.locked) return .{ .locked = true, .strict = if (x.locked) x.strict else y.strict };
    var n: Need = .{
        .passes = @max(x.passes, y.passes),
        .independent = x.independent or y.independent,
        .all_jobs = x.all_jobs or y.all_jobs,
        .reviews = @max(x.reviews, y.reviews),
        .models = @max(x.models, y.models),
        .maintainers = @max(x.maintainers, y.maintainers),
        .strict = if (x.strict != .none) x.strict else y.strict,
    };
    if (!n.all_jobs) {
        var jobs: std.ArrayList([]const u8) = .empty;
        for ([_][]const []const u8{ x.jobs, y.jobs }) |list| for (list) |j| {
            if (!contains(jobs.items, j)) try jobs.append(a, j);
        };
        std.sort.insertion([]const u8, jobs.items, {}, lessText);
        n.jobs = jobs.items;
    }
    var platforms: std.ArrayList([]const u8) = .empty;
    for (platform_names) |name| {
        if (contains(x.platforms, name) or contains(y.platforms, name)) try platforms.append(a, name);
    }
    n.platforms = platforms.items;
    return n;
}

fn lessText(_: void, x: []const u8, y: []const u8) bool {
    return std.mem.lessThan(u8, x, y);
}

fn contains(list: []const []const u8, s: []const u8) bool {
    for (list) |x| if (std.mem.eql(u8, x, s)) return true;
    return false;
}

// ---- globs ---------------------------------------------------------------------------------

/// `*` within a part: any run of characters (none too).
fn matchPart(pattern: []const u8, name: []const u8) bool {
    const star = std.mem.indexOfScalar(u8, pattern, '*') orelse return std.mem.eql(u8, pattern, name);
    if (!std.mem.startsWith(u8, name, pattern[0..star])) return false;
    const rest = pattern[star + 1 ..];
    var i: usize = star;
    while (i <= name.len) : (i += 1) if (matchPart(rest, name[i..])) return true;
    return false;
}

/// Whole parts against whole parts; `**` is any number of parts, none too,
/// but at least one at the end (`docs/**` is what's inside docs, as git's).
fn matchParts(pattern: []const []const u8, parts: []const []const u8) bool {
    if (pattern.len == 0) return parts.len == 0;
    if (std.mem.eql(u8, pattern[0], "**")) {
        var i: usize = if (pattern.len == 1) 1 else 0;
        while (i <= parts.len) : (i += 1) if (matchParts(pattern[1..], parts[i..])) return true;
        return false;
    }
    return parts.len > 0 and matchPart(pattern[0], parts[0]) and matchParts(pattern[1..], parts[1..]);
}

fn splitParts(buf: [][]const u8, p: []const u8) ?[]const []const u8 {
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, p, '/');
    while (it.next()) |part| {
        if (n == buf.len) return null;
        buf[n] = part;
        n += 1;
    }
    return buf[0..n];
}

/// Whether a path glob covers a changed file's path: the path itself, or a
/// folder on its way (a glob naming a folder covers what's in it).
pub fn matchPath(g: Glob, p: []const u8) bool {
    var buf: [256][]const u8 = undefined;
    const parts = splitParts(&buf, p) orelse return false;
    if (!g.folder_only and matchParts(g.parts, parts)) return true;
    var k: usize = 1;
    while (k < parts.len) : (k += 1) if (matchParts(g.parts, parts[0..k])) return true;
    return false;
}

/// Whether a branch glob matches a branch name: the whole name.
pub fn matchBranch(g: Glob, name: []const u8) bool {
    var buf: [256][]const u8 = undefined;
    const parts = splitParts(&buf, name) orelse return false;
    return matchParts(g.parts, parts);
}

/// A glob that covers every path: only `*` and `**` parts, at most one `*`, not folder-only.
pub fn coversAll(g: Glob) bool {
    if (g.folder_only) return false;
    var stars: usize = 0;
    for (g.parts) |part| {
        if (std.mem.eql(u8, part, "*")) stars += 1 else if (!std.mem.eql(u8, part, "**")) return false;
    }
    return stars <= 1;
}

/// Reads a glob; an error's message, or the glob. Branch globs aren't
/// anchored or folders: always the whole name.
const GlobRead = union(enum) { glob: Glob, problem: []const u8 };

fn readGlob(a: Allocator, text: []const u8, branch: bool) !GlobRead {
    if (text[0] == '!') return .{ .problem = try std.fmt.allocPrint(a, "glob \"{s}\": \"!\" isn't supported (a rule lists what it covers)", .{text}) };
    if (std.mem.indexOfAny(u8, text, "?[]\\") != null) return .{ .problem = try std.fmt.allocPrint(a, "glob \"{s}\": \"?\", \"[\", \"]\" and \"\\\" aren't supported", .{text}) };
    var body = text;
    var anchored = false;
    var folder_only = false;
    if (!branch) {
        if (body[0] == '/') {
            anchored = true;
            body = body[1..];
        }
        if (body.len > 0 and body[body.len - 1] == '/') {
            folder_only = true;
            body = body[0 .. body.len - 1];
        }
        if (std.mem.indexOfScalar(u8, body, '/') != null) anchored = true;
    }
    var parts: std.ArrayList([]const u8) = .empty;
    if (!branch and !anchored) try parts.append(a, "**");
    var it = std.mem.splitScalar(u8, body, '/');
    while (it.next()) |part| {
        if (part.len == 0 or std.mem.eql(u8, part, ".") or std.mem.eql(u8, part, ".."))
            return .{ .problem = try std.fmt.allocPrint(a, "glob \"{s}\" has an empty, \".\" or \"..\" part", .{text}) };
        if (std.mem.indexOf(u8, part, "**") != null and !std.mem.eql(u8, part, "**"))
            return .{ .problem = try std.fmt.allocPrint(a, "glob \"{s}\": \"**\" stands alone between slashes", .{text}) };
        if (parts.items.len == 255) return .{ .problem = try std.fmt.allocPrint(a, "glob \"{s}\" has too many parts", .{text}) };
        try parts.append(a, part);
    }
    return .{ .glob = .{ .text = text, .parts = parts.items, .folder_only = folder_only } };
}

// ---- the reader ----------------------------------------------------------------------------

const RuleBuild = struct {
    line: u32,
    globs: std.ArrayList(Glob) = .empty,
    passes: ?u8 = null,
    independent: bool = false,
    jobs: std.ArrayList([]const u8) = .empty,
    has_jobs: bool = false,
    platforms: std.ArrayList([]const u8) = .empty,
    has_platforms: bool = false,
    reviews: ?u8 = null,
    models: u8 = 0,
    maintainers: ?u8 = null,
};

const Section = enum { none, ignore, rule };

const Parser = struct {
    a: Allocator,
    branches: std.ArrayList(Glob) = .empty,
    branches_line: u32 = 0,
    rules: std.ArrayList(Rule) = .empty,
    problems: std.ArrayList(Problem) = .empty,
    warnings: std.ArrayList(Problem) = .empty,
    rule: ?RuleBuild = null,
    unreadable: bool = false,

    /// false once `max_problems` are recorded: stop reading
    fn fail(p: *Parser, line: u32, comptime fmt: []const u8, args: anytype) !bool {
        try p.problems.append(p.a, .{ .line = line, .message = try std.fmt.allocPrint(p.a, fmt, args) });
        return p.problems.items.len < max_problems;
    }

    fn warn(p: *Parser, line: u32, comptime fmt: []const u8, args: anytype) !void {
        try p.warnings.append(p.a, .{ .line = line, .message = try std.fmt.allocPrint(p.a, fmt, args) });
    }

    /// The rule being read is done: checked, and kept. False: stop reading.
    fn endRule(p: *Parser) !bool {
        const r = p.rule orelse return true;
        p.rule = null;
        var ok = true;
        if ((r.has_jobs or r.has_platforms) and r.passes == null)
            ok = try p.fail(r.line, "\"jobs:\" and \"platforms:\" say what \"passes:\" needs: this rule has no \"passes:\"", .{});
        const passes = r.passes orelse 0;
        var n: Need = .{
            .passes = passes,
            .independent = passes > 0 and r.independent,
            .reviews = r.reviews orelse 0,
            .models = if ((r.reviews orelse 0) > 0) r.models else 0,
            .maintainers = r.maintainers orelse 0,
        };
        if (passes > 0) {
            if (r.has_jobs and r.jobs.items.len > 0) {
                std.sort.insertion([]const u8, r.jobs.items, {}, lessText);
                n.jobs = r.jobs.items;
            } else n.all_jobs = true;
            var platforms: std.ArrayList([]const u8) = .empty;
            for (platform_names) |name| if (contains(r.platforms.items, name)) try platforms.append(p.a, name);
            n.platforms = platforms.items;
        }
        if (r.globs.items.len > 0) try p.rules.append(p.a, .{ .line = r.line, .globs = r.globs.items, .need = n });
        return ok;
    }
};

fn isSpace(c: u8) bool {
    return c == ' ' or c == '\t';
}

/// The text before a comment: a `#` at the start or after a space or tab.
fn beforeComment(s: []const u8) []const u8 {
    for (s, 0..) |c, i| if (c == '#' and (i == 0 or isSpace(s[i - 1]))) return s[0..i];
    return s;
}

fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t");
}

fn validJobName(s: []const u8) bool {
    if (s.len == 0 or s.len > 32 or !(s[0] >= 'a' and s[0] <= 'z')) return false;
    for (s) |c| if (!((c >= 'a' and c <= 'z') or (c >= '0' and c <= '9') or c == '-')) return false;
    return true;
}

fn platformKnown(s: []const u8) bool {
    for (platform_names) |q| if (std.mem.eql(u8, q, s)) return true;
    return false;
}

/// A small number: digits only, `min` to `max`; null if not.
fn smallNumber(value: []const u8, min: u8, max: u8) ?u8 {
    if (value.len == 0 or value.len > 3) return null;
    var n: u16 = 0;
    for (value) |c| {
        if (c < '0' or c > '9') return null;
        n = n * 10 + (c - '0');
    }
    return if (n < min or n > max) null else @intCast(n);
}

/// Reads a policy. Strings point into `text` or `a` (an arena is simplest).
pub fn parse(a: Allocator, text: []const u8) !File {
    var p: Parser = .{ .a = a };
    if (text.len > max_bytes) {
        p.unreadable = true;
        _ = try p.fail(0, "the file is over 16 KiB", .{});
        return try finish(&p);
    }
    if (std.mem.indexOfScalar(u8, text, 0) != null) {
        p.unreadable = true;
        _ = try p.fail(0, "the file isn't text", .{});
        return try finish(&p);
    }
    var section: Section = .none;
    var lines = std.mem.splitScalar(u8, text, '\n');
    var number: u32 = 0;
    read: while (lines.next()) |raw| {
        number += 1;
        const line = if (raw.len > 0 and raw[raw.len - 1] == '\r') raw[0 .. raw.len - 1] else raw;
        if (line.len > max_line) {
            if (!try p.fail(number, "the line is over 1024 characters", .{})) break;
            continue;
        }
        for (line) |c| if ((c < 0x20 and c != '\t') or c == 0x7f) {
            if (!try p.fail(number, "a control character (only tabs are allowed)", .{})) break :read;
            continue :read;
        };
        const content = trim(line);
        if (content.len == 0 or content[0] == '#') continue;
        if (!isSpace(line[0])) {
            if (!try p.endRule()) break;
            const head = trim(beforeComment(content));
            section = .ignore;
            if (std.mem.startsWith(u8, head, "branches:")) {
                if (p.branches_line != 0) {
                    if (!try p.fail(number, "\"branches:\" appears twice", .{})) break;
                    continue;
                }
                p.branches_line = number;
                if (!try branchesLine(&p, number, head["branches:".len..])) break;
                continue;
            }
            if (std.mem.startsWith(u8, head, "rule") and (head.len == 4 or isSpace(head[4]))) {
                if (p.rules.items.len == max_rules) {
                    _ = try p.fail(number, "more than {d} rules", .{max_rules});
                    break;
                }
                p.rule = .{ .line = number };
                section = .rule;
                if (!try ruleHead(&p, &p.rule.?, number, head[4..])) break;
                continue;
            }
            if (!try p.fail(number, "unknown section \"{s}\": expected \"branches:\" or \"rule <paths>\"", .{head})) break;
            continue;
        }
        switch (section) {
            .ignore => {},
            .none => {
                section = .ignore;
                if (!try p.fail(number, "an indented line outside a rule", .{})) break;
            },
            .rule => if (!try fieldLine(&p, &p.rule.?, number, content)) break,
        }
    }
    _ = try p.endRule();
    if (p.rules.items.len == 0 and p.problems.items.len < max_problems)
        _ = try p.fail(0, "no rules: add at least one \"rule\", such as \"rule *\"", .{});
    return try finish(&p);
}

fn branchesLine(p: *Parser, number: u32, rest: []const u8) !bool {
    var it = std.mem.tokenizeAny(u8, rest, " \t");
    var any = false;
    while (it.next()) |text| {
        any = true;
        if (p.branches.items.len == max_branches) return p.fail(number, "more than {d} branches in \"branches:\"", .{max_branches});
        if (globListed(p.branches.items, text)) {
            if (!try p.fail(number, "branch \"{s}\" is listed twice", .{text})) return false;
            continue;
        }
        switch (try readGlob(p.a, text, true)) {
            .problem => |m| if (!try p.fail(number, "{s}", .{m})) return false,
            .glob => |g| try p.branches.append(p.a, g),
        }
    }
    if (!any) return p.fail(number, "\"branches:\" needs at least one branch name or glob on its line", .{});
    return true;
}

fn globListed(list: []const Glob, text: []const u8) bool {
    for (list) |g| if (std.mem.eql(u8, g.text, text)) return true;
    return false;
}

fn ruleHead(p: *Parser, r: *RuleBuild, number: u32, rest: []const u8) !bool {
    var it = std.mem.tokenizeAny(u8, rest, " \t");
    var any = false;
    while (it.next()) |text| {
        any = true;
        if (r.globs.items.len == max_globs) return p.fail(number, "more than {d} globs in one rule", .{max_globs});
        if (globListed(r.globs.items, text)) {
            if (!try p.fail(number, "glob \"{s}\" is listed twice", .{text})) return false;
            continue;
        }
        switch (try readGlob(p.a, text, false)) {
            .problem => |m| if (!try p.fail(number, "{s}", .{m})) return false,
            .glob => |g| try r.globs.append(p.a, g),
        }
    }
    if (!any) return p.fail(number, "\"rule\" needs at least one path or glob on its line", .{});
    return true;
}

/// One field of a rule; false: stop reading.
fn fieldLine(p: *Parser, r: *RuleBuild, number: u32, content: []const u8) !bool {
    const colon = std.mem.indexOfScalar(u8, content, ':') orelse
        return p.fail(number, "expected \"field: value\"", .{});
    const field = content[0..colon];
    const value = trim(beforeComment(content[colon + 1 ..]));
    var it = std.mem.tokenizeAny(u8, value, " \t");
    if (std.mem.eql(u8, field, "passes")) {
        if (r.passes != null) return p.fail(number, "\"passes:\" appears twice in this rule", .{});
        r.passes = 0; // seen; a bad value is dropped
        const rule_text = "\"passes:\" is how many listed runners must pass, 1 to 16, then optionally \"independent\"";
        const n = smallNumber(it.next() orelse "", 1, max_passes) orelse return p.fail(number, rule_text, .{});
        r.passes = n;
        if (it.next()) |word| {
            if (!std.mem.eql(u8, word, "independent") or it.next() != null) return p.fail(number, rule_text, .{});
            r.independent = true;
        }
        return true;
    }
    if (std.mem.eql(u8, field, "jobs")) {
        if (r.has_jobs) return p.fail(number, "\"jobs:\" appears twice in this rule", .{});
        r.has_jobs = true;
        var any = false;
        while (it.next()) |name| {
            any = true;
            if (!validJobName(name)) {
                if (!try p.fail(number, "job names are a-z, 0-9 and \"-\", starting with a letter, at most 32 characters", .{})) return false;
            } else if (contains(r.jobs.items, name)) {
                if (!try p.fail(number, "job \"{s}\" is listed twice", .{name})) return false;
            } else if (r.jobs.items.len == max_jobs) {
                return p.fail(number, "more than {d} jobs in \"jobs:\"", .{max_jobs});
            } else try r.jobs.append(p.a, name);
        }
        if (!any) return p.fail(number, "\"jobs:\" needs at least one job name", .{});
        return true;
    }
    if (std.mem.eql(u8, field, "platforms")) {
        if (r.has_platforms) return p.fail(number, "\"platforms:\" appears twice in this rule", .{});
        r.has_platforms = true;
        var any = false;
        while (it.next()) |name| {
            any = true;
            if (!platformKnown(name)) {
                if (!try p.fail(number, "unknown platform \"{s}\": expected linux-x86_64, linux-arm64, macos-arm64 or windows-x86_64", .{name})) return false;
            } else if (contains(r.platforms.items, name)) {
                if (!try p.fail(number, "platform \"{s}\" is listed twice", .{name})) return false;
            } else try r.platforms.append(p.a, name);
        }
        if (!any) return p.fail(number, "\"platforms:\" needs at least one platform", .{});
        return true;
    }
    if (std.mem.eql(u8, field, "reviews")) {
        if (r.reviews != null) return p.fail(number, "\"reviews:\" appears twice in this rule", .{});
        r.reviews = 0; // seen; a bad value is dropped
        const rule_text = "\"reviews:\" is how many reviews, 1 to 16, then optionally \"models: <n>\" (at most the reviews)";
        const n = smallNumber(it.next() orelse "", 1, max_reviews) orelse return p.fail(number, rule_text, .{});
        r.reviews = n;
        if (it.next()) |word| {
            if (!std.mem.eql(u8, word, "models:")) return p.fail(number, rule_text, .{});
            const m = smallNumber(it.next() orelse "", 1, n) orelse return p.fail(number, rule_text, .{});
            if (it.next() != null) return p.fail(number, rule_text, .{});
            r.models = m;
        }
        return true;
    }
    if (std.mem.eql(u8, field, "maintainers")) {
        if (r.maintainers != null) return p.fail(number, "\"maintainers:\" appears twice in this rule", .{});
        r.maintainers = 0;
        const n = smallNumber(value, 1, max_maintainers) orelse return p.fail(number, "\"maintainers:\" is how many maintainers must agree, 1 to 32", .{});
        r.maintainers = n;
        return true;
    }
    return p.fail(number, "unknown field \"{s}\": expected passes, jobs, platforms, reviews or maintainers", .{field});
}

fn finish(p: *Parser) !File {
    // what's allowed but likely a mistake
    if (!p.unreadable and p.rules.items.len > 0) {
        var all: ?u32 = null;
        for (p.rules.items) |r| {
            if (all) |line| {
                try p.warn(r.line, "this rule never applies: the rule on line {d} covers every path first", .{line});
                continue;
            }
            for (r.globs) |g| if (coversAll(g)) {
                all = r.line;
                break;
            };
        }
        if (all == null) try p.warn(0, "no rule covers every path (end with \"rule *\"): a change outside the rules needs the strictest rule", .{});
    }
    const byLine = struct {
        fn less(_: void, x: Problem, y: Problem) bool {
            return x.line < y.line;
        }
    }.less;
    std.sort.insertion(Problem, p.problems.items, {}, byLine);
    std.sort.insertion(Problem, p.warnings.items, {}, byLine);
    return .{
        .branches = p.branches.items,
        .branches_line = p.branches_line,
        .rules = p.rules.items,
        .problems = p.problems.items,
        .warnings = p.warnings.items,
        .unreadable = p.unreadable,
    };
}

// ---- canonical text (the shared vectors; web/policy.js writes the same) ---------------------

/// A need as the vectors write it: "passes 2 independent, jobs all, maintainers 1".
pub fn needText(a: Allocator, n: Need) ![]const u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    if (n.locked) try parts.append(a, "locked") else {
        if (n.passes > 0) {
            try parts.append(a, try std.fmt.allocPrint(a, "passes {d}{s}", .{ n.passes, if (n.independent) " independent" else "" }));
            try parts.append(a, if (n.all_jobs) "jobs all" else try std.fmt.allocPrint(a, "jobs {s}", .{try std.mem.join(a, " ", n.jobs)}));
        }
        if (n.platforms.len > 0) try parts.append(a, try std.fmt.allocPrint(a, "platforms {s}", .{try std.mem.join(a, " ", n.platforms)}));
        if (n.reviews > 0) try parts.append(a, if (n.models > 0) try std.fmt.allocPrint(a, "reviews {d} models {d}", .{ n.reviews, n.models }) else try std.fmt.allocPrint(a, "reviews {d}", .{n.reviews}));
        if (n.maintainers > 0) try parts.append(a, try std.fmt.allocPrint(a, "maintainers {d}", .{n.maintainers}));
        if (parts.items.len == 0) try parts.append(a, "nothing");
    }
    const body = try std.mem.join(a, ", ", parts.items);
    return if (n.strict != .none) try std.fmt.allocPrint(a, "{s} [strictest: {s}]", .{ body, n.strict.text() }) else body;
}

/// The file as the shared vectors write it: its branches, rules, warnings,
/// errors and strictest rule.
pub fn canonical(a: Allocator, f: File) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    if (f.branches_line != 0) {
        var names: std.ArrayList([]const u8) = .empty;
        for (f.branches) |g| try names.append(a, g.text);
        const list = try std.mem.join(a, " ", names.items);
        try out.append(a, try std.fmt.allocPrint(a, "branches {d}{s}{s}", .{ f.branches_line, if (list.len > 0) " " else "", list }));
    }
    for (f.rules) |r| {
        var names: std.ArrayList([]const u8) = .empty;
        for (r.globs) |g| try names.append(a, g.text);
        try out.append(a, try std.fmt.allocPrint(a, "rule {d} {s}: {s}", .{ r.line, try std.mem.join(a, " ", names.items), try needText(a, r.need) }));
    }
    for (f.warnings) |w| try out.append(a, try std.fmt.allocPrint(a, "warn {d} {s}", .{ w.line, w.message }));
    for (f.problems) |q| try out.append(a, try std.fmt.allocPrint(a, "error {d} {s}", .{ q.line, q.message }));
    try out.append(a, try std.fmt.allocPrint(a, "strictest {s}", .{try needText(a, try f.strictest(a, .none))}));
    return out.items;
}

// ---- tests ---------------------------------------------------------------------------------

const vectors_json = @embedFile("testdata/policy_vectors.json");
const NeedCase = struct { paths: []const []const u8, rewrite: bool = false, need: []const u8 };
const Vector = struct {
    name: []const u8,
    text: []const u8,
    out: []const []const u8,
    default: []const u8 = "main",
    guards: []const struct { []const u8, bool } = &.{},
    match: []const struct { []const u8, u32 } = &.{},
    need: []const NeedCase = &.{},
};

fn expectLines(name: []const u8, want: []const []const u8, got: []const []const u8) !void {
    const same = got.len == want.len and for (got, want) |x, y| {
        if (!std.mem.eql(u8, x, y)) break false;
    } else true;
    if (same) return;
    std.debug.print("vector \"{s}\": expected\n", .{name});
    for (want) |x| std.debug.print("  {s}\n", .{x});
    std.debug.print("got\n", .{});
    for (got) |x| std.debug.print("  {s}\n", .{x});
    return error.TestUnexpectedResult;
}

test "the shared vectors (tests/policy_test.js reads the same with web/policy.js)" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const vectors = try std.json.parseFromSliceLeaky([]const Vector, a, vectors_json, .{});
    try std.testing.expect(vectors.len >= 30);
    for (vectors) |v| {
        const f = try parse(a, v.text);
        try expectLines(v.name, v.out, try canonical(a, f));
        for (v.guards) |g| if (f.guards(g[0], v.default) != g[1]) {
            std.debug.print("vector \"{s}\": guards({s}) should be {}\n", .{ v.name, g[0], g[1] });
            return error.TestUnexpectedResult;
        };
        for (v.match) |m| {
            const line: u32 = if (f.ruleFor(m[0])) |i| f.rules[i].line else 0;
            if (line != m[1]) {
                std.debug.print("vector \"{s}\": {s} should match the rule on line {d}, got {d}\n", .{ v.name, m[0], m[1], line });
                return error.TestUnexpectedResult;
            }
        }
        for (v.need) |c| {
            const got = try needText(a, try f.need(a, c.paths, c.rewrite));
            if (!std.mem.eql(u8, got, c.need)) {
                std.debug.print("vector \"{s}\": need of {s}: expected \"{s}\", got \"{s}\"\n", .{ v.name, try std.mem.join(a, " ", c.paths), c.need, got });
                return error.TestUnexpectedResult;
            }
        }
    }
}

test "the platforms and job names are ci.zig's" {
    // ci.zig isn't imported (this module stands alone); its list is repeated here
    const ci_platforms = [_][]const u8{ "linux-x86_64", "linux-arm64", "macos-arm64", "windows-x86_64" };
    for (platform_names, ci_platforms) |x, y| try std.testing.expectEqualStrings(x, y);
    try std.testing.expect(validJobName("test") and validJobName("a-1") and !validJobName("1a") and !validJobName("A"));
}

test "globs: anchored, at any depth, folders" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const g = struct {
        fn of(al: Allocator, text: []const u8) !Glob {
            return (try readGlob(al, text, false)).glob;
        }
    };
    try std.testing.expect(matchPath(try g.of(a, "*.md"), "docs/deep/a.md"));
    try std.testing.expect(matchPath(try g.of(a, "*"), "a/b/c"));
    try std.testing.expect(matchPath(try g.of(a, "docs"), "x/docs/a.zig"));
    try std.testing.expect(!matchPath(try g.of(a, "/docs"), "x/docs/a.zig"));
    try std.testing.expect(matchPath(try g.of(a, "/docs"), "docs/a.zig"));
    try std.testing.expect(!matchPath(try g.of(a, "docs/"), "docs"));
    try std.testing.expect(matchPath(try g.of(a, "docs/"), "docs/a"));
    try std.testing.expect(matchPath(try g.of(a, "src/**/x.zig"), "src/x.zig"));
    try std.testing.expect(!matchPath(try g.of(a, "src/*.zig"), "src/a/b.zig"));
    try std.testing.expect(coversAll(try g.of(a, "**")) and coversAll(try g.of(a, "/*")) and !coversAll(try g.of(a, "*/*")));
}
