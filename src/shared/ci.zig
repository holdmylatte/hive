//! CI's job file, `.hive/ci` (HV-122, HV-118 phase 1): what a repository's
//! runners run, on which platforms, and which runners' results count. Read by
//! `hive-runner` (HV-124) and, through web/ci.js, the page (HV-125); both must
//! read a file alike, so they share the vectors in testdata/ci_vectors.json
//! (tests/ci_test.js runs the same ones).
//!
//!     # comments: a line starting with #, or " #" after a value
//!     runners:
//!       7J1fJevnSjgovwroYUD2HVz132QHJ3UfyC7fm2nQRd2v  # my mac mini
//!
//!     job test
//!       platforms: linux-x86_64 macos-arm64
//!       timeout: 30
//!       env: ZIG_GLOBAL_CACHE_DIR=/tmp/zig
//!       deps: zig
//!       run: zig build test
//!       run: zig build test-web
//!
//! - `runners:` (at most once): the runners' own keys (HV-124), 64 hex or
//!   base58, one a line, an optional `# label` after.
//! - `open:` (at most once; HV-130, phase 2): the repository takes open
//!   runners, strangers that don't list here: `platforms:` (which ones
//!   strangers may run; default every platform the jobs name; each must be
//!   one a job names), `agree:` (how many independent strangers must agree
//!   before their result counts, 1 to 5, default 2), `score:` (the lowest
//!   score, 0 to 100, a stranger needs for its agreement to count, default
//!   25). All three are optional; `open:` alone takes the defaults. Without
//!   `open:`, no open runner runs the repository (phase 1's meaning).
//! - `job <name>` (a trailing `:` is allowed): `platforms:` (once, at least
//!   one of `platform_names`), `run:` (once or more, in order), `timeout:`
//!   (minutes, 1 to 360, default 60), `env:` (`NAME=value`, repeatable),
//!   `deps:` (HV-184, at most once: the kinds of dependencies the runner
//!   fetches before the job, from `dep_kinds`, separated by spaces; the job
//!   itself still has no network). A `run:` or `env:` value is taken to the
//!   end of the line, `#` included.
//! - Anything else is an error naming its line, so a typo never skips a job
//!   quietly. A file with errors runs nothing and trusts nobody.
//! - Never secrets: the file is public, and a runner never gets any (HV-118).
//!
//! Trust (HV-122 step 3): only the default branch's file names runners whose
//! results count; a pull request's or another branch's own file says what to
//! run for it, never who is trusted (a pull request can't add its own runner).

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const path = ".hive/ci";
pub const platform_names = [_][]const u8{ "linux-x86_64", "linux-arm64", "macos-arm64", "windows-x86_64" };
pub const max_bytes = 16 * 1024;
pub const max_line = 1024;
/// HV-184: what `deps:` may name: the kinds of dependencies a runner fetches
/// for a job (src/runner/deps.zig). cargo, npm, pip and go come later.
pub const dep_kinds = [_][]const u8{"zig"};
pub const max_runners = 16;
pub const max_jobs = 32;
pub const max_runs = 64;
pub const max_env = 32;
pub const max_problems = 20;
pub const default_timeout = 60;
pub const max_timeout = 360;
pub const default_agree = 2;
pub const max_agree = 5;
pub const default_score = 25;
pub const max_score = 100;

pub const Runner = struct { key: [32]u8, label: []const u8, line: u32 };
pub const Env = struct { name: []const u8, value: []const u8 };
pub const Job = struct {
    name: []const u8,
    line: u32,
    platforms: []const []const u8,
    timeout: u16,
    env: []const Env,
    run: []const []const u8,
    /// HV-184: `deps:`, names from `dep_kinds`, in the file's order
    deps: []const []const u8 = &.{},
};
pub const Problem = struct { line: u32, message: []const u8 };
/// `open:` (HV-130): what strangers' runners may run, and when their results count.
pub const Open = struct {
    line: u32,
    /// the platforms strangers may run: as written, or (`platforms_given` false)
    /// every platform the jobs name, in `platform_names`' order
    platforms: []const []const u8,
    platforms_given: bool,
    agree: u8,
    score: u8,
};

pub const File = struct {
    runners: []const Runner,
    jobs: []const Job,
    /// null: no `open:` section, so no open runner runs this repository
    open: ?Open,
    /// sorted by line (0: the whole file); empty when the file is valid
    problems: []const Problem,

    pub fn valid(f: File) bool {
        return f.problems.len == 0;
    }

    /// Whether `key`'s results count, when this is the default branch's file.
    pub fn trusts(f: File, key: [32]u8) bool {
        if (!f.valid()) return false;
        for (f.runners) |r| if (std.mem.eql(u8, &r.key, &key)) return true;
        return false;
    }
};

const JobBuild = struct {
    name: []const u8,
    line: u32,
    platforms: std.ArrayList([]const u8) = .empty,
    has_platforms: bool = false,
    timeout: ?u16 = null,
    env: std.ArrayList(Env) = .empty,
    run: std.ArrayList([]const u8) = .empty,
    deps: std.ArrayList([]const u8) = .empty,
    has_deps: bool = false,
};

const OpenBuild = struct {
    line: u32,
    platforms: std.ArrayList([]const u8) = .empty,
    platforms_line: ?u32 = null,
    agree: ?u8 = null,
    score: ?u8 = null,
};

const Section = enum { none, ignore, runners, open, job };

const Parser = struct {
    a: Allocator,
    runners: std.ArrayList(Runner) = .empty,
    jobs: std.ArrayList(Job) = .empty,
    problems: std.ArrayList(Problem) = .empty,
    job: ?JobBuild = null,
    seen_runners: bool = false,
    open: ?OpenBuild = null,

    /// false once `max_problems` are recorded: stop reading
    fn fail(p: *Parser, line: u32, comptime fmt: []const u8, args: anytype) !bool {
        try p.problems.append(p.a, .{ .line = line, .message = try std.fmt.allocPrint(p.a, fmt, args) });
        return p.problems.items.len < max_problems;
    }

    /// The job being read is done: checked, and kept. False: stop reading.
    fn endJob(p: *Parser) !bool {
        const j = p.job orelse return true;
        p.job = null;
        var ok = true;
        if (!j.has_platforms) ok = try p.fail(j.line, "job \"{s}\" has no \"platforms:\"", .{j.name});
        if (ok and j.run.items.len == 0) ok = try p.fail(j.line, "job \"{s}\" has no \"run:\"", .{j.name});
        try p.jobs.append(p.a, .{
            .name = j.name,
            .line = j.line,
            .platforms = j.platforms.items,
            .timeout = j.timeout orelse default_timeout,
            .env = j.env.items,
            .run = j.run.items,
            .deps = j.deps.items,
        });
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

fn validEnvName(s: []const u8) bool {
    if (s.len == 0 or s.len > 64 or (s[0] >= '0' and s[0] <= '9')) return false;
    for (s) |c| if (!((c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_')) return false;
    return true;
}

const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// A key: 64 hex characters, or base58 (Bitcoin alphabet) of exactly 32 bytes.
pub fn parseKey(text: []const u8) ?[32]u8 {
    var out: [32]u8 = @splat(0);
    if (text.len == 64) {
        _ = std.fmt.hexToBytes(&out, text) catch return null;
        return out;
    }
    if (text.len == 0 or text.len > 50) return null;
    var n: [40]u8 = @splat(0);
    for (text) |ch| {
        var carry: u32 = @intCast(std.mem.indexOfScalar(u8, alphabet, ch) orelse return null);
        var i: usize = n.len;
        while (i > 0) {
            i -= 1;
            carry += @as(u32, n[i]) * 58;
            n[i] = @truncate(carry);
            carry >>= 8;
        }
        if (carry != 0) return null;
    }
    var zeros: usize = 0;
    while (zeros < text.len and text[zeros] == '1') zeros += 1;
    var first: usize = 0;
    while (first < n.len and n[first] == 0) first += 1;
    if (n.len - first + zeros != 32) return null;
    @memcpy(out[zeros..], n[first..]);
    return out;
}

fn depKnown(s: []const u8) bool {
    for (dep_kinds) |d| if (std.mem.eql(u8, d, s)) return true;
    return false;
}

fn platformKnown(s: []const u8) bool {
    for (platform_names) |p| if (std.mem.eql(u8, p, s)) return true;
    return false;
}

/// Reads a job file. Strings point into `text` or `a` (an arena is simplest).
pub fn parse(a: Allocator, text: []const u8) !File {
    var p: Parser = .{ .a = a };
    if (text.len > max_bytes) {
        _ = try p.fail(0, "the file is over 16 KiB", .{});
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
            // a section: `runners:` or `job <name>`
            if (!try p.endJob()) break;
            const head = trim(beforeComment(content));
            if (std.mem.eql(u8, head, "runners:")) {
                if (p.seen_runners) {
                    section = .ignore;
                    if (!try p.fail(number, "\"runners:\" appears twice", .{})) break;
                } else section = .runners;
                p.seen_runners = true;
                continue;
            }
            if (std.mem.startsWith(u8, head, "runners:")) {
                section = .ignore;
                if (!try p.fail(number, "\"runners:\" stands alone: list the keys on the lines under it", .{})) break;
                continue;
            }
            if (std.mem.eql(u8, head, "open:")) {
                if (p.open != null) {
                    section = .ignore;
                    if (!try p.fail(number, "\"open:\" appears twice", .{})) break;
                } else {
                    p.open = .{ .line = number };
                    section = .open;
                }
                continue;
            }
            if (std.mem.startsWith(u8, head, "open:")) {
                section = .ignore;
                if (!try p.fail(number, "\"open:\" stands alone: put its fields on the lines under it", .{})) break;
                continue;
            }
            if (std.mem.startsWith(u8, head, "job") and head.len > 3 and isSpace(head[3])) {
                var name = trim(head[3..]);
                if (name.len > 0 and name[name.len - 1] == ':') name = name[0 .. name.len - 1];
                section = .ignore;
                if (!validJobName(name)) {
                    if (!try p.fail(number, "job names are a-z, 0-9 and \"-\", starting with a letter, at most 32 characters", .{})) break;
                    continue;
                }
                for (p.jobs.items) |j| if (std.mem.eql(u8, j.name, name)) {
                    if (!try p.fail(number, "there is already a job \"{s}\"", .{name})) break :read;
                    continue :read;
                };
                if (p.jobs.items.len == max_jobs) {
                    _ = try p.fail(number, "more than {d} jobs", .{max_jobs});
                    break;
                }
                p.job = .{ .name = name, .line = number };
                section = .job;
                continue;
            }
            section = .ignore;
            if (!try p.fail(number, "unknown section \"{s}\": expected \"runners:\", \"open:\" or \"job <name>\"", .{head})) break;
            continue;
        }
        switch (section) {
            .ignore => {},
            .none => {
                section = .ignore;
                if (!try p.fail(number, "an indented line outside \"runners:\", \"open:\" or a job", .{})) break;
            },
            .runners => {
                const before = beforeComment(content);
                const key_text = trim(before);
                const label = if (before.len < content.len) trim(content[before.len + 1 ..]) else "";
                if (key_text.len == 0 or std.mem.indexOfAny(u8, key_text, " \t") != null) {
                    if (!try p.fail(number, "expected a key, then an optional \"# label\"", .{})) break;
                    continue;
                }
                const key = parseKey(key_text) orelse {
                    if (!try p.fail(number, "not a key: expected 64 hex characters or a base58 key", .{})) break;
                    continue;
                };
                for (p.runners.items) |r| if (std.mem.eql(u8, &r.key, &key)) {
                    if (!try p.fail(number, "this runner is listed twice", .{})) break :read;
                    continue :read;
                };
                if (p.runners.items.len == max_runners) {
                    _ = try p.fail(number, "more than {d} runners", .{max_runners});
                    break;
                }
                try p.runners.append(a, .{ .key = key, .label = label, .line = number });
            },
            .open => if (!try openLine(&p, &p.open.?, number, content)) break,
            .job => if (!try jobLine(&p, &p.job.?, number, content)) break,
        }
    }
    _ = try p.endJob();
    return try finish(&p);
}

/// A small number: digits only, at most `max`; null if not.
fn smallNumber(value: []const u8, max: u16) ?u16 {
    if (value.len == 0) return null;
    var n: u16 = 0;
    for (value) |c| {
        if (c < '0' or c > '9' or n > max) return null;
        n = n * 10 + (c - '0');
    }
    return if (n > max) null else n;
}

/// One line of `open:`; false: stop reading.
fn openLine(p: *Parser, o: *OpenBuild, number: u32, content: []const u8) !bool {
    const colon = std.mem.indexOfScalar(u8, content, ':') orelse
        return p.fail(number, "expected \"field: value\"", .{});
    const field = content[0..colon];
    const value = trim(beforeComment(content[colon + 1 ..]));
    if (std.mem.eql(u8, field, "platforms")) {
        if (o.platforms_line != null) return p.fail(number, "\"{s}:\" appears twice in \"open:\"", .{field});
        o.platforms_line = number;
        var it = std.mem.tokenizeAny(u8, value, " \t");
        while (it.next()) |name| {
            if (!platformKnown(name)) {
                if (!try p.fail(number, "unknown platform \"{s}\": expected linux-x86_64, linux-arm64, macos-arm64 or windows-x86_64", .{name})) return false;
                continue;
            }
            const twice = for (o.platforms.items) |q| {
                if (std.mem.eql(u8, q, name)) break true;
            } else false;
            if (twice) {
                if (!try p.fail(number, "platform \"{s}\" is listed twice", .{name})) return false;
            } else try o.platforms.append(p.a, name);
        }
        if (value.len == 0) return p.fail(number, "\"platforms:\" needs at least one platform", .{});
        return true;
    }
    if (std.mem.eql(u8, field, "agree")) {
        if (o.agree != null) return p.fail(number, "\"{s}:\" appears twice in \"open:\"", .{field});
        o.agree = default_agree;
        const n = smallNumber(value, max_agree) orelse return p.fail(number, "\"agree:\" is how many strangers must agree, 1 to 5", .{});
        if (n < 1) return p.fail(number, "\"agree:\" is how many strangers must agree, 1 to 5", .{});
        o.agree = @intCast(n);
        return true;
    }
    if (std.mem.eql(u8, field, "score")) {
        if (o.score != null) return p.fail(number, "\"{s}:\" appears twice in \"open:\"", .{field});
        o.score = default_score;
        const n = smallNumber(value, max_score) orelse return p.fail(number, "\"score:\" is the lowest score a stranger needs, 0 to 100", .{});
        o.score = @intCast(n);
        return true;
    }
    return p.fail(number, "unknown field \"{s}\" in \"open:\": expected platforms, agree or score", .{field});
}

/// One line of a job; false: stop reading.
fn jobLine(p: *Parser, j: *JobBuild, number: u32, content: []const u8) !bool {
    const colon = std.mem.indexOfScalar(u8, content, ':') orelse
        return p.fail(number, "expected \"field: value\"", .{});
    const field = content[0..colon];
    const rest = content[colon + 1 ..];
    if (std.mem.eql(u8, field, "run")) {
        const cmd = trim(rest);
        if (cmd.len == 0) return p.fail(number, "\"run:\" needs a command", .{});
        if (j.run.items.len == max_runs) {
            _ = try p.fail(number, "more than {d} \"run:\" lines in this job", .{max_runs});
            return false;
        }
        try j.run.append(p.a, cmd);
        return true;
    }
    if (std.mem.eql(u8, field, "env")) {
        const v = trim(rest);
        const eq = std.mem.indexOfScalar(u8, v, '=') orelse return p.fail(number, "\"env:\" is NAME=value, NAME in A-Z, 0-9 and \"_\", not starting with a digit", .{});
        const name = v[0..eq];
        if (!validEnvName(name)) return p.fail(number, "\"env:\" is NAME=value, NAME in A-Z, 0-9 and \"_\", not starting with a digit", .{});
        for (j.env.items) |e| if (std.mem.eql(u8, e.name, name)) return p.fail(number, "\"env:\" sets {s} twice", .{name});
        if (j.env.items.len == max_env) {
            _ = try p.fail(number, "more than {d} \"env:\" lines in this job", .{max_env});
            return false;
        }
        try j.env.append(p.a, .{ .name = name, .value = v[eq + 1 ..] });
        return true;
    }
    const value = trim(beforeComment(rest));
    if (std.mem.eql(u8, field, "platforms")) {
        if (j.has_platforms) return p.fail(number, "\"platforms:\" appears twice in this job", .{});
        j.has_platforms = true;
        var it = std.mem.tokenizeAny(u8, value, " \t");
        while (it.next()) |name| {
            if (!platformKnown(name)) {
                if (!try p.fail(number, "unknown platform \"{s}\": expected linux-x86_64, linux-arm64, macos-arm64 or windows-x86_64", .{name})) return false;
                continue;
            }
            const twice = for (j.platforms.items) |q| {
                if (std.mem.eql(u8, q, name)) break true;
            } else false;
            if (twice) {
                if (!try p.fail(number, "platform \"{s}\" is listed twice", .{name})) return false;
            } else try j.platforms.append(p.a, name);
        }
        if (value.len == 0) return p.fail(number, "\"platforms:\" needs at least one platform", .{});
        return true;
    }
    if (std.mem.eql(u8, field, "deps")) {
        if (j.has_deps) return p.fail(number, "\"deps:\" appears twice in this job", .{});
        j.has_deps = true;
        var it = std.mem.tokenizeAny(u8, value, " \t");
        while (it.next()) |name| {
            if (!depKnown(name)) {
                if (!try p.fail(number, "unknown dependency kind \"{s}\": expected zig", .{name})) return false;
                continue;
            }
            const twice = for (j.deps.items) |q| {
                if (std.mem.eql(u8, q, name)) break true;
            } else false;
            if (twice) {
                if (!try p.fail(number, "\"{s}\" is listed twice in \"deps:\"", .{name})) return false;
            } else try j.deps.append(p.a, name);
        }
        if (value.len == 0) return p.fail(number, "\"deps:\" needs at least one kind, such as zig", .{});
        return true;
    }
    if (std.mem.eql(u8, field, "timeout")) {
        if (j.timeout != null) return p.fail(number, "\"timeout:\" appears twice in this job", .{});
        var n: u16 = 0;
        for (value) |c| n = if (c >= '0' and c <= '9' and n <= max_timeout) n * 10 + (c - '0') else max_timeout + 1;
        if (n < 1 or n > max_timeout) {
            j.timeout = default_timeout;
            return p.fail(number, "\"timeout:\" is minutes, 1 to 360", .{});
        }
        j.timeout = n;
        return true;
    }
    return p.fail(number, "unknown field \"{s}\": expected platforms, run, timeout, env or deps", .{field});
}

/// Whether any job runs on `platform`.
fn jobsRun(jobs: []const Job, platform: []const u8) bool {
    for (jobs) |j| for (j.platforms) |q| if (std.mem.eql(u8, q, platform)) return true;
    return false;
}

fn finish(p: *Parser) !File {
    var open: ?Open = null;
    if (p.open) |o| {
        var platforms: std.ArrayList([]const u8) = .empty;
        if (o.platforms_line) |pl| {
            platforms = o.platforms;
            for (platforms.items) |name| {
                if (!jobsRun(p.jobs.items, name) and p.problems.items.len < max_problems)
                    _ = try p.fail(pl, "\"open:\" names platform \"{s}\", which no job runs on", .{name});
            }
        } else for (platform_names) |name| {
            if (jobsRun(p.jobs.items, name)) try platforms.append(p.a, name);
        }
        open = .{
            .line = o.line,
            .platforms = platforms.items,
            .platforms_given = o.platforms_line != null,
            .agree = o.agree orelse default_agree,
            .score = o.score orelse default_score,
        };
    }
    std.sort.insertion(Problem, p.problems.items, {}, struct {
        fn less(_: void, x: Problem, y: Problem) bool {
            return x.line < y.line;
        }
    }.less);
    return .{ .runners = p.runners.items, .jobs = p.jobs.items, .open = open, .problems = p.problems.items };
}

/// The file as the shared vectors write it (web/ci.js `canonical` is the same):
/// its problems when it has any, else its runners and jobs.
pub fn canonical(a: Allocator, f: File) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    if (!f.valid()) {
        for (f.problems) |q| try out.append(a, try std.fmt.allocPrint(a, "error {d} {s}", .{ q.line, q.message }));
        return out.items;
    }
    for (f.runners) |r| {
        const hex = std.fmt.bytesToHex(r.key, .lower);
        try out.append(a, if (r.label.len > 0) try std.fmt.allocPrint(a, "runner {s} {s}", .{ &hex, r.label }) else try std.fmt.allocPrint(a, "runner {s}", .{&hex}));
    }
    if (f.open) |o| {
        try out.append(a, try std.fmt.allocPrint(a, "open line {d}", .{o.line}));
        const list = try std.mem.join(a, " ", o.platforms);
        try out.append(a, try std.fmt.allocPrint(a, "open platforms{s}{s}{s}", .{ if (list.len > 0) " " else "", list, if (o.platforms_given) "" else " (the jobs')" }));
        try out.append(a, try std.fmt.allocPrint(a, "open agree {d} score {d}", .{ o.agree, o.score }));
    }
    for (f.jobs) |j| {
        try out.append(a, try std.fmt.allocPrint(a, "job {s} line {d}", .{ j.name, j.line }));
        try out.append(a, try std.fmt.allocPrint(a, "platforms {s}", .{try std.mem.join(a, " ", j.platforms)}));
        try out.append(a, try std.fmt.allocPrint(a, "timeout {d}", .{j.timeout}));
        if (j.deps.len > 0) try out.append(a, try std.fmt.allocPrint(a, "deps {s}", .{try std.mem.join(a, " ", j.deps)}));
        for (j.env) |e| try out.append(a, try std.fmt.allocPrint(a, "env {s}={s}", .{ e.name, e.value }));
        for (j.run) |r| try out.append(a, try std.fmt.allocPrint(a, "run {s}", .{r}));
    }
    return out.items;
}

// ---- tests ---------------------------------------------------------------------------------

const vectors_json = @embedFile("testdata/ci_vectors.json");
const Vector = struct { name: []const u8, text: []const u8, out: []const []const u8 };

test "the shared vectors (tests/ci_test.js reads the same with web/ci.js)" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const vectors = try std.json.parseFromSliceLeaky([]const Vector, a, vectors_json, .{});
    try std.testing.expect(vectors.len >= 20);
    for (vectors) |v| {
        const got = try canonical(a, try parse(a, v.text));
        const same = got.len == v.out.len and for (got, v.out) |x, y| {
            if (!std.mem.eql(u8, x, y)) break false;
        } else true;
        if (!same) {
            std.debug.print("vector \"{s}\": expected\n", .{v.name});
            for (v.out) |x| std.debug.print("  {s}\n", .{x});
            std.debug.print("got\n", .{});
            for (got) |x| std.debug.print("  {s}\n", .{x});
            return error.TestUnexpectedResult;
        }
    }
}

test "trust: only a valid file's runners" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const key = "7J1fJevnSjgovwroYUD2HVz132QHJ3UfyC7fm2nQRd2v";
    const k = parseKey(key).?;
    const good = try parse(a, "runners:\n  " ++ key ++ "\njob t\n  platforms: linux-x86_64\n  run: true\n");
    try std.testing.expect(good.trusts(k));
    try std.testing.expect(!good.trusts(@splat(0)));
    const bad = try parse(a, "runners:\n  " ++ key ++ "\njob t\n  platforms: linux-x86_64\n  rn: true\n");
    try std.testing.expect(!bad.trusts(k));
}

test "a key: hex or base58, 32 bytes" {
    const zero: [32]u8 = @splat(0);
    try std.testing.expectEqual(zero, parseKey("11111111111111111111111111111111").?);
    try std.testing.expectEqual(zero, parseKey(&(@as([64]u8, @splat('0')))).?);
    try std.testing.expect(parseKey(&(@as([63]u8, @splat('0')))) == null);
    try std.testing.expect(parseKey("1111111111111111111111111111111") == null); // 31 bytes
    try std.testing.expect(parseKey("0OIl") == null);
}
