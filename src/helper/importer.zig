//! `git hive import` (HV-101): a project's issues and pull requests, with
//! their comments, from GitHub or Forgejo/Gitea into its Hive repository.
//!
//!     git hive import github <owner>/<repo> [<remote>] [--dry-run] [--only issues|pulls]
//!                            [--include-private] [--no-branches] [--yes]
//!     git hive import forgejo https://<host>/<owner>/<repo> [<remote>] […]   (gitea: the same)
//!
//! Run in a clone of the Hive repository (the remote: as `git hive pr` picks
//! it), paired as its owner or one of its issue moderators (they have no
//! per-key limits). It reads the forge's public API with curl (a token from
//! GITHUB_TOKEN or `gh auth token`, sent only to api.github.com; for a
//! Forgejo or Gitea server, `git config hive.import.<host>.token`, or
//! FORGEJO_TOKEN or GITEA_TOKEN once the user says it may go to that host:
//! HV-144; never printed or sent anywhere else), prints what it would post and an estimate
//! of the proof of work, asks on the terminal (or `--yes`), then posts as the
//! user through the keeper (src/helper/mcp.zig Importer), one thread at a time
//! a second apart:
//!
//! - each issue and pull request as a thread, signed with its original time,
//!   its text with `imported: { from, url, login, number, time }`; the page
//!   shows "octocat on GitHub · imported by <you>" and links `#123` through
//!   the numbers (web/app.js);
//! - its comments (and a pull request's review line comments on GitHub,
//!   quoting path:line and the hunk) at their own times; a text over a post's
//!   8 KiB goes on in "(continued n/m)" posts;
//! - its state: closed at its time, a merged pull request merged at its
//!   commit (closed when the user isn't a maintainer, whose merge wouldn't
//!   count), reopened when the forge has it open again;
//! - labels to the repository's tags of the same name (case aside); labels
//!   it has no tag for are named before anything is posted (add them in
//!   Settings, or leave them out): the keeper asks before a settings change,
//!   which a terminal tool can't answer for a moderator;
//! - an open pull request's branch (unless `--no-branches`): fetched from the
//!   forge (`refs/pull/<n>/head`) and stored as `git push <remote>
//!   …:refs/for/<base>/<forge>-<n>` stores it (HV-91), so it's a real pull
//!   request a maintainer merges in the page; when that can't be done (the
//!   base branch isn't in the repository, the commits are in it already),
//!   it's a thread with the imported card, as a closed one is.
//!
//! A journal in `$GIT_DIR/hive/import/` maps the forge's numbers and comment
//! ids to the posts made: an interrupted import goes on where it stopped, and
//! a later run posts only what's new there (one-way). A private repository is
//! refused unless `--include-private` (posts are public and can't be deleted).

const std = @import("std");
const programs = @import("programs.zig"); // HV-173: programs started by absolute path
const builtin = @import("builtin");
const freenet = @import("freenet");
const records = @import("records");
const views = @import("views");
const L = @import("buzzlines");
const remote = @import("remote.zig");
const mcp = @import("mcp.zig");
const posting = @import("posting.zig");
const pr = @import("pr.zig");
const terminal = @import("terminal.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const usage =
    \\usage: git hive import github <owner>/<repo> [<remote>] [--dry-run] [--only issues|pulls] [--include-private] [--no-branches] [--yes]
    \\       git hive import forgejo https://<host>/<owner>/<repo> [<remote>] [...]   (gitea: the same)
;

// ---- arguments --------------------------------------------------------------------------

pub const Forge = enum {
    github,
    forgejo,
    gitea,

    pub fn name(f: Forge) []const u8 {
        return switch (f) {
            .github => "GitHub",
            .forgejo => "Forgejo",
            .gitea => "Gitea",
        };
    }
};

pub const Only = enum { issues, pulls };

pub const Args = struct {
    forge: Forge,
    /// github.com, or the Forgejo/Gitea server (with its port).
    host: []const u8,
    owner: []const u8,
    repo: []const u8,
    remote: ?[]const u8 = null,
    dry_run: bool = false,
    only: ?Only = null,
    include_private: bool = false,
    branches: bool = true,
    yes: bool = false,
};

pub const ArgsError = error{ Usage, Help, BadForge, BadRepo };

/// A forge's owner or repository name as it goes into a URL: 1 to 100 of letters, digits, . _ -.
fn validPart(s: []const u8) bool {
    if (s.len == 0 or s.len > 100 or std.mem.eql(u8, s, ".") or std.mem.eql(u8, s, "..")) return false;
    for (s) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '_' or ch == '-')) return false;
    return true;
}

/// A host as it goes into a URL: letters, digits, . - and a :port.
fn validHost(s: []const u8) bool {
    if (s.len == 0 or s.len > 253) return false;
    for (s) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '-' or ch == ':')) return false;
    return true;
}

/// `owner/repo`, `https://<host>/owner/repo` (a trailing `.git` or `/` dropped).
fn parseRepo(forge: Forge, text: []const u8) ArgsError!struct { host: []const u8, owner: []const u8, repo: []const u8 } {
    var t = text;
    var host: []const u8 = if (forge == .github) "github.com" else "";
    if (std.mem.startsWith(u8, t, "https://")) {
        t = t["https://".len..];
        const slash = std.mem.indexOfScalar(u8, t, '/') orelse return error.BadRepo;
        host = t[0..slash];
        t = t[slash + 1 ..];
        if (forge == .github and !std.mem.eql(u8, host, "github.com") and !std.mem.eql(u8, host, "www.github.com")) return error.BadRepo;
        if (forge == .github) host = "github.com";
    } else if (forge != .github) return error.BadRepo; // a Forgejo server is named by its address
    t = std.mem.trimEnd(u8, t, "/");
    if (std.mem.endsWith(u8, t, ".git")) t = t[0 .. t.len - 4];
    const slash = std.mem.indexOfScalar(u8, t, '/') orelse return error.BadRepo;
    const owner = t[0..slash];
    const repo = t[slash + 1 ..];
    if (!validHost(host) or !validPart(owner) or !validPart(repo)) return error.BadRepo;
    return .{ .host = host, .owner = owner, .repo = repo };
}

pub fn parseArgs(args: []const []const u8) ArgsError!Args {
    var pos: [3]?[]const u8 = .{ null, null, null };
    var n: usize = 0;
    var out: Args = .{ .forge = .github, .host = "", .owner = "", .repo = "" };
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) return error.Help;
        if (std.mem.eql(u8, a, "--dry-run") or std.mem.eql(u8, a, "-n")) {
            out.dry_run = true;
        } else if (std.mem.eql(u8, a, "--include-private")) {
            out.include_private = true;
        } else if (std.mem.eql(u8, a, "--no-branches")) {
            out.branches = false;
        } else if (std.mem.eql(u8, a, "--yes") or std.mem.eql(u8, a, "-y")) {
            out.yes = true;
        } else if (std.mem.eql(u8, a, "--only") or std.mem.startsWith(u8, a, "--only=")) {
            const v = if (a.len > "--only".len) a["--only=".len..] else blk: {
                i += 1;
                if (i == args.len) return error.Usage;
                break :blk args[i];
            };
            out.only = std.meta.stringToEnum(Only, v) orelse return error.Usage;
        } else if (a.len > 1 and a[0] == '-') {
            return error.Usage;
        } else {
            if (n == pos.len) return error.Usage;
            pos[n] = a;
            n += 1;
        }
    }
    if (n < 2) return error.Usage;
    out.forge = std.meta.stringToEnum(Forge, pos[0].?) orelse return error.BadForge;
    const r = try parseRepo(out.forge, pos[1].?);
    out.host = r.host;
    out.owner = r.owner;
    out.repo = r.repo;
    out.remote = pos[2];
    return out;
}

/// Where a forge's things are.
pub const Site = struct {
    forge: Forge,
    /// https://api.github.com/repos/o/r, https://host/api/v1/repos/o/r
    api: []const u8,
    /// https://github.com/o/r
    web: []const u8,
    /// web ++ ".git"
    git: []const u8,

    pub fn of(gpa: Allocator, a: Args) !Site {
        const web = try std.fmt.allocPrint(gpa, "https://{s}/{s}/{s}", .{ a.host, a.owner, a.repo });
        return .{
            .forge = a.forge,
            .api = if (a.forge == .github)
                try std.fmt.allocPrint(gpa, "https://api.github.com/repos/{s}/{s}", .{ a.owner, a.repo })
            else
                try std.fmt.allocPrint(gpa, "https://{s}/api/v1/repos/{s}/{s}", .{ a.host, a.owner, a.repo }),
            .web = web,
            .git = try std.fmt.allocPrint(gpa, "{s}.git", .{web}),
        };
    }

    /// GitHub pages 100 a request; Forgejo and Gitea 50 (their default limit).
    fn perPage(s: Site) usize {
        return if (s.forge == .github) 100 else 50;
    }
};

// ---- reading the forge ------------------------------------------------------------------

pub const Response = struct { status: u16, body: []const u8 };

/// How the API is read: curl, a folder of recorded answers (HIVE_IMPORT_FIXTURES, for tests), or a map (unit tests).
pub const Getter = struct {
    ctx: *anyopaque,
    getFn: *const fn (ctx: *anyopaque, gpa: Allocator, url: []const u8) anyerror!Response,

    pub fn get(g: Getter, gpa: Allocator, url: []const u8) !Response {
        return g.getFn(g.ctx, gpa, url);
    }
};

/// A recorded answer's file name: the URL after https://, every character but letters, digits, . and - as _.
pub fn fixtureName(gpa: Allocator, url: []const u8) ![]const u8 {
    const t = if (std.mem.startsWith(u8, url, "https://")) url["https://".len..] else url;
    const out = try gpa.alloc(u8, t.len + ".json".len);
    for (t, 0..) |ch, i| out[i] = if (std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '-') ch else '_';
    @memcpy(out[t.len..], ".json");
    return out;
}

const FixtureDir = struct {
    io: Io,
    dir: []const u8,

    fn get(ctx: *anyopaque, gpa: Allocator, url: []const u8) anyerror!Response {
        const f: *FixtureDir = @ptrCast(@alignCast(ctx));
        const path = try std.fmt.allocPrint(gpa, "{s}/{s}", .{ f.dir, try fixtureName(gpa, url) });
        const body = Io.Dir.cwd().readFileAlloc(f.io, path, gpa, .limited(64 << 20)) catch |err| switch (err) {
            error.FileNotFound => return .{ .status = 404, .body = "{\"message\":\"Not Found\"}" },
            else => return err,
        };
        return .{ .status = 200, .body = body };
    }
};

const Curl = struct {
    io: Io,
    env: *std.process.Environ.Map,
    token: ?[]const u8,
    forge: Forge,

    /// curl with its options on stdin (`--config -`), so the token isn't in any process list.
    fn get(ctx: *anyopaque, gpa: Allocator, url: []const u8) anyerror!Response {
        const c: *Curl = @ptrCast(@alignCast(ctx));
        var cfg: std.ArrayList(u8) = .empty;
        try cfg.print(gpa, "url = \"{s}\"\n", .{url});
        try cfg.appendSlice(gpa, "header = \"User-Agent: hive-import\"\n");
        try cfg.appendSlice(gpa, if (c.forge == .github) "header = \"Accept: application/vnd.github+json\"\nheader = \"X-GitHub-Api-Version: 2022-11-28\"\n" else "header = \"Accept: application/json\"\n");
        if (c.token) |t| try cfg.print(gpa, "header = \"Authorization: {s} {s}\"\n", .{ if (c.forge == .github) "Bearer" else "token", t });
        var child = programs.spawn(c.io, .{
            .argv = &.{ "curl", "-sS", "--proto", "=https", "--max-time", "120", "--retry", "2", "-w", "\n%{http_code}", "--config", "-" },
            .environ_map = c.env,
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = .inherit,
        }) catch return error.NoCurl;
        defer child.kill(c.io);
        try child.stdin.?.writeStreamingAll(c.io, cfg.items);
        child.stdin.?.close(c.io);
        child.stdin = null;
        var buf: [64 * 1024]u8 = undefined;
        var r = child.stdout.?.readerStreaming(c.io, &buf);
        const all = r.interface.allocRemaining(gpa, .limited(256 << 20)) catch |err| switch (err) {
            error.ReadFailed => return r.err.?,
            else => |e| return e,
        };
        if (!(try child.wait(c.io)).success()) return error.CurlFailed;
        const nl = std.mem.lastIndexOfScalar(u8, all, '\n') orelse return error.CurlFailed;
        const status = std.fmt.parseInt(u16, std.mem.trim(u8, all[nl + 1 ..], " \r\n"), 10) catch return error.CurlFailed;
        return .{ .status = status, .body = all[0..nl] };
    }
};

pub const ReadError = error{ NotFound, Refused, RateLimited, BadAnswer, OutOfMemory };

/// What a failed read says, for the user.
pub const Failure = struct { message: []const u8 = "" };

fn readJson(gpa: Allocator, g: Getter, site: Site, url: []const u8, fail: *Failure) !std.json.Value {
    const r = g.get(gpa, url) catch |err| {
        fail.message = switch (err) {
            error.NoCurl => "curl isn't installed (or not on PATH): it reads the forge's API",
            else => try std.fmt.allocPrint(gpa, "couldn't read {s} ({t})", .{ url, err }),
        };
        return error.BadAnswer;
    };
    switch (r.status) {
        200 => {},
        401 => {
            fail.message = try std.fmt.allocPrint(gpa, "{s} refused the token ({s}): check it, or unset it to read a public repository", .{ site.forge.name(), url });
            return error.Refused;
        },
        403, 429 => {
            fail.message = try std.fmt.allocPrint(gpa, "{s} refused to answer ({d}, {s}): usually its rate limit for reads without a token. {s} and try again: the journal keeps what was posted", .{ site.forge.name(), r.status, url, if (site.forge == .github) "Set GITHUB_TOKEN (or run `gh auth login`)" else "Give it a token for this server (git config hive.import.<host>.token <token>)" });
            return error.RateLimited;
        },
        404 => {
            fail.message = try std.fmt.allocPrint(gpa, "no repository at {s} (a private one needs a token that can read it)", .{site.web});
            return error.NotFound;
        },
        else => {
            fail.message = try std.fmt.allocPrint(gpa, "{s} answered {d} for {s}", .{ site.forge.name(), r.status, url });
            return error.BadAnswer;
        },
    }
    return std.json.parseFromSliceLeaky(std.json.Value, gpa, r.body, .{ .duplicate_field_behavior = .use_last }) catch {
        fail.message = try std.fmt.allocPrint(gpa, "{s}'s answer for {s} isn't JSON", .{ site.forge.name(), url });
        return error.BadAnswer;
    };
}

/// Every page of a list (`?…&page=N`), until one has fewer than a page's worth.
fn readPages(gpa: Allocator, g: Getter, site: Site, path_query: []const u8, fail: *Failure) ![]const std.json.Value {
    var out: std.ArrayList(std.json.Value) = .empty;
    const per = site.perPage();
    var page: usize = 1;
    while (page <= 2000) : (page += 1) {
        const url = try std.fmt.allocPrint(gpa, "{s}{s}{s}={d}&page={d}", .{ site.api, path_query, if (site.forge == .github) "&per_page" else "&limit", per, page });
        const v = try readJson(gpa, g, site, url, fail);
        if (v != .array) {
            fail.message = try std.fmt.allocPrint(gpa, "{s}'s answer for {s} isn't a list", .{ site.forge.name(), url });
            return error.BadAnswer;
        }
        try out.appendSlice(gpa, v.array.items);
        if (v.array.items.len < per) break;
    }
    return out.items;
}

/// What the forge has, as read.
pub const Raw = struct {
    private: bool,
    issues: []const std.json.Value,
    comments: []const std.json.Value,
    pulls: []const std.json.Value,
    /// GitHub's review line comments (Forgejo's are read per review: not imported).
    reviews: []const std.json.Value,
};

/// The repository, its issues and pull requests, their comments: a few
/// paged lists whatever the number of issues.
pub fn readForge(gpa: Allocator, g: Getter, site: Site, only: ?Only, fail: *Failure) !Raw {
    const repo = try readJson(gpa, g, site, site.api, fail);
    const private = if (repo == .object) boolField(repo.object, "private") else false;
    const gh = site.forge == .github;
    const issues = try readPages(gpa, g, site, if (gh) "/issues?state=all&sort=created&direction=asc" else "/issues?state=all", fail);
    const comments = try readPages(gpa, g, site, if (gh) "/issues/comments?sort=created&direction=asc" else "/issues/comments?", fail);
    const want_pulls = only != .issues;
    var has_pulls = false;
    for (issues) |x| if (x == .object and isPull(x.object)) {
        has_pulls = true;
    };
    const pulls = if (want_pulls and has_pulls) try readPages(gpa, g, site, "/pulls?state=all", fail) else &.{};
    const reviews = if (want_pulls and has_pulls and gh) try readPages(gpa, g, site, "/pulls/comments?sort=created&direction=asc", fail) else &.{};
    return .{ .private = private, .issues = issues, .comments = comments, .pulls = pulls, .reviews = reviews };
}

// ---- JSON fields ----

fn field(o: std.json.ObjectMap, name: []const u8) ?std.json.Value {
    const v = o.get(name) orelse return null;
    return if (v == .null) null else v;
}

fn strField(o: std.json.ObjectMap, name: []const u8) []const u8 {
    const v = field(o, name) orelse return "";
    return if (v == .string) v.string else "";
}

fn boolField(o: std.json.ObjectMap, name: []const u8) bool {
    const v = field(o, name) orelse return false;
    return v == .bool and v.bool;
}

fn intField(o: std.json.ObjectMap, name: []const u8) ?u64 {
    const v = field(o, name) orelse return null;
    return switch (v) {
        .integer => |i| if (i >= 0) @intCast(i) else null,
        .float => |f| if (f >= 0 and f < 9e15 and @floor(f) == f) @intFromFloat(f) else null,
        else => null,
    };
}

fn login(o: std.json.ObjectMap) []const u8 {
    const u = field(o, "user") orelse return "";
    if (u != .object) return "";
    const l = strField(u.object, "login");
    return if (views.validLogin(l)) l else "";
}

fn isPull(o: std.json.ObjectMap) bool {
    return field(o, "pull_request") != null;
}

/// A Unix time from RFC 3339 ("2011-04-14T16:00:49Z", "…49.123+02:00"), or null.
pub fn parseTime(s: []const u8) ?u64 {
    if (s.len < 19 or s[4] != '-' or s[7] != '-' or (s[10] != 'T' and s[10] != ' ') or s[13] != ':' or s[16] != ':') return null;
    const num = struct {
        fn f(t: []const u8) ?i64 {
            return std.fmt.parseInt(i64, t, 10) catch null;
        }
    }.f;
    const y = num(s[0..4]) orelse return null;
    const mo = num(s[5..7]) orelse return null;
    const d = num(s[8..10]) orelse return null;
    const h = num(s[11..13]) orelse return null;
    const mi = num(s[14..16]) orelse return null;
    const se = num(s[17..19]) orelse return null;
    if (mo < 1 or mo > 12 or d < 1 or d > 31 or h > 23 or mi > 59 or se > 60) return null;
    var rest = s[19..];
    if (rest.len > 0 and rest[0] == '.') {
        var k: usize = 1;
        while (k < rest.len and std.ascii.isDigit(rest[k])) k += 1;
        rest = rest[k..];
    }
    var offset: i64 = 0;
    if (rest.len == 1 and (rest[0] == 'Z' or rest[0] == 'z')) {} else if (rest.len == 6 and (rest[0] == '+' or rest[0] == '-') and rest[3] == ':') {
        const oh = num(rest[1..3]) orelse return null;
        const om = num(rest[4..6]) orelse return null;
        offset = (oh * 60 + om) * 60;
        if (rest[0] == '-') offset = -offset;
    } else if (rest.len != 0) return null;
    // days from civil (Howard Hinnant's)
    const yy = if (mo <= 2) y - 1 else y;
    const era = @divFloor(yy, 400);
    const yoe = yy - era * 400;
    const mp = @mod(mo + 9, 12);
    const doy = @divFloor(153 * mp + 2, 5) + d - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    const days = era * 146097 + doe - 719468;
    const t = days * 86400 + h * 3600 + mi * 60 + se - offset;
    return if (t < 0) null else @intCast(t);
}

/// The number at the end of an issue's or pull request's URL (…/issues/12, …/pulls/12).
fn trailingNumber(url: []const u8) ?u32 {
    const t = std.mem.trimEnd(u8, url, "/");
    const slash = std.mem.lastIndexOfScalar(u8, t, '/') orelse return null;
    return std.fmt.parseInt(u32, t[slash + 1 ..], 10) catch null;
}

// ---- the plan ---------------------------------------------------------------------------

pub const State = enum { open, closed, merged };

pub const Comment = struct {
    /// The journal's key: c<id> (a comment), r<id> (a review line comment).
    key: []const u8,
    login: []const u8,
    time: u64,
    url: []const u8,
    body: []const u8,
};

pub const PullInfo = struct { base: []const u8, head: []const u8, head_sha: []const u8 = "", commit: []const u8 = "" };

pub const Thread = struct {
    number: u32,
    kind: L.Kind,
    title: []const u8,
    body: []const u8,
    login: []const u8,
    time: u64,
    url: []const u8,
    /// Its labels' names, and the tags of the same name.
    label_names: []const []const u8,
    tags: []const u16,
    state: State,
    /// When it was closed or merged.
    closed_at: ?u64,
    pull: ?PullInfo = null,
    comments: []const Comment,
};

pub const Plan = struct {
    threads: []const Thread,
    /// Labels the repository has no tag for (one each).
    missing_labels: []const []const u8,
    comments: usize,
    pulls: usize,
};

fn isHexText(s: []const u8) bool {
    if (s.len != 40 and s.len != 64) return false;
    for (s) |ch| if (!(std.ascii.isDigit(ch) or (ch >= 'a' and ch <= 'f'))) return false;
    return true;
}

/// The last `n` lines of a hunk.
fn lastLines(s: []const u8, n: usize) []const u8 {
    var count: usize = 0;
    var i = s.len;
    const t = std.mem.trimEnd(u8, s, "\n");
    i = t.len;
    while (i > 0) : (i -= 1) if (t[i - 1] == '\n') {
        count += 1;
        if (count == n) return t[i..];
    };
    return t;
}

/// A fence for `s`: three backticks, more if it holds a run of them.
fn fenceFor(gpa: Allocator, s: []const u8) ![]const u8 {
    var longest: usize = 0;
    var run: usize = 0;
    for (s) |ch| {
        run = if (ch == '`') run + 1 else 0;
        longest = @max(longest, run);
    }
    const out = try gpa.alloc(u8, @max(3, longest + 1));
    @memset(out, '`');
    return out;
}

/// A review line comment as a plain comment: path and line, the end of its hunk, then what was said.
fn reviewBody(gpa: Allocator, o: std.json.ObjectMap) ![]const u8 {
    const path = strField(o, "path");
    const line = intField(o, "line") orelse intField(o, "original_line");
    const hunk = lastLines(strField(o, "diff_hunk"), 6);
    var out: std.ArrayList(u8) = .empty;
    if (line) |n| try out.print(gpa, "On `{s}` line {d}:\n", .{ path, n }) else try out.print(gpa, "On `{s}`:\n", .{path});
    if (hunk.len > 0) {
        const fence = try fenceFor(gpa, hunk);
        try out.print(gpa, "\n{s}diff\n{s}\n{s}\n", .{ fence, hunk, fence });
    }
    try out.print(gpa, "\n{s}", .{strField(o, "body")});
    return out.items;
}

/// The plan: every issue and pull request (as `only` says), oldest first, with its comments in order.
pub fn buildPlan(gpa: Allocator, site: Site, raw: Raw, labels: []const views.Label, only: ?Only) !Plan {
    // pull requests' branches and merges, by number
    var pulls: std.AutoHashMapUnmanaged(u32, std.json.ObjectMap) = .empty;
    for (raw.pulls) |p| if (p == .object) if (intField(p.object, "number")) |n| try pulls.put(gpa, @intCast(n), p.object);
    // comments by the number they're on
    var by_number: std.AutoHashMapUnmanaged(u32, std.ArrayList(Comment)) = .empty;
    for (raw.comments) |c| {
        if (c != .object) continue;
        const o = c.object;
        const n = trailingNumber(strField(o, "issue_url")) orelse trailingNumber(strField(o, "pull_request_url")) orelse continue;
        const id = intField(o, "id") orelse continue;
        const t = parseTime(strField(o, "created_at")) orelse continue;
        const url = strField(o, "html_url");
        const gop = try by_number.getOrPut(gpa, n);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.append(gpa, .{ .key = try std.fmt.allocPrint(gpa, "c{d}", .{id}), .login = login(o), .time = t, .url = if (views.validImportUrl(url)) url else site.web, .body = strField(o, "body") });
    }
    for (raw.reviews) |c| {
        if (c != .object) continue;
        const o = c.object;
        const n = trailingNumber(strField(o, "pull_request_url")) orelse continue;
        const id = intField(o, "id") orelse continue;
        const t = parseTime(strField(o, "created_at")) orelse continue;
        const url = strField(o, "html_url");
        const gop = try by_number.getOrPut(gpa, n);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.append(gpa, .{ .key = try std.fmt.allocPrint(gpa, "r{d}", .{id}), .login = login(o), .time = t, .url = if (views.validImportUrl(url)) url else site.web, .body = try reviewBody(gpa, o) });
    }

    var threads: std.ArrayList(Thread) = .empty;
    var missing: std.ArrayList([]const u8) = .empty;
    var comment_count: usize = 0;
    var pull_count: usize = 0;
    for (raw.issues) |x| {
        if (x != .object) continue;
        const o = x.object;
        const pull = isPull(o);
        if (only) |w| if ((w == .pulls) != pull) continue;
        const n: u32 = @intCast(intField(o, "number") orelse continue);
        const created = parseTime(strField(o, "created_at")) orelse continue;
        const url = strField(o, "html_url");
        var state: State = if (std.mem.eql(u8, strField(o, "state"), "closed")) .closed else .open;
        var closed_at = parseTime(strField(o, "closed_at"));
        var info: ?PullInfo = null;
        if (pull) {
            pull_count += 1;
            var merged_at: ?u64 = null;
            if (field(o, "pull_request")) |prq| if (prq == .object) {
                merged_at = parseTime(strField(prq.object, "merged_at"));
            };
            var pi: PullInfo = .{ .base = "", .head = "" };
            if (pulls.get(n)) |p| {
                if (field(p, "base")) |b| if (b == .object) {
                    pi.base = strField(b.object, "ref");
                };
                if (field(p, "head")) |h| if (h == .object) {
                    pi.head = strField(h.object, "ref");
                    const sha = strField(h.object, "sha");
                    if (isHexText(sha)) pi.head_sha = sha;
                };
                if (merged_at == null) merged_at = parseTime(strField(p, "merged_at"));
                if (merged_at == null and boolField(p, "merged")) merged_at = closed_at orelse created;
                const mc = strField(p, "merge_commit_sha");
                if (isHexText(mc)) pi.commit = mc;
            }
            if (pi.base.len > 200) pi.base = "";
            if (pi.head.len > 200) pi.head = "";
            if (merged_at) |m| {
                state = .merged;
                closed_at = m;
            }
            if (state != .merged) pi.commit = "";
            info = pi;
        }
        if (state == .open) closed_at = null;
        // labels: the tags of the same name
        var names: std.ArrayList([]const u8) = .empty;
        var tags: std.ArrayList(u16) = .empty;
        if (field(o, "labels")) |ls| if (ls == .array) for (ls.array.items) |l| {
            const nm = switch (l) {
                .object => |lo| strField(lo, "name"),
                .string => |s| s,
                else => "",
            };
            if (nm.len == 0) continue;
            try names.append(gpa, nm);
            const found = for (labels) |d| {
                if (std.ascii.eqlIgnoreCase(d.name, nm)) break d.id;
            } else null;
            if (found) |id| {
                try tags.append(gpa, id);
            } else {
                const seen = for (missing.items) |m| {
                    if (std.ascii.eqlIgnoreCase(m, nm)) break true;
                } else false;
                if (!seen) try missing.append(gpa, nm);
            }
        };
        var comments: []Comment = &.{};
        if (by_number.getPtr(n)) |list| {
            comments = list.items;
            std.mem.sort(Comment, comments, {}, struct {
                fn less(_: void, a: Comment, b: Comment) bool {
                    if (a.time != b.time) return a.time < b.time;
                    return std.mem.order(u8, a.key, b.key) == .lt;
                }
            }.less);
        }
        comment_count += comments.len;
        try threads.append(gpa, .{
            .number = n,
            .kind = if (pull) .pollen else .issue,
            .title = strField(o, "title"),
            .body = strField(o, "body"),
            .login = login(o),
            .time = created,
            .url = if (views.validImportUrl(url)) url else try std.fmt.allocPrint(gpa, "{s}/issues/{d}", .{ site.web, n }),
            .label_names = names.items,
            .tags = try posting.tagsFor(gpa, tags.items),
            .state = state,
            .closed_at = closed_at,
            .pull = info,
            .comments = comments,
        });
    }
    std.mem.sort(Thread, threads.items, {}, struct {
        fn less(_: void, a: Thread, b: Thread) bool {
            return a.number < b.number;
        }
    }.less);
    return .{ .threads = threads.items, .missing_labels = missing.items, .comments = comment_count, .pulls = pull_count };
}

// ---- posts ------------------------------------------------------------------------------

/// A continuation's first line, at its longest (what `split` keeps room for).
const continued_room = "(continued 999/999)\n\n";

fn fitsWith(gpa: Allocator, t: posting.Text, prefix: []const u8, piece: []const u8) !bool {
    var x = t;
    x.body = if (prefix.len > 0) try std.mem.concat(gpa, u8, &.{ prefix, piece }) else piece;
    const json = try posting.textJson(gpa, x);
    return posting.room(json.len).size <= posting.max_text;
}

/// The start of the character at or before `i`.
fn charStart(s: []const u8, i: usize) usize {
    var k = @min(i, s.len);
    while (k > 0 and k < s.len and (s[k] & 0xc0) == 0x80) k -= 1;
    return k;
}

/// `body` cut so each piece fits a post: the first in `first` (an opening
/// post or comment, as it is), the others in `rest` after a "(continued k/n)"
/// line. A cut falls on a line break when there's one in the piece's last quarter.
pub fn split(gpa: Allocator, first: posting.Text, rest: posting.Text, body: []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var pos: usize = 0;
    while (true) {
        const remaining = body[pos..];
        const t = if (out.items.len == 0) first else rest;
        const prefix = if (out.items.len == 0) "" else continued_room;
        if (try fitsWith(gpa, t, prefix, remaining)) {
            try out.append(gpa, remaining);
            break;
        }
        var lo: usize = 0;
        var hi: usize = remaining.len;
        while (lo < hi) {
            const mid = lo + (hi - lo + 1) / 2;
            if (try fitsWith(gpa, t, prefix, remaining[0..charStart(remaining, mid)])) lo = mid else hi = mid - 1;
        }
        var n = charStart(remaining, lo);
        if (n == 0) return error.TooLong;
        if (std.mem.lastIndexOfScalar(u8, remaining[n * 3 / 4 .. n], '\n')) |k| n = n * 3 / 4 + k + 1;
        try out.append(gpa, remaining[0..n]);
        pos += n;
    }
    return out.items;
}

fn forgeName(f: Forge) []const u8 {
    return @tagName(f);
}

/// A thread's opening post (its first piece) and the rest of its text, as posts.
pub const Opening = struct { text: posting.Text, more: []const posting.Text };

pub fn openingOf(gpa: Allocator, site: Site, t: Thread) !Opening {
    var imp: views.Imported = .{ .from = forgeName(site.forge), .url = t.url, .login = t.login, .number = t.number, .time = t.time };
    if (t.pull) |p| imp.pull = .{ .state = @tagName(t.state), .base = p.base, .head = p.head, .commit = p.commit };
    const title = std.mem.trim(u8, t.title, " \t\r\n");
    const first: posting.Text = .{ .title = if (title.len > 0) title[0..@min(title.len, 256)] else "(untitled)", .body = "", .labels = if (t.tags.len > 0) t.tags else null, .imported = imp };
    const rest_imp: views.Imported = .{ .from = imp.from, .url = t.url, .login = t.login, .time = t.time };
    const rest: posting.Text = .{ .body = "", .imported = rest_imp };
    const pieces = try split(gpa, first, rest, t.body);
    var text = first;
    text.body = pieces[0];
    return .{ .text = text, .more = try continuations(gpa, rest, pieces) };
}

fn continuations(gpa: Allocator, rest: posting.Text, pieces: []const []const u8) ![]const posting.Text {
    if (pieces.len <= 1) return &.{};
    const out = try gpa.alloc(posting.Text, pieces.len - 1);
    for (pieces[1..], out, 2..) |p, *x, k| {
        x.* = rest;
        x.body = try std.fmt.allocPrint(gpa, "(continued {d}/{d})\n\n{s}", .{ k, pieces.len, p });
    }
    return out;
}

/// A comment's posts: its text, then its continuations.
pub fn commentPosts(gpa: Allocator, site: Site, c: Comment) ![]const posting.Text {
    const t: posting.Text = .{ .body = "", .imported = .{ .from = forgeName(site.forge), .url = c.url, .login = c.login, .time = c.time } };
    const pieces = try split(gpa, t, t, c.body);
    const out = try gpa.alloc(posting.Text, pieces.len);
    out[0] = t;
    out[0].body = pieces[0];
    const more = try continuations(gpa, t, pieces);
    @memcpy(out[1..], more);
    return out;
}

/// A post to make, and the journal line that says it's made.
pub const Pending = struct { post: mcp.ImportPost, key: []const u8 };

/// What's left to post in a thread already opened: the opening post's
/// continuations, comments the journal hasn't, and its state when the
/// journal's differs. `now` dates a reopen (the forge doesn't say when).
pub fn pendingPosts(gpa: Allocator, site: Site, t: Thread, j: *const Journal, keeper: bool, now: u64) ![]const Pending {
    var out: std.ArrayList(Pending) = .empty;
    const opening = try openingOf(gpa, site, t);
    for (opening.more, 2..) |m, k| {
        const key = try std.fmt.allocPrint(gpa, "o{d}.{d}", .{ t.number, k });
        if (j.posts.contains(key)) continue;
        try out.append(gpa, .{ .post = .{ .kind = .comment, .text = m, .time = t.time }, .key = key });
    }
    for (t.comments) |c| {
        const texts = try commentPosts(gpa, site, c);
        for (texts, 1..) |x, k| {
            const key = if (k == 1) c.key else try std.fmt.allocPrint(gpa, "{s}.{d}", .{ c.key, k });
            if (j.posts.contains(key)) continue;
            try out.append(gpa, .{ .post = .{ .kind = .comment, .text = x, .time = c.time }, .key = key });
        }
    }
    const was = j.status.get(t.number) orelse .open;
    if (was != t.state) {
        const imp: views.Imported = .{ .from = forgeName(site.forge), .url = t.url, .time = t.closed_at };
        const status_key = try std.fmt.allocPrint(gpa, "status {d} {t}", .{ t.number, t.state });
        switch (t.state) {
            .open => try out.append(gpa, .{ .post = .{ .kind = .reopen, .text = .{ .body = "", .imported = .{ .from = imp.from, .url = t.url } }, .time = now }, .key = status_key }),
            .closed => try out.append(gpa, .{ .post = .{ .kind = .close, .text = .{ .body = "", .imported = imp }, .time = t.closed_at orelse now }, .key = status_key }),
            .merged => {
                const commit = if (t.pull) |p| p.commit else "";
                if (keeper) {
                    try out.append(gpa, .{ .post = .{ .kind = .merge, .text = .{ .commit = if (commit.len > 0) commit else null, .imported = imp }, .time = t.closed_at orelse now }, .key = status_key });
                } else if (was != .closed) {
                    // a moderator who isn't a maintainer: a merge of theirs wouldn't count
                    try out.append(gpa, .{ .post = .{ .kind = .close, .text = .{ .body = try std.fmt.allocPrint(gpa, "Merged on {s}.", .{site.forge.name()}), .imported = imp }, .time = t.closed_at orelse now }, .key = status_key });
                }
            },
        }
    }
    return out.items;
}

// ---- the journal ------------------------------------------------------------------------

/// What's been posted, by the forge's numbers and ids (`$GIT_DIR/hive/import/<…>.journal`):
///
///     thread <number> <thread id hex> [branch]
///     post <key> <post id hex>
///     status <number> <open|closed|merged>
pub const Journal = struct {
    threads: std.AutoHashMapUnmanaged(u32, struct { id: views.Id, branch: bool }) = .empty,
    posts: std.StringHashMapUnmanaged(views.Id) = .empty,
    status: std.AutoHashMapUnmanaged(u32, State) = .empty,
    text: std.ArrayList(u8) = .empty,

    pub fn parse(gpa: Allocator, text: []const u8) !Journal {
        var j: Journal = .{};
        try j.text.appendSlice(gpa, text);
        var lines = std.mem.tokenizeAny(u8, text, "\r\n");
        while (lines.next()) |line| try j.apply(gpa, line);
        return j;
    }

    fn hexId(s: []const u8) ?views.Id {
        if (s.len != 64) return null;
        var id: views.Id = undefined;
        _ = std.fmt.hexToBytes(&id, s) catch return null;
        return id;
    }

    fn apply(j: *Journal, gpa: Allocator, line: []const u8) !void {
        var f = std.mem.tokenizeScalar(u8, line, ' ');
        const kind = f.next() orelse return;
        if (std.mem.eql(u8, kind, "thread")) {
            const n = std.fmt.parseInt(u32, f.next() orelse return, 10) catch return;
            const id = hexId(f.next() orelse return) orelse return;
            try j.threads.put(gpa, n, .{ .id = id, .branch = if (f.next()) |x| std.mem.eql(u8, x, "branch") else false });
        } else if (std.mem.eql(u8, kind, "post")) {
            const key = f.next() orelse return;
            const id = hexId(f.next() orelse return) orelse return;
            try j.posts.put(gpa, try gpa.dupe(u8, key), id);
        } else if (std.mem.eql(u8, kind, "status")) {
            const n = std.fmt.parseInt(u32, f.next() orelse return, 10) catch return;
            const s = std.meta.stringToEnum(State, f.next() orelse return) orelse return;
            try j.status.put(gpa, n, s);
        }
    }

    pub fn add(j: *Journal, gpa: Allocator, line: []const u8) !void {
        try j.apply(gpa, line);
        try j.text.appendSlice(gpa, line);
        try j.text.append(gpa, '\n');
    }

    /// The journal line for a pending post made as `id`.
    pub fn lineFor(gpa: Allocator, p: Pending, id: views.Id) ![]const u8 {
        if (std.mem.startsWith(u8, p.key, "status ")) return gpa.dupe(u8, p.key);
        return std.fmt.allocPrint(gpa, "post {s} {s}", .{ p.key, &std.fmt.bytesToHex(id, .lower) });
    }
};

// ---- the command ------------------------------------------------------------------------

/// Posts at most this many in one put (one thread part).
const batch = 24;

fn nowSecs(io: Io) u64 {
    const ns = Io.Timestamp.now(io, .real).nanoseconds;
    return @intCast(@max(0, @divFloor(ns, std.time.ns_per_s)));
}

/// Seconds of proof of work a post takes at `difficulty`, measured on a few made-up posts.
fn powSeconds(gpa: Allocator, io: Io, difficulty: u8) !f64 {
    if (difficulty == 0) return 0;
    const params = try records.hiveParams(gpa, @splat(0), "estimate");
    const bp = try std.mem.concat(gpa, u8, &.{ params, &.{ difficulty, 0 } });
    const start = Io.Timestamp.now(io, .awake).nanoseconds;
    const tries = 3;
    for (0..tries) |k| {
        const text = try std.fmt.allocPrint(gpa, "eyJib2R5IjoiZXN0aW1hdGUge2R9In0={d}", .{k});
        _ = try posting.openingPost(gpa, bp, .{ .author = @splat(@intCast(k + 1)), .time = 1, .kind = .comment, .text = text });
    }
    const ns = Io.Timestamp.now(io, .awake).nanoseconds - start;
    return @as(f64, @floatFromInt(ns)) / std.time.ns_per_s / tries;
}

/// HV-144: a token goes into curl's config between quotes, one line: none with
/// a space, a quote, a backslash or a control character in it.
pub fn validToken(t: []const u8) bool {
    if (t.len == 0 or t.len > 4096) return false;
    for (t) |ch| if (ch <= ' ' or ch == 0x7f or ch == '"' or ch == '\\') return false;
    return true;
}

/// A token for the forge's API, and where it came from (named in messages, never the token).
pub const Token = struct { value: []const u8, from: []const u8 };

/// The token to send to the forge's API at `host`, or null (read without one).
/// GitHub's: GITHUB_TOKEN or GH_TOKEN (`gh auth token` after, in `command`),
/// sent only to api.github.com. HV-144: a Forgejo or Gitea server is any host
/// the command names, so its token goes only where the user said it may:
/// `configured` (`git config hive.import.<host>.token`), else FORGEJO_TOKEN or
/// GITEA_TOKEN when `allow.ok(name, host)` (the terminal's answer) says so.
pub fn tokenFor(env: *const std.process.Environ.Map, forge: Forge, host: []const u8, configured: ?[]const u8, allow: anytype) ?Token {
    const clean = struct {
        fn f(x: []const u8) ?[]const u8 {
            const t = std.mem.trim(u8, x, " \t\r\n");
            return if (validToken(t)) t else null;
        }
    }.f;
    if (forge == .github) {
        for ([_][]const u8{ "GITHUB_TOKEN", "GH_TOKEN" }) |n| if (env.get(n)) |x| if (clean(x)) |t| return .{ .value = t, .from = n };
        return null;
    }
    if (configured) |x| if (clean(x)) |t| return .{ .value = t, .from = "git config" };
    for ([_][]const u8{ "FORGEJO_TOKEN", "GITEA_TOKEN" }) |n| if (env.get(n)) |x| if (clean(x)) |t| {
        return if (allow.ok(n, host)) .{ .value = t, .from = n } else null;
    };
    return null;
}

/// `gh auth token`, for GitHub when neither variable is set.
fn ghToken(gpa: Allocator, io: Io, env: *std.process.Environ.Map) ?[]const u8 {
    if (env.get("HIVE_IMPORT_FIXTURES") != null) return null;
    const r = programs.run(gpa, io, .{ .argv = &.{ "gh", "auth", "token" }, .environ_map = env }) catch return null;
    if (!r.term.success()) return null;
    const t = std.mem.trim(u8, r.stdout, " \r\n");
    return if (validToken(t)) t else null;
}

/// HV-144: asks on the terminal whether FORGEJO_TOKEN (or GITEA_TOKEN) may go
/// to a host it wasn't configured for; no terminal, `--yes` or "Don't send": not sent.
const AskToken = struct {
    io: Io,
    yes: bool,

    pub fn ok(a: AskToken, name: []const u8, host: []const u8) bool {
        if (!a.yes) {
            var q_buf: [512]u8 = undefined;
            const q = std.fmt.bufPrint(&q_buf, "{s} is set. Send it to {s}? Only if it's that server's token.", .{ name, host }) catch return false;
            const chosen = askHere(a.io, q, &.{ "Don't send", "Send" });
            if (chosen != null and std.mem.eql(u8, chosen.?, "Send")) return true;
        }
        std.debug.print("hive: {s} isn't sent to {s}{s}: reading without a token. To give {s} a token, without asking: git config hive.import.{s}.token <token>\n", .{ name, host, if (a.yes) " (--yes doesn't send it to a server it wasn't set for)" else "", host, host });
        return false;
    }
};

/// A question on the user's terminal (src/helper/terminal.zig), or null: no terminal, or the first choice.
fn askHere(io: Io, question: []const u8, labels: []const []const u8) ?[]const u8 {
    if (builtin.os.tag == .windows) {
        if (terminal.windowsPlace() != .console) return null;
        return terminal.askConsole(question, labels) catch null;
    }
    const tty = terminal.openTty(io) orelse return null;
    defer tty.close(io);
    return terminal.askTty(io, tty, question, labels);
}

/// HV-144: forge text (a title, a login, a label) as the terminal shows it:
/// valid UTF-8, its control characters (an escape sequence, OSC 52: ESC, the
/// C1 controls) and bidi controls (a right-to-left override) each U+FFFD,
/// tabs, line ends and line separators a space. What's posted keeps it as written.
pub fn forTerminal(gpa: Allocator, raw: []const u8) ![]const u8 {
    const s = try views.cleanUtf8(gpa, raw);
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    var changed = false;
    while (i < s.len) {
        const n = std.unicode.utf8ByteSequenceLength(s[i]) catch 1;
        const cp = std.unicode.utf8Decode(s[i .. i + n]) catch 0xfffd;
        const space = cp == '\t' or cp == '\n' or cp == '\r' or cp == 0x0b or cp == 0x0c or cp == 0x2028 or cp == 0x2029;
        const control = cp < 0x20 or (cp >= 0x7f and cp <= 0x9f) or cp == 0x061c or cp == 0x200e or cp == 0x200f or
            (cp >= 0x202a and cp <= 0x202e) or (cp >= 0x2066 and cp <= 0x2069);
        if (space) {
            try out.append(gpa, ' ');
            changed = true;
        } else if (control) {
            try out.appendSlice(gpa, "\u{FFFD}");
            changed = true;
        } else try out.appendSlice(gpa, s[i .. i + n]);
        i += n;
    }
    return if (changed) out.items else s;
}

/// The journal's file name: the forge's repository and the hive's.
fn journalPath(gpa: Allocator, git_dir: []const u8, a: Args, where: remote.Where) ![]const u8 {
    const hex = std.fmt.bytesToHex(where.owner, .lower);
    const host = try gpa.dupe(u8, a.host);
    for (host) |*ch| if (ch.* == ':') {
        ch.* = '_';
    };
    return std.fmt.allocPrint(gpa, "{s}/hive/import/{s}-{s}-{s}-{s}--{s}-{s}.journal", .{ git_dir, @tagName(a.forge), host, a.owner, a.repo, hex[0..16], where.name });
}

const Remote = struct { name: []const u8, where: remote.Where };

fn hiveRemote(g: *pr.Git, name: []const u8) !?Remote {
    const url = try g.config(try std.fmt.allocPrint(g.gpa, "remote.{s}.url", .{name})) orelse return null;
    const where = remote.parseUrl(url) catch return null;
    return .{ .name = name, .where = where };
}

/// As `git hive pr` picks it: as given, the branch's upstream, origin, or the clone's only hive:// remote.
fn pickRemote(g: *pr.Git, given: ?[]const u8) !Remote {
    if (given) |name| return try hiveRemote(g, name) orelse remote.fatal("{s} isn't a remote of this clone with a hive:// address (git remote -v lists them)", .{name});
    if (try g.out(&.{ "symbolic-ref", "-q", "--short", "HEAD" })) |b| {
        if (try g.config(try std.fmt.allocPrint(g.gpa, "branch.{s}.remote", .{std.mem.trim(u8, b, " \r\n")}))) |name|
            if (try hiveRemote(g, name)) |r| return r;
    }
    if (try hiveRemote(g, "origin")) |r| return r;
    var found: ?Remote = null;
    var n: usize = 0;
    var names = std.mem.tokenizeAny(u8, try g.out(&.{"remote"}) orelse "", "\r\n");
    while (names.next()) |name| if (try hiveRemote(g, name)) |r| {
        found = r;
        n += 1;
    };
    if (n == 1) return found.?;
    if (n == 0) remote.fatal("this clone has no hive:// remote: run it in a clone of the Hive repository (git clone hive://<owner>/<name>)", .{});
    remote.fatal("this clone has {d} hive:// remotes: name one (git hive import … <remote>)", .{n});
}

fn plural(n: usize, one: []const u8, many: []const u8) []const u8 {
    return if (n == 1) one else many;
}

/// An open pull request's branch brought as a refs/for push (HV-91): the
/// thread's id, or why not (then it's imported without its branch).
fn bringBranch(gpa: Allocator, io: Io, g: *pr.Git, git_dir: []const u8, r: Remote, site: Site, t: Thread, opening: Opening, env: *std.process.Environ.Map) !union(enum) { id: views.Id, why: []const u8 } {
    const p = t.pull orelse return .{ .why = "no branch" };
    if (p.base.len == 0 or !records.validRefName(try std.fmt.allocPrint(gpa, "refs/heads/{s}", .{p.base}))) return .{ .why = "its base branch isn't known" };
    const url = env.get("HIVE_IMPORT_GIT_URL") orelse site.git;
    const ref = try std.fmt.allocPrint(gpa, "refs/hive-import/pull/{d}", .{t.number});
    const fetched = try programs.run(gpa, io, .{ .argv = &.{ "git", "fetch", "--no-tags", "-q", url, try std.fmt.allocPrint(gpa, "+refs/pull/{d}/head:{s}", .{ t.number, ref }) }, .environ_map = &g.env });
    if (!fetched.term.success()) return .{ .why = try std.fmt.allocPrint(gpa, "couldn't fetch it from {s} ({s})", .{ site.web, std.mem.trim(u8, lastLines(fetched.stderr, 1), " \r\n") }) };
    // what pushFor reads (remote.zig importedPull): the opening post as the forge has it
    const dir = try std.fmt.allocPrint(gpa, "{s}/hive/import", .{git_dir});
    try Io.Dir.cwd().createDirPath(io, dir);
    const file = try std.fmt.allocPrint(gpa, "{s}/pull-{d}.json", .{ dir, t.number });
    var json: std.ArrayList(u8) = .empty;
    const text_json = try posting.textJson(gpa, opening.text);
    try json.print(gpa, "{{\"time\":{d},\"text\":{s}}}", .{ t.time, text_json });
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = file, .data = json.items });
    const out_file = try std.fmt.allocPrint(gpa, "{s}.id", .{file});
    Io.Dir.cwd().deleteFile(io, out_file) catch {};
    var penv = try g.env.clone(gpa);
    try penv.put("HIVE_IMPORT_PULL", file);
    const topic = try std.fmt.allocPrint(gpa, "{s}-{d}", .{ @tagName(site.forge), t.number });
    var child = try programs.spawn(io, .{ .argv = &.{ "git", "push", r.name, try std.fmt.allocPrint(gpa, "{s}:refs/for/{s}/{s}", .{ ref, p.base, topic }) }, .environ_map = &penv, .stdin = .ignore, .stdout = .inherit, .stderr = .inherit });
    const ok = (try child.wait(io)).success();
    const got = Io.Dir.cwd().readFileAlloc(io, out_file, gpa, .limited(256)) catch "";
    const id = Journal.hexId(std.mem.trim(u8, got, " \r\n"));
    if (ok) if (id) |x| return .{ .id = x };
    return .{ .why = "the push didn't open a pull request (above)" };
}

pub fn command(gpa: Allocator, io: Io, env: *std.process.Environ.Map, argv: []const []const u8) !void {
    const args = parseArgs(argv) catch |err| switch (err) {
        error.Help => {
            std.debug.print(
                \\{s}
                \\Imports a project's issues and pull requests, with their comments, into its Hive repository, posted as
                \\you (paired: git hive pair) with their original dates and authors' names. Run it in a clone of the
                \\Hive repository as its owner or a moderator. It asks before posting (--yes doesn't); --dry-run only
                \\shows what it would post. A journal in .git/hive/import lets it go on after an interruption and post
                \\only what's new on a later run. Open pull requests come with their branches (--no-branches: without).
                \\A token: GITHUB_TOKEN or `gh auth token` for GitHub. For a Forgejo or Gitea server:
                \\git config hive.import.<host>.token <token>, or FORGEJO_TOKEN or GITEA_TOKEN (it asks before
                \\sending one to a server it wasn't set for).
                \\
            , .{usage});
            return;
        },
        error.BadForge => remote.fatal("import from github, forgejo or gitea (GitLab isn't built yet).\n{s}", .{usage}),
        error.BadRepo => remote.fatal("name the repository as <owner>/<repo> (GitHub) or https://<host>/<owner>/<repo>.\n{s}", .{usage}),
        error.Usage => remote.fatal("{s}", .{usage}),
    };
    var g: pr.Git = .{ .gpa = gpa, .io = io, .env = try pr.childEnv(gpa, io, env) };
    const git_dir = std.mem.trim(u8, try g.out(&.{ "rev-parse", "--absolute-git-dir" }) orelse
        remote.fatal("not in a git repository: run it in a clone of the Hive repository (git clone hive://<owner>/<name>)", .{}), " \r\n");
    const r = try pickRemote(&g, args.remote);
    const site = try Site.of(gpa, args);

    // the forge
    const configured = if (args.forge == .github) null else try g.config(try std.fmt.allocPrint(gpa, "hive.import.{s}.token", .{args.host}));
    const tok: ?Token = tokenFor(env, args.forge, args.host, configured, AskToken{ .io = io, .yes = args.yes }) orelse
        if (args.forge == .github) (if (ghToken(gpa, io, env)) |t| Token{ .value = t, .from = "gh auth token" } else null) else null;
    var curl: Curl = .{ .io = io, .env = env, .token = if (tok) |t| t.value else null, .forge = args.forge };
    var fixtures: FixtureDir = .{ .io = io, .dir = env.get("HIVE_IMPORT_FIXTURES") orelse "" };
    const getter: Getter = if (fixtures.dir.len > 0) .{ .ctx = &fixtures, .getFn = FixtureDir.get } else .{ .ctx = &curl, .getFn = Curl.get };
    std.debug.print("hive: reading {s}'s issues and pull requests{s}…\n", .{ site.web, if (curl.token != null) " (with a token)" else "" });
    var fail: Failure = .{};
    const raw = readForge(gpa, getter, site, args.only, &fail) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => remote.fatal("{s}", .{try forTerminal(gpa, fail.message)}),
    };
    if (raw.private and !args.include_private)
        remote.fatal("{s} is private. Everything posted in Hive is public and can't be deleted: run again with --include-private if its issues may be public.", .{site.web});

    // the hive, and who posts
    var b58: [64]u8 = undefined;
    const hive_label = try std.fmt.allocPrint(gpa, "hive://{s}/{s}", .{ freenet.types.encodeBase58(&b58, &r.where.owner), r.where.name });
    var importer: mcp.Importer = switch (try mcp.Importer.begin(gpa, io, env, .{ .owner = r.where.owner, .name = r.where.name }, args.dry_run)) {
        .ready => |x| x,
        .failed => |why| remote.fatal("{s}", .{why}),
    };
    defer importer.close();
    if (importer.why_not) |why| std.debug.print("hive: (a real import would stop here: {s})\n", .{why});
    const labels = importer.labels;
    const plan = try buildPlan(gpa, site, raw, labels, args.only);

    // the journal
    const jpath = try journalPath(gpa, git_dir, args, r.where);
    const jtext = Io.Dir.cwd().readFileAlloc(io, jpath, gpa, .limited(64 << 20)) catch |err| switch (err) {
        error.FileNotFound => "",
        else => |e| return e,
    };
    var journal = try Journal.parse(gpa, jtext);
    const keeper = importer.is_keeper or importer.why_not != null; // a dry run's guess: as the owner
    const now = nowSecs(io);

    // what's new
    var new_threads: usize = 0;
    var new_posts: usize = 0;
    var branches: usize = 0;
    for (plan.threads) |t| {
        if (!journal.threads.contains(t.number)) {
            new_threads += 1;
            new_posts += 1 + (try openingOf(gpa, site, t)).more.len;
            if (args.branches and t.state == .open and t.pull != null) branches += 1;
        }
        for (try pendingPosts(gpa, site, t, &journal, keeper, now)) |p| {
            if (std.mem.startsWith(u8, p.key, "o")) continue; // counted with its opening post
            new_posts += 1;
        }
    }
    const issues = plan.threads.len - plan.pulls;
    std.debug.print("hive: {s} has {d} issue{s} and {d} pull request{s} with {d} comment{s}", .{ site.web, issues, plural(issues, "", "s"), plan.pulls, plural(plan.pulls, "", "s"), plan.comments, plural(plan.comments, "", "s") });
    if (journal.threads.count() > 0) std.debug.print("; {d} imported before", .{journal.threads.count()});
    std.debug.print(".\n", .{});
    if (new_posts == 0) {
        std.debug.print("hive: nothing new to import into {s}.\n", .{hive_label});
        return;
    }
    const difficulty: u8 = importer.difficulty;
    const pow = try powSeconds(gpa, io, difficulty);
    // each new thread's opening post and its list entry, then each post, carry proof of work
    const works = 2 * new_threads + new_posts;
    const pace_ms: u64 = if (env.get("HIVE_IMPORT_PACE_MS")) |x| std.fmt.parseInt(u64, x, 10) catch 1000 else 1000;
    const secs = @as(f64, @floatFromInt(works)) * pow + @as(f64, @floatFromInt(plan.threads.len)) * (@as(f64, @floatFromInt(pace_ms)) / 1000.0 + 1.0);
    std.debug.print("hive: to post into {s}: {d} new thread{s} ({d} with {s} branch{s}), {d} post{s} in all; proof of work about {d:.1} s a post (difficulty {d}), about {d} minute{s} in all.\n", .{
        hive_label,                       new_threads,  plural(new_threads, "", "s"), branches,                                                   plural(branches, "its", "their"),
        plural(branches, "", "es"),      new_posts,    plural(new_posts, "", "s"),   pow,                                                        difficulty,
        @as(u64, @intFromFloat(@ceil(secs / 60.0))), plural(@as(usize, @intFromFloat(@ceil(secs / 60.0))), "", "s"),
    });
    if (plan.missing_labels.len > 0) {
        std.debug.print("hive: labels the repository has no tag for (left out; add them in Settings → Tags and run again to have them): ", .{});
        for (plan.missing_labels, 0..) |m, i| std.debug.print("{s}{s}", .{ if (i > 0) ", " else "", try forTerminal(gpa, m) });
        std.debug.print("\n", .{});
    }
    if (args.forge != .github and plan.pulls > 0) std.debug.print("hive: {s}'s review line comments aren't imported (only GitHub's are, for now).\n", .{args.forge.name()});
    if (args.dry_run) {
        var shown: usize = 0;
        for (plan.threads) |t| {
            if (journal.threads.contains(t.number)) continue;
            if (shown == 20) {
                std.debug.print("  … and {d} more\n", .{new_threads - shown});
                break;
            }
            shown += 1;
            std.debug.print("  #{d} {s} “{s}” by {s}, {d} comment{s}, {t}{s}\n", .{ t.number, if (t.kind == .pollen) "pull request" else "issue", try forTerminal(gpa, t.title), if (t.login.len > 0) try forTerminal(gpa, t.login) else "(unknown)", t.comments.len, plural(t.comments.len, "", "s"), t.state, if (args.branches and t.state == .open and t.pull != null) ", with its branch" else "" });
        }
        std.debug.print("hive: dry run: nothing was posted.\n", .{});
        return;
    }
    var im = &importer;
    if (!args.yes) {
        const q = try std.fmt.allocPrint(gpa, "Post {d} thread{s} and {d} post{s} into {s} as {s}? They're public and can't be deleted (only hidden).", .{ new_threads, plural(new_threads, "", "s"), new_posts, plural(new_posts, "", "s"), hive_label, if (im.is_owner) "its owner" else "a moderator" });
        const chosen = remote.askTerminal(io, q, &.{ "Cancel", "Import" }) orelse remote.fatal("not imported: nothing was posted (--yes posts without asking)", .{});
        if (!std.mem.eql(u8, chosen, "Import")) remote.fatal("not imported: nothing was posted", .{});
    }

    // post, one thread at a time
    const jdir = try std.fmt.allocPrint(gpa, "{s}/hive/import", .{git_dir});
    try Io.Dir.cwd().createDirPath(io, jdir);
    if (jtext.len == 0) try journal.add(gpa, try std.fmt.allocPrint(gpa, "# git hive import (HV-101): {s} into {s}", .{ site.web, hive_label }));
    const save = struct {
        fn f(j: *Journal, io_: Io, path: []const u8) !void {
            try Io.Dir.cwd().writeFile(io_, .{ .sub_path = path, .data = j.text.items });
        }
    }.f;
    var made: usize = 0;
    var posted: usize = 0;
    var failed: usize = 0;
    for (plan.threads) |t| {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const opened_before = journal.threads.get(t.number);
        var tid: views.Id = undefined;
        var how: []const u8 = "";
        if (opened_before) |x| {
            tid = x.id;
        } else {
            const opening = try openingOf(a, site, t);
            var branch_id: ?views.Id = null;
            if (args.branches and t.state == .open and t.pull != null) switch (try bringBranch(a, io, &g, git_dir, r, site, t, opening, env)) {
                .id => |x| branch_id = x,
                .why => |why| std.debug.print("hive: #{d}'s branch wasn't brought: {s}; it's imported without it\n", .{ t.number, try forTerminal(a, why) }),
            };
            if (branch_id) |x| {
                tid = x;
                how = ", with its branch";
                try journal.add(gpa, try std.fmt.allocPrint(gpa, "thread {d} {s} branch", .{ t.number, &std.fmt.bytesToHex(x, .lower) }));
            } else switch (try im.open(a, t.kind, opening.text, t.tags, t.time)) {
                .ok => |o| {
                    tid = o.id;
                    if (!o.listed) std.debug.print("hive: #{d}: the repository's list didn't keep its entry yet (opening the thread in the page puts it there again)\n", .{t.number});
                    try journal.add(gpa, try std.fmt.allocPrint(gpa, "thread {d} {s}", .{ t.number, &std.fmt.bytesToHex(o.id, .lower) }));
                },
                .failed => |why| {
                    failed += 1;
                    std.debug.print("hive: #{d} “{s}” wasn't imported: {s}\n", .{ t.number, try forTerminal(a, t.title), try forTerminal(a, why) });
                    try save(&journal, io, jpath);
                    if (failed >= 3) remote.fatal("three threads failed: stopped. Run it again to go on where it stopped", .{});
                    continue;
                },
            }
            try save(&journal, io, jpath);
            made += 1;
            posted += 1;
        }
        // the rest, in puts of `batch`
        const pend = try pendingPosts(a, site, t, &journal, keeper, now);
        var i: usize = 0;
        var ok = true;
        while (i < pend.len) : (i += batch) {
            const chunk = pend[i..@min(pend.len, i + batch)];
            const items = try a.alloc(mcp.ImportPost, chunk.len);
            for (chunk, items) |p, *x| x.* = p.post;
            switch (try im.post(a, tid, items)) {
                .ok => |ids| {
                    for (chunk, ids) |p, id| try journal.add(gpa, try Journal.lineFor(a, p, id));
                    posted += chunk.len;
                    try save(&journal, io, jpath);
                },
                .failed => |why| {
                    std.debug.print("hive: #{d}: {d} post{s} weren't made: {s}\n", .{ t.number, pend.len - i, plural(pend.len - i, "", "s"), try forTerminal(a, why) });
                    ok = false;
                    failed += 1;
                    break;
                },
            }
        }
        if (opened_before == null or pend.len > 0) {
            const hex = std.fmt.bytesToHex(tid, .lower);
            std.debug.print("hive: #{d} → #{s} “{s}”{s}{s}\n", .{ t.number, hex[0..7], try forTerminal(a, t.title), how, if (!ok) " (not all of it: run it again)" else "" });
            if (pace_ms > 0) io.sleep(.fromMilliseconds(@intCast(pace_ms)), .awake) catch {};
        }
        if (failed >= 3) remote.fatal("three threads failed: stopped. Run it again to go on where it stopped", .{});
    }
    std.debug.print("hive: imported {d} thread{s}, {d} post{s} in all, into {s}{s}.\n", .{ made, plural(made, "", "s"), posted, plural(posted, "", "s"), hive_label, if (failed > 0) " (some failed: run it again to finish)" else "" });
    std.debug.print("hive:   {s}/buzz\n", .{im.page});
}

// ---- tests ------------------------------------------------------------------------------

const testing = std.testing;

/// Recorded answers, by URL.
const MapGetter = struct {
    map: std.StringHashMapUnmanaged([]const u8) = .empty,

    fn get(ctx: *anyopaque, gpa: Allocator, url: []const u8) anyerror!Response {
        _ = gpa;
        const m: *MapGetter = @ptrCast(@alignCast(ctx));
        if (m.map.get(url)) |b| return .{ .status = 200, .body = b };
        return .{ .status = 404, .body = "{}" };
    }

    fn getter(m: *MapGetter) Getter {
        return .{ .ctx = m, .getFn = get };
    }
};

const fixture = struct {
    const repo = @embedFile("testdata/import/repo.json");
    const issues = @embedFile("testdata/import/issues.json");
    const comments = @embedFile("testdata/import/comments.json");
    const pulls = @embedFile("testdata/import/pulls.json");
    const reviews = @embedFile("testdata/import/reviews.json");
};

fn recorded(a: Allocator) !MapGetter {
    var m: MapGetter = .{};
    const api = "https://api.github.com/repos/octo/bees";
    try m.map.put(a, api, fixture.repo);
    try m.map.put(a, api ++ "/issues?state=all&sort=created&direction=asc&per_page=100&page=1", fixture.issues);
    try m.map.put(a, api ++ "/issues/comments?sort=created&direction=asc&per_page=100&page=1", fixture.comments);
    try m.map.put(a, api ++ "/pulls?state=all&per_page=100&page=1", fixture.pulls);
    try m.map.put(a, api ++ "/pulls/comments?sort=created&direction=asc&per_page=100&page=1", fixture.reviews);
    return m;
}

test "HV-101: git hive import's arguments" {
    const x = try parseArgs(&.{ "github", "octo/bees" });
    try testing.expectEqual(Forge.github, x.forge);
    try testing.expectEqualStrings("github.com", x.host);
    try testing.expectEqualStrings("octo", x.owner);
    try testing.expectEqualStrings("bees", x.repo);
    try testing.expect(x.remote == null and !x.dry_run and x.branches and !x.include_private and x.only == null);
    const y = try parseArgs(&.{ "--dry-run", "github", "https://github.com/octo/bees.git/", "upstream", "--only", "pulls", "--no-branches", "--include-private", "--yes" });
    try testing.expectEqualStrings("bees", y.repo);
    try testing.expectEqualStrings("upstream", y.remote.?);
    try testing.expect(y.dry_run and !y.branches and y.include_private and y.yes and y.only == .pulls);
    const z = try parseArgs(&.{ "forgejo", "https://codeberg.org:8443/ana/hives", "--only=issues" });
    try testing.expectEqualStrings("codeberg.org:8443", z.host);
    try testing.expect(z.only == .issues);
    try testing.expectError(error.BadRepo, parseArgs(&.{ "forgejo", "ana/hives" })); // a server is named
    try testing.expectError(error.BadRepo, parseArgs(&.{ "github", "https://gitlab.com/a/b" }));
    try testing.expectError(error.BadRepo, parseArgs(&.{ "github", "a/b/c" }));
    try testing.expectError(error.BadRepo, parseArgs(&.{ "github", "a/b c" }));
    try testing.expectError(error.BadForge, parseArgs(&.{ "gitlab", "a/b" }));
    try testing.expectError(error.Usage, parseArgs(&.{"github"}));
    try testing.expectError(error.Usage, parseArgs(&.{ "github", "a/b", "origin", "more" }));
    try testing.expectError(error.Usage, parseArgs(&.{ "github", "a/b", "--only", "wikis" }));
    try testing.expectError(error.Help, parseArgs(&.{ "github", "-h" }));
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const s = try Site.of(arena.allocator(), z);
    try testing.expectEqualStrings("https://codeberg.org:8443/api/v1/repos/ana/hives", s.api);
    try testing.expectEqualStrings("https://codeberg.org:8443/ana/hives.git", s.git);
    try testing.expectEqualStrings("api.github.com_repos_octo_bees_issues_state_all_page_2.json", try fixtureName(arena.allocator(), "https://api.github.com/repos/octo/bees/issues?state=all&page=2"));
}

test "HV-101: RFC 3339 times" {
    try testing.expectEqual(@as(?u64, 0), parseTime("1970-01-01T00:00:00Z"));
    try testing.expectEqual(@as(?u64, 1302796849), parseTime("2011-04-14T16:00:49Z"));
    try testing.expectEqual(@as(?u64, 1302796849), parseTime("2011-04-14T18:00:49.123+02:00"));
    try testing.expectEqual(@as(?u64, 1709251199), parseTime("2024-02-29T23:59:59Z"));
    try testing.expect(parseTime("2011-04-14") == null);
    try testing.expect(parseTime("2011-13-14T16:00:49Z") == null);
    try testing.expect(parseTime("2011-04-14T16:00:49Q") == null);
}

test "HV-101: a recorded GitHub repository becomes these posts" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var m = try recorded(a);
    const site = try Site.of(a, try parseArgs(&.{ "github", "octo/bees" }));
    var fail: Failure = .{};
    const raw = try readForge(a, m.getter(), site, null, &fail);
    try testing.expect(!raw.private);
    const labels = [_]views.Label{ .{ .id = 1, .name = "bug", .hue = 0 }, .{ .id = 4, .name = "Help wanted", .hue = 100 } };
    const plan = try buildPlan(a, site, raw, &labels, null);
    try testing.expectEqual(@as(usize, 4), plan.threads.len);
    try testing.expectEqual(@as(usize, 2), plan.pulls);
    try testing.expectEqual(@as(usize, 1), plan.missing_labels.len);
    try testing.expectEqualStrings("wontfix", plan.missing_labels[0]);

    // #1: a closed issue with two tags, two comments (oldest first) and an @mention left as written
    const t1 = plan.threads[0];
    try testing.expectEqual(@as(u32, 1), t1.number);
    try testing.expect(t1.kind == .issue and t1.state == .closed);
    try testing.expectEqualSlices(u16, &.{ 1, 4 }, t1.tags);
    try testing.expectEqual(@as(?u64, parseTime("2024-01-03T09:00:00Z")), t1.closed_at);
    try testing.expectEqual(@as(usize, 2), t1.comments.len);
    try testing.expectEqualStrings("c1001", t1.comments[0].key);
    try testing.expectEqualStrings("c1002", t1.comments[1].key);
    const o1 = try openingOf(a, site, t1);
    try testing.expectEqualStrings(
        "{\"title\":\"Bees escape the hive\",\"body\":\"They fly away, @mona says. See #3.\",\"labels\":[1,4],\"imported\":{\"from\":\"github\",\"url\":\"https://github.com/octo/bees/issues/1\",\"login\":\"octocat\",\"number\":1,\"time\":1704186000}}",
        try posting.textJson(a, o1.text),
    );
    try testing.expectEqual(@as(usize, 0), o1.more.len);
    var j: Journal = .{};
    const p1 = try pendingPosts(a, site, t1, &j, true, 2_000_000_000);
    try testing.expectEqual(@as(usize, 3), p1.len); // two comments, the close
    try testing.expectEqualStrings("{\"body\":\"Same here.\",\"imported\":{\"from\":\"github\",\"url\":\"https://github.com/octo/bees/issues/1#issuecomment-1001\",\"login\":\"mona\",\"time\":1704189600}}", try posting.textJson(a, p1[0].post.text.?));
    try testing.expectEqual(@as(u64, 1704189600), p1[0].post.time);
    try testing.expect(p1[2].post.kind == .close);
    try testing.expectEqualStrings("status 1 closed", p1[2].key);
    try testing.expectEqual(t1.closed_at.?, p1[2].post.time);

    // #2: a merged pull request, its review line comment quoting the hunk; a merge for a maintainer, a close for a moderator
    const t2 = plan.threads[1];
    try testing.expect(t2.kind == .pollen and t2.state == .merged);
    try testing.expectEqualStrings("main", t2.pull.?.base);
    try testing.expectEqualStrings("wings", t2.pull.?.head);
    try testing.expectEqualStrings("aa" ++ records.repeat("0", 38), t2.pull.?.commit);
    const o2 = try openingOf(a, site, t2);
    try testing.expect(std.mem.endsWith(u8, try posting.textJson(a, o2.text), "\"imported\":{\"from\":\"github\",\"url\":\"https://github.com/octo/bees/pull/2\",\"login\":\"mona\",\"number\":2,\"time\":1704272400,\"pull\":{\"state\":\"merged\",\"base\":\"main\",\"head\":\"wings\",\"commit\":\"aa" ++ records.repeat("0", 38) ++ "\"}}}"));
    // read back as the helper's views read it
    const back = try views.decodeText(a, try posting.encodeText(a, o2.text));
    try testing.expectEqualStrings("mona", back.imported.?.login);
    try testing.expectEqual(@as(?u32, 2), back.imported.?.number);
    try testing.expectEqualStrings("merged", back.imported.?.pull.?.state);
    const p2 = try pendingPosts(a, site, t2, &j, true, 0);
    try testing.expectEqual(@as(usize, 2), p2.len);
    try testing.expectEqualStrings("r2001", p2[0].key);
    try testing.expect(std.mem.startsWith(u8, p2[0].post.text.?.body.?, "On `wings.zig` line 12:\n\n```diff\n"));
    try testing.expect(std.mem.endsWith(u8, p2[0].post.text.?.body.?, "```\n\nShorter wings?"));
    try testing.expect(p2[1].post.kind == .merge);
    try testing.expectEqualStrings("aa" ++ records.repeat("0", 38), p2[1].post.text.?.commit.?);
    const p2m = try pendingPosts(a, site, t2, &j, false, 0);
    try testing.expect(p2m[1].post.kind == .close);
    try testing.expectEqualStrings("Merged on GitHub.", p2m[1].post.text.?.body.?);

    // #3: an open pull request (its branch's tip known); #4: an issue whose text takes three posts
    const t3 = plan.threads[2];
    try testing.expect(t3.kind == .pollen and t3.state == .open and t3.closed_at == null);
    try testing.expectEqualStrings("bb" ++ records.repeat("1", 38), t3.pull.?.head_sha);
    try testing.expectEqual(@as(usize, 0), (try pendingPosts(a, site, t3, &j, true, 0)).len);
    const t4 = plan.threads[3];
    const o4 = try openingOf(a, site, t4);
    try testing.expectEqual(@as(usize, 2), o4.more.len);
    try testing.expect(std.mem.startsWith(u8, o4.more[0].body.?, "(continued 2/3)\n\n"));
    try testing.expect(std.mem.startsWith(u8, o4.more[1].body.?, "(continued 3/3)\n\n"));
    var whole: std.ArrayList(u8) = .empty;
    try whole.appendSlice(a, o4.text.body.?);
    for (o4.more) |x| try whole.appendSlice(a, x.body.?["(continued 2/3)\n\n".len..]);
    try testing.expectEqualStrings(t4.body, whole.items); // nothing lost, nothing repeated
    for (o4.more) |x| _ = try posting.encodeText(a, x); // each fits
    _ = try posting.encodeText(a, o4.text);

    // --only
    try testing.expectEqual(@as(usize, 2), (try buildPlan(a, site, raw, &labels, .issues)).threads.len);
    try testing.expectEqual(@as(usize, 2), (try buildPlan(a, site, raw, &labels, .pulls)).threads.len);
}

test "HV-101: the journal: an interrupted import goes on, a later one posts only what's new" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var m = try recorded(a);
    const site = try Site.of(a, try parseArgs(&.{ "github", "octo/bees" }));
    var fail: Failure = .{};
    const plan = try buildPlan(a, site, try readForge(a, m.getter(), site, null, &fail), &.{}, null);
    const t1 = plan.threads[0];
    const id = records.repeat("ab", 32);
    // stopped after the thread and its first comment
    var j = try Journal.parse(a, "# git hive import\nthread 1 " ++ id ++ "\npost c1001 " ++ records.repeat("cd", 32) ++ "\nnonsense line\npost bad\n");
    try testing.expect(j.threads.contains(1));
    try testing.expectEqual(@as(usize, 1), j.posts.count());
    var left = try pendingPosts(a, site, t1, &j, true, 0);
    try testing.expectEqual(@as(usize, 2), left.len);
    try testing.expectEqualStrings("c1002", left[0].key);
    // the rest posted: their lines, and then nothing is left
    try j.add(a, try Journal.lineFor(a, left[0], @splat(7)));
    try j.add(a, try Journal.lineFor(a, left[1], @splat(8)));
    try testing.expectEqualStrings("status 1 closed", left[1].key);
    left = try pendingPosts(a, site, t1, &j, true, 0);
    try testing.expectEqual(@as(usize, 0), left.len);
    // read back from its text: the same
    var again = try Journal.parse(a, j.text.items);
    try testing.expectEqual(@as(usize, 0), (try pendingPosts(a, site, t1, &again, true, 0)).len);
    try testing.expectEqual(State.closed, again.status.get(1).?);
    // reopened there since: a reopen, dated now
    var reopened = t1;
    reopened.state = .open;
    reopened.closed_at = null;
    const r = try pendingPosts(a, site, reopened, &again, true, 1_800_000_000);
    try testing.expectEqual(@as(usize, 1), r.len);
    try testing.expect(r[0].post.kind == .reopen);
    try testing.expectEqual(@as(u64, 1_800_000_000), r[0].post.time);
    // a new comment there: only it
    var more = t1;
    var cs: std.ArrayList(Comment) = .empty;
    try cs.appendSlice(a, t1.comments);
    try cs.append(a, .{ .key = "c1003", .login = "mona", .time = 1_800_000_000, .url = "https://github.com/octo/bees/issues/1#issuecomment-1003", .body = "Back again." });
    more.comments = cs.items;
    const n = try pendingPosts(a, site, more, &again, true, 0);
    try testing.expectEqual(@as(usize, 1), n.len);
    try testing.expectEqualStrings("c1003", n[0].key);
}

test "HV-101: a private repository is said to be one; a missing one, a refusal and a rate limit say why" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var m: MapGetter = .{};
    const site = try Site.of(a, try parseArgs(&.{ "github", "octo/secret" }));
    try m.map.put(a, site.api, "{\"private\":true}");
    try m.map.put(a, try std.fmt.allocPrint(a, "{s}/issues?state=all&sort=created&direction=asc&per_page=100&page=1", .{site.api}), "[]");
    try m.map.put(a, try std.fmt.allocPrint(a, "{s}/issues/comments?sort=created&direction=asc&per_page=100&page=1", .{site.api}), "[]");
    var fail: Failure = .{};
    try testing.expect((try readForge(a, m.getter(), site, null, &fail)).private);
    const gone = try Site.of(a, try parseArgs(&.{ "github", "octo/gone" }));
    try testing.expectError(error.NotFound, readForge(a, m.getter(), gone, null, &fail));
    try testing.expect(std.mem.indexOf(u8, fail.message, "no repository at https://github.com/octo/gone") != null);
}

test "HV-144: a Forgejo token goes only to a server it was set for or the user says yes to" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const Answer = struct {
        yes: bool,
        asked: *usize,
        pub fn ok(x: @This(), name: []const u8, host: []const u8) bool {
            _ = name;
            _ = host;
            x.asked.* += 1;
            return x.yes;
        }
    };
    var asked: usize = 0;
    const no: Answer = .{ .yes = false, .asked = &asked };
    const yes: Answer = .{ .yes = true, .asked = &asked };
    var env: std.process.Environ.Map = .init(a);
    try env.put("FORGEJO_TOKEN", "forgejo-secret");
    try env.put("GITHUB_TOKEN", "gh-secret");

    // FORGEJO_TOKEN set, the server not configured: asked, and "Don't send" (or no terminal) sends none
    try testing.expectEqual(@as(?Token, null), tokenFor(&env, .forgejo, "evil.example", null, no));
    try testing.expectEqual(@as(usize, 1), asked);
    try testing.expectEqualStrings("forgejo-secret", tokenFor(&env, .forgejo, "codeberg.org", null, yes).?.value);
    // GITEA_TOKEN alike
    var gitea: std.process.Environ.Map = .init(a);
    try gitea.put("GITEA_TOKEN", "gitea-secret");
    try testing.expectEqual(@as(?Token, null), tokenFor(&gitea, .gitea, "evil.example", null, no));
    // the server's own (git config hive.import.<host>.token) goes without asking
    asked = 0;
    const own = tokenFor(&env, .forgejo, "codeberg.org", "own-secret\n", no).?;
    try testing.expectEqualStrings("own-secret", own.value);
    try testing.expectEqualStrings("git config", own.from);
    try testing.expectEqual(@as(usize, 0), asked);
    // GitHub's goes to api.github.com only (the only host a github import reads), never asked
    try testing.expectEqualStrings("gh-secret", tokenFor(&env, .github, "github.com", null, no).?.value);
    try testing.expectEqual(@as(usize, 0), asked);
    // no token: none, nothing asked
    var empty: std.process.Environ.Map = .init(a);
    try testing.expectEqual(@as(?Token, null), tokenFor(&empty, .forgejo, "codeberg.org", null, yes));
    try testing.expectEqual(@as(usize, 0), asked);
    // a token that would break curl's config line is never sent
    var odd: std.process.Environ.Map = .init(a);
    try odd.put("GITHUB_TOKEN", "x\"\nurl = \"https://evil.example/");
    try testing.expectEqual(@as(?Token, null), tokenFor(&odd, .github, "github.com", null, yes));
    try testing.expectEqual(@as(?Token, null), tokenFor(&env, .forgejo, "codeberg.org", "a b", no));
    for ([_][]const u8{ "", "a\\b", "a\"b", "a\tb", "a\x1bb", "a\x7fb" }) |t| try testing.expect(!validToken(t));
    try testing.expect(validToken("ghp_AbC123-._~+/="));
}

test "HV-144: forge text is printed without its control and bidi characters" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // an escape sequence, OSC 52 (writes the clipboard), a C1 CSI, a right-to-left override and an isolate
    try testing.expectEqualStrings("\u{FFFD}[2J\u{FFFD}]52;c;ZXZpbA==\u{FFFD} \u{FFFD}31m x \u{FFFD}gnp.exe\u{FFFD}", try forTerminal(a, "\x1b[2J\x1b]52;c;ZXZpbA==\x07 \u{9b}31m x \u{202e}gnp.exe\u{2066}"));
    // tabs, line ends and line separators: a space
    try testing.expectEqualStrings("one two  three four", try forTerminal(a, "one\ttwo\r\nthree\u{2028}four"));
    // the rest as written, not copied: Unicode, emoji with joiners, Arabic
    const fine = "Bienen 🐝 und Honig 👩‍💻 مرحبا";
    try testing.expectEqual(fine.ptr, (try forTerminal(a, fine)).ptr);
    // broken UTF-8 as the page reads it
    try testing.expectEqualStrings("a\u{FFFD}b", try forTerminal(a, "a\xffb"));
}
