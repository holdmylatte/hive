//! HV-173: the programs the helper and hive-runner start (git, ssh-keygen, curl, gh, and the
//! runner's sandbox tools), found at an absolute path and started by it, never by a bare name.
//!
//! A bare name is risky on Windows: Zig's spawn (like CreateProcess) looks in the current folder
//! before PATH, so a repository that commits a `git.bat` or `ssh-keygen.bat` at its top could run
//! when git starts this helper there. Here a name is looked up once: git in the folder git itself
//! names (`GIT_EXEC_PATH`, set for every program git starts), else in PATH's folders; only
//! absolute folders, so neither the current folder nor a relative PATH entry (".", "bin") is
//! searched, on any system. On Windows a name gets PATHEXT's endings, in its order, of those
//! CreateProcess runs (.com, .exe, .bat, .cmd).
//!
//! Callers use `programs.run` and `programs.spawn` in place of std.process's: argv[0] (what the
//! program sees, and what tests compare) stays the bare name, `.exe` names the file. `init` copies the environment's
//! PATH, PATHEXT and GIT_EXEC_PATH at the start of main; not thread-safe (neither program starts
//! programs from more than one thread).

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const path = std.fs.path;

pub const Exe = std.process.ReplaceOptions.Exe;
pub const Error = error{ FileNotFound, OutOfMemory };

/// What the search reads: the environment's values, and which system's rules apply.
pub const Vars = struct {
    PATH: []const u8 = "",
    PATHEXT: []const u8 = "",
    GIT_EXEC_PATH: []const u8 = "",
    windows: bool = builtin.os.tag == .windows,
};

var arena_state: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
var vars: ?Vars = null;
const Found = struct { name: []const u8, at: ?[]const u8 };
var found: std.ArrayList(Found) = .empty;

/// Copies what the search needs from `env` (the process's environment, at the start of main).
pub fn init(env: *const std.process.Environ.Map) void {
    const a = arena_state.allocator();
    const copy = struct {
        fn f(al: Allocator, v: ?[]const u8) []const u8 {
            return al.dupe(u8, v orelse "") catch "";
        }
    }.f;
    // no PATH at all: std's spawn searched its default folders outside Windows, and so does this
    const PATH = env.get("PATH") orelse if (builtin.os.tag == .windows) "" else std.Io.Threaded.default_PATH;
    vars = .{ .PATH = copy(a, PATH), .PATHEXT = copy(a, env.get("PATHEXT")), .GIT_EXEC_PATH = copy(a, env.get("GIT_EXEC_PATH")) };
    found.clearRetainingCapacity();
}

fn current() Vars {
    if (vars == null) {
        // unit tests start programs without a main: the test runner's environment
        if (builtin.is_test) {
            var m = std.testing.environ.createMap(arena_state.allocator()) catch @panic("out of memory");
            init(&m);
        } else @panic("programs.init wasn't called");
    }
    return vars.?;
}

/// How to start `name`: at the absolute path `where` finds. A name that is already a path
/// (it holds a separator) is started as given, never searched for.
pub fn exe(io: Io, name: []const u8) Error!Exe {
    if (hasSeparator(name, builtin.os.tag == .windows)) return .detect;
    return .{ .explicit = .{ .dir = .cwd(), .path = try where(io, name) } };
}

/// std.process.run, with argv[0] started from where `where` finds it (the same errors: a
/// program not found is error.FileNotFound, as before).
pub fn run(gpa: Allocator, io: Io, options: std.process.RunOptions) std.process.RunError!std.process.RunResult {
    var o = options;
    o.exe = try exe(io, o.argv[0]);
    return std.process.run(gpa, io, o);
}

/// std.process.spawn, with argv[0] started from where `where` finds it.
pub fn spawn(io: Io, options: std.process.SpawnOptions) std.process.SpawnError!std.process.Child {
    var o = options;
    o.exe = try exe(io, o.argv[0]);
    return std.process.spawn(io, o);
}

/// `name`'s absolute path, looked up once (error.FileNotFound, as spawning it would give).
pub fn where(io: Io, name: []const u8) Error![]const u8 {
    for (found.items) |f| if (std.mem.eql(u8, f.name, name)) return f.at orelse error.FileNotFound;
    const a = arena_state.allocator();
    const fs: FileSystem = .{ .io = io };
    const at = try find(a, current(), name, fs);
    try found.append(a, .{ .name = try a.dupe(u8, name), .at = at });
    return at orelse error.FileNotFound;
}

/// The real file system's answer: a file there (and, outside Windows, one this user may run).
const FileSystem = struct {
    io: Io,
    pub fn runnable(fs: FileSystem, p: []const u8) bool {
        const st = Io.Dir.cwd().statFile(fs.io, p, .{}) catch return false;
        if (st.kind != .file) return false;
        if (builtin.os.tag != .windows) Io.Dir.cwd().access(fs.io, p, .{ .execute = true }) catch return false;
        return true;
    }
};

fn hasSeparator(name: []const u8, windows: bool) bool {
    return std.mem.indexOfScalar(u8, name, '/') != null or (windows and (std.mem.indexOfScalar(u8, name, '\\') != null or std.mem.indexOfScalar(u8, name, ':') != null));
}

fn isAbsolute(p: []const u8, windows: bool) bool {
    if (!windows) return path.isAbsolutePosix(p);
    // a drive and a separator (C:\, C:/) or a UNC share (\\server\share); not "\dir"
    // (the current drive's root) nor "C:dir" (relative to that drive's current folder)
    if (p.len >= 3 and std.ascii.isAlphabetic(p[0]) and p[1] == ':' and (p[2] == '\\' or p[2] == '/')) return true;
    return p.len >= 3 and (p[0] == '\\' or p[0] == '/') and (p[1] == '\\' or p[1] == '/') and p[2] != '\\' and p[2] != '/';
}

/// The endings CreateProcess runs, in PATHEXT's order (its default when unset).
fn endings(v: Vars, out: *[4][]const u8) [][]const u8 {
    const runs = [_][]const u8{ ".com", ".exe", ".bat", ".cmd" };
    var n: usize = 0;
    var it = std.mem.tokenizeScalar(u8, if (std.mem.trim(u8, v.PATHEXT, " ").len == 0) ".COM;.EXE;.BAT;.CMD" else v.PATHEXT, ';');
    while (it.next()) |e| {
        const t = std.mem.trim(u8, e, " ");
        for (runs) |r| if (std.ascii.eqlIgnoreCase(t, r)) {
            for (out[0..n]) |had| {
                if (std.ascii.eqlIgnoreCase(had, r)) break;
            } else if (n < out.len) {
                out[n] = r;
                n += 1;
            }
        };
    }
    return out[0..n];
}

/// Where `name` is under `v`'s rules, or null; `fs.runnable(path)` says whether a file is there.
/// Never the current folder, never a relative PATH entry.
pub fn find(gpa: Allocator, v: Vars, name: []const u8, fs: anytype) Allocator.Error!?[]const u8 {
    if (name.len == 0 or hasSeparator(name, v.windows)) return null;
    var names_buf: [5][]const u8 = undefined;
    var names: [][]const u8 = names_buf[0..1];
    names[0] = name;
    if (v.windows) {
        var ends_buf: [4][]const u8 = undefined;
        const ends = endings(v, &ends_buf);
        // a name with an ending CreateProcess runs is tried as it is first
        const ext = path.extension(name);
        var n: usize = 0;
        for (ends) |e| if (std.ascii.eqlIgnoreCase(ext, e)) {
            names_buf[0] = name;
            n = 1;
        };
        for (ends) |e| {
            names_buf[n] = try std.mem.concat(gpa, u8, &.{ name, e });
            n += 1;
        }
        names = names_buf[0..n];
    }
    const sep: u8 = if (v.windows) '\\' else '/';
    const exec_path = std.mem.trim(u8, v.GIT_EXEC_PATH, " ");
    if (std.mem.eql(u8, name, "git") and isAbsolute(exec_path, v.windows)) {
        if (try first(gpa, exec_path, names, sep, fs)) |p| return p;
    }
    var it = std.mem.tokenizeScalar(u8, v.PATH, if (v.windows) ';' else ':');
    while (it.next()) |raw| {
        var dir = if (v.windows) std.mem.trim(u8, raw, " ") else raw;
        if (v.windows and dir.len >= 2 and dir[0] == '"' and dir[dir.len - 1] == '"') dir = dir[1 .. dir.len - 1];
        if (!isAbsolute(dir, v.windows)) continue;
        if (try first(gpa, dir, names, sep, fs)) |p| return p;
    }
    return null;
}

fn first(gpa: Allocator, dir: []const u8, names: []const []const u8, sep: u8, fs: anytype) Allocator.Error!?[]const u8 {
    const d = std.mem.trimEnd(u8, dir, if (sep == '\\') "\\/" else "/");
    for (names) |n| {
        const p = if (d.len == 0) try std.mem.concat(gpa, u8, &.{ &.{sep}, n }) else try std.mem.concat(gpa, u8, &.{ d, &.{sep}, n });
        if (fs.runnable(p)) return p;
    }
    return null;
}

const testing = std.testing;

/// A made-up file system for Windows' rules: the files it holds.
const Fake = struct {
    files: []const []const u8,
    pub fn runnable(f: Fake, p: []const u8) bool {
        for (f.files) |x| if (std.mem.eql(u8, x, p)) return true;
        return false;
    }
};

test "HV-173: a program is found in absolute PATH folders, never the current folder" {
    if (builtin.os.tag == .windows) return error.SkipZigTest; // POSIX rules on a real file system
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;

    // the current folder holds a repository's `git` and `git.bat`; the real one is in bin/
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "repo");
    try tmp.dir.createDirPath(io, "bin");
    try tmp.dir.createDirPath(io, "libexec");
    for ([_][]const u8{ "repo/git", "repo/git.bat", "repo/ssh-keygen", "bin/git" }) |f| {
        const file = try tmp.dir.createFile(io, f, .{ .permissions = .executable_file });
        file.close(io);
    }
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    const bin = try path.join(a, &.{ root, "bin" });
    const repo = try path.join(a, &.{ root, "repo" });
    const libexec = try path.join(a, &.{ root, "libexec" });
    const prev = try std.process.currentPathAlloc(io, a);
    try std.process.setCurrentPath(io, repo);
    defer std.process.setCurrentPath(io, prev) catch {};

    const fs: FileSystem = .{ .io = io };
    // empty, ".", relative and the current folder's own relative names are skipped
    const PATH = try std.mem.join(a, ":", &.{ "", ".", "repo", "./", bin });
    const got = (try find(a, .{ .PATH = PATH, .windows = false }, "git", fs)).?;
    try testing.expectEqualStrings(try path.join(a, &.{ bin, "git" }), got);
    // only in the current folder: not found (spawn would say FileNotFound too)
    try testing.expectEqual(null, try find(a, .{ .PATH = PATH, .windows = false }, "ssh-keygen", fs));
    try testing.expectEqual(null, try find(a, .{ .PATH = ".:repo", .windows = false }, "git", fs));
    // git's own folder first, when it holds git; else PATH
    try testing.expectEqualStrings(try path.join(a, &.{ bin, "git" }), (try find(a, .{ .PATH = "", .GIT_EXEC_PATH = bin, .windows = false }, "git", fs)).?);
    try testing.expectEqualStrings(try path.join(a, &.{ bin, "git" }), (try find(a, .{ .PATH = bin, .GIT_EXEC_PATH = libexec, .windows = false }, "git", fs)).?);
    // a relative GIT_EXEC_PATH is ignored too
    try testing.expectEqual(null, try find(a, .{ .PATH = "", .GIT_EXEC_PATH = "repo", .windows = false }, "git", fs));
    // a name holding a separator is never searched for
    try testing.expectEqual(null, try find(a, .{ .PATH = bin, .windows = false }, "./git", fs));
}

test "HV-173: Windows' rules: PATHEXT's order, absolute folders only, quotes, git's own folder" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const fs: Fake = .{
        .files = &.{
            "C:\\work\\repo\\git.bat", // a repository's, in the current folder
            ".\\git.exe",
            "C:\\Program Files\\Git\\cmd\\git.exe",
            "C:\\Program Files\\Git\\mingw64\\libexec\\git-core\\git.exe",
            "C:\\Program Files\\Git\\usr\\bin\\ssh-keygen.exe",
            "C:\\tools\\gh.cmd",
            "C:\\tools\\gh.bat",
            "\\\\server\\share\\curl.exe",
        },
    };
    const PATH = ".;repo;C:repo;\\work\\repo;;\"C:\\Program Files\\Git\\cmd\";C:\\Program Files\\Git\\usr\\bin\\;C:\\tools;\\\\server\\share";
    const v: Vars = .{ .PATH = PATH, .windows = true };
    try testing.expectEqualStrings("C:\\Program Files\\Git\\cmd\\git.exe", (try find(a, v, "git", fs)).?);
    try testing.expectEqualStrings("C:\\Program Files\\Git\\usr\\bin\\ssh-keygen.exe", (try find(a, v, "ssh-keygen", fs)).?);
    // PATHEXT's default order (.bat before .cmd), or its own
    try testing.expectEqualStrings("C:\\tools\\gh.bat", (try find(a, v, "gh", fs)).?);
    try testing.expectEqualStrings("C:\\tools\\gh.cmd", (try find(a, .{ .PATH = PATH, .PATHEXT = ".CMD;.BAT;.PS1", .windows = true }, "gh", fs)).?);
    try testing.expectEqual(null, try find(a, .{ .PATH = PATH, .PATHEXT = ".PS1", .windows = true }, "gh", fs));
    try testing.expectEqualStrings("\\\\server\\share\\curl.exe", (try find(a, v, "curl", fs)).?);
    try testing.expectEqualStrings("C:\\tools\\gh.cmd", (try find(a, v, "gh.cmd", fs)).?);
    // git's own folder (git sets GIT_EXEC_PATH for the programs it starts)
    try testing.expectEqualStrings("C:\\Program Files\\Git\\mingw64\\libexec\\git-core\\git.exe", (try find(a, .{ .PATH = PATH, .GIT_EXEC_PATH = "C:\\Program Files\\Git\\mingw64\\libexec\\git-core", .windows = true }, "git", fs)).?);
    // only relative folders: nothing
    try testing.expectEqual(null, try find(a, .{ .PATH = ".;repo;C:repo;\\work\\repo", .GIT_EXEC_PATH = "repo", .windows = true }, "git", fs));
    try testing.expectEqual(null, try find(a, v, "repo\\git", fs));
    try testing.expectEqual(null, try find(a, v, "C:git", fs));
}

test "HV-173: where caches, and exe starts by the absolute path" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;
    vars = .{ .PATH = "/usr/bin:/bin", .windows = false };
    found.clearRetainingCapacity();
    defer vars = null;
    const sh = try where(io, "sh");
    try testing.expect(path.isAbsolute(sh));
    try testing.expectEqual(sh.ptr, (try where(io, "sh")).ptr);
    try testing.expectError(error.FileNotFound, where(io, "no-such-program-hv173"));
    switch (try exe(io, "sh")) {
        .explicit => |e| try testing.expectEqualStrings(sh, e.path),
        else => return error.TestUnexpectedResult,
    }
    try testing.expect(try exe(io, "/bin/sh") == .detect);
    const r = try std.process.run(testing.allocator, io, .{ .exe = try exe(io, "sh"), .argv = &.{ "sh", "-c", "echo $0" } });
    defer testing.allocator.free(r.stdout);
    defer testing.allocator.free(r.stderr);
    try testing.expectEqualStrings("sh\n", r.stdout);
}
