//! `git hive version` and `git hive update` (HV-102).
//!
//!     git hive version              this helper's version and platform; nothing is asked of the node
//!     git hive update [--force]     installs the published helper in this one's place
//!
//! The helper's files are signed with the tools key into freenet-zig's web
//! container (src/shared/tools.zig), at an address the key fixes: this build
//! names it (`tools_id.txt`, build.zig `addAppId`). A newer release replaces
//! the one there; the container refuses an older one. `update` reads that
//! state through your node, as everything else the helper reads (the node
//! checks the signature against the key the address commits to), checks that
//! signature itself too against the tools key this build embeds
//! (`tools_key.txt`, build.zig `addPublicKey`; HV-146) before anything is
//! written, so it doesn't rest on the node alone, takes
//! helper.txt's version and this platform's binary, checks the binary's
//! SHA-256 and size against helper.txt, and puts it in place of the running
//! program and its other name. It asks nothing on its own: no check in
//! `git fetch` or anywhere else (each read is the whole ~18 MB state).
//!
//! What it installs: a newer version than this one. The same version, a
//! build other than the published one (built from source, say) or an older
//! one only with --force.
//!
//! Replacing a program that's running: on macOS and Linux the new file is
//! written next to the old one and renamed over it, which is atomic, and the
//! running program keeps its old file until it exits. macOS kills a signed
//! program whose file changes in place, which a rename avoids; the file is
//! written by this program, not a browser, so it has no quarantine flag, and
//! Zig's linker signs the macOS builds ad hoc, as Apple silicon requires.
//! git-hive is a symlink to git-remote-hive (install.sh) and follows it; a
//! git-hive that's a file of its own is replaced too. On Windows a running
//! program can't be overwritten but can be renamed: each file becomes
//! `<name>.old` and the new one takes its name. git-hive.exe is a hard link
//! or a copy (install.ps1), so both names get the new file. The `.old` files
//! are deleted on the next `git hive version` or `update`. HV-181: those
//! renames open the file with delete access alone (`renameWindows`, as
//! MoveFileExW does); Zig's `Dir.rename` asks for write access too, which
//! Windows refuses for a running program (FileBusy), so up to 1.4.0 the
//! update never got past the first rename on Windows.
//!
//! HV-124: hive-runner, the CI runner, is a program of its own that
//! install.sh puts next to the helper only when asked (`--runner`). When it's
//! there (a file named `hive-runner` in the helper's folder) and the helper
//! is now the published release, `update` replaces it too with the published
//! one (runner.txt) if it differs. Nothing is installed where it wasn't.

const std = @import("std");
const builtin = @import("builtin");
const freenet = @import("freenet");
const archive = @import("archive");
const tools = @import("tools");
const remote = @import("remote.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Client = freenet.client.Client;

pub const own_version = @import("build_options").version;
const tools_id_txt = @embedFile("tools_id.txt");
const tools_key_txt = @embedFile("tools_key.txt");
/// The name the published binary for this machine has (null: none is built for it).
pub const platform = tools.platformName(builtin.os.tag, builtin.cpu.arch);
const windows = builtin.os.tag == .windows;

pub fn toolsId() [32]u8 {
    return remote.base58Key(std.mem.trim(u8, tools_id_txt, " \t\r\n")) catch unreachable; // build.zig writes it
}

/// The tools key's public half: what the published files are signed with (HV-146).
pub fn toolsKey() [32]u8 {
    return remote.base58Key(std.mem.trim(u8, tools_key_txt, " \t\r\n")) catch unreachable; // build.zig writes it
}

/// The archive in `state` if it's signed with `key` (HV-146): the bytes the
/// node returned are checked here, not only by the node.
pub fn signedArchive(key: [32]u8, state: []const u8) error{ InvalidState, BadSignature }![]const u8 {
    _ = try freenet.webapp.verifyState(key, state);
    return (try freenet.webapp.parseState(state)).archive;
}

pub fn versionCommand(gpa: Allocator, io: Io) !void {
    cleanOld(io, gpa);
    var buf: [256]u8 = undefined;
    var w = Io.File.stdout().writerStreaming(io, &buf);
    try w.interface.print("git-hive {s} ({s})\n", .{ own_version, platform orelse "no published build for this platform" });
    try w.interface.flush();
    var b58: [64]u8 = undefined;
    std.debug.print("Newer releases are at /v1/contract/web/{s}/ on your node: git hive update installs one.\n", .{freenet.types.encodeBase58(&b58, &toolsId())});
}

/// What `update` does with the published release.
pub const Plan = union(enum) {
    install: tools.Entry,
    /// the published one is this one
    up_to_date,
    /// this version, but another build of it
    other_build,
    /// this one is newer than the published one
    newer_here,
    /// nothing published for this platform
    no_build,
};

pub fn decide(own: []const u8, own_sha: [64]u8, m: tools.Manifest, plat: ?[]const u8, force: bool) Plan {
    var name_buf: [64]u8 = undefined;
    const name = std.fmt.bufPrint(&name_buf, "{s}{s}", .{ tools.binary_prefix, plat orelse return .no_build }) catch return .no_build;
    const entry = m.find(name) orelse return .no_build;
    const published = std.SemanticVersion.parse(m.version) catch return .no_build; // parseManifest checked it
    const mine = std.SemanticVersion.parse(own) catch return .{ .install = entry }; // build.zig.zon's: never
    return switch (published.order(mine)) {
        .gt => .{ .install = entry },
        .eq => if (std.mem.eql(u8, &entry.sha256, &own_sha)) .up_to_date else if (force) .{ .install = entry } else .other_build,
        .lt => if (force) .{ .install = entry } else .newer_here,
    };
}

/// HV-124: the hive-runner to install next to the helper: when one is there
/// (`installed`, its SHA-256), the helper is (or just became) the published
/// release, and the published runner for `plat` differs from it.
pub fn runnerPlan(plan: Plan, runners: ?tools.Manifest, plat: []const u8, installed: ?[64]u8) ?tools.Entry {
    const have = installed orelse return null;
    switch (plan) {
        .install, .up_to_date => {},
        else => return null,
    }
    var name_buf: [64]u8 = undefined;
    const name = std.fmt.bufPrint(&name_buf, "{s}{s}", .{ tools.runner_prefix, plat }) catch return null;
    const entry = (runners orelse return null).find(name) orelse return null;
    if (std.mem.eql(u8, &entry.sha256, &have)) return null;
    return entry;
}

/// The binary `entry` names, if it's in `files` as helper.txt describes it.
pub fn binaryFor(files: []const archive.File, entry: tools.Entry) error{ Missing, Mismatch }![]const u8 {
    const f = archive.find(files, entry.name) orelse return error.Missing;
    if (f.data.len != entry.size or !std.mem.eql(u8, &tools.sha256Hex(f.data), &entry.sha256)) return error.Mismatch;
    return f.data;
}

/// The files in `dir` to replace: `exe` (the running program, symlinks
/// resolved) and its other names, unless they're a symlink (which follows
/// the file it names).
pub fn targets(gpa: Allocator, io: Io, dir: Io.Dir, exe: []const u8, on_windows: bool) ![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    try list.append(gpa, exe);
    const names: []const []const u8 = if (on_windows) &.{ "git-remote-hive.exe", "git-hive.exe" } else &.{ "git-remote-hive", "git-hive" };
    for (names) |n| {
        if (std.mem.eql(u8, n, exe)) continue;
        const st = dir.statFile(io, n, .{ .follow_symlinks = false }) catch continue;
        if (st.kind == .file) try list.append(gpa, n);
    }
    return list.toOwnedSlice(gpa);
}

/// Which step of `replace` failed, for the error message.
pub const Step = enum {
    /// writing `.<name>.new`
    write,
    /// renaming the old file to `<name>.old` (Windows)
    set_aside,
    /// renaming `.<name>.new` to `<name>`
    put_in_place,

    pub fn text(s: Step) []const u8 {
        return switch (s) {
            .write => "writing the new file",
            .set_aside => "moving the old one aside",
            .put_in_place => "putting the new one in place",
        };
    }
};

/// Puts `data` in place of each of `names` in `dir`: written as `.<name>.new`
/// with the executable bit, then renamed over it; on Windows the old file is
/// first renamed to `<name>.old` (a running program can't be replaced, only
/// renamed). `step` says where it stopped when it returns an error.
pub fn replace(gpa: Allocator, io: Io, dir: Io.Dir, names: []const []const u8, data: []const u8, on_windows: bool, step: *Step) !void {
    for (names) |n| {
        const tmp = try std.fmt.allocPrint(gpa, ".{s}.new", .{n});
        defer gpa.free(tmp);
        step.* = .write;
        try dir.writeFile(io, .{ .sub_path = tmp, .data = data, .flags = .{ .permissions = .executable_file } });
        errdefer dir.deleteFile(io, tmp) catch {};
        if (on_windows) {
            const old = try std.fmt.allocPrint(gpa, "{s}.old", .{n});
            defer gpa.free(old);
            dir.deleteFile(io, old) catch {};
            step.* = .set_aside;
            renameIn(io, dir, n, old, on_windows) catch |err| switch (err) {
                error.FileNotFound => {},
                else => |e| return e,
            };
        }
        step.* = .put_in_place;
        try renameIn(io, dir, tmp, n, on_windows);
    }
}

/// `from` renamed to `to` in `dir`, replacing it. HV-181: on Windows not
/// with `Dir.rename`, which opens the file for writing as well as deleting
/// (Zig 0.17, `dirRenameWindowsInner`) and so gets FileBusy for the running
/// program; `renameWindows` asks for delete access alone.
fn renameIn(io: Io, dir: Io.Dir, from: []const u8, to: []const u8, on_windows: bool) !void {
    if (windows and on_windows) return renameWindows(io, dir, from, to);
    return dir.rename(from, dir, to, io);
}

/// HV-181: a rename as MoveFileExW does it: the file opened with DELETE and
/// SYNCHRONIZE only, every share mode, so a running program's file (whose
/// image Windows maps sharing read and delete, never write) can be opened,
/// then FileRenameInformation with REPLACE_IF_EXISTS. A sharing violation or
/// access denied is asked again for about 2 s: an antivirus often holds a
/// freshly written program for a moment.
fn renameWindows(io: Io, dir: Io.Dir, from: []const u8, to: []const u8) !void {
    const w = std.os.windows;
    const Threaded = std.Io.Threaded;
    const from_w = Threaded.sliceToPrefixedFileW(dir.handle, from, .{}) catch return error.BadPathName;
    const to_w = Threaded.sliceToPrefixedFileW(dir.handle, to, .{}) catch return error.BadPathName;

    var attempt: u5 = 0;
    while (true) : (attempt += 1) {
        const rc = renameOnce(w, dir.handle, from_w.span(), to_w.span());
        switch (rc) {
            .SUCCESS => return,
            .OBJECT_NAME_NOT_FOUND, .OBJECT_PATH_NOT_FOUND => return error.FileNotFound,
            .SHARING_VIOLATION, .ACCESS_DENIED, .DELETE_PENDING => {
                if (attempt == 9) return if (rc == .ACCESS_DENIED) error.AccessDenied else error.FileBusy;
                // 5, 10, 20 … 640 ms, then 640 ms: about 2 s in all
                io.sleep(.fromMilliseconds(@as(i64, 5) << @min(attempt, 7)), .awake) catch {};
            },
            else => return error.Unexpected,
        }
    }
}

fn renameOnce(comptime w: type, dir: w.HANDLE, from: [:0]const u16, to: [:0]const u16) w.NTSTATUS {
    var handle: w.HANDLE = undefined;
    var iosb: w.IO_STATUS_BLOCK = undefined;
    const attr: w.OBJECT.ATTRIBUTES = .{
        .RootDirectory = if (std.fs.path.isAbsoluteWindowsWtf16(from)) null else dir,
        .Attributes = .{},
        .ObjectName = @constCast(&w.UNICODE_STRING.init(from)),
        .SecurityDescriptor = null,
    };
    const open_rc = w.ntdll.NtCreateFile(
        &handle,
        .{ .STANDARD = .{ .RIGHTS = .{ .DELETE = true }, .SYNCHRONIZE = true } },
        &attr,
        &iosb,
        null,
        .{ .NORMAL = true },
        .VALID_FLAGS,
        .OPEN,
        .{ .NON_DIRECTORY_FILE = true, .IO = .SYNCHRONOUS_NONALERT, .OPEN_REPARSE_POINT = true },
        null,
        0,
    );
    if (open_rc != .SUCCESS) return open_rc;
    defer w.CloseHandle(handle);
    var info: w.FILE.RENAME_INFORMATION = .init(.{
        .Flags = .{ .REPLACE_IF_EXISTS = true },
        .RootDirectory = if (std.fs.path.isAbsoluteWindowsWtf16(to)) null else dir,
        .FileName = to,
    });
    const buf = info.toBuffer();
    return w.ntdll.NtSetInformationFile(handle, &iosb, buf.ptr, @intCast(buf.len), .Rename);
}

/// Deletes what an update on Windows left (`<name>.old`); quiet.
fn cleanOld(io: Io, gpa: Allocator) void {
    if (!windows) return;
    const dir_path = std.process.executableDirPathAlloc(io, gpa) catch return;
    var dir = Io.Dir.cwd().openDir(io, dir_path, .{}) catch return;
    defer dir.close(io);
    for ([_][]const u8{ "git-remote-hive.exe.old", "git-hive.exe.old" }) |n| dir.deleteFile(io, n) catch {};
}

const usage = "usage: git hive update [--force]";

pub fn command(gpa: Allocator, io: Io, env: *std.process.Environ.Map, args: []const []const u8) !void {
    var force = false;
    for (args) |arg| {
        if (std.mem.eql(u8, arg, "--force")) {
            force = true;
        } else if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            std.debug.print("{s}\nInstalls the published git helper in this one's place, if it's newer. --force installs it even if it isn't.\n", .{usage});
            return;
        } else fatal("{s}", .{usage});
    }
    cleanOld(io, gpa);
    const plat = platform orelse fatal("there's no published git helper for this computer ({t} {t}): build it from source (zig build)", .{ builtin.os.tag, builtin.cpu.arch });

    // the running program, symlinks resolved (git-hive → git-remote-hive)
    const exe_path = std.process.executablePathAlloc(io, gpa) catch |err| fatal("can't find this program's file ({t})", .{err});
    const dir_path = std.fs.path.dirname(exe_path) orelse fatal("can't find this program's folder", .{});
    const exe_name = std.fs.path.basename(exe_path);
    var dir = Io.Dir.cwd().openDir(io, dir_path, .{}) catch |err| fatal("can't open {s} ({t})", .{ dir_path, err });
    defer dir.close(io);
    const own_sha = tools.sha256Hex(dir.readFileAlloc(io, exe_name, gpa, .limited(256 << 20)) catch |err| fatal("can't read {s} ({t})", .{ exe_path, err }));

    const id = toolsId();
    var b58: [64]u8 = undefined;
    const state = try readState(gpa, io, env, id) orelse
        fatal("your node can't find Hive's git helper at {s}: nothing to update from yet", .{freenet.types.encodeBase58(&b58, &id)});
    const signed = signedArchive(toolsKey(), state) catch |err| switch (err) {
        error.InvalidState => fatal("the published helper's files don't parse: is this helper older than they are?", .{}),
        error.BadSignature => fatal("the helper's files your node returned aren't signed with Hive's tools key: nothing installed. Is hive.node a node you trust?", .{}),
    };
    const files = archive.unpackUpTo(gpa, signed, tools.max_archive, tools.max_files) catch fatal("the published helper's files don't unpack", .{});
    const manifest_file = archive.find(files, tools.manifest_name) orelse fatal("the published files have no {s}", .{tools.manifest_name});
    const m = tools.parseManifest(gpa, manifest_file.data) catch fatal("the published {s} doesn't parse", .{tools.manifest_name});

    const plan = decide(own_version, own_sha, m, plat, force);
    defer updateRunner(gpa, io, dir, dir_path, files, plan, plat);
    switch (plan) {
        .no_build => fatal("the published git helper {s} has no build for this computer ({s})", .{ m.version, plat }),
        .up_to_date => std.debug.print("git hive {s} is the published one: nothing to update.\n", .{own_version}),
        .newer_here => std.debug.print("This git helper ({s}) is newer than the published one ({s}): nothing changed. git hive update --force installs that one anyway.\n", .{ own_version, m.version }),
        .other_build => std.debug.print("You have git hive {s}, but not the published build of it (built from source?). git hive update --force installs the published one.\n", .{own_version}),
        .install => |entry| {
            const data = binaryFor(files, entry) catch |err| switch (err) {
                error.Missing => fatal("the published files list {s} but don't have it: not installed", .{entry.name}),
                error.Mismatch => fatal("the published {s} doesn't match its SHA-256 in {s}: not installed", .{ entry.name, tools.manifest_name }),
            };
            const names = try targets(gpa, io, dir, exe_name, windows);
            var step: Step = .write;
            replace(gpa, io, dir, names, data, windows, &step) catch |err| fatal("couldn't replace {s} in {s} ({s}: {t}): nothing or only part of it changed; run git hive update again, or install it again from the page", .{ exe_name, dir_path, step.text(), err });
            std.debug.print("Updated the git helper from {s} to {s} ({s}) in {s}.\n", .{ own_version, m.version, entry.name, dir_path });
            const node = try remote.gitConfig(gpa, io, "hive.node") orelse "127.0.0.1:7509";
            std.debug.print("{s}", .{try upgradeChecklist(gpa, node)});
        },
    }
}

/// HV-197: what a new release may ask of each node once, said after an install: the page takes the
/// key over from an earlier version of Hive (a question to confirm in 60 s), and repositories in
/// an earlier release's contracts move (Home's Move all, or a push). The page says when there's
/// nothing to do.
pub fn upgradeChecklist(gpa: Allocator, node: []const u8) ![]const u8 {
    return std.fmt.allocPrint(gpa,
        \\
        \\After an update, once per node: open Hive's page ({s}).
        \\  1. If your node asks "Export my key", confirm it within {d} s: this version takes your
        \\     Hive key over from the earlier one. Paired machines stay paired.
        \\  2. Home lists your repositories still in an earlier version of Hive's contracts: Move all
        \\     moves them. A git push moves one too.
        \\  3. A repository with a merge policy (.hive/policy) needs every maintainer up to date: an
        \\     earlier helper or page moves a guarded branch at once, which up-to-date readers ignore
        \\     and earlier ones show. git hive policy says where each branch stands.
        \\
    , .{ try remote.pageUrl(gpa, node), remote.node_question_s });
}

/// HV-124: hive-runner next to the helper, replaced when `runnerPlan` says so; quiet when it isn't there.
fn updateRunner(gpa: Allocator, io: Io, dir: Io.Dir, dir_path: []const u8, files: []const archive.File, plan: Plan, plat: []const u8) void {
    if (windows) return;
    const st = dir.statFile(io, "hive-runner", .{ .follow_symlinks = false }) catch return;
    if (st.kind != .file) return;
    const have = tools.sha256Hex(dir.readFileAlloc(io, "hive-runner", gpa, .limited(256 << 20)) catch return);
    const rm: ?tools.Manifest = if (archive.find(files, tools.runner_manifest_name)) |f| tools.parseManifestOf(gpa, f.data, tools.runner_prefix) catch null else null;
    const entry = runnerPlan(plan, rm, plat, have) orelse return;
    const data = binaryFor(files, entry) catch {
        std.debug.print("hive: the published {s} doesn't match {s}: hive-runner left as it was.\n", .{ entry.name, tools.runner_manifest_name });
        return;
    };
    var step: Step = .write;
    replace(gpa, io, dir, &.{"hive-runner"}, data, false, &step) catch |err| {
        std.debug.print("hive: couldn't replace hive-runner in {s} ({t}): it's as it was.\n", .{ dir_path, err });
        return;
    };
    std.debug.print("Updated hive-runner to the published one ({s}) in {s}.\n", .{ entry.name, dir_path });
}

/// The tools' state: from the node (`hive.node`, `hive.timeout`), or, in
/// tests, a file named by the id in hex in HIVE_STATES_DIR.
fn readState(gpa: Allocator, io: Io, env: *std.process.Environ.Map, id: [32]u8) !?[]u8 {
    if (env.get("HIVE_STATES_DIR")) |d| {
        var dir = Io.Dir.cwd().openDir(io, d, .{}) catch |err| fatal("HIVE_STATES_DIR {s}: {t}", .{ d, err });
        defer dir.close(io);
        return dir.readFileAlloc(io, &std.fmt.bytesToHex(id, .lower), gpa, .limited(64 << 20)) catch |err| switch (err) {
            error.FileNotFound => null,
            else => |e| e,
        };
    }
    const addr = try remote.gitConfig(gpa, io, "hive.node") orelse "127.0.0.1:7509";
    const secs = try remote.timeoutSeconds(gpa, io, env);
    const colon = std.mem.lastIndexOfScalar(u8, addr, ':') orelse fatal("hive.node is host:port, not {s}", .{addr});
    const port = std.fmt.parseInt(u16, addr[colon + 1 ..], 10) catch fatal("hive.node is host:port, not {s}", .{addr});
    var client = Client.connectWith(gpa, io, addr[0..colon], port, .{ .timeout = .fromSeconds(secs), .empty_is_missing = true }) catch |err| switch (err) {
        error.Timeout => fatal("the Freenet node at {s} didn't answer in {d} s. Is it running? (git config hive.timeout <seconds> waits longer)", .{ addr, secs }),
        else => fatal("can't reach your Freenet node at {s} ({t}). Is it running? (git config hive.node <host:port> to use another)", .{ addr, err }),
    };
    defer client.close();
    std.debug.print("hive: reading the published git helper from your node at {s}\n", .{addr});
    // HV-120: a read the network failed is asked for again (the helper's files are big)
    for (0..remote.transient_waits_s.len + 1) |round| {
        return client.get(gpa, id) catch |err| switch (err) {
            error.Timeout => fatal("your node didn't answer in {d} s (git config hive.timeout <seconds> waits longer)", .{secs}),
            error.NodeError => if (client.lastErrorTransient() and round < remote.transient_waits_s.len) {
                const wait = remote.transient_waits_s[round];
                std.debug.print("hive: your node couldn't read the helper's files from the network this time ({s}); asking again in {d} s…\n", .{ client.lastError(), wait });
                io.sleep(.fromSeconds(wait), .awake) catch {};
                continue;
            } else if (client.lastErrorTransient())
                fatal("your node couldn't read the helper's files from the network ({s}). Try again in a minute", .{client.lastError()})
            else
                fatal("your node refused to read the helper's files: {s}", .{client.lastError()}),
            else => |e| e,
        };
    }
    unreachable;
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("hive: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

// ---- tests ---------------------------------------------------------------------------

const testing = std.testing;

fn manifestOf(a: Allocator, version: []const u8, bins: []const archive.File) !tools.Manifest {
    var entries: std.ArrayList(tools.Entry) = .empty;
    for (bins) |b| try entries.append(a, .{ .name = b.name, .sha256 = tools.sha256Hex(b.data), .size = b.data.len });
    return .{ .version = version, .files = entries.items };
}

test "HV-197: the checklist after an update names the page on this node, the key and the move" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const text = try upgradeChecklist(arena.allocator(), "127.0.0.1:7510");
    try std.testing.expect(std.mem.indexOf(u8, text, "open Hive's page (http://127.0.0.1:7510/v1/contract/web/") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "\"Export my key\", confirm it within 60 s") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "Move all") != null and std.mem.indexOf(u8, text, "A git push moves one too") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "merge policy (.hive/policy) needs every maintainer up to date") != null); // HV-191 step 5
}

test "update: newer installs; the same one does nothing; another build or an older one only with --force" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bins = [_]archive.File{ .{ .name = "git-remote-hive-macos-arm64", .data = "new mac" }, .{ .name = "git-remote-hive-linux-x86_64", .data = "new linux" } };
    const m = try manifestOf(a, "1.2.0", &bins);
    const mine = tools.sha256Hex("my build");
    const theirs = tools.sha256Hex("new mac");

    try testing.expectEqualStrings("git-remote-hive-macos-arm64", decide("1.1.3", mine, m, "macos-arm64", false).install.name);
    try testing.expectEqual(Plan.up_to_date, decide("1.2.0", theirs, m, "macos-arm64", false));
    try testing.expectEqual(Plan.up_to_date, decide("1.2.0", theirs, m, "macos-arm64", true));
    try testing.expectEqual(Plan.other_build, decide("1.2.0", mine, m, "macos-arm64", false));
    try testing.expect(decide("1.2.0", mine, m, "macos-arm64", true) == .install);
    try testing.expectEqual(Plan.newer_here, decide("1.10.0", mine, m, "macos-arm64", false)); // numbers, not text
    try testing.expect(decide("1.10.0", mine, m, "macos-arm64", true) == .install);
    try testing.expectEqual(Plan.no_build, decide("1.1.3", mine, m, "windows-arm64", false));
    try testing.expectEqual(Plan.no_build, decide("1.1.3", mine, m, null, false));
}

test "update: a binary that doesn't match helper.txt isn't installed" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const good = [_]archive.File{.{ .name = "git-remote-hive-linux-x86_64", .data = "the helper" }};
    const m = try manifestOf(a, "1.2.0", &good);
    const entry = m.find("git-remote-hive-linux-x86_64").?;
    try testing.expectEqualStrings("the helper", try binaryFor(&good, entry));
    const swapped = [_]archive.File{.{ .name = "git-remote-hive-linux-x86_64", .data = "the helpeR" }};
    try testing.expectError(error.Mismatch, binaryFor(&swapped, entry));
    const longer = [_]archive.File{.{ .name = "git-remote-hive-linux-x86_64", .data = "the helper!" }};
    try testing.expectError(error.Mismatch, binaryFor(&longer, entry));
    try testing.expectError(error.Missing, binaryFor(&.{}, entry));
}

fn expectFile(d: Io.Dir, name: []const u8, want: []const u8) !void {
    const got = try d.readFileAlloc(testing.io, name, testing.allocator, .limited(64));
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

test "HV-124: hive-runner is updated with the helper, only where it's installed" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const rm = try tools.parseManifestOf(a, try tools.formatManifest(a, .{ .version = "1.3.0", .files = &.{.{ .name = "hive-runner-linux-x86_64", .sha256 = tools.sha256Hex("new"), .size = 3 }} }), tools.runner_prefix);
    const entry: tools.Entry = .{ .name = "git-remote-hive-linux-x86_64", .sha256 = tools.sha256Hex("h"), .size = 1 };
    const old = tools.sha256Hex("old");
    try std.testing.expectEqualStrings("hive-runner-linux-x86_64", runnerPlan(.{ .install = entry }, rm, "linux-x86_64", old).?.name);
    try std.testing.expect(runnerPlan(.up_to_date, rm, "linux-x86_64", old) != null); // the helper was updated before the runner was installed
    try std.testing.expect(runnerPlan(.{ .install = entry }, rm, "linux-x86_64", null) == null); // not installed: never installed by update
    try std.testing.expect(runnerPlan(.{ .install = entry }, rm, "linux-x86_64", tools.sha256Hex("new")) == null); // the same already
    try std.testing.expect(runnerPlan(.other_build, rm, "linux-x86_64", old) == null);
    try std.testing.expect(runnerPlan(.newer_here, rm, "linux-x86_64", old) == null);
    try std.testing.expect(runnerPlan(.{ .install = entry }, null, "linux-x86_64", old) == null); // a release without runners
    try std.testing.expect(runnerPlan(.{ .install = entry }, rm, "macos-arm64", old) == null);
}

test "update: the program is replaced by a rename, its symlink follows, a copy is replaced too" {
    const io = testing.io;
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const d = tmp.dir;

    // install.sh's layout: git-hive a symlink to git-remote-hive
    try d.writeFile(io, .{ .sub_path = "git-remote-hive", .data = "old", .flags = .{ .permissions = .executable_file } });
    try d.symLink(io, "git-remote-hive", "git-hive", .{});
    const names = try targets(a, io, d, "git-remote-hive", false);
    defer a.free(names);
    try testing.expectEqual(@as(usize, 1), names.len); // the symlink follows
    var step: Step = .write;
    try replace(a, io, d, names, "new", false, &step);
    try expectFile(d, "git-remote-hive", "new");
    try expectFile(d, "git-hive", "new");
    try testing.expect((try d.statFile(io, "git-hive", .{ .follow_symlinks = false })).kind == .sym_link);
    if (Io.File.Permissions.has_executable_bit) {
        try testing.expect((try d.statFile(io, "git-remote-hive", .{})).permissions.toMode() & 0o100 != 0);
    }
    try testing.expectError(error.FileNotFound, d.statFile(io, ".git-remote-hive.new", .{}));

    // install.ps1's (and the manual steps'): two files; the old ones renamed away first
    try d.writeFile(io, .{ .sub_path = "git-remote-hive.exe", .data = "old" });
    try d.writeFile(io, .{ .sub_path = "git-hive.exe", .data = "old" });
    const win_names = try targets(a, io, d, "git-hive.exe", true);
    defer a.free(win_names);
    try testing.expectEqual(@as(usize, 2), win_names.len);
    try replace(a, io, d, win_names, "new", true, &step);
    for ([_][]const u8{ "git-remote-hive.exe", "git-hive.exe" }) |n| try expectFile(d, n, "new");
    try expectFile(d, "git-hive.exe.old", "old");
}

test "update: the tools' address comes from the build" {
    _ = toolsId();
    try testing.expect(platform != null or builtin.os.tag == .freebsd);
}

test "update: the published files are installed only if they're signed with the tools key (HV-146)" {
    const gpa = testing.allocator;
    const tools_kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(1)) catch unreachable;
    const other_kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(2)) catch unreachable;
    const key = tools_kp.public_key.toBytes();
    const files = "the helper's files";

    const good = try freenet.webapp.signState(gpa, tools_kp, 7, files);
    defer gpa.free(good);
    try testing.expectEqualStrings(files, try signedArchive(key, good));

    // signed with another key: refused
    const other = try freenet.webapp.signState(gpa, other_kp, 7, files);
    defer gpa.free(other);
    try testing.expectError(error.BadSignature, signedArchive(key, other));

    // the files changed after signing, or the signature itself: refused
    const changed = try gpa.dupe(u8, good);
    defer gpa.free(changed);
    changed[changed.len - 1] ^= 1;
    try testing.expectError(error.BadSignature, signedArchive(key, changed));
    const meta = (try freenet.webapp.parseState(good)).metadata;
    const sig_at = std.mem.indexOf(u8, good, meta).? + meta.len - 1; // the signature ends the metadata
    const bad_sig = try gpa.dupe(u8, good);
    defer gpa.free(bad_sig);
    bad_sig[sig_at] ^= 1;
    try testing.expectError(error.BadSignature, signedArchive(key, bad_sig));

    // not a web container's state at all
    try testing.expectError(error.InvalidState, signedArchive(key, "not a state"));

    // this build's key and address are well-formed
    _ = toolsKey();
    _ = toolsId();
}
