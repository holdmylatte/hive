//! The git helper's files (HV-30, HV-102): Hive's git helper for each
//! platform, the scripts that install it, a page to download it from, and
//! `helper.txt`, which says what's there for `git hive update`.
//!
//! Since HV-102 they're signed with a key of their own (`hive-tools`, a
//! release `hive-tools-production`) into freenet-zig's web container
//! (`addSignedArchive`): the address is fixed by the key, so the install line
//! never changes and an installed helper finds newer releases (`git hive
//! update`, src/helper/update.zig). Each release replaces the one before; the
//! container refuses an older one. Until 1.1.3 they were a content-addressed
//! contract of their own (params = BLAKE3(state)), so every helper fix had a
//! new address that installed helpers never learned.
//!
//! The node's gateway serves each file at a plain URL (`curl`):
//!
//!     http://127.0.0.1:7509/v1/contract/web/<tools id>/install.sh
//!
//! The archive (archive.zig: a strict tar in a stored .xz) holds `index.html`,
//! without scripts (a download page, not an app), `install.sh`, `install.ps1`
//! (Windows, HV-40; may be missing), `helper.txt`,
//! `git-remote-hive-<os>-<arch>` files and (HV-124) `hive-runner-<os>-<arch>`
//! files for the platforms a runner's sandbox runs on (`runner_platforms`:
//! Apple silicon Macs and Linux; HV-127 dropped the Intel Mac's, which no
//! sandbox serves), the CI runner install.sh installs only when asked
//! (`--runner`); nothing else. The Windows binaries
//! too are stored without `.exe`: install.ps1 and the download page name them
//! git-remote-hive.exe. The container checks only the signature, so this
//! module's `check` is mktools' own check of what it signs.
//!
//! `helper.txt` (`Manifest`): the helper's version (build.zig.zon's), then a
//! line per binary with its SHA-256 and size:
//!
//!     version 1.2.0
//!     git-remote-hive-macos-arm64 <sha-256, 64 hex> <bytes>
//!
//! HV-124: `runner.txt`, the same for the `hive-runner-*` binaries. A file of
//! its own, not lines in helper.txt: installed helpers (1.1.x) read
//! helper.txt strictly and would refuse a line they don't know, so `git hive
//! update` from them would stop working.

const std = @import("std");
const archive = @import("archive");

/// The node stores at most 50 MiB per state; the archive stays well under.
pub const max_archive = 32 * 1024 * 1024;
/// index.html, install.sh, install.ps1, helper.txt, a helper per platform
/// (six) and a runner for each of `runner_platforms` (three), with room for more.
pub const max_files = 16;

pub const manifest_name = "helper.txt";
/// HV-124: the runner's binaries, as helper.txt lists the helper's.
pub const runner_manifest_name = "runner.txt";
pub const binary_prefix = "git-remote-hive-";
/// HV-124: hive-runner's binaries, macOS and Linux only.
pub const runner_prefix = "hive-runner-";

/// HV-127: where hive-runner is built for: a Mac with Apple silicon (Apple's
/// container) and Linux (Firecracker). Not an Intel Mac (`container` needs
/// Apple silicon, so no sandbox runs there) nor Windows.
pub const runner_platforms = [_][]const u8{ "macos-arm64", "linux-x86_64", "linux-arm64" };

pub fn isRunnerPlatform(name: []const u8) bool {
    for (runner_platforms) |p| if (std.mem.eql(u8, p, name)) return true;
    return false;
}

pub const Error = error{ InvalidArchive, InvalidFile, InvalidManifest, OutOfMemory };

/// What mktools signs: the files above and nothing else, a page without
/// scripts, a manifest that lists exactly the binaries with their sums.
pub fn check(gpa: std.mem.Allocator, bytes: []const u8) Error!void {
    if (bytes.len > max_archive) return error.InvalidArchive;
    const files = try archive.unpackUpTo(gpa, bytes, max_archive, max_files);
    const index = archive.find(files, "index.html") orelse return error.InvalidFile;
    if (std.ascii.findIgnoreCase(index.data, "<script") != null) return error.InvalidFile;
    if (archive.find(files, "install.sh") == null) return error.InvalidFile;
    const m = try parseManifest(gpa, (archive.find(files, manifest_name) orelse return error.InvalidFile).data);
    // HV-124: runner.txt, if there are runners (then it must list them all)
    const rm: Manifest = if (archive.find(files, runner_manifest_name)) |f| try parseManifestOf(gpa, f.data, runner_prefix) else .{ .version = m.version, .files = &.{} };
    if (!std.mem.eql(u8, rm.version, m.version)) return error.InvalidManifest;
    var binaries: usize = 0;
    var runners: usize = 0;
    for (files) |f| {
        if (std.mem.eql(u8, f.name, "index.html") or std.mem.eql(u8, f.name, "install.sh") or
            std.mem.eql(u8, f.name, "install.ps1") or std.mem.eql(u8, f.name, manifest_name) or std.mem.eql(u8, f.name, runner_manifest_name)) continue;
        const runner = std.mem.startsWith(u8, f.name, runner_prefix);
        const prefix = if (runner) runner_prefix else if (std.mem.startsWith(u8, f.name, binary_prefix)) binary_prefix else return error.InvalidFile;
        for (f.name[prefix.len..]) |ch| if (!(std.ascii.isLower(ch) or std.ascii.isDigit(ch) or ch == '-' or ch == '_')) return error.InvalidFile;
        if (runner and !isRunnerPlatform(f.name[prefix.len..])) return error.InvalidFile; // HV-127
        const entry = (if (runner) rm else m).find(f.name) orelse return error.InvalidManifest;
        if (entry.size != f.data.len or !std.mem.eql(u8, &entry.sha256, &sha256Hex(f.data))) return error.InvalidManifest;
        if (runner) runners += 1 else binaries += 1;
    }
    if (binaries != m.files.len or runners != rm.files.len) return error.InvalidManifest;
}

pub const Entry = struct { name: []const u8, sha256: [64]u8, size: u64 };

pub const Manifest = struct {
    /// x.y.z, as build.zig.zon has it
    version: []const u8,
    files: []const Entry,

    pub fn find(m: Manifest, name: []const u8) ?Entry {
        for (m.files) |e| if (std.mem.eql(u8, e.name, name)) return e;
        return null;
    }
};

pub fn sha256Hex(data: []const u8) [64]u8 {
    var sum: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &sum, .{});
    return std.fmt.bytesToHex(sum, .lower);
}

pub fn formatManifest(gpa: std.mem.Allocator, m: Manifest) error{OutOfMemory}![]const u8 {
    var w: std.Io.Writer.Allocating = .init(gpa);
    w.writer.print("version {s}\n", .{m.version}) catch return error.OutOfMemory;
    for (m.files) |e| w.writer.print("{s} {s} {d}\n", .{ e.name, &e.sha256, e.size }) catch return error.OutOfMemory;
    return w.written();
}

/// `helper.txt`, strictly: the version line first, then one line per binary.
pub fn parseManifest(gpa: std.mem.Allocator, text: []const u8) error{ InvalidManifest, OutOfMemory }!Manifest {
    return parseManifestOf(gpa, text, binary_prefix);
}

/// A manifest whose binaries' names start with `prefix` (helper.txt's, runner.txt's).
pub fn parseManifestOf(gpa: std.mem.Allocator, text: []const u8, prefix: []const u8) error{ InvalidManifest, OutOfMemory }!Manifest {
    var lines = std.mem.splitScalar(u8, text, '\n');
    const first = lines.next() orelse return error.InvalidManifest;
    if (!std.mem.startsWith(u8, first, "version ")) return error.InvalidManifest;
    const version = first["version ".len..];
    _ = std.SemanticVersion.parse(version) catch return error.InvalidManifest;
    var files: std.ArrayList(Entry) = .empty;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var words = std.mem.splitScalar(u8, line, ' ');
        const name = words.next() orelse return error.InvalidManifest;
        const sum = words.next() orelse return error.InvalidManifest;
        const size = words.next() orelse return error.InvalidManifest;
        if (words.next() != null or !std.mem.startsWith(u8, name, prefix) or sum.len != 64) return error.InvalidManifest;
        for (sum) |c| if (!std.ascii.isDigit(c) and !(c >= 'a' and c <= 'f')) return error.InvalidManifest;
        try files.append(gpa, .{ .name = name, .sha256 = sum[0..64].*, .size = std.fmt.parseInt(u64, size, 10) catch return error.InvalidManifest });
    }
    if (files.items.len == 0) return error.InvalidManifest;
    return .{ .version = version, .files = files.items };
}

/// The platform names mktools stores binaries under (build.zig's list), for
/// the machine this runs on: what `git hive update` downloads.
pub fn platformName(os: std.Target.Os.Tag, arch: std.Target.Cpu.Arch) ?[]const u8 {
    return switch (os) {
        .macos => switch (arch) {
            .aarch64 => "macos-arm64",
            .x86_64 => "macos-x86_64",
            else => null,
        },
        .linux => switch (arch) {
            .aarch64 => "linux-arm64",
            .x86_64 => "linux-x86_64",
            else => null,
        },
        .windows => switch (arch) {
            .aarch64 => "windows-arm64",
            .x86_64 => "windows-x86_64",
            else => null,
        },
        else => null,
    };
}

// ---- tests ------------------------------------------------------------------------

const testing = std.testing;

fn packWith(a: std.mem.Allocator, files: []const archive.File) ![]const u8 {
    return archive.pack(a, files);
}

test "the tools' files: a page, the scripts, a manifest naming exactly the binaries" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const mac = "\xcf\xfa\xed\xfe...";
    const win = "MZ...";
    const manifest = try formatManifest(a, .{ .version = "1.2.0", .files = &.{
        .{ .name = "git-remote-hive-macos-arm64", .sha256 = sha256Hex(mac), .size = mac.len },
        .{ .name = "git-remote-hive-windows-x86_64", .sha256 = sha256Hex(win), .size = win.len },
    } });
    const base = [_]archive.File{
        .{ .name = "index.html", .data = "<h1>Downloads</h1>" },
        .{ .name = "install.sh", .data = "#!/bin/sh\n" },
        .{ .name = "helper.txt", .data = manifest },
        .{ .name = "git-remote-hive-macos-arm64", .data = mac },
        .{ .name = "install.ps1", .data = "param([string]$Base)\n" },
        .{ .name = "git-remote-hive-windows-x86_64", .data = win },
    };
    try check(a, try packWith(a, &base));

    const other_sum = try formatManifest(a, .{ .version = "1.2.0", .files = &.{
        .{ .name = "git-remote-hive-macos-arm64", .sha256 = sha256Hex("other"), .size = mac.len },
        .{ .name = "git-remote-hive-windows-x86_64", .sha256 = sha256Hex(win), .size = win.len },
    } });
    var wrong = base;
    wrong[2] = .{ .name = "helper.txt", .data = other_sum };
    try testing.expectError(error.InvalidManifest, check(a, try packWith(a, &wrong)));
    try testing.expectError(error.InvalidManifest, check(a, try packWith(a, base[0..5]))); // lists a binary that isn't there

    for ([_][]const archive.File{
        &.{ .{ .name = "index.html", .data = "<SCRIPT>alert(1)</script>" }, .{ .name = "install.sh", .data = "" }, base[2] }, // an app
        &.{ .{ .name = "index.html", .data = "hi" }, base[2] }, // no install.sh
        &.{ .{ .name = "index.html", .data = "hi" }, .{ .name = "install.sh", .data = "" } }, // no manifest
        &.{ .{ .name = "index.html", .data = "hi" }, .{ .name = "install.sh", .data = "" }, base[2], .{ .name = "other.js", .data = "" } },
        &.{ .{ .name = "index.html", .data = "hi" }, .{ .name = "install.sh", .data = "" }, base[2], .{ .name = "git-remote-hive-../x", .data = "" } },
        &.{ .{ .name = "index.html", .data = "hi" }, .{ .name = "install.sh", .data = "" }, base[2], .{ .name = "git-remote-hive-windows-x86_64.exe", .data = "" } },
    }) |files| {
        const bad = try packWith(a, files);
        if (check(a, bad)) |_| return error.TestUnexpectedResult else |_| {}
    }
}

test "HV-124: runner binaries are listed in runner.txt, never in helper.txt" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const helper = "helper";
    const runner = "runner";
    const hm = try formatManifest(a, .{ .version = "1.2.0", .files = &.{.{ .name = "git-remote-hive-linux-x86_64", .sha256 = sha256Hex(helper), .size = helper.len }} });
    const rm = try formatManifest(a, .{ .version = "1.2.0", .files = &.{.{ .name = "hive-runner-linux-x86_64", .sha256 = sha256Hex(runner), .size = runner.len }} });
    const files = [_]archive.File{
        .{ .name = "index.html", .data = "hi" },
        .{ .name = "install.sh", .data = "#!/bin/sh\n" },
        .{ .name = "helper.txt", .data = hm },
        .{ .name = "runner.txt", .data = rm },
        .{ .name = "git-remote-hive-linux-x86_64", .data = helper },
        .{ .name = "hive-runner-linux-x86_64", .data = runner },
    };
    try check(a, try packWith(a, &files));
    // an installed helper reads helper.txt as before
    try testing.expectEqual(@as(usize, 1), (try parseManifest(a, hm)).files.len);
    try testing.expectError(error.InvalidManifest, parseManifest(a, rm));
    // a runner nobody lists, or a runner.txt of another version
    try testing.expectError(error.InvalidManifest, check(a, try packWith(a, &.{ files[0], files[1], files[2], files[4], files[5] })));
    const rm_old = try formatManifest(a, .{ .version = "1.1.3", .files = &.{.{ .name = "hive-runner-linux-x86_64", .sha256 = sha256Hex(runner), .size = runner.len }} });
    try testing.expectError(error.InvalidManifest, check(a, try packWith(a, &.{ files[0], files[1], files[2], .{ .name = "runner.txt", .data = rm_old }, files[4], files[5] })));
}

test "HV-127: no runner for an Intel Mac (no sandbox serves it), even listed" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const helper = "helper";
    const runner = "runner";
    const hm = try formatManifest(a, .{ .version = "1.2.0", .files = &.{.{ .name = "git-remote-hive-macos-x86_64", .sha256 = sha256Hex(helper), .size = helper.len }} });
    const rm = try formatManifest(a, .{ .version = "1.2.0", .files = &.{.{ .name = "hive-runner-macos-x86_64", .sha256 = sha256Hex(runner), .size = runner.len }} });
    try testing.expectError(error.InvalidFile, check(a, try packWith(a, &.{
        .{ .name = "index.html", .data = "hi" },
        .{ .name = "install.sh", .data = "#!/bin/sh\n" },
        .{ .name = "helper.txt", .data = hm },
        .{ .name = "runner.txt", .data = rm },
        .{ .name = "git-remote-hive-macos-x86_64", .data = helper },
        .{ .name = "hive-runner-macos-x86_64", .data = runner },
    })));
    try testing.expect(isRunnerPlatform("macos-arm64") and isRunnerPlatform("linux-arm64") and !isRunnerPlatform("macos-x86_64") and !isRunnerPlatform("windows-x86_64"));
}

test "helper.txt: written and read back; strict" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const text = try formatManifest(a, .{ .version = "1.2.0", .files = &.{.{ .name = "git-remote-hive-linux-x86_64", .sha256 = sha256Hex("x"), .size = 1 }} });
    try testing.expectEqualStrings("version 1.2.0\ngit-remote-hive-linux-x86_64 2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881 1\n", text);
    const m = try parseManifest(a, text);
    try testing.expectEqualStrings("1.2.0", m.version);
    try testing.expectEqual(@as(u64, 1), m.find("git-remote-hive-linux-x86_64").?.size);
    try testing.expect(m.find("git-remote-hive-macos-arm64") == null);
    for ([_][]const u8{
        "",
        "version 1.2\n" ++ "git-remote-hive-x 2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881 1\n", // not x.y.z
        "version 1.2.0\n", // no binaries
        "version 1.2.0\nother 2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881 1\n",
        "version 1.2.0\ngit-remote-hive-x 2D711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881 1\n", // upper case
        "version 1.2.0\ngit-remote-hive-x 2d71 1\n",
        "version 1.2.0\ngit-remote-hive-x 2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881 one\n",
        "git-remote-hive-x 2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881 1\nversion 1.2.0\n",
    }) |bad| try testing.expectError(error.InvalidManifest, parseManifest(a, bad));
}

test "platform names match build.zig's" {
    try testing.expectEqualStrings("macos-arm64", platformName(.macos, .aarch64).?);
    try testing.expectEqualStrings("linux-x86_64", platformName(.linux, .x86_64).?);
    try testing.expectEqualStrings("windows-arm64", platformName(.windows, .aarch64).?);
    try testing.expect(platformName(.freebsd, .x86_64) == null);
}
