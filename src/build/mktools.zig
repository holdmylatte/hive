//! mktools: the git helper's files (HV-30, HV-102; src/shared/tools.zig), run
//! by `zig build`:
//!
//!     mktools <app_id.txt> <tools_id.txt> <version> <out dir> <toolsinfo.js> <platform>=<binary>... [runner-<platform>=<binary>...]
//!
//! Writes <out dir>/web.tar.xz, the archive build.zig signs with the tools key
//! into freenet-zig's web container (`addSignedArchive`), and toolsinfo.js,
//! which tells the page the tools' address (<tools_id.txt>: fixed by the key),
//! the helper's version and the files. The archive holds each binary as
//! git-remote-hive-<platform>, install.sh (macOS and Linux) and install.ps1
//! (Windows, HV-40), which each pick the platform, check the SHA-256 and
//! install the program under both its names; helper.txt, the version and
//! each binary's SHA-256, for `git hive update`; and index.html, a download
//! page with the steps by hand. HV-124: `runner-<platform>=` binaries are
//! hive-runner, the CI runner (Apple silicon Macs and Linux only, HV-127), stored as
//! hive-runner-<platform> and listed in runner.txt (helper.txt stays as
//! installed helpers read it); install.sh installs it only with `--runner`.
//! Its header links back to the site
//! (<app_id.txt>: its address, which depends only on the site's key). The
//! archive doesn't depend on the release number the signature carries, so
//! release/hashes.txt pins its BLAKE3 (`tools-archive`).

const std = @import("std");
const freenet = @import("freenet");
const archive = @import("archive");
const tools = @import("tools");

const Io = std.Io;

const Platform = struct { name: []const u8, match: []const u8, label: []const u8, windows: bool = false };
/// Platforms and how their install script recognizes them: `uname -s`-`uname
/// -m` (install.sh, a case pattern), or Windows' PROCESSOR_ARCHITECTURE
/// (install.ps1).
const platforms = [_]Platform{
    .{ .name = "macos-arm64", .match = "Darwin-arm64", .label = "macOS, Apple silicon" },
    .{ .name = "macos-x86_64", .match = "Darwin-x86_64", .label = "macOS, Intel" },
    .{ .name = "linux-x86_64", .match = "Linux-x86_64", .label = "Linux, x86-64" },
    .{ .name = "linux-arm64", .match = "Linux-aarch64|Linux-arm64", .label = "Linux, ARM64" },
    .{ .name = "windows-x86_64", .match = "AMD64", .label = "Windows, x86-64", .windows = true },
    .{ .name = "windows-arm64", .match = "ARM64", .label = "Windows, ARM64", .windows = true },
};

const Bin = struct { platform: Platform, file: []const u8, data: []const u8, sha256: [64]u8, runner: bool = false };

pub fn main(init: std.process.Init) !void {
    const gpa = init.arena.allocator();
    const io = init.io;
    const args = try init.minimal.args.toSlice(gpa);
    if (args.len < 7) fatal("usage: mktools <app_id.txt> <tools_id.txt> <version> <out dir> <toolsinfo.js> <platform>=<binary>...", .{});
    const cwd = Io.Dir.cwd();
    const site = try appId(gpa, io, args[1]);
    const key = try appId(gpa, io, args[2]);
    const version = args[3];
    _ = std.SemanticVersion.parse(version) catch fatal("{s}: not a version (x.y.z)", .{version});

    var bins: std.ArrayList(Bin) = .empty;
    var runners: std.ArrayList(Bin) = .empty;
    for (args[6..]) |arg| {
        const eq = std.mem.indexOfScalar(u8, arg, '=') orelse fatal("{s}: <platform>=<binary>", .{arg});
        const runner = std.mem.startsWith(u8, arg, "runner-");
        const name = arg[(if (runner) "runner-".len else 0)..eq];
        const p = for (platforms) |p| {
            if (std.mem.eql(u8, p.name, name)) break p;
        } else fatal("unknown platform {s}", .{name});
        if (runner and !tools.isRunnerPlatform(p.name)) fatal("hive-runner has no {s} build: no sandbox runs there (HV-124, HV-127)", .{p.label});
        const data = try cwd.readFileAlloc(io, arg[eq + 1 ..], gpa, .limited(64 << 20));
        const name_out = try std.fmt.allocPrint(gpa, "{s}{s}", .{ if (runner) tools.runner_prefix else tools.binary_prefix, p.name });
        try (if (runner) &runners else &bins).append(gpa, .{ .platform = p, .file = name_out, .data = data, .sha256 = tools.sha256Hex(data), .runner = runner });
    }

    var entries: std.ArrayList(tools.Entry) = .empty;
    for (bins.items) |b| try entries.append(gpa, .{ .name = b.file, .sha256 = b.sha256, .size = b.data.len });
    var runner_entries: std.ArrayList(tools.Entry) = .empty;
    for (runners.items) |b| try runner_entries.append(gpa, .{ .name = b.file, .sha256 = b.sha256, .size = b.data.len });
    var files: std.ArrayList(archive.File) = .empty;
    try files.append(gpa, .{ .name = "index.html", .data = try page(gpa, bins.items, site, version) });
    try files.append(gpa, .{ .name = "install.sh", .data = try script(gpa, bins.items, runners.items) });
    try files.append(gpa, .{ .name = "install.ps1", .data = try scriptWindows(gpa, bins.items) });
    try files.append(gpa, .{ .name = tools.manifest_name, .data = try tools.formatManifest(gpa, .{ .version = version, .files = entries.items }) });
    if (runners.items.len > 0) try files.append(gpa, .{ .name = tools.runner_manifest_name, .data = try tools.formatManifest(gpa, .{ .version = version, .files = runner_entries.items }) });
    for (bins.items) |b| try files.append(gpa, .{ .name = b.file, .data = b.data });
    for (runners.items) |b| try files.append(gpa, .{ .name = b.file, .data = b.data });
    const packed_archive = try archive.pack(gpa, files.items);
    tools.check(gpa, packed_archive) catch |err| fatal("internal error: the tools' files don't pass their own check ({t})", .{err});

    try cwd.createDirPath(io, args[4]);
    var dir = try cwd.openDir(io, args[4], .{});
    defer dir.close(io);
    try dir.writeFile(io, .{ .sub_path = "web.tar.xz", .data = packed_archive });

    var js: std.Io.Writer.Allocating = .init(gpa);
    try js.writer.print(
        \\// Generated by src/build/mktools.zig (HV-30, HV-102): where the git helper lives,
        \\// signed with the tools key into a web container of its own, at an address that
        \\// key fixes, and the helper's version.
        \\"use strict";
        \\
        \\const HIVE_TOOLS = {{ key: "{s}", version: "{s}", files: [
    , .{ key, version });
    for (bins.items, 0..) |b, i| try js.writer.print("{s}{{ platform: \"{s}\", label: \"{s}\", file: \"{s}\", size: {d}, sha256: \"{s}\" }}", .{ if (i > 0) ", " else "", b.platform.name, b.platform.label, b.file, b.data.len, &b.sha256 });
    try js.writer.writeAll("] };\n");
    try cwd.writeFile(io, .{ .sub_path = args[5], .data = js.written() });
}

/// An app id from addAppId's file: base58.
fn appId(gpa: std.mem.Allocator, io: Io, path: []const u8) ![]const u8 {
    const id = std.mem.trim(u8, try Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1024)), " \t\r\n");
    if (id.len == 0) fatal("{s}: not an app id", .{path});
    for (id) |ch| if (!std.ascii.isAlphanumeric(ch)) fatal("{s}: not an app id", .{path});
    return id;
}

/// install.sh <base URL> [--runner]: the right binary for this machine,
/// checked, as $BIN/git-remote-hive with git-hive next to it ($BIN:
/// ~/.local/bin); with `--runner` (HV-124), hive-runner too, checked the
/// same way (macOS and Linux).
fn script(gpa: std.mem.Allocator, bins: []const Bin, runners: []const Bin) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(gpa);
    try w.writer.writeAll(
        \\#!/bin/sh
        \\# Installs Hive's git helper: git-remote-hive (git runs it for
        \\# hive:// URLs) and git-hive (git hive whoami), one program.
        \\#   curl -fsS --retry 3 <base>/install.sh | sh -s <base>       <base>: where this script came from
        \\#   ... | sh -s <base> --runner      also hive-runner, the CI runner (HV-124; Apple silicon Macs and Linux)
        \\# BIN: where to put it (default ~/.local/bin).
        \\set -e
        \\base=${1:?usage: sh install.sh <the address this script came from, without /install.sh> [--runner]}
        \\base=${base%/}
        \\shift
        \\runner=
        \\for arg in "$@"; do
        \\  case "$arg" in
        \\    --runner) runner=1 ;;
        \\    *) echo "Unknown option $arg: the only one is --runner (installs hive-runner too)." >&2; exit 2 ;;
        \\  esac
        \\done
        \\rfile=
        \\case "$(uname -s)-$(uname -m)" in
        \\
    );
    for (bins) |b| if (!b.platform.windows) {
        try w.writer.print("  {s}) file={s}; sum={s}", .{ b.platform.match, b.file, &b.sha256 });
        for (runners) |r| if (std.mem.eql(u8, r.platform.name, b.platform.name)) try w.writer.print("; rfile={s}; rsum={s}", .{ r.file, &r.sha256 });
        try w.writer.writeAll(" ;;\n");
    };
    try w.writer.writeAll(
        \\  *) echo "No build for $(uname -sm) yet: build Hive from source (zig build)." >&2; exit 1 ;;
        \\esac
        \\if [ -n "$runner" ] && [ -z "$rfile" ]; then
        \\  # HV-127: Apple's container, the runner's sandbox on a Mac, needs Apple silicon
        \\  [ "$(uname -s)" != Darwin ] || { echo "hive-runner needs a Mac with Apple silicon: its sandbox, Apple's container, doesn't run on an Intel Mac. Nothing was installed." >&2; exit 1; }
        \\  echo "No hive-runner build for $(uname -sm) yet: build it from source (zig build). Nothing was installed." >&2; exit 1
        \\fi
        \\bin=${BIN:-$HOME/.local/bin}
        \\mkdir -p "$bin"
        \\tmp="$bin/.hive-install.$$"
        \\trap 'rm -f "$tmp"' EXIT
        \\# get <file> <sha-256> <name>: downloads <file> to $bin/<name>, checked
        \\get() {
        \\  # HV-120: a node that hasn't got the helper yet fetches it from the network while it's asked
        \\  # for, and can fail or drop the download: asked for again twice, curl's reason shown each time
        \\  n=1
        \\  until curl -fsS -o "$tmp" "$base/$1"; do
        \\    [ "$n" -lt 3 ] || { echo "Couldn't download $base/$1 (curl says why above). Is your Freenet node running? A node that hasn't had Hive's helper before can take a minute to fetch it: run the command again." >&2; exit 1; }
        \\    echo "The download failed (try $n of 3): trying again in $((n * 5)) s..." >&2
        \\    sleep $((n * 5))
        \\    n=$((n + 1))
        \\  done
        \\  got=$( (shasum -a 256 "$tmp" 2>/dev/null || sha256sum "$tmp") | cut -d' ' -f1)
        \\  [ "$got" = "$2" ] || { echo "The download of $1 doesn't match its SHA-256: not installed." >&2; exit 1; }
        \\  chmod 755 "$tmp"
        \\  mv "$tmp" "$bin/$3"
        \\}
        \\get "$file" "$sum" git-remote-hive
        \\ln -sf git-remote-hive "$bin/git-hive"
        \\echo "Installed git-remote-hive and git-hive in $bin."
        \\if [ -n "$runner" ]; then
        \\  get "$rfile" "$rsum" hive-runner
        \\  echo "Installed hive-runner in $bin: hive-runner init makes its key (see hive-runner --help)."
        \\fi
        \\case ":$PATH:" in *":$bin:"*) ;; *) echo "Add $bin to your PATH, e.g.: export PATH=\"\$PATH:$bin\"" ;; esac
        \\echo "Then: git clone hive://<owner>/<hive>; to push as yourself, git hive pair (then pair it on Hive's Home, under Devices)."
        \\
    );
    return w.written();
}

/// install.ps1 <base URL> (Windows, HV-40): the right binary for this
/// machine, checked, as $bin\git-remote-hive.exe with git-hive.exe next to
/// it (a hard link, else a copy), $bin on the user's PATH ($bin:
/// %LOCALAPPDATA%\Programs\hive), unless the user's or the system PATH already
/// has it in any spelling (HV-53). Run from the page's line, a script block
/// given the base (`irm … | iex` can't pass one: $env:HIVE_TOOLS then), so no
/// script file runs and the default execution policy allows it. ASCII only:
/// Windows PowerShell reads a download without a charset as Latin-1.
fn scriptWindows(gpa: std.mem.Allocator, bins: []const Bin) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(gpa);
    try w.writer.writeAll(
        \\# Installs Hive's git helper on Windows: git-remote-hive.exe (git runs it
        \\# for hive:// URLs) and git-hive.exe (git hive whoami), one program.
        \\#   & ([scriptblock]::Create((irm <base>/install.ps1))) <base>     <base>: where this script came from
        \\# HIVE_BIN: where to put it (default %LOCALAPPDATA%\Programs\hive).
        \\param([string]$Base = $env:HIVE_TOOLS)
        \\$ErrorActionPreference = 'Stop'
        \\$ProgressPreference = 'SilentlyContinue'
        \\if (-not $Base) { throw 'Give this script the address it came from, without /install.ps1.' }
        \\$Base = $Base.TrimEnd('/')
        \\# a 32-bit PowerShell on 64-bit Windows says x86; the machine's own is in PROCESSOR_ARCHITEW6432
        \\$arch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
        \\switch ($arch) {
        \\
    );
    for (bins) |b| if (b.platform.windows) try w.writer.print("  '{s}' {{ $file = '{s}'; $sum = '{s}' }}\n", .{ b.platform.match, b.file, &b.sha256 });
    try w.writer.writeAll(
        \\  default { throw "No build for Windows on $arch yet: build Hive from source (zig build)." }
        \\}
        \\$bin = if ($env:HIVE_BIN) { $env:HIVE_BIN } else { Join-Path $env:LOCALAPPDATA 'Programs\hive' }
        \\New-Item -ItemType Directory -Force -Path $bin | Out-Null
        \\$exe = Join-Path $bin 'git-remote-hive.exe'
        \\$alias = Join-Path $bin 'git-hive.exe'
        \\$tmp = Join-Path $bin ".git-remote-hive.$PID.tmp"
        \\try {
        \\  # HV-120: a node that hasn't got the helper yet can fail or drop the download: asked for again twice
        \\  for ($n = 1; ; $n++) {
        \\    try { Invoke-WebRequest -UseBasicParsing -Uri "$Base/$file" -OutFile $tmp; break }
        \\    catch {
        \\      if ($n -ge 3) { throw "Couldn't download $Base/$file ($($_.Exception.Message)). Is your Freenet node running? A node that hasn't had Hive's helper before can take a minute to fetch it: run the command again." }
        \\      Write-Host "The download failed (try $n of 3: $($_.Exception.Message)): trying again in $($n * 5) s..."
        \\      Start-Sleep -Seconds ($n * 5)
        \\    }
        \\  }
        \\  $got = (Get-FileHash -Algorithm SHA256 -LiteralPath $tmp).Hash.ToLowerInvariant()
        \\  if ($got -ne $sum) { throw "The download doesn't match its SHA-256: not installed." }
        \\  if (Get-Command Unblock-File -ErrorAction SilentlyContinue) { Unblock-File -LiteralPath $tmp }
        \\  if (Test-Path -LiteralPath $alias) { Remove-Item -LiteralPath $alias -Force }
        \\  Move-Item -LiteralPath $tmp -Destination $exe -Force
        \\  try { New-Item -ItemType HardLink -Path $alias -Target $exe | Out-Null }
        \\  catch { Copy-Item -LiteralPath $exe -Destination $alias -Force }
        \\} finally {
        \\  if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force }
        \\}
        \\Write-Host "Installed git-remote-hive.exe and git-hive.exe in $bin."
        \\# the user's PATH, from the registry as it is (unexpanded: %USERPROFILE%\... stays so)
        \\if ($env:OS -eq 'Windows_NT') {
        \\  # a PATH entry as Windows reads it: variables expanded, no quotes or spaces around it,
        \\  # backslashes, no trailing one (-contains ignores case, as Windows does); so the
        \\  # page's manual step, %LOCALAPPDATA%\Programs\hive, counts as $bin (HV-53)
        \\  function PathEntry([string]$p) { ([Environment]::ExpandEnvironmentVariables($p.Trim().Trim('"').Trim()) -replace '/', '\').TrimEnd('\') }
        \\  $want = PathEntry $bin
        \\  $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
        \\  $path = [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
        \\  # the system PATH counts too: git finds it there as well
        \\  $machine = [string][Environment]::GetEnvironmentVariable('Path', 'Machine')
        \\  $have = @(($path -split ';') + ($machine -split ';') | Where-Object { $_.Trim() } | ForEach-Object { PathEntry $_ })
        \\  if ($have -notcontains $want) {
        \\    $kind = if ($path) { $key.GetValueKind('Path') } else { 'ExpandString' }
        \\    # the user's entries as they were (empty ones too), then $bin
        \\    $rest = $path.TrimEnd(';')
        \\    $key.SetValue('Path', $(if ($rest) { "$rest;$bin" } else { $bin }), $kind)
        \\    # tell Windows the environment changed (setting a variable this way says so), so new terminals see it
        \\    [Environment]::SetEnvironmentVariable('HIVE_INSTALL', '1', 'User')
        \\    [Environment]::SetEnvironmentVariable('HIVE_INSTALL', $null, 'User')
        \\    Write-Host "Added $bin to your PATH: open a new terminal for git to find it."
        \\  }
        \\  $key.Close()
        \\  if (@($env:Path -split ';' | Where-Object { $_.Trim() } | ForEach-Object { PathEntry $_ }) -notcontains $want) { $env:Path = "$env:Path;$bin" }
        \\}
        \\Write-Host "Then: git clone hive://<owner>/<hive>; to push as yourself, git hive pair (then pair it on Hive's Home, under Devices)."
        \\
    );
    return w.written();
}

/// The download page, step by step: install by hand on macOS and Linux or on
/// Windows (tabs: radio buttons and CSS, since the page runs no script,
/// tools.zig), the downloads with their SHA-256 in each, then clone and push,
/// and what to do when something goes wrong. Its header is the site's
/// (web/index.html, web/style.css, HV-35), with links back to the site
/// (`site`: its app id): Explore, New repository, and the guide (#/git), which
/// has the one-line install command for the reader's node; this page can't
/// know that address, or its own. Light or dark follows the system: the
/// site's switch needs a script.
fn page(gpa: std.mem.Allocator, bins: []const Bin, site: []const u8, version: []const u8) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(gpa);
    const home = try std.fmt.allocPrint(gpa, "/v1/contract/web/{s}/", .{site});
    try w.writer.writeAll(
        \\<!doctype html>
        \\<html lang="en">
        \\<meta charset="utf-8">
        \\<meta name="viewport" content="width=device-width, initial-scale=1">
        \\<title>Hive's git helper</title>
        \\<style>
        \\:root {
        \\  color-scheme: light dark;
        \\  --bg: #fbf7f2; --text: #1c1626; --muted: #6c6478; --surface: #fff; --surface-2: rgb(70 45 100 / 5%);
        \\  --glass: rgb(255 255 255 / 62%); --glass-line: rgb(255 255 255 / 75%); --glass-hi: rgb(255 255 255 / 90%);
        \\  --border: rgb(70 45 100 / 10%); --border-strong: rgb(70 45 100 / 18%); --hover: rgb(255 160 60 / 8%);
        \\  --ink: #b25c00; --chip: rgb(120 70 170 / 8%); --chip-line: rgb(120 70 170 / 16%);
        \\  --a1: rgb(255 190 70 / 50%); --a2: rgb(255 110 120 / 34%); --a3: rgb(139 92 246 / 28%); --a4: rgb(255 140 60 / 26%);
        \\  --shadow: 0 1px 2px rgb(50 20 80 / 4%), 0 8px 24px -8px rgb(80 40 110 / 14%); --shadow-xs: 0 1px 2px rgb(50 20 80 / 6%);
        \\  --warn: rgb(255 150 40 / 10%); --warn-line: rgb(230 130 20 / 35%);
        \\  --grad: linear-gradient(120deg, #ffc23d 0%, #ff8f3a 48%, #ff5d73 100%);
        \\  --grad-text: linear-gradient(110deg, #e88a00, #f2553f 50%, #8b5cf6);
        \\  --ease: cubic-bezier(.2, .8, .2, 1); --spring: cubic-bezier(.34, 1.56, .64, 1);
        \\  --mono: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace;
        \\}
        \\@media (prefers-color-scheme: dark) {
        \\  :root {
        \\    --bg: #100c18; --text: #f4eff9; --muted: #aaa1bb; --surface: rgb(34 27 48 / 70%); --surface-2: rgb(255 255 255 / 5%);
        \\    --glass: rgb(34 27 48 / 55%); --glass-line: rgb(255 255 255 / 8%); --glass-hi: rgb(255 255 255 / 7%);
        \\    --border: rgb(255 255 255 / 8%); --border-strong: rgb(255 255 255 / 14%); --hover: rgb(255 170 80 / 7%);
        \\    --ink: #ffc35c; --chip: rgb(190 160 255 / 12%); --chip-line: rgb(190 160 255 / 22%);
        \\    --a1: rgb(255 170 50 / 22%); --a2: rgb(240 70 120 / 24%); --a3: rgb(124 77 255 / 36%); --a4: rgb(255 120 50 / 16%);
        \\    --shadow: 0 1px 2px rgb(0 0 0 / 25%), 0 10px 28px -10px rgb(0 0 0 / 50%); --shadow-xs: 0 1px 2px rgb(0 0 0 / 30%);
        \\    --warn: rgb(255 160 50 / 9%); --warn-line: rgb(255 170 70 / 28%);
        \\    --grad-text: linear-gradient(110deg, #ffc860, #ff8a5c 50%, #c4a6ff);
        \\  }
        \\}
        \\* { box-sizing: border-box; }
        \\html, body { margin: 0; }
        \\body { position: relative; isolation: isolate; min-height: 100vh; background: var(--bg); color: var(--text);
        \\  font: 15px/1.6 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; -webkit-font-smoothing: antialiased; overflow-x: hidden; }
        \\body::before { content: ""; position: fixed; inset: -25vmax; z-index: -2; pointer-events: none;
        \\  background: radial-gradient(36vmax 28vmax at 32% 30%, var(--a1), transparent 70%), radial-gradient(34vmax 26vmax at 70% 28%, var(--a3), transparent 70%),
        \\    radial-gradient(38vmax 28vmax at 64% 66%, var(--a2), transparent 70%), radial-gradient(30vmax 24vmax at 30% 70%, var(--a4), transparent 70%);
        \\  animation: aurora 38s ease-in-out infinite alternate; }
        \\body::after { content: ""; position: fixed; inset: 0; z-index: -1; pointer-events: none; opacity: .55;
        \\  background: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='28' height='48' viewBox='0 0 28 48'%3E%3Cpath d='M14 0l14 8v16l-14 8L0 24V8z M14 32l14 8v16 M14 32L0 40v16' fill='none' stroke='%23f5a524' stroke-opacity='.16'/%3E%3C/svg%3E");
        \\  -webkit-mask-image: radial-gradient(120% 60% at 50% 0%, #000, transparent 70%); mask-image: radial-gradient(120% 60% at 50% 0%, #000, transparent 70%); }
        \\@keyframes aurora { 50% { transform: translate3d(4vmax, 3vmax, 0) rotate(8deg) scale(1.06); } 100% { transform: translate3d(-3vmax, 5vmax, 0) rotate(-6deg) scale(1.02); } }
        \\a { color: var(--ink); text-decoration: none; }
        \\a:hover { text-decoration: underline; }
        \\code { font: .86em var(--mono); padding: .1rem .42rem; border-radius: 6px; background: var(--chip); border: 1px solid var(--chip-line);
        \\  -webkit-box-decoration-break: clone; box-decoration-break: clone; overflow-wrap: anywhere; }
        \\
        \\/* the site's header (web/style.css: .topbar, .brand, .nav-btn) */
        \\.topbar { position: sticky; top: 0; z-index: 10; display: flex; align-items: center; gap: 1.25rem; padding: .7rem 1.75rem;
        \\  background: rgb(20 14 30 / 86%); -webkit-backdrop-filter: blur(22px) saturate(180%); backdrop-filter: blur(22px) saturate(180%);
        \\  color: #f7f0fb; box-shadow: 0 10px 30px -18px rgb(20 0 40 / 60%); }
        \\.topbar::after { content: ""; position: absolute; left: 0; right: 0; bottom: 0; height: 1px; opacity: .8;
        \\  background: linear-gradient(110deg, #ffc23d, #ff7a45 35%, #f25a8c 65%, #8b5cf6); }
        \\.brand { display: flex; align-items: center; gap: .6rem; font-weight: 800; font-size: 1.2rem; letter-spacing: -.03em; color: inherit; }
        \\.brand:hover { text-decoration: none; }
        \\.brand svg { width: 30px; height: 30px; filter: drop-shadow(0 2px 10px rgb(255 160 50 / 55%)); transition: transform .45s var(--spring); }
        \\.brand:hover svg { transform: rotate(-12deg) scale(1.12); }
        \\.brand span { background: linear-gradient(110deg, #ffe7a8, #ffc23d 30%, #ff8f3a 55%, #ff9fd0 80%); -webkit-background-clip: text; background-clip: text; color: transparent; }
        \\.topnav { display: flex; gap: .6rem; margin-left: auto; align-items: center; }
        \\.nav-btn { display: inline-flex; align-items: center; gap: .35rem; padding: .42rem .9rem; border-radius: 10px; color: #f7f0fb; font-size: .875rem; font-weight: 550;
        \\  border: 1px solid rgb(255 255 255 / 12%); background: rgb(255 255 255 / 6%); transition: background .2s, border-color .2s, transform .2s var(--ease), box-shadow .25s; }
        \\.nav-btn:hover { text-decoration: none; background: rgb(255 255 255 / 11%); border-color: rgb(255 170 80 / 45%); transform: translateY(-1px); box-shadow: 0 6px 20px -8px rgb(255 120 60 / 60%); }
        \\.nav-btn svg { width: 14px; height: 14px; transition: transform .35s var(--spring); }
        \\.nav-btn:hover svg { transform: rotate(90deg); }
        \\
        \\main { max-width: 46rem; margin: 0 auto; padding: 2.25rem 1.25rem 3rem; }
        \\h1 { font-size: 2rem; line-height: 1.15; letter-spacing: -.03em; margin: 0 0 .45rem; }
        \\.lead { color: var(--muted); font-size: 1rem; margin: 0; }
        \\.card { position: relative; margin-top: 1rem; padding: 1.2rem 1.35rem; border-radius: 18px; background: var(--glass);
        \\  -webkit-backdrop-filter: blur(18px) saturate(170%); backdrop-filter: blur(18px) saturate(170%);
        \\  border: 1px solid var(--glass-line); box-shadow: var(--shadow), inset 0 1px 0 var(--glass-hi); animation: rise .6s var(--ease) backwards; }
        \\.card::after { content: ""; position: absolute; inset: -1px; border-radius: inherit; pointer-events: none; border: 1px solid var(--border); }
        \\.card h2 { font-size: 1.1rem; letter-spacing: -.02em; margin: 0 0 .2rem; }
        \\.card > p { margin: 0 0 .6rem; }
        \\.card > :last-child { margin-bottom: 0; }
        \\.quick { display: flex; align-items: center; gap: 1rem; flex-wrap: wrap; }
        \\.quick p { flex: 1 1 18rem; margin: 0; }
        \\.btn { display: inline-flex; align-items: center; gap: .4rem; padding: .55rem 1.05rem; border-radius: 11px; white-space: nowrap;
        \\  background: var(--grad); color: #24100a; font-weight: 650; font-size: .875rem;
        \\  box-shadow: 0 6px 18px -6px rgb(255 110 60 / 55%), inset 0 1px 0 rgb(255 255 255 / 45%); transition: transform .2s var(--ease), box-shadow .25s; }
        \\.btn:hover { text-decoration: none; transform: translateY(-1px); box-shadow: 0 10px 26px -8px rgb(255 90 80 / 65%), inset 0 1px 0 rgb(255 255 255 / 45%); }
        \\
        \\/* macOS, Linux | Windows: radio buttons; the checked one shows its panel */
        \\.os-pick { position: absolute; opacity: 0; pointer-events: none; }
        \\.tabs { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem .75rem; margin: 1.6rem 0 0; }
        \\.tabs > span { color: var(--muted); font-size: .85rem; }
        \\.seg { display: inline-flex; gap: 2px; padding: 3px; background: var(--surface-2); border: 1px solid var(--border); border-radius: 10px; }
        \\.seg label { white-space: nowrap; font-size: .82rem; font-weight: 650; padding: .3rem .8rem; border-radius: 7px; color: var(--muted); cursor: pointer; transition: color .15s, background .2s; }
        \\.seg label:hover { color: var(--text); }
        \\#os-unix:checked ~ .tabs label[for=os-unix], #os-win:checked ~ .tabs label[for=os-win] { background: var(--surface); color: var(--text); box-shadow: var(--shadow-xs), 0 0 0 1px var(--border); }
        \\#os-unix:focus-visible ~ .tabs label[for=os-unix], #os-win:focus-visible ~ .tabs label[for=os-win] { outline: 2px solid var(--ink); outline-offset: 1px; }
        \\#os-unix:checked ~ .win, #os-win:checked ~ .unix { display: none; }
        \\
        \\/* numbered steps */
        \\.steps { list-style: none; counter-reset: step; margin: 1rem 0 0; padding: 0; }
        \\.steps > li { counter-increment: step; position: relative; padding: 0 0 0 2.75rem; margin-top: 1.2rem; }
        \\.steps > li:first-child { margin-top: .9rem; }
        \\.steps > li::before { content: counter(step); position: absolute; left: 0; top: -.05rem; width: 1.8rem; height: 1.8rem; display: grid; place-items: center;
        \\  border-radius: 50%; background: var(--grad); color: #24100a; font-weight: 800; font-size: .85rem; box-shadow: 0 4px 14px -4px rgb(255 120 60 / 55%); }
        \\.steps h3 { font-size: 1rem; margin: 0 0 .45rem; line-height: 1.6; }
        \\.steps p { margin: .45rem 0; }
        \\.small { font-size: .85rem; }
        \\.muted { color: var(--muted); }
        \\pre { margin: .45rem 0 0; padding: .8rem 1rem; border-radius: 12px; overflow-x: auto; font: 12.5px/1.65 var(--mono);
        \\  background: linear-gradient(160deg, #1d1528, #120d1a); color: #f3e9ff; border: 1px solid rgb(255 255 255 / 8%);
        \\  box-shadow: inset 0 1px 0 rgb(255 255 255 / 6%), 0 10px 24px -14px rgb(60 20 90 / 60%); -webkit-user-select: all; user-select: all; cursor: text; }
        \\/* one command: a click selects all of it; several lines select like text, so one line can be copied */
        \\pre.lines { -webkit-user-select: text; user-select: text; }
        \\.files { list-style: none; margin: .5rem 0 0; padding: 0; border: 1px solid var(--border); border-radius: 14px; overflow: hidden; background: var(--surface-2); }
        \\.files li { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: .7rem 1rem; align-items: center; padding: .85rem 1rem;
        \\  border-top: 1px solid var(--border); background: linear-gradient(#f7a928, #ff6f59) left / 0 100% no-repeat; transition: background-color .2s, background-size .25s var(--ease); }
        \\.files li:first-child { border-top: 0; }
        \\.files li:hover { background-color: var(--hover); background-size: 3px 100%; }
        \\.machine { font-weight: 650; }
        \\.machine small { font-weight: 400; color: var(--muted); font-size: .8rem; margin-left: .4rem; }
        \\.dl { display: inline-flex; align-items: center; gap: .4rem; padding: .4rem .85rem; border-radius: 10px; white-space: nowrap;
        \\  background: var(--grad); color: #24100a; font-weight: 650; font-size: .82rem;
        \\  box-shadow: 0 6px 18px -6px rgb(255 110 60 / 55%), inset 0 1px 0 rgb(255 255 255 / 45%); transition: transform .2s var(--ease), box-shadow .25s; }
        \\.dl:hover { text-decoration: none; transform: translateY(-1px); }
        \\.dl svg { width: 14px; height: 14px; }
        \\.sum { grid-column: 1 / -1; font-size: .72rem; color: var(--muted); overflow-wrap: anywhere; }
        \\.sum code { font-size: .95em; }
        \\.warn { margin-top: 1.2rem; padding: .75rem 1rem; border-radius: 12px; background: var(--warn); border: 1px solid var(--warn-line); font-size: .87rem; }
        \\dl { margin: .4rem 0 0; }
        \\dt { font: 600 12.5px var(--mono); margin-top: .85rem; }
        \\dd { margin: .2rem 0 0; color: var(--muted); }
        \\dd pre { color: #f3e9ff; }
        \\.note { color: var(--muted); font-size: .82rem; text-align: center; margin: 1.75rem 0 0; }
        \\@keyframes rise { from { opacity: 0; transform: translateY(14px); } }
        \\@media (max-width: 600px) {
        \\  .topbar { gap: .6rem; padding: .65rem 1rem; } .nav-btn .label { display: none; } .nav-btn { padding: .5rem .6rem; }
        \\  main { padding-top: 1.6rem; } h1 { font-size: 1.6rem; } .card { padding: 1.05rem 1rem; }
        \\  .steps > li { padding-left: 2.4rem; } .steps > li::before { width: 1.65rem; height: 1.65rem; }
        \\  .files li { grid-template-columns: 1fr; } .dl { justify-self: start; } pre { white-space: pre-wrap; overflow-wrap: anywhere; } }
        \\@media (prefers-reduced-motion: reduce) { *, *::before { animation: none !important; transition: none !important; } }
        \\</style>
        \\<body>
        \\
    );
    try w.writer.print(
        \\<header class="topbar">
        \\  <a class="brand" href="{0s}"><svg viewBox="0 0 32 32" aria-hidden="true"><defs>
        \\    <linearGradient id="f" gradientUnits="userSpaceOnUse" x1="4" y1="3" x2="28" y2="29"><stop offset="0" stop-color="#ffcb45"/><stop offset=".55" stop-color="#ff8a3a"/><stop offset="1" stop-color="#f2557a"/></linearGradient>
        \\    <linearGradient id="p" gradientUnits="userSpaceOnUse" x1="4" y1="3" x2="28" y2="29"><stop offset="0" stop-color="#ff8f6b"/><stop offset="1" stop-color="#a47cff"/></linearGradient></defs>
        \\    <g stroke-linejoin="round" stroke-width="1.8">
        \\    <path d="M9.59 4.35L14.87 7.40L14.87 13.50L9.59 16.55L4.30 13.50L4.30 7.40Z" fill="url(#f)" stroke="url(#f)"/>
        \\    <path d="M22.41 4.35L27.70 7.40L27.70 13.50L22.41 16.55L17.13 13.50L17.13 7.40Z" fill="url(#f)" stroke="url(#f)"/>
        \\    <path d="M16 15.45L21.28 18.50L21.28 24.60L16 27.65L10.72 24.60L10.72 18.50Z" fill="url(#p)" stroke="url(#p)"/></g></svg><span>Hive</span></a>
        \\  <nav class="topnav">
        \\    <a class="nav-btn" href="{0s}#/explore" title="Explore the meadow"><svg viewBox="0 0 16 16" aria-hidden="true"><g fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="6.2"/><path d="M10.6 5.4L9.1 9.1 5.4 10.6 6.9 6.9z"/></g></svg><span class="label">Explore</span></a>
        \\    <a class="nav-btn" href="{0s}#/new"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 3v10M3 8h10" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg><span class="label">New repository</span></a>
        \\  </nav>
        \\</header>
        \\<main>
        \\<input type="radio" name="os" id="os-unix" class="os-pick" checked>
        \\<input type="radio" name="os" id="os-win" class="os-pick">
        \\<h1>Hive's git helper <small class="muted" style="font-size:.5em;font-weight:500">{1s}</small></h1>
        \\<p class="lead">Use plain git with Hive: <code>git clone</code>, <code>git pull</code> and <code>git push</code> for <code>hive://</code> addresses, through your own Freenet node.</p>
        \\<p class="small muted">Already have it? <code>git hive update</code> installs this version in its place; <code>git hive version</code> shows yours.</p>
        \\<section class="card quick">
        \\<p><strong>The quick way:</strong> Hive's set-up guide has a one-line install command for your node, ready to copy.</p>
        \\<a class="btn" href="{0s}#/git">Open the set-up guide</a>
        \\</section>
        \\<div class="tabs"><span>Or install it by hand. Your computer:</span><div class="seg"><label for="os-unix">macOS, Linux</label><label for="os-win">Windows</label></div></div>
        \\
    , .{ home, version });

    // macOS and Linux
    try w.writer.writeAll(
        \\<section class="card unix">
        \\<h2>Install on macOS or Linux</h2>
        \\<ol class="steps">
        \\<li><h3>Download the file for your computer</h3>
        \\<ul class="files">
        \\
    );
    for (bins) |b| if (!b.platform.windows) try file(&w.writer, b);
    try w.writer.writeAll(
        \\</ul></li>
        \\<li><h3>Install it</h3>
        \\<p>In a terminal, in the folder you saved it to:</p>
        \\<pre class="lines">mkdir -p ~/.local/bin
        \\chmod 755 git-remote-hive-*
        \\mv git-remote-hive-* ~/.local/bin/git-remote-hive
        \\ln -sf git-remote-hive ~/.local/bin/git-hive</pre>
        \\<p class="small muted">One program under two names: git runs <code>git-remote-hive</code> for <code>hive://</code> addresses, and <code>git-hive</code> for <code>git hive whoami</code>.</p></li>
        \\<li><h3>Check that git finds it</h3>
        \\<pre>git hive whoami</pre>
        \\<p class="small muted">It prints a long key: this computer's key, which you need for pushing.</p>
        \\<p class="small">Does git say <code>'hive' is not a git command</code>? Add <code>~/.local/bin</code> to your PATH, then try again:</p>
        \\<pre>export PATH="$HOME/.local/bin:$PATH"</pre>
        \\<p class="small muted">To keep it, add that line to <code>~/.zshrc</code> (macOS) or <code>~/.bashrc</code> (Linux).</p></li>
        \\</ol>
        \\</section>
        \\
    );

    // Windows
    try w.writer.writeAll(
        \\<section class="card win">
        \\<h2>Install on Windows</h2>
        \\<ol class="steps">
        \\<li><h3>Download the file for your computer</h3>
        \\<p class="small muted">It saves as <code>git-remote-hive.exe</code>.</p>
        \\<ul class="files">
        \\
    );
    for (bins) |b| if (b.platform.windows) try file(&w.writer, b);
    try w.writer.writeAll(
        \\</ul></li>
        \\<li><h3>Install it</h3>
        \\<p>In PowerShell, in the folder you saved it to:</p>
        \\<pre class="lines">$bin = "$env:LOCALAPPDATA\Programs\hive"
        \\mkdir -Force $bin; Unblock-File git-remote-hive.exe
        \\Move-Item git-remote-hive.exe $bin
        \\Copy-Item $bin\git-remote-hive.exe $bin\git-hive.exe</pre></li>
        \\<li><h3>Put it on your PATH</h3>
        \\<p>Open Start, search for <strong>Edit environment variables for your account</strong>, select <strong>Path</strong>, then <strong>Edit</strong> and <strong>New</strong>, and paste:</p>
        \\<pre>%LOCALAPPDATA%\Programs\hive</pre>
        \\<p class="small muted">Then close PowerShell and open a new one.</p></li>
        \\<li><h3>Check that git finds it</h3>
        \\<pre>git hive whoami</pre>
        \\<p class="small muted">It prints a long key: this computer's key, which you need for pushing. It's kept in <code>%APPDATA%\hive\device.key</code>.</p></li>
        \\</ol>
        \\<p class="warn">The Windows builds aren't signed yet. Where Smart App Control is on (Windows 11, some new installs), Windows won't run them. WSL works there: inside WSL, follow the macOS, Linux steps.</p>
        \\</section>
        \\
    );

    // the same for everyone
    try w.writer.writeAll(
        \\<section class="card">
        \\<h2>Then: clone and push</h2>
        \\<ol class="steps">
        \\<li><h3>Is your node on another port than 7509?</h3>
        \\<p class="small muted">Tell git once, with your node's address:</p>
        \\<pre>git config --global hive.node 127.0.0.1:&lt;port&gt;</pre></li>
        \\<li><h3>Clone a repository</h3>
        \\<pre>git clone hive://&lt;owner&gt;/&lt;name&gt;</pre>
        \\<p class="small muted">Every repository's page shows its address under Clone. After that, <code>git pull</code> works as usual.</p></li>
        \\<li><h3>Push</h3>
        \\<p>Pair this computer with your Hive key: run <code>git hive pair</code>, then in Hive, on Home, paste the key it printed under Devices and choose Pair. git then pushes as you. (Or send the key from <code>git hive whoami</code> to the repository's owner, who adds it as a maintainer in the repository's Settings.) Then:</p>
        \\<pre>git push</pre></li>
        \\<li><h3>Use Hive from Claude (optional)</h3>
        \\<p>The helper is also an MCP server: Claude, or any MCP client, can browse code, read issues and pull requests, and search Explore through your node. In Claude Code:</p>
        \\<pre>claude mcp add hive -- git hive mcp</pre>
        \\<p class="small muted">Other clients: the command is <code>git</code> with the arguments <code>hive mcp</code>. It uses the same node as git. Once this computer is paired (<code>git hive pair</code>), it can also post as you: issues, pull requests, comments, closes and edits of your posts, each shown to you first.</p></li>
        \\</ol>
        \\</section>
        \\<section class="card">
        \\<h2>If something goes wrong</h2>
        \\<dl>
        \\<dt>can't reach your Freenet node</dt><dd>Start Freenet. If it runs on another port, set <code>hive.node</code> (above).</dd>
        \\<dt>git: 'hive' is not a git command</dt><dd>git can't find the helper: check your PATH (the last install step).</dd>
        \\<dt>isn't a maintainer of this hive</dt><dd>Pair this computer (<code>git hive pair</code>), or the owner hasn't made you, or its key, a maintainer yet.</dd>
        \\<dt>Uninstall</dt><dd>macOS, Linux:<pre>rm ~/.local/bin/git-remote-hive ~/.local/bin/git-hive</pre>Windows:<pre>Remove-Item -Recurse "$env:LOCALAPPDATA\Programs\hive"</pre></dd>
        \\</dl>
        \\</section>
        \\<p class="note">These files can't change: this page's address is the hash of everything on it.</p>
        \\</main>
        \\<!-- The download links carry `download`: the node's shell page takes over
        \\     every other link click in its sandbox and would open a binary as a page. -->
        \\
    );
    return w.written();
}

/// A download: the machine, its size, the link and its SHA-256. A Windows
/// file saves as git-remote-hive.exe: Windows runs only a file with its extension.
fn file(w: *std.Io.Writer, b: Bin) !void {
    try w.print(
        \\<li><span class="machine">{s}<small>{d} KiB</small></span><a class="dl" href="{s}" download{s}><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 2v8M4.5 6.8L8 10.3l3.5-3.5M3 13.5h10" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>{s}</a><span class="sum">SHA-256 <code>{s}</code></span></li>
        \\
    , .{ b.platform.label, b.data.len >> 10, b.file, if (b.platform.windows) "=\"git-remote-hive.exe\"" else "", b.file, &b.sha256 });
}

fn fatal(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("mktools: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

test "install.ps1 compares PATH entries expanded, in any spelling (HV-53)" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    const bins = [_]Bin{
        .{ .platform = platforms[4], .file = "git-remote-hive-windows-x86_64", .data = "", .sha256 = @splat('0') },
        .{ .platform = platforms[0], .file = "git-remote-hive-macos-arm64", .data = "", .sha256 = @splat('0') },
    };
    const ps = try scriptWindows(gpa, &bins);
    for (ps) |ch| try std.testing.expect(ch < 0x80); // Windows PowerShell reads it as Latin-1
    const has = struct {
        fn f(s: []const u8, needle: []const u8) bool {
            return std.mem.indexOf(u8, s, needle) != null;
        }
    }.f;
    // each entry is expanded and normalized before the comparison, the user's and the system's
    try std.testing.expect(has(ps, "function PathEntry([string]$p) { ([Environment]::ExpandEnvironmentVariables($p.Trim().Trim('\"').Trim()) -replace '/', '\\').TrimEnd('\\') }"));
    try std.testing.expect(has(ps, "$want = PathEntry $bin"));
    try std.testing.expect(has(ps, "GetEnvironmentVariable('Path', 'Machine')"));
    try std.testing.expect(has(ps, "ForEach-Object { PathEntry $_ })\n  if ($have -notcontains $want) {"));
    try std.testing.expect(has(ps, "ForEach-Object { PathEntry $_ }) -notcontains $want) { $env:Path"));
    // the old raw comparison is gone; the registry is still read and written unexpanded
    try std.testing.expect(!has(ps, "$_.TrimEnd('\\') }) -notcontains"));
    try std.testing.expect(has(ps, "GetValue('Path', '', 'DoNotExpandEnvironmentNames')"));
    try std.testing.expect(has(ps, "$key.SetValue('Path', $(if ($rest) { \"$rest;$bin\" } else { $bin }), $kind)"));
    // only Windows builds are named in it
    try std.testing.expect(has(ps, "'AMD64' { $file = 'git-remote-hive-windows-x86_64'"));
    try std.testing.expect(!has(ps, "macos"));
}

test "install.sh leaves the shell's startup files alone" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const bins = [_]Bin{.{ .platform = platforms[0], .file = "git-remote-hive-macos-arm64", .data = "", .sha256 = @splat('0') }};
    const sh = try script(arena.allocator(), &bins, &.{});
    // it only says how to add $bin to PATH, so running it again can't add a second entry
    try std.testing.expect(std.mem.indexOf(u8, sh, ">>") == null);
    for ([_][]const u8{ ".zshrc", ".bashrc", ".profile" }) |rc| try std.testing.expect(std.mem.indexOf(u8, sh, rc) == null);
    try std.testing.expect(std.mem.indexOf(u8, sh, "case \":$PATH:\" in *\":$bin:\"*) ;; *) echo \"Add $bin to your PATH") != null);
}
test "install.sh: hive-runner only with --runner, its own file and sum (HV-124)" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const bins = [_]Bin{ .{ .platform = platforms[0], .file = "git-remote-hive-macos-arm64", .data = "", .sha256 = @splat('1') }, .{ .platform = platforms[3], .file = "git-remote-hive-linux-arm64", .data = "", .sha256 = @splat('2') } };
    const runners = [_]Bin{.{ .platform = platforms[0], .file = "hive-runner-macos-arm64", .data = "", .sha256 = @splat('3'), .runner = true }};
    const a = arena.allocator();
    const sh = try script(a, &bins, &runners);
    try std.testing.expect(std.mem.indexOf(u8, sh, try std.fmt.allocPrint(a, "  Darwin-arm64) file=git-remote-hive-macos-arm64; sum={s}; rfile=hive-runner-macos-arm64; rsum={s} ;;\n", .{ &bins[0].sha256, &runners[0].sha256 })) != null);
    try std.testing.expect(std.mem.indexOf(u8, sh, try std.fmt.allocPrint(a, "  Linux-aarch64|Linux-arm64) file=git-remote-hive-linux-arm64; sum={s} ;;\n", .{&bins[1].sha256})) != null);
    try std.testing.expect(std.mem.indexOf(u8, sh, "    --runner) runner=1 ;;") != null);
    try std.testing.expect(std.mem.indexOf(u8, sh, "if [ -n \"$runner\" ]; then\n  get \"$rfile\" \"$rsum\" hive-runner") != null);
}

test "install.sh --runner on an Intel Mac says why and installs nothing (HV-127)" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = std.testing.io;
    const bins = [_]Bin{ .{ .platform = platforms[0], .file = "git-remote-hive-macos-arm64", .data = "", .sha256 = @splat('1') }, .{ .platform = platforms[1], .file = "git-remote-hive-macos-x86_64", .data = "", .sha256 = @splat('2') } };
    const runners = [_]Bin{.{ .platform = platforms[0], .file = "hive-runner-macos-arm64", .data = "", .sha256 = @splat('3'), .runner = true }};
    const sh = try script(a, &bins, &runners);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try tmp.dir.realPathFileAlloc(io, ".", a);
    try tmp.dir.writeFile(io, .{ .sub_path = "install.sh", .data = sh });
    // a uname that says Intel Mac; curl that fails loudly if it's ever reached
    try tmp.dir.createDirPath(io, "fake");
    try tmp.dir.writeFile(io, .{ .sub_path = "fake/uname", .data = "#!/bin/sh\ncase \"$1\" in -s) echo Darwin ;; -m) echo x86_64 ;; *) echo Darwin x86_64 ;; esac\n", .flags = .{ .permissions = .executable_file } });
    try tmp.dir.writeFile(io, .{ .sub_path = "fake/curl", .data = "#!/bin/sh\necho curl was run >&2; exit 9\n", .flags = .{ .permissions = .executable_file } });
    var env: std.process.Environ.Map = .init(a);
    try env.put("PATH", try std.fmt.allocPrint(a, "{s}/fake:/usr/bin:/bin", .{dir}));
    try env.put("HOME", dir);
    try env.put("BIN", try std.fmt.allocPrint(a, "{s}/bin", .{dir}));
    const r = try std.process.run(a, io, .{ .argv = &.{ "/bin/sh", "install.sh", "http://x", "--runner" }, .cwd = .{ .path = dir }, .environ_map = &env });
    try std.testing.expect(r.term == .exited and r.term.exited == 1);
    try std.testing.expect(std.mem.indexOf(u8, r.stderr, "hive-runner needs a Mac with Apple silicon") != null);
    try std.testing.expect(std.mem.indexOf(u8, r.stderr, "curl was run") == null);
    // without --runner the helper alone still installs there (curl is reached)
    const r2 = try std.process.run(a, io, .{ .argv = &.{ "/bin/sh", "install.sh", "http://x" }, .cwd = .{ .path = dir }, .environ_map = &env });
    try std.testing.expect(std.mem.indexOf(u8, r2.stderr, "curl was run") != null);
}

test "the download page's multi-line blocks select one line at a time" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const bins = [_]Bin{
        .{ .platform = platforms[0], .file = "git-remote-hive-macos-arm64", .data = "", .sha256 = @splat('0') },
        .{ .platform = platforms[4], .file = "git-remote-hive-windows-x86_64", .data = "", .sha256 = @splat('0') },
    };
    const html = try page(arena.allocator(), &bins, "site", "1.2.0");
    try std.testing.expect(std.mem.indexOf(u8, html, "pre.lines { -webkit-user-select: text; user-select: text; }") != null);
    // every <pre> holding more than one line is a .lines block; one-line blocks keep select-all
    var rest = html;
    var multi: usize = 0;
    while (std.mem.indexOf(u8, rest, "<pre")) |at| {
        const end = std.mem.indexOfPos(u8, rest, at, "</pre>").?;
        const block = rest[at..end];
        if (std.mem.indexOfScalar(u8, block, '\n') != null) {
            multi += 1;
            try std.testing.expect(std.mem.startsWith(u8, block, "<pre class=\"lines\">"));
        }
        rest = rest[end..];
    }
    try std.testing.expectEqual(@as(usize, 2), multi);
}
