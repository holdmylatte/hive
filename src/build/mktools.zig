//! mktools: the git helper's files (HV-30, HV-102; src/shared/tools.zig), run
//! by `zig build`:
//!
//!     mktools <app_id.txt> <tools_id.txt> <version> <out dir> <toolsinfo.js> [font=<hand.woff2>] <platform>=<binary>... [runner-<platform>=<binary>...]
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
    var hand: []const u8 = ""; // font=<Shantell Sans' WOFF2>, inlined into the download page (HV-132)
    for (args[6..]) |arg| {
        if (std.mem.startsWith(u8, arg, "font=")) {
            hand = try cwd.readFileAlloc(io, arg["font=".len..], gpa, .limited(1 << 20));
            if (!std.mem.startsWith(u8, hand, "wOF2")) fatal("{s}: not a WOFF2 file", .{arg});
            continue;
        }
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
    try files.append(gpa, .{ .name = "index.html", .data = try page(gpa, bins.items, site, version, hand) });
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
        \\echo "Then: git clone hive://<owner>/<hive>; to push as yourself, git hive pair (then paste its key in Hive, Home, Devices tab)."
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
        \\    Write-Host "Added $bin to your PATH. git finds it in this window now."
        \\    Write-Host "Windows that were already open, and editors such as VS Code, need to be reopened to find it."
        \\  }
        \\  $key.Close()
        \\  if (@($env:Path -split ';' | Where-Object { $_.Trim() } | ForEach-Object { PathEntry $_ }) -notcontains $want) { $env:Path = "$env:Path;$bin" }
        \\}
        \\Write-Host "Then: git clone hive://<owner>/<hive>; to push as yourself, git hive pair (then paste its key in Hive, Home, Devices tab)."
        \\
    );
    return w.written();
}

/// The download page, step by step: install by hand on macOS and Linux or on
/// Windows (tabs: radio buttons and CSS, since the page runs no script,
/// tools.zig), the downloads with their SHA-256 in each, then clone and push,
/// and what to do when something goes wrong. Its look is the site's (HV-132:
/// web/style.css's crayon paper, Black paper in dark, the drawings copied from
/// web/index.html), with links back to the site (`site`: its app id): Explore,
/// New repository, and the guide (#/git), which has the one-line install
/// command for the reader's node; this page can't know that address, or its
/// own. Light or dark follows the system: the site's switch needs a script.
/// `hand` is Shantell Sans' WOFF2 (headings and buttons, as on the site), inlined; text and commands
/// use the system's faces (ui-rounded, ui-monospace), which keeps the page small.
fn page(gpa: std.mem.Allocator, bins: []const Bin, site: []const u8, version: []const u8, hand: []const u8) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(gpa);
    const home = try std.fmt.allocPrint(gpa, "/v1/contract/web/{s}/", .{site});
    try w.writer.writeAll(
        \\<!doctype html>
        \\<html lang="en">
        \\<meta charset="utf-8">
        \\<meta name="viewport" content="width=device-width, initial-scale=1">
        \\<title>Hive's git helper</title>
        \\
    );
    if (hand.len > 0) {
        const enc = std.base64.standard.Encoder;
        const b64 = try gpa.alloc(u8, enc.calcSize(hand.len));
        _ = enc.encode(b64, hand);
        try w.writer.print("<style>@font-face {{ font-family: \"Shantell Sans\"; font-weight: 600; font-display: swap; src: url(data:font/woff2;base64,{s}) format(\"woff2\"); size-adjust: 76%; }}</style>\n", .{b64});
    }
    try w.writer.writeAll(
        \\<style>
        \\:root {
        \\  color-scheme: light dark;
        \\  --bg: #fff7e6; --card: #fffdf6; --tab: #f4e7c9; --text: #3a2541; --muted: #6e5a70; --ink: #3a2541; --link: #9a4a00;
        \\  --border: #e6d3a8; --chip: #f3e8cf; --chip-line: #e2d3b0; --hover: rgb(247 169 40 / 12%); --highlight: #ffd977;
        \\  --board: #262421; --board-text: #f3efe6; --warn: #fff1c4; --tape: rgb(247 169 40 / 55%);
        \\  --edge: #3a2541; --edge-w: 2.5px; --btn-bg: var(--card); --btn-edge: #3a2541; --seg-bg: var(--tab); --header: var(--card); --head: var(--text);
        \\  --shadow: none; --primary: var(--hatch); --primary-edge: #3a2541; --on-primary: #3a2541;
        \\  --hatch: repeating-linear-gradient(-60deg, #f7a928 0 3px, #ffc04d 3px 6px);
        \\  --radius: 18px 10px 16px 12px / 12px 16px 10px 18px; --radius-btn: 14px 8px 12px 9px / 9px 12px 8px 14px;
        \\  --hand: "Shantell Sans", "Chalkboard SE", "Comic Sans MS", cursive;
        \\  --font: ui-rounded, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
        \\  --mono: ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace;
        \\  --comb: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='42' height='72' viewBox='0 0 42 72'%3E%3Cfilter id='w'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.08' numOctaves='2' seed='3'/%3E%3CfeDisplacementMap in='SourceGraphic' scale='1.6'/%3E%3C/filter%3E%3Cpath filter='url(%23w)' d='M0 12L21 0L42 12V36L21 48L0 36Z M21 48V72' fill='none' stroke='%23f0dfb5' stroke-width='1.5' stroke-linejoin='round'/%3E%3C/svg%3E");
        \\  --wave: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='10' viewBox='0 0 120 10'%3E%3Cpath d='M0 5 Q15 1 30 5 T60 5 T90 5 T120 5' fill='none' stroke='%23f7a928' stroke-width='4' stroke-linecap='round'/%3E%3C/svg%3E");
        \\}
        \\@media (prefers-color-scheme: dark) {
\\  /* the site's dark mode (HV-149, web/style.css): electric violet on near-black; the logo and Pip keep their honey;
\\     outlines as wide as in light, so nothing moves when the theme changes */
\\  :root {
\\    --bg: #0c0c10; --card: #16161b; --tab: #111115; --text: #dcdaee; --muted: #9998a7; --ink: #d6d4e7; --link: #aea4ff;
\\    --border: #25242a; --chip: #222228; --chip-line: #222228; --hover: rgb(139 124 255 / 8%); --highlight: rgb(139 124 255 / 26%);
\\    --board: #08080b; --board-text: #e5e3f8; --warn: rgb(139 124 255 / 14%); --tape: rgb(139 124 255 / 70%); --pip-wing: url(#hv-cw); --crayon: url(#hv-cw);
\\    --edge: #222228; --btn-bg: #1c1c21; --btn-edge: #2e2d34; --seg-bg: #1c1c21; --header: #131317; --head: #e5e3f8;
\\    --shadow: none; --primary: #8b7cff; --primary-edge: #8b7cff; --on-primary: #07070a;
\\    --comb: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='42' height='72' viewBox='0 0 42 72'%3E%3Cfilter id='w'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.08' numOctaves='2' seed='3'/%3E%3CfeDisplacementMap in='SourceGraphic' scale='1.6'/%3E%3C/filter%3E%3Cpath filter='url(%23w)' d='M0 12L21 0L42 12V36L21 48L0 36Z M21 48V72' fill='none' stroke='%23111117' stroke-width='1.5' stroke-linejoin='round'/%3E%3C/svg%3E");
\\    --wave: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='120' height='10' viewBox='0 0 120 10'%3E%3Cpath d='M0 5 Q15 1 30 5 T60 5 T90 5 T120 5' fill='none' stroke='%238b7cff' stroke-width='3' stroke-linecap='round'/%3E%3C/svg%3E");
\\  }
\\}
\\* { box-sizing: border-box; }
        \\html, body { margin: 0; }
        \\body { min-height: 100vh; background: var(--comb) var(--bg); color: var(--text); font: 15px/1.6 var(--font); -webkit-font-smoothing: antialiased; overflow-x: hidden; }
        \\a { color: var(--link); text-decoration: none; }
        \\a:hover { text-decoration: underline; }
        \\a:focus-visible, label:focus-visible { outline: 3px solid var(--link); outline-offset: 2px; }
        \\code { font: .86em var(--mono); padding: .1rem .42rem; border-radius: 6px; background: var(--chip); border: 1px solid var(--chip-line);
        \\  -webkit-box-decoration-break: clone; box-decoration-break: clone; overflow-wrap: anywhere; }
        \\.hand { font-family: var(--hand); font-weight: 600; }
        \\
        \\/* the site's header (web/style.css: .topbar, .brand, .nav-btn): paper, a honey wave under it */
        \\.topbar { position: sticky; top: 0; z-index: 10; display: flex; align-items: center; gap: 1rem; padding: .6rem 1.5rem .8rem; background: var(--header); }
        \\.topbar::after { content: ""; position: absolute; left: 0; right: 0; bottom: -5px; height: 10px; background: var(--wave) repeat-x; background-size: 120px 10px; }
        \\.brand { display: flex; align-items: center; gap: .45rem; color: var(--text); }
        \\.brand:hover { text-decoration: none; }
        \\.brand .mark { width: 36px; height: 36px; color: var(--ink); }
        \\.brand .word { width: 70px; height: 26px; }
        \\.topnav { display: flex; gap: .6rem; margin-left: auto; align-items: center; }
        \\.nav-btn { display: inline-flex; align-items: center; gap: .4rem; min-height: 44px; padding: .4rem .9rem; border: var(--edge-w) solid var(--btn-edge); border-radius: var(--radius-btn);
        \\  background: var(--btn-bg); color: var(--text); font: 600 1.2rem/1 var(--hand); }
        \\.nav-btn:hover { text-decoration: none; background: var(--hover); }
        \\.nav-btn svg { width: 16px; height: 16px; }
        \\
        \\main { max-width: 46rem; margin: 0 auto; padding: 2.4rem 1.25rem 3rem; }
        \\.hero { display: flex; align-items: center; gap: .5rem 1.25rem; flex-wrap: wrap; }
        \\.hero .big { flex: none; width: 128px; height: 128px; color: var(--ink); }
        \\.hero > div { flex: 1 1 20rem; }
        \\h1 { font: 600 2.6rem/1.05 var(--hand); margin: 0 0 .5rem; color: var(--head); }
        \\.hl { background: linear-gradient(transparent 58%, var(--highlight) 58%, var(--highlight) 92%, transparent 92%); padding: 0 .15em; }
        \\h1 small { font: 600 .9rem var(--font); letter-spacing: 0; color: var(--muted); }
        \\.lead { font-size: 1rem; margin: 0; }
        \\.card { position: relative; margin-top: 1.5rem; padding: 1.25rem 1.35rem; background: var(--card); border: var(--edge-w) solid var(--edge); border-radius: var(--radius); box-shadow: var(--shadow); }
        \\.quick::before, .unix::before, .win::before { content: ""; position: absolute; top: -11px; left: 28px; width: 84px; height: 22px; background: var(--tape); transform: rotate(-3deg);
        \\  clip-path: polygon(0 0, 100% 0, 97% 25%, 100% 50%, 97% 75%, 100% 100%, 0 100%, 3% 75%, 0 50%, 3% 25%); }
        \\.card h2 { font: 600 1.65rem/1.1 var(--hand); margin: 0 0 .3rem; color: var(--head); }
        \\.card > p { margin: 0 0 .6rem; }
        \\.card > :last-child { margin-bottom: 0; }
        \\.quick { display: flex; align-items: center; gap: 1rem; flex-wrap: wrap; }
        \\.quick p { flex: 1 1 18rem; margin: 0; }
        \\.btn { display: inline-flex; align-items: center; gap: .4rem; min-height: 44px; padding: .45rem 1.1rem; white-space: nowrap; border: var(--edge-w) solid var(--primary-edge); border-radius: var(--radius-btn);
        \\  background: var(--primary); color: var(--on-primary); font: 600 1.3rem/1 var(--hand); }
        \\.btn:hover { text-decoration: none; filter: brightness(1.04); }
        \\
        \\/* macOS, Linux | Windows: radio buttons; the checked one shows its panel */
        \\.os-pick { position: absolute; opacity: 0; pointer-events: none; }
        \\.tabs { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem .75rem; margin: 1.8rem 0 0; }
        \\.tabs > span { color: var(--muted); font-size: .9rem; }
        \\.seg { display: inline-flex; gap: .4rem; }
        \\.seg label { white-space: nowrap; padding: .3rem .9rem; border: var(--edge-w) solid var(--btn-edge); border-radius: var(--radius-btn); background: var(--seg-bg); color: var(--text); cursor: pointer;
        \\  font: 600 1.15rem/1.2 var(--hand); }
        \\.seg label:hover { background: var(--hover); }
        \\#os-unix:checked ~ .tabs label[for=os-unix], #os-win:checked ~ .tabs label[for=os-win] { background: var(--primary); border-color: var(--primary-edge); color: var(--on-primary); }
        \\#os-unix:focus-visible ~ .tabs label[for=os-unix], #os-win:focus-visible ~ .tabs label[for=os-win] { outline: 3px solid var(--link); outline-offset: 2px; }
        \\#os-unix:checked ~ .win, #os-win:checked ~ .unix { display: none; }
        \\
        \\/* numbered steps: honey crayon stickers */
        \\.steps { list-style: none; counter-reset: step; margin: 1rem 0 0; padding: 0; }
        \\.steps > li { counter-increment: step; position: relative; padding: 0 0 0 2.9rem; margin-top: 1.3rem; }
        \\.steps > li:first-child { margin-top: .9rem; }
        \\.steps > li::before { content: counter(step); position: absolute; left: 0; top: -.1rem; width: 2rem; height: 2rem; display: grid; place-items: center;
        \\  border: var(--edge-w) solid var(--primary-edge); border-radius: 50%; background: var(--primary); color: var(--on-primary); font: 600 1.2rem/1 var(--hand); }
        \\.steps h3 { font: 600 1.3rem/1.35 var(--hand); margin: 0 0 .4rem; color: var(--head); }
        \\.steps p { margin: .45rem 0; }
        \\.small { font-size: .87rem; }
        \\.muted { color: var(--muted); }
        \\pre { margin: .45rem 0 0; padding: .8rem 1rem; border-radius: 12px; overflow-x: auto; font: 12.5px/1.65 var(--mono);
        \\  background: var(--board); color: var(--board-text); -webkit-user-select: all; user-select: all; cursor: text; }
        \\/* one command: a click selects all of it; several lines select like text, so one line can be copied */
        \\pre.lines { -webkit-user-select: text; user-select: text; }
        \\.files { list-style: none; margin: .5rem 0 0; padding: 0; border: 2px dashed var(--border); border-radius: 14px; overflow: hidden; }
        \\.files li { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: .7rem 1rem; align-items: center; padding: .85rem 1rem; border-top: 1.5px dashed var(--border); }
        \\.files li:first-child { border-top: 0; }
        \\.files li:hover { background: var(--hover); }
        \\.machine { font-weight: 700; }
        \\.machine small { font-weight: 400; color: var(--muted); font-size: .8rem; margin-left: .4rem; }
        \\.dl { display: inline-flex; align-items: center; gap: .4rem; min-height: 40px; padding: .3rem .9rem; white-space: nowrap; border: var(--edge-w) solid var(--primary-edge); border-radius: var(--radius-btn);
        \\  background: var(--primary); color: var(--on-primary); font: 600 1.15rem/1 var(--hand); }
        \\.dl:hover { text-decoration: none; filter: brightness(1.04); }
        \\.dl svg { width: 15px; height: 15px; }
        \\.sum { grid-column: 1 / -1; font-size: .72rem; color: var(--muted); overflow-wrap: anywhere; }
        \\.sum code { font-size: .95em; }
        \\.warn { margin-top: 1.2rem; padding: .75rem 1rem; border-radius: 12px; background: var(--warn); border: 2px dashed var(--btn-edge); font-size: .87rem; }
        \\dl { margin: .4rem 0 0; }
        \\dt { font: 600 12.5px var(--mono); margin-top: .85rem; }
        \\dd { margin: .2rem 0 0; color: var(--muted); }
        \\dd pre { color: var(--board-text); }
        \\.note { color: var(--muted); font-size: .85rem; text-align: center; margin: 1.9rem 0 0; }
        \\@media (max-width: 600px) {
        \\  .topbar { gap: .5rem; padding: .55rem .9rem .75rem; } .nav-btn .label { display: none; } .nav-btn { width: 44px; padding: 0; justify-content: center; border-radius: 50%; }
        \\  main { padding-top: 1.7rem; } h1 { font-size: 2.1rem; } .hero .big { width: 92px; height: 92px; } .card { padding: 1.05rem 1rem; }
        \\  .steps > li { padding-left: 2.6rem; } .steps > li::before { width: 1.8rem; height: 1.8rem; }
        \\  .files li { grid-template-columns: minmax(0, 1fr); } .dl { justify-self: start; max-width: 100%; white-space: normal; overflow-wrap: anywhere; font-size: 1.05rem; line-height: 1.15; } pre { white-space: pre-wrap; overflow-wrap: anywhere; } }
        \\</style>
        \\<body>
        \\<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs>
        \\<filter id="hv-cr" x="-15%" y="-15%" width="130%" height="130%">
        \\<feTurbulence type="fractalNoise" baseFrequency="0.04" numOctaves="2" seed="2" result="w"/>
        \\<feDisplacementMap in="SourceGraphic" in2="w" scale="3" xChannelSelector="R" yChannelSelector="G" result="d"/>
        \\<feTurbulence type="fractalNoise" baseFrequency="0.85" numOctaves="1" seed="7" result="g"/>
        \\<feColorMatrix in="g" type="matrix" values="0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 -2.4 0 0 0 2.0" result="ga"/>
        \\<feComposite in="d" in2="ga" operator="in"/>
        \\</filter>
        \\<filter id="hv-ci" x="-20%" y="-20%" width="140%" height="140%">
        \\<feTurbulence type="fractalNoise" baseFrequency="0.09" numOctaves="2" seed="3" result="w"/>
        \\<feDisplacementMap in="SourceGraphic" in2="w" scale="1.1" xChannelSelector="R" yChannelSelector="G" result="d"/>
        \\<feTurbulence type="fractalNoise" baseFrequency="1.1" numOctaves="1" seed="5" result="g"/>
        \\<feColorMatrix in="g" type="matrix" values="0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 -2.1 0 0 0 2.35" result="ga"/>
        \\<feComposite in="d" in2="ga" operator="in"/>
        \\</filter>
        \\<filter id="hv-cw" x="-15%" y="-15%" width="130%" height="130%">
        \\<feTurbulence type="fractalNoise" baseFrequency="0.04" numOctaves="2" seed="2" result="w"/>
        \\<feDisplacementMap in="SourceGraphic" in2="w" scale="3" xChannelSelector="R" yChannelSelector="G"/>
        \\</filter>
        \\<symbol id="logo" viewBox="0 0 32 32">
        \\<g filter="url(#hv-ci)" stroke="currentColor" stroke-width="2" stroke-linejoin="round">
        \\<path d="M9.59 5.05L14.27 7.75L14.27 13.15L9.59 15.85L4.91 13.15L4.91 7.75Z" fill="#f7a928"/>
        \\<path d="M22.41 5.05L27.09 7.75L27.09 13.15L22.41 15.85L17.73 13.15L17.73 7.75Z" fill="#f7a928"/>
        \\<path d="M16 16.15L20.68 18.85L20.68 24.25L16 26.95L11.32 24.25L11.32 18.85Z" fill="#b59cf5"/>
        \\</g>
        \\</symbol>
        \\<symbol id="logo-lg" viewBox="0 0 120 120">
        \\<g style="filter:var(--crayon, url(#hv-cr))" stroke="currentColor" stroke-width="4.5" stroke-linejoin="round">
        \\<path d="M35.96 16.31L55.76 27.75L55.76 50.63L35.96 62.06L16.16 50.63L16.16 27.75Z" fill="#f7a928"/>
        \\<path d="M84.04 16.31L103.84 27.75L103.84 50.63L84.04 62.06L64.24 50.63L64.24 27.75Z" fill="#f7a928"/>
        \\<path d="M60 57.94L79.8 69.38L79.8 92.25L60 103.69L40.2 92.25L40.2 69.38Z" fill="#b59cf5"/>
        \\</g>
        \\<g filter="url(#hv-ci)" fill="none" stroke="#fff" stroke-width="3.5" stroke-linecap="round" stroke-opacity=".85"><path d="M24 32L31 28M72 32L79 28M48 74L55 70"/></g>
        \\</symbol>
        \\<symbol id="logo-pip" viewBox="0 0 150 150">
        \\<use href="#logo-lg" x="0" y="30" width="120" height="120"/>
        \\<use href="#pip-write" x="62" y="0" width="66" height="65"/>
        \\<use href="#spark" x="128" y="62" width="16" height="16"/>
        \\</symbol>
        \\<symbol id="wordmark" viewBox="67 -819 2448 903">
        \\<path fill="currentColor" d="M88 72Q79 16 75 -65Q71 -146 71 -240Q71 -337 74.5 -439Q78 -541 83.5 -635.5Q89 -730 96 -803L270 -800Q259 -730 252.5 -644.5Q246 -559 242 -467Q313 -477 396 -482Q479 -487 556 -487Q593 -487 627 -485Q626 -560 624 -625Q622 -690 619 -735Q616 -780 612 -797L784 -808Q793 -724 798.5 -607Q804 -490 804 -359Q804 -253 800 -143.5Q796 -34 786 67H619Q623 35 625 -20.5Q627 -76 628 -146.5Q629 -217 629 -294Q629 -308 629 -323Q610 -323 590.5 -323.5Q571 -324 551 -324Q472 -324 391.5 -318.5Q311 -313 238 -303Q238 -271 238 -239Q238 -151 239.5 -74Q241 3 245 66ZM920 -646Q920 -655 919.5 -664.5Q919 -674 919 -686Q919 -718 921 -754Q923 -790 925 -815L1103 -812Q1100 -778 1096.5 -735Q1093 -692 1092 -646ZM916 70Q913 8 912 -62.5Q911 -133 911 -204Q911 -297 913 -385Q915 -473 918 -545L1090 -546Q1086 -500 1085 -432.5Q1084 -365 1084 -291Q1084 -218 1085 -147Q1086 -76 1087.5 -18.5Q1089 39 1090 70ZM1474 78Q1433 78 1403 54Q1373 30 1351 -5Q1329 -40 1312 -73Q1281 -136 1253 -211Q1225 -286 1204 -367Q1183 -448 1172 -527L1353 -553Q1361 -460 1378 -378Q1395 -296 1418 -232Q1441 -168 1465 -128Q1470 -121 1474.5 -114Q1479 -107 1479 -107Q1481 -107 1495 -128Q1539 -205 1577 -308Q1615 -411 1643 -557L1819 -522Q1793 -428 1771 -358.5Q1749 -289 1728 -237Q1707 -185 1686 -143.5Q1665 -102 1642 -63Q1627 -36 1603.5 -3Q1580 30 1548 54Q1516 78 1474 78ZM2202 80Q2106 80 2033.5 42.5Q1961 5 1920.5 -62Q1880 -129 1880 -217Q1880 -270 1898 -328.5Q1916 -387 1956 -438Q1996 -489 2061.5 -521Q2127 -553 2221 -553Q2289 -553 2335.5 -538Q2382 -523 2411.5 -499Q2441 -475 2456.5 -448Q2472 -421 2477.5 -396.5Q2483 -372 2483 -356Q2483 -259 2401.5 -206.5Q2320 -154 2171 -154Q2137 -154 2106.5 -157Q2076 -160 2050 -164Q2069 -114 2113 -90.5Q2157 -67 2204 -67Q2272 -67 2324 -91.5Q2376 -116 2422 -167L2511 -39Q2479 -13 2439.5 15Q2400 43 2343 61.5Q2286 80 2202 80ZM2224 -403Q2165 -403 2120 -373Q2075 -343 2054 -294Q2079 -290 2103.5 -287.5Q2128 -285 2152 -285Q2174 -285 2202.5 -289Q2231 -293 2258.5 -301Q2286 -309 2304 -321.5Q2322 -334 2322 -351Q2322 -359 2314 -371Q2306 -383 2285 -393Q2264 -403 2224 -403Z"/>
        \\</symbol>
        \\<symbol id="bee-wings" viewBox="0 0 60 64"><g style="filter:var(--pip-wing, url(#hv-cr))" fill="#fff" fill-opacity=".88" stroke="currentColor" stroke-width="2.5"><ellipse cx="17" cy="20" rx="10" ry="13" transform="rotate(-28 17 20)"/><ellipse cx="43" cy="20" rx="10" ry="13" transform="rotate(28 43 20)"/></g></symbol>
        \\<symbol id="bee-body" viewBox="0 0 60 64"><g style="filter:var(--crayon, url(#hv-cr))"><path d="M25 23Q22 12 15 9M35 23Q38 12 45 9" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"/><circle cx="15" cy="9" r="2.8" fill="currentColor"/><circle cx="45" cy="9" r="2.8" fill="currentColor"/><ellipse cx="30" cy="40" rx="20" ry="19" fill="#f7a928" stroke="currentColor" stroke-width="3"/><path d="M12.5 46Q30 52 47.5 46M17 53.5Q30 58 43 53.5" fill="none" stroke="#3a2541" stroke-width="4.5" stroke-linecap="round"/><path d="M27.5 58.5L30 63L32.5 58.5Z" fill="#3a2541"/></g></symbol>
        \\<symbol id="pip-scarf" viewBox="0 0 60 64"><g style="filter:var(--crayon, url(#hv-cr))"><path d="M12 46.8Q30 53.4 48 46.8" fill="none" stroke="#8f6ae0" stroke-width="5" stroke-linecap="round"/><path d="M42 49.2Q45.6 55.8 43.2 61.8L38.4 59.4Q40.2 54.6 38.4 50.4Z" fill="#8f6ae0" stroke="currentColor" stroke-width="1.3" stroke-linejoin="round"/></g></symbol>
        \\<symbol id="bee-face" viewBox="0 0 60 64"><ellipse cx="23" cy="36" rx="3.4" ry="4.4" fill="#3a2541"/><ellipse cx="37" cy="36" rx="3.4" ry="4.4" fill="#3a2541"/><circle cx="24.3" cy="34.3" r="1.4" fill="#fff"/><circle cx="38.3" cy="34.3" r="1.4" fill="#fff"/><path d="M27.5 41.5Q30 44 32.5 41.5" fill="none" stroke="#3a2541" stroke-width="2" stroke-linecap="round"/><ellipse cx="17.5" cy="41" rx="3.2" ry="2" fill="#ff8b73"/><ellipse cx="42.5" cy="41" rx="3.2" ry="2" fill="#ff8b73"/></symbol>
        \\<symbol id="pip" viewBox="0 0 60 64"><use href="#bee-wings"/><use href="#bee-body"/><use href="#pip-scarf"/><use href="#bee-face"/></symbol>
        \\<symbol id="pip-write" viewBox="0 0 74 73"><use href="#pip" width="60" height="64"/><g style="filter:var(--crayon, url(#hv-cr))" stroke="currentColor" stroke-linejoin="round"><path d="M50.4 63.6L63.6 40.8L69.6 44.4L56.4 67.2Z" fill="#b59cf5" stroke-width="1.8"/><path d="M63.6 40.8L69.6 44.4L71.4 41.4L65.4 37.8Z" fill="#ff8b73" stroke-width="1.6"/><path d="M50.4 63.6L56.4 67.2L49.8 71.4Z" fill="#ffe2b8" stroke-width="1.6"/></g></symbol>
        \\<symbol id="spark" viewBox="0 0 20 20"><g filter="url(#hv-ci)"><path d="M10 1Q11.5 8.5 19 10Q11.5 11.5 10 19Q8.5 11.5 1 10Q8.5 8.5 10 1Z" fill="#ffd977" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/></g></symbol>
        \\</defs></svg>
        \\
    );
    try w.writer.print(
        \\<header class="topbar">
        \\  <a class="brand" href="{0s}" aria-label="Hive"><svg class="mark" aria-hidden="true"><use href="#logo"/></svg><svg class="word" aria-hidden="true"><use href="#wordmark"/></svg></a>
        \\  <nav class="topnav">
        \\    <a class="nav-btn" href="{0s}#/explore" title="Explore the meadow"><svg viewBox="0 0 16 16" aria-hidden="true"><g fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="6.2"/><path d="M10.6 5.4L9.1 9.1 5.4 10.6 6.9 6.9z"/></g></svg><span class="label">Explore</span></a>
        \\    <a class="nav-btn" href="{0s}#/new" title="New repository"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M8 3v10M3 8h10" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg><span class="label">New repository</span></a>
        \\  </nav>
        \\</header>
        \\<main>
        \\<input type="radio" name="os" id="os-unix" class="os-pick" checked>
        \\<input type="radio" name="os" id="os-win" class="os-pick">
        \\<div class="hero"><svg class="big" role="img" aria-label="Hive's logo, with Pip the coder bee sitting on it"><use href="#logo-pip"/></svg><div>
        \\<h1><span class="hl">Hive's git helper</span> <small>{1s}</small></h1>
        \\<p class="lead">Use plain git with Hive: <code>git clone</code>, <code>git pull</code> and <code>git push</code> for <code>hive://</code> addresses, through your own Freenet node.</p>
        \\<p class="small muted">Already have it? <code>git hive update</code> installs this version in its place; <code>git hive version</code> shows yours.</p>
        \\</div></div>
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
        \\<p>Pair this computer with your Hive key: run <code>git hive pair</code>, then in Hive, on Home's Devices tab, paste the key it printed and choose Pair. git then pushes as you. (Or send the key from <code>git hive whoami</code> to the repository's owner, who adds it as a maintainer in the repository's Settings.) Then:</p>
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
        \\<dt>git: 'remote-hive' is not a git command</dt><dd>This terminal started before the helper was on your PATH: open a new terminal (in an editor such as VS Code, restart the editor). Still not? See where it is: <code>where.exe git-remote-hive</code> (Windows) or <code>command -v git-remote-hive</code> (macOS, Linux); nothing printed means it isn't on your PATH.</dd>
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
    // HV-161: the window it ran in finds git-remote-hive now; others are reopened (ASCII: checked above)
    try std.testing.expect(has(ps, "git finds it in this window now."));
    try std.testing.expect(has(ps, "Windows that were already open, and editors such as VS Code, need to be reopened to find it."));
    try std.testing.expect(has(ps, "Hive, Home, Devices tab"));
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
    const html = try page(arena.allocator(), &bins, "site", "1.2.0", "");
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
    // HV-161: the help names 'remote-hive' is not a git command, with a new terminal and where to look
    try std.testing.expect(std.mem.indexOf(u8, html, "<dt>git: 'remote-hive' is not a git command</dt><dd>This terminal started before the helper was on your PATH: open a new terminal") != null);
    try std.testing.expect(std.mem.indexOf(u8, html, "<code>where.exe git-remote-hive</code> (Windows) or <code>command -v git-remote-hive</code>") != null);
}
