//! `hive-runner setup` (HV-127): checks what this machine has for running CI
//! jobs in throwaway VMs and says exactly what's missing, in order, each with
//! the command that fixes it; it offers (asking first, or `--yes`) the steps
//! it can do itself: pulling an image for one platform, downloading
//! Firecracker's guest kernel, building a Linux runner's root file system from
//! a container image. Its exit status is 0 only when `serve` would run.
//! `serve` runs the same checks first, without doing anything, quietly when
//! they pass, so it stops with the fix instead of halfway through a job.
//!
//! - **macOS** (`--sandbox container`): Apple silicon, macOS 26 or later,
//!   Apple's `container` CLI, its service, its Linux kernel, each `--image`
//!   pulled for its own platform only (a plain `container image pull` unpacks
//!   every platform an image has: 2 GB for debian:stable), and a real
//!   `container run --rm --network none … true` per image (x86-64 images run
//!   under Rosetta).
//! - **Linux** (`--sandbox firecracker`): x86-64 or ARM64, /dev/kvm usable by
//!   this user, `firecracker`, `mkfs.ext4`; Firecracker's guest kernel
//!   (`kernel` below: from Firecracker's own CI artifacts, checked by
//!   SHA-256) in `<runner dir>/firecracker/`; and the root file system for
//!   this machine's platform, built from a container image the operator names
//!   (`--image linux-x86_64=docker.io/library/debian:stable`, the names a Mac
//!   runner uses) with Podman or Docker: the image is started once with no
//!   network to add `/sbin/hive-init` (sandbox.guest_init) and the
//!   unprivileged `job` user (uid 1000), exported as a tar, and written as an
//!   ext4 file by `mkfs.ext4 -d <tar>` (e2fsprogs 1.47.1 or later: older ones
//!   read only folders, whose files a non-root user can't own as root). Kept
//!   as `rootfs-<platform>.ext4` with `rootfs-<platform>.image` (the image's
//!   name and id): setup rebuilds it when the image's id changes; `serve`
//!   finds both files by platform (`--kernel`/`--rootfs` stay as overrides).
//! - **An image built here** (HV-189): `--build <platform>=<Dockerfile>`
//!   builds an image from a Dockerfile **the runner's owner names, on this
//!   machine** (`container build` on a Mac; Podman or Docker on Linux, then
//!   the root file system from it as for `--image`), tagged
//!   `hive-runner-<platform>:<hash of the platform and the Dockerfile>`, so an
//!   unchanged Dockerfile isn't built again. Building runs the Dockerfile's
//!   commands with the network: a runner never builds a Dockerfile it got
//!   from a repository (a repository's own image, when there is one, is named
//!   by digest and pulled, never built). Images that exist only on this
//!   machine are used as they are, never pulled.
//! - **A user of its own** (the owner's call, 2026-11-17, instead of the
//!   jailer for now: HV-128): a job that escaped its VM (a bug in the VM
//!   monitor or KVM) runs as the user who started hive-runner, with that
//!   user's files. So setup, and `serve` as a warning, says when this user
//!   also has a Hive device key or SSH keys (their existence only, never
//!   their contents) or is root, and how to make a user just for the runner.
//!
//! The checks see the machine through `Host` (`System` is the real one), so
//! the tests run them against made-up machines.

const std = @import("std");
const started = @import("helper").programs; // HV-173: programs started by absolute path
const builtin = @import("builtin");
const sandbox = @import("sandbox.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;

// ---- the machine, as the checks see it ---------------------------------------------------------

pub const Ran = struct { ok: bool, out: []const u8 = "", err: []const u8 = "" };

pub const Host = struct {
    os: std.Target.Os.Tag,
    arch: std.Target.Cpu.Arch,
    uid: u32,
    env: *const std.process.Environ.Map,
    ctx: *anyopaque,
    vt: *const VTable,

    pub const VTable = struct {
        /// A program's exit (0: ok) and output; not found or timed out: not ok.
        run: *const fn (ctx: *anyopaque, gpa: Allocator, argv: []const []const u8, timeout_s: u32) Ran,
        exists: *const fn (ctx: *anyopaque, path: []const u8) bool,
        /// Readable and writable by this user.
        usable: *const fn (ctx: *anyopaque, path: []const u8) bool,
        /// A folder's names, or none.
        list: *const fn (ctx: *anyopaque, gpa: Allocator, path: []const u8) []const []const u8,
        read: *const fn (ctx: *anyopaque, gpa: Allocator, path: []const u8) ?[]const u8,
        write: *const fn (ctx: *anyopaque, path: []const u8, data: []const u8) bool,
        rename: *const fn (ctx: *anyopaque, from: []const u8, to: []const u8) bool,
        remove: *const fn (ctx: *anyopaque, path: []const u8) void,
        mkdirs: *const fn (ctx: *anyopaque, path: []const u8) bool,
        size: *const fn (ctx: *anyopaque, path: []const u8) ?u64,
        sha256: *const fn (ctx: *anyopaque, gpa: Allocator, path: []const u8) ?[64]u8,
        /// A yes/no question to the person at the terminal (no terminal: no).
        ask: *const fn (ctx: *anyopaque, question: []const u8) bool,
    };

    fn run(h: Host, gpa: Allocator, argv: []const []const u8, timeout_s: u32) Ran {
        return h.vt.run(h.ctx, gpa, argv, timeout_s);
    }
    fn exists(h: Host, path: []const u8) bool {
        return h.vt.exists(h.ctx, path);
    }
};

// ---- Firecracker's guest kernel ----------------------------------------------------------------

/// The guest kernel a Linux runner downloads: Firecracker's own CI build
/// (ext4, virtio-blk, devtmpfs, the serial console built in), pinned by
/// SHA-256 (checked 2026-11-17).
pub const kernel = struct {
    pub const version = "6.1.155";
    pub const ci = "v1.15";
    pub const Arch = struct { dir: []const u8, sha256: []const u8, size: u64 };
    pub const x86_64: Arch = .{ .dir = "x86_64", .sha256 = "e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2", .size = 44279576 };
    pub const aarch64: Arch = .{ .dir = "aarch64", .sha256 = "e3544b10603acbf3db492cb52e000d22ba202cb4b63b9add027565683e11c591", .size = 17111552 };

    pub fn of(arch: std.Target.Cpu.Arch) ?Arch {
        return switch (arch) {
            .x86_64 => x86_64,
            .aarch64 => aarch64,
            else => null,
        };
    }

    pub fn url(gpa: Allocator, a: Arch) ![]const u8 {
        return std.fmt.allocPrint(gpa, "https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/{s}/{s}/vmlinux-{s}", .{ ci, a.dir, version });
    }

    pub fn file(gpa: Allocator, a: Arch) ![]const u8 {
        return std.fmt.allocPrint(gpa, "vmlinux-{s}-{s}", .{ version, a.dir });
    }
};

/// HV-189: Firecracker itself, when it isn't on PATH: a release from
/// github.com/firecracker-microvm/firecracker/releases, pinned by SHA-256 of
/// its archive (checked 2026-12-15 against the release's own .sha256.txt and
/// the downloaded archives), of which only the `firecracker` binary is kept,
/// as `<runner dir>/firecracker/bin/firecracker`. serve finds it there.
pub const firecracker_release = struct {
    pub const version = "v1.15.0";
    pub const Arch = struct { dir: []const u8, sha256: []const u8, size: u64 };
    pub const x86_64: Arch = .{ .dir = "x86_64", .sha256 = "00cadf7f21e709e939dc0c8d16e2d2ce7b975a62bec6c50f74b421cc8ab3cab4", .size = 7619992 };
    pub const aarch64: Arch = .{ .dir = "aarch64", .sha256 = "58325e6c3c539482a412ec0b60e6f539c3320adebcf8179c7629d06736aee0bd", .size = 7408942 };

    pub fn of(arch: std.Target.Cpu.Arch) ?Arch {
        return switch (arch) {
            .x86_64 => x86_64,
            .aarch64 => aarch64,
            else => null,
        };
    }

    pub fn url(gpa: Allocator, a: Arch) ![]const u8 {
        return std.fmt.allocPrint(gpa, "https://github.com/firecracker-microvm/firecracker/releases/download/{s}/firecracker-{s}-{s}.tgz", .{ version, version, a.dir });
    }

    /// The archive's one member kept: the binary.
    pub fn member(gpa: Allocator, a: Arch) ![]const u8 {
        return std.fmt.allocPrint(gpa, "release-{s}-{s}/firecracker-{s}-{s}", .{ version, a.dir, version, a.dir });
    }
};

/// HV-189: the package manager's install line for this Linux, from
/// /etc/os-release's ID and ID_LIKE (Debian and Ubuntu: apt; Fedora, RHEL and
/// the like: dnf; Arch: pacman), else null. Printed, never run: it needs root.
pub fn installLine(gpa: Allocator, os_release: ?[]const u8, packages: []const u8) !?[]const u8 {
    const text = os_release orelse return null;
    var ids: std.ArrayList(u8) = .empty;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \r\t");
        for ([_][]const u8{ "ID=", "ID_LIKE=" }) |k| if (std.mem.startsWith(u8, line, k)) {
            try ids.appendSlice(gpa, std.mem.trim(u8, line[k.len..], "\"' "));
            try ids.append(gpa, ' ');
        };
    }
    var words = std.mem.tokenizeScalar(u8, ids.items, ' ');
    while (words.next()) |w| {
        if (std.mem.eql(u8, w, "debian") or std.mem.eql(u8, w, "ubuntu")) return try std.fmt.allocPrint(gpa, "sudo apt install {s}", .{packages});
        if (std.mem.eql(u8, w, "fedora") or std.mem.eql(u8, w, "rhel") or std.mem.eql(u8, w, "centos")) return try std.fmt.allocPrint(gpa, "sudo dnf install {s}", .{packages});
        if (std.mem.eql(u8, w, "arch")) return try std.fmt.allocPrint(gpa, "sudo pacman -S {s}", .{packages});
    }
    return null;
}

/// The job file's platform a Linux machine's VMs run, and the OCI names.
pub fn linuxPlatform(arch: std.Target.Cpu.Arch) ?[]const u8 {
    return switch (arch) {
        .x86_64 => "linux-x86_64",
        .aarch64 => "linux-arm64",
        else => null,
    };
}

/// An image's architecture as `container` and OCI name it: amd64, arm64.
pub fn ociArch(platform: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, platform, "linux-x86_64")) return "amd64";
    if (std.mem.eql(u8, platform, "linux-arm64")) return "arm64";
    return null;
}

// ---- what setup and serve are asked to check ---------------------------------------------------

/// HV-189: `--build <platform>=<Dockerfile>`: an image built on this machine
/// from a Dockerfile the runner's owner names here. Never a repository's: a
/// build runs the Dockerfile's commands with the network.
pub const Build = struct { platform: []const u8, dockerfile: []const u8 };

/// The tag an image built from `dockerfile` (its bytes) for `platform` gets:
/// `hive-runner-<platform>:<12 hex>`, the start of SHA-256 over both, so the
/// same Dockerfile is the same tag (built once) and a changed one a new tag.
/// Files the Dockerfile copies from its folder aren't in the hash: after
/// changing only those, delete the image (`container image delete <tag>`) and
/// run setup again.
pub fn buildTag(gpa: Allocator, platform: []const u8, dockerfile: []const u8) ![]const u8 {
    var h = std.crypto.hash.sha2.Sha256.init(.{});
    h.update("hive-runner build v1\n");
    h.update(platform);
    h.update("\n");
    h.update(dockerfile);
    const hex = std.fmt.bytesToHex(h.finalResult(), .lower);
    return std.fmt.allocPrint(gpa, "hive-runner-{s}:{s}", .{ platform, hex[0..12] });
}

pub const Options = struct {
    kind: sandbox.Kind,
    images: []const sandbox.Image = &.{},
    /// HV-189: images to build here first (setup only); each becomes an image
    /// for its platform, as if named with --image.
    builds: []const Build = &.{},
    kernel: ?[]const u8 = null,
    rootfs: ?[]const u8 = null,
    /// `<runner dir>/firecracker`: the kernel and root file systems setup keeps.
    vm_dir: ?[]const u8 = null,
    /// setup: offers to do the steps it can (asking first); serve: false.
    act: bool = false,
    container_exe: []const u8 = "container",
};

pub const Status = enum { ok, fix, warn };

pub const Line = struct {
    status: Status,
    what: []const u8,
    /// The command or steps that fix it (fix, warn).
    fix: []const u8 = "",
};

pub const Report = struct {
    lines: []const Line,
    /// The images serve uses: those named, then those built (HV-189).
    images: []const sandbox.Image = &.{},
    /// Firecracker: the kernel and root file system serve uses.
    kernel: ?[]const u8 = null,
    rootfs: ?[]const u8 = null,
    /// Firecracker: the binary setup downloaded (HV-189), null for PATH's.
    firecracker: ?[]const u8 = null,

    /// serve would run: nothing to fix (warnings don't stop it).
    pub fn ready(r: Report) bool {
        for (r.lines) |l| if (l.status == .fix) return false;
        return true;
    }

    pub fn find(r: Report, status: Status, needle: []const u8) ?Line {
        for (r.lines) |l| if (l.status == status and (std.mem.indexOf(u8, l.what, needle) != null or std.mem.indexOf(u8, l.fix, needle) != null)) return l;
        return null;
    }
};

const Checker = struct {
    gpa: Allocator,
    host: Host,
    opts: Options,
    lines: std.ArrayList(Line) = .empty,
    kernel: ?[]const u8 = null,
    rootfs: ?[]const u8 = null,
    firecracker: ?[]const u8 = null,
    /// opts.images, then what --build made (HV-189).
    images: std.ArrayList(sandbox.Image) = .empty,
    /// The tags built here: they exist only on this machine, never pulled.
    built: std.ArrayList([]const u8) = .empty,

    fn add(c: *Checker, status: Status, comptime fmt: []const u8, args: anytype, fix: []const u8) !void {
        try c.lines.append(c.gpa, .{ .status = status, .what = try std.fmt.allocPrint(c.gpa, fmt, args), .fix = fix });
    }
    fn ok(c: *Checker, comptime fmt: []const u8, args: anytype) !void {
        try c.add(.ok, fmt, args, "");
    }
    fn bad(c: *Checker, comptime fmt: []const u8, args: anytype, fix: []const u8) !void {
        try c.add(.fix, fmt, args, fix);
    }
    fn print(c: *Checker, comptime fmt: []const u8, args: anytype) ![]const u8 {
        return std.fmt.allocPrint(c.gpa, fmt, args);
    }
};

/// Everything checked, in order. Fake sandboxes (tests) check only that
/// they're allowed.
pub fn check(gpa: Allocator, host: Host, opts: Options) !Report {
    var c: Checker = .{ .gpa = gpa, .host = host, .opts = opts };
    try c.images.appendSlice(gpa, opts.images);
    switch (opts.kind) {
        .container => {
            try containerChecks(&c);
            try ownUser(&c);
        },
        .firecracker => {
            try firecrackerChecks(&c);
            try ownUser(&c);
        },
        .fake => if (std.mem.eql(u8, host.env.get("HIVE_RUNNER_FAKE") orelse "", "1"))
            try c.ok("the fake sandbox (Hive's own tests: no isolation at all)", .{})
        else
            try c.bad("the fake sandbox runs jobs on this machine without any isolation", .{}, "it's for Hive's own tests (HIVE_RUNNER_FAKE=1): use --sandbox container (macOS) or firecracker (Linux)"),
    }
    return .{ .lines = c.lines.items, .kernel = c.kernel, .rootfs = c.rootfs, .firecracker = c.firecracker, .images = c.images.items };
}

// ---- macOS: Apple's container ------------------------------------------------------------------

/// The major version in `sw_vers -productVersion`'s "26.1" or "27.0.1".
pub fn macosMajor(text: []const u8) ?u32 {
    const t = std.mem.trim(u8, text, " \r\n");
    const end = std.mem.indexOfScalar(u8, t, '.') orelse t.len;
    return std.fmt.parseInt(u32, t[0..end], 10) catch null;
}

/// Whether `container image inspect`'s JSON has a variant for `arch`.
pub fn hasVariant(gpa: Allocator, json: []const u8, arch: []const u8) bool {
    return variantFor(gpa, json, arch) == .yes;
}

/// `container image inspect`'s JSON for `arch`: a variant for it (yes),
/// variants but none for it (no), or no variants listed at all (unknown: an
/// image built on this machine may list none; it's there, so it's used).
pub fn variantFor(gpa: Allocator, json: []const u8, arch: []const u8) enum { yes, no, unknown } {
    const v = std.json.parseFromSliceLeaky(std.json.Value, gpa, json, .{}) catch return .unknown;
    if (v != .array or v.array.items.len == 0) return .unknown;
    const first = v.array.items[0];
    if (first != .object) return .unknown;
    const variants = first.object.get("variants") orelse return .unknown;
    if (variants != .array or variants.array.items.len == 0) return .unknown;
    return if (hasArch(variants.array.items, arch)) .yes else .no;
}

fn hasArch(items: []const std.json.Value, arch: []const u8) bool {
    for (items) |item| {
        if (item != .object) continue;
        const p = item.object.get("platform") orelse continue;
        if (p != .object) continue;
        const a = p.object.get("architecture") orelse continue;
        const o = p.object.get("os") orelse continue;
        if (a == .string and o == .string and std.mem.eql(u8, a.string, arch) and std.mem.eql(u8, o.string, "linux")) return true;
    }
    return false;
}

/// The last non-empty line of a program's complaint.
fn lastLine(text: []const u8) []const u8 {
    var it = std.mem.splitBackwardsScalar(u8, std.mem.trim(u8, text, " \r\n"), '\n');
    while (it.next()) |l| {
        const t = std.mem.trim(u8, l, " \r");
        if (t.len > 0) return t;
    }
    return "";
}

fn containerChecks(c: *Checker) !void {
    const h = c.host;
    const exe = c.opts.container_exe;
    if (h.os != .macos) return c.bad("Apple's container runs on macOS only", .{}, "on Linux use --sandbox firecracker");
    if (h.arch != .aarch64) return c.bad("this Mac has an Intel processor: Apple's container needs Apple silicon", .{}, "an Intel Mac can't be a runner: run one on a Mac with Apple silicon or on Linux (Firecracker)");
    try c.ok("a Mac with Apple silicon", .{});

    const sw = h.run(c.gpa, &.{ "sw_vers", "-productVersion" }, 20);
    const ver = std.mem.trim(u8, sw.out, " \r\n");
    const major = if (sw.ok) macosMajor(ver) else null;
    if (major == null or major.? < 26) return c.bad("macOS {s}: Apple's container needs macOS 26 or later", .{if (ver.len > 0) ver else "(unknown)"}, "System Settings → General → Software Update");
    try c.ok("macOS {s}", .{ver});

    const v = h.run(c.gpa, &.{ exe, "--version" }, 20);
    if (!v.ok) return c.bad("Apple's container isn't installed (or isn't on PATH)", .{}, "install it with the signed installer from https://github.com/apple/container/releases (container-<version>-installer-signed.pkg)");
    const vt = std.mem.trim(u8, v.out, " \r\n");
    try c.ok("{s}", .{vt[0 .. std.mem.indexOf(u8, vt, " (") orelse vt.len]});

    var running = h.run(c.gpa, &.{ exe, "system", "status" }, 20).ok;
    // HV-189: setup starts it, asking first (its default kernel comes with it if there's none)
    if (!running and c.opts.act and h.vt.ask(h.ctx, "Start Apple's container service now (container system start; it installs its default Linux kernel if there's none)?")) {
        const r = h.run(c.gpa, &.{ exe, "system", "start", "--enable-kernel-install" }, 900);
        if (!r.ok) return c.bad("starting Apple's container service failed: {s}", .{lastLine(if (r.err.len > 0) r.err else r.out)}, "container system start (answer yes to install the default kernel)");
        running = h.run(c.gpa, &.{ exe, "system", "status" }, 20).ok;
    }
    if (!running) return c.bad("Apple's container service isn't running", .{}, "container system start (answer yes to install the default kernel)");
    try c.ok("its service is running", .{});

    const home = h.env.get("HOME") orelse "";
    const kernel_path = try c.print("{s}/Library/Application Support/com.apple.container/kernels/default.kernel-arm64", .{home});
    var have_kernel = home.len > 0 and h.exists(kernel_path);
    if (!have_kernel and home.len > 0 and c.opts.act and h.vt.ask(h.ctx, "Install Apple's container's recommended Linux kernel now (container system kernel set --recommended)?")) {
        const r = h.run(c.gpa, &.{ exe, "system", "kernel", "set", "--recommended" }, 900);
        if (!r.ok) return c.bad("installing the kernel failed: {s}", .{lastLine(if (r.err.len > 0) r.err else r.out)}, "container system kernel set --recommended");
        have_kernel = h.exists(kernel_path);
    }
    if (!have_kernel) return c.bad("Apple's container has no Linux kernel installed", .{}, "container system kernel set --recommended");
    try c.ok("its Linux kernel is installed", .{});

    for (c.opts.builds) |b| try containerBuild(c, exe, b);

    if (c.images.items.len == 0) return c.bad("no image named for the jobs' platforms", .{}, "--image linux-arm64=docker.io/library/debian:stable (an OCI image with what your jobs need); add --image linux-x86_64=<image> for x86-64 jobs (they run under Rosetta)");
    for (c.images.items) |im| {
        const arch = ociArch(im.platform) orelse {
            try c.bad("{s}: a Mac runs linux-arm64 and linux-x86_64 jobs only", .{im.platform}, "drop that --image");
            continue;
        };
        const pull = try c.print("container image pull --platform linux/{s} {s}", .{ arch, im.image });
        var pulled = pulledFor(c, exe, im.image, arch);
        if (!pulled and c.opts.act and h.vt.ask(h.ctx, try c.print("Pull {s} for linux/{s} now (that platform only)?", .{ im.image, arch }))) {
            const r = h.run(c.gpa, &.{ exe, "image", "pull", "--progress", "none", "--platform", try c.print("linux/{s}", .{arch}), im.image }, 3600);
            if (!r.ok) {
                try c.bad("{s}: pulling {s} failed: {s}", .{ im.platform, im.image, lastLine(r.err) }, pull);
                continue;
            }
            pulled = pulledFor(c, exe, im.image, arch);
        }
        if (!pulled) {
            try c.bad("{s}: {s} isn't pulled for linux/{s}", .{ im.platform, im.image, arch }, pull);
            continue;
        }
        try c.ok("{s}: {s} is pulled", .{ im.platform, im.image });
        // a real VM with no network: settles the flag, the kernel and (x86-64) Rosetta
        const t = h.run(c.gpa, &.{ exe, "run", "--rm", "--progress", "none", "--network", "none", "--arch", arch, im.image, "true" }, 180);
        if (!t.ok) {
            const fix = if (std.mem.eql(u8, arch, "amd64")) "x86-64 images run under Rosetta: softwareupdate --install-rosetta --agree-to-license; `container system logs` says more" else "`container system logs` says more";
            try c.bad("{s}: a VM with no network didn't start: {s}", .{ im.platform, lastLine(t.err) }, fix);
            continue;
        }
        try c.ok("{s}: a VM with no network starts", .{im.platform});
    }
}

/// The image is on this machine for `arch`: pulled for it, or there with no
/// variants listed (built here, or a local tag: used as is, never pulled).
fn pulledFor(c: *Checker, exe: []const u8, image: []const u8, arch: []const u8) bool {
    const r = c.host.run(c.gpa, &.{ exe, "image", "inspect", image }, 30);
    if (!r.ok) return false;
    for (c.built.items) |t| if (std.mem.eql(u8, t, image)) return true;
    return variantFor(c.gpa, r.out, arch) != .no;
}

/// HV-189: reads the owner's Dockerfile, its tag, and whether it's built.
fn buildPlan(c: *Checker, b: Build) !?struct { tag: []const u8, dir: []const u8 } {
    const text = c.host.vt.read(c.host.ctx, c.gpa, b.dockerfile) orelse {
        try c.bad("{s}: can't read the Dockerfile {s}", .{ b.platform, b.dockerfile }, "--build <platform>=<path of a Dockerfile on this machine> (at most 64 KiB)");
        return null;
    };
    return .{ .tag = try buildTag(c.gpa, b.platform, text), .dir = std.fs.path.dirname(b.dockerfile) orelse "." };
}

/// Builds `b` with Apple's container unless its tag is already here; then
/// it's one of the images checked and served.
fn containerBuild(c: *Checker, exe: []const u8, b: Build) !void {
    const h = c.host;
    const arch = ociArch(b.platform) orelse return c.bad("{s}: a Mac runs linux-arm64 and linux-x86_64 jobs only", .{b.platform}, "drop that --build");
    const plan = (try buildPlan(c, b)) orelse return;
    if (h.run(c.gpa, &.{ exe, "image", "inspect", plan.tag }, 30).ok) {
        try c.ok("{s}: {s} is built from {s}", .{ b.platform, plan.tag, b.dockerfile });
    } else {
        const by_hand = try c.print("container build --arch {s} --file {s} --tag {s} {s}", .{ arch, b.dockerfile, plan.tag, plan.dir });
        if (!c.opts.act or !h.vt.ask(h.ctx, try c.print("Build {s} for linux/{s} from {s}? Its commands run with the network, as any image build's.", .{ plan.tag, arch, b.dockerfile })))
            return c.bad("{s}: {s} isn't built from {s}", .{ b.platform, plan.tag, b.dockerfile }, try c.print("hive-runner setup --yes --build {s}={s}, or: {s}", .{ b.platform, b.dockerfile, by_hand }));
        const r = h.run(c.gpa, &.{ exe, "build", "--arch", arch, "--file", b.dockerfile, "--tag", plan.tag, "--progress", "plain", plan.dir }, 3600);
        if (!r.ok) return c.bad("{s}: building {s} from {s} failed: {s}", .{ b.platform, plan.tag, b.dockerfile, lastLine(if (r.err.len > 0) r.err else r.out) }, try c.print("fix the Dockerfile and run setup again; to see the whole build: {s}", .{by_hand}));
        try c.ok("{s}: built {s} from {s}", .{ b.platform, plan.tag, b.dockerfile });
    }
    try c.images.append(c.gpa, .{ .platform = b.platform, .image = plan.tag });
    try c.built.append(c.gpa, plan.tag);
}

// ---- Linux: Firecracker ------------------------------------------------------------------------

/// "mke2fs 1.47.2 (1-Jan-2025)" → 1.47.2.
pub fn e2fsVersion(text: []const u8) ?std.SemanticVersion {
    const at = std.mem.indexOf(u8, text, "mke2fs ") orelse return null;
    const rest = text[at + "mke2fs ".len ..];
    const end = std.mem.indexOfAny(u8, rest, " \r\n") orelse rest.len;
    // 1.47 (no patch level) reads as 1.47.0
    var parts = std.mem.splitScalar(u8, rest[0..end], '.');
    var n: [3]usize = .{ 0, 0, 0 };
    for (&n, 0..) |*x, i| {
        const part = parts.next() orelse if (i == 2) break else return null;
        x.* = std.fmt.parseInt(usize, part, 10) catch return null;
    }
    return .{ .major = n[0], .minor = n[1], .patch = n[2] };
}

/// mkfs.ext4 -d <tar> came with e2fsprogs 1.47.1.
pub fn readsTar(v: std.SemanticVersion) bool {
    return v.order(.{ .major = 1, .minor = 47, .patch = 1 }) != .lt;
}

/// What `rootfs-<platform>.image` says it was built from: the image's name and id.
pub const Built = struct { image: []const u8, id: []const u8 };

pub fn parseBuilt(text: []const u8) ?Built {
    var it = std.mem.splitScalar(u8, text, '\n');
    const image = std.mem.trim(u8, it.next() orelse return null, " \r");
    const id = std.mem.trim(u8, it.next() orelse return null, " \r");
    if (image.len == 0 or id.len == 0) return null;
    return .{ .image = image, .id = id };
}

/// Run as root in the image, once, with no network: adds hive-init and the
/// `job` user (uid 1000) the guest runs jobs as, and checks `su` is there.
pub fn prepareScript(gpa: Allocator) ![]const u8 {
    return std.fmt.allocPrint(gpa,
        \\set -e
        \\command -v su >/dev/null 2>&1 || {{ echo "hive-runner: the image has no su (it runs the job as the user job): use an image with it, or install it in yours (util-linux, shadow or busybox)" >&2; exit 3; }}
        \\cat > /sbin/hive-init <<'HIVE_INIT_END'
        \\{s}HIVE_INIT_END
        \\chmod 755 /sbin/hive-init
        \\grep -q '^job:' /etc/passwd || echo 'job:x:1000:1000:hive-runner job:/tmp:/bin/sh' >> /etc/passwd
        \\grep -q '^job:' /etc/group || echo 'job:x:1000:' >> /etc/group
        \\[ ! -f /etc/shadow ] || grep -q '^job:' /etc/shadow || echo 'job:!:19000::::::' >> /etc/shadow
        \\mkdir -p /job /proc /sys /dev /tmp
        \\
    , .{sandbox.guest_init});
}

/// The root file system's size: the image's files and room to spare (the
/// root is read-only; jobs write in /job and /tmp).
pub fn rootfsMiB(tar_bytes: u64) u64 {
    return tar_bytes / (1 << 20) * 5 / 4 + 256;
}

fn firecrackerChecks(c: *Checker) !void {
    const h = c.host;
    const gpa = c.gpa;
    if (h.os != .linux) return c.bad("Firecracker runs on Linux only (with KVM)", .{}, "on a Mac with Apple silicon use --sandbox container");
    const platform = linuxPlatform(h.arch) orelse return c.bad("Firecracker runs on x86-64 and ARM64 only, not {t}", .{h.arch}, "run the runner on an x86-64 or ARM64 Linux machine");
    const karch = kernel.of(h.arch).?;
    try c.ok("Linux on {s}", .{karch.dir});

    // KVM
    if (!h.exists("/dev/kvm")) {
        try c.bad("/dev/kvm isn't there: KVM is off", .{}, "turn on virtualization in the firmware (Intel VT-x or AMD-V) and load KVM (modprobe kvm_intel or kvm_amd); a cloud VM needs nested virtualization or a bare-metal instance");
    } else if (!h.vt.usable(h.ctx, "/dev/kvm")) {
        try c.bad("/dev/kvm is there but this user can't use it", .{}, "sudo usermod -aG kvm $USER, then log in again");
    } else try c.ok("KVM (/dev/kvm)", .{});

    const vm_dir = c.opts.vm_dir;
    const os_release = h.vt.read(h.ctx, gpa, "/etc/os-release");
    try firecrackerBinary(c, vm_dir);

    const mk = h.run(gpa, &.{ "mkfs.ext4", "-V" }, 20);
    const e2fs = if (mk.ok) e2fsVersion(if (mk.err.len > 0) mk.err else mk.out) else null;
    if (!mk.ok) {
        try c.bad("mkfs.ext4 isn't installed (it makes each job's disk)", .{}, (try installLine(gpa, os_release, "e2fsprogs")) orelse "install e2fsprogs (sudo apt install e2fsprogs, sudo dnf install e2fsprogs)");
    } else try c.ok("mkfs.ext4 (e2fsprogs {s})", .{if (e2fs) |v| try c.print("{f}", .{v}) else "?"});

    // the guest kernel
    if (c.opts.kernel) |k| {
        if (h.exists(k)) {
            try c.ok("the guest kernel {s} (--kernel)", .{k});
            c.kernel = k;
        } else try c.bad("the kernel {s} (--kernel) isn't there", .{k}, "give the path of an uncompressed Linux kernel for Firecracker, or leave --kernel out and run hive-runner setup to download Firecracker's");
    } else if (vm_dir) |dir| {
        const path = try std.fs.path.join(gpa, &.{ dir, try kernel.file(gpa, karch) });
        const url = try kernel.url(gpa, karch);
        var have = h.exists(path) and sameSum(h.vt.sha256(h.ctx, gpa, path), karch.sha256);
        if (!have and c.opts.act and h.vt.ask(h.ctx, try c.print("Download Firecracker's guest kernel {s} for {s} ({d} MB, from Firecracker's CI artifacts, checked by SHA-256) to {s}?", .{ kernel.version, karch.dir, karch.size / 1_000_000, path }))) {
            have = try download(c, url, path, karch.sha256);
        }
        if (have) {
            try c.ok("the guest kernel {s} ({s})", .{ kernel.version, path });
            c.kernel = path;
        } else try c.bad("Firecracker's guest kernel isn't downloaded", .{}, if (c.opts.act)
            try c.print("hive-runner setup --yes downloads it; or download {s} to {s} yourself (SHA-256 {s})", .{ url, path, karch.sha256 })
        else
            "hive-runner setup downloads it (it asks first)");
    } else try c.bad("no folder for the runner's files", .{}, "give --dir <folder>");

    // the root file system for this platform
    if (c.opts.rootfs) |r| {
        if (h.exists(r)) {
            try c.ok("the root file system {s} (--rootfs)", .{r});
            c.rootfs = r;
        } else try c.bad("the root file system {s} (--rootfs) isn't there", .{r}, "give an ext4 file with /sbin/hive-init (hive-runner guest-init prints it), or leave --rootfs out and let hive-runner setup build one from a container image");
        return;
    }
    const dir = vm_dir orelse return;
    const out = try std.fs.path.join(gpa, &.{ dir, try c.print("rootfs-{s}.ext4", .{platform}) });
    const rec_path = try std.fs.path.join(gpa, &.{ dir, try c.print("rootfs-{s}.image", .{platform}) });
    const built: ?Built = if (h.vt.read(h.ctx, gpa, rec_path)) |t| parseBuilt(t) else null;
    for (c.opts.builds) |b| try linuxBuild(c, platform, b);
    const image: ?[]const u8 = for (c.images.items) |im| {
        if (std.mem.eql(u8, im.platform, platform)) break im.image;
    } else null;
    const have_built = built != null and h.exists(out);
    const build_hint = try c.print("hive-runner setup --image {s}=<image> builds it from a container image (say docker.io/library/debian:stable, or one with your jobs' tools)", .{platform});

    if (!c.opts.act or image == null) {
        // serve, or setup with no image named: what's built is what's used
        if (have_built and (image == null or std.mem.eql(u8, built.?.image, image.?))) {
            try c.ok("the root file system for {s}, built from {s}", .{ platform, built.?.image });
            c.rootfs = out;
        } else if (have_built) {
            try c.bad("the root file system for {s} was built from {s}, not {s}", .{ platform, built.?.image, image.? }, try c.print("hive-runner setup --image {s}={s} builds it", .{ platform, image.? }));
        } else try c.bad("no root file system for {s} yet", .{platform}, build_hint);
        return;
    }

    // setup with an image: build it, or rebuild it when the image changed
    const img = image.?;
    const arch = ociArch(platform).?;
    const tool: []const u8 = imageTool(c) orelse
        return c.bad("neither Podman nor Docker is installed: setup uses one to turn {s} into the root file system", .{img}, try podmanFix(c));
    if (e2fs == null or !readsTar(e2fs.?)) return c.bad("mkfs.ext4 {s} can't build a file system from an image's files (that needs e2fsprogs 1.47.1 or later, with libarchive)", .{if (e2fs) |v| try c.print("{f}", .{v}) else "(unknown version)"}, "a newer e2fsprogs (Debian 13, Ubuntu 25.04 and Fedora 41 have one), or build the root file system yourself and give --rootfs");

    var id = imageId(c, tool, img);
    if (id == null and h.vt.ask(h.ctx, try c.print("Pull {s} for linux/{s} with {s}?", .{ img, arch, tool }))) {
        const r = h.run(gpa, &.{ tool, "pull", "--platform", try c.print("linux/{s}", .{arch}), img }, 3600);
        if (!r.ok) return c.bad("pulling {s} failed: {s}", .{ img, lastLine(r.err) }, try c.print("{s} pull --platform linux/{s} {s}", .{ tool, arch, img }));
        id = imageId(c, tool, img);
    }
    const new_id = id orelse return c.bad("{s} isn't pulled", .{img}, try c.print("{s} pull --platform linux/{s} {s}", .{ tool, arch, img }));
    if (have_built and std.mem.eql(u8, built.?.image, img) and std.mem.eql(u8, built.?.id, new_id)) {
        try c.ok("the root file system for {s}, built from {s} (up to date)", .{ platform, img });
        c.rootfs = out;
        return;
    }
    const why: []const u8 = if (have_built and std.mem.eql(u8, built.?.image, img)) " (the image changed since it was built)" else "";
    if (!h.vt.ask(h.ctx, try c.print("Build the root file system for {s} from {s}{s}? It goes to {s}.", .{ platform, img, why, out }))) {
        return c.bad("the root file system for {s} isn't built from {s}{s}", .{ platform, img, why }, try c.print("hive-runner setup --yes --image {s}={s}", .{ platform, img }));
    }
    if (try buildRootfs(c, tool, img, arch, out)) |problem| return c.bad("building the root file system from {s} failed: {s}", .{ img, problem }, "fix the above and run hive-runner setup again");
    if (!h.vt.write(h.ctx, rec_path, try c.print("{s}\n{s}\n", .{ img, new_id }))) return c.bad("couldn't write {s}", .{rec_path}, "check the folder's permissions");
    try c.ok("the root file system for {s}, built from {s} ({s})", .{ platform, img, out });
    c.rootfs = out;
}

fn podmanFix(c: *Checker) ![]const u8 {
    const line = (try installLine(c.gpa, c.host.vt.read(c.host.ctx, c.gpa, "/etc/os-release"), "podman")) orelse "sudo apt install podman, or sudo dnf install podman";
    return c.print("install Podman (rootless): {s}. Docker works too, but its group is root on this machine, which a runner's own user shouldn't have", .{line});
}

/// HV-189: Firecracker on PATH, else the one setup keeps in the runner's
/// folder; setup offers to download it there (asking first). Never with sudo.
fn firecrackerBinary(c: *Checker, vm_dir: ?[]const u8) !void {
    const h = c.host;
    const gpa = c.gpa;
    const fc = h.run(gpa, &.{ "firecracker", "--version" }, 20);
    if (fc.ok) return c.ok("{s}", .{firstLine(fc.out)});
    const rel = firecracker_release.of(h.arch) orelse return; // the arch line already said so
    const dir = vm_dir orelse return c.bad("Firecracker isn't installed (or isn't on PATH)", .{}, "give --dir <folder> and run hive-runner setup to download it");
    const local = try std.fs.path.join(gpa, &.{ dir, "bin", "firecracker" });
    if (h.exists(local)) {
        const l = h.run(gpa, &.{ local, "--version" }, 20);
        if (l.ok) {
            c.firecracker = local;
            return c.ok("{s} ({s})", .{ firstLine(l.out), local });
        }
    }
    const url = try firecracker_release.url(gpa, rel);
    if (c.opts.act and h.vt.ask(h.ctx, try c.print("Download Firecracker {s} for {s} ({d} MB, from its GitHub release, checked by SHA-256) to {s}?", .{ firecracker_release.version, rel.dir, rel.size / 1_000_000, local }))) {
        if (try fetchFirecracker(c, rel, url, dir, local)) {
            const l = h.run(gpa, &.{ local, "--version" }, 20);
            if (l.ok) {
                c.firecracker = local;
                return c.ok("{s} ({s})", .{ firstLine(l.out), local });
            }
            return c.bad("the downloaded Firecracker at {s} doesn't run: {s}", .{ local, lastLine(if (l.err.len > 0) l.err else l.out) }, "remove it and run hive-runner setup again");
        }
        return; // fetchFirecracker said why
    }
    return c.bad("Firecracker isn't installed (or isn't on PATH)", .{}, if (c.opts.act)
        try c.print("hive-runner setup --yes downloads it to {s}; or put the release's firecracker-{s}-{s} ({s}) on PATH as firecracker", .{ local, firecracker_release.version, rel.dir, url })
    else
        "hive-runner setup downloads it (it asks first)");
}

/// The archive downloaded and checked, its binary alone unpacked to `local`.
fn fetchFirecracker(c: *Checker, rel: firecracker_release.Arch, url: []const u8, dir: []const u8, local: []const u8) !bool {
    const h = c.host;
    const gpa = c.gpa;
    const archive = try std.fs.path.join(gpa, &.{ dir, try c.print("firecracker-{s}-{s}.tgz", .{ firecracker_release.version, rel.dir }) });
    defer h.vt.remove(h.ctx, archive);
    if (!try download(c, url, archive, rel.sha256)) return false;
    const bin = std.fs.path.dirname(local).?;
    if (!h.vt.mkdirs(h.ctx, bin)) {
        try c.bad("couldn't make {s}", .{bin}, "check the folder's permissions");
        return false;
    }
    // only the one member, its folder dropped: nothing else of the archive lands
    const member = try firecracker_release.member(gpa, rel);
    const r = h.run(gpa, &.{ "tar", "-xzf", archive, "-C", bin, "--strip-components=1", member }, 120);
    const unpacked = try std.fs.path.join(gpa, &.{ bin, std.fs.path.basename(member) });
    if (!r.ok or !h.exists(unpacked)) {
        h.vt.remove(h.ctx, unpacked);
        try c.bad("unpacking Firecracker failed: {s}", .{lastLine(r.err)}, "check that tar is installed, then run hive-runner setup again");
        return false;
    }
    if (!h.vt.rename(h.ctx, unpacked, local)) {
        h.vt.remove(h.ctx, unpacked);
        try c.bad("couldn't put Firecracker at {s}", .{local}, "check the folder's permissions");
        return false;
    }
    return true;
}

/// Podman, else Docker: what turns an image into the root file system.
fn imageTool(c: *Checker) ?[]const u8 {
    if (c.host.run(c.gpa, &.{ "podman", "--version" }, 20).ok) return "podman";
    if (c.host.run(c.gpa, &.{ "docker", "--version" }, 20).ok) return "docker";
    return null;
}

/// HV-189: builds `b` with Podman or Docker unless its tag is already here;
/// then it's the image the root file system is built from.
fn linuxBuild(c: *Checker, platform: []const u8, b: Build) !void {
    const h = c.host;
    if (!std.mem.eql(u8, b.platform, platform)) return c.bad("{s}: a Linux runner runs its own platform only ({s})", .{ b.platform, platform }, try c.print("--build {s}=<Dockerfile>", .{platform}));
    const tool = imageTool(c) orelse return c.bad("neither Podman nor Docker is installed: setup builds {s} with one", .{b.dockerfile}, try podmanFix(c));
    const plan = (try buildPlan(c, b)) orelse return;
    const arch = ociArch(platform).?;
    if (imageId(c, tool, plan.tag) != null) {
        try c.ok("{s}: {s} is built from {s}", .{ platform, plan.tag, b.dockerfile });
    } else {
        const by_hand = try c.print("{s} build --platform linux/{s} --file {s} --tag {s} {s}", .{ tool, arch, b.dockerfile, plan.tag, plan.dir });
        if (!c.opts.act or !h.vt.ask(h.ctx, try c.print("Build {s} for linux/{s} from {s} with {s}? Its commands run with the network, as any image build's.", .{ plan.tag, arch, b.dockerfile, tool })))
            return c.bad("{s}: {s} isn't built from {s}", .{ platform, plan.tag, b.dockerfile }, try c.print("hive-runner setup --yes --build {s}={s}, or: {s}", .{ platform, b.dockerfile, by_hand }));
        const r = h.run(c.gpa, &.{ tool, "build", "--platform", try c.print("linux/{s}", .{arch}), "--file", b.dockerfile, "--tag", plan.tag, plan.dir }, 3600);
        if (!r.ok) return c.bad("{s}: building {s} from {s} failed: {s}", .{ platform, plan.tag, b.dockerfile, lastLine(if (r.err.len > 0) r.err else r.out) }, try c.print("fix the Dockerfile and run setup again; to see the whole build: {s}", .{by_hand}));
        try c.ok("{s}: built {s} from {s}", .{ platform, plan.tag, b.dockerfile });
    }
    try c.images.append(c.gpa, .{ .platform = platform, .image = plan.tag });
    try c.built.append(c.gpa, plan.tag);
}

fn firstLine(text: []const u8) []const u8 {
    const t = std.mem.trim(u8, text, " \r\n");
    return t[0 .. std.mem.indexOfScalar(u8, t, '\n') orelse t.len];
}

fn sameSum(got: ?[64]u8, want: []const u8) bool {
    const g = got orelse return false;
    return std.mem.eql(u8, &g, want);
}

fn imageId(c: *Checker, tool: []const u8, image: []const u8) ?[]const u8 {
    const r = c.host.run(c.gpa, &.{ tool, "image", "inspect", "--format", "{{.Id}}", image }, 30);
    if (!r.ok) return null;
    const id = std.mem.trim(u8, r.out, " \r\n");
    return if (id.len == 0) null else id;
}

/// Downloads `url` to `path`, keeping it only when its SHA-256 is `sum`.
fn download(c: *Checker, url: []const u8, path: []const u8, sum: []const u8) !bool {
    const h = c.host;
    const part = try c.print("{s}.part", .{path});
    if (!h.vt.mkdirs(h.ctx, std.fs.path.dirname(path) orelse ".")) {
        try c.bad("couldn't make {s}", .{std.fs.path.dirname(path) orelse "."}, "check the folder's permissions");
        return false;
    }
    // a stalled transfer (under 10 kB/s for a minute) is given up and tried again
    const r = h.run(c.gpa, &.{ "curl", "-fsSL", "--retry", "3", "--connect-timeout", "30", "--speed-limit", "10000", "--speed-time", "60", "-o", part, url }, 1800);
    if (!r.ok) {
        h.vt.remove(h.ctx, part);
        try c.bad("the download of {s} failed: {s}", .{ url, if (r.err.len > 0) lastLine(r.err) else "is curl installed?" }, "check the connection (and that curl is installed), then run hive-runner setup again");
        return false;
    }
    if (!sameSum(h.vt.sha256(h.ctx, c.gpa, part), sum)) {
        h.vt.remove(h.ctx, part);
        try c.bad("the download of {s} doesn't match its SHA-256: not kept", .{url}, "run hive-runner setup again; if it keeps failing, the file changed: tell Hive's maintainers");
        return false;
    }
    if (!h.vt.rename(h.ctx, part, path)) {
        h.vt.remove(h.ctx, part);
        try c.bad("couldn't put the download at {s}", .{path}, "check the folder's permissions");
        return false;
    }
    return true;
}

/// The image, prepared in a container with no network, exported as a tar,
/// written as ext4. Null when it worked, else why not.
fn buildRootfs(c: *Checker, tool: []const u8, image: []const u8, arch: []const u8, out: []const u8) !?[]const u8 {
    const h = c.host;
    const gpa = c.gpa;
    const dir = std.fs.path.dirname(out) orelse ".";
    if (!h.vt.mkdirs(h.ctx, dir)) return try c.print("couldn't make {s}", .{dir});
    const name = try c.print("hive-runner-rootfs-{d}", .{std.hash.Wyhash.hash(0, out) % 1_000_000});
    const tar = try c.print("{s}.tar", .{out});
    const part = try c.print("{s}.part", .{out});
    defer {
        _ = h.run(gpa, &.{ tool, "rm", "-f", name }, 60);
        h.vt.remove(h.ctx, tar);
        h.vt.remove(h.ctx, part);
    }
    _ = h.run(gpa, &.{ tool, "rm", "-f", name }, 60); // one a stopped build left
    const prep = h.run(gpa, &.{ tool, "run", "--name", name, "--platform", try c.print("linux/{s}", .{arch}), "--network", "none", "--user", "0", "--entrypoint", "/bin/sh", image, "-c", try prepareScript(gpa) }, 600);
    if (!prep.ok) return try c.print("preparing it: {s}", .{lastLine(if (prep.err.len > 0) prep.err else prep.out)});
    const exp = h.run(gpa, &.{ tool, "export", "-o", tar, name }, 1800);
    if (!exp.ok) return try c.print("exporting its files: {s}", .{lastLine(exp.err)});
    const bytes = h.vt.size(h.ctx, tar) orelse return "the export wrote nothing";
    const mk = h.run(gpa, &.{ "mkfs.ext4", "-q", "-F", "-L", "hive-root", "-d", tar, part, try c.print("{d}M", .{rootfsMiB(bytes)}) }, 1800);
    if (!mk.ok) return try c.print("mkfs.ext4: {s}", .{lastLine(mk.err)});
    if (!h.vt.rename(h.ctx, part, out)) return try c.print("couldn't put it at {s}", .{out});
    return null;
}

// ---- a user of its own -------------------------------------------------------------------------

/// The Hive device key's path, as the git helper finds it (remote.zig keyPathFor).
fn deviceKeyPath(gpa: Allocator, env: *const std.process.Environ.Map) !?[]const u8 {
    if (env.get("HIVE_DEVICE_KEY")) |p| if (p.len > 0) return p;
    if (env.get("XDG_CONFIG_HOME")) |x| if (x.len > 0) return try std.fmt.allocPrint(gpa, "{s}/hive/device.key", .{x});
    const home = env.get("HOME") orelse return null;
    if (home.len == 0) return null;
    return try std.fmt.allocPrint(gpa, "{s}/.config/hive/device.key", .{home});
}

pub const own_user_macos =
    \\make a standard user just for the runner (System Settings → Users & Groups, or
    \\sudo sysadminctl -addUser hiverunner -fullName "Hive runner" -password -), log in as it once
    \\(Apple's container runs per user), and there: container system start, the install script
    \\with --runner, hive-runner init, hive-runner setup. Keep your Hive key and SSH keys out of it.
;

pub const own_user_linux =
    \\make a user just for the runner: sudo useradd --create-home --shell /bin/sh hive-runner &&
    \\sudo usermod -aG kvm hive-runner; then as it (sudo -iu hive-runner): the install script with
    \\--runner, hive-runner init, hive-runner setup. Keep your Hive key and SSH keys out of it
    \\(and it out of the docker group, which is root on this machine: Podman builds images rootless).
;

/// A warning, never a stop: what a job that escaped its VM would reach.
fn ownUser(c: *Checker) !void {
    const h = c.host;
    const how = if (h.os == .macos) own_user_macos else own_user_linux;
    if (h.uid == 0) return c.add(.warn, "hive-runner runs as root: a job that escaped its VM would own this machine", .{}, how);
    var found: std.ArrayList([]const u8) = .empty;
    if (try deviceKeyPath(c.gpa, h.env)) |p| if (h.exists(p)) try found.append(c.gpa, try c.print("a Hive device key ({s})", .{p}));
    if (h.env.get("HOME")) |home| if (home.len > 0) {
        const ssh = try std.fs.path.join(c.gpa, &.{ home, ".ssh" });
        var keys: std.ArrayList([]const u8) = .empty;
        for (h.vt.list(h.ctx, c.gpa, ssh)) |n| if (std.mem.startsWith(u8, n, "id_") and !std.mem.endsWith(u8, n, ".pub")) try keys.append(c.gpa, n);
        if (keys.items.len > 0) try found.append(c.gpa, try c.print("SSH keys (~/.ssh/{s})", .{try std.mem.join(c.gpa, ", ", keys.items)}));
    };
    if (found.items.len == 0) return c.ok("a user of its own: no Hive device key or SSH keys here", .{});
    try c.add(.warn, "this user also has {s}: a job that escaped its VM could use them", .{try std.mem.join(c.gpa, " and ", found.items)}, how);
}

// ---- printing ----------------------------------------------------------------------------------

/// setup: every line. serve (`quiet`): only what to fix or heed.
pub fn format(gpa: Allocator, r: Report, quiet: bool) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (r.lines) |l| {
        if (quiet and l.status == .ok) continue;
        const tag = switch (l.status) {
            .ok => "ok  ",
            .fix => "FIX ",
            .warn => "warn",
        };
        try out.print(gpa, "  {s}  {s}\n", .{ tag, l.what });
        if (l.fix.len > 0) {
            var it = std.mem.splitScalar(u8, l.fix, '\n');
            while (it.next()) |line| try out.print(gpa, "        {s}\n", .{line});
        }
    }
    return out.items;
}

// ---- the real machine --------------------------------------------------------------------------

pub const System = struct {
    io: Io,
    gpa: Allocator,
    /// --yes: every question answered yes.
    yes: bool = false,

    pub fn host(s: *System, env: *const std.process.Environ.Map) Host {
        return .{ .os = builtin.os.tag, .arch = builtin.cpu.arch, .uid = uid(), .env = env, .ctx = s, .vt = &vtable };
    }

    fn uid() u32 {
        return switch (builtin.os.tag) {
            .linux => std.os.linux.getuid(),
            .macos => std.c.getuid(),
            else => 1,
        };
    }

    const vtable: Host.VTable = .{
        .run = run,
        .exists = exists,
        .usable = usable,
        .list = list,
        .read = read,
        .write = write,
        .rename = rename,
        .remove = remove,
        .mkdirs = mkdirs,
        .size = size,
        .sha256 = sha256,
        .ask = ask,
    };

    fn self(ctx: *anyopaque) *System {
        return @ptrCast(@alignCast(ctx));
    }

    fn run(ctx: *anyopaque, gpa: Allocator, argv: []const []const u8, timeout_s: u32) Ran {
        const s = self(ctx);
        const r = started.run(gpa, s.io, .{ .argv = argv, .timeout = .{ .duration = .{ .raw = .fromSeconds(timeout_s), .clock = .awake } } }) catch |err|
            return .{ .ok = false, .err = std.fmt.allocPrint(gpa, "{s}: {t}", .{ argv[0], err }) catch "" };
        return .{ .ok = r.term.success(), .out = r.stdout, .err = r.stderr };
    }
    fn exists(ctx: *anyopaque, path: []const u8) bool {
        Io.Dir.cwd().access(self(ctx).io, path, .{}) catch return false;
        return true;
    }
    fn usable(ctx: *anyopaque, path: []const u8) bool {
        Io.Dir.cwd().access(self(ctx).io, path, .{ .read = true, .write = true }) catch return false;
        return true;
    }
    fn list(ctx: *anyopaque, gpa: Allocator, path: []const u8) []const []const u8 {
        const io = self(ctx).io;
        var d = Io.Dir.cwd().openDir(io, path, .{ .iterate = true }) catch return &.{};
        defer d.close(io);
        var out: std.ArrayList([]const u8) = .empty;
        var it = d.iterate();
        while (it.next(io) catch null) |e| out.append(gpa, gpa.dupe(u8, e.name) catch break) catch break;
        return out.items;
    }
    fn read(ctx: *anyopaque, gpa: Allocator, path: []const u8) ?[]const u8 {
        return Io.Dir.cwd().readFileAlloc(self(ctx).io, path, gpa, .limited(64 << 10)) catch null;
    }
    fn write(ctx: *anyopaque, path: []const u8, data: []const u8) bool {
        Io.Dir.cwd().writeFile(self(ctx).io, .{ .sub_path = path, .data = data }) catch return false;
        return true;
    }
    fn rename(ctx: *anyopaque, from: []const u8, to: []const u8) bool {
        const cwd = Io.Dir.cwd();
        cwd.rename(from, cwd, to, self(ctx).io) catch return false;
        return true;
    }
    fn remove(ctx: *anyopaque, path: []const u8) void {
        Io.Dir.cwd().deleteFile(self(ctx).io, path) catch {};
    }
    fn mkdirs(ctx: *anyopaque, path: []const u8) bool {
        Io.Dir.cwd().createDirPath(self(ctx).io, path) catch return false;
        return true;
    }
    fn size(ctx: *anyopaque, path: []const u8) ?u64 {
        const st = Io.Dir.cwd().statFile(self(ctx).io, path, .{}) catch return null;
        return st.size;
    }
    fn sha256(ctx: *anyopaque, gpa: Allocator, path: []const u8) ?[64]u8 {
        _ = gpa;
        const io = self(ctx).io;
        const f = Io.Dir.cwd().openFile(io, path, .{}) catch return null;
        defer f.close(io);
        var rbuf: [64 << 10]u8 = undefined;
        var chunk: [64 << 10]u8 = undefined;
        var r = f.readerStreaming(io, &rbuf);
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        while (true) {
            const n = r.interface.readSliceShort(&chunk) catch return null;
            if (n == 0) break;
            h.update(chunk[0..n]);
        }
        return std.fmt.bytesToHex(h.finalResult(), .lower);
    }
    fn ask(ctx: *anyopaque, question: []const u8) bool {
        const s = self(ctx);
        if (s.yes) {
            std.debug.print("hive-runner: {s} yes (--yes)\n", .{question});
            return true;
        }
        if (builtin.os.tag == .windows) return false;
        const io = s.io;
        const tty = Io.Dir.cwd().openFile(io, "/dev/tty", .{ .mode = .read_write }) catch return false;
        defer tty.close(io);
        var wbuf: [1024]u8 = undefined;
        var w = tty.writerStreaming(io, &wbuf);
        w.interface.print("hive-runner: {s} [y/N] ", .{question}) catch return false;
        w.interface.flush() catch return false;
        var rbuf: [256]u8 = undefined;
        var r = tty.readerStreaming(io, &rbuf);
        const line = r.interface.takeDelimiter('\n') catch return false;
        const a = std.mem.trim(u8, line orelse "", " \r\t");
        return std.ascii.eqlIgnoreCase(a, "y") or std.ascii.eqlIgnoreCase(a, "yes");
    }
};

// ---- tests: made-up machines -------------------------------------------------------------------

const testing = std.testing;

/// A machine made of answers: a program's argv (joined by spaces) by its
/// first words, files by path, questions all answered `answer`.
const Prog = struct { []const u8, Ran };

const Fake = struct {
    programs: []const Prog = &.{},
    files: std.StringHashMapUnmanaged([]const u8) = .empty,
    usable_paths: []const []const u8 = &.{},
    folders: []const struct { []const u8, []const []const u8 } = &.{},
    answer: bool = false,
    asked: usize = 0,
    ran: std.ArrayList([]const u8) = .empty,
    gpa: Allocator,

    fn host(f: *Fake, os: std.Target.Os.Tag, arch: std.Target.Cpu.Arch, uid: u32, env: *const std.process.Environ.Map) Host {
        return .{ .os = os, .arch = arch, .uid = uid, .env = env, .ctx = f, .vt = &vt };
    }

    const vt: Host.VTable = .{ .run = frun, .exists = fexists, .usable = fusable, .list = flist, .read = fread, .write = fwrite, .rename = frename, .remove = fremove, .mkdirs = fmkdirs, .size = fsize, .sha256 = fsha, .ask = fask };

    fn me(ctx: *anyopaque) *Fake {
        return @ptrCast(@alignCast(ctx));
    }
    fn frun(ctx: *anyopaque, gpa: Allocator, argv: []const []const u8, _: u32) Ran {
        const f = me(ctx);
        const line = std.mem.join(gpa, " ", argv) catch return .{ .ok = false };
        f.ran.append(f.gpa, line) catch {};
        // HV-189: an image a build made is there afterwards (a local one: no variants)
        if (argv.len >= 4 and std.mem.eql(u8, argv[1], "image") and std.mem.eql(u8, argv[2], "inspect")) {
            const tag = argv[argv.len - 1];
            if (f.files.contains(std.fmt.allocPrint(gpa, "image:{s}", .{tag}) catch "")) return .{ .ok = true, .out = "[{\"id\":\"local\"}]" };
        }
        // what a run makes: curl's download, export's tar, mkfs's file
        if (std.mem.eql(u8, argv[0], "curl")) for (f.programs) |p| if (std.mem.startsWith(u8, line, p[0])) {
            if (p[1].ok) f.files.put(f.gpa, argv[argv.len - 2], p[1].out) catch {};
            return p[1];
        };
        for (f.programs) |p| if (std.mem.startsWith(u8, line, p[0])) {
            if (p[1].ok and argv.len > 3 and std.mem.eql(u8, argv[1], "export")) f.files.put(f.gpa, argv[3], "tar bytes") catch {};
            if (p[1].ok and std.mem.eql(u8, argv[0], "mkfs.ext4") and argv.len > 8) f.files.put(f.gpa, argv[7], "ext4") catch {};
            if (p[1].ok and argv.len > 2 and std.mem.eql(u8, argv[1], "build")) for (argv, 0..) |w, n| if (std.mem.eql(u8, w, "--tag") and n + 1 < argv.len) {
                f.files.put(f.gpa, std.fmt.allocPrint(f.gpa, "image:{s}", .{argv[n + 1]}) catch "", "") catch {};
            };
            if (p[1].ok and std.mem.eql(u8, argv[0], "tar") and argv.len == 7) f.files.put(f.gpa, std.fs.path.join(f.gpa, &.{ argv[4], std.fs.path.basename(argv[6]) }) catch "", "firecracker") catch {};
            return p[1];
        };
        return .{ .ok = false, .err = "not found" };
    }
    fn fexists(ctx: *anyopaque, path: []const u8) bool {
        return me(ctx).files.contains(path);
    }
    fn fusable(ctx: *anyopaque, path: []const u8) bool {
        for (me(ctx).usable_paths) |p| if (std.mem.eql(u8, p, path)) return true;
        return false;
    }
    fn flist(ctx: *anyopaque, _: Allocator, path: []const u8) []const []const u8 {
        for (me(ctx).folders) |d| if (std.mem.eql(u8, d[0], path)) return d[1];
        return &.{};
    }
    fn fread(ctx: *anyopaque, _: Allocator, path: []const u8) ?[]const u8 {
        return me(ctx).files.get(path);
    }
    fn fwrite(ctx: *anyopaque, path: []const u8, data: []const u8) bool {
        const f = me(ctx);
        f.files.put(f.gpa, path, data) catch return false;
        return true;
    }
    fn frename(ctx: *anyopaque, from: []const u8, to: []const u8) bool {
        const f = me(ctx);
        const data = f.files.get(from) orelse return false;
        _ = f.files.remove(from);
        f.files.put(f.gpa, to, data) catch return false;
        return true;
    }
    fn fremove(ctx: *anyopaque, path: []const u8) void {
        _ = me(ctx).files.remove(path);
    }
    fn fmkdirs(_: *anyopaque, _: []const u8) bool {
        return true;
    }
    fn fsize(ctx: *anyopaque, path: []const u8) ?u64 {
        const d = me(ctx).files.get(path) orelse return null;
        return d.len;
    }
    fn fsha(ctx: *anyopaque, _: Allocator, path: []const u8) ?[64]u8 {
        const d = me(ctx).files.get(path) orelse return null;
        var sum: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(d, &sum, .{});
        return std.fmt.bytesToHex(sum, .lower);
    }
    fn fask(ctx: *anyopaque, _: []const u8) bool {
        const f = me(ctx);
        f.asked += 1;
        return f.answer;
    }
};

const kernel_file = "/Users/me/Library/Application Support/com.apple.container/kernels/default.kernel-arm64";
const debian_arm64 =
    \\[{"id":"x","variants":[{"platform":{"architecture":"arm64","os":"linux","variant":"v8"}}]}]
;

/// A Mac with everything a runner needs.
fn goodMac(a: Allocator) !Fake {
    var f: Fake = .{ .gpa = a, .programs = &.{
        .{ "sw_vers -productVersion", .{ .ok = true, .out = "27.0.1\n" } },
        .{ "container --version", .{ .ok = true, .out = "container CLI version 1.7.1 (build: release, commit: a15b460)\n" } },
        .{ "container system status", .{ .ok = true } },
        .{ "container image inspect docker.io/library/debian:stable", .{ .ok = true, .out = debian_arm64 } },
        .{ "container run --rm --progress none --network none --arch arm64", .{ .ok = true } },
    } };
    try f.files.put(a, kernel_file, "");
    return f;
}

fn macEnv(a: Allocator) !std.process.Environ.Map {
    var env: std.process.Environ.Map = .init(a);
    try env.put("HOME", "/Users/me");
    return env;
}

const arm_image = [_]sandbox.Image{.{ .platform = "linux-arm64", .image = "docker.io/library/debian:stable" }};

test "setup on a Mac with everything: ready, a VM with no network tried" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try macEnv(a);
    var f = try goodMac(a);
    const r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .images = &arm_image });
    try testing.expect(r.ready());
    try testing.expect(r.find(.ok, "container CLI version 1.7.1") != null);
    try testing.expect(r.find(.ok, "a user of its own") != null);
    try testing.expect(std.mem.indexOf(u8, f.ran.items[f.ran.items.len - 1], "--network none --arch arm64 docker.io/library/debian:stable true") != null);
    try testing.expectEqual(@as(usize, 0), f.asked);
    try testing.expectEqualStrings("", try format(a, r, true)); // serve says nothing
}

test "setup on an Intel Mac: no runner there, and why" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try macEnv(a);
    var f = try goodMac(a);
    const r = try check(a, f.host(.macos, .x86_64, 501, &env), .{ .kind = .container, .images = &arm_image });
    try testing.expect(!r.ready());
    try testing.expect(r.find(.fix, "Intel processor") != null);
    try testing.expectEqual(@as(usize, 0), f.ran.items.len); // nothing else tried
}

test "setup on a Mac: container missing, its service down, an old macOS, no kernel" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try macEnv(a);
    {
        var f: Fake = .{ .gpa = a, .programs = &.{.{ "sw_vers -productVersion", .{ .ok = true, .out = "26.1\n" } }} };
        const r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .images = &arm_image });
        try testing.expect(r.find(.fix, "isn't installed").?.fix.len > 0);
        try testing.expect(r.find(.fix, "github.com/apple/container/releases") != null);
    }
    {
        var f = try goodMac(a);
        f.programs = &.{
            .{ "sw_vers -productVersion", .{ .ok = true, .out = "27.0.1\n" } },
            .{ "container --version", .{ .ok = true, .out = "container CLI version 1.7.1\n" } },
            .{ "container system status", .{ .ok = false, .err = "apiserver is not running" } },
        };
        const r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .images = &arm_image });
        try testing.expectEqualStrings("container system start (answer yes to install the default kernel)", r.find(.fix, "service isn't running").?.fix);
        try testing.expect(r.find(.ok, "pulled") == null);
    }
    {
        var f = try goodMac(a);
        f.programs = &.{.{ "sw_vers -productVersion", .{ .ok = true, .out = "15.6\n" } }};
        const r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .images = &arm_image });
        try testing.expect(r.find(.fix, "macOS 15.6: Apple's container needs macOS 26") != null);
    }
    {
        var f = try goodMac(a);
        _ = f.files.remove(kernel_file);
        const r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .images = &arm_image });
        try testing.expectEqualStrings("container system kernel set --recommended", r.find(.fix, "no Linux kernel").?.fix);
    }
}

test "setup on a Mac: an image pulled for another platform is pulled for its own only" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try macEnv(a);
    var f = try goodMac(a);
    // the image is there, but for arm64 only; the runner names it for x86-64 too
    const both = [_]sandbox.Image{ arm_image[0], .{ .platform = "linux-x86_64", .image = "docker.io/library/debian:stable" } };
    var r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .images = &both });
    try testing.expectEqualStrings("container image pull --platform linux/amd64 docker.io/library/debian:stable", r.find(.fix, "isn't pulled for linux/amd64").?.fix);
    try testing.expect(r.find(.ok, "linux-arm64: a VM with no network starts") != null);
    // setup asks, then pulls that platform alone (serve never asks)
    f.answer = true;
    r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .images = &both, .act = true });
    try testing.expectEqual(@as(usize, 1), f.asked);
    var pulled = false;
    for (f.ran.items) |l| if (std.mem.eql(u8, l, "container image pull --progress none --platform linux/amd64 docker.io/library/debian:stable")) {
        pulled = true;
    };
    try testing.expect(pulled);
    // no image named at all
    r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container });
    try testing.expect(r.find(.fix, "no image named") != null);
}

test "setup on a Mac: --network none refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try macEnv(a);
    var f = try goodMac(a);
    f.programs = f.programs[0..4];
    const r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .images = &arm_image });
    try testing.expect(!r.ready());
    try testing.expect(r.find(.fix, "a VM with no network didn't start") != null);
}

test "a user of its own: a Hive device key or SSH keys here, or root, is a warning, not a stop" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try macEnv(a);
    var f = try goodMac(a);
    try f.files.put(a, "/Users/me/.config/hive/device.key", "secret");
    f.folders = &.{.{ "/Users/me/.ssh", &.{ "id_ed25519", "id_ed25519.pub", "known_hosts", "config" } }};
    var r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .images = &arm_image });
    try testing.expect(r.ready());
    const w = r.find(.warn, "could use them").?;
    try testing.expectEqualStrings("this user also has a Hive device key (/Users/me/.config/hive/device.key) and SSH keys (~/.ssh/id_ed25519): a job that escaped its VM could use them", w.what);
    try testing.expectEqualStrings(own_user_macos, w.fix);
    // serve prints the warning, not the passing checks
    const quiet = try format(a, r, true);
    try testing.expect(std.mem.startsWith(u8, quiet, "  warn  this user also has"));
    // HIVE_DEVICE_KEY names another file
    try env.put("HIVE_DEVICE_KEY", "/elsewhere/ben.key");
    f.folders = &.{};
    r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .images = &arm_image });
    try testing.expect(r.find(.ok, "a user of its own") != null);
    // root
    r = try check(a, f.host(.macos, .aarch64, 0, &env), .{ .kind = .container, .images = &arm_image });
    try testing.expect(r.find(.warn, "runs as root") != null and r.ready());
}

const kvm_ok = "/dev/kvm";

fn goodLinux(a: Allocator) !Fake {
    var f: Fake = .{ .gpa = a, .usable_paths = &.{kvm_ok}, .programs = &.{
        .{ "firecracker --version", .{ .ok = true, .out = "Firecracker v1.15.0\n\nSupported snapshot data format versions: v8.0.0\n" } },
        .{ "mkfs.ext4 -V", .{ .ok = true, .err = "mke2fs 1.47.2 (1-Jan-2025)\n\tUsing EXT2FS Library version 1.47.2\n" } },
        .{ "podman --version", .{ .ok = true, .out = "podman version 5.4.2\n" } },
        .{ "podman image inspect --format {{.Id}} docker.io/library/debian:stable", .{ .ok = true, .out = "sha256:aaaa\n" } },
        .{ "podman rm -f", .{ .ok = true } },
        .{ "podman run --name", .{ .ok = true } },
        .{ "podman export -o", .{ .ok = true } },
        .{ "mkfs.ext4 -q -F -L hive-root -d", .{ .ok = true } },
    } };
    try f.files.put(a, "/dev/kvm", "");
    return f;
}

fn linuxEnv(a: Allocator) !std.process.Environ.Map {
    var env: std.process.Environ.Map = .init(a);
    try env.put("HOME", "/home/runner");
    return env;
}

const test_vm_dir = "/home/runner/.cache/hive/runner/firecracker";
const x86_image = [_]sandbox.Image{.{ .platform = "linux-x86_64", .image = "docker.io/library/debian:stable" }};

test "setup on Linux: no KVM, KVM not this user's, no Firecracker, no mkfs.ext4" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try linuxEnv(a);
    {
        var f: Fake = .{ .gpa = a };
        const r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir, .images = &x86_image });
        try testing.expect(!r.ready());
        try testing.expect(r.find(.fix, "/dev/kvm isn't there") != null);
        try testing.expect(r.find(.fix, "Firecracker isn't installed").?.fix.len > 0);
        try testing.expect(r.find(.fix, "mkfs.ext4 isn't installed") != null);
        try testing.expect(r.find(.fix, "guest kernel isn't downloaded") != null);
        try testing.expect(r.find(.fix, "no root file system for linux-x86_64") != null);
    }
    {
        var f = try goodLinux(a);
        f.usable_paths = &.{};
        const r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir });
        try testing.expectEqualStrings("sudo usermod -aG kvm $USER, then log in again", r.find(.fix, "can't use it").?.fix);
    }
    {
        var f = try goodLinux(a);
        const r = try check(a, f.host(.linux, .riscv64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir });
        try testing.expect(r.find(.fix, "x86-64 and ARM64 only") != null);
        // and Firecracker on a Mac
        const m = try check(a, f.host(.macos, .aarch64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir });
        try testing.expect(m.find(.fix, "Linux only") != null);
    }
}

test "setup on Linux: the kernel downloaded and checked, the root file system built, then up to date; serve finds both" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try linuxEnv(a);
    var f = try goodLinux(a);
    // a "kernel" whose SHA-256 is the pinned one can't be faked: pin this test's own
    const fake_kernel = "a kernel";
    var sum: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(fake_kernel, &sum, .{});
    const kpath = test_vm_dir ++ "/vmlinux-6.1.155-x86_64";
    // the download that doesn't match is refused, then nothing's built without a yes
    var programs: std.ArrayList(Prog) = .empty;
    try programs.appendSlice(a, f.programs);
    try programs.append(a, .{ "curl -fsSL", .{ .ok = true, .out = "not the kernel" } });
    f.programs = programs.items;
    f.answer = true;
    var r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir, .images = &x86_image, .act = true });
    try testing.expect(r.find(.fix, "doesn't match its SHA-256") != null);
    try testing.expect(!f.files.contains(kpath) and !f.files.contains(kpath ++ ".part"));
    // the root file system was built all the same (it doesn't need the kernel)
    try testing.expect(r.find(.ok, "built from docker.io/library/debian:stable (" ++ test_vm_dir ++ "/rootfs-linux-x86_64.ext4)") != null);
    try testing.expectEqualStrings("docker.io/library/debian:stable\nsha256:aaaa\n", f.files.get(test_vm_dir ++ "/rootfs-linux-x86_64.image").?);
    try testing.expect(!f.files.contains(test_vm_dir ++ "/rootfs-linux-x86_64.ext4.tar"));
    var prepared = false;
    for (f.ran.items) |l| if (std.mem.startsWith(u8, l, "podman run --name hive-runner-rootfs-")) {
        prepared = true;
        try testing.expect(std.mem.indexOf(u8, l, "--platform linux/amd64 --network none --user 0 --entrypoint /bin/sh docker.io/library/debian:stable -c set -e") != null);
        try testing.expect(std.mem.indexOf(u8, l, "/sbin/hive-init") != null);
    };
    try testing.expect(prepared);

    // a kernel already there with the right sum (put by hand): ok; serve finds both
    try f.files.put(a, kpath, fake_kernel);
    r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir, .kernel = kpath });
    try testing.expect(r.ready());
    try testing.expectEqualStrings(kpath, r.kernel.?);
    try testing.expectEqualStrings(test_vm_dir ++ "/rootfs-linux-x86_64.ext4", r.rootfs.?);

    // setup again: up to date, nothing built, nothing asked about it
    const before = f.ran.items.len;
    f.asked = 0;
    r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir, .kernel = kpath, .images = &x86_image, .act = true });
    try testing.expect(r.find(.ok, "(up to date)") != null);
    try testing.expectEqual(@as(usize, 0), f.asked);
    for (f.ran.items[before..]) |l| try testing.expect(!std.mem.startsWith(u8, l, "podman run"));

    // the image changed: setup says so and rebuilds (asked)
    programs.items[3] = .{ "podman image inspect --format {{.Id}} docker.io/library/debian:stable", .{ .ok = true, .out = "sha256:bbbb\n" } };
    r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir, .kernel = kpath, .images = &x86_image, .act = true });
    try testing.expectEqual(@as(usize, 1), f.asked);
    try testing.expectEqualStrings("docker.io/library/debian:stable\nsha256:bbbb\n", f.files.get(test_vm_dir ++ "/rootfs-linux-x86_64.image").?);

    // serve with another image named than the one built: stop, say how
    const other = [_]sandbox.Image{.{ .platform = "linux-x86_64", .image = "docker.io/library/alpine:3" }};
    r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir, .kernel = kpath, .images = &other });
    try testing.expect(r.find(.fix, "was built from docker.io/library/debian:stable, not docker.io/library/alpine:3") != null);
}

test "setup on Linux: an old e2fsprogs or no Podman/Docker can't build; a no is a fix line" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try linuxEnv(a);
    var f = try goodLinux(a);
    var programs: std.ArrayList(Prog) = .empty;
    try programs.appendSlice(a, f.programs);
    programs.items[1] = .{ "mkfs.ext4 -V", .{ .ok = true, .err = "mke2fs 1.47.0 (5-Feb-2023)\n" } };
    f.programs = programs.items;
    var r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir, .images = &x86_image, .act = true });
    try testing.expect(r.find(.fix, "mkfs.ext4 1.47.0 can't build") != null);

    f.programs = programs.items[0..2]; // no podman, no docker
    programs.items[1] = .{ "mkfs.ext4 -V", .{ .ok = true, .err = "mke2fs 1.47.2 (1-Jan-2025)\n" } };
    r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir, .images = &x86_image, .act = true });
    try testing.expect(r.find(.fix, "neither Podman nor Docker") != null);

    f = try goodLinux(a);
    f.answer = false;
    r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir, .images = &x86_image, .act = true });
    try testing.expectEqualStrings("hive-runner setup --yes --image linux-x86_64=docker.io/library/debian:stable", r.find(.fix, "isn't built from").?.fix);
    try testing.expect(r.find(.fix, "hive-runner setup --yes downloads it") != null);
}

test "versions, variants and what was built" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqual(@as(?u32, 27), macosMajor("27.0.1\n"));
    try testing.expectEqual(@as(?u32, 26), macosMajor("26"));
    try testing.expect(readsTar(e2fsVersion("mke2fs 1.47.1 (20-May-2024)").?));
    try testing.expect(!readsTar(e2fsVersion("mke2fs 1.47.0 (5-Feb-2023)").?));
    try testing.expect(!readsTar(e2fsVersion("mke2fs 1.46 (1-Jan-2021)").?));
    try testing.expect(hasVariant(a, debian_arm64, "arm64"));
    try testing.expect(!hasVariant(a, debian_arm64, "amd64"));
    try testing.expect(!hasVariant(a, "Error", "arm64"));
    const b = parseBuilt("docker.io/library/debian:stable\nsha256:aa\n").?;
    try testing.expectEqualStrings("sha256:aa", b.id);
    try testing.expect(parseBuilt("only a name\n") == null);
    try testing.expectEqual(@as(u64, 256 + 125), rootfsMiB(100 << 20));
    const s = try prepareScript(a);
    try testing.expect(std.mem.indexOf(u8, s, "cat > /sbin/hive-init <<'HIVE_INIT_END'\n#!/bin/sh\n") != null);
    try testing.expect(std.mem.indexOf(u8, s, "reboot -f\nHIVE_INIT_END\n") != null);
    try testing.expectEqualStrings("https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/aarch64/vmlinux-6.1.155", try kernel.url(a, kernel.aarch64));
}

test "the real machine's SHA-256 of a file (a kernel's check)" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const data = try a.alloc(u8, 200_000); // more than one read
    for (data, 0..) |*b, i| b.* = @truncate(i *% 31);
    try tmp.dir.writeFile(io, .{ .sub_path = "k", .data = data });
    const path = try tmp.dir.realPathFileAlloc(io, "k", a);
    var sys: System = .{ .io = io, .gpa = a };
    var env: std.process.Environ.Map = .init(a);
    const h = sys.host(&env);
    var sum: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &sum, .{});
    try testing.expectEqualStrings(&std.fmt.bytesToHex(sum, .lower), &h.vt.sha256(h.ctx, a, path).?);
    try testing.expect(h.vt.sha256(h.ctx, a, "/no/such/file") == null);
}

test "the fake sandbox is allowed only for Hive's tests" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try linuxEnv(a);
    var f: Fake = .{ .gpa = a };
    try testing.expect(!(try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .fake })).ready());
    try env.put("HIVE_RUNNER_FAKE", "1");
    try testing.expect((try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .fake })).ready());
}

// ---- HV-189: images built here, local images, the service, Firecracker's download ---------------

test "HV-189: a build's tag is the platform and the Dockerfile's hash, the same each time" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const t = try buildTag(a, "linux-arm64", "FROM debian:stable\n");
    try testing.expectEqualStrings(t, try buildTag(a, "linux-arm64", "FROM debian:stable\n"));
    try testing.expect(std.mem.startsWith(u8, t, "hive-runner-linux-arm64:"));
    try testing.expectEqual(@as(usize, "hive-runner-linux-arm64:".len + 12), t.len);
    try testing.expect(!std.mem.eql(u8, t, try buildTag(a, "linux-arm64", "FROM debian:stable\nRUN true\n")));
    const x = try buildTag(a, "linux-x86_64", "FROM debian:stable\n");
    try testing.expect(!std.mem.eql(u8, t["hive-runner-linux-arm64:".len..], x["hive-runner-linux-x86_64:".len..]));
}

test "HV-189: an image only on this machine (no variants listed) is used, never pulled" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqual(.unknown, variantFor(a, "[{\"id\":\"local\"}]", "arm64"));
    try testing.expectEqual(.unknown, variantFor(a, "[{\"id\":\"x\",\"variants\":[]}]", "arm64"));
    try testing.expectEqual(.no, variantFor(a, debian_arm64, "amd64"));
    try testing.expectEqual(.yes, variantFor(a, debian_arm64, "arm64"));
    var env = try macEnv(a);
    var f = try goodMac(a);
    f.programs = &.{
        f.programs[0],                                                       f.programs[1], f.programs[2],
        .{ "container image inspect hive-ci-zig:0.17", .{ .ok = true, .out = "[{\"id\":\"local\"}]" } }, f.programs[4],
    };
    f.answer = true;
    const local = [_]sandbox.Image{.{ .platform = "linux-arm64", .image = "hive-ci-zig:0.17" }};
    const r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .images = &local, .act = true });
    try testing.expect(r.ready());
    try testing.expectEqual(@as(usize, 0), f.asked);
    for (f.ran.items) |l| try testing.expect(std.mem.indexOf(u8, l, "pull") == null);
}

test "HV-189: setup builds an image from the owner's Dockerfile once, then serves it" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try macEnv(a);
    var f = try goodMac(a);
    var programs: std.ArrayList(Prog) = .empty;
    try programs.appendSlice(a, f.programs);
    try programs.append(a, .{ "container build --arch arm64", .{ .ok = true } });
    f.programs = programs.items;
    const docker = "FROM docker.io/library/debian:stable\n";
    try f.files.put(a, "/Users/me/hive-ci/zig.Dockerfile", docker);
    const tag = try buildTag(a, "linux-arm64", docker);
    const builds = [_]Build{.{ .platform = "linux-arm64", .dockerfile = "/Users/me/hive-ci/zig.Dockerfile" }};

    // serve-like (no act): not built, say how
    var r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .builds = &builds });
    try testing.expect(!r.ready());
    try testing.expect(std.mem.startsWith(u8, r.find(.fix, "isn't built from").?.fix, "hive-runner setup --yes --build linux-arm64=/Users/me/hive-ci/zig.Dockerfile, or: container build --arch arm64"));

    // setup: asks, builds with the Dockerfile's folder as the context, then checks it like any image
    f.answer = true;
    r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .builds = &builds, .act = true });
    try testing.expect(r.ready());
    try testing.expectEqual(@as(usize, 1), f.asked);
    var built = false;
    for (f.ran.items) |l| if (std.mem.eql(u8, l, try std.fmt.allocPrint(a, "container build --arch arm64 --file /Users/me/hive-ci/zig.Dockerfile --tag {s} --progress plain /Users/me/hive-ci", .{tag}))) {
        built = true;
    };
    try testing.expect(built);
    try testing.expectEqual(@as(usize, 1), r.images.len);
    try testing.expectEqualStrings(tag, r.images[0].image);
    try testing.expect(r.find(.ok, "linux-arm64: a VM with no network starts") != null);
    for (f.ran.items) |l| try testing.expect(std.mem.indexOf(u8, l, "image pull") == null);

    // again: already built, nothing asked or built
    f.asked = 0;
    const before = f.ran.items.len;
    r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .builds = &builds, .act = true });
    try testing.expect(r.ready() and r.find(.ok, "is built from") != null);
    try testing.expectEqual(@as(usize, 0), f.asked);
    for (f.ran.items[before..]) |l| try testing.expect(!std.mem.startsWith(u8, l, "container build"));

    // a Dockerfile that isn't there
    const missing = [_]Build{.{ .platform = "linux-arm64", .dockerfile = "/nope/Dockerfile" }};
    r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .builds = &missing, .act = true });
    try testing.expect(r.find(.fix, "can't read the Dockerfile /nope/Dockerfile") != null);
}

test "HV-189: setup offers to start Apple's container service, with its kernel, never without a yes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try macEnv(a);
    var f = try goodMac(a);
    f.programs = &.{
        .{ "sw_vers -productVersion", .{ .ok = true, .out = "27.0.1\n" } },
        .{ "container --version", .{ .ok = true, .out = "container CLI version 1.7.1\n" } },
        .{ "container system status", .{ .ok = false, .err = "apiserver is not running" } },
        .{ "container system start", .{ .ok = true } },
    };
    _ = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .images = &arm_image, .act = true });
    try testing.expectEqual(@as(usize, 1), f.asked);
    for (f.ran.items) |l| try testing.expect(!std.mem.startsWith(u8, l, "container system start"));
    f.answer = true;
    const r = try check(a, f.host(.macos, .aarch64, 501, &env), .{ .kind = .container, .images = &arm_image, .act = true });
    var started_it = false;
    for (f.ran.items) |l| if (std.mem.eql(u8, l, "container system start --enable-kernel-install")) {
        started_it = true;
    };
    try testing.expect(started_it);
    // this fake's service stays down: still a fix line, the same one
    try testing.expectEqualStrings("container system start (answer yes to install the default kernel)", r.find(.fix, "service isn't running").?.fix);
}

test "HV-189: Firecracker's release pinned per arch, kept in the runner's folder, a bad download refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("https://github.com/firecracker-microvm/firecracker/releases/download/v1.15.0/firecracker-v1.15.0-aarch64.tgz", try firecracker_release.url(a, firecracker_release.of(.aarch64).?));
    try testing.expectEqualStrings("release-v1.15.0-x86_64/firecracker-v1.15.0-x86_64", try firecracker_release.member(a, firecracker_release.of(.x86_64).?));
    try testing.expect(firecracker_release.of(.riscv64) == null);
    try testing.expectEqual(@as(usize, 64), firecracker_release.x86_64.sha256.len);

    var env = try linuxEnv(a);
    var f = try goodLinux(a);
    var programs: std.ArrayList(Prog) = .empty;
    try programs.appendSlice(a, f.programs[1..]); // no firecracker on PATH
    try programs.append(a, .{ "curl -fsSL", .{ .ok = true, .out = "not the archive" } });
    f.programs = programs.items;
    const local = test_vm_dir ++ "/bin/firecracker";
    // serve: says setup downloads it
    var r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir });
    try testing.expectEqualStrings("hive-runner setup downloads it (it asks first)", r.find(.fix, "Firecracker isn't installed").?.fix);
    // setup, yes: a download whose SHA-256 isn't the pinned one isn't kept, nothing unpacked
    f.answer = true;
    r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir, .act = true });
    try testing.expect(r.find(.fix, "firecracker-v1.15.0-x86_64.tgz doesn't match its SHA-256") != null);
    try testing.expect(!f.files.contains(local));
    for (f.ran.items) |l| try testing.expect(!std.mem.startsWith(u8, l, "tar "));
    for (f.ran.items) |l| try testing.expect(std.mem.indexOf(u8, l, "sudo") == null);
    // one already in the runner's folder: used, and serve starts that one
    try f.files.put(a, local, "firecracker");
    try programs.append(a, .{ local ++ " --version", .{ .ok = true, .out = "Firecracker v1.15.0\n" } });
    f.programs = programs.items;
    r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir });
    try testing.expect(r.find(.ok, "Firecracker v1.15.0 (" ++ local ++ ")") != null);
    try testing.expectEqualStrings(local, r.firecracker.?);
}

test "HV-189: Firecracker's archive checked, then only its binary unpacked" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try linuxEnv(a);
    var f = try goodLinux(a);
    // the pinned sum can't be faked: check this test's own archive the same way
    const rel: firecracker_release.Arch = .{ .dir = "x86_64", .sha256 = blk: {
        var sum: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash("an archive", &sum, .{});
        break :blk &std.fmt.bytesToHex(sum, .lower);
    }, .size = 10 };
    var programs: std.ArrayList(Prog) = .empty;
    try programs.appendSlice(a, f.programs);
    try programs.append(a, .{ "curl -fsSL", .{ .ok = true, .out = "an archive" } });
    try programs.append(a, .{ "tar -xzf", .{ .ok = true } });
    f.programs = programs.items;
    var c: Checker = .{ .gpa = a, .host = f.host(.linux, .x86_64, 1000, &env), .opts = .{ .kind = .firecracker } };
    const local = test_vm_dir ++ "/bin/firecracker";
    try testing.expect(try fetchFirecracker(&c, rel, "https://example/fc.tgz", test_vm_dir, local));
    try testing.expect(f.files.contains(local));
    try testing.expect(!f.files.contains(test_vm_dir ++ "/firecracker-v1.15.0-x86_64.tgz")); // the archive goes
    var unpacked = false;
    for (f.ran.items) |l| if (std.mem.eql(u8, l, "tar -xzf " ++ test_vm_dir ++ "/firecracker-v1.15.0-x86_64.tgz -C " ++ test_vm_dir ++ "/bin --strip-components=1 release-v1.15.0-x86_64/firecracker-v1.15.0-x86_64")) {
        unpacked = true;
    };
    try testing.expect(unpacked);
}

test "HV-189: install lines by distribution, printed only" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("sudo apt install e2fsprogs", (try installLine(a, "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n", "e2fsprogs")).?);
    try testing.expectEqualStrings("sudo dnf install podman", (try installLine(a, "ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"\n", "podman")).?);
    try testing.expectEqualStrings("sudo pacman -S podman", (try installLine(a, "ID=arch\n", "podman")).?);
    try testing.expect((try installLine(a, "ID=nixos\n", "podman")) == null);
    try testing.expect((try installLine(a, null, "podman")) == null);
    // setup prints it for this machine
    var env = try linuxEnv(a);
    var f = try goodLinux(a);
    f.programs = f.programs[0..1]; // no mkfs.ext4
    try f.files.put(a, "/etc/os-release", "ID=debian\n");
    const r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir });
    try testing.expectEqualStrings("sudo apt install e2fsprogs", r.find(.fix, "mkfs.ext4 isn't installed").?.fix);
}

test "HV-189: a Linux runner builds its own platform's image, then the root file system from it" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var env = try linuxEnv(a);
    var f = try goodLinux(a);
    var programs: std.ArrayList(Prog) = .empty;
    try programs.appendSlice(a, f.programs);
    try programs.append(a, .{ "podman build --platform linux/amd64", .{ .ok = true } });
    f.programs = programs.items;
    const docker = "FROM docker.io/library/debian:stable\n";
    try f.files.put(a, "/home/runner/ci/zig.Dockerfile", docker);
    const tag = try buildTag(a, "linux-x86_64", docker);
    f.answer = true;
    const builds = [_]Build{.{ .platform = "linux-x86_64", .dockerfile = "/home/runner/ci/zig.Dockerfile" }};
    const r = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir, .builds = &builds, .act = true });
    try testing.expect(r.find(.ok, try std.fmt.allocPrint(a, "built {s} from /home/runner/ci/zig.Dockerfile", .{tag})) != null);
    try testing.expect(r.find(.ok, try std.fmt.allocPrint(a, "the root file system for linux-x86_64, built from {s}", .{tag})) != null);
    for (f.ran.items) |l| try testing.expect(!std.mem.startsWith(u8, l, "podman pull"));
    // another platform's build on this machine
    const arm = [_]Build{.{ .platform = "linux-arm64", .dockerfile = "/home/runner/ci/zig.Dockerfile" }};
    const r2 = try check(a, f.host(.linux, .x86_64, 1000, &env), .{ .kind = .firecracker, .vm_dir = test_vm_dir, .builds = &arm, .act = true });
    try testing.expect(r2.find(.fix, "a Linux runner runs its own platform only") != null);
}
