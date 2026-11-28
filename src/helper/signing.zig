//! HV-166: commits and tags signed with the user's Hive key.
//!
//!     git hive signing on [--global]    lets this machine sign (the keeper asks once),
//!                                       and sets git up to sign every commit with it
//!     git hive signing off [--global]   stops signing (the keeper's grant stays: withdraw it
//!                                       in Hive, Home's Devices tab)
//!     git hive signing status           what's set, here and globally, and the grant
//!
//! git signs SSH-style (`gpg.format = ssh`) by running `gpg.ssh.program`
//! as ssh-keygen: `-Y sign -n git -f <key file> [-U] <file>`, and reads the
//! signature from `<file>.sig` (git's gpg-interface.c). `signing on` points
//! `gpg.ssh.program` at this program, and `user.signingkey` at the Hive key
//! (`key::ssh-ed25519 …`), which git writes to the key file. Asked to sign,
//! this program checks the key file holds the user's Hive key, sends the
//! keeper on the node the sha512 of the file (`git-sign`, as this paired
//! device), and writes the keeper's signature as an armored SSH signature
//! (src/shared/sshsig.zig). Asked to check one (`-Y verify`,
//! `find-principals`, `check-novalidate`: `git log --show-signature`,
//! `git verify-commit`), it runs the real ssh-keygen with the same arguments:
//! checking needs no key. Hive's page and `git hive mcp` check signatures
//! themselves.
//!
//! The keeper asks the user once per device ("Allow commit signing"), at
//! `signing on` or the first signature, and then signs without asking. It
//! signs only git's SSH signing data around the hash, never other bytes
//! (src/keeper/keeper.zig, "Commit signing").

const std = @import("std");
const programs = @import("programs.zig"); // HV-173: programs started by absolute path
const builtin = @import("builtin");
const freenet = @import("freenet");
const records = @import("records");
const sshsig = @import("sshsig");
const remote = @import("remote.zig");

const Allocator = std.mem.Allocator;
const Io = std.Io;
const Client = freenet.client.Client;
const fatal = remote.fatal;

/// How long a question waits when the node asks it in its own window (a person answers it).
const answer_s = 15 * 60;

/// `git-hive -Y <op> …`: git's call to its SSH signing program.
pub fn sshProgram(gpa: Allocator, io: Io, env: *std.process.Environ.Map, args: []const []const u8) !void {
    if (args.len < 2) fatal("usage: git-hive -Y sign -n git -f <key file> <file> (git runs this for gpg.format ssh)", .{});
    if (!std.mem.eql(u8, args[1], "sign")) return handOff(gpa, io, args);
    const call = parseSign(args[2..]) catch |err| fatal("git's signing call isn't one this program knows ({t}): -Y sign -n git -f <key file> <file>", .{err});
    if (!std.mem.eql(u8, call.namespace, sshsig.namespace)) fatal("Hive signs for git only, not for namespace {s}", .{call.namespace});
    const key_text = Io.Dir.cwd().readFileAlloc(io, call.key_file, gpa, .limited(64 * 1024)) catch |err| fatal("can't read the signing key {s} ({t})", .{ call.key_file, err });
    const want = sshsig.parsePublicKeyLine(gpa, key_text) orelse
        fatal("user.signingkey isn't a Hive key, so this program can't sign with it. git hive signing on sets it to yours (or unset gpg.ssh.program to sign with your SSH key)", .{});
    const kp = try remote.readDeviceKey(gpa, io, env) orelse fatal("this machine isn't paired with your Hive key: git hive pair", .{});
    var c = try remote.connectNode(gpa, io, env);
    const user = try remote.pairedKey(&c, gpa, kp) orelse fatal("this machine isn't paired with your Hive key (or your node's keeper is older than Hive 1.4.0): git hive pair", .{});
    if (!std.mem.eql(u8, &user, &want)) fatal("user.signingkey is another key than your Hive key: git hive signing on sets it to yours", .{});
    for (call.files) |path| {
        const data = Io.Dir.cwd().readFileAlloc(io, path, gpa, .unlimited) catch |err| fatal("can't read {s} ({t})", .{ path, err });
        const sig = try keeperSign(&c, gpa, io, env, kp, try std.fmt.allocPrint(gpa, "git-sign {x}", .{&sshsig.hashOf(data)}));
        const armored = try sshsig.armor(gpa, &user, &sig);
        const out = try std.fmt.allocPrint(gpa, "{s}.sig", .{path});
        Io.Dir.cwd().writeFile(io, .{ .sub_path = out, .data = armored }) catch |err| fatal("can't write {s} ({t})", .{ out, err });
    }
}

const SignCall = struct { namespace: []const u8, key_file: []const u8, files: []const []const u8 };

/// `-n <namespace> -f <key file> [-U] [-q] [-O <option>]… <file>…`, in any order.
fn parseSign(args: []const []const u8) !SignCall {
    var ns: ?[]const u8 = null;
    var key: ?[]const u8 = null;
    var first_file: ?usize = null;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "-n") or std.mem.eql(u8, a, "-f") or std.mem.eql(u8, a, "-O")) {
            if (i + 1 >= args.len) return error.MissingValue;
            if (a[1] == 'n') ns = args[i + 1] else if (a[1] == 'f') key = args[i + 1];
            i += 1;
        } else if (std.mem.eql(u8, a, "-U") or std.mem.eql(u8, a, "-q")) {
            // -U: the key is in an agent (git's literal key); -q: quiet. Neither changes anything here.
        } else if (a.len > 1 and a[0] == '-') {
            return error.UnknownOption;
        } else {
            first_file = i;
            break;
        }
    }
    const from = first_file orelse return error.NoFile;
    for (args[from..]) |a| if (a.len > 0 and a[0] == '-') return error.UnknownOption;
    return .{ .namespace = ns orelse return error.NoNamespace, .key_file = key orelse return error.NoKey, .files = args[from..] };
}

/// Checking a signature needs no key: the real ssh-keygen does it, with git's arguments.
fn handOff(gpa: Allocator, io: Io, args: []const []const u8) !void {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.append(gpa, "ssh-keygen");
    try argv.appendSlice(gpa, args);
    var child = programs.spawn(io, .{ .argv = argv.items, .stdin = .inherit, .stdout = .inherit, .stderr = .inherit }) catch |err| switch (err) {
        error.FileNotFound => fatal("checking a signature needs ssh-keygen (OpenSSH), which isn't installed. Hive's page shows commits signed with Hive keys as Verified without it", .{}),
        else => |e| fatal("can't run ssh-keygen ({t})", .{e}),
    };
    const term = try child.wait(io);
    std.process.exit(switch (term) {
        .exited => |code| code,
        else => 255,
    });
}

/// The keeper's signature for `request` (git-sign): asks the user once, in the
/// node's window or on the terminal (a local node hands the question back).
fn keeperSign(c: *Client, gpa: Allocator, io: Io, env: *std.process.Environ.Map, kp: std.crypto.sign.Ed25519.KeyPair, request: []const u8) ![64]u8 {
    const was = c.timeout;
    c.timeout = .fromSeconds(@max(try remote.timeoutSeconds(gpa, io, env), answer_s));
    defer c.timeout = was;
    var req = request;
    while (true) {
        const answer = remote.keeperCall(c, gpa, kp, req) catch |err| switch (err) {
            error.Timeout => fatal("nobody answered your node's question in time: nothing was signed", .{}),
            else => |e| return e,
        };
        switch (answer) {
            .refused => |why| {
                if (std.mem.indexOf(u8, why, "not approved") != null) fatal("not allowed: nothing was signed. git hive signing off stops git asking", .{});
                fatal("Hive's keeper on your node refused to sign: {s}", .{remote.keeperWhy(why)});
            },
            .reply => |r| {
                if (r.payloads.len > 0) return sigOf(r.payloads[0]) orelse fatal("Hive's keeper sent something that isn't a signature: is it older than this helper?", .{});
                if (r.prompts.len == 0) fatal("Hive's keeper on your node didn't answer: is it older than Hive 1.4.0? Open Hive's page once to update it", .{});
                const p = r.prompts[0];
                remote.progress("hive: answer the question (here, or in your node's window)…", .{});
                const chosen = remote.askTerminal(io, p.message, p.labels) orelse "";
                req = try std.fmt.allocPrint(gpa, "answer {d}\n{s}", .{ p.request_id, chosen });
            },
        }
    }
}

fn sigOf(hex: []const u8) ?[64]u8 {
    if (hex.len != 128) return null;
    var out: [64]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return null;
    return out;
}

// ---- git hive signing on|off|status ------------------------------------------------------

const usage = "usage: git hive signing on|off|status [--global]";

pub fn command(gpa: Allocator, io: Io, env: *std.process.Environ.Map, args: []const []const u8) !void {
    if (args.len == 0) fatal("{s}", .{usage});
    var global = false;
    for (args[1..]) |a| {
        if (std.mem.eql(u8, a, "--global")) global = true else fatal("{s}", .{usage});
    }
    const what = args[0];
    if (std.mem.eql(u8, what, "status")) return status(gpa, io, env);
    if (!global and !inRepository(gpa, io)) fatal("this isn't a git repository: git hive signing {s} --global sets it for every repository", .{what});
    if (std.mem.eql(u8, what, "on")) return on(gpa, io, env, global);
    if (std.mem.eql(u8, what, "off")) return off(gpa, io, global);
    fatal("{s}", .{usage});
}

fn inRepository(gpa: Allocator, io: Io) bool {
    const r = programs.run(gpa, io, .{ .argv = &.{ "git", "rev-parse", "--git-dir" } }) catch return false;
    return r.term == .exited and r.term.exited == 0;
}

fn setConfig(gpa: Allocator, io: Io, global: bool, key: []const u8, value: ?[]const u8) !void {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(gpa, &.{ "git", "config" });
    if (global) try argv.append(gpa, "--global");
    if (value) |v| try argv.appendSlice(gpa, &.{ key, v }) else try argv.appendSlice(gpa, &.{ "--unset", key });
    const r = try programs.run(gpa, io, .{ .argv = argv.items });
    // --unset of a key that isn't set exits 5: nothing to do
    if (r.term != .exited or (r.term.exited != 0 and !(value == null and r.term.exited == 5)))
        fatal("git config {s} failed: {s}", .{ key, std.mem.trim(u8, r.stderr, " \r\n") });
}

/// `git config [--global] --get <key>`, from that file only (null: not set there).
fn getConfig(gpa: Allocator, io: Io, global: ?bool, key: []const u8) !?[]const u8 {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(gpa, &.{ "git", "config" });
    if (global) |g| try argv.append(gpa, if (g) "--global" else "--local");
    try argv.appendSlice(gpa, &.{ "--get", key });
    const r = try programs.run(gpa, io, .{ .argv = argv.items });
    const v = remote.trimLine(r.stdout);
    return if (r.term == .exited and r.term.exited == 0 and v.len > 0) v else null;
}

/// This program's own file (git-hive is a link to git-remote-hive, or a copy on Windows):
/// what gpg.ssh.program names, so git runs this program to sign.
fn ownPath(gpa: Allocator, io: Io) ![]const u8 {
    return std.process.executablePathAlloc(io, gpa) catch |err| fatal("can't find this program's file ({t})", .{err});
}

/// "key::ssh-ed25519 <base64>": a literal key, which git writes to the key file it passes.
pub fn signingKeyValue(gpa: Allocator, user: *const records.Key) ![]const u8 {
    return std.fmt.allocPrint(gpa, "key::{s}", .{try sshsig.publicKeyLine(gpa, user)});
}

fn on(gpa: Allocator, io: Io, env: *std.process.Environ.Map, global: bool) !void {
    const kp = try remote.readDeviceKey(gpa, io, env) orelse fatal("this machine isn't paired with your Hive key yet: git hive pair", .{});
    var c = try remote.connectNode(gpa, io, env);
    const user = try remote.pairedKey(&c, gpa, kp) orelse fatal("this machine isn't paired with your Hive key yet: git hive pair", .{});
    // the keeper's grant first, so a commit never waits on the question
    try grant(&c, gpa, io, kp);
    const program = try ownPath(gpa, io);
    try setConfig(gpa, io, global, "gpg.format", "ssh");
    try setConfig(gpa, io, global, "gpg.ssh.program", program);
    try setConfig(gpa, io, global, "user.signingkey", try signingKeyValue(gpa, &user));
    try setConfig(gpa, io, global, "commit.gpgsign", "true");
    var b58: [64]u8 = undefined;
    std.debug.print(
        \\Commits {s} are signed with your Hive key {s} from now on: Hive shows them as Verified.
        \\Tags too when you make them with git tag -s. git hive signing off{s} stops it.
        \\
    , .{ if (global) "in every repository" else "in this repository", freenet.types.encodeBase58(&b58, &user), if (global) " --global" else "" });
}

/// Has the keeper let this device sign commits, asking the user if it hasn't yet.
fn grant(c: *Client, gpa: Allocator, io: Io, kp: std.crypto.sign.Ed25519.KeyPair) !void {
    const was = c.timeout;
    c.timeout = .fromSeconds(answer_s);
    defer c.timeout = was;
    var req: []const u8 = "git-grant";
    while (true) {
        const answer = remote.keeperCall(c, gpa, kp, req) catch |err| switch (err) {
            error.Timeout => fatal("nobody answered your node's question in time: signing isn't on", .{}),
            else => |e| return e,
        };
        switch (answer) {
            .refused => |why| {
                if (std.mem.indexOf(u8, why, "not approved") != null) fatal("not allowed: signing isn't on", .{});
                if (std.mem.indexOf(u8, why, "may only ask") != null) fatal("your node's keeper is older than Hive 1.4.0 and can't sign commits: open Hive's page once to update it", .{});
                fatal("Hive's keeper on your node refused: {s}", .{remote.keeperWhy(why)});
            },
            .reply => |r| {
                if (r.payloads.len > 0) return;
                if (r.prompts.len == 0) fatal("Hive's keeper on your node didn't answer", .{});
                const p = r.prompts[0];
                remote.progress("hive: answer the question (here, or in your node's window)…", .{});
                const chosen = remote.askTerminal(io, p.message, p.labels) orelse "";
                req = try std.fmt.allocPrint(gpa, "answer {d}\n{s}", .{ p.request_id, chosen });
            },
        }
    }
}

/// After `git hive pair` finds this machine paired: offers signing commits too
/// (every repository), on a terminal; else, or when it's on already, a line at most.
pub fn offer(gpa: Allocator, io: Io, env: *std.process.Environ.Map) !void {
    if (try isOurs(gpa, io, null)) return;
    const tty = Io.File.stdin().isTty(io) catch false;
    if (!tty) {
        std.debug.print("To sign your commits with your Hive key too (Verified in Hive): git hive signing on --global\n", .{});
        return;
    }
    const chosen = remote.askTerminal(io, "Sign your commits with your Hive key too? Hive then shows them as Verified, made by you. (git hive signing off --global stops it)", &.{ "Not now", "Sign my commits" }) orelse {
        std.debug.print("Not now. Later: git hive signing on --global (or without --global, in one repository).\n", .{});
        return;
    };
    if (std.mem.eql(u8, chosen, "Sign my commits")) try on(gpa, io, env, true);
}

/// Whether gpg.ssh.program (in that file, or as git sees it with null) is this program.
fn isOurs(gpa: Allocator, io: Io, global: ?bool) !bool {
    const p = try getConfig(gpa, io, global, "gpg.ssh.program") orelse return false;
    const stem = std.fs.path.stem(p);
    return std.mem.eql(u8, stem, "git-remote-hive") or std.mem.eql(u8, stem, "git-hive");
}

fn off(gpa: Allocator, io: Io, global: bool) !void {
    // only what `on` set: another program's signing setup is left alone
    if (!try isOurs(gpa, io, global)) {
        std.debug.print("Signing with Hive isn't on {s}: nothing to change.\n", .{if (global) "globally" else "in this repository"});
        return;
    }
    try setConfig(gpa, io, global, "commit.gpgsign", null);
    try setConfig(gpa, io, global, "gpg.ssh.program", null);
    try setConfig(gpa, io, global, "user.signingkey", null);
    try setConfig(gpa, io, global, "gpg.format", null);
    std.debug.print("Commits {s} aren't signed with your Hive key any more. This machine may still sign until you withdraw it in Hive: Home, Devices tab.\n", .{if (global) "in every repository" else "in this repository"});
}

fn status(gpa: Allocator, io: Io, env: *std.process.Environ.Map) !void {
    const ours = try isOurs(gpa, io, null);
    const gpgsign = try getConfig(gpa, io, null, "commit.gpgsign");
    const format = try getConfig(gpa, io, null, "gpg.format");
    const signing = ours and format != null and std.mem.eql(u8, format.?, "ssh") and gpgsign != null and std.mem.eql(u8, gpgsign.?, "true");
    std.debug.print("{s}\n", .{if (signing) "git signs commits here with your Hive key (git hive sign)." else if (ours) "git is set to sign with Hive here, but commit.gpgsign is off: git commit -S signs one." else "git doesn't sign with Hive here: git hive signing on."});
    const kp = try remote.readDeviceKey(gpa, io, env) orelse {
        std.debug.print("This machine isn't paired with your Hive key: git hive pair.\n", .{});
        return;
    };
    var c = try remote.connectNode(gpa, io, env);
    _ = try remote.pairedKey(&c, gpa, kp) orelse {
        std.debug.print("This machine isn't paired with your Hive key: git hive pair.\n", .{});
        return;
    };
    const granted = switch (try remote.keeperCall(&c, gpa, kp, "git-granted")) {
        .reply => |r| r.payloads.len > 0 and std.mem.eql(u8, r.payloads[0], "yes"),
        .refused => false,
    };
    std.debug.print("{s}\n", .{if (granted) "Your keeper lets this machine sign without asking (withdraw it in Hive: Home, Devices tab)." else "Your keeper asks once before this machine signs."});
}

// ---- tests -----------------------------------------------------------------------------

test "git's signing call, as gpg-interface.c makes it" {
    const lit = try parseSign(&.{ "-n", "git", "-f", "/tmp/.git_signing_key_tmpX", "-U", "/tmp/.git_signing_buffer_tmpY" });
    try std.testing.expectEqualStrings("git", lit.namespace);
    try std.testing.expectEqualStrings("/tmp/.git_signing_key_tmpX", lit.key_file);
    try std.testing.expectEqual(@as(usize, 1), lit.files.len);
    // without -U (a key file), and an older git's order
    const file = try parseSign(&.{ "-f", "k", "-n", "git", "buf" });
    try std.testing.expectEqualStrings("buf", file.files[0]);
    try std.testing.expectError(error.NoFile, parseSign(&.{ "-n", "git", "-f", "k" }));
    try std.testing.expectError(error.NoKey, parseSign(&.{ "-n", "git", "buf" }));
    try std.testing.expectError(error.UnknownOption, parseSign(&.{ "-n", "git", "-f", "k", "-Z", "buf" }));
    try std.testing.expectError(error.MissingValue, parseSign(&.{ "-n", "git", "-f" }));
}

test "the signing key git is given: the Hive key as ssh-ed25519" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const user: records.Key = @splat(0x22);
    const v = try signingKeyValue(a, &user);
    try std.testing.expect(std.mem.startsWith(u8, v, "key::ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"));
    // git writes it to the key file without "key::"; that's what's read back
    try std.testing.expectEqualSlices(u8, &user, &sshsig.parsePublicKeyLine(a, v["key::".len..]).?);
}
