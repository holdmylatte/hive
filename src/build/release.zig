//! release: checks the built modules against release/hashes.txt and writes
//! versions.js for the page. Run by `zig build` (as in freenet-coin).
//!
//!     release (release|test) <hashes.txt> <versions.js> meadow-owner:<hex> app-version:<x.y.z> <name>=<module.wasm>... [params.<name>=<params.bin>]
//!     release helper <hashes.txt> <out> hive=<hive.wasm> comb=<comb.wasm>
//!
//! A module given with its params (`tools`, HV-64) is checked by its contract
//! instance id, BLAKE3(code hash ‖ params), not its code hash. Since HV-102
//! the git helper's files are signed with a key of their own into
//! freenet-zig's web container, so `tools` is that container with the tools
//! key: the address the install line names, the same for every release. It
//! changes only with the key or the container, and installed helpers would
//! no longer find their updates. What the files are is `tools-archive`, a
//! BLAKE3 of the signed archive (the binaries, install scripts, helper.txt,
//! download page), which the signature's release number doesn't change: a
//! helper fix is a new `tools-archive` line.
//!
//! `helper` writes the git helper's copy of hashes.txt (HV-64): only the
//! hive and comb lines it reads (`olderCodes`, src/helper/remote.zig), without
//! notes and comments, and without a line naming the code this build makes
//! (the helper skips its own code anyway). So the helper's bytes, and with
//! them the tools id, don't change with a `tools` line, another module's
//! line, a comment, or the release step that adds this build's own
//! `current hive` and `current comb` lines.
//!
//! A module's Freenet key hashes its Wasm, so a changed module is a new
//! contract or delegate: hives and pushes at new addresses, a keeper with
//! empty secrets (DESIGN.md, "Releases"). hashes.txt records each module's
//! code hash as released (`current <module> <hash>`) and earlier releases'
//! (`previous <module> <hash> <note>`, newest first).
//!
//! A release build (`zig build -Drelease`) fails when a module doesn't match
//! its `current` line, and says what the change means, so no release changes
//! an address or a key by accident. A test build doesn't check.
//!
//! `meadow-owner:<key>` is the public meadow's owner key (HV-63, build.zig
//! `-Dmeadow-owner`; hex, or base58 as the page's "Copy your key" gives it),
//! written to versions.js in hex for the page. A release refuses the test
//! owner (`test_meadow_owner`), whose seed is known.
//!
//! `app-version:<x.y.z>` is Hive's version as people see it (HV-68), from
//! build.zig.zon's `.version`: written to versions.js as `HIVE_APP_VERSION`,
//! with `-dev` after it in a test build, for the header's pill. Only the
//! page reads it: no module, and not the git helper or its download page,
//! so a new version changes no line of hashes.txt. It has nothing to do with
//! the site's release number (`-Dsite-version`), which only has to rise.
//!
//! versions.js lists, per module, the released hashes, newest first: the
//! current one, then the previous ones. The page finds what they made with
//! them (a keeper holding the user's key; hives and pushes at older
//! addresses) and skips its own module's hash. So a test build whose keeper
//! isn't the released one takes the key over from the released one, the way
//! the next release will.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Blake3 = std.crypto.hash.Blake3;

const Hex = [64]u8;
/// The public meadow's owner in test builds: the key of the seed 0x4d × 32,
/// which tests restore to act as the owner. Never a release's (HV-63).
pub const test_meadow_owner = "62a611b472d89b0e5fc93c069b9f700b4c552d55bc0e87b56008ef17b6b2bebe";
const modules = [_][]const u8{ "keeper", "hive", "comb", "buzz", "profile", "honey", "meadow", "buzz-thread", "buzz-index", "meadow-shard", "chunk", "ci", "ci-board", "ci-wanted", "source", "tools", "tools-archive", "site" };
/// The modules versions.js lists: what earlier releases made that the page
/// reads (`chunk`, HV-112: a chunked push's pieces, should its contract ever
/// change; `ci`, HV-123: runners' results; `ci-board`, HV-130: a repository's
/// open runners; `ci-wanted`, HV-130: the "CI wanted" board's posts). Not `source` (HV-104: an archive is made again from its tag, at the
/// new address), `tools` or `tools-archive` (nothing reads an earlier helper) or `site`.
const versioned = modules[0..14];

const Registry = struct {
    current: std.StringArrayHashMapUnmanaged(Hex) = .empty,
    /// Per module, newest first, as in the file.
    previous: std.StringArrayHashMapUnmanaged(std.ArrayList(Hex)) = .empty,
};

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    const helper = args.len >= 2 and std.mem.eql(u8, args[1], "helper");
    if (args.len < 5 or !(helper or std.mem.eql(u8, args[1], "release") or std.mem.eql(u8, args[1], "test"))) {
        std.debug.print("usage: release (release|test) <hashes.txt> <versions.js> meadow-owner:<hex> app-version:<x.y.z> <name>=<module.wasm>... [params.<name>=<params.bin>]\n" ++
            "       release helper <hashes.txt> <out> hive=<hive.wasm> comb=<comb.wasm>\n", .{});
        return error.InvalidArgs;
    }
    const release = std.mem.eql(u8, args[1], "release");
    const registry_path = args[2];
    const text = try Io.Dir.cwd().readFileAlloc(init.io, registry_path, arena, .limited(1024 * 1024));
    const reg = parse(arena, text) catch |err| {
        std.debug.print("{s}: {t}\n", .{ registry_path, err });
        std.process.exit(1);
    };

    // name=<module.wasm> and params.<name>=<params.bin>, in any order
    var built_names: std.ArrayList([]const u8) = .empty;
    var wasms: std.ArrayList([]const u8) = .empty;
    var params: std.StringArrayHashMapUnmanaged([]const u8) = .empty;
    // HV-160: frozen.<module>=<wasm>: an earlier release's code built again from a frozen copy
    // (src/contracts/index_v1.zig), which must stay byte for byte that release's
    var frozen: std.StringArrayHashMapUnmanaged([]const u8) = .empty;
    var meadow_owner: ?[]const u8 = null;
    var app_version: ?[]const u8 = null;
    for (args[4..]) |arg| {
        if (std.mem.startsWith(u8, arg, "meadow-owner:")) {
            meadow_owner = arg["meadow-owner:".len..];
            continue;
        }
        if (std.mem.startsWith(u8, arg, "app-version:")) {
            app_version = arg["app-version:".len..];
            continue;
        }
        const eq = std.mem.indexOfScalar(u8, arg, '=') orelse return error.InvalidArgs;
        const data = try Io.Dir.cwd().readFileAlloc(init.io, arg[eq + 1 ..], arena, .limited(64 * 1024 * 1024));
        if (std.mem.startsWith(u8, arg[0..eq], "params.")) {
            try params.put(arena, arg["params.".len..eq], data);
        } else if (std.mem.startsWith(u8, arg[0..eq], "frozen.")) {
            try frozen.put(arena, arg["frozen.".len..eq], data);
        } else {
            try built_names.append(arena, arg[0..eq]);
            try wasms.append(arena, data);
        }
    }

    if (helper) {
        var hive: ?Hex = null;
        var comb: ?Hex = null;
        for (built_names.items, wasms.items) |name, wasm| {
            if (std.mem.eql(u8, name, "hive")) hive = codeHash(wasm) else if (std.mem.eql(u8, name, "comb")) comb = codeHash(wasm) else return error.InvalidArgs;
        }
        const out = try helperHashes(arena, text, hive orelse return error.InvalidArgs, comb orelse return error.InvalidArgs);
        try Io.Dir.cwd().writeFile(init.io, .{ .sub_path = args[3], .data = out });
        return;
    }

    var ok = true;
    const owner_buf = ownerHex(meadow_owner orelse return error.InvalidArgs) catch {
        std.debug.print("-Dmeadow-owner: the public meadow's owner key, as the page's \"Copy your key\" gives it (base58) or in hex\n", .{});
        std.process.exit(1);
    };
    const owner: []const u8 = &owner_buf;
    const shown = appVersion(arena, app_version orelse return error.InvalidArgs, release) catch {
        std.debug.print("build.zig.zon's .version: digits and dots, as 1.0.1 (HV-68)\n", .{});
        std.process.exit(1);
    };
    if (release and std.mem.eql(u8, owner, test_meadow_owner)) {
        std.debug.print("\nThe public meadow's owner is the test key, whose seed anyone can read. Build the release with\n" ++
            "-Dmeadow-owner=<the dedicated owner identity's key, from \"Copy your key\"> (HV-63; tasks/HV-26).\n", .{});
        ok = false;
    }
    // HV-160: a frozen copy is one of its module's released codes, or the page and the helper write
    // to an instance no earlier release reads
    if (release) for (frozen.keys(), frozen.values()) |name, wasm| {
        const built = codeHash(wasm);
        const listed = (if (reg.current.get(name)) |c_| std.mem.eql(u8, &c_, &built) else false) or listedPrevious(reg, name, built);
        if (!listed) {
            std.debug.print("\nThe frozen copy of an earlier {s} built {s}, which release/hashes.txt lists as no released {s}.\n" ++
                "It must stay byte for byte that release's code (src/contracts/index_v1.zig for buzz-index): undo what changed it.\n", .{ name, &built, name });
            ok = false;
        }
    };
    const names = built_names.items;
    for (built_names.items, wasms.items) |name, wasm| {
        const built = if (params.get(name)) |p| instanceId(wasm, p) else codeHash(wasm);
        const released = reg.current.get(name);
        if (released != null and std.mem.eql(u8, &built, &released.?)) continue;
        if (!release) continue; // a test build: silent (Zig shows any output as a failed step)
        if (released) |r| {
            if (listedPrevious(reg, name, r)) {
                // HV-138: the released hash is a previous line already
                std.debug.print("\n{s} changed: built {s}, released {s}, already a `previous {s}` line.\n" ++
                    "Replace the `current {s}` line with `current {s} {s}`.\n", .{ name, &built, &r, name, name, name, &built });
            } else std.debug.print("\n{s} changed: built {s}, released {s}.\n{s}\n", .{ name, &built, &r, meaning(name) });
        } else {
            std.debug.print("{s}: no `current {s}` line. Add `current {s} {s}`.\n", .{ registry_path, name, name, &built });
        }
        ok = false;
    }
    for (reg.current.keys()) |name| {
        for (names) |n| {
            if (std.mem.eql(u8, n, name)) break;
        } else {
            std.debug.print("{s}: `current {s}` names no module of this build.\n", .{ registry_path, name });
            ok = false;
        }
    }
    // HV-138: a released keeper, hive or comb stays listed, or its users'
    // keys, hives and pushes are lost to the page. Every such line the file
    // ever held in git was a release's; a test build doesn't ask git.
    if (release) if (try hashesHistory(arena, init.io, registry_path)) |history| {
        for (try forgotten(arena, history, reg)) |f| {
            std.debug.print("\n{s}: {s} {s} was released (git log -p {s}) and is no longer listed.\n" ++
                "Add `previous {s} {s} <the release that made it>` above the older previous {s} lines.\n", .{ registry_path, f.name, &f.hash, registry_path, f.name, &f.hash, f.name });
            ok = false;
        }
    };
    if (!ok) {
        std.debug.print("\nEdit {s} (see DESIGN.md, \"Releases\"), then build again.\n", .{registry_path});
        std.process.exit(1);
    }

    var out: Io.Writer.Allocating = .init(arena);
    const w = &out.writer;
    try w.writeAll(
        \\// Generated by src/build/release.zig from release/hashes.txt: each module's
        \\// released code hashes (hex), newest first. The page finds what they made
        \\// with them: a keeper holding the user's key, hives and pushes at older
        \\// addresses (model.js; DESIGN.md, "Releases").
        \\"use strict";
        \\
        \\const HIVE_VERSIONS = {
        \\
    );
    for (versioned) |name| {
        var list: std.ArrayList(Hex) = .empty;
        if (reg.current.get(name)) |c| try list.append(arena, c);
        if (reg.previous.get(name)) |p| for (p.items) |h| {
            for (list.items) |seen| {
                if (std.mem.eql(u8, &seen, &h)) break;
            } else try list.append(arena, h);
        };
        // "buzz-thread" isn't a bare JavaScript name: quoted
        if (std.mem.indexOfScalar(u8, name, '-') != null) try w.print("  \"{s}\": [", .{name}) else try w.print("  {s}: [", .{name});
        for (list.items, 0..) |h, i| try w.print("{s}\"{s}\"", .{ if (i > 0) ", " else "", &h });
        try w.writeAll("],\n");
    }
    try w.writeAll("};\n");
    try w.print("\n// The public meadow's owner (HV-63, build.zig -Dmeadow-owner).\nconst HIVE_MEADOW_OWNER = \"{s}\";\n", .{owner});
    try w.print("\n// Hive's version (HV-68, build.zig.zon), for the header's pill; -dev in a test build.\nconst HIVE_APP_VERSION = \"{s}\";\n", .{shown});
    try Io.Dir.cwd().writeFile(init.io, .{ .sub_path = args[3], .data = out.written() });
}

/// Hive's version as the page shows it (HV-68): build.zig.zon's `.version`
/// (numbers and dots, as 1.0.1), with `-dev` after it unless this is a release.
pub fn appVersion(gpa: Allocator, text: []const u8, release: bool) error{ InvalidVersion, OutOfMemory }![]const u8 {
    if (text.len == 0 or text.len > 32 or text[0] == '.' or text[text.len - 1] == '.') return error.InvalidVersion;
    for (text) |c| if (!std.ascii.isDigit(c) and c != '.') return error.InvalidVersion;
    return if (release) text else std.mem.concat(gpa, u8, &.{ text, "-dev" });
}

/// The meadow owner's key as 64 lowercase hex: given in hex, or in base58 as
/// the page shows keys ("Copy your key").
pub fn ownerHex(text: []const u8) error{InvalidKey}!Hex {
    var key: [32]u8 = undefined;
    if (text.len == 64) {
        _ = std.fmt.hexToBytes(&key, text) catch return error.InvalidKey;
    } else {
        key = try base58Key(text);
    }
    return std.fmt.bytesToHex(key, .lower);
}

fn base58Key(text: []const u8) error{InvalidKey}![32]u8 {
    const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if (text.len == 0 or text.len > 50) return error.InvalidKey;
    var n: [40]u8 = @splat(0); // big-endian, with room to spot overflow
    for (text) |ch| {
        var carry: u32 = @intCast(std.mem.indexOfScalar(u8, alphabet, ch) orelse return error.InvalidKey);
        var i: usize = n.len;
        while (i > 0) {
            i -= 1;
            carry += @as(u32, n[i]) * 58;
            n[i] = @truncate(carry);
            carry >>= 8;
        }
        if (carry != 0) return error.InvalidKey;
    }
    var zeros: usize = 0; // leading '1's are leading zero bytes
    while (zeros < text.len and text[zeros] == '1') zeros += 1;
    var first: usize = 0;
    while (first < n.len and n[first] == 0) first += 1;
    if (n.len - first + zeros != 32) return error.InvalidKey;
    var out: [32]u8 = @splat(0);
    @memcpy(out[zeros..], n[first..]);
    return out;
}

/// What a changed module means for the people using Hive.
fn meaning(name: []const u8) []const u8 {
    const eq = std.mem.eql;
    if (eq(u8, name, "keeper")) return
    \\The keeper delegate is new, with empty secrets. Its users' keys carry over only
    \\from keepers listed in hashes.txt: turn the `current keeper` line into
    \\`previous keeper <released hash> <note>` above the older ones, and add
    \\`current keeper <built hash>`.
    ;
    if (eq(u8, name, "tools")) return
    \\The git helper's address changed: the tools key (hive-tools-production) or
    \\freenet-zig's web container. It's what every install line names, and where
    \\installed helpers look for updates (git hive update, HV-102): at a new address
    \\they never find another one. Build with the same key and container. Only the
    \\first release with a fixed address (HV-102) replaces this line: then put
    \\`current tools <built id>`.
    ;
    if (eq(u8, name, "tools-archive")) return
    \\The git helper's files changed: a helper binary (its code, the code it embeds,
    \\the Zig version), an install script, helper.txt (the version) or the download
    \\page. A release that means to ship a new helper publishes it with the site
    \\(zig build publish), and installed helpers get it with git hive update:
    \\replace the line with `current tools-archive <built hash>`. If it wasn't meant
    \\to change, find what did (a toolchain change makes other binaries).
    ;
    if (eq(u8, name, "site")) return
    \\The web container (from freenet-zig) changed, so the app gets a new id and the
    \\keeper a new key even if its code didn't change; the earlier keepers refuse the
    \\new page, so keys don't carry over (only by backup and restore). Undo the
    \\freenet-zig or Zig change.
    ;
    return
    \\This contract's instances get new addresses: this build no longer sees the
    \\existing ones directly. The page finds them through the hashes.txt lines and
    \\offers to move them, if the new contract accepts their states (DESIGN.md,
    \\"Releases": the migration recipe). If that is the plan, turn the `current` line
    \\into `previous <module> <released hash> <note>` above the older ones, and add
    \\`current <module> <built hash>`.
    ;
}

/// The modules whose earlier releases the page must keep finding: a keeper
/// holds the user's key, hives and pushes live at their code's address
/// (HV-138). The other contracts' lines could change before a page first
/// wrote them (HV-73, HV-77), so their history isn't all released.
const kept_modules = [_][]const u8{ "keeper", "hive", "comb" };

const Forgotten = struct { name: []const u8, hash: Hex };

fn listedPrevious(reg: Registry, name: []const u8, hash: Hex) bool {
    const p = reg.previous.get(name) orelse return false;
    for (p.items) |h| if (std.mem.eql(u8, &h, &hash)) return true;
    return false;
}

/// The keeper, hive and comb hashes that `git log -p` shows ever added to
/// hashes.txt (each a release's, as only releases go in) and that the file
/// now lists neither as `current` nor as `previous`, in history's order.
pub fn forgotten(arena: Allocator, history: []const u8, reg: Registry) ![]const Forgotten {
    var out: std.ArrayList(Forgotten) = .empty;
    var lines = std.mem.splitScalar(u8, history, '\n');
    while (lines.next()) |raw| {
        if (raw.len < 2 or raw[0] != '+' or raw[1] == '+') continue; // added lines, not the "+++ b/" header
        var words = std.mem.tokenizeAny(u8, std.mem.trim(u8, raw[1..], " \t\r"), " \t");
        const kind = words.next() orelse continue;
        if (!std.mem.eql(u8, kind, "current") and !std.mem.eql(u8, kind, "previous")) continue;
        const name = words.next() orelse continue;
        const module = for (kept_modules) |m| {
            if (std.mem.eql(u8, m, name)) break m;
        } else continue;
        const hash = parseHash(words.next() orelse continue) catch continue;
        if (reg.current.get(module)) |c| if (std.mem.eql(u8, &c, &hash)) continue;
        if (listedPrevious(reg, module, hash)) continue;
        for (out.items) |f| {
            if (std.mem.eql(u8, f.name, module) and std.mem.eql(u8, &f.hash, &hash)) break;
        } else try out.append(arena, .{ .name = module, .hash = hash });
    }
    return out.items;
}

/// `git log -p` of hashes.txt, from the folder holding it; null when there is
/// no git or no history (a source archive), where the check can't be made.
fn hashesHistory(arena: Allocator, io: Io, registry_path: []const u8) !?[]const u8 {
    const dir = std.fs.path.dirname(registry_path) orelse ".";
    const base = std.fs.path.basename(registry_path);
    const r = std.process.run(arena, io, .{
        .argv = &.{ "git", "log", "-p", "--format=", "--no-color", "--no-ext-diff", "--", base },
        .cwd = .{ .path = dir },
    }) catch return null;
    if (!r.term.success() or r.stdout.len == 0) return null;
    return r.stdout;
}

fn codeHash(wasm: []const u8) Hex {
    var h: [32]u8 = undefined;
    Blake3.hash(wasm, &h, .{});
    return std.fmt.bytesToHex(h, .lower);
}

/// A contract's instance id: BLAKE3(code hash ‖ params), as Freenet (and
/// freenet-zig's `contractInstanceId`) derive it.
fn instanceId(wasm: []const u8, params: []const u8) Hex {
    var code: [32]u8 = undefined;
    Blake3.hash(wasm, &code, .{});
    var h = Blake3.init(.{});
    h.update(&code);
    h.update(params);
    var id: [32]u8 = undefined;
    h.final(&id);
    return std.fmt.bytesToHex(id, .lower);
}

/// The git helper's copy of hashes.txt: the `current` and `previous` hive
/// and comb lines, in order, as `<kind> <module> <hash>`, leaving out those
/// naming the code this build makes (`hive`, `comb`). Nothing else in the
/// file reaches the helper.
fn helperHashes(arena: Allocator, text: []const u8, hive: Hex, comb: Hex) ![]const u8 {
    var out: Io.Writer.Allocating = .init(arena);
    const w = &out.writer;
    try w.writeAll("# release/hashes.txt's hive and comb lines, for the git helper (build.zig)\n");
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        var words = std.mem.tokenizeAny(u8, line, " \t");
        const kind = words.next().?;
        const name = words.next() orelse continue;
        const hash = words.next() orelse continue;
        const own = if (std.mem.eql(u8, name, "hive")) &hive else if (std.mem.eql(u8, name, "comb")) &comb else continue;
        if (std.mem.eql(u8, hash, own)) continue;
        try w.print("{s} {s} {s}\n", .{ kind, name, hash });
    }
    return out.written();
}

fn parseHash(word: []const u8) error{BadHash}!Hex {
    if (word.len != 64) return error.BadHash;
    for (word) |c| if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return error.BadHash;
    return word[0..64].*;
}

fn knownModule(name: []const u8) bool {
    for (modules) |m| if (std.mem.eql(u8, m, name)) return true;
    return false;
}

fn parse(arena: Allocator, text: []const u8) !Registry {
    var reg: Registry = .{};
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = std.mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;
        var words = std.mem.tokenizeAny(u8, line, " \t");
        const kind = words.next().?;
        const name = words.next() orelse return error.BadLine;
        if (!knownModule(name)) return error.UnknownModule;
        const hash = try parseHash(words.next() orelse return error.BadLine);
        if (std.mem.eql(u8, kind, "current")) {
            if (words.next() != null) return error.BadLine;
            const gop = try reg.current.getOrPut(arena, name);
            if (gop.found_existing) return error.TwoCurrentLines;
            gop.value_ptr.* = hash;
        } else if (std.mem.eql(u8, kind, "previous")) {
            if (std.mem.eql(u8, name, "site")) return error.PreviousSite; // keys can't cross a site change
            if (std.mem.eql(u8, name, "tools") or std.mem.eql(u8, name, "tools-archive")) return error.PreviousTools; // nothing reads an earlier helper
            const gop = try reg.previous.getOrPut(arena, name);
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            try gop.value_ptr.append(arena, hash); // the rest of the line is a note
        } else return error.BadLine;
    }
    return reg;
}

const test_hive = "1111111111111111111111111111111111111111111111111111111111111111";
const test_comb = "2222222222222222222222222222222222222222222222222222222222222222";

test "the helper's copy: hive and comb lines only, without its own code" {
    const a = std.testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(a);
    defer arena.deinit();
    const text =
        \\# a comment
        \\current keeper aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        \\current hive 1111111111111111111111111111111111111111111111111111111111111111
        \\previous hive 3333333333333333333333333333333333333333333333333333333333333333 the first release
        \\current comb 4444444444444444444444444444444444444444444444444444444444444444
        \\current tools 5555555555555555555555555555555555555555555555555555555555555555
        \\
    ;
    const out = try helperHashes(arena.allocator(), text, test_hive.*, test_comb.*);
    try std.testing.expectEqualStrings(
        \\# release/hashes.txt's hive and comb lines, for the git helper (build.zig)
        \\previous hive 3333333333333333333333333333333333333333333333333333333333333333
        \\current comb 4444444444444444444444444444444444444444444444444444444444444444
        \\
    , out);
}

test "the helper's copy doesn't change with tools lines, other modules, comments, notes or its own lines" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const base = "previous hive 3333333333333333333333333333333333333333333333333333333333333333 note\n";
    const want = try helperHashes(a, base, test_hive.*, test_comb.*);
    for ([_][]const u8{
        base ++ "current tools 5555555555555555555555555555555555555555555555555555555555555555\n",
        base ++ "current tools 6666666666666666666666666666666666666666666666666666666666666666\n",
        "# the release\n" ++ base ++ "current site 7777777777777777777777777777777777777777777777777777777777777777\n",
        "previous hive 3333333333333333333333333333333333333333333333333333333333333333 another note\n",
        base ++ "current hive " ++ test_hive ++ "\ncurrent comb " ++ test_comb ++ "\n",
    }) |text| try std.testing.expectEqualStrings(want, try helperHashes(a, text, test_hive.*, test_comb.*));
}

test "tools: checked by its instance id; no previous line" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const reg = try parse(a, "current tools 5555555555555555555555555555555555555555555555555555555555555555\n");
    try std.testing.expect(reg.current.get("tools") != null);
    try std.testing.expectError(error.PreviousTools, parse(a, "previous tools 5555555555555555555555555555555555555555555555555555555555555555 x\n"));
    try std.testing.expectError(error.PreviousTools, parse(a, "previous tools-archive 5555555555555555555555555555555555555555555555555555555555555555 x\n"));
    const reg2 = try parse(a, "current tools-archive 6666666666666666666666666666666666666666666666666666666666666666\n");
    try std.testing.expect(reg2.current.get("tools-archive") != null);
    // the id is BLAKE3(code hash ‖ params), not the code hash
    const wasm = "\x00asm";
    try std.testing.expect(!std.mem.eql(u8, &instanceId(wasm, "p"), &codeHash(wasm)));
    try std.testing.expect(!std.mem.eql(u8, &instanceId(wasm, "p"), &instanceId(wasm, "q")));
}

test "HV-138: a released keeper, hive or comb that's no longer listed is named" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const k1 = "1111111111111111111111111111111111111111111111111111111111111111";
    const k2 = "2222222222222222222222222222222222222222222222222222222222222222";
    const k3 = "3333333333333333333333333333333333333333333333333333333333333333";
    const c1 = "4444444444444444444444444444444444444444444444444444444444444444";
    const b1 = "5555555555555555555555555555555555555555555555555555555555555555";
    // newest commit first, as git log shows it
    const history = "diff --git a/release/hashes.txt b/release/hashes.txt\n" ++
        "--- a/release/hashes.txt\n+++ b/release/hashes.txt\n" ++
        "-current keeper " ++ k1 ++ "\n+current keeper " ++ k2 ++ "\n+previous keeper " ++ k1 ++ " 1.0\n" ++
        "+current buzz-thread " ++ b1 ++ "\n" ++
        "--- /dev/null\n+++ b/release/hashes.txt\n+# a comment\n+current keeper " ++ k1 ++ "\n+current comb " ++ c1 ++ "\n";

    // the keeper's released hash kept as a previous line: nothing forgotten
    const ok_reg = try parse(a, "current keeper " ++ k3 ++ "\nprevious keeper " ++ k2 ++ " 1.1\nprevious keeper " ++ k1 ++ " 1.0\ncurrent comb " ++ c1 ++ "\n");
    try std.testing.expectEqual(0, (try forgotten(a, history, ok_reg)).len);

    // the current keeper line replaced, its released hash dropped: named
    const replaced = try parse(a, "current keeper " ++ k3 ++ "\nprevious keeper " ++ k1 ++ " 1.0\ncurrent comb " ++ c1 ++ "\n");
    const f = try forgotten(a, history, replaced);
    try std.testing.expectEqual(1, f.len);
    try std.testing.expectEqualStrings("keeper", f[0].name);
    try std.testing.expectEqualStrings(k2, &f[0].hash);

    // a comb gone too, each named once; other modules' lines (HV-73's
    // buzz-thread changed before release) aren't asked for
    const both = try parse(a, "current keeper " ++ k3 ++ "\n");
    const g = try forgotten(a, history, both);
    try std.testing.expectEqual(3, g.len);
    try std.testing.expectEqualStrings("comb", g[2].name);
}

test "HV-138: 1.2.0's keeper is listed as a previous keeper" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const reg = try parse(a, @embedFile("hashes.txt"));
    const released_1_2_0 = "3703a70dd62f30ce31c0fc722af8082dfad512b4e1ee2c4a43e41b400da165e4";
    try std.testing.expect(listedPrevious(reg, "keeper", released_1_2_0.*));
}

test "the test meadow owner is the key of the seed 0x4d × 32 (build.zig has the same)" {
    const kp = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x4d));
    try std.testing.expectEqualStrings(test_meadow_owner, &std.fmt.bytesToHex(kp.public_key.toBytes(), .lower));
}

test "the meadow owner in hex or base58" {
    const hex = "62a611b472d89b0e5fc93c069b9f700b4c552d55bc0e87b56008ef17b6b2bebe";
    try std.testing.expectEqualStrings(hex, &try ownerHex(hex));
    // base58 of the same key, as the page shows it
    var key: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&key, hex);
    try std.testing.expectEqualStrings(hex, &try ownerHex(try encodeBase58(&key)));
    try std.testing.expectError(error.InvalidKey, ownerHex("zz"));
    try std.testing.expectError(error.InvalidKey, ownerHex("0OIl"));
}

/// For the test: base58 the way the page writes keys.
fn encodeBase58(key: *const [32]u8) ![]const u8 {
    const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const S = struct {
        var out: [64]u8 = undefined;
    };
    var digits: [64]u8 = @splat(0);
    var len: usize = 0;
    for (key) |byte| {
        var carry: u32 = byte;
        for (digits[0..len]) |*d| {
            carry += @as(u32, d.*) << 8;
            d.* = @intCast(carry % 58);
            carry /= 58;
        }
        while (carry > 0) : (carry /= 58) {
            digits[len] = @intCast(carry % 58);
            len += 1;
        }
    }
    var zeros: usize = 0;
    while (zeros < key.len and key[zeros] == 0) zeros += 1;
    var n: usize = 0;
    for (0..zeros) |_| {
        S.out[n] = '1';
        n += 1;
    }
    var i = len;
    while (i > 0) {
        i -= 1;
        S.out[n] = alphabet[digits[i]];
        n += 1;
    }
    return S.out[0..n];
}

test "the version: build.zig.zon's, -dev in a test build, numbers and dots only (HV-68)" {
    const a = std.testing.allocator;
    try std.testing.expectEqualStrings("1.0.1", try appVersion(a, "1.0.1", true));
    const dev = try appVersion(a, "1.0.1", false);
    defer a.free(dev);
    try std.testing.expectEqualStrings("1.0.1-dev", dev);
    for ([_][]const u8{ "", "1.0.1\"", "v1.0", ".1", "1.", "1.0.1-rc1", "1 0" }) |bad| try std.testing.expectError(error.InvalidVersion, appVersion(a, bad, true));
}
