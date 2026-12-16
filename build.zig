//! Hive. See DESIGN.md for the parts and phases.

const std = @import("std");
const freenet = @import("freenet");
/// HV-161: `-Dmeadow-owner` in one spelling (src/build/release.zig uses it too).
const ownerkey = @import("src/build/ownerkey.zig");

/// src/build/release.zig `test_meadow_owner`: the public meadow's owner in test builds (HV-63).
const release_tool_test_owner = "62a611b472d89b0e5fc93c069b9f700b4c552d55bc0e87b56008ef17b6b2bebe";

/// Hive's own modules (HV-105): src/ is sorted into folders (contracts/,
/// shared/, keeper/, helper/, build/), and a Zig file may only import files
/// under its own module's folder, so every file that others import is a module
/// of its own, imported by name (`@import("records")`). Each entry names the
/// modules it imports, dependencies first. They have no target or optimize
/// mode of their own: they take the importing build's (Wasm for a contract,
/// the host for a tool), so a contract's code is what it was with plain files.
const Source = struct { name: []const u8, path: []const u8, deps: []const []const u8 = &.{} };
const sources = [_]Source{
    .{ .name = "ed25519", .path = "src/shared/ed25519/verify.zig" },
    .{ .name = "testdata", .path = "src/shared/testdata/testdata.zig" },
    .{ .name = "records", .path = "src/shared/records.zig", .deps = &.{"ed25519"} },
    .{ .name = "archive", .path = "src/shared/archive.zig", .deps = &.{"freenet"} },
    .{ .name = "packindex", .path = "src/shared/packindex.zig", .deps = &.{"testdata"} },
    .{ .name = "buzzlines", .path = "src/contracts/buzzlines.zig", .deps = &.{ "freenet", "records", "ed25519" } },
    .{ .name = "hive", .path = "src/contracts/hive.zig", .deps = &.{ "freenet", "records" } },
    .{ .name = "comb", .path = "src/contracts/comb.zig", .deps = &.{ "freenet", "archive", "packindex", "testdata" } },
    // HV-112: a chunk's state and a chunked push's manifest; `comb` and `testdata` for its tests only
    .{ .name = "chunks", .path = "src/shared/chunks.zig", .deps = &.{ "freenet", "archive", "packindex", "testdata", "comb" } },
    .{ .name = "chunk_contract", .path = "src/contracts/chunk.zig", .deps = &.{ "freenet", "chunks" } },
    .{ .name = "parity", .path = "src/shared/parity.zig", .deps = &.{ "freenet", "chunks" } },
    .{ .name = "buzz", .path = "src/contracts/buzz.zig", .deps = &.{ "freenet", "records", "ed25519" } },
    .{ .name = "thread", .path = "src/contracts/thread.zig", .deps = &.{ "freenet", "records", "buzzlines", "buzz" } },
    .{ .name = "index", .path = "src/contracts/index.zig", .deps = &.{ "freenet", "records", "buzzlines", "buzz" } },
    .{ .name = "index_v1", .path = "src/contracts/index_v1.zig", .deps = &.{ "freenet", "records", "buzzlines", "buzz" } },
    .{ .name = "profile", .path = "src/contracts/profile.zig", .deps = &.{ "freenet", "records", "ed25519" } },
    .{ .name = "honey", .path = "src/contracts/honey.zig", .deps = &.{ "freenet", "records", "ed25519" } },
    .{ .name = "meadow", .path = "src/contracts/meadow.zig", .deps = &.{ "freenet", "records", "ed25519" } },
    .{ .name = "meadow_shard", .path = "src/contracts/meadow_shard.zig", .deps = &.{ "freenet", "records", "ed25519", "meadow" } },
    .{ .name = "tools", .path = "src/shared/tools.zig", .deps = &.{"archive"} },
    // HV-170: contract code the helper and runner embed xz-compressed (`freenet` for its test)
    .{ .name = "wasmxz", .path = "src/shared/wasmxz.zig", .deps = &.{"freenet"} },
    .{ .name = "source", .path = "src/shared/source.zig", .deps = &.{ "freenet", "archive" } },
    .{ .name = "source_contract", .path = "src/contracts/source.zig", .deps = &.{ "freenet", "source" } },
    // HV-122: CI's job file, `.hive/ci` (web/ci.js is its twin)
    .{ .name = "ci", .path = "src/shared/ci.zig" },
    // HV-123: CI's results, one `ci` contract per repository and runner (web/ci.js HiveCI.runs is its twin)
    .{ .name = "runs", .path = "src/shared/runs.zig", .deps = &.{ "records", "ed25519" } },
    .{ .name = "ci_contract", .path = "src/contracts/ci.zig", .deps = &.{ "freenet", "runs", "records" } },
    // HV-190: a run's job spec, its hash and signed certificates, in an attestation chunk (web/ci.js HiveCI.attest is its twin)
    .{ .name = "attest", .path = "src/shared/attest.zig", .deps = &.{ "records", "ed25519", "ci" } },
    // HV-191: the merge policy, `.hive/policy` (web/policy.js is its twin)
    .{ .name = "policy", .path = "src/shared/policy.zig" },
    // HV-191 step 3a: approvals, seals and overrides, one `seal` contract per repository and keeper (web/seals.js is its twin);
    // checking a seal and its evidence apart, so the contract's code doesn't move with it
    .{ .name = "seals", .path = "src/shared/seals.zig", .deps = &.{ "records", "ed25519" } },
    .{ .name = "seal_contract", .path = "src/contracts/seal.zig", .deps = &.{ "freenet", "seals", "records" } },
    .{ .name = "sealcheck", .path = "src/shared/sealcheck.zig", .deps = &.{ "records", "runs", "seals", "policy", "profile", "chunks" } },
    // HV-191 step 4: the accepted tip of guarded branches (web/accepted.js is its twin): the git helper, MCP and hive-runner
    .{ .name = "accepted", .path = "src/shared/accepted.zig", .deps = &.{ "freenet", "records", "hive", "policy", "seals", "sealcheck", "runs", "ci", "ed25519" } },
    // HV-130: a repository's board of open runners, one `ci-board` contract per repository (web/ciboard.js is its twin)
    .{ .name = "ciboard", .path = "src/shared/ciboard.zig", .deps = &.{ "records", "ed25519" } },
    .{ .name = "ci_board_contract", .path = "src/contracts/ci_board.zig", .deps = &.{ "freenet", "ciboard", "records" } },
    // HV-130: the "CI wanted" board, sharded by period, where repositories ask open runners for help (web/ciwanted.js is its twin)
    .{ .name = "ciwanted", .path = "src/shared/ciwanted.zig", .deps = &.{ "records", "ed25519", "ciboard" } },
    .{ .name = "ci_wanted_contract", .path = "src/contracts/ci_wanted.zig", .deps = &.{ "freenet", "ciwanted", "records" } },
    // HV-130: the exchange's rules: when a stranger's result counts, a runner's score, minutes (web/exchange.js is its twin)
    .{ .name = "exchange", .path = "src/shared/exchange.zig" },
    // HV-166: SSH signatures with the Hive key (git's `gpg.format = ssh`; web/model.js checks them too)
    .{ .name = "sshsig", .path = "src/shared/sshsig.zig" },
    .{ .name = "views", .path = "src/shared/views.zig", .deps = &.{ "records", "buzz", "thread", "index", "meadow_shard", "profile", "honey" } },
};

/// `sources` as modules, by name (with freenet-zig's `freenet`).
const Modules = struct {
    b: *std.Build,
    map: std.StringHashMapUnmanaged(*std.Build.Module) = .empty,

    fn init(b: *std.Build, freenet_module: *std.Build.Module) Modules {
        var self: Modules = .{ .b = b };
        self.map.put(b.allocator, "freenet", freenet_module) catch @panic("OOM");
        for (sources) |s| {
            const m = b.createModule(.{ .root_source_file = b.path(s.path), .imports = self.imports(s.deps) });
            self.map.put(b.allocator, s.name, m) catch @panic("OOM");
        }
        return self;
    }

    /// the modules named, for a module's `.imports`
    fn imports(self: Modules, names: []const []const u8) []const std.Build.Module.Import {
        const list = self.b.allocator.alloc(std.Build.Module.Import, names.len) catch @panic("OOM");
        for (names, list) |n, *i| i.* = .{ .name = n, .module = self.map.get(n) orelse std.debug.panic("build.zig: no module {s}", .{n}) };
        return list;
    }

    /// what one of `sources` imports
    fn depsOf(name: []const u8) []const []const u8 {
        for (sources) |s| if (std.mem.eql(u8, s.name, name)) return s.deps;
        std.debug.panic("build.zig: no source {s}", .{name});
    }

    /// a compile whose root is one of `sources` (a contract, or its tests):
    /// the same imports as that module
    fn wire(self: Modules, m: *std.Build.Module, name: []const u8) void {
        for (depsOf(name)) |n| if (!std.mem.eql(u8, n, "freenet")) m.addImport(n, self.map.get(n).?);
    }

    /// one of `sources`' tests: tests run only in a build's root module, so
    /// each module is the root of its own test build
    fn testModule(self: Modules, name: []const u8) *std.Build.Module {
        for (sources) |s| if (std.mem.eql(u8, s.name, name)) return self.b.createModule(.{
            .root_source_file = self.b.path(s.path),
            .target = self.b.graph.host,
            .imports = self.imports(s.deps),
        });
        std.debug.panic("build.zig: no source {s}", .{name});
    }
};

/// What `git hive mcp` (HV-78) adds to the git helper's module: the code
/// hashes of the contracts it reads, and the public meadow's owner.
const HelperExtras = struct { codes: std.Build.LazyPath, options: *std.Build.Module, tools_key: std.Build.LazyPath };

pub fn build(b: *std.Build) void {
    const dep = b.dependencyFromBuildZig(freenet, .{});
    const mods = Modules.init(b, dep.module("freenet"));

    // Releases (HV-03, DESIGN.md "Releases"): every module against
    // release/hashes.txt, as in freenet-coin. A changed module is a new
    // contract or keeper (hives and pushes at new addresses, empty secrets),
    // so a release build (-Drelease) fails on any difference and says what it
    // means; a test build doesn't check. The tool also writes versions.js:
    // the released hashes, for the page to find what earlier releases made.
    const is_release = b.option(bool, "release", "A release for the real network: fail unless every module matches release/hashes.txt") orelse false;
    // The public meadow's owner key (HV-63): a dedicated identity's, for a
    // release; test builds use a test key whose seed the tests restore. The
    // page has it from versions.js; the git helper reads the meadow too (HV-78).
    // HV-161: a release names it, checked here before anything is built (without
    // it, the build used to name a tools-archive hash made with the test owner
    // first); and it's turned into one spelling, 64 lowercase hex, before
    // anything embeds it, so the hex and the base58 of one key build the same
    // helper, tools archive and site.
    const meadow_owner_option = b.option([]const u8, "meadow-owner", "The public meadow's owner key, as \"Copy your key\" gives it or in hex (HV-63); a release needs the real one");
    if (is_release and meadow_owner_option == null) {
        std.debug.print("-Drelease needs -Dmeadow-owner=<the public meadow's owner key, as \"Copy your key\" gives it or in hex> (HV-63, HV-161): nothing was built.\n", .{});
        std.process.exit(1);
    }
    const meadow_owner_hex = ownerkey.ownerHex(std.mem.trim(u8, meadow_owner_option orelse release_tool_test_owner, " \t\r\n")) catch {
        std.debug.print("-Dmeadow-owner: the public meadow's owner key, as the page's \"Copy your key\" gives it (base58) or in hex (HV-63)\n", .{});
        std.process.exit(1);
    };
    const meadow_owner: []const u8 = b.dupe(&meadow_owner_hex);
    // The site's signing key, by its `fdev website init` name: a release is
    // signed with the production key, so the site's address on the real
    // network never comes from a test build's key.
    const signing_key = if (is_release) "hive-production" else "hive";
    // The git helper's own key (HV-102), the same way: `hive-tools` for a test
    // build, `hive-tools-production` for a release. It fixes the tools'
    // address (the install line), and only it can publish a newer helper
    // there. A key of its own: the site's would put both at one address.
    // -Dtools-key names a key file instead, for tests and CI, never a release.
    const tools_key_option = b.option([]const u8, "tools-key", "(tests, CI) the git helper's signing key as a key file, instead of `hive-tools`; not for a release");
    if (is_release and tools_key_option != null) std.debug.panic("-Dtools-key: a release signs the git helper with hive-tools-production", .{});
    const tools_key = tools_key_option orelse if (is_release) "hive-tools-production" else "hive-tools";
    // Hive's version (build.zig.zon): the header's pill, `git hive version`,
    // the tools' helper.txt. -Dhive-version replaces it in tests (HV-102: a
    // helper that `git hive update` finds newer), never in a release.
    const version_option = b.option([]const u8, "hive-version", "(tests) Hive's version instead of build.zig.zon's; not for a release");
    if (is_release and version_option != null) std.debug.panic("-Dhive-version: a release has build.zig.zon's version", .{});
    const hive_version = version_option orelse @import("build.zig.zon").version;

    const hive = freenet.addContract(b, dep, .{
        .name = "hive",
        .root_source_file = b.path("src/contracts/hive.zig"),
    });
    mods.wire(hive.root_module, "hive");
    const comb = freenet.addContract(b, dep, .{
        .name = "comb",
        .root_source_file = b.path("src/contracts/comb.zig"),
    });
    mods.wire(comb.root_module, "comb");
    const buzz = freenet.addContract(b, dep, .{
        .name = "buzz",
        .root_source_file = b.path("src/contracts/buzz.zig"),
    });
    mods.wire(buzz.root_module, "buzz");
    // issues past the buzz's limit (HV-73): a contract per thread, and an index
    const buzz_thread = freenet.addContract(b, dep, .{
        .name = "buzz-thread",
        .root_source_file = b.path("src/contracts/thread.zig"),
    });
    mods.wire(buzz_thread.root_module, "thread");
    const buzz_index = freenet.addContract(b, dep, .{
        .name = "buzz-index",
        .root_source_file = b.path("src/contracts/index.zig"),
    });
    mods.wire(buzz_index.root_module, "index");
    // HV-160: 1.1.0–1.3.2's buzz-index, frozen (index_v1.zig, byte for byte): the page and the
    // helper write a repository's opens and heads to it too during the change-over, so 1.3.x
    // pages and helpers still list new issues, and put it where it doesn't exist yet
    const buzz_index_v1 = freenet.addContract(b, dep, .{
        .name = "buzz-index-v1",
        .root_source_file = b.path("src/contracts/index_v1.zig"),
    });
    mods.wire(buzz_index_v1.root_module, "index_v1");
    b.getInstallStep().dependOn(&b.addInstallArtifact(buzz_index_v1, .{}).step);
    const profile = freenet.addContract(b, dep, .{
        .name = "profile",
        .root_source_file = b.path("src/contracts/profile.zig"),
    });
    mods.wire(profile.root_module, "profile");
    const honey = freenet.addContract(b, dep, .{
        .name = "honey",
        .root_source_file = b.path("src/contracts/honey.zig"),
    });
    mods.wire(honey.root_module, "honey");
    const meadow = freenet.addContract(b, dep, .{
        .name = "meadow",
        .root_source_file = b.path("src/contracts/meadow.zig"),
    });
    mods.wire(meadow.root_module, "meadow");
    // a public meadow past 1000 hives (HV-77): one shard of it
    const meadow_shard = freenet.addContract(b, dep, .{
        .name = "meadow-shard",
        .root_source_file = b.path("src/contracts/meadow_shard.zig"),
    });
    mods.wire(meadow_shard.root_module, "meadow_shard");
    // a tag's source as a .tar.xz at a plain URL, for zig fetch (HV-104)
    const source = freenet.addContract(b, dep, .{
        .name = "source",
        .root_source_file = b.path("src/contracts/source.zig"),
    });
    mods.wire(source.root_module, "source_contract");
    // one piece of a push too big for a comb (HV-112)
    const chunk = freenet.addContract(b, dep, .{
        .name = "chunk",
        .root_source_file = b.path("src/contracts/chunk.zig"),
    });
    mods.wire(chunk.root_module, "chunk_contract");
    // to zig-out/bin with the others (the site installs those it embeds; the page takes chunks up in HV-113)
    b.installArtifact(chunk);
    // one runner's CI results for one repository (HV-123); its logs are chunks
    const ci = freenet.addContract(b, dep, .{
        .name = "ci",
        .root_source_file = b.path("src/contracts/ci.zig"),
    });
    mods.wire(ci.root_module, "ci_contract");
    // a repository's open runners (HV-130): the page reads it in step 6, hive-runner signs into it in step 7
    const ci_board = freenet.addContract(b, dep, .{
        .name = "ci-board",
        .root_source_file = b.path("src/contracts/ci_board.zig"),
    });
    mods.wire(ci_board.root_module, "ci_board_contract");
    b.installArtifact(ci_board);
    // the "CI wanted" board (HV-130): the page posts and reads it in step 6, hive-runner reads it in step 7
    const ci_wanted = freenet.addContract(b, dep, .{
        .name = "ci-wanted",
        .root_source_file = b.path("src/contracts/ci_wanted.zig"),
    });
    mods.wire(ci_wanted.root_module, "ci_wanted_contract");
    b.installArtifact(ci_wanted);
    // HV-191 step 3a: a keeper's approvals and seals for a repository's guarded branches; the page writes it from step 3b
    const seal = freenet.addContract(b, dep, .{
        .name = "seal",
        .root_source_file = b.path("src/contracts/seal.zig"),
    });
    mods.wire(seal.root_module, "seal_contract");
    b.installArtifact(seal);
    const keeper = freenet.addDelegate(b, dep, .{
        .name = "keeper",
        .root_source_file = b.path("src/keeper/keeper.zig"),
    });
    for ([_][]const u8{ "records", "ed25519", "hive", "buzz" }) |n| keeper.root_module.addImport(n, mods.map.get(n).?);
    // The keeper reads a hive's state to check a page's branch moves (HV-13),
    // so it knows the hive contract's code hash ("hive_code"). Every change
    // to the hive contract is therefore a keeper change too (HV-04, upgrades).
    const mkcodehash = b.addRunArtifact(b.addExecutable(.{ .name = "mkcodehash", .root_module = b.createModule(.{
        .root_source_file = b.path("src/build/mkcodehash.zig"),
        .target = b.graph.host,
    }) }));
    mkcodehash.addArtifactArg(hive);
    const hive_code = mkcodehash.addOutputFileArg("hive_code.zig");
    keeper.root_module.addAnonymousImport("hive_code", .{ .root_source_file = hive_code });
    // It keeps a repository's hive and its list of issues online (HV-106,
    // HV-107, HV-108: buzz-index part 0), so it knows the buzz-index
    // contract's code hash too: a change to it is a keeper change as well.
    const mkkept = b.addRunArtifact(b.addExecutable(.{ .name = "mkcodehash", .root_module = b.createModule(.{
        .root_source_file = b.path("src/build/mkcodehash.zig"),
        .target = b.graph.host,
    }) }));
    mkkept.addArg("--multi");
    const kept_codes = mkkept.addOutputFileArg("kept_codes.zig");
    mkkept.addArtifactArg2(buzz_index, .{ .prefix = "buzz_index=" });
    keeper.root_module.addAnonymousImport("kept_codes", .{ .root_source_file = kept_codes });
    // The git helper signs as the user through the keeper (HV-79): it finds
    // the keeper by its code hash and the app's id (the keeper's params).
    const mkkeeperhash = b.addRunArtifact(b.addExecutable(.{ .name = "mkcodehash", .root_module = b.createModule(.{
        .root_source_file = b.path("src/build/mkcodehash.zig"),
        .target = b.graph.host,
    }) }));
    mkkeeperhash.addArtifactArg(keeper);
    const keeper_code = mkkeeperhash.addOutputFileArg("keeper_code.zig");
    // the site's address, which depends only on the signing key (also the
    // download page's, below): the keeper's params
    const app_id = freenet.addAppId(b, dep, signing_key);
    // `git hive mcp` (HV-78) reads these contracts and writes none: it needs
    // their code hashes, not their code
    const mkcodes = b.addRunArtifact(b.addExecutable(.{ .name = "mkcodehash", .root_module = b.createModule(.{
        .root_source_file = b.path("src/build/mkcodehash.zig"),
        .target = b.graph.host,
    }) }));
    mkcodes.addArg("--multi");
    const contract_codes = mkcodes.addOutputFileArg("contract_codes.zig");
    for ([_]struct { []const u8, *std.Build.Step.Compile }{
        .{ "buzz", buzz },           .{ "buzz_thread", buzz_thread }, .{ "buzz_index", buzz_index },
        .{ "buzz_index_v1", buzz_index_v1 }, // HV-160: 1.1.0–1.3.2's, read and written beside today's
        .{ "profile", profile },     .{ "honey", honey },             .{ "meadow_shard", meadow_shard },
        .{ "ci", ci }, // HV-125: the repo, log and thread tools say a commit's checks
        // HV-130 step 7: hive-runner reads CI wanted and boards it doesn't put first (the board's code it embeds)
        .{ "ci_wanted", ci_wanted }, .{ "ci_board", ci_board },
        .{ "seal", seal }, .{ "chunk", chunk }, // HV-191 step 4: maintainers' seal contracts and seals' evidence (helper, MCP, hive-runner)
    }) |c| mkcodes.addArtifactArg2(c[1], .{ .prefix = b.fmt("{s}=", .{c[0]}) });
    // the public meadow's owner key, in hex (above, with -Drelease's check)
    const helper_options = b.addOptions();
    helper_options.addOption([]const u8, "meadow_owner", meadow_owner);
    // the version `git hive mcp` gives MCP clients (serverInfo), and `git hive version` and `update` compare (HV-102)
    helper_options.addOption([]const u8, "version", hive_version);
    // HV-146: the tools key's public half, so `git hive update` checks the helper's files were signed with it
    const helper_extras: HelperExtras = .{ .codes = contract_codes, .options = helper_options.createModule(), .tools_key = freenet.addPublicKey(b, dep, tools_key, null) };

    // src/build/release.zig: the release check and versions.js (below), and the git
    // helper's copy of release/hashes.txt (HV-64): only the hive, comb and keeper
    // lines it reads (HV-197: earlier keepers, to tell a key not carried over yet
    // from a machine not paired), without this build's own, so a `tools` line (or
    // a comment, or the release step's `current hive`/`current comb`/`current
    // keeper` lines) doesn't change the helper's binaries, and with them the tools
    // id that line pins.
    const release_tool = b.addExecutable(.{ .name = "release", .root_module = b.createModule(.{
        .root_source_file = b.path("src/build/release.zig"),
        .target = b.graph.host,
    }) });
    const helper_hashes_run = b.addRunArtifact(release_tool);
    helper_hashes_run.addArg("helper");
    helper_hashes_run.addFileArg(b.path("release/hashes.txt"));
    const helper_hashes = helper_hashes_run.addOutputFileArg("hashes.txt");
    helper_hashes_run.addArtifactArg2(hive, .{ .prefix = "hive=" });
    helper_hashes_run.addArtifactArg2(comb, .{ .prefix = "comb=" });
    helper_hashes_run.addArtifactArg2(keeper, .{ .prefix = "keeper=" });

    // HV-170: the contracts' code the helper and runner embed, xz-compressed (src/build/mkxz.zig,
    // src/shared/wasmxz.zig): the tools archive is stored uncompressed and capped at 32 MiB,
    // and each helper carried 1.27 MB of contract code, each runner 0.73 MB
    const mkxz = b.addExecutable(.{ .name = "mkxz", .root_module = b.createModule(.{
        .root_source_file = b.path("src/build/mkxz.zig"),
        .target = b.graph.host,
        .optimize = .safe,
        .imports = mods.imports(&.{ "freenet", "wasmxz" }),
    }) });
    const helper_codes = [9]std.Build.LazyPath{
        packWasm(b, mkxz, hive),       packWasm(b, mkxz, comb),  packWasm(b, mkxz, buzz),   packWasm(b, mkxz, buzz_thread),
        packWasm(b, mkxz, buzz_index), packWasm(b, mkxz, honey), packWasm(b, mkxz, source), packWasm(b, mkxz, chunk),
        packWasm(b, mkxz, seal),
    };
    // hive-runner's own: ci, profile, ci-board
    const runner_codes = [3]std.Build.LazyPath{ packWasm(b, mkxz, ci), packWasm(b, mkxz, profile), packWasm(b, mkxz, ci_board) };

    // git-remote-hive (HV-11): plain git for hives, installed to zig-out/bin,
    // under its second name too (git-hive: `git hive whoami`). It
    // addresses hives and pushes with the contract code this build makes.
    // what src/helper/ (remote.zig, mcp.zig, posting.zig, reseed.zig) imports by name
    const helper_imports = [_][]const u8{ "freenet", "records", "hive", "archive", "packindex", "views", "buzz", "thread", "index", "buzzlines", "meadow_shard", "tools", "source", "chunks", "parity", "ci", "runs", "profile", "ciboard", "exchange", "wasmxz", "sshsig", "attest", "policy", "seals", "sealcheck", "accepted" };
    const helperModule = struct {
        fn make(bb: *std.Build, ms: Modules, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, contracts: [9]std.Build.LazyPath, hashes: std.Build.LazyPath, keeper_hash: std.Build.LazyPath, app: std.Build.LazyPath, tools_app: std.Build.LazyPath, extras: HelperExtras) *std.Build.Module {
            // HV-170: each contract's code xz-compressed (`contracts`, from mkxz), unpacked when used
            const m = bb.createModule(.{
                .root_source_file = bb.path("src/helper/remote.zig"),
                .target = target,
                .optimize = optimize,
                .strip = optimize != .debug,
                .imports = ms.imports(&helper_imports),
            });
            m.addAnonymousImport("hive.wasm.xz", .{ .root_source_file = contracts[0] });
            m.addAnonymousImport("comb.wasm.xz", .{ .root_source_file = contracts[1] });
            // `git hive mcp`'s posts (HV-78 step 2): a new thread's part, or a missing buzz or
            // index part, is put with its contract's code, as the page puts them
            m.addAnonymousImport("buzz.wasm.xz", .{ .root_source_file = contracts[2] });
            m.addAnonymousImport("buzz-thread.wasm.xz", .{ .root_source_file = contracts[3] });
            m.addAnonymousImport("buzz-index.wasm.xz", .{ .root_source_file = contracts[4] });
            // `git hive reseed` (HV-89) puts a repository's honey again too, with its code
            m.addAnonymousImport("honey.wasm.xz", .{ .root_source_file = contracts[5] });
            // `git hive source` (HV-104) puts a tag's source archive with its code
            m.addAnonymousImport("source.wasm.xz", .{ .root_source_file = contracts[6] });
            // a push over a comb's size goes in chunks (HV-112), put with their code
            m.addAnonymousImport("chunk.wasm.xz", .{ .root_source_file = contracts[7] });
            // HV-191 step 4: a push's approval and a met step's seal go in the pusher's own seal contract
            m.addAnonymousImport("seal.wasm.xz", .{ .root_source_file = contracts[8] });
            m.addAnonymousImport("comb.html", .{ .root_source_file = bb.path("src/contracts/comb.html") });
            // earlier releases' hive and comb code (HV-31): what they made is read at older addresses
            m.addAnonymousImport("hashes.txt", .{ .root_source_file = hashes });
            // the keeper, to sign as the user once this machine is paired (HV-79)
            m.addAnonymousImport("keeper_code", .{ .root_source_file = keeper_hash });
            m.addAnonymousImport("app_id.txt", .{ .root_source_file = app });
            // where `git hive update` finds newer releases of itself (HV-102): fixed by the tools key
            m.addAnonymousImport("tools_id.txt", .{ .root_source_file = tools_app });
            // HV-146: and checks the files it finds there were signed with that key
            m.addAnonymousImport("tools_key.txt", .{ .root_source_file = extras.tools_key });
            // `git hive mcp` (HV-78): the contracts it reads, and the public meadow's owner
            m.addAnonymousImport("contract_codes", .{ .root_source_file = extras.codes });
            m.addImport("build_options", extras.options);
            return m;
        }
    }.make;
    // the git helper's address (HV-102): depends only on the tools key, so the
    // helper can name it before its own files are packed
    const tools_id = freenet.addAppId(b, dep, tools_key);
    const remote_module = helperModule(b, mods, b.graph.host, .safe, helper_codes, helper_hashes, keeper_code, app_id, tools_id, helper_extras);
    b.installArtifact(b.addExecutable(.{ .name = "git-remote-hive", .root_module = remote_module }));
    b.installArtifact(b.addExecutable(.{ .name = "git-hive", .root_module = remote_module }));

    // hive-runner (HV-124): CI jobs in throwaway microVMs, a program of its own
    // (a service a few maintainers run, not part of git). It links the helper's
    // code as a module (`helper`: mcp.Runner's node reads and writes, pr.Git)
    // and clones and fetches through git and the installed helper.
    const runnerModule = struct {
        fn make(bb: *std.Build, ms: Modules, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, helper: *std.Build.Module, ci_code: std.Build.LazyPath, profile_code: std.Build.LazyPath, board_code: std.Build.LazyPath, options: *std.Build.Module) *std.Build.Module {
            const m = bb.createModule(.{
                .root_source_file = bb.path("src/runner/main.zig"),
                .target = target,
                .optimize = optimize,
                .strip = optimize != .debug,
                .imports = ms.imports(&.{ "freenet", "records", "views", "ci", "runs", "chunks", "profile", "ciboard", "ciwanted", "exchange", "meadow_shard", "wasmxz", "attest" }),
            });
            m.addImport("helper", helper);
            // its own results go to a `ci` contract (HV-123), put with its code
            m.addAnonymousImport("ci.wasm.xz", .{ .root_source_file = ci_code });
            // HV-130 step 4: its card is its own `profile` contract, put with its code
            m.addAnonymousImport("profile.wasm.xz", .{ .root_source_file = profile_code });
            // HV-130 step 7: an open runner signs into a repository's `ci-board`, put with its code the first time
            m.addAnonymousImport("ci-board.wasm.xz", .{ .root_source_file = board_code });
            // (it reads CI wanted's shards and the public meadow's by the helper's code hashes: mcp.codes)
            m.addImport("build_options", options);
            return m;
        }
    }.make;
    const runner_module = runnerModule(b, mods, b.graph.host, .safe, remote_module, runner_codes[0], runner_codes[1], runner_codes[2], helper_extras.options);
    b.installArtifact(b.addExecutable(.{ .name = "hive-runner", .root_module = runner_module }));

    // The helper for each platform (HV-30, HV-102; src/shared/tools.zig): mktools
    // packs the files (web.tar.xz) and toolsinfo.js, which tells the page where
    // to find them; addSignedArchive signs the archive with the tools key into
    // freenet-zig's web container: zig-out/tools (state, params, the container,
    // for fdev publish), at the address `tools_id` names.
    const mktools = b.addRunArtifact(b.addExecutable(.{ .name = "mktools", .root_module = b.createModule(.{
        .root_source_file = b.path("src/build/mktools.zig"),
        .target = b.graph.host,
        .optimize = .safe,
        .imports = mods.imports(&.{ "freenet", "archive", "tools" }),
    }) }));
    // the site's address, for the download page's header and links back: it
    // depends only on the signing key
    mktools.addFileArg(app_id);
    mktools.addFileArg(tools_id);
    mktools.addArg(hive_version);
    const tools_files = mktools.addOutputDirectoryArg("tools-files");
    const tools_js = mktools.addOutputFileArg("toolsinfo.js");
    // HV-132: the download page's hand-drawn face (Shantell Sans, headings and buttons), inlined there
    mktools.addPrefixedFileArg("font=", b.path("web/fonts/shantellsans-600-latin.woff2"));
    for ([_]struct { []const u8, std.Target.Query }{
        .{ "macos-arm64", .{ .cpu_arch = .aarch64, .os_tag = .macos } },
        .{ "macos-x86_64", .{ .cpu_arch = .x86_64, .os_tag = .macos } },
        .{ "linux-x86_64", .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .musl } },
        .{ "linux-arm64", .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .musl } },
        // Windows (HV-40): stored without .exe (tools.zig names), installed as git-remote-hive.exe
        .{ "windows-x86_64", .{ .cpu_arch = .x86_64, .os_tag = .windows } },
        .{ "windows-arm64", .{ .cpu_arch = .aarch64, .os_tag = .windows } },
    }) |p| {
        const target = b.resolveTargetQuery(p[1]);
        const helper_module = helperModule(b, mods, target, .safe, helper_codes, helper_hashes, keeper_code, app_id, tools_id, helper_extras);
        const exe = b.addExecutable(.{ .name = b.fmt("git-remote-hive-{s}", .{p[0]}), .root_module = helper_module });
        mktools.addArtifactArg2(exe, .{ .prefix = b.fmt("{s}=", .{p[0]}) });
        // HV-124: hive-runner, installed on request (install.sh --runner); HV-127: only where a
        // sandbox runs (tools.runner_platforms: Apple silicon Macs and Linux, not an Intel Mac)
        if (p[1].os_tag != .windows and !(p[1].os_tag == .macos and p[1].cpu_arch == .x86_64)) {
            const run_exe = b.addExecutable(.{ .name = b.fmt("hive-runner-{s}", .{p[0]}), .root_module = runnerModule(b, mods, target, .safe, helper_module, runner_codes[0], runner_codes[1], runner_codes[2], helper_extras.options) });
            mktools.addArtifactArg2(run_exe, .{ .prefix = b.fmt("runner-{s}=", .{p[0]}) });
        }
    }
    const tools_archive = tools_files.path(b, "web.tar.xz");
    // the release number the signature carries: each publish must be higher
    // than the one before (default: the build time; fixed, it signs the same bytes again)
    const tools_version = b.option(u32, "tools-version", "The git helper's release number (default: the build time); each publish must be higher");
    const tools = freenet.addSignedArchive(b, dep, .{ .signing_key = tools_key, .archive = tools_archive, .version = tools_version });
    b.getInstallStep().dependOn(&b.addInstallDirectory(.{ .source_dir = tools.output, .install_dir = .prefix, .install_subdir = "tools" }).step);
    b.getInstallStep().dependOn(&b.addInstallFileWithDir(tools_archive, .prefix, "tools/web.tar.xz").step);

    // The page needs src/contracts/comb.html byte for byte to build combs the contract accepts.
    const comb_page_js = b.addWriteFiles().add("combpage.js", b.fmt(
        "// Generated by build.zig from src/contracts/comb.html: the page every comb holds.\nconst HIVE_COMB_PAGE = {f};\n",
        .{std.json.fmt(@embedFile("src/contracts/comb.html"), .{})},
    ));

    // HV-104: and src/shared/source.html, the page every source archive holds (its file's name for `{file}`)
    const source_page_js = b.addWriteFiles().add("sourcepage.js", b.fmt(
        "// Generated by build.zig from src/shared/source.html: the page every source archive holds.\nconst HIVE_SOURCE_PAGE = {f};\n",
        .{std.json.fmt(@embedFile("src/shared/source.html"), .{})},
    ));

    // HV-113: and src/shared/chunk.html, the page every chunk of a chunked push holds
    const chunk_page_js = b.addWriteFiles().add("chunkpage.js", b.fmt(
        "// Generated by build.zig from src/shared/chunk.html: the page every chunk holds.\nconst HIVE_CHUNK_PAGE = {f};\n",
        .{std.json.fmt(@embedFile("src/shared/chunk.html"), .{})},
    ));

    // HV-130: the code hashes of contracts the page reads but never puts (ci-board: runners
    // register on a repository's board, the page only reads it), so the site needn't carry their code
    const mkpagecodes = b.addRunArtifact(b.addExecutable(.{ .name = "mkcodehash", .root_module = b.createModule(.{
        .root_source_file = b.path("src/build/mkcodehash.zig"),
        .target = b.graph.host,
    }) }));
    mkpagecodes.addArg("--js");
    const page_codes_js = mkpagecodes.addOutputFileArg("codes.js");
    mkpagecodes.addArtifactArg2(ci_board, .{ .prefix = "ci-board=" });

    // HV-126, HV-188: docs/ci/, the CI guide the page shows at #/ci (Getting started, README.md)
    // and #/ci/<page>, one object of page name → text in the side list's order
    const ci_guide_js = ci_guide: {
        const pages = [_][]const u8{ "README", "job-file", "runner", "results", "trust", "open-runners", "policy", "problems" };
        var js: []const u8 = "// Generated by build.zig from docs/ci/: the CI guide the page shows at #/ci and #/ci/<page>.\nconst HIVE_CI_GUIDE = {\n";
        inline for (pages) |page| js = b.fmt("{s}  {f}: {f},\n", .{ js, std.json.fmt(page, .{}), std.json.fmt(@embedFile("docs/ci/" ++ page ++ ".md"), .{}) });
        break :ci_guide b.addWriteFiles().add("ciguide.js", b.fmt("{s}}};\n", .{js}));
    };

    // HV-132: the page's fonts as fonts.css, each file inlined (src/build/fonts.zig says why):
    // Shantell Sans for headings, tabs and buttons (as Toka), Zen Maru Gothic for text,
    // JetBrains Mono for code.
    // Latin subsets only; other scripts fall back to the system's faces.
    const fonts_tool = b.addExecutable(.{ .name = "mkfonts", .root_module = b.createModule(.{
        .root_source_file = b.path("src/build/fonts.zig"),
        .target = b.graph.host,
    }) });
    const fonts_run = b.addRunArtifact(fonts_tool);
    const fonts_css = fonts_run.addOutputFileArg("fonts.css");
    // HV-169: the fonts' copyright notices and licenses, shipped beside fonts.css (the footer links it)
    const font_licenses = fonts_run.addOutputFileArg("font-licenses.txt");
    for ([_][]const u8{ "OFL-ShantellSans.txt", "OFL-ZenMaruGothic.txt", "OFL-JetBrainsMono.txt" }) |l|
        fonts_run.addPrefixedFileArg("license:", b.path(b.fmt("web/fonts/{s}", .{l})));
    const latin = "U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC, U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193, U+2212, U+2215, U+FEFF, U+FFFD";
    for ([_][3][]const u8{
        // Shantell Sans at 600, one static weight cut from Google Fonts' variable Latin file
        // (fontTools' instancer; HV-132's follow-up note), at 76 %: its words run about 1.4 times
        // Gaegu's widths, which style.css's sizes were drawn for; at 76 % they take a little more
        // than Gaegu's room and read larger
        .{ "Shantell Sans|600|76%", "OFL-ShantellSans.txt", "shantellsans-600-latin" },
        .{ "Zen Maru Gothic|500|", "OFL-ZenMaruGothic.txt", "zenmarugothic-500-latin" },
        .{ "Zen Maru Gothic|700|", "OFL-ZenMaruGothic.txt", "zenmarugothic-700-latin" },
        .{ "Zen Maru Gothic|900|", "OFL-ZenMaruGothic.txt", "zenmarugothic-900-latin" },
        .{ "JetBrains Mono|400 600|", "OFL-JetBrainsMono.txt", "jetbrainsmono-latin" }, // one variable file for both weights
    }) |f| fonts_run.addPrefixedFileArg(b.fmt("{s}|{s}|{s}|", .{ f[0], latin, f[1] }), b.path(b.fmt("web/fonts/{s}.woff2", .{f[2]})));

    const site_version = b.option(u32, "site-version", "The site's release number (default: the build time); fix it to rebuild a site byte for byte");
    const release = b.addRunArtifact(release_tool);
    release.addArg(if (is_release) "release" else "test");
    // a release also reads hashes.txt's git history (HV-138), which isn't an input
    release.has_side_effects = is_release;
    release.addFileArg(b.path("release/hashes.txt"));
    const versions_js = release.addOutputFileArg("versions.js");
    // the public meadow's owner key (above)
    release.addArg(b.fmt("meadow-owner:{s}", .{meadow_owner}));
    // Hive's version (HV-68): build.zig.zon's, for the header's pill (-dev in a
    // test build). Only versions.js has it: no module, not the git helper.
    release.addArg(b.fmt("app-version:{s}", .{hive_version}));
    release.addArtifactArg2(keeper, .{ .prefix = "keeper=" });
    release.addArtifactArg2(hive, .{ .prefix = "hive=" });
    release.addArtifactArg2(comb, .{ .prefix = "comb=" });
    release.addArtifactArg2(buzz, .{ .prefix = "buzz=" });
    release.addArtifactArg2(buzz_thread, .{ .prefix = "buzz-thread=" });
    release.addArtifactArg2(buzz_index, .{ .prefix = "buzz-index=" });
    release.addArtifactArg2(buzz_index_v1, .{ .prefix = "frozen.buzz-index=" }); // HV-160
    release.addArtifactArg2(profile, .{ .prefix = "profile=" });
    release.addArtifactArg2(honey, .{ .prefix = "honey=" });
    release.addArtifactArg2(meadow, .{ .prefix = "meadow=" });
    release.addArtifactArg2(meadow_shard, .{ .prefix = "meadow-shard=" });
    release.addArtifactArg2(source, .{ .prefix = "source=" });
    release.addArtifactArg2(chunk, .{ .prefix = "chunk=" });
    release.addArtifactArg2(ci, .{ .prefix = "ci=" });
    release.addArtifactArg2(ci_board, .{ .prefix = "ci-board=" });
    release.addArtifactArg2(ci_wanted, .{ .prefix = "ci-wanted=" });
    release.addArtifactArg2(seal, .{ .prefix = "seal=" }); // HV-191
    // the git helper's address by its instance id (the web container and the
    // tools key): what the install line names, the same for every release (HV-102);
    // and its files by a hash of the archive, which the signature's release
    // number doesn't change: a helper fix is a new `tools-archive` line
    release.addArtifactArg2(tools.contract, .{ .prefix = "tools=" });
    release.addPrefixedFileArg("params.tools=", tools.output.path(b, "params.bin"));
    release.addPrefixedFileArg("tools-archive=", tools_archive);

    const app = freenet.addWebApp(b, dep, .{
        .page = b.path("web/index.html"),
        .signing_key = signing_key, // `fdev website init hive` (and `hive-production` for releases), once per machine
        .version = site_version,
        .delegates = &.{keeper},
        // HV-130: not ci-board: the page only reads boards, so the site has its code hash (codes.js);
        // ci-wanted's code, as the meadow shards': a page posting a period's first post puts its shard
        // HV-160: buzz-index-v1, 1.1.0–1.3.2's index: the page writes it too during the change-over
        // HV-191: seal's code, as ci's: a keeper's page puts its own seal contract the first time it approves or seals
        .contracts = &.{ hive, comb, buzz, buzz_thread, buzz_index, buzz_index_v1, profile, honey, meadow, meadow_shard, source, chunk, ci, ci_wanted, seal },
        .files = &.{
            .{ .name = "fonts.css", .path = fonts_css },
            .{ .name = "font-licenses.txt", .path = font_licenses }, // HV-169: the footer's "Font licenses"
            .{ .name = "style.css", .path = b.path("web/style.css") },
            .{ .name = "theme.js", .path = b.path("web/theme.js") },
            .{ .name = "combpage.js", .path = comb_page_js },
            .{ .name = "sourcepage.js", .path = source_page_js },
            .{ .name = "chunkpage.js", .path = chunk_page_js },
            .{ .name = "versions.js", .path = versions_js },
            .{ .name = "toolsinfo.js", .path = tools_js },
            .{ .name = "ciguide.js", .path = ci_guide_js },
            .{ .name = "git.js", .path = b.path("web/git.js") },
            .{ .name = "parity.js", .path = b.path("web/parity.js") },
            .{ .name = "ci.js", .path = b.path("web/ci.js") },
            .{ .name = "policy.js", .path = b.path("web/policy.js") }, // HV-191: the merge policy, `.hive/policy`
            .{ .name = "seals.js", .path = b.path("web/seals.js") }, // HV-191 step 3a: seals, approvals, checking a seal
            .{ .name = "accepted.js", .path = b.path("web/accepted.js") }, // HV-191 step 3b: guarded branches' accepted tips
            .{ .name = "ciboard.js", .path = b.path("web/ciboard.js") }, // HV-130: a repository's open runners
            .{ .name = "codes.js", .path = page_codes_js }, // HV-130: code hashes of contracts the page only reads
            .{ .name = "ciwanted.js", .path = b.path("web/ciwanted.js") }, // HV-130: the CI wanted board
            .{ .name = "exchange.js", .path = b.path("web/exchange.js") }, // HV-130: what strangers' results count for, runners' scores
            .{ .name = "chunks.js", .path = b.path("web/chunks.js") },
            .{ .name = "search.js", .path = b.path("web/search.js") },
            .{ .name = "hive.js", .path = b.path("web/hive.js") },
            .{ .name = "buzz.js", .path = b.path("web/buzz.js") },
            .{ .name = "threads.js", .path = b.path("web/threads.js") },
            .{ .name = "inbox.js", .path = b.path("web/inbox.js") },
            .{ .name = "profile.js", .path = b.path("web/profile.js") },
            .{ .name = "viso.js", .path = b.path("web/viso.js") },
            .{ .name = "persona.js", .path = b.path("web/persona.js") },
            .{ .name = "honey.js", .path = b.path("web/honey.js") },
            .{ .name = "meadow.js", .path = b.path("web/meadow.js") },
            .{ .name = "shards.js", .path = b.path("web/shards.js") },
            .{ .name = "demo.js", .path = b.path("web/demo.js") },
            .{ .name = "fgit.js", .path = b.path("web/fgit.js") },
            .{ .name = "model.js", .path = b.path("web/model.js") },
            .{ .name = "markdown.js", .path = b.path("web/markdown.js") },
            .{ .name = "select.js", .path = b.path("web/select.js") },
            .{ .name = "lines.js", .path = b.path("web/lines.js") },
            .{ .name = "app.js", .path = b.path("web/app.js") },
        },
    });
    release.addArtifactArg2(app.contract, .{ .prefix = "site=" }); // the web container: the app's id

    // zig build publish [-Dnode-port=7509] [-Dfdev=<path>]: the site and the
    // git helper's files (HV-30, HV-102) to your node, together: the site's
    // toolsinfo.js lists the helper's version and SHA-256s, so the two go out as a pair.
    const node_port = b.option(u16, "node-port", "Your node's WebSocket port, for `zig build publish` (default 7509)") orelse 7509;
    const fdev = b.option([]const u8, "fdev", "The fdev program, for `zig build publish` (default: the Freenet app's, else fdev on PATH)") orelse blk: {
        const app_fdev = "/Applications/Freenet.app/Contents/MacOS/fdev";
        std.Io.Dir.cwd().access(b.graph.io, app_fdev, .{}) catch break :blk "fdev";
        break :blk app_fdev;
    };
    const publish_step = b.step("publish", "Publish the site and the git helper to your node with fdev (-Dnode-port, default 7509)");
    const port = b.fmt("{d}", .{node_port});
    const pub_site = b.addSystemCommand(&.{ fdev, "--port", port, "publish", "--code" });
    pub_site.addFileArg(app.output.path(b, "web_container.wasm"));
    pub_site.addArg("--parameters");
    pub_site.addFileArg(app.output.path(b, "params.bin"));
    pub_site.addArgs(&.{ "contract", "--state" });
    pub_site.addFileArg(app.output.path(b, "state.bin"));
    const pub_tools = b.addSystemCommand(&.{ fdev, "--port", port, "publish", "--code" });
    pub_tools.addFileArg(tools.output.path(b, "web_container.wasm"));
    pub_tools.addArg("--parameters");
    pub_tools.addFileArg(tools.output.path(b, "params.bin"));
    pub_tools.addArgs(&.{ "contract", "--state" });
    pub_tools.addFileArg(tools.output.path(b, "state.bin"));
    pub_tools.step.dependOn(&pub_site.step);
    for ([_]*std.Build.Step.Run{ pub_site, pub_tools }) |r| r.has_side_effects = true;
    publish_step.dependOn(&pub_tools.step);
    publish_step.dependOn(b.getInstallStep());
    b.getInstallStep().dependOn(&release.step);
    b.getInstallStep().dependOn(app.install);

    // zig build mkcomb -- <bundle> <out dir> [<earlier bundle>...]
    const mkcomb = b.addExecutable(.{
        .name = "mkcomb",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/build/mkcomb.zig"),
            .target = b.graph.host,
            .optimize = .safe,
            .imports = mods.imports(&.{ "freenet", "comb", "packindex" }),
        }),
    });
    const run_mkcomb = b.addRunArtifact(mkcomb);
    run_mkcomb.addArtifactArg(comb);
    run_mkcomb.addPassthruArgs();
    b.step("mkcomb", "Turn a git bundle into a comb: -- <bundle> <out dir> [<earlier bundle>...]").dependOn(&run_mkcomb.step);

    // zig build mkchunk -- <file> <out dir>   (measuring the chunk contract: HV-112)
    const mkchunk = b.addExecutable(.{
        .name = "mkchunk",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/build/mkchunk.zig"),
            .target = b.graph.host,
            .optimize = .safe,
            .imports = mods.imports(&.{ "freenet", "chunks", "chunk_contract" }),
        }),
    });
    const run_mkchunk = b.addRunArtifact(mkchunk);
    run_mkchunk.addArtifactArg(chunk);
    run_mkchunk.addPassthruArgs();
    b.step("mkchunk", "Turn a file of up to 20 MiB into a chunk: -- <file> <out dir>").dependOn(&run_mkchunk.step);

    // zig build mkci -- <out dir>   (tests: HV-123, signed CI results for tests/node/test_ci.py)
    const mkci = b.addExecutable(.{
        .name = "mkci",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/build/mkci.zig"),
            .target = b.graph.host,
            .optimize = .safe,
            .imports = mods.imports(&.{ "freenet", "runs", "chunks", "records" }),
        }),
    });
    const run_mkci = b.addRunArtifact(mkci);
    run_mkci.addPassthruArgs();
    b.step("mkci", "Signed CI results for the node test: -- <out dir>").dependOn(&run_mkci.step);

    // zig build mksource -- <out dir> <name> <tag> <dir>   (tests: HV-104)
    const mksource = b.addExecutable(.{
        .name = "mksource",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/build/mksource.zig"),
            .target = b.graph.host,
            .optimize = .safe,
            .imports = mods.imports(&.{ "freenet", "source" }),
        }),
    });
    const run_mksource = b.addRunArtifact(mksource);
    run_mksource.addArtifactArg(source);
    run_mksource.addPassthruArgs();
    b.step("mksource", "A source archive from a directory: -- <out dir> <name> <tag> <dir>").dependOn(&run_mksource.step);

    // zig build mkhive -- <out dir> <combs> <refs> [<covers>]   (test-only: HV-06)
    const mkhive = b.addExecutable(.{
        .name = "mkhive",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/build/mkhive.zig"),
            .target = b.graph.host,
            .optimize = .safe, // as the contracts are built, for a fair native/Wasm ratio
            .imports = mods.imports(&.{ "freenet", "hive", "records" }),
        }),
    });
    const run_mkhive = b.addRunArtifact(mkhive);
    run_mkhive.addArtifactArg(hive);
    run_mkhive.addPassthruArgs();
    b.step("mkhive", "Sign a test hive state of a given size: -- <out dir> <combs> <refs> [<covers>]").dependOn(&run_mkhive.step);

    // zig build mkbuzz -- <out dir> [<posts> <hides>]   (test-only: HV-29)
    const mkbuzz = b.addExecutable(.{
        .name = "mkbuzz",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/build/mkbuzz.zig"),
            .target = b.graph.host,
            .optimize = .safe, // as the contracts are built, for a fair native/Wasm ratio
            .imports = mods.imports(&.{ "freenet", "buzz", "records" }),
        }),
    });
    const run_mkbuzz = b.addRunArtifact(mkbuzz);
    run_mkbuzz.addArtifactArg(buzz);
    run_mkbuzz.addPassthruArgs();
    b.step("mkbuzz", "Sign a full test buzz state: -- <out dir> [<posts> <hides>]").dependOn(&run_mkbuzz.step);

    // zig build mkthreads -- <out dir>   (test-only: HV-73)
    const mkthreads = b.addExecutable(.{
        .name = "mkthreads",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/build/mkthreads.zig"),
            .target = b.graph.host,
            .optimize = .safe, // as the contracts are built, for a fair native/Wasm ratio
            .imports = mods.imports(&.{ "freenet", "thread", "index", "buzzlines", "records" }),
        }),
    });
    const run_mkthreads = b.addRunArtifact(mkthreads);
    run_mkthreads.addArtifactArg(buzz_thread);
    run_mkthreads.addArtifactArg(buzz_index);
    run_mkthreads.addPassthruArgs();
    b.step("mkthreads", "Sign full test buzz-thread and buzz-index states: -- <out dir>").dependOn(&run_mkthreads.step);

    // zig build mkciboard -- <out dir>   (test-only: HV-130, a full ci-board and its cost)
    const mkciboard = b.addExecutable(.{
        .name = "mkciboard",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/build/mkciboard.zig"),
            .target = b.graph.host,
            .optimize = .safe, // as the contracts are built, for a fair native/Wasm ratio
            .imports = mods.imports(&.{ "freenet", "ciboard", "ci_board_contract", "records" }),
        }),
    });
    const run_mkciboard = b.addRunArtifact(mkciboard);
    run_mkciboard.addArtifactArg(ci_board);
    run_mkciboard.addPassthruArgs();
    b.step("mkciboard", "Sign a full test ci-board state: -- <out dir>").dependOn(&run_mkciboard.step);

    // zig build mkseal -- <out dir> | --vectors <file>   (test-only: HV-191 step 3a, a full seal state and its cost;
    // the signed parts of src/shared/testdata/seal_vectors.json)
    const mkseal = b.addExecutable(.{
        .name = "mkseal",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/build/mkseal.zig"),
            .target = b.graph.host,
            .optimize = .safe, // as the contracts are built, for a fair native/Wasm ratio
            .imports = mods.imports(&.{ "freenet", "seals", "sealcheck", "seal_contract", "records", "runs", "profile", "policy", "chunks", "ed25519" }),
        }),
    });
    const run_mkseal = b.addRunArtifact(mkseal);
    run_mkseal.addArtifactArg(seal);
    run_mkseal.addPassthruArgs();
    b.step("mkseal", "Sign a full test seal state (-- <out dir>) or the seal vectors (-- --vectors <file>)").dependOn(&run_mkseal.step);

    // zig build mkciwanted -- <out dir>   (test-only: HV-130, a full ci-wanted shard and its cost)
    const mkciwanted = b.addExecutable(.{
        .name = "mkciwanted",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/build/mkciwanted.zig"),
            .target = b.graph.host,
            .optimize = .safe, // as the contracts are built, for a fair native/Wasm ratio
            .imports = mods.imports(&.{ "freenet", "ciwanted", "ci_wanted_contract", "records" }),
        }),
    });
    const run_mkciwanted = b.addRunArtifact(mkciwanted);
    run_mkciwanted.addArtifactArg(ci_wanted);
    run_mkciwanted.addPassthruArgs();
    b.step("mkciwanted", "Sign a full test ci-wanted shard state: -- <out dir>").dependOn(&run_mkciwanted.step);

    // zig build mkshards -- <out dir>   (test-only: HV-77)
    const mkshards = b.addExecutable(.{
        .name = "mkshards",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/build/mkshards.zig"),
            .target = b.graph.host,
            .optimize = .safe, // as the contracts are built, for a fair native/Wasm ratio
            .imports = mods.imports(&.{ "freenet", "meadow_shard", "records" }),
        }),
    });
    const run_mkshards = b.addRunArtifact(mkshards);
    run_mkshards.addArtifactArg(meadow_shard);
    run_mkshards.addPassthruArgs();
    b.step("mkshards", "Sign full test meadow-shard states: -- <out dir>").dependOn(&run_mkshards.step);

    // zig build mkcost -- <out dir> [<records>]   (test-only: HV-39)
    const mkcost = b.addExecutable(.{
        .name = "mkcost",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/build/mkcost.zig"),
            .target = b.graph.host,
            .optimize = .safe, // as the contracts are built, for a fair native/Wasm ratio
            .imports = mods.imports(&.{ "freenet", "honey", "meadow", "records" }),
        }),
    });
    const run_mkcost = b.addRunArtifact(mkcost);
    run_mkcost.addArtifactArg(honey);
    run_mkcost.addArtifactArg(meadow);
    run_mkcost.addPassthruArgs();
    b.step("mkcost", "Sign full test honey and meadow states: -- <out dir> [<records>]").dependOn(&run_mkcost.step);

    const test_step = b.step("test", "Run unit tests and Wasm ABI checks");
    // the remote helper's own tests (it embeds the contracts, so it isn't in addTests' list)
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = remote_module })).step);
    // hive-runner's own tests (HV-124: its planning, the job script, the sandboxes' command lines)
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = runner_module })).step);
    // the release tool's tests: the helper's copy of hashes.txt, the tools id (HV-64),
    // released keepers, hives and combs staying listed (HV-138; the real file too)
    const release_test_module = b.createModule(.{
        .root_source_file = b.path("src/build/release.zig"),
        .target = b.graph.host,
    });
    release_test_module.addAnonymousImport("hashes.txt", .{ .root_source_file = b.path("release/hashes.txt") });
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = release_test_module })).step);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = fonts_tool.root_module })).step);
    // mktools' tests: the install scripts it writes (HV-53)
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/build/mktools.zig"),
        .target = b.graph.host,
        .imports = mods.imports(&.{ "freenet", "archive", "tools" }),
    }) })).step);
    // the keeper's tests: with the hive code hash it imports (so not in addTests' list)
    const keeper_tests = b.createModule(.{
        .root_source_file = b.path("src/keeper/keeper.zig"),
        .target = b.graph.host,
        .imports = mods.imports(&.{ "freenet", "records", "ed25519", "hive", "buzz" }),
    });
    keeper_tests.addAnonymousImport("hive_code", .{ .root_source_file = hive_code });
    keeper_tests.addAnonymousImport("kept_codes", .{ .root_source_file = kept_codes });
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = keeper_tests })).step);
    // every module's own tests (only a build's root module runs its tests)
    for (sources) |src| test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = mods.testModule(src.name) })).step);
    // ed25519's tests, against the verifier's parts (field, curve) and vectors
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/shared/ed25519/tests.zig"),
        .target = b.graph.host,
        .imports = mods.imports(&.{"freenet"}),
    }) })).step);
    freenet.addTests(b, dep, test_step, .{
        .delegates = &.{keeper},
        .contracts = &.{ hive, comb, buzz, buzz_thread, buzz_index, profile, honey, meadow, meadow_shard, source, chunk, ci, ci_board, ci_wanted, seal, app.contract },
    });

    // HV-78: `git hive mcp`'s reading of issues (src/shared/views.zig) on fixtures the
    // page's own functions read (tests/mcp_threads_test.js, run by test-web)
    const mcp_check = b.addExecutable(.{ .name = "mcp-check", .root_module = b.createModule(.{
        .root_source_file = b.path("src/helper/mcpcheck.zig"),
        .target = b.graph.host,
        .imports = mods.imports(&.{ "freenet", "views", "buzz", "thread", "index", "buzzlines", "records" }),
    }) });
    const run_mcp_check = b.addRunArtifact(mcp_check);
    run_mcp_check.addPassthruArgs();
    b.step("mcp-check", "Read the issue fixtures as `git hive mcp` does: -- <fixture dir>").dependOn(&run_mcp_check.step);

    // The manifests, chunk ids, parity bytes and groups src/shared/chunks.zig and parity.zig make
    // of the cases tests/chunks_check.js wrote, for it to compare with the page's (test-web)
    const chunks_check = b.addExecutable(.{ .name = "chunks-check", .root_module = b.createModule(.{
        .root_source_file = b.path("src/build/chunkscheck.zig"),
        .target = b.graph.host,
        .optimize = .safe,
        .imports = mods.imports(&.{ "freenet", "chunks", "parity" }),
    }) });
    const run_chunks_check = b.addRunArtifact(chunks_check);
    run_chunks_check.addPassthruArgs();
    b.step("chunks-check", "Read a chunked push's test cases as the git helper does: -- <dir>").dependOn(&run_chunks_check.step);

    // The page's JavaScript (git.js, hive.js), in JavaScriptCore: macOS only.
    const web_tests = b.addSystemCommand(&.{ "sh", "tests/run-jsc.sh" });
    b.step("test-web", "Run the page's JavaScript tests (macOS)").dependOn(&web_tests.step);
}

/// HV-170: a contract's code as mkxz packs it, for the helper and runner to embed.
fn packWasm(b: *std.Build, mkxz: *std.Build.Step.Compile, contract: *std.Build.Step.Compile) std.Build.LazyPath {
    const run = b.addRunArtifact(mkxz);
    run.addArtifactArg(contract);
    return run.addOutputFileArg(b.fmt("{s}.wasm.xz", .{contract.name}));
}
