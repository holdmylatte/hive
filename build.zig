//! Hive. See DESIGN.md for the parts and phases.

const std = @import("std");
const freenet = @import("freenet");

/// src/release.zig `test_meadow_owner`: the public meadow's owner in test builds (HV-63).
const release_tool_test_owner = "62a611b472d89b0e5fc93c069b9f700b4c552d55bc0e87b56008ef17b6b2bebe";

/// What `git hive mcp` (HV-78) adds to the git helper's module: the code
/// hashes of the contracts it reads, and the public meadow's owner.
const HelperExtras = struct { codes: std.Build.LazyPath, options: *std.Build.Module };

pub fn build(b: *std.Build) void {
    const dep = b.dependencyFromBuildZig(freenet, .{});

    // Releases (HV-03, DESIGN.md "Releases"): every module against
    // release/hashes.txt, as in freenet-coin. A changed module is a new
    // contract or keeper (hives and pushes at new addresses, empty secrets),
    // so a release build (-Drelease) fails on any difference and says what it
    // means; a test build doesn't check. The tool also writes versions.js:
    // the released hashes, for the page to find what earlier releases made.
    const is_release = b.option(bool, "release", "A release for the real network: fail unless every module matches release/hashes.txt") orelse false;
    // The site's signing key, by its `fdev website init` name: a release is
    // signed with the production key, so the site's address on the real
    // network never comes from a test build's key.
    const signing_key = if (is_release) "hive-production" else "hive";

    const hive = freenet.addContract(b, dep, .{
        .name = "hive",
        .root_source_file = b.path("src/hive.zig"),
    });
    const comb = freenet.addContract(b, dep, .{
        .name = "comb",
        .root_source_file = b.path("src/comb.zig"),
    });
    const buzz = freenet.addContract(b, dep, .{
        .name = "buzz",
        .root_source_file = b.path("src/buzz.zig"),
    });
    // issues past the buzz's limit (HV-73): a contract per thread, and an index
    const buzz_thread = freenet.addContract(b, dep, .{
        .name = "buzz-thread",
        .root_source_file = b.path("src/thread.zig"),
    });
    const buzz_index = freenet.addContract(b, dep, .{
        .name = "buzz-index",
        .root_source_file = b.path("src/index.zig"),
    });
    const profile = freenet.addContract(b, dep, .{
        .name = "profile",
        .root_source_file = b.path("src/profile.zig"),
    });
    const honey = freenet.addContract(b, dep, .{
        .name = "honey",
        .root_source_file = b.path("src/honey.zig"),
    });
    const meadow = freenet.addContract(b, dep, .{
        .name = "meadow",
        .root_source_file = b.path("src/meadow.zig"),
    });
    // a public meadow past 1000 hives (HV-77): one shard of it
    const meadow_shard = freenet.addContract(b, dep, .{
        .name = "meadow-shard",
        .root_source_file = b.path("src/meadow_shard.zig"),
    });
    const tools = freenet.addContract(b, dep, .{
        .name = "tools",
        .root_source_file = b.path("src/tools.zig"),
    });
    const keeper = freenet.addDelegate(b, dep, .{
        .name = "keeper",
        .root_source_file = b.path("src/keeper.zig"),
    });
    // The keeper reads a hive's state to check a page's branch moves (HV-13),
    // so it knows the hive contract's code hash ("hive_code"). Every change
    // to the hive contract is therefore a keeper change too (HV-04, upgrades).
    const mkcodehash = b.addRunArtifact(b.addExecutable(.{ .name = "mkcodehash", .root_module = b.createModule(.{
        .root_source_file = b.path("src/mkcodehash.zig"),
        .target = b.graph.host,
    }) }));
    mkcodehash.addArtifactArg(hive);
    const hive_code = mkcodehash.addOutputFileArg("hive_code.zig");
    keeper.root_module.addAnonymousImport("hive_code", .{ .root_source_file = hive_code });
    // The git helper signs as the user through the keeper (HV-79): it finds
    // the keeper by its code hash and the app's id (the keeper's params).
    const mkkeeperhash = b.addRunArtifact(b.addExecutable(.{ .name = "mkcodehash", .root_module = b.createModule(.{
        .root_source_file = b.path("src/mkcodehash.zig"),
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
        .root_source_file = b.path("src/mkcodehash.zig"),
        .target = b.graph.host,
    }) }));
    mkcodes.addArg("--multi");
    const contract_codes = mkcodes.addOutputFileArg("contract_codes.zig");
    for ([_]struct { []const u8, *std.Build.Step.Compile }{
        .{ "buzz", buzz },           .{ "buzz_thread", buzz_thread }, .{ "buzz_index", buzz_index },
        .{ "profile", profile },     .{ "honey", honey },             .{ "meadow_shard", meadow_shard },
    }) |c| mkcodes.addArtifactArg2(c[1], .{ .prefix = b.fmt("{s}=", .{c[0]}) });
    // The public meadow's owner key (HV-63): a dedicated identity's, for a
    // release; test builds use a test key whose seed the tests restore. The
    // page has it from versions.js; the git helper reads the meadow too (HV-78).
    const meadow_owner = b.option([]const u8, "meadow-owner", "The public meadow's owner key, as \"Copy your key\" gives it or in hex (HV-63); a release needs the real one") orelse release_tool_test_owner;
    const helper_options = b.addOptions();
    helper_options.addOption([]const u8, "meadow_owner", meadow_owner);
    // the version `git hive mcp` gives MCP clients (serverInfo)
    helper_options.addOption([]const u8, "version", @import("build.zig.zon").version);
    const helper_extras: HelperExtras = .{ .codes = contract_codes, .options = helper_options.createModule() };

    // src/release.zig: the release check and versions.js (below), and the git
    // helper's copy of release/hashes.txt (HV-64): only the hive and comb lines
    // it reads, without this build's own, so a `tools` line (or a comment, or
    // the release step's `current hive`/`current comb` lines) doesn't change the
    // helper's binaries, and with them the tools id that line pins.
    const release_tool = b.addExecutable(.{ .name = "release", .root_module = b.createModule(.{
        .root_source_file = b.path("src/release.zig"),
        .target = b.graph.host,
    }) });
    const helper_hashes_run = b.addRunArtifact(release_tool);
    helper_hashes_run.addArg("helper");
    helper_hashes_run.addFileArg(b.path("release/hashes.txt"));
    const helper_hashes = helper_hashes_run.addOutputFileArg("hashes.txt");
    helper_hashes_run.addArtifactArg2(hive, .{ .prefix = "hive=" });
    helper_hashes_run.addArtifactArg2(comb, .{ .prefix = "comb=" });

    // git-remote-hive (HV-11): plain git for hives, installed to zig-out/bin,
    // under its second name too (git-hive: `git hive whoami`). It
    // addresses hives and pushes with the contract code this build makes.
    const helperModule = struct {
        fn make(bb: *std.Build, d: *std.Build.Dependency, target: std.Build.ResolvedTarget, optimize: std.lang.Optimize, contracts: [5]*std.Build.Step.Compile, hashes: std.Build.LazyPath, keeper_hash: std.Build.LazyPath, app: std.Build.LazyPath, extras: HelperExtras) *std.Build.Module {
            const m = bb.createModule(.{
                .root_source_file = bb.path("src/remote.zig"),
                .target = target,
                .optimize = optimize,
                .strip = optimize != .debug,
                .imports = &.{.{ .name = "freenet", .module = d.module("freenet") }},
            });
            m.addAnonymousImport("hive.wasm", .{ .root_source_file = contracts[0].getEmittedBin() });
            m.addAnonymousImport("comb.wasm", .{ .root_source_file = contracts[1].getEmittedBin() });
            // `git hive mcp`'s posts (HV-78 step 2): a new thread's part, or a missing buzz or
            // index part, is put with its contract's code, as the page puts them
            m.addAnonymousImport("buzz.wasm", .{ .root_source_file = contracts[2].getEmittedBin() });
            m.addAnonymousImport("buzz-thread.wasm", .{ .root_source_file = contracts[3].getEmittedBin() });
            m.addAnonymousImport("buzz-index.wasm", .{ .root_source_file = contracts[4].getEmittedBin() });
            m.addAnonymousImport("comb.html", .{ .root_source_file = bb.path("src/comb.html") });
            // earlier releases' hive and comb code (HV-31): what they made is read at older addresses
            m.addAnonymousImport("hashes.txt", .{ .root_source_file = hashes });
            // the keeper, to sign as the user once this machine is paired (HV-79)
            m.addAnonymousImport("keeper_code", .{ .root_source_file = keeper_hash });
            m.addAnonymousImport("app_id.txt", .{ .root_source_file = app });
            // `git hive mcp` (HV-78): the contracts it reads, and the public meadow's owner
            m.addAnonymousImport("contract_codes", .{ .root_source_file = extras.codes });
            m.addImport("build_options", extras.options);
            return m;
        }
    }.make;
    const remote_module = helperModule(b, dep, b.graph.host, .safe, .{ hive, comb, buzz, buzz_thread, buzz_index }, helper_hashes, keeper_code, app_id, helper_extras);
    b.installArtifact(b.addExecutable(.{ .name = "git-remote-hive", .root_module = remote_module }));
    b.installArtifact(b.addExecutable(.{ .name = "git-hive", .root_module = remote_module }));

    // The helper for each platform, in the tools contract (HV-30, src/tools.zig):
    // zig-out/tools/ (state, params, key, for fdev publish) and toolsinfo.js,
    // which tells the page where to find it.
    const mktools = b.addRunArtifact(b.addExecutable(.{ .name = "mktools", .root_module = b.createModule(.{
        .root_source_file = b.path("src/mktools.zig"),
        .target = b.graph.host,
        .optimize = .safe,
        .imports = &.{.{ .name = "freenet", .module = dep.module("freenet") }},
    }) }));
    mktools.addArtifactArg(tools);
    // the site's address, for the download page's header and links back: it
    // depends only on the signing key, so the site can embed the tools' key
    mktools.addFileArg(app_id);
    const tools_dir = mktools.addOutputDirectoryArg("tools");
    const tools_js = mktools.addOutputFileArg("toolsinfo.js");
    for ([_]struct { []const u8, std.Target.Query }{
        .{ "macos-arm64", .{ .cpu_arch = .aarch64, .os_tag = .macos } },
        .{ "macos-x86_64", .{ .cpu_arch = .x86_64, .os_tag = .macos } },
        .{ "linux-x86_64", .{ .cpu_arch = .x86_64, .os_tag = .linux, .abi = .musl } },
        .{ "linux-arm64", .{ .cpu_arch = .aarch64, .os_tag = .linux, .abi = .musl } },
        // Windows (HV-40): stored without .exe (tools.zig names), installed as git-remote-hive.exe
        .{ "windows-x86_64", .{ .cpu_arch = .x86_64, .os_tag = .windows } },
        .{ "windows-arm64", .{ .cpu_arch = .aarch64, .os_tag = .windows } },
    }) |p| {
        const exe = b.addExecutable(.{ .name = b.fmt("git-remote-hive-{s}", .{p[0]}), .root_module = helperModule(b, dep, b.resolveTargetQuery(p[1]), .safe, .{ hive, comb, buzz, buzz_thread, buzz_index }, helper_hashes, keeper_code, app_id, helper_extras) });
        mktools.addArtifactArg2(exe, .{ .prefix = b.fmt("{s}=", .{p[0]}) });
    }
    b.getInstallStep().dependOn(&b.addInstallDirectory(.{ .source_dir = tools_dir, .install_dir = .prefix, .install_subdir = "tools" }).step);
    b.installArtifact(tools); // zig-out/bin/tools.wasm, to publish zig-out/tools with

    // The page needs src/comb.html byte for byte to build combs the contract accepts.
    const comb_page_js = b.addWriteFiles().add("combpage.js", b.fmt(
        "// Generated by build.zig from src/comb.html: the page every comb holds.\nconst HIVE_COMB_PAGE = {f};\n",
        .{std.json.fmt(@embedFile("src/comb.html"), .{})},
    ));

    const site_version = b.option(u32, "site-version", "The site's release number (default: the build time); fix it to rebuild a site byte for byte");
    const release = b.addRunArtifact(release_tool);
    release.addArg(if (is_release) "release" else "test");
    release.addFileArg(b.path("release/hashes.txt"));
    const versions_js = release.addOutputFileArg("versions.js");
    // the public meadow's owner key (above)
    release.addArg(b.fmt("meadow-owner:{s}", .{meadow_owner}));
    // Hive's version (HV-68): build.zig.zon's, for the header's pill (-dev in a
    // test build). Only versions.js has it: no module, not the git helper.
    release.addArg(b.fmt("app-version:{s}", .{@import("build.zig.zon").version}));
    release.addArtifactArg2(keeper, .{ .prefix = "keeper=" });
    release.addArtifactArg2(hive, .{ .prefix = "hive=" });
    release.addArtifactArg2(comb, .{ .prefix = "comb=" });
    release.addArtifactArg2(buzz, .{ .prefix = "buzz=" });
    release.addArtifactArg2(buzz_thread, .{ .prefix = "buzz-thread=" });
    release.addArtifactArg2(buzz_index, .{ .prefix = "buzz-index=" });
    release.addArtifactArg2(profile, .{ .prefix = "profile=" });
    release.addArtifactArg2(honey, .{ .prefix = "honey=" });
    release.addArtifactArg2(meadow, .{ .prefix = "meadow=" });
    release.addArtifactArg2(meadow_shard, .{ .prefix = "meadow-shard=" });
    // the tools contract by its instance id (code and params, so the binaries,
    // install scripts and download page): what the site's install line names
    release.addArtifactArg2(tools, .{ .prefix = "tools=" });
    release.addPrefixedFileArg("params.tools=", tools_dir.path(b, "params.bin"));

    const app = freenet.addWebApp(b, dep, .{
        .page = b.path("web/index.html"),
        .signing_key = signing_key, // `fdev website init hive` (and `hive-production` for releases), once per machine
        .version = site_version,
        .delegates = &.{keeper},
        .contracts = &.{ hive, comb, buzz, buzz_thread, buzz_index, profile, honey, meadow, meadow_shard },
        .files = &.{
            .{ .name = "style.css", .path = b.path("web/style.css") },
            .{ .name = "theme.js", .path = b.path("web/theme.js") },
            .{ .name = "combpage.js", .path = comb_page_js },
            .{ .name = "versions.js", .path = versions_js },
            .{ .name = "toolsinfo.js", .path = tools_js },
            .{ .name = "git.js", .path = b.path("web/git.js") },
            .{ .name = "hive.js", .path = b.path("web/hive.js") },
            .{ .name = "buzz.js", .path = b.path("web/buzz.js") },
            .{ .name = "threads.js", .path = b.path("web/threads.js") },
            .{ .name = "profile.js", .path = b.path("web/profile.js") },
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
    // git helper's tools contract (HV-30) to your node, together. The tools'
    // address changes with the helper, so publishing only the site leaves the
    // page's install line pointing at a contract the node doesn't have.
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
    pub_tools.addArtifactArg(tools);
    pub_tools.addArg("--parameters");
    pub_tools.addFileArg(tools_dir.path(b, "params.bin"));
    pub_tools.addArgs(&.{ "contract", "--state" });
    pub_tools.addFileArg(tools_dir.path(b, "state.bin"));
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
            .root_source_file = b.path("src/mkcomb.zig"),
            .target = b.graph.host,
            .optimize = .safe,
            .imports = &.{.{ .name = "freenet", .module = dep.module("freenet") }},
        }),
    });
    const run_mkcomb = b.addRunArtifact(mkcomb);
    run_mkcomb.addArtifactArg(comb);
    run_mkcomb.addPassthruArgs();
    b.step("mkcomb", "Turn a git bundle into a comb: -- <bundle> <out dir> [<earlier bundle>...]").dependOn(&run_mkcomb.step);

    // zig build mkhive -- <out dir> <combs> <refs> [<covers>]   (test-only: HV-06)
    const mkhive = b.addExecutable(.{
        .name = "mkhive",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/mkhive.zig"),
            .target = b.graph.host,
            .optimize = .safe, // as the contracts are built, for a fair native/Wasm ratio
            .imports = &.{.{ .name = "freenet", .module = dep.module("freenet") }},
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
            .root_source_file = b.path("src/mkbuzz.zig"),
            .target = b.graph.host,
            .optimize = .safe, // as the contracts are built, for a fair native/Wasm ratio
            .imports = &.{.{ .name = "freenet", .module = dep.module("freenet") }},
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
            .root_source_file = b.path("src/mkthreads.zig"),
            .target = b.graph.host,
            .optimize = .safe, // as the contracts are built, for a fair native/Wasm ratio
            .imports = &.{.{ .name = "freenet", .module = dep.module("freenet") }},
        }),
    });
    const run_mkthreads = b.addRunArtifact(mkthreads);
    run_mkthreads.addArtifactArg(buzz_thread);
    run_mkthreads.addArtifactArg(buzz_index);
    run_mkthreads.addPassthruArgs();
    b.step("mkthreads", "Sign full test buzz-thread and buzz-index states: -- <out dir>").dependOn(&run_mkthreads.step);

    // zig build mkshards -- <out dir>   (test-only: HV-77)
    const mkshards = b.addExecutable(.{
        .name = "mkshards",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/mkshards.zig"),
            .target = b.graph.host,
            .optimize = .safe, // as the contracts are built, for a fair native/Wasm ratio
            .imports = &.{.{ .name = "freenet", .module = dep.module("freenet") }},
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
            .root_source_file = b.path("src/mkcost.zig"),
            .target = b.graph.host,
            .optimize = .safe, // as the contracts are built, for a fair native/Wasm ratio
            .imports = &.{.{ .name = "freenet", .module = dep.module("freenet") }},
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
    // the release tool's tests: the helper's copy of hashes.txt, the tools id (HV-64)
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = release_tool.root_module })).step);
    // mktools' tests: the install scripts it writes (HV-53)
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = b.createModule(.{
        .root_source_file = b.path("src/mktools.zig"),
        .target = b.graph.host,
        .imports = &.{.{ .name = "freenet", .module = dep.module("freenet") }},
    }) })).step);
    // the keeper's tests: with the hive code hash it imports (so not in addTests' list)
    const keeper_tests = b.createModule(.{
        .root_source_file = b.path("src/keeper.zig"),
        .target = b.graph.host,
        .imports = &.{.{ .name = "freenet", .module = dep.module("freenet") }},
    });
    keeper_tests.addAnonymousImport("hive_code", .{ .root_source_file = hive_code });
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = keeper_tests })).step);
    freenet.addTests(b, dep, test_step, .{
        // each file's tests include those of the files it imports (records, archive)
        .sources = &.{ b.path("src/hive.zig"), b.path("src/comb.zig"), b.path("src/buzz.zig"), b.path("src/thread.zig"), b.path("src/index.zig"), b.path("src/profile.zig"), b.path("src/honey.zig"), b.path("src/meadow.zig"), b.path("src/meadow_shard.zig"), b.path("src/tools.zig"), b.path("src/views.zig"), b.path("src/ed25519/tests.zig") },
        .delegates = &.{keeper},
        .contracts = &.{ hive, comb, buzz, buzz_thread, buzz_index, profile, honey, meadow, meadow_shard, tools, app.contract },
    });

    // HV-78: `git hive mcp`'s reading of issues (src/views.zig) on fixtures the
    // page's own functions read (tests/mcp_threads_test.js, run by test-web)
    const mcp_check = b.addExecutable(.{ .name = "mcp-check", .root_module = b.createModule(.{
        .root_source_file = b.path("src/mcpcheck.zig"),
        .target = b.graph.host,
        .imports = &.{.{ .name = "freenet", .module = dep.module("freenet") }},
    }) });
    const run_mcp_check = b.addRunArtifact(mcp_check);
    run_mcp_check.addPassthruArgs();
    b.step("mcp-check", "Read the issue fixtures as `git hive mcp` does: -- <fixture dir>").dependOn(&run_mcp_check.step);

    // The page's JavaScript (git.js, hive.js), in JavaScriptCore: macOS only.
    const web_tests = b.addSystemCommand(&.{ "sh", "tests/run-jsc.sh" });
    b.step("test-web", "Run the page's JavaScript tests (macOS)").dependOn(&web_tests.step);
}
