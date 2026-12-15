// Demo data for the UI prototype (phase 0). Replaced by the hive, comb and
// profile contracts in phase 1. Everything here is made up.
"use strict";

const HiveDemo = (() => {
  const users = {
    mira: { name: "Mira", key: "7Hq3vXk9RmW2pT8cN4bYdL6sJfA1eG5uZo9KxQrVtB3", bio: "Building Hive. Likes Zig, bees and slow mornings." },
    theo: { name: "Theo", key: "4sh72F4UcXpQ9wN3kLmR8vT1bYzE6dJ5gHoA2iKfPq7", bio: "Waggle dance enthusiast. QR codes everywhere." },
    ana: { name: "Ana", key: "9PzLk2mQ8xR5vN1cB7tY3wJ6hF4dG0sKaE9uIoTr2Wn", bio: "CSS that looks like honey." },
    juno: { name: "Juno", key: "2BvN8cX4mZ1qW7eR5tY9uI3oP6aS0dF2gH8jK4lLm5Q", bio: "Static sites, dynamic opinions." },
  };

  const me = "mira";

  const hiveFiles = {
    // HV-122: CI's job file (web/ci.js), shown above the file and in Settings
    ".hive/ci": { msg: "Run the tests in CI", when: 1, content: `# CI: what hive-runner runs, and whose results count
runners:
  ${"a1".repeat(32)}  # mira's mac mini

job test
  platforms: linux-x86_64 macos-arm64
  deps: zig
  run: zig build test
  run: zig build test-web

# strangers' runners may help too (HV-130), on the jobs' platforms
open:
  agree: 2
  score: 25
` },
    // HV-191: the merge policy (web/policy.js), shown above the file and in Settings
    ".hive/policy": { msg: "Run the tests in CI", when: 1, content: `# what a change to main needs before it becomes main
rule src/contracts/** src/shared/**
  passes: 2 independent
  maintainers: 2
rule docs/** *.md
  passes: 1
rule *
  passes: 1
  maintainers: 1
` },
    "README.md": { msg: "Write the README", when: 1, content: `# Hive 🐝

![Three hexagons, a honeycomb](docs/comb.svg)

A code host on **Freenet**. Repositories live in the swarm of
peers, with no central server.

## Push your first commits

\`\`\`sh
git bundle create push.bundle --all
\`\`\`

Then drop \`push.bundle\` on the repository's **Push** tab. Each push is
stored on Freenet as a git bundle that never changes.

## Clone

\`\`\`sh
git init hive && cd hive
curl -sO http://127.0.0.1:7509/v1/contract/web/<push>/push.bundle
git fetch push.bundle 'refs/*:refs/*'
\`\`\`

## How it works

- **Repository** contract (\`hive\`): branches, pushes and maintainers, signed by their keys
- **Push** contract (\`comb\`): one git bundle, addressed by its hash
- **Your key** (\`keeper\` delegate): stays on your own node, never leaves it

Version control, without the queen.
` },
    "docs/comb.svg": { msg: "Write the README", when: 1, content: `<svg xmlns="http://www.w3.org/2000/svg" width="180" height="60" viewBox="0 0 180 60">
  <defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ffd36e"/><stop offset="1" stop-color="#f08a4b"/></linearGradient></defs>
  <g fill="url(#g)" stroke="#24100a" stroke-opacity=".25">
    <polygon points="30,4 54,17 54,43 30,56 6,43 6,17"/>
    <polygon points="90,4 114,17 114,43 90,56 66,43 66,17"/>
    <polygon points="150,4 174,17 174,43 150,56 126,43 126,17"/>
  </g>
</svg>
` },
    // HV-96: a binary file (a NUL byte), which code search skips
    "docs/bee.png": { msg: "Write the README", when: 1, content: "\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x10\0\0\0\x10\b\x06\0\0\0\x1f\xf3\xffa honey" },
    "DESIGN.md": { msg: "Describe merges for ref slots", when: 2, content: `# Hive: design

The hive contract keeps one ref slot per (ref, signer) and takes the
highest seq. The effective ref is the highest seq among the keepers.
` },
    "build.zig": { msg: "Wire up contracts and the keeper", when: 3, content: `const std = @import("std");
const freenet = @import("freenet");

pub fn build(b: *std.Build) void {
    const dep = b.dependencyFromBuildZig(freenet, .{});

    const hive = freenet.addContract(b, dep, .{ .name = "hive", .root_source_file = b.path("src/hive.zig") });
    const comb = freenet.addContract(b, dep, .{ .name = "comb", .root_source_file = b.path("src/comb.zig") });
    const keeper = freenet.addDelegate(b, dep, .{ .name = "keeper", .root_source_file = b.path("src/keeper.zig") });

    const app = freenet.addWebApp(b, dep, .{
        .page = b.path("web/index.html"),
        .signing_key = "hive",
        .delegates = &.{keeper},
        .contracts = &.{ hive, comb },
    });
    b.getInstallStep().dependOn(app.install);
}
` },
    "src/hive.zig": { msg: "Ref slots: highest seq per signer", when: 2, content: `//! The hive contract: refs, combs and keepers of one repository.
const std = @import("std");
const freenet = @import("freenet");

comptime {
    freenet.exportContract(@This());
}

const header = "hive-repo-v1";
const max_refs = 1000;

/// One slot per (ref, signer). The merge keeps the highest seq, so it is
/// commutative and idempotent.
const RefSlot = struct {
    name: []const u8,
    signer: [32]u8,
    seq: u64,
    target: [20]u8,
    sig: [64]u8,
};

pub fn updateState(c: *freenet.Contract, state: []const u8, updates: *freenet.Updates) !freenet.UpdateResult {
    var hive = try Hive.parse(c.allocator, state);
    while (try updates.next()) |u| switch (u) {
        .delta => |d| try hive.merge(try Hive.parseRecords(c.allocator, d)),
        .state => |s| try hive.merge(try Hive.parse(c.allocator, s)),
        else => return c.fail("hives have no related contracts"),
    };
    return .{ .new_state = try hive.serialize(c.allocator) };
}
` },
    "src/comb.zig": { msg: "Check the pack trailer", when: 4, content: `//! A comb: one git bundle, content-addressed (params = BLAKE3(state)).
const std = @import("std");
const freenet = @import("freenet");

comptime {
    freenet.exportContract(@This());
}

pub fn validateState(c: *freenet.Contract, state: []const u8, _: freenet.RelatedContracts) !freenet.ValidateResult {
    const want = freenet.types.blake3(&.{state});
    if (!std.mem.eql(u8, c.parameters, &want)) return .invalid;
    const bundle = parseBundle(state) catch return .invalid;
    return if (packTrailerOk(bundle.pack)) .valid else .invalid;
}
` },
    "src/keeper.zig": { msg: "Sign typed records only", when: 5, content: `//! The keeper: your Ed25519 key, on your own node. Signs hive records.
const std = @import("std");
const freenet = @import("freenet");
const Ed25519 = std.crypto.sign.Ed25519;

comptime {
    freenet.exportDelegate(@This());
}

pub fn handle(d: *freenet.Delegate, msg: freenet.Inbound) !void {
    const app = switch (msg) {
        .application => |a| a,
        else => return,
    };
    try d.requireApp(); // only Hive itself may ask
    const key = try loadOrCreateKey(d);
    // "whoami", "sign-ref", "sign-comb", "sign-meta": never "sign these bytes"
    try dispatch(d, key, app.payload);
}
` },
    "web/index.html": { msg: "Hexagon avatars", when: 1, content: `<!doctype html>
<meta charset="utf-8">
<title>Hive</title>
<link rel="stylesheet" href="style.css">
<main id="app"></main>
<script src="freenet.js"></script>
<script src="app.js"></script>
` },
    "web/app.js": { msg: "Honeycomb activity graph", when: 0, content: `// Router + views. Hexes for identity and activity, nothing else.
function honeycomb(days) {
  const r = 5, w = Math.sqrt(3) * r;
  return days.map((n, i) => hexAt(Math.floor(i / 7) * w, (i % 7) * 1.5 * r, shade(n)));
}
` },
    "LICENSE": { msg: "AGPL-3.0", when: 9, content: "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007\n" },
  };

  const commitMsgs = [
    ["Honeycomb activity graph", "mira", 0],
    ["Hexagon avatars", "ana", 1],
    ["Write the README", "mira", 1],
    ["Ref slots: highest seq per signer", "mira", 2],
    ["Describe merges for ref slots", "theo", 2],
    ["Wire up contracts and the keeper", "mira", 3],
    ["Check the pack trailer", "mira", 4],
    ["Sign typed records only", "mira", 5],
    ["Bundle drop zone on the push page", "juno", 6],
    ["Parse bundle v2 and v3 headers", "mira", 6],
    ["Dark comb header", "ana", 8],
    ["AGPL-3.0", "mira", 9],
    ["Plant the hive", "mira", 10],
  ];

  // Deterministic fake shas, so links stay stable between reloads.
  const fakeSha = (seed) => {
    let x = 2166136261;
    let out = "";
    for (let i = 0; out.length < 40; i++) {
      x ^= seed.charCodeAt(i % seed.length) + i;
      x = Math.imul(x, 16777619) >>> 0;
      out += x.toString(16).padStart(8, "0");
    }
    return out.slice(0, 40);
  };

  const commits = commitMsgs.map(([title, author, daysAgo]) => ({ sha: fakeSha(title), title, author, daysAgo }));

  const diff = [
    ["hunk", "@@ -12,6 +12,18 @@ function render() {"],
    ["", "  const page = document.getElementById(\"page\");"],
    ["", "  page.innerHTML = \"\";"],
    ["del", "  page.append(grid(days));"],
    ["add", "  page.append(honeycomb(days));"],
    ["add", "}"],
    ["add", ""],
    ["add", "function honeycomb(days) {"],
    ["add", "  const r = 5, w = Math.sqrt(3) * r;"],
    ["add", "  return days.map((n, i) => hexAt(Math.floor(i / 7) * w, (i % 7) * 1.5 * r, shade(n)));"],
    ["", "}"],
  ];

  const simpleHive = (owner, name, description, lang, topics, honey, swarms, readme, extra = {}) => ({
    owner, name, description, lang, topics, honey, swarms,
    defaultBranch: "main",
    branches: [{ name: "main", sha: fakeSha(name + "main"), signer: owner, seq: 7 }],
    combs: 3 + (name.length % 5),
    commits: [{ sha: fakeSha(name + "1"), title: "Plant the hive", author: owner, daysAgo: 12 + name.length }],
    files: { "README.md": { msg: "Plant the hive", when: 12, content: readme }, ...extra },
    pollen: [], buzz: [],
  });

  const hives = [
    {
      owner: "mira", name: "hive",
      description: "A code host on Freenet. Version control, without the queen.",
      lang: "Zig", topics: ["freenet", "git", "zig", "p2p"],
      honey: 128, swarms: 9,
      defaultBranch: "main",
      branches: [
        { name: "main", sha: commits[0].sha, signer: "mira", seq: 41 },
        { name: "buzz", sha: fakeSha("buzz"), signer: "theo", seq: 6 },
        { name: "remote-helper", sha: fakeSha("remote-helper"), signer: "mira", seq: 3 },
      ],
      // HV-17: an annotated tag on the tip, a lightweight one further back
      tags: [
        { name: "v0.2.0", back: 0, signer: "mira", message: "Hive 0.2: issues and pull requests\n\nBuzz threads, pollen from forks, and a moderation log." },
        { name: "v0.1.0", back: 3, signer: "mira" },
      ],
      combs: 17,
      keepers: ["mira", "theo"],
      commits, files: hiveFiles, diff,
      pollen: [
        // HV-99: a reference to issue 14 (its id start, as ref gives it), shown on 14 as a backlink
        { n: 12, title: "Issues and pull requests on one contract", author: "theo", status: "open", daysAgo: 1, from: "theo/hive:buzz", labels: [2], draft: true, tip: "buzz",
          body: (ref) => `Issues and pull requests share one buzz contract. Compaction stays a question of its own: #${ref(14, "issue")}.` },
        { n: 11, title: "Push page: show prerequisites before uploading", author: "juno", status: "merged", daysAgo: 6, from: "juno/hive:prereqs" },
        { n: 9, title: "Light theme: warmer wax", author: "ana", status: "merged", daysAgo: 8, from: "ana/hive:wax", labels: [4] },
        { n: 7, title: "Store refs as JSON", author: "juno", status: "closed", daysAgo: 11, from: "juno/hive:json-refs" },
        // HV-125: a pull request from someone who isn't a maintainer: CI waits for a maintainer's approval
        { n: 15, title: "Search: match whole words", author: "juno", status: "open", daysAgo: 0, from: "juno/hive:words", tip: "words" },
      ],
      // HV-125: what mira's runner (.hive/ci) posted: `at` counts back from main's tip, or names a
      // branch, or a pull request's tip; `log` the output shown under "Log" (with its colours)
      ci: [
        // HV-190: `outputs` [name, size, seed of its hash]: the files the job left in $HIVE_CI_OUT, signed in its attestation
        { at: 0, job: "test", platform: "linux-x86_64", status: "passed", minutes: 3, outputs: [["hive-linux-x86_64.tar.xz", 9834512, "relx86"], ["test-report.txt", 2841, "report0"]], log: "\x1b[1m$ zig build test\x1b[0m\nBuild Summary: 41/41 steps succeeded; 312/312 tests passed\n\x1b[1m$ zig build test-web\x1b[0m\n\x1b[32m188 passed, 0 failed\x1b[0m\n" },
        { at: 0, job: "test", platform: "macos-arm64", status: "passed", minutes: 4, log: "\x1b[1m$ zig build test\x1b[0m\nBuild Summary: 41/41 steps succeeded; 312/312 tests passed\n\x1b[1m$ zig build test-web\x1b[0m\n\x1b[32m188 passed, 0 failed\x1b[0m\n" },
        { at: 1, job: "test", platform: "linux-x86_64", status: "passed", minutes: 3, log: "\x1b[1m$ zig build test\x1b[0m\nBuild Summary: 41/41 steps succeeded; 311/311 tests passed\n" },
        { at: 1, job: "test", platform: "macos-arm64", status: "failed", minutes: 2, log: "\x1b[1m$ zig build test\x1b[0m\nsrc/hive.zig:88:17: \x1b[31merror:\x1b[0m expected type 'u32', found 'u64'\n\x1b[31mexit status 1\x1b[0m\n" },
        { at: "buzz", job: "test", platform: "linux-x86_64", status: "running" },
        { at: "buzz", job: "test", platform: "macos-arm64", status: "queued" },
        // HV-130: open runners (the file's `open:`), scored as `ciScores` says: at 4, two strangers of
        // two owners agree (confirmed on linux), one scored too low on macOS (not confirmed yet); at 5,
        // two counted strangers pass and a third fails (disputed)
        // (and both built the same file: "reproduced by 2", HV-190)
        { at: 4, job: "test", platform: "linux-x86_64", status: "passed", minutes: 3, runner: "b2", outputs: [["hive-linux-x86_64.tar.xz", 9834500, "rel4"]], log: "\x1b[1m$ zig build test\x1b[0m\nBuild Summary: 40/40 steps succeeded\n" },
        { at: 4, job: "test", platform: "linux-x86_64", status: "passed", minutes: 4, runner: "b3", outputs: [["hive-linux-x86_64.tar.xz", 9834500, "rel4"]], log: "\x1b[1m$ zig build test\x1b[0m\nBuild Summary: 40/40 steps succeeded\n" },
        { at: 4, job: "test", platform: "macos-arm64", status: "passed", minutes: 5, runner: "b4", log: "\x1b[1m$ zig build test\x1b[0m\nok\n" },
        { at: 5, job: "test", platform: "linux-x86_64", status: "passed", minutes: 3, runner: "b2", log: "\x1b[1m$ zig build test\x1b[0m\nBuild Summary: 39/39 steps succeeded\n" },
        { at: 5, job: "test", platform: "linux-x86_64", status: "failed", minutes: 2, runner: "b3", log: "\x1b[1m$ zig build test\x1b[0m\n\x1b[31merror:\x1b[0m out of memory\n" },
        { at: 5, job: "test", platform: "linux-x86_64", status: "passed", minutes: 4, runner: "b5", log: "\x1b[1m$ zig build test\x1b[0m\nBuild Summary: 39/39 steps succeeded\n" },
      ],
      buzz: [
        { n: 14, title: "Push compaction: how do we repack without breaking the grow-only set?", author: "mira", status: "open", daysAgo: 0, comments: 7, labels: [2, 3] },
        { n: 13, title: "Can the sandboxed page trigger a download?", author: "juno", status: "open", daysAgo: 2, comments: 3, labels: [3] },
        { n: 10, title: "Repository names with uppercase letters", author: "theo", status: "closed", daysAgo: 7, comments: 2, labels: [1, 5] },
        // HV-192: a decision Mira's agent asked (hers: it stands), and one Theo proposed
        { n: 15, title: "Which proof-of-work difficulty should new repositories' issues start with?", author: "mira", status: "open", daysAgo: 9, comments: 0,
          decision: { options: ["Keep 0 (none)", "Start at 8", "Ask when creating a repository"], recommended: 2, impact: "major" } },
        { n: 11, title: "Should the README render emoji shortcodes?", author: "theo", status: "open", daysAgo: 10, comments: 1,
          decision: { options: ["Yes", "No"], recommended: null, impact: "minor" } },
      ],
    },
    simpleHive("theo", "waggle", "Share any Freenet link as a dance: QR codes and short links.", "Zig", ["qr", "freenet"], 54, 3,
      "# waggle\n\nShare a Freenet link the way bees do: **dance it**.\n\n- QR codes\n- Short words instead of base58\n", {
        "src/waggle.zig": { msg: "Encode as QR", when: 13, content: "pub fn dance(link: []const u8) ![]const u8 {\n    return qr.encode(link);\n}\n" },
        ".hive/ci": { msg: "Try CI", when: 13, content: "job test\n  platforms: linux-x86_64 macos-x86_64\n  rn: zig build test\n" },
        ".hive/policy": { msg: "Try CI", when: 13, content: "rule docs/**\n  passes: one\nrule *\n  maintainers: 1\n" },
      }),
    simpleHive("ana", "honeycomb-css", "Hexagon layouts in pure CSS. Clip-paths, offsets, no images.", "CSS", ["css", "design"], 211, 18,
      "# honeycomb-css\n\nHexagon grids in **pure CSS**.\n\n```css\n.hex { clip-path: polygon(50% 0, 100% 25%, 100% 75%, 50% 100%, 0 75%, 0 25%); }\n```\n"),
    simpleHive("juno", "nectar", "A static site generator that publishes straight to Freenet.", "Zig", ["ssg", "freenet"], 37, 2,
      "# nectar\n\nMarkdown in, signed Freenet site out.\n"),
    // archived (HV-20): read-only, listed after the others
    { ...simpleHive("mira", "pollen-bot", "Reminds maintainers about pull requests waiting too long.", "JavaScript", ["bot"], 6, 0,
      "# pollen-bot\n\nA friendly buzz when a pull request waits more than a week.\n"), archived: true },
  ];

  // HV-130: the demo's open runners' scores (by their key's first two hex digits; owners likewise)
  const ciScores = {
    b2: { score: 62, owner: "d2", label: "theo's linux box", days: 41, runs: 120, agreements: 30, disagreements: 1, listedBy: ["theo/waggle"] },
    b3: { score: 48, owner: "d3", label: "ana's build server", days: 20, runs: 44, agreements: 12, disagreements: 2 },
    b4: { score: 12, owner: "d4", label: "", days: 3, runs: 4, agreements: 1, disagreements: 0 },
    b5: { score: 55, owner: "d5", label: "juno's runner", days: 33, runs: 70, agreements: 18, disagreements: 0 },
  };

  return { users, me, hives, fakeSha, ciScores };
})();
