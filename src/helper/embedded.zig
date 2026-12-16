//! HV-170: the code of the contracts the git helper puts, embedded
//! xz-compressed (build.zig's mkxz) and unpacked the first time each is used
//! (src/shared/wasmxz.zig). `embedded.comb.get()` is the comb contract's Wasm,
//! byte for byte what the build made, so its hash and the ids made from it are
//! as before. hive-runner reaches them through the helper's module.

const Lazy = @import("wasmxz").Lazy;

pub var hive: Lazy = .{ .xz = @embedFile("hive.wasm.xz") };
pub var comb: Lazy = .{ .xz = @embedFile("comb.wasm.xz") };
/// `git hive mcp`'s posts (HV-78 step 2) and `git hive reseed` (HV-89)
pub var buzz: Lazy = .{ .xz = @embedFile("buzz.wasm.xz") };
pub var thread: Lazy = .{ .xz = @embedFile("buzz-thread.wasm.xz") };
pub var index: Lazy = .{ .xz = @embedFile("buzz-index.wasm.xz") };
/// `git hive reseed` puts a repository's honey again too
pub var honey: Lazy = .{ .xz = @embedFile("honey.wasm.xz") };
/// `git hive source` (HV-104)
pub var source: Lazy = .{ .xz = @embedFile("source.wasm.xz") };
/// a push over a comb's size goes in chunks (HV-112)
pub var chunk: Lazy = .{ .xz = @embedFile("chunk.wasm.xz") };
/// HV-191 step 4: a maintainer's approvals and seals, one contract per repository and keeper
pub var seal: Lazy = .{ .xz = @embedFile("seal.wasm.xz") };
