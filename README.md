![Hive: code collaboration on Freenet. Pip the coder bee flies out of a wall of comb cells.](docs/banner.svg)

# Hive

Hive is code collaboration on [Freenet](https://freenet.org). Repositories,
issues and pull requests live in the swarm of peers, with no central server. You reach them
through your own Freenet node, from the browser or with plain `git`.

**[Open Hive](http://localhost:7509/v1/contract/web/AqiX61ZEVgTVWudkbTqDv8w57vsQ24ZhjytEGVwzas7A/)**
on your own Freenet node · Source on
[Hive](http://localhost:7509/v1/contract/web/AqiX61ZEVgTVWudkbTqDv8w57vsQ24ZhjytEGVwzas7A/#/h/7J1fJevnSjgovwroYUD2HVz132QHJ3UfyC7fm2nQRd2v/hive)
and [GitHub](https://github.com/holdmylatte/hive)

- **Plain git:** `git clone`, `pull` and `push` over `hive://` addresses
- **Issues and pull requests:** with reviews, tags and markdown
- **No servers:** your Hive key stays in your own node
- **Any size:** big repositories are stored in chunks with parity, and shallow
  clones fetch only what they need
- **CI:** maintainers run jobs on their own machines, in throwaway VMs
- **Claude:** read and post through an MCP server

## Try it

Open `web/index.html` in a browser. Without a node it shows a demo repository
built from real git objects.

## Build

You need [Zig](https://ziglang.org) 0.17 and a [Freenet](https://freenet.org)
node with `fdev`. The first build downloads
[freenet-zig](http://localhost:7509/v1/contract/web/AqiX61ZEVgTVWudkbTqDv8w57vsQ24ZhjytEGVwzas7A/#/h/7J1fJevnSjgovwroYUD2HVz132QHJ3UfyC7fm2nQRd2v/freenet-zig)
by itself.

```sh
zig build            # the contracts, the keeper, the page and the git helper
zig build test       # contract and keeper tests, plus Wasm checks
zig build test-web   # the page's JavaScript and every view (macOS)
```

To run it on a local node:

```sh
fdev website init hive         # once per machine: signing keys for test builds
fdev website init hive-tools   # (keep both private and backed up)
freenet local                  # in another terminal
zig build publish              # add -Dnode-port=7510 for a node on another port
cat zig-out/site/site.txt      # the URL to open
```

## Contribute

Hive is hosted on Hive. Its home is
[holdmylatte/hive](http://localhost:7509/v1/contract/web/AqiX61ZEVgTVWudkbTqDv8w57vsQ24ZhjytEGVwzas7A/#/h/7J1fJevnSjgovwroYUD2HVz132QHJ3UfyC7fm2nQRd2v/hive),
which opens on your own node.

1. **Install the git helper** from the **Clone** card on that page.
2. **Clone:**
   ```sh
   git clone hive://7J1fJevnSjgovwroYUD2HVz132QHJ3UfyC7fm2nQRd2v/hive
   ```
3. **Make your change** on a branch, and check that `zig build test` and
   `zig build test-web` pass.
4. **Pair this machine** with your Hive key: run `git hive pair`, then confirm
   the device on Home, under **Devices**.
5. **Open a pull request** by pushing to `refs/for/main`:
   ```sh
   git push origin HEAD:refs/for/main -o title="Short summary"
   ```
   Push again to update it.

Found a bug or have an idea? Open an issue on the repository's **Issues** tab.

**No Freenet node yet?** Hive is mirrored on GitHub at
[holdmylatte/hive](https://github.com/holdmylatte/hive), and issues and pull requests
are welcome there too.

**Found a security problem?** Please don't open an issue. Mail it to
`3CJo7tvcPAHQYasqs6vJsiMBHWiKjbCcUkjDqRUVSXja` on Freenet Mail instead.

## Docs

| Guide | What's in it |
|---|---|
| [Using git with Hive](docs/git-helper.md) | Install, pair, push, pull requests and every `git hive` command |
| [Reviewing pull requests](docs/reviewing-pull-requests.md) | Check out, test and merge a pull request locally |
| [Big repositories](docs/big-repositories.md) | Chunked pushes, shallow and blobless clones, compacting and repair |
| [CI on Hive](docs/ci/README.md) | Getting started, then pages on job files, runners, results, trust, open runners and fixing problems |
| [Hive as a Zig dependency](docs/zig-dependency.md) | Source archives for `zig fetch` |
| [Use Hive from Claude](docs/mcp.md) | The MCP server's tools and settings |

## License

[AGPL-3.0](LICENSE)
