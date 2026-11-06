# Beehive 🐝

*Where code swarms.* A GitHub-like code host on [Freenet](https://freenet.org),
built with [freenet-zig](../freenet-zig). Hives (repositories) live in the swarm
of peers, with no central server.

**Status: phase 1.** Plant a hive, push git bundles to it, browse its code,
commits and diffs, add keepers, swarm (fork) hives, and clone with plain `git`
and `curl`. The contracts and the clone script are checked on a local node; the
page is tested in JavaScriptCore against a fake node, and still needs a first run
in a browser on a real one.

- [DESIGN.md](DESIGN.md): architecture, data formats, visual design, phases
- [IDEAS.md](IDEAS.md): names, vocabulary, feature ideas
- [tasks/ISSUES.md](tasks/ISSUES.md): open issues and tasks, by priority

## Look at the demo

Open `web/index.html` in a browser. Without a node it shows demo data (real git
objects built from sample files). You can drop a `git bundle` on a hive's
**Push** tab: it's read and checked, but not stored.

## Tests

```sh
zig build test       # contracts and keeper (native) + Wasm ABI checks
zig build test-web   # the page's JavaScript and every view, in JavaScriptCore (macOS)
```

## Build and run on a local node

Needs Zig 0.17 and freenet-zig next to this folder (`../freenet-zig`).

```sh
fdev website init beehive    # once per machine: the app's signing key (keep it private, back it up)
zig build
freenet local                # in another terminal
zig build publish            # the site and the git helper's contract, with fdev (-Dnode-port=7510 for another node)
cat zig-out/site/site.txt    # the URL to open
```

On a node the page connects automatically. Plant a hive, then push to it:

```sh
git bundle create push.bundle main   # in your repository; drop the file on the Push tab
```

Or use plain git. Each hive's page shows a one-line install of Beehive's git
helper from your node (macOS and Linux; `zig build` also puts it in
`zig-out/bin` as `git-remote-beehive` and `git-beehive`). Then:

```sh
git clone beehive://<owner key>/<hive>   # the hive page's address: #/h/<owner key>/<hive>
git pull
git beehive whoami                       # this machine's device key: the owner adds it as a keeper (Settings)
git push                                 # then pushing works; --force too
git config beehive.node 127.0.0.1:7510  # if your node isn't on 7509
```

The device key lives in `~/.config/beehive/device.key`: back it up, keep it private.

License: [AGPL-3.0](LICENSE)
