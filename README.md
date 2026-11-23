![Hive's logo: three comb cells, with Pip the coder bee sitting on them](docs/logo.svg)

# Hive 🐝

*Where code swarms.* A code host on [Freenet](https://freenet.org),
built with [freenet-zig](http://localhost:7509/v1/contract/web/AqiX61ZEVgTVWudkbTqDv8w57vsQ24ZhjytEGVwzas7A/#/h/7J1fJevnSjgovwroYUD2HVz132QHJ3UfyC7fm2nQRd2v/freenet-zig). Repositories live in the swarm of
peers, with no central server.

## Look at the demo

Open `web/index.html` in a browser. Without a node it shows demo data (real git
objects built from sample files). You can drop a `git bundle` on a repository's
**Push** tab: it's read and checked, but not stored.

## Tests

```sh
zig build test       # contracts and keeper (native) + Wasm ABI checks
zig build test-web   # the page's JavaScript and every view, in JavaScriptCore (macOS)
```

## Build and run on a local node

Needs Zig 0.17 and freenet-zig next to this folder (`../freenet-zig`).

```sh
fdev website init hive       # once per machine: the app's signing key for test builds (keep it private, back it up)
fdev website init hive-tools # and the git helper's: its files' address (HV-102)
zig build
freenet local                # in another terminal
zig build publish            # the site and the git helper's files, with fdev (-Dnode-port=7510 for another node)
cat zig-out/site/site.txt    # the URL to open
```

On a node the page connects automatically. Create a repository, then push to it:

```sh
git bundle create push.bundle main   # in your repository; drop the file on the Push tab
```

Or use plain git. Each repository's page shows a one-line install of Hive's
git helper from your node (macOS and Linux, or Windows in PowerShell; `zig
build` also puts it in `zig-out/bin` as `git-remote-hive` and `git-hive`).
Hive's guide (`#/git`, linked from the Clone card) takes you through it step
by step; the helper's own download page has the files and the steps by hand.
Then:

```sh
git clone hive://<owner key>/<name>  # the repository page's address: #/h/<owner key>/<name>
git pull
git hive pair                        # this machine's device key: pair it on Home, under Devices (HV-79)
git push                             # then git pushes as you, through your node's keeper; --force,
                                     # --force-with-lease, --dry-run and --atomic too
git push origin HEAD:refs/for/main   # no maintainer? this opens a pull request into main with your
                                     # commits (paired); push again to update it; -o title=… -o topic=…
git hive pr f882559                  # a pull request's commits as branch pr/f882559, to review and test
                                     # before merging (HV-110); --rev 2 for an earlier revision
git hive source v1.0                 # tag v1.0's files as a .tar.xz at a plain URL, for zig fetch (HV-104)
git hive reseed --dry-run            # what your node can put back on the network (HV-89);
git hive reseed                      # then puts it: the hive, pushes, issues and stars, one at a time
git hive compact                     # a maintainer's full clone makes one push of the repository's
                                     # pushes, of any size (HV-116); --dry-run first; --full to repair;
                                     # origin elsewhere (GitHub)? it uses the one hive:// remote, or
                                     # name it: git hive compact <remote> (HV-134)
git hive import github octo/bees --dry-run  # an owner or moderator brings a project's issues and pull
                                     # requests, with comments, dates and open branches (HV-101)
git hive version                     # which helper you have
git hive update                      # installs the newest published one in its place (HV-102)
git config --global hive.node 127.0.0.1:7510  # if your node isn't on 7509
```

Keep the helper current: a newer helper can store pushes where an older one
doesn't look (the release with the crayon push page, HV-133, moved pushes to
a new comb contract), and the older one then says the pushes "weren't found
on your node or the network". `git hive update` fixes it; a helper from
1.1.x or earlier has no `update`, so install it again from a repository's
page.

CI (HV-124) has a program of its own, `hive-runner`, for the maintainers who
run jobs: `install.sh <base> --runner` installs it next to the helper (macOS
and Linux), `git hive update` keeps it current.

```sh
hive-runner init                     # the runner's own key, to list under runners: in .hive/ci
hive-runner serve hive://<owner>/<name> --image linux-arm64=docker.io/library/debian:stable
                                     # runs each commit's jobs in a throwaway microVM (Apple's
                                     # container on macOS; --sandbox firecracker on Linux)
```

The whole of CI, from a first `.hive/ci` to a running runner (the format,
trust, every error and its fix, `hive-runner setup`, reading results), is in
[docs/ci.md](docs/ci.md); the page shows it at `#/ci`.

Paired, the helper never holds your Hive key: it asks your node's keeper to
sign, with requests signed by the device key, and the keeper checks them as
it checks the page's. Remove a device on Home to stop it. Without pairing,
`git hive whoami` prints the device key for a hive's owner to add as a
maintainer, and the device key signs itself.

The device key lives in `~/.config/hive/device.key` (on Windows
`%APPDATA%\hive\device.key`): keep it private. The Windows
builds aren't signed: where Smart App Control is on, Windows won't run
them; in WSL, use the Linux build.

**Big pushes:** a push up to 20 MiB is one contract on the network. A bigger
one (a long history pushed for the first time, a commit with large files)
is stored in chunks of 4 MiB at most, each a contract of its own, behind one
small push that lists them (HV-112): any size goes in, and `git clone` puts
the chunks back together and checks them. Every 8 chunks get 2 parity
chunks (a quarter more to store, a little over for a small push), so a clone
still works when the network has lost a chunk or two of a group: it rebuilds
them and puts them back. It
needs a helper that knows chunks
(`git hive update`); an earlier one says the pushes don't hold all of the
branches' commits. A plain `git clone` downloads all of it through its node,
so keep large files out of a repository where you can. The page reads such
a push a few chunks at a time (opening a file fetches the chunks it lies
in, not the push), its clone script fetches the chunks with curl, and a
bundle dropped on the page goes in chunks too, up to 64 MiB.

**Lighter clones:** git's own flags for taking less work, and download
only what they need (HV-114; helper 1.2.0 or later, an earlier one clones
everything):

```sh
git clone --depth 1 hive://<owner>/<name>            # the newest commit and its files
git clone --filter=blob:none hive://<owner>/<name>   # all of history; a file's content when you open it
git fetch --depth 50      # more of history later; --deepen 50 counts from where the clone ends
git fetch --unshallow     # all of it: a full clone from then on
```

`git clone` with no flag stays a full clone. A push stored in chunks is
packed with its commits and folders first and its files newest first, so
these read a few chunks of it: of a 206 MiB repository, `--depth 1` and
`--filter=blob:none` each download about 20 MiB. What they read is kept in
`.git/hive/<remote>/lean` for the next fetch (safe to delete). Other
filters, `--shallow-since` and `--shallow-exclude` aren't built: the helper
says so and fetches everything. `git hive compact` wants a full clone.

**Compacting, and repair:** every push is one more fetch for a clone. A
maintainer runs `git hive compact` in a full clone (not shallow, not
partial) to make one push of them, whatever their size: it packs what the
repository's branches and tags reach, checks that pack on its own, stores
it, and asks before the repository changes (your node when paired, else the
terminal). A big push already stored in chunks stays where it is while what
came after it is at most a quarter of its size: only that is stored again,
and a clone that has the big push fetches only the small one. Commits no
branch or tag reaches (a force-pushed branch's) leave the repository with
the pushes replaced. `git hive compact --full` stores everything again from
your clone: the repair when a push is gone from the network past what
parity rebuilds and `git hive reseed` has nothing to put back. `--dry-run`
stores and changes nothing. A push tells maintainers when it's time: at 30
pushes, or 100 in a repository over 20 MiB. In a clone whose `origin` isn't
the repository on Hive (cloned from GitHub, with the hive added as another
remote), it uses the clone's one `hive://` remote and says so; with more
than one, name it: `git hive compact <remote>`. The page's **Compact
pushes** keeps a big push stored in chunks in place the same way (its chunks
aren't stored again) and makes the pushes beside it one, while
that one is at most a quarter of the big push and 20 MiB; another push
stored in chunks among them is read whole first, up to 64 MiB. Past that, or
when the big push was stored before parity, only `git hive compact` can
combine them.

**Review a pull request locally:** in a clone, `git hive pr <id>` (the id's
start, as the page shows it: `#f882559`) fetches the pull request's commits,
from a fork's branch or pushed with `refs/for`, and puts them on branch
`pr/<id>`; `git switch pr/<id>` to build and test. It only reads. A pull
request's page has the same command under **Check out locally**, and the steps
to merge by hand when `main` has moved on (merge, push, then **Mark merged**).
The whole workflow (switching back, picking up new revisions, pushing your
own changes, cleaning up) is in
[docs/reviewing-pull-requests.md](docs/reviewing-pull-requests.md).

**Use a Hive repository as a Zig dependency:** `zig fetch` needs a plain URL
to an archive, so a tag can have a *source archive*: its files as a
`.tar.xz` under one folder `<name>-<tag>/`, stored on Freenet and served by
your node. Make it with **Source archive** under the tag on the repository's
Tags tab, or `git hive source <tag>` in a clone (the same bytes, so the same
address); either prints the line to run:

```sh
zig fetch --save=freenet-zig http://127.0.0.1:7509/v1/contract/web/<source key>/freenet-zig-v0.3.1.tar.xz
```

The URL never changes contents (a moved tag is a new archive at a new
address, and Zig checks its hash anyway). It names port 7509, Freenet's
default; on a node at another port, change the port in `build.zig.zon`.
Anyone can put an archive back from the same tag if the network dropped it.
Submodules are left out; 32 MiB of files at most.

Without the helper: a repository's **Clone** box has a script
for a POSIX shell and one for PowerShell, and **Download bundle** saves the
whole repository as one file, so `git clone <name>.bundle` needs nothing but git.

## Use Hive from Claude

The git helper is also an MCP server, so Claude (or any MCP client) can read
Hive through your node, and post to it as you:

```sh
claude mcp add hive -- git hive mcp
```

Then ask about a repository by its address (`<owner key>/<name>`, as in the
page's links). Tools that read:

- **explore**: search the public meadow (words, `topic:`, `owner:`)
- **repo**: description, branches and tags, maintainers, honey, issue tags
- **tree**, **read_file**, **log**: code and history at a branch, tag or commit
- **issues**, **thread**: issues and pull requests, as the page shows them

Tools that post, as the page does, signed with your own Hive key:

- **post_issue**, **post_pull_request** (a branch already pushed, into one of
  the repository's branches; merging stays in the page)
- **comment**, **close**, **reopen** (each with an optional comment), **edit**
  (your own posts)

Posting needs this computer paired with your key (`git hive pair`, then
Devices on Home): unpaired, the tools refuse and post nothing. Posts are
public and can't be deleted, only hidden by the owner or a moderator, so the
server asks the agent to show you each one and wait for your yes.

It uses `hive.node` and `hive.timeout` as git does. Code comes from a mirror
in Hive's cache folder: a branch's quick-browse snapshot first, every push
only when a read needs more.

Hive's cache folder is `~/Library/Caches/hive` on macOS, `~/.cache/hive` on
Linux (`$XDG_CACHE_HOME/hive` when that's set) and `%LOCALAPPDATA%\hive\cache`
on Windows; `HIVE_CACHE_DIR` puts it elsewhere. Besides the MCP's mirrors it
holds the chunks of a big push a clone or fetch has read, until the push is
unpacked: a clone that stops halfway (the network, Ctrl-C) takes them from
there when you run it again, instead of downloading them again. What's left
there is deleted after 7 days, and it's kept under 1 GiB.

License: [AGPL-3.0](LICENSE)
