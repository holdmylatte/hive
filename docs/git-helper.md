# Using git with Hive

Hive's git helper lets plain git clone, pull and push `hive://` repositories
through your Freenet node. `zig build` also puts it in `zig-out/bin`, as
`git-remote-hive` and `git-hive`.

## Install

Each repository's page has a one-line install of the helper from your own node:
for macOS and Linux, or for Windows in PowerShell. Hive's guide (`#/git`, linked
from the **Clone** card) takes you through it step by step. The helper's own
download page has the files and the steps to install by hand.

If your node isn't on port 7509:

```sh
git config --global hive.node 127.0.0.1:7510
```

## Everyday git

```sh
git clone hive://<owner key>/<name>   # the address from the repository's page: #/h/<owner key>/<name>
git pull
git push                              # --force, --force-with-lease, --dry-run and --atomic work too
```

Pushing needs this machine paired with your Hive key first (see below).

## Pair this machine

```sh
git hive pair      # then confirm the device on Home, under Devices
git hive whoami    # this machine's device key
```

Once paired, git pushes as you. The helper never holds your Hive key: it asks
your node's keeper to sign, with requests signed by the device key, and the
keeper checks them just as it checks the page's. Remove the device on Home to
stop it.

Without pairing, `git hive whoami` prints the device key, so a repository's
owner can add it as a maintainer, and the device key signs for itself.

Some pushes ask first: a force-push, deleting a branch, a compaction, and
signing commits until you allow it for this machine. Your node asks in its own
window over Hive's page, in your browser, and the helper says so. The question
stays for 60 seconds. If nobody answers, the helper asks again, up to three
times, and nothing is uploaded twice. A node in local mode asks in the terminal
instead.

The device key lives in `~/.config/hive/device.key` (on Windows
`%APPDATA%\hive\device.key`). Keep it private.

## Pull requests

You don't need to be a maintainer to send changes. Push your commits to
`refs/for/<branch>` and Hive opens a pull request into that branch:

```sh
git push origin HEAD:refs/for/main -o title="Fix the thing" -o topic=fix-thing
```

Push again to update the same pull request. To try someone else's pull request
locally:

```sh
git hive pr f882559          # its commits as branch pr/f882559; --rev 2 for an earlier revision
```

The whole review workflow is in [reviewing-pull-requests.md](reviewing-pull-requests.md).

## Other commands

| Command | What it does |
|---|---|
| `git hive version` | Which helper you have |
| `git hive update` | Installs the newest published helper in its place |
| `git hive reseed --dry-run` | What your node can put back on the network: the hive, pushes, issues and stars. Drop `--dry-run` to put them back, one at a time |
| `git hive compact` | A maintainer's tool: makes one push out of many. See [big-repositories.md](big-repositories.md) |
| `git hive source <tag>` | The tag's files as a `.tar.xz` at a plain URL, for `zig fetch`. See [zig-dependency.md](zig-dependency.md) |
| `git hive import github <owner>/<repo> --dry-run` | For an owner or moderator: brings over a GitHub project's issues and pull requests, with their comments, dates and open branches. From Forgejo or Gitea: `git hive import forgejo https://<host>/<owner>/<repo>`. A token for that server: `git config hive.import.<host>.token <token>` |
| `git hive mcp` | Hive as an MCP server, for Claude. See [mcp.md](mcp.md) |

## Keep the helper current

A newer helper can store pushes where an older one doesn't look. The older one
then says the pushes "weren't found on your node or the network".
`git hive update` fixes it. A helper from 1.1.x or earlier has no `update`, so
install it again from a repository's page.

## After a release

A release can bring a new version of Hive's keeper or of a repository's
contract. Once per node, open Hive's page:

- **Your key comes over.** The page finds your key in the earlier version and
  your node asks "Export my key": confirm it within 60 seconds. Paired machines
  stay paired. If the question closes first, the page offers Try again. Until
  then the helper says your key is still in the earlier version, not that this
  machine isn't paired.
- **Your repositories move.** One still in an earlier release's contract shows
  Move it, and Home lists yours with Move all. A `git push` (or
  `git hive compact`) moves it too, first, and says so. Moving needs no key: the
  records keep their signatures.

`git hive update` prints this list after it installs a new helper.

## Windows

The Windows builds aren't signed, so Windows won't run them where Smart App
Control is on. In WSL, use the Linux build.

A Windows helper from 1.4.0 or earlier can't replace itself: `git hive update`
stops with FileBusy. Install it again once with the PowerShell script; from then
on `git hive update` works.

## Without the helper

A repository's **Clone** box has a script for a POSIX shell and one for
PowerShell. **Download bundle** saves the whole repository as one file, so
`git clone <name>.bundle` needs nothing but git.

You can also push without git's help: `git bundle create push.bundle main` in
your repository, then drop the file on the repository's **Push** tab.
