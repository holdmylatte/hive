# Use Hive from Claude

The git helper is also an MCP server, so Claude (or any MCP client) can read
Hive through your node, and post to it as you:

```sh
claude mcp add hive -- git hive mcp
```

Then ask about a repository by its address (`<owner key>/<name>`, as in the
page's links).

## Tools that read

- **explore**: search the public meadow (words, `topic:`, `owner:`)
- **repo**: description, branches and tags, maintainers, honey, issue tags
- **tree**, **read_file**, **log**: code and history at a branch, tag or commit
- **issues**, **thread**: issues and pull requests, as the page shows them

## Tools that post

These post as the page does, signed with your own Hive key:

- **post_issue**, **post_pull_request**: a pull request is for a branch you've
  already pushed, into one of the repository's branches. Merging stays in the
  page.
- **comment**, **close**, **reopen** (each with an optional comment), and
  **edit** (your own posts)

Posting needs this computer paired with your key (`git hive pair`, then
**Devices** on Home). Unpaired, these tools refuse and post nothing. Posts are
public and can't be deleted, only hidden by the owner or a moderator, so the
server asks the agent to show you each one and wait for your yes.

## Settings and cache

It uses `hive.node` and `hive.timeout`, as git does. Code comes from a mirror in
Hive's cache folder: a branch's quick-browse snapshot first, and every push only
when a read needs more.

Hive's cache folder is in:

| System | Folder |
|---|---|
| macOS | `~/Library/Caches/hive` |
| Linux | `~/.cache/hive` (`$XDG_CACHE_HOME/hive` when that's set) |
| Windows | `%LOCALAPPDATA%\hive\cache` |

`HIVE_CACHE_DIR` puts it elsewhere.

Besides the MCP's mirrors, it holds the chunks of a big push that a clone or
fetch has read, until the push is unpacked. So a clone that stops halfway
(the network, Ctrl-C) picks them up when you run it again, rather than
downloading them again. What's left there is deleted after 7 days, and the
folder is kept under 1 GiB.
