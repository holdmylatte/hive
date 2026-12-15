# Big repositories

How Hive stores large pushes, how to clone less of a repository, and how to
keep a repository quick to clone.

## Big pushes

A push of up to 20 MiB is one contract on the network. A bigger one, such as a
long history pushed for the first time or a commit with large files, is stored
in chunks of at most 4 MiB. Each chunk is a contract of its own, behind one
small push that lists them. Any size goes in, and `git clone` puts the chunks
back together and checks them.

Every 8 chunks get 2 parity chunks, which means a quarter more to store (a
little more for a small push). So a clone still works when the network has lost
a chunk or two of a group: it rebuilds them and puts them back.

- This needs a helper that knows chunks (`git hive update`). An older one says
  the pushes don't hold all of the branches' commits.
- A plain `git clone` downloads all of it through your node, so keep large files
  out of a repository where you can.
- A clone asks for 4 chunks at a time. A chunk the network is slow to find
  (no answer in 30 seconds) is set aside while the others come, then rebuilt
  from its group's parity, so one slow chunk doesn't hold up the clone.
- The page reads such a push a few chunks at a time: opening a file fetches only
  the chunks it lies in. Its clone script fetches the chunks with curl, and a
  bundle dropped on the page is stored in chunks too, up to 64 MiB.

## Lighter clones

git's own flags for cloning less download only what they need (helper 1.2.0 or
later; an earlier one clones everything):

```sh
git clone --depth 1 hive://<owner>/<name>            # the newest commit and its files
git clone --filter=blob:none hive://<owner>/<name>   # all of history; a file's content when you open it
git fetch --depth 50      # more history later; --deepen 50 counts from where the clone ends
git fetch --unshallow     # all of it: a full clone from then on
```

`git clone` with no flag stays a full clone.

A push stored in chunks is packed with its commits and folders first and its
files newest first, so these clones read only a few of its chunks. For a 206 MiB
repository, `--depth 1` and `--filter=blob:none` each download about 20 MiB.

What they read is kept in `.git/hive/<remote>/lean` for the next fetch (safe to
delete). Other filters, `--shallow-since` and `--shallow-exclude` aren't
supported: the helper says so and fetches everything.

## Compacting

Every push is one more fetch for a clone. A push tells maintainers when it's
time to compact: at 30 pushes, or 100 in a repository over 20 MiB.

A maintainer runs this in a full clone (not shallow, not partial):

```sh
git hive compact --dry-run   # stores and changes nothing
git hive compact             # one push of everything the branches and tags reach
```

It packs what the repository's branches and tags reach, checks that pack on its
own, stores it, and asks before the repository changes: your node asks when
you're paired, otherwise the terminal does. Your node's question opens over
Hive's page in your browser, after the upload, and stays for 60 seconds: be at
your browser for it. If nobody answers, the helper asks again, up to three
times, without storing anything again.

- **A big chunked push stays put** while everything after it is at most a
  quarter of its size. Only the newer part is stored again, and a clone that
  already has the big push fetches only the small one.
- **Unreachable commits leave**, such as a force-pushed branch's old ones, along
  with the pushes that held them.
- **Cloned from somewhere else?** If `origin` isn't the repository on Hive (say
  you cloned from GitHub and added the hive as another remote), compact uses
  your clone's one `hive://` remote and says so. With more than one, name it:
  `git hive compact <remote>`.

The page's **Compact pushes** button does the same for smaller cases. It keeps a
big chunked push in place and combines the pushes beside it, as long as they
come to at most a quarter of the big push and 20 MiB. Another chunked push
among them is read whole first, up to 64 MiB. Past that, or when the big push
was stored before parity existed, only `git hive compact` can combine them.

## Many branches and tags

A repository holds up to 8192 branches and tags, and lists at most 512 pushes.
Compacting makes room for pushes, but nothing makes room for branches and tags.
A deleted branch or tag keeps its place: its record has to outrank the older
one that other nodes may still hold. A branch pushed by two maintainers takes two
places. Long names take more room: the branches and tags of a repository take at
most 768 KiB.

Each push signs its branches and tags together, in one record. A repository
keeps at most 512 such records. When a push gets near that, it folds your
earlier records into one on its own, without a question, since nothing they
point to changes. `git hive compact` folds yours too. Another maintainer's
records are folded only by their own push or compact.

A push that wouldn't fit stops before anything is uploaded and says which limit
it would pass. `git push --dry-run` says so too. Every push says when the
repository gets close, and so does the page for maintainers. Settings shows the
count.

A mirror of a project with more tags than that can push only the ones it needs,
for example the release tags:

```sh
git push hive 'refs/tags/v*'
```

## Repair

`git hive compact --full` stores everything again from your clone. It's the
repair for a push that's gone from the network beyond what parity can rebuild,
when `git hive reseed` has nothing to put back.
