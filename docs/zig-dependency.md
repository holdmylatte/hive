# A Hive repository as a Zig dependency

`zig fetch` needs a plain URL to an archive, so a tag can have a *source
archive*: its files as a `.tar.xz` under one folder `<name>-<tag>/`, stored on
Freenet and served by your node.

Make one in either of two ways. They give the same bytes, so the same address:

- **Source archive** under the tag, on the repository's **Tags** tab
- `git hive source <tag>` in a clone

Either prints the line to run:

```sh
zig fetch --save=freenet-zig http://127.0.0.1:7509/v1/contract/web/<source key>/freenet-zig-v0.3.1.tar.xz
```

- **The URL never changes contents.** A moved tag is a new archive at a new
  address, and Zig checks its hash anyway.
- **The port is 7509,** Freenet's default. If your node is on another port,
  change it in `build.zig.zon`.
- **Anyone can put an archive back** from the same tag if the network drops it.
- **Limits:** submodules are left out, and the files can be 32 MiB at most.
