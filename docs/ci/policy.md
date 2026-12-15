# Merge policy

A file `.hive/policy` on the default branch says what a change needs before
it becomes the branch: passes from your runners, reviews, maintainers, path by
path. One review for the docs, much more for the code that holds keys.

Nobody can stop a push on Freenet, but every reader decides what `main` is.
With a policy, a push to a guarded branch waits as a **candidate** until it
meets the policy, and Hive's page, `git hive`, the MCP and runners all show
the branch at the newest commit that did. When the missing passes or
approvals arrive, the branch moves on by itself. Earlier versions of Hive
don't read the policy: they show the newest push.

## An example

```hive-policy
# the branches it guards; the default branch always is
branches: main release/*

rule src/contracts/** src/shared/** build.zig build.zig.zon
  passes: 2 independent
  jobs: test
  maintainers: 2
rule docs/** *.md
  passes: 1
rule *
  passes: 1
  maintainers: 1
```

A change to the contracts needs the `test` job to pass on two runners of
different owners and two maintainers. A change to the docs needs one pass of
every job. Anything else needs one pass and one maintainer: a maintainer's own
push counts as theirs.

## How a change is judged

- Each changed path takes the **first** rule that covers it, so put the
  strict rules first. A renamed file counts at its old and its new path.
- The change needs the **strictest** of the rules its paths took, field by
  field: the most passes, `independent` if any rule says so, every job and
  platform any of them names.
- Some changes always need the **strictest rule**, every rule's fields
  together:
  - anything under `.hive/`, so a push can't loosen the policy or drop a job
  - a path no rule covers (end the file with `rule *`)
  - a push that rewrites the branch's history
  - a change of over 10,000 paths
- The policy is read only from the default branch, as it is before the
  change: never from a pull request or the push being judged.

## `branches:`

At most once, with the names on its line: branch names or globs, `*` within
a part of the name, `**` across parts (`release/**` guards `release/1/rc`).
The default branch is always guarded, since the policy lives there. Without
`branches:`, only the default branch is.

Two maintainers for every change to `main` and the release branches:

```hive-policy
branches: release/**
rule *
  maintainers: 2
```

## Rules

`rule` and one or more globs on its line, then its fields, indented:

```hive-policy
rule src/** build.zig
  passes: 2 independent
  jobs: test lint
  platforms: linux-arm64 macos-arm64
  reviews: 2 models: 2
  maintainers: 2
rule *
```

- `passes: <n>`: how many runners listed in `.hive/ci` must pass, 1 to 16.
  With `independent`, they must belong to different owners (by the two-way
  link between a runner's card and its owner's profile; runners with no link
  count as one owner together). Open runners' results show but don't count.
  A runner passes a change when each job it needs passed on at least one
  platform and failed on none. A re-run's result replaces the earlier one,
  and `error` or `cancelled` counts neither way.
- `jobs: <job> …`: which jobs must pass. Without it, every job in the default
  branch's `.hive/ci`, as it is before the change (a change can't drop a job
  to get through).
- `platforms: <platform> …`: each must pass on at least one counted runner,
  every job the rule needs on that platform.
- `reviews: <n>`, optionally `models: <m>`: reviews by review jobs, from at
  least m different models. Hive has no review jobs yet: until it does, a
  rule with `reviews:` can't be met (the owner can still override).
- `maintainers: <n>`: how many of the owner and the maintainers agree, 1 to
  32. Pushing a commit counts as its pusher's agreement.

A rule with no fields needs nothing: `rule *` alone lets any change through.

## Globs

They work as in git's ignore files:

| Glob | Covers |
|---|---|
| `*.md` | a name at any depth: `README.md`, `docs/a/b.md` |
| `build.zig` | `build.zig`, and `tools/build.zig` too |
| `/build.zig` | only the one at the top |
| `docs/**` | everything in the top folder `docs` |
| `src/*.zig` | `src/a.zig`, not `src/a/b.zig` |
| `src/**/test.zig` | `src/test.zig`, `src/a/b/test.zig` |
| `vendor` | a file or a folder called `vendor` anywhere, and what's in it |
| `vendor/` | only a folder called `vendor`, and what's in it |
| `*` | everything |

`*` stays within a part of the path and `**` crosses parts. A glob without a
`/` matches at any depth; one with a `/` starts at the top.

## When the file has errors

Every change then needs the strictest rule Hive could read, until the errors
are fixed: a typo never leaves `main` unguarded. When no rule can be read at
all (no rules, a file over 16 KiB, not text), a change needs two maintainers
when the repository has two keepers, and otherwise the owner's override. Open
the file in the **Code** tab: a **Merge policy** card lists its rules, or its
errors with their lines.

```hive-policy-error
rule docs/**
  passes: one
rule *
```

Fixing the file is itself a change under `.hive/`, so it needs the strictest
rule too.

## Errors and their fixes

The file:

- `the file is over 16 KiB` or `the file isn't text`: keep it short and
  plain. Nothing in it counts until it's fixed.
- `no rules: add at least one "rule", such as "rule *"`.
- `the line is over 1024 characters`: split a long rule into two.
- `a control character (only tabs are allowed)`: an editor left something
  invisible on the line.

Sections:

- `unknown section "<text>": expected "branches:" or "rule <paths>"`: a
  section starts at the line's start; a rule's fields are indented.
- `an indented line outside a rule`: a field before the first `rule`.
- `"branches:" appears twice`: list every branch on one line.
- `"branches:" needs at least one branch name or glob on its line`.
- `more than 32 branches in "branches:"`.
- `branch "<name>" is listed twice`.
- `"rule" needs at least one path or glob on its line`.
- `more than 64 rules`: put paths that need the same in one rule.
- `more than 32 globs in one rule`: split it in two rules with the same fields.
- `glob "<glob>" is listed twice`.

Globs:

- `glob "<glob>": "!" isn't supported (a rule lists what it covers)`: list
  what the rule covers; what's left goes to a later rule.
- `glob "<glob>": "?", "[", "]" and "\" aren't supported`: use `*`.
- `glob "<glob>" has an empty, "." or ".." part`: no `//`, `./` or `../`.
- `glob "<glob>": "**" stands alone between slashes`: write `src/**/x`, not
  `src/**x`.
- `glob "<glob>" has too many parts`.

Fields:

- `expected "field: value"`: a field's name ends with `:`.
- `unknown field "<name>": expected passes, jobs, platforms, reviews or maintainers`.
- `"passes:" is how many listed runners must pass, 1 to 16, then optionally "independent"`.
- `"passes:" appears twice in this rule` (and the same for `jobs:`,
  `platforms:`, `reviews:` and `maintainers:`):
  - `"jobs:" appears twice in this rule`
  - `"platforms:" appears twice in this rule`
  - `"reviews:" appears twice in this rule`
  - `"maintainers:" appears twice in this rule`
- `"jobs:" needs at least one job name`.
- `job names are a-z, 0-9 and "-", starting with a letter, at most 32 characters`:
  as in `.hive/ci`.
- `job "<name>" is listed twice`.
- `more than 32 jobs in "jobs:"`: leave `jobs:` out for every job.
- `"platforms:" needs at least one platform`.
- `unknown platform "<name>": expected linux-x86_64, linux-arm64, macos-arm64 or windows-x86_64`.
- `platform "<name>" is listed twice`.
- `"jobs:" and "platforms:" say what "passes:" needs: this rule has no "passes:"`:
  add `passes:` to the rule.
- `"reviews:" is how many reviews, 1 to 16, then optionally "models: <n>" (at most the reviews)`:
  for example `reviews: 2 models: 2`.
- `"maintainers:" is how many maintainers must agree, 1 to 32`.

Warnings, which don't stop the file from counting:

- `no rule covers every path (end with "rule *"): a change outside the rules needs the strictest rule`.
- `this rule never applies: the rule on line 12 covers every path first`:
  a rule after `rule *` covers nothing; move it up.
