# Fixing problems

A job that didn't run, a job that failed, and every error the job file can
have, with its fix.

## My job didn't run

Go down the list:

1. **Does the file have errors?** Open `.hive/ci` in the Code tab, on the
   default branch and on the branch or pull request in question. A file
   with any error runs nothing (the errors are below).
2. **Is it on the default branch?** Runners are trusted only from the
   default branch's file. A `runners:` list on another branch, or only in a
   pull request, trusts nobody.
3. **Is the runner listed?** Its key, from `hive-runner key`, must be under
   `runners:` in the default branch's file. The runner says so when it
   isn't.
4. **Is the pull request waiting for approval?** A pull request from
   someone who isn't a maintainer runs only after a maintainer's **Approve
   run** on its newest commit, again after every push.
5. **Is the runner running?** Its owner checks that `hive-runner serve` and
   the Freenet node are running, and reads what `serve` prints: a job also
   waits, `queued`, while the runner's disk is short of room or an open
   runner's minutes for the day are used.
6. **Does a runner serve the platform?** Check the platform's name (in
   [The job file](job-file.md)). `macos-arm64` and `windows-x86_64` have no
   runner yet; a Mac runner serves only the platforms it has an `--image`
   for; a Linux runner serves its own.
7. **Did it already run?** A finished run isn't run again for the same
   commit. Push a new commit to run it again.
8. **Does the runner fetch the job's `deps:`?** A runner runs a job with
   `deps: zig` only when its owner serves with `--deps zig`; it says so once
   when it doesn't.

## My job failed

Open its log: the last command printed before the failure is the one that
failed. A job has no network, so a command that downloads something fails:
use `deps:` where it fits ([The job file](job-file.md)). A job that shows
**error** didn't fail: its runner couldn't run it (an image missing, the
virtual machine didn't start), and its owner reads what `serve` printed.

## Every error, and its fix

The page's card and `hive-runner` say each error with its line.
`<name>` and the like stand for what your file has.

**The file**

- `the file is over 16 KiB`: make it smaller; long scripts belong in a file
  in the repository (`run: sh ci/test.sh`).
- `the line is over 1024 characters`: split the command over several `run:`
  lines, or move it into a script.
- `a control character (only tabs are allowed)`: the line has an invisible
  character other than a tab, often from pasting. Type the line again.
- `an indented line outside "runners:", "open:" or a job`: an indented
  line before any section. Put it under `runners:`, `open:` or a `job`, or
  remove its indent.
- `unknown section "<text>": expected "runners:", "open:" or "job <name>"`:
  a line at the start of a line that isn't a section, such as `jobs:` or a
  field without its indent. Fix: `job test`, or indent the field.

**`runners:`**

- `"runners:" appears twice`: put every key under one `runners:`.
- `"runners:" stands alone: list the keys on the lines under it`: wrong:
  `runners: DpQEye…`. Fix: `runners:`, then the key indented on the next
  line.
- `expected a key, then an optional "# label"`: a line under `runners:`
  with more than a key, such as `DpQEye… my mac` (no `#`). Fix:
  `DpQEye…  # my mac`.
- `not a key: expected 64 hex characters or a base58 key`: the key is cut
  short or mistyped. Copy it again from `hive-runner key`.
- `this runner is listed twice`: remove one of the lines. A key written once
  in hex and once in base58 is the same key.
- `more than 16 runners`: list 16 at most.

**`open:`**

- `"open:" appears twice`: put every field under one `open:`.
- `"open:" stands alone: put its fields on the lines under it`: wrong:
  `open: agree 2`. Fix: `open:`, then `agree: 2` indented on the next line.
- `unknown field "<field>" in "open:": expected platforms, agree or score`:
  a misspelled field, or a job's field such as `run:` under `open:`. Fix:
  one of the three, or move the line into its job.
- `"<field>:" appears twice in "open:"`: keep one.
- `"agree:" is how many strangers must agree, 1 to 5`: wrong: `agree: 0`
  or `agree: two`. Fix: `agree: 2`.
- `"score:" is the lowest score a stranger needs, 0 to 100`: wrong:
  `score: 101` or `score: high`. Fix: `score: 50`.
- `"open:" names platform "<platform>", which no job runs on`: strangers
  could never run it. Remove it from `open:`'s `platforms:`, or add it to a
  job.

`open:`'s `platforms:` line has the same platform errors as a job's
(`unknown platform`, `listed twice`, `needs at least one platform`).

**Jobs**

- `job names are a-z, 0-9 and "-", starting with a letter, at most 32 characters`:
  wrong: `job Test_1`. Fix: `job test-1`.
- `there is already a job "<name>"`: give each job its own name.
- `more than 32 jobs`: combine jobs, or run several commands in one.
- `job "<name>" has no "platforms:"`: add `platforms: linux-arm64` (or
  others) under it.
- `job "<name>" has no "run:"`: add at least one `run:` line.
- `expected "field: value"`: a job's line without a `:`, such as a command
  without `run:`. Fix: `run: make check`.
- `unknown field "<field>": expected platforms, run, timeout, env or deps`:
  a misspelled field (`rn: make`), or a space before the colon
  (`run : make`). Fix: `run: make`.

**Fields**

- `"platforms:" appears twice in this job`: put every platform on one
  `platforms:` line.
- `"platforms:" needs at least one platform`: name one, such as
  `platforms: linux-arm64`.
- `unknown platform "<platform>": expected linux-x86_64, linux-arm64, macos-arm64 or windows-x86_64`:
  wrong: `platforms: macos-x86_64` or `linux-amd64`. Fix: a name from the
  list.
- `platform "<platform>" is listed twice`: list it once.
- `"run:" needs a command`: a `run:` with nothing after it. Remove the line
  or add the command.
- `more than 64 "run:" lines in this job`: move commands into a script in
  the repository and run that.
- `"timeout:" appears twice in this job`: keep one.
- `"timeout:" is minutes, 1 to 360`: wrong: `timeout: 30m` or `timeout: 0`.
  Fix: `timeout: 30`.
- `"env:" is NAME=value, NAME in A-Z, 0-9 and "_", not starting with a digit`:
  wrong: `env: cc=zig cc`, `env: CC = zig cc` or `env: 1X=y`. Fix:
  `env: CC=zig cc`.
- `"env:" sets <NAME> twice`: keep one line for each name.
- `more than 32 "env:" lines in this job`: set fewer, or set them in a
  script in the repository.
- `"deps:" appears twice in this job`: put every kind on one `deps:` line.
- `"deps:" needs at least one kind, such as zig`: name one, or remove the
  line.
- `unknown dependency kind "<kind>": expected zig`: wrong: `deps: cargo`
  (not yet) or `deps: Zig`. Fix: `deps: zig`.
- `"<kind>" is listed twice in "deps:"`: list it once.
