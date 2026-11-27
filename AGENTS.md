# Notes for agents working on Hive

## Security issues stay private

Never post a security issue, a security review's findings or details of an
unfixed weakness publicly: not as a Hive issue, pull request or comment, and not
on any other forge. A post on Hive can't be deleted, only hidden.

Keep them local, in the git-ignored `tasks/` folder: a task file plus a row in
`tasks/ISSUES.md`. Once a fix is released, its commit message may say what it
fixes, in general terms.

When you file other issues publicly, leave out anything security-related, and
check with the owner if you're unsure.
