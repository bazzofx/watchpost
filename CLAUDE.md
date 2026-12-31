# Watchpost

## Git: hands off unless asked

Do not commit anything or change git state unless the user specifically asks for it in the current conversation.

- **Not allowed without a request:** `add`, `commit`, `push`, `pull`, `fetch`, `merge`, `rebase`, `cherry-pick`, `revert`, `reset`, `restore`, `checkout`, `switch`, `stash`, `clean`, `rm`, `mv`, `tag`, creating or deleting branches or worktrees, changing git config, and opening, updating or merging pull requests.
- **Allowed:** read-only commands, such as `status`, `diff`, `log`, `show` and `blame`.
- A request covers only what it names. "Commit this" does not include a push, and one approval does not carry over to later work.
- Finishing a task is not a reason to commit. Leave the changes in the working tree and say which files changed.
- The working tree often holds the user's uncommitted work. Never discard, overwrite or stage it as a side effect.
- If a task cannot be done without a git change, stop and ask first.

## Tests: report Windows and Linux separately

Never give one combined failure count. Say which system each run was on and put every failure in one group:

| Group | Meaning | What to do |
| --- | --- | --- |
| Windows only | Fails on Windows, passes on Linux | Name the Windows cause. It does not count against a change |
| Both | Fails on Windows and Linux | A real failure: compare with a baseline to see whether the change caused it |
| Linux only | Fails on Linux, passes on Windows | Name the cause, such as a tool missing in WSL (Node) |

- Do not call a failure "Windows only" until it has passed on Linux. If Linux was not run, say the cause is unconfirmed.
- Windows: run with `python -X utf8`. Linux: WSL, on a copy in its own file system with line endings turned to LF.
- Compare before and after on the same system. Ignore `line=N` in a failure's name: it moves when a file is added to the bundled script.
