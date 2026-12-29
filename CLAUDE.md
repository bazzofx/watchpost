# Watchpost

## Git: hands off unless asked

Do not commit anything or change git state unless the user specifically asks for it in the current conversation.

- **Not allowed without a request:** `add`, `commit`, `push`, `pull`, `fetch`, `merge`, `rebase`, `cherry-pick`, `revert`, `reset`, `restore`, `checkout`, `switch`, `stash`, `clean`, `rm`, `mv`, `tag`, creating or deleting branches or worktrees, changing git config, and opening, updating or merging pull requests.
- **Allowed:** read-only commands, such as `status`, `diff`, `log`, `show` and `blame`.
- A request covers only what it names. "Commit this" does not include a push, and one approval does not carry over to later work.
- Finishing a task is not a reason to commit. Leave the changes in the working tree and say which files changed.
- The working tree often holds the user's uncommitted work. Never discard, overwrite or stage it as a side effect.
- If a task cannot be done without a git change, stop and ask first.
