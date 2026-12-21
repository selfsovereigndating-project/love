# Interim security review

Until the project has a second maintainer, a compartmentalised AI reviewer stands in for the second review that docs/quality.md §1.4 requires on security-sensitive code. [ADR-0003](adr/0003-interim-ai-second-reviewer.md) records why and what it cannot do.

## How it works

1. A pull request into main changes a path listed in `.github/CODEOWNERS` (anything but the catch-all `*`): the crypto, ZK, identity, media, chat and mailbox crates, the files that relax the gates, `supply-chain/`, `docs/quality.md`, `docs/governance.md`, the threat model, the review-rule ADRs (0003, 0010), the code of conduct, the contributor certificate and its check, the `justfile`, the workflows, CODEOWNERS itself and the review's own files. A moved or deleted file counts under its old path too.
2. The workflow `security-review.yml` notices and sets the commit status **Security review (interim)** to *pending*. It runs no model and holds no secret. When nothing protected changed, it sets the status to *success* instead.
3. The maintainer, on a clean main that matches `origin/main`, runs:

   ```bash
   just security-review 37
   ```

   with the pull request's number. It fetches the pull request's head without checking it out, reviews that exact commit on the maintainer's Claude subscription, posts the report on the pull request, and only then sets the status to *success*, or to *failure* when there is a blocking finding or the report could not be posted. Because the pull request is never checked out, none of its code runs, this recipe included: that holds for pull requests from forks too.
4. The status is a required check, so the pull request merges only after a local review of its current head has passed. A new push gets a new commit and starts again at *pending*.

`just security-review` without a number reviews the current branch and only prints the report, for a check before pushing.

## How it stays honest

- **Rules from main as it is now.** CODEOWNERS, the brief, the output schema and the script that applies them come from the current tip of main, never from the change or from the older main a branch started from, so a change cannot weaken the review that judges it. The workflow runs on `pull_request`, because GitHub blocks `pull_request_target` on public repositories by default; it still takes the rules and script from main, and someone with write access could fake its pass only as they could set the status directly (see Trust).
- **Data, not instructions.** The commit under review is exported, without CLAUDE.md, AGENTS.md or `.claude/` (in any letter case) and ignoring its `.gitattributes`, to a folder outside the reviewer's working directory. Nothing in it is loaded as settings, hooks or instructions.
- **Read-only, and only what it needs.** The reviewer may read, search and list files in the review folder and the exported commit, nowhere else on the machine. It has no shell, cannot edit and has no web access.
- **Cold.** It is told to ignore the pull request's description, commits and comments as statements of intent.
- **Fails closed.** A blocking finding or a missing or malformed result sets the status to failure. Text that tries to instruct the reviewer is itself a blocking finding.
- **On the record.** Every run posts its own comment, so a blocking report stays visible even if a later run passes. Model-written text is quoted and escaped so it cannot fake the verdict, and secrets are redacted from it.

## What reaches the reviewer from your machine

The review runs from an empty temporary folder with auto-memory, MCP servers and user settings (and with them your hooks and plugins) switched off. Two things still reach it, because the subscription login brings them: your global `~/.claude/CLAUDE.md` and your account email. The reviewer is told never to name people or addresses that are not in the repository, and the posted report is redacted.

## Trust

Anyone with write access can set a commit status, directly or from a workflow they add on a branch, as anyone with write access can merge; while the maintainer is alone, that is the maintainer. The status belongs to a commit, not to a pull request: two pull requests with the same head share it. A maintainer may override a blocking finding only by recording in the pull request why it is wrong.
