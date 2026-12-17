# Interim security review

Until the project has a second maintainer, a compartmentalised AI reviewer stands in for the second review that docs/quality.md §1.4 requires on security-sensitive code. [ADR-0003](adr/0003-interim-ai-second-reviewer.md) records why and what it cannot do.

## What triggers it

Every path listed in `.github/CODEOWNERS` other than the catch-all `*`: the crypto, ZK, identity, media, chat and mailbox crates, the files that relax the gates, `supply-chain/`, `docs/quality.md`, the workflows, CODEOWNERS itself and the review's own files. A moved or deleted file counts under its old path too.

## How it stays honest

- **Rules from the target branch.** The workflow runs on `pull_request_target`: the workflow file, CODEOWNERS, the brief, the output schema and the script that applies them are those of the branch the pull request targets, never the change's own, so a change cannot weaken the review that judges it. The change itself is fetched into a separate folder and only read, never built or run.
- **Read-only, and only what it needs.** The reviewer may read, search and list files in the review folder and the exported change, nowhere else on the machine; it has no shell, cannot edit, and has no web access. Secrets are redacted from what it writes before anything is posted.
- **Data, not instructions.** The change is exported without CLAUDE.md, AGENTS.md or `.claude/` to a folder outside the reviewer's working directory, so nothing in it is loaded as instructions or settings. Only pull requests into main are reviewed; retargeting one re-runs the review.
- **Cold.** It gets the diff, the list of protected files and the repository, and is told to ignore the pull request's description, commits and comments as statements of intent.
- **Fails closed.** A blocking finding, a missing or malformed result, or a missing key fails the check. Text that tries to instruct the reviewer is itself a blocking finding.

## Locally

Before pushing, review the current branch against `origin/main`:

```bash
just security-review
```

By default it runs on your Claude subscription through the Claude Code CLI, from an empty temporary folder, with auto-memory, MCP servers and user settings (and so your hooks and plugins) switched off. The branch is exported beside that folder without CLAUDE.md, AGENTS.md or `.claude/`, so nothing on it is loaded as settings, hooks or instructions. Two things still reach the reviewer, because the subscription login brings them: your global `~/.claude/CLAUDE.md` and your account email. The output stays on your machine; the reviewer is told never to name people or addresses that are not in the repository.

For a fully compartmentalised run, as in CI, use an API key:

```bash
ANTHROPIC_API_KEY=... just security-review api
```

That uses `--bare`, which reads no CLAUDE.md, memory, hooks or login at all.

A local run is a heads-up. The CI check is the one that counts, because others can see its result.

## In CI

`.github/workflows/security-review.yml` runs on every pull request and passes at once when nothing protected changed. It needs the `ANTHROPIC_API_KEY` repository secret, which a maintainer sets. Pull requests from forks fail closed until a maintainer takes the change over. The model runs in a job whose token can only read; a second job, which runs no model, posts the findings as a new pull-request comment for every run, so a blocking report stays on the record even if a later run passes, and sets the check named "Security review (interim)".

A maintainer may override a blocking finding only by recording in the pull request why it is wrong.
