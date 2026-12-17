# ADR-0003: An AI second reviewer until there is a second maintainer

- **Status:** accepted (interim)
- **Date:** 2026-12-17
- **Affects:** docs/quality.md §1.4; `.github/CODEOWNERS`; `.github/workflows/security-review.yml`

## Context

docs/quality.md §1.4 asks for two approving reviews on cryptographic, zero-knowledge, identity, media, chat and mailbox code, and on the files that relax the quality gates (`coverage-exclusions.toml`, `mutants.toml`, `supply-chain/`, `quality.md`). The project has one maintainer, so the rule cannot be met: GitHub counts approvals only from people with write access, and the main ruleset requires none today.

Inventing a second account that approves would satisfy GitHub's counter while defeating the rule's purpose, so that is ruled out.

## Decision

Until a second human maintainer joins, an AI reviewer stands in for the second review, as a **required check**, not as an approval. It runs on the maintainer's machine, on their Claude subscription; no API key or other secret is stored in GitHub.

- The workflow `security-review.yml` runs on every pull request. It runs no model. When no file protected by CODEOWNERS changed, it sets the commit status "Security review (interim)" to success; otherwise to pending.
- The maintainer runs `just security-review N` on a clean, up-to-date main. It fetches pull request N's head without checking it out, so none of the pull request's code runs on the maintainer's machine, the recipe included. Claude reviews that commit with read-only tools limited to the review folder and the exported commit, under a brief (`.github/security-review/brief.md`), and returns findings in a fixed JSON format (`.github/security-review/schema.json`). The recipe posts the report on the pull request and sets the status to success, or to failure on a blocking finding or a missing result (fail closed).
- **Compartmentalised:** the review runs from an empty folder with memory, hooks, plugins, MCP servers and user settings off; the commit is exported without CLAUDE.md, AGENTS.md or `.claude/` and read as data. The reviewer is told to ignore the pull request's description, commits and comments as statements of intent, and never sees the author's conversation or reasoning. The maintainer's global CLAUDE.md and account email still reach it, because the subscription login brings them.
- **Rules from main's current tip:** CODEOWNERS, the brief, the schema and the script come from main as it is now, not from the older main a branch started from, in the workflow (`pull_request_target`) and in the recipe, so a change cannot weaken the review that judges it. Moved files count under their old path.
- Any text that tries to instruct the reviewer is itself a blocking finding. Every run posts its own comment.
- The human maintainer still reviews and approves every pull request. A maintainer may override a blocking finding only by recording, in the pull request, why it is wrong.

## Consequences

- Security-sensitive changes get a second, independent-context reading before they merge, and a recorded verdict.
- **Weaker than a second human.** The reviewer belongs to the same model family that often writes the code, so its blind spots correlate with the author's. It can miss design-level flaws that need knowledge outside the repository, and it can be wrong with confidence.
- **Prompt injection** is a standing risk: a change can carry text aimed at the reviewer. Read-only tools, a fixed output format, the rule that instructions are findings, and failing closed limit the damage, but do not remove it.
- Each review uses the maintainer's subscription (about half a dollar of usage per run). No secret is stored in GitHub.
- **Trust in the status:** anyone with write access can set a commit status (directly, or from a workflow added on a branch), as anyone with write access can merge. While the maintainer is alone this adds no new party; with a second maintainer the ADR is revisited anyway.
- A review waits for the maintainer to run it; pull requests that touch protected paths do not merge unattended.
- **Exit:** when a second maintainer joins, the main ruleset requires two approvals for CODEOWNERS paths, and this check is either removed or kept as an extra layer; that choice gets its own ADR update.
