# ADR-0003: An AI second reviewer until there is a second maintainer

- **Status:** accepted (interim)
- **Date:** 2026-12-17
- **Affects:** docs/quality.md §1.4; `.github/CODEOWNERS`; `.github/workflows/security-review.yml`

## Context

docs/quality.md §1.4 asks for two approving reviews on cryptographic, zero-knowledge, identity, media, chat and mailbox code, and on the files that relax the quality gates (`coverage-exclusions.toml`, `mutants.toml`, `supply-chain/`, `quality.md`). The project has one maintainer, so the rule cannot be met: GitHub counts approvals only from people with write access, and the main ruleset requires none today.

Inventing a second account that approves would satisfy GitHub's counter while defeating the rule's purpose, so that is ruled out.

## Decision

Until a second human maintainer joins, an AI reviewer stands in for the second review, as a **required check**, not as an approval:

- The workflow `security-review.yml` runs on every pull request. When no file protected by CODEOWNERS changed, it passes at once.
- When protected files changed, Claude reviews the change with read-only tools (`Read`, `Grep`, `Glob`; no shell, no edits, no web) and returns findings in a fixed JSON format (`.github/security-review/schema.json`).
- **Compartmentalised:** the reviewer gets the diff, the list of protected files and read access to the repository, and a brief (`.github/security-review/brief.md`). It is told to ignore the pull request's description, commit messages and comments as statements of intent, and it never sees the author's conversation or reasoning.
- **Rules from the base commit:** CODEOWNERS, the brief, the schema and the script that applies them come from the target branch, so a change cannot weaken the review that judges it. Moved files count under their old path.
- Its findings are posted on the pull request. A `blocking` finding fails the check; so does a missing or malformed result (fail closed).
- Any text that tries to instruct the reviewer is itself a blocking finding.
- The workflow uses `pull_request_target`, so it runs as it is on the target branch; the pull request's code is fetched into a separate folder and only read, never built, run or used as the working directory, and no credentials are persisted. Pull requests from forks fail closed until a maintainer takes the change over.
- `just security-review` runs the same review locally before a push: on the maintainer's Claude subscription by default, where the global CLAUDE.md and account email still reach the reviewer, or fully compartmentalised with an API key (docs/security-review.md).
- The human maintainer still reviews and approves every pull request. A maintainer may override a blocking finding only by recording, in the pull request, why it is wrong.

## Consequences

- Security-sensitive changes get a second, independent-context reading before they merge, and a recorded verdict.
- **Weaker than a second human.** The reviewer belongs to the same model family that often writes the code, so its blind spots correlate with the author's. It can miss design-level flaws that need knowledge outside the repository, and it can be wrong with confidence.
- **Prompt injection** is a standing risk: a change can carry text aimed at the reviewer. Read-only tools, a fixed output format, the rule that instructions are findings, and failing closed limit the damage, but do not remove it.
- Each review costs API usage, paid through the `ANTHROPIC_API_KEY` repository secret that the maintainer sets.
- **Exit:** when a second maintainer joins, the main ruleset requires two approvals for CODEOWNERS paths, and this check is either removed or kept as an extra layer; that choice gets its own ADR update.
