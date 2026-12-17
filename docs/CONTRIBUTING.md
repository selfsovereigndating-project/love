# Contributing

Thanks for wanting to help. Love is a volunteer project: a dating network with no company in the middle (docs/PLAN.md). This page is how work gets in. Everyone here follows the [code of conduct](CODE_OF_CONDUCT.md); how decisions are made is in [governance](governance.md).

You can contribute under your real name or a pseudonym. Nobody will ask who you are.

## Find something to do

- Work follows the [implementation plan](IMPLEMENTATION_PLAN.md): each task has an ID such as `P1.NET.3`, and issues map onto those tasks.
- Issues labelled `good first issue` are sized for a first pull request; we aim to help you land it within a week.
- Not everything is code: specs, docs, translations, design, testing on real phones and NAT measurements all count.
- For something bigger than a bug fix, open an issue first and say what you plan, so nobody does the same work twice.

## Set up

One command gives you the same tools CI uses (docs/dev-environment.md):

```bash
nix develop
just check
```

`just check` runs the fast stage (format, lints, tests, docs, debt, traceability); `just ci` runs everything a pull request must pass. Without Nix, open the repository in the devcontainer. `nix develop` also installs git hooks that run the fast checks before each commit and push.

## Make a change

1. **Branch** from `main`. Keep the pull request small: under about 400 changed lines, excluding generated code and test vectors.
2. **Write the tests with the code.** The rules are in [quality.md](quality.md): 100 % line and branch coverage of what you change, no surviving mutants, property tests for parsers and state machines, a fuzz target for every new decoder. The pull-request template is the checklist.
3. **Sign off every commit** with `git commit -s` (see Licence below).
4. **Add a changelog entry**: a short file in `changelog.d/`, one or two sentences on what changed for users or contributors.
5. **Debt is tracked, never hidden.** A `TODO`, `FIXME`, lint allow or skipped test links an issue, like `TODO(#123)`; CI fails otherwise. A flaky test is quarantined with `flaky #N since YYYY-MM-DD` and fixed or deleted within a week.
6. **Open the pull request** against `main`. CI must be green, including every required check.

### Changes that need more

- **Protocol behaviour** starts as an LP document in `spec/`, following [LP-1](https://github.com/selfsovereigndating-project/love/blob/main/spec/LP-1.md): every normative statement gets a requirement ID, and every MUST gets a test before the LP leaves draft.
- **Decisions that are hard to reverse** get a record in `docs/adr/`.
- **Security-sensitive code** (cryptography, zero-knowledge proofs, identity, media, chat, mailbox, and the files that relax quality gates, listed in `.github/CODEOWNERS`) needs two reviews. While the project has one maintainer, the second is an AI review the maintainer runs ([security-review.md](security-review.md), ADR-0003).
- **No new cryptographic primitives**, and no `unsafe` outside `core/love-ffi` and listed exceptions.
- **Dependencies** must be permissively licensed (`deny.toml`) and audited or exempted on the record (`supply-chain/`).

## Review

A maintainer reviews every pull request. Expect questions: review is how we keep a security-critical codebase honest, not a judgement of you. Answer in the thread, push fixes as new commits, and say when it is ready again. A review comment that points at a real problem is resolved by a fix or by an explanation recorded in the thread.

## Security problems

Do not open a public issue for a vulnerability. Write to **selfsovereigndating@protonmail.com** with what you found and how to reproduce it. We answer within seven days and credit you, under the name you choose, when the fix is released.

## Licence

By contributing you agree that your work is released under [0BSD](https://github.com/selfsovereigndating-project/love/blob/main/LICENSE) (code) or CC0 1.0 (the specification, docs and design assets), as PLAN §13.1 says. Every commit carries a `Signed-off-by:` line (`git commit -s`), by which you make the [contributor certificate and patent pledge](contributor-certificate.md): the work was yours to give, and you will not use your patents against people who implement Love. CI checks every commit of a pull request, and `nix develop` installs a hook that checks each commit message.
