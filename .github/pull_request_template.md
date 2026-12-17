## What and why

<!-- One or two sentences. Link the task (e.g. P1.NET.3) and any issue or ADR. -->

## Definition of done ([docs/quality.md §6](../docs/quality.md))

- [ ] Required reviews: one maintainer, or two for crypto, ZK, identity, media, chat or mailbox code (for now, the second is the interim AI review, ADR-0003; a blocking finding is fixed or answered in writing)
- [ ] 100 % line and branch coverage of the change, or a reviewed entry in `coverage-exclusions.toml`
- [ ] No surviving mutants on the changed lines (or equivalent ones listed in `mutants.toml` with a reason)
- [ ] Property tests for state machines and parsers; a fuzz target for every new decoder
- [ ] Wire-visible behaviour in the matching LP with test vectors; every new MUST has a test
- [ ] Public API documented with examples; ADR if the change is hard to reverse
- [ ] Changelog entry in `changelog.d/`
- [ ] Every commit signed off (`git commit -s`): you make the [contributor certificate and patent pledge](../docs/contributor-certificate.md)
- [ ] No untracked debt (every TODO, lint allow or skipped test links an issue)
