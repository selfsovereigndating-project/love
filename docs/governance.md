# Governance

How decisions about Love are made, who makes them, and what nobody may decide. This page covers the repository and the specification. The foundation's statutes, once registered, take precedence where they speak (PLAN §13.2), and the limits that users vote on are governed by the protocol itself (PLAN §13.5).

## What nobody may change

The anti-engagement charter (PLAN §1.3) binds the project and will be written into the foundation's statutes: no infinite feeds, streaks, paid visibility, ads, data sales, tokens or venture capital; a finite daily deck, notifications only for real events, deletion in two taps. A change that breaks the charter is refused whatever its technical merit, and changing the charter itself needs the supermajority and public notice the statutes set.

## Roles

- **Contributors**: anyone who opens an issue or a pull request. No membership, no sign-up, real names optional.
- **Maintainers**: contributors with write access. They review and merge pull requests, triage issues, run releases and uphold the [code of conduct](CODE_OF_CONDUCT.md). Each area has at least one maintainer, and every security-critical crate is meant to have two (PLAN §13.4).
- **Spec editors**: named in each LP's header (LP-1-R16). They steer an LP through its statuses and call rough consensus (LP-1-R17).
- **The foundation board** (a non-profit foundation, once registered: P0.GOV.1): holds the project's legal and financial responsibilities, signs releases with a threshold of keys, and is the last instance of appeal on process, never on technical merit.

### Current maintainers

| Area | Maintainer |
|---|---|
| Everything (until more join) | `@selfsovereigndating-project` |

The project starts with one maintainer. That is a known weakness, and the rules below say where it bites and how it is covered in the meantime.

### Becoming a maintainer

A contributor becomes a maintainer for an area after a sustained record of good pull requests and reviews in it, typically several months. Any maintainer may propose it in a public issue; it happens when no maintainer objects within 14 days, or, if someone objects, by rough consensus of the maintainers recorded in that issue. Maintainers may be pseudonymous. Maintainers who are inactive for six months are moved to an emeritus list and may come back by asking. Write access is removed for code-of-conduct violations, by the process in that document.

## How decisions are made

| Decision | Who decides | Where it is recorded |
|---|---|---|
| A code change | one maintainer's review and green CI | the pull request |
| A change to security-sensitive code (crypto, ZK, identity, media, chat, mailbox, gate files; `.github/CODEOWNERS`) | two reviews | the pull request |
| Protocol behaviour | spec editors, by rough consensus, through the LP process (LP-1) | the LP and the pull request that changes its status |
| A decision that is hard to reverse (architecture, a dependency the core leans on, a cryptographic choice) | maintainers, by rough consensus | a decision record in `docs/adr/` |
| The quality rules themselves (`docs/quality.md`) | maintainers, by rough consensus; two reviews | the pull request, and an ADR if the change is large |
| User-facing limits (likes, unlocks, roses, conversations, reports) | verified users, by the protocol vote | the network (PLAN §13.5) |
| Legal matters, money, release signing | the foundation board | board minutes, published |

**Rough consensus** means the decision moves forward when objections have been answered, not when everyone agrees. Whoever calls it records the decision and the main objections where the table says. An objection is answered by a change or by a written reason why not; silence is not an answer.

### The two-reviewer rule

Security-sensitive code needs two approving reviews (docs/quality.md §1.4); cryptographic code needs one of them from someone with that expertise (PLAN §13.4, LP-1-R19). With one maintainer the rule cannot be met by people, so until a second maintainer joins, a compartmentalised AI review stands in for the second review as a required check ([security-review.md](security-review.md), [ADR-0003](adr/0003-interim-ai-second-reviewer.md)). It is weaker than a person, and the ADR says how. When a second maintainer joins, the repository ruleset requires two human approvals for these paths and ADR-0003 is revisited.

### Appeals

Anyone may appeal a decision by opening an issue within 14 days. A spec decision goes to the spec editors as a group (LP-1-R18); any other decision goes to the maintainers as a group. The foundation board hears a final appeal on process grounds only. With one maintainer and no board yet, an appeal is answered in writing by that maintainer, and the answer stays public.

## Conflicts of interest

A maintainer or editor with a personal stake in a decision (they or their employer gain from it, or it concerns their own conduct) says so in the thread and does not decide it alone. No maintainer may accept payment to steer a decision. Grants paid to contributors for milestones (PLAN §13.3) are public, named by milestone, and do not buy any say over the charter, the protocol or the review rules.

## Changing this document

This document changes by pull request with two reviews, like other gate files. Changes that move power, such as who may merge, how maintainers are added, or the appeal path, are announced in the project's public channels and stay open for at least 14 days before they merge.
