# ADR-0010: An attested anonymous reviewer may count as a person for document reviews

- **Status:** accepted
- **Date:** 2026-12-21
- **Rules or plan sections it backs:** [IMPLEMENTATION_PLAN](../IMPLEMENTATION_PLAN.md) P0.SEC.1 and P3.SEC.3; [threat model, Review](../threat-model.md#review); refines [ADR-0003](0003-interim-ai-second-reviewer.md)

## Context

Some tasks are done when a document is "reviewed by 2 people", P0.SEC.1 (the threat model) first among them. The project has one maintainer. People with the most useful experience for these reviews, in safety for LGBTQ+ people, in domestic violence or in dating, often have good reasons not to be named in a public repository of a dating protocol.

ADR-0003 rules out a second account that approves, because the repository cannot tell such an account from one the maintainer made. An anonymous reviewer has the same problem: an approval from an account nobody can identify proves nothing about who is behind it. A pseudonym fixes continuity, not independence.

What can be verified is a statement by someone who *is* identified: a person who knows the reviewer, confirms they are not the maintainer, and is accountable for saying so.

## Decision

We will count an anonymous reviewer as one of the people a **document review** needs (the threat model, LPs, PLAN-level design reviews) when the review is attested as below. This does not change code review: the two approvals of docs/quality.md §1.4 and the CODEOWNERS paths stay under ADR-0003.

1. **The review.** The reviewer's decisions are recorded in the document's review section: what they accepted, kept out of scope or left open. The reviewer signs a short statement of those decisions with an SSH or OpenPGP key they use for nothing else, and its fingerprint is recorded beside the review. Later reviews signed by the same key are by the same person.
2. **The attestation.** An attester confirms, in a signed comment on the pull request that records the review, that (a) they know who the reviewer is, (b) the reviewer is not the maintainer and is not controlled by them, and (c) the reviewer has no conflict they know of. The attester is identified publicly by name or by an established handle with its own history, and is not the maintainer. The attester keeps the reviewer's identity confidential and discloses it only to an external auditor under the audit's confidentiality terms, if asked.
3. **Provisional until attested.** A review with its signed statement and key fingerprint recorded, but no attestation yet, counts **provisionally**: the task may close and the review row says "provisional". A review without the signed statement and fingerprint does not count at all.
4. **Hard gate before each external audit.** An external audit (P3.SEC.3, P4.SEC.1) does not start while any review it relies on is still provisional. Before it starts, each such review is either attested, or replaced by a fresh review from an identified person; reopening the task is not enough.
5. The maintainer may not attest, sign for, or choose the key of an anonymous reviewer.
6. **Separate changes.** This rule, and any later change to it, lands on its own; a review is recorded under it only in a later pull request, so no change both loosens the gate and uses it.

## Alternatives considered

- **Require named reviewers only.** Simplest to verify, but it excludes many of the reviewers whose experience the threat model asks for, and it keeps P0.SEC.1 open indefinitely.
- **Count an anonymous GitHub approval.** Ruled out by ADR-0003: indistinguishable from a second account made by the maintainer.
- **Require the attestation before the review counts at all.** Stronger, but it blocks a finished review on finding an attester. The provisional state, with a hard gate before every external audit, bounds the risk instead.
- **Let the external auditor attest.** Possible, and allowed by this rule, but it ties the review to the audit timetable; any identified attester is accepted.

## Consequences

- Reviewers who need to stay anonymous can do a review that counts, and the record says how far it can be trusted.
- **Weaker than a named review while provisional.** Until the attestation is recorded, a provisional review rests on the maintainer's word, as ADR-0003 warns. Marking it provisional and gating the first external audit on it limits that window but does not remove it.
- **The attester carries the trust.** A dishonest or careless attester defeats the rule; naming them makes that accountable, not impossible.
- We owe: a "provisional" marker in review rows until attested; the audit gate in the definitions of done of P3.SEC.3 and P4.SEC.1; the reviewer's key fingerprint and signed statement beside each anonymous review.
- **The maintainer accepts this rule alone,** as every ADR so far; while there is one maintainer, no second person approves a governance change. Rule 6 keeps the acceptance apart from its first use, and the audit gate makes the external auditor the backstop.

## Revisit when

- A second human maintainer joins (ADR-0003's exit), or the foundation exists and can appoint attesters.
- An attestation turns out false, or no attester can be found before P3.SEC.3.
