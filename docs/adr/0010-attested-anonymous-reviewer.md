# ADR-0010: An attested anonymous reviewer may count as a person for document reviews

- **Status:** proposed (open for comment until at least 2027-01-04, as for changes that move power in docs/governance.md)
- **Date:** 2026-12-21
- **Rules or plan sections it backs:** "reviewed by N people" definitions of done in the [implementation plan](../IMPLEMENTATION_PLAN.md), P0.SEC.1 first; refines [ADR-0003](0003-interim-ai-second-reviewer.md)

## Context

Some tasks are done when a document is "reviewed by 2 people", P0.SEC.1 (the threat model) first among them. The project has one maintainer. People with the most useful experience for these reviews, in safety for LGBTQ+ people, in domestic violence or in dating, often have good reasons not to be named in a public repository of a dating protocol.

ADR-0003 rules out a second account that approves, because the repository cannot tell such an account from one the maintainer made. An anonymous reviewer has the same problem, and a pseudonym or a fresh signing key fixes continuity, not independence: the maintainer could make either.

What can be verified is a signed statement by someone who *is* identified and independent: a person who knows the reviewer, confirms they are not the maintainer, and is accountable for saying so.

## Decision

An anonymous reviewer counts as one of the people a **document review** needs (the threat model, PLAN-level design reviews, and LP reviews other than those below) only when **both** of the following are recorded. Until then the review is recorded as input and counts for nothing.

1. **The reviewer's signed statement.** A file in the pull request that records the review, naming the document's path, the commit it reviewed and the SHA-256 of the document's exact bytes at that commit, the decisions taken (what was accepted, kept out of scope or left open), and the date. The reviewer signs it with an SSH or OpenPGP key used for nothing else; the detached signature and the key's fingerprint are committed beside it. The statement covers those bytes only: a changed document needs a new statement, and the hash stays checkable after a squash or rebase merge.
2. **The attestation.** A second file, signed by the attester, naming the reviewer's key fingerprint and the SHA-256 of the statement file, and confirming that (a) the attester knows who the reviewer is, (b) the reviewer is not the maintainer and is not controlled by them, and (c) the reviewer has no conflict the attester knows of. The attester:
   - is identified publicly by legal name, or by an established public identity with a history independent of this project, and publishes the fingerprint of their signing key on a profile of that identity;
   - is not the maintainer, and has no family, employment, financial or close personal tie to the maintainer; such a tie disqualifies them, and the attestation states that they have none;
   - keeps the reviewer's identity confidential, and discloses it only to an external auditor under the audit's confidentiality terms, if asked.

Signatures use SSH signatures with the namespace `love-review-statement@v1` for statements and `love-review-attestation@v1` for attestations (`ssh-keygen -Y sign -n …`), or OpenPGP detached signatures over files whose first line names the same namespace. Anyone can verify them against the published fingerprints.

Further rules:

3. **Out of scope.** Excluded, because they need an identified reviewer: reviews that LP-1 R19 requires (cryptographic constructions, by someone with cryptographic expertise); reviews of files protected by CODEOWNERS other than the threat model, including docs/quality.md, docs/governance.md, the gate files and the review-rule ADRs; and the two approvals that docs/quality.md §1.4 asks for on protected code.
4. The maintainer may not attest, sign for, or choose the key of an anonymous reviewer.
5. **Separate changes.** This rule, and any later change to it, lands on its own, after its comment window. No review counts under it until it is accepted and merged; a review is recorded in a later pull request, so no change both loosens the gate and uses it.

## Alternatives considered

- **Require named reviewers only.** Simplest to verify, but it excludes many of the reviewers whose experience the threat model asks for, and keeps P0.SEC.1 open until such a person agrees to be named.
- **Count an anonymous GitHub approval, or a review signed with a fresh key.** Ruled out: the maintainer could make either (ADR-0003).
- **Count a signed review provisionally and attest it later, before the next external audit.** Rejected: until attested it rests on the maintainer's word, which is the case ADR-0003 rules out, and a gate tied to audits leaves gaps between them.
- **Let only the external auditor attest.** Allowed by this rule, but it ties every review to the audit timetable; any identified, independent attester is accepted.

## Consequences

- Reviewers who need to stay anonymous can do a review that counts, without the repository taking the maintainer's word for it.
- **The attester carries the trust.** A dishonest or careless attester defeats the rule; naming them, a signed attestation and the exclusion of people tied to the maintainer make that accountable, not impossible.
- Finding an attester is now on the critical path for an anonymous review; a finished review waits until one signs.
- **The maintainer accepts this rule alone,** as every ADR so far; while there is one maintainer, no second person approves a governance change. Because it moves power over review, it is announced publicly and stays open for at least 14 days before it is accepted, as docs/governance.md asks of such changes. Rule 5 keeps its acceptance apart from its first use, and the file is protected by CODEOWNERS, so changes to it go through the interim security review.
- **Known gaps:** an attester with an established pseudonymous identity is weaker than one under a legal name; naming an attester may hint at the reviewer's social circle, so reviewers should choose attesters with that in mind.
- We owe: the statement and attestation files with their signatures beside each anonymous review that counts. No tool checks them yet; a verification script in CI is a follow-up.

## Revisit when

- A second human maintainer joins (ADR-0003's exit), or the foundation exists and can appoint attesters.
- An attestation turns out false.
