# ADR-0008: 0BSD for code, CC0 for the specification and docs, with a patent pledge

- **Status:** accepted
- **Date:** 2026-12-18
- **Plan sections it backs:** PLAN §13.1, [contributor certificate](../contributor-certificate.md)

## Context

Love has no company and wants anyone to be able to implement, embed, fork or ship it, commercially or not, without asking. The protocol only helps people if independent implementations can exist. At the same time, public-domain dedications differ in how they handle patents and in whether they hold up in every jurisdiction.

## Decision

- **Code:** 0BSD, which is OSI-approved and public-domain-equivalent, with no attribution requirement.
- **Specification, docs and design assets:** CC0 1.0, which includes a fallback licence where public-domain dedication is not recognised.
- **Patents:** every contribution carries a sign-off by which the contributor makes a patent non-assertion pledge (docs/contributor-certificate.md); CI checks the sign-off.
- **Dependencies:** permissive licences only (MIT, Apache-2.0, BSD, ISC, zlib, CC0, and similar), enforced by `cargo deny`. No copyleft in the core, so it can be embedded anywhere.

## Alternatives considered

- **CC0 for code too.** Simple, but CC0 explicitly withholds patent rights, which is why the OSI never approved it for software.
- **Apache-2.0.** Includes a patent grant, but requires attribution and notices, and a grant tied to the licence is weaker for a public-domain project than a pledge that benefits everyone.
- **MIT.** Widely understood, but requires keeping the copyright notice and says nothing about patents.
- **AGPL or another copyleft licence.** Would keep forks open, but would keep the core out of many apps and SDKs, against the goal that anyone can build on the protocol.

## Consequences

- Anyone, including companies, can build closed clients on the core. This is accepted: the protocol's safety properties do not depend on the client being open, and the charter binds the foundation, not third parties.
- The patent pledge is written by the project and not yet reviewed by counsel; the foundation must have it reviewed (PLAN §12.5).
- Contributions made before the sign-off rule carry no pledge until their authors extend it.
- Dependency choices are narrowed by the licence policy, sometimes excluding good copyleft libraries.

## Revisit when

Counsel advises that the pledge or the dedications do not hold in a jurisdiction that matters, or a dependency the core needs is available only under a licence the policy excludes.
