# ADR-0004: One repository for spec, core, apps and tools

- **Status:** accepted
- **Date:** 2026-12-18
- **Plan sections it backs:** IMPLEMENTATION_PLAN §0.4, [docs/quality.md](../quality.md)

## Context

Love consists of a protocol specification with test vectors, a Rust reference core, a daemon, a push gateway, bindings in several languages, a Flutter app and a network simulator. A protocol change touches the spec, its vectors, the core and often the app at once. The project is run by a few volunteers, so every piece of release machinery has to pay for itself, and the quality gates (traceability from LP requirements to tests, coverage, mutation testing) need to see the spec and the code together.

## Decision

We keep everything in one repository, `love`, laid out as in IMPLEMENTATION_PLAN §0.4: `spec/`, `core/`, `daemon/`, `gateway/`, `bindings/`, `app/`, `sim/`, `docs/`, `tools/` and `design/`. One pull request carries a protocol change end to end: the LP text, its vectors, the implementation and the tests. One CI configuration and one pinned environment (`flake.nix`) serve all of it.

Components that must build independently keep their own manifests (the Rust workspace at the root, `app/rust`, `sim/node`), and CI builds each one separately.

## Alternatives considered

- **One repository per component** (spec, core, app, SDKs). Cleaner ownership and smaller clones, but every protocol change becomes several coordinated pull requests, and the traceability check that every MUST has a test would have to span repositories. Too much ceremony for a small team.
- **Spec separate, code together.** Lets standards readers follow the spec alone, but splits the requirement IDs from the tests that cover them, which is the link LP-1 makes CI enforce.

## Consequences

- The traceability, vector and changelog checks see the whole change in one place.
- Clones are larger, and CI needs path filters and caching to stay fast.
- CODEOWNERS replaces repository boundaries for protecting sensitive paths.
- If a binding or the app later needs its own release cadence, it can be split out with its history; the layout keeps that possible.

## Revisit when

CI time or repository size makes contribution noticeably harder, or an independent team wants to own a component on its own schedule.
