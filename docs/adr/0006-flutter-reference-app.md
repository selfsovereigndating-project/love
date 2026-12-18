# ADR-0006: Flutter for the reference app

- **Status:** accepted
- **Date:** 2026-12-18 (decided 2026-12-13)
- **Plan sections it backs:** PLAN §10.3, §18.2

## Context

The reference app must run on iOS, Android, macOS, Windows, Linux and the web, be usable by a 70-year-old on the first try, animate a swipe deck at 120 Hz, and play short films. The team is small and volunteer. Because every bit of protocol logic lives in the Rust core (ADR-0005), the app is a user interface over that core.

## Decision

We build the reference app in Flutter, in `app/`, calling the core through flutter_rust_bridge. The Flutter and Dart versions are pinned in the dev environment. The Dart side follows the same rules as Rust: formatting, `flutter analyze --fatal-infos`, 100 % line coverage (docs/quality.md §2.1), and integration tests on Linux, Windows and the Android emulator in CI.

Native clients remain possible: anyone can build SwiftUI or Compose apps on the Tier 1 SDKs, since the app holds no protocol logic.

## Alternatives considered

- **Fully native UIs per platform.** The best platform feel and accessibility integration, at about three times the cost; not affordable for a volunteer team.
- **Compose Multiplatform.** Strong on Android and desktop, weaker on iOS and on the web at the time of the decision.
- **React Native.** A large ecosystem, but a JavaScript bridge in a security-sensitive app, and weaker desktop and web support.
- **Web only (PWA).** The widest reach, but no NFC for reading identity documents on iOS, no background work and the weakest code-delivery security (PLAN §10.5).

## Consequences

- One UI codebase for six platforms, and one set of widget and golden tests.
- Platform features (NFC document reading, the iOS Notification Service Extension, StrongBox and TPM keys) still need native plugin code per platform.
- Flutter's accessibility support must be tested on each platform, not assumed; usability tests with older users are part of the plan.
- Dart has no mature mutation-testing tool, so Dart branch coverage rests on review for now (docs/quality.md §2.1).

## Revisit when

Flutter's support for a required platform regresses, accessibility testing shows a gap Flutter cannot close, or Google's stewardship of Flutter changes materially.
