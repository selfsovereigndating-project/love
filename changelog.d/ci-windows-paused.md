CI no longer builds or tests on Windows. aws-lc-sys now has to assemble its own source, which needs NASM on Windows, and the runners do not install it yet.

docs/quality.md records the Windows CI pause (#322), allows mutation exclusions for platform-only code tested by another CI job, and states that a held exemption accepts a finding under conditions that must hold before a release.
