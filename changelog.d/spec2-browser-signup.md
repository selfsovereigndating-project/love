### Added

- Testnet-only browser sign-up (P1.SPEC.2): the genesis gains `browser-signup`; a mainnet genesis must not set it and a test network needs mock registration for it (LP-33-R24, R25), with `Network::browser_signup`, `genesis.policy` vectors in LP-33 and the residual risk in the threat model (WEB.6).
