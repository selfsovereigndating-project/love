### Added

- Synthetic documents and mock registration on test networks (P1.ZK.11, LP-31 §6, LP-33-R23): a test CSCA whose key is derived from a public seed, an ICAO Doc 9303 document signer, DG1 and SOD generator with the tester's birth date and a fixed placeholder name (the generated name is never transmitted), and mock registration requests that carry the chain in the clear, bound to their commitment by the document signer. Under-18 holders, mainnet and networks without mock registration are refused.
