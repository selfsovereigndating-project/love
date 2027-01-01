Registry epochs build on the last final root (#474, LP-31-R40, R41): an anchor seals an epoch only once its root is final, so an epoch whose root it signed stays open, keeps reconciling, and its registrations count in the next final root that builds past it; an epoch that misses finality is dropped and the next one heals a split of the anchors, so final epochs can have gaps. Each poll reconciles the `OPEN_EPOCHS` latest epochs without a final root and one older one in turn, so a longer split heals too. A catch-up fetch carries the new `as-of` field and is answered with the registrations the signer held when it signed (`love_zk::carriage::Anchor` records when each registration was stored and dropped, so this takes memory linear in the registrations held), and a fetch is answered without copying the epoch's registrations, and `Registry::catch_up` now takes the first epoch fetched and drops the anchor's own entries of those epochs that the final root does not hold before taking those it needs; `Registry::restore` puts back an anchor's own entries, as it held them when it signed the final root, without the limits of an untrusted batch. Registrations close when their epoch starts, half an epoch before signing, the cutoff in which anchors reconcile. A revocation that names a dropped epoch applies from the next final one. The Shadow registry scenario now registers from the start and splits the anchors in two halves through epoch 5, which must miss finality and heal in epoch 6.

Each `epoch-root` now names its `base`, the last final epoch its tree builds on, and votes must agree on it (LP-31-R26, R28, R40). Only the chain of bases back from the latest final root counts: an epoch that becomes final late, after a later root built past it, is superseded, catch-up follows the latest final root (rewinding past an epoch sealed off the chain), and `Anchor::canonical` tells whether an epoch is on the chain; proofs are served only for those. A registration is never moved to another epoch: those of dropped or superseded epochs stay in the epoch they name and count in the next final root, with their cooldown from that epoch, and one an epoch's final root lacks is dropped and submitted again. Fetched registrations must name the epoch fetched, and outside a catch-up an anchor takes only those of epochs after the latest final one on the chain, so an old registration replayed by another anchor is refused.

Each `epoch-root` also carries `state`, the registry's state digest (LP-31-R42): an LtHash set hash, with 1024 16-bit lanes from BLAKE3, over every document's active entry, whether expired or revoked, with the epoch it names, its commitment, expiry and issuer, so it can be updated entry by entry (`love_zk::state::State`, `Registry::state`). Votes must agree on it, and catch-up (`Registry::catch_up`, `Registry::restore`) checks it with the root, leaving out the latest entries first so the earliest one that gives a leaf, from which the cooldown runs, is kept. A catch-up keeps a registration it takes again as it was, and an anchor keeps a record of each time a registration was dropped, so a fetch as of an earlier signing still finds it. `registry.root` vectors give `state_hex` too.

Anchors reconcile every open epoch, however old, in turn by epoch, so a
split longer than the 64-epoch vote window still heals. They also ask the
roots of every ended open epoch and of a final chain's unknown base, so an
anchor away for some epochs learns their final roots and builds on the
same base as the others. A catch-up keeps a held registration whose entry
stays, so the lower ID of an entry is kept. `Registry::prune` checks the
state digest as well as the root. The threat model records that one
anchor can stall finality by revealing a held-back registration just
before signing (#479).

A quorum of matching epoch-root records is now a certificate: once an
anchor has seen one, or receives one whole in a roots answer, the root
stays final even if a signer later signs another root. Anchors serve the
certificate first and keep the one of their sealed base beyond the vote
window, so one equivocating anchor can no longer leave honest anchors
sealed on different bases (LP-31-R28, R36). A catch-up signer serves only
the registrations active in the final epoch, and the catch-up limits
count only what the root and state can need, so a document with many
registrations no longer breaks catch-up (LP-31-R29, R37, R41). Catch-up
in several batches back to the base, and the single-anchor stall of
#479, are left for #480, which the threat model records.

Anchors verify each registration as of the start of the epoch it names,
so a document expiring meanwhile no longer splits state digests. A
catch-up signer sends, for an epoch up to its base, only the
registrations active in that base, so a catch-up is sent one per document
there too, while it keeps the others for proofs of earlier epochs. A
catch-up whose target a later final root superseded meanwhile seals
nothing. An anchor no
longer signs an epoch it has already sealed. Anchors keep the certificate
and signing record of their sealed base however old, and the signers of
a certificate count for catch-up, so an anchor away past the vote window
still catches up.

An anchor still asks for the unknown base of the latest chain after a
catch-up settled the epochs around it, so proofs of epochs from before a
long absence work again. A fetch with `as-of` applies the requested range
before any other work and looks entries up by ID.
