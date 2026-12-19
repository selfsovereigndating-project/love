# Test-network name lists

Names on test networks are derived from the identity's AID (LP-33 §4).
These lists come from Wikidata, which is CC0, and are released under CC0
here too. They are built by `tools/name_lists.py` (fetch, then build):
Latin-script given names split into feminine, masculine and neutral (a name
typed both female and male, unisex or ungendered is neutral), the most-linked
family names, and a block-list of full names of well-known people (people
with at least 45 Wikipedia sitelinks) that the lists could otherwise
produce. A few real names that would read as slurs or atrocities are left
out.

The order of lines matters: names are picked by index. Each file is pinned
by its BLAKE3 digest in `core/love-identity/src/name.rs`, so changing a list
is a new version of the derivation.
