# Contributor certificate and patent pledge

Every commit to Love carries a sign-off line:

```
Signed-off-by: Your Name <you@example.org>
```

`git commit -s` adds it for you. By adding it, you make the certificate and the pledge below for that commit. CI checks every commit of every pull request (P0.GOV.6).

**Status:** written by the project, not yet reviewed by counsel. The foundation will have it reviewed before adopting it (PLAN §12.5), and any change that weakens the pledge for past contributions is not allowed. This is not legal advice.

## Why both

The code is released under 0BSD and the specification, docs and design assets under CC0 1.0 (PLAN §13.1). Both give away copyright as completely as the law allows, but neither says anything useful about patents: 0BSD is silent, and CC0 explicitly keeps patent rights back. Without a promise, a contributor could give the project code or a protocol rule and later sue the people who use it. The pledge closes that gap. The certificate makes sure each contribution was yours to give.

## The certificate

By signing off a commit, I certify that:

1. The contribution is my own work, or I have the right to submit it under the project's licences: 0BSD for code, CC0 1.0 for everything else.
2. If my employer or anyone else has rights in it, they have agreed to its release under those licences and to the pledge below.
3. I understand that the contribution and this sign-off, including the name and address I signed with, are public and kept permanently in the project's history.

The name may be a pseudonym, as LP-1 allows for editors. The address must reach me, or be one my code host gives me for that purpose, and must match the commit's author address.

## The patent pledge

Words used here: **my patents** are patent claims, anywhere in the world, that I or anyone I control own or can license without paying someone else, now or later. **My contribution** is what I committed with my sign-off. **The project** is Love's specification (the LP documents) and its reference implementation, as published in this repository.

1. **The promise.** I will not assert my patents against anyone for making, using, selling, offering, importing or distributing anything that implements the project, as far as those patents would be infringed by my contribution, either alone or as combined with the rest of the project at the time I made it.
2. **No fee and for everyone.** The promise costs nothing, needs no notice or acceptance, and benefits everyone, including people who never contribute.
3. **It lasts.** The promise cannot be withdrawn, and it binds anyone to whom I transfer my patents.
4. **Defence only.** The promise toward a person ends if they, or anyone acting with them, start a lawsuit claiming that the project, or an implementation of it, infringes a patent. It does not end for a counterclaim in a suit someone else started.
5. **Nothing else.** This is a promise not to sue over patents, not a transfer of patents or of any other right.

## Contributions before the pledge

Commits made before this page was adopted carry no sign-off. Their authors are asked to extend the certificate and the pledge to them by a signed-off commit or a written statement recorded in this repository.

## Bots

Automated dependency updates (Dependabot) change version numbers in manifests and lock files; they carry no creative contribution and are exempt from the sign-off, but only in pull requests that GitHub records as opened by Dependabot. A human who reviews and merges them stays responsible for what is merged.
