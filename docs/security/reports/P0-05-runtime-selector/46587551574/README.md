# P0-05 derived-runtime selector review

Hosted selector run
[46587551574](https://github.com/ThirdKeyAI/symbi-os/actions/runs/46587551574)
revalidated producer run `46585942177` and retained metadata artifact
`15457997436`. The GitHub API identifies that artifact as
`runtime-image-selector-proposal-46585942177`, 4,124 bytes, SHA-256
`8e4468cc3f118bafb8ec53fda15702071bc737688341048f43eb65ef3f41e83f`,
from selector head `f02a430592e2d99428f58648cd9b111c488804f8`. The four JSON files in this
directory are the exact unique regular members of that artifact:

| File | SHA-256 |
| --- | --- |
| `producer-run.json` | `2aaa4f969841cf939a89978b9d7861b48f6178642d1f90c2e603393565065e73` |
| `producer-artifact.json` | `588dca829e3a087b4939d9de5bd1b654a238e5a41417afb27dcfc3b36399fa89` |
| `selector-proposal.json` | `fd2435c27ea558b0772102f4aa7fb6b6a05ee56166fb54e9e601a96ba126e7e9` |
| `selector-proposal-receipt.json` | `d7ff21ea69dcecd3ea84bcda57e6f39ceb7a00b5265184bf7c01be742f7c34ce` |

Live API review separately confirmed producer artifact `15458215972` belongs to
successful workflow-dispatch run `46585942177`, head
`e7668dae81a00b0e5be524a3420269691521c868`. It is 4,267,999,586 bytes with
SHA-256 `c570e9e317407d95caedbabf007c1e01fa99f1ec08455479913dfb817bd7a690`.
The local reviewer did not download those large bytes.

The proposal correctly selected a derivative of desktop image run `46297906894`.
Integration commit `27fad92` later changed the installed Atomic controller to a
private interpreter and requires a new image identity. Cold review therefore did
not admit the proposal as current qualification input. The committed
`fedora-runtime-image.lock.json` preserves every proposal identity and changes
only `state` from `selected` to `stale` and `selected` from `true` to `false`.
Its SHA-256 is
`55776f5118eff4df07edaa1e543e38e203b23a1361fbf38c21093f686e55bdd3`.
The production validator returns `stale-container-runtime-image`, so transfer,
installation and native qualification remain blocked.

Every containment, OS, signature and release qualification claim is false. This
compact metadata is historical development evidence, not qualification evidence.
