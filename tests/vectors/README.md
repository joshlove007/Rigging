# OwnWaters sign-in profile vectors

`ownwaters-sign-in-vectors.json` is a pinned copy of `docs/suite/sign-in-vectors.json` from SHIP at commit
`035ab6c` (profile version 1.1, SHIP PR #347). Tests never fetch it; a newer version comes in by replacing this file
and this note on purpose.

Which work package runs which section (docs/design-signin.md §9):

| Section | Runs in |
| --- | --- |
| `groupMapping`, `objectGuid` | R1 (`tests/Rigging.Tests/SignInR1/ProfileVectorTests.cs`) |
| `idToken`, `pkce` | R2 |
| `renewal` (`client` cases only; `provider` cases are SHIP's) | R3 |
| `ldapFilterEscape`, `ldapDnEscape`, `ldapBind` | R4 |
| `logoutToken` | R5 |

Rigging's one difference: it has a single role, admin. When R3 runs the `renewal` cases it treats any other role as
unmapped, so the lower-role and same-role cases (`renewed-lower-role`, `renewed-same-role`) expect sign-in-again.
The `groupMapping` cases run with the vectors' own role order (`admin`, `operator`).
