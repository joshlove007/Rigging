# OwnWaters sign-in profile vectors

`ownwaters-sign-in-vectors.json` is a pinned copy of `docs/suite/sign-in-vectors.json` from
[OwnWaters](https://github.com/joshlove007/OwnWaters) at commit `02a1cf3` (profile version 1.4). Tests never fetch it;
a newer version comes in by replacing this file and this note on purpose.

| Section | Runs in |
| --- | --- |
| `groupMapping`, `objectGuid` | `tests/Rigging.Tests/SignInR1/ProfileVectorTests.cs` |
| `idToken`, `pkce` | `tests/Rigging.Tests/SignInR2/OidcSignInTests.cs` (`ProfileVectorR2Tests`) |
| `renewal` (`client` cases), `logoutToken`, `ldapFilterEscape`, `ldapDnEscape`, `ldapBind` | `tests/Rigging.Tests/SignInR2/ProfileVectorSectionTests.cs` |
| `providerAmr`, `renewal` (`provider` cases) | Not run: they're what a provider (SHIP) does |

A test fails if a newer copy brings a section none of these names.

Rigging's one difference: it has a single role, admin. The `renewal` cases treat any other role as unmapped, so the
lower-role and same-role cases (`renewed-lower-role`, `renewed-same-role`) expect sign-in-again. The `groupMapping`
cases run with the vectors' own role order (`admin`, `operator`).
