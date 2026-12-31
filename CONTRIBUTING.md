# Contributing to Rigging

Thanks for helping. Rigging is licensed under Apache-2.0 and is part of a suite with
[HomePort](https://github.com/joshlove007/HomePort) (the portal) and [SHIP](https://github.com/joshlove007/SHIP)
(identity). Each one works on its own; every integration is optional.

## Clean room

Rigging borrows **ideas** from other self-hosting tools, never their code, recipes, text or artwork.

- **Source-available tools** (for example Cosmos Cloud, which is Apache-2.0 with the Commons Clause and an
  anti-tampering clause): don't read their source while writing Rigging code, and never copy their code, app recipes,
  templates, icons or UI text. Notes about what they do, written in our own words from using them, are fine.
- **GPL, AGPL, LGPL and unlicensed catalogs** (Runtipi, YunoHost, Umbrel, TrueNAS and others): Rigging may read them at
  run time from a copy the user points at. They are never bundled or copied into this repo.
- **Apache-2.0 and MIT catalogs** (for example the CasaOS store, Coolify and Dokploy templates) may be imported, with
  their notices kept.
- If you've read another tool's source for a feature, describe the behavior in an issue or in `docs/` and let someone
  else write that code.

## Getting the code

The shared look (theme, status chip, empty state, sign-in frame) comes from the
[OwnWaters](https://github.com/joshlove007/OwnWaters) library, a git submodule in `external/OwnWaters` pinned to a
release tag. Clone with `git clone --recurse-submodules`, or run `git submodule update --init` after a plain clone,
after pulling a change to it, and in each new worktree. The build says so if it's missing.

Don't edit the files in `external/OwnWaters` here: a change to the library is a pull request to OwnWaters. To move to a
newer release, check out its tag in the submodule and commit the new pointer. Its projects are only referenced from
Rigging's projects, never added to `Rigging.slnx`.

## Code style

- "Civil C#": plain ASP.NET Core minimal APIs, clearly named projects, short files.
- No mediator, CQRS or repository layers, and no interfaces or generics without a real second implementation.
  Adapters (runtime, DNS, certificates, proxy) are the exception: they're the extension point.
- Comments only where something isn't obvious.
- Tests use xunit. Add tests for behavior you introduce or fix.

## Settings forms

Rigging uses HomePort's save model, so the suite saves one way:

- A settings form has no Save button of its own. `UnsavedChangesBar` sticks to the bottom of the page while the form
  differs from what was loaded ("Unsaved changes · Discard · Save"), and leaving the page with changes asks first.
  `FormSnapshot` tells the bar whether the form changed: `Take` it after loading and after every save. Snapshot a
  typed password as "something was typed", never the password itself.
- Every `MudTextField` and `MudNumericField` on such a page says `Immediate="true"`, so the bar sees an edit before
  the field is left. `SaveBarTests` checks this.
- Things that apply at once (an upload, a test button, removing a photo) stay where they are and aren't part of the
  form.
- Success toasts are short, name the thing and have no trailing period: "Sign-in page saved".

## Security rules for code

- The agent offers narrow, named operations. Never add a raw Docker API pass-through.
- The control plane holds no host rights and no infrastructure credentials. It proposes plans; it never applies them.
- No secret values in tool results, API responses, plans, logs, events or exports. Secrets are written once and
  referenced by name.
- Anything that changes a host, DNS, a certificate, a route or a sign-in client runs only from a plan a person
  approved, bound to the plan's hash.

## Words

Use the suite's words, from the [OwnWaters glossary](https://github.com/joshlove007/OwnWaters/blob/main/docs/glossary.md),
so a person moving between HomePort, SHIP and Rigging never has to translate. In short:

- What Rigging does to an app is **Rig**, **Unrig** and **Rigged**, never wire. The page is `/rig` (`/wire` redirects
  to it); the Dock token `rigging.wire` keeps its name because code depends on it.
- The access modes are **Everyone signs in**, **No sign-in at home, sign-in from outside**, **Only from home, no
  sign-in** and **Anyone on the internet, no sign-in** (`WireAccess.Name`). Their
  fields are **Web address**, **Where the app listens**, **Sign-in** and **Who gets in**.
- Sign in, not log in. **Two-factor code**, **Confirm it's you**, **Local account**.

When a new word is needed for a shared idea, it goes in the glossary first.

## Status

Every status Rigging shows is a `StatusBadge` (the library's `StatusChip`): a coloured dot and word. Connections, checks and
health use exactly the glossary's four words: **Off** (`Tone.Neutral`, grey, turned off on purpose), **Needs setup**
(`Tone.Warn`, amber, on but something isn't configured), **OK** (`Tone.Good`, green) and **Problem** (`Tone.Bad`,
red, broken and needs a person). Say more with `Detail`, after the dot ("Problem · store locked"), and keep the word.

- A state that may fix itself is amber with its own exact label, never "Needs setup": a host whose agent dropped its
  connection is **Reconnecting**, a certificate renewal coming up is **Expires soon**.
- A state nobody knows yet shows a dash (`AppFacts.Unknown`), never a fifth word such as "Unknown" or "Not checked".
- Containers and apps use their own set, shown only for them: **Running**, **Stopped**, **Restarting**, with health
  as the detail ("Running · unhealthy"). `AppFacts.State`, `AppFacts.ContainerWords`, `AppFacts.Dns`,
  `AppFacts.Certificate` and `ConnectionState` give the words; use them rather than writing new ones.

Never draw a status dot or pill of your own; `StatusBadgeTests` checks this.

## Pull requests

All changes go through pull requests to `main`. CI must pass and the PR needs an approving review. Pull requests that
only change documentation (`*.md`, `docs/`, `LICENSE`, `NOTICE`) skip the build and image jobs, and those checks
still count as passed. Other pull requests run the build and single-architecture Docker smoke tests in parallel;
multi-architecture images are built and published only from `main`, after both jobs pass. Never commit secrets, tokens
or real data from anyone's setup.
