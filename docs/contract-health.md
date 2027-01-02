# Contract C25: app health split between HomePort and Rigging

Status: agreed by HomePort and Rigging, registered as C25 in OwnWaters `docs/contracts.md`. Version 1. HomePort's side and Rigging's reading of it are live. Rigging's own fallback check (`probe.http`) is built.

HomePort owns per-route HTTP health when it is installed (OwnWaters `docs/ownership.md`, "Per-route HTTP health").
Rigging shows that health and checks apps itself only where HomePort can't.

## Where Rigging reads health

Rigging reads each app's `health` from `GET /api/admin/v1/gate/apps` on HomePort, with scope `gate:read` (already on Rigging's wiring token; see `src/Rigging.Web/HomePort/HomePortJson.cs`). `GET /api/admin/v1/gate/health` returns the same per-app health and may be used instead.

Each answer has a list of apps called `items`. Each item has `id`, `host`, `pathPrefix`, `enabled`,
`maintenance` and `health`, which holds `status` (`up`, `down` or `unknown`), `statusCode`, `problem`, `checked` and
`served`. HomePort `docs/gate.md` ("Automating the gate") is the source of truth for the shape.

### What `unknown` means

HomePort lists every gate app, including disabled ones and ones it isn't serving. Those can stay `unknown` for good, and
every app is `unknown` for a moment after HomePort restarts. Rigging doesn't probe a listed app itself. `unknown`
stays a valid value in the API; what Rigging shows follows the OwnWaters glossary's status words (D4), which govern
labels only:

- `status` is `unknown` and `enabled` or `served` is false: **Off** (grey), the app is disabled or not served, not a
  fault.
- Otherwise `unknown` shows as a **dash** for the state, with the time of the last check (`checked`) when there is
  one. Never the word "Unknown".

An app with `served: false` can still have a real `up` or `down`: with the gate off, forward-auth apps are still
checked, and Rigging shows that status.

HomePort sends a GET to each app's backend URL once a minute with a 5 second limit. Any HTTP answer counts as `up`,
even a 500. Rigging is stricter: it shows `up` with a 5xx `statusCode` as unhealthy (`HomePortJson.cs`), and says the
app answered with that code.

## When Rigging checks by itself

Rigging runs its own check only when:

- HomePort isn't connected to Rigging, or
- HomePort is connected but doesn't list the app.

If HomePort is connected but doesn't answer, Rigging shows a dash for the state, with the time of the last good
check. It doesn't
quietly switch to its own probe, so two systems never disagree about the same app.

## Rigging's own check: `probe.http`

A narrow agent operation, in line with CONTRIBUTING.md:

- Targets only the host's own addresses and the app's published ports, taken from the agent's own inventory and from
  Docker, never a URL or address the control plane sends. That's the host's LAN addresses. Where the agent knows none,
  it's the host's address on a Docker bridge network the agent is on, and only for ports published on every address; a
  connection that fails there says nothing about the app.
- Plain GET, no redirects followed, no credentials, cookies or custom headers sent.
- Returns the status code and timing only, never the body.
- Uses the health path Rig already stores per app (#80), or `/` when none is set.
- Same rhythm as HomePort: once a minute, 5 second limit.

## Later, optional

HomePort may add an optional health path per gate app, filled in by Rigging when it rigs an app. Neither side waits for
it.
