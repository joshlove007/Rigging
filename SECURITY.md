# Security policy

Rigging is the most powerful part of its suite: its agent holds the Docker socket and DNS and certificate credentials
on each host. Security reports are very welcome.

## Reporting a vulnerability

Please **don't open a public issue**. Use GitHub's private reporting instead:
[Report a vulnerability](https://github.com/joshlove007/Rigging/security/advisories/new).

Include what you found, how to reproduce it and what an attacker could do with it. You'll get a reply within a few days.

## Supported versions

Rigging is pre-release. Only the latest image (`joshlove007/rigging:latest`) gets security fixes.

## Design principles

- **Split power.** A small agent on each host holds the Docker socket and the DNS and certificate credentials. It only
  makes outbound connections and offers narrow, named operations, never a raw Docker API pass-through. The control
  plane (web UI, API, Dock app) holds no host rights and can only propose plans.
- **Approved plans only.** Changes that matter run only from a plan a person approved with a second factor, bound to
  the plan's hash and used once. A compromised HomePort, SHIP or Rigging UI must not be able to apply anything.
- **Host-owned policy.** The agent refuses privileged containers, host networking, socket and device mounts and bind
  mounts outside allowed folders unless the host's own policy file allows it for that app.
- **No plaintext secrets** in responses, plans, logs, events or exports. Secrets are generated on the host and written
  to root-only files.
- **Deny by default.** Every route needs a signed-in admin unless it's explicitly public.
