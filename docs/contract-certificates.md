# Contract C26: certificate handoff from Rigging to HomePort

Status: **Plan.** Registered as C26 in OwnWaters `docs/contracts.md`. Version 1, draft. Nothing here is built until
Josh approves the design. HomePort reviews this document; Suite's sign-off conditions are included below.

Related: [Rigging #93](https://github.com/joshlove007/Rigging/issues/93) stage 2,
[HomePort #261](https://github.com/joshlove007/HomePort/issues/261).

## Summary

Rigging issues certificates (Let's Encrypt, DNS-01) and writes them into a folder. HomePort mounts that folder
read-only and serves HTTPS with what it finds. Private keys never pass through an API, a log or a plan.

- **Writer:** Rigging, through its agent on the host.
- **Reader:** HomePort.
- **First version:** one DNS-01 wildcard certificate. HTTP-01 through the gate needs its own design and is out of scope.

## Folder layout

```
<root>/
  manifest.json
  <id>/<generation>/fullchain.pem
  <id>/<generation>/privkey.pem
```

- `<id>` is a plain lowercase name such as `josh-nas-wildcard`: `[a-z0-9][a-z0-9-]{0,62}`, never `*`.
- `<generation>` is a new folder for every issue or renewal (for example a UTC timestamp such as `20270101T030000Z`).
  Rigging never rewrites files inside an existing generation.
- `fullchain.pem` is the leaf first, then intermediates. `privkey.pem` is an unencrypted PEM key, RSA or ECDSA.
- Rigging keeps the previous generation until the next renewal, so HomePort can keep serving the last good one.

## manifest.json

```json
{
  "version": 1,
  "certificates": [
    {
      "id": "josh-nas-wildcard",
      "names": ["*.josh-nas.com", "josh-nas.com"],
      "certificate": "josh-nas-wildcard/20270101T030000Z/fullchain.pem",
      "key": "josh-nas-wildcard/20270101T030000Z/privkey.pem",
      "notAfter": "2027-03-31T03:00:00Z",
      "fingerprint": "sha256:<hex of the leaf certificate's DER>",
      "updatedAt": "2027-01-01T03:00:05Z"
    }
  ]
}
```

## Writing (Rigging)

1. Write the new generation's files into a new `<id>/<generation>/` folder.
2. Write the new manifest to a temp file **in the same directory** as `manifest.json` (named `.manifest.json.tmp-<random>`),
   flush it, then rename it over `manifest.json`. Rename is only atomic on one filesystem, so the temp file never lives
   elsewhere.
3. Only then remove the generation before the previous one.

HomePort ignores any file whose name starts with `.`, so temp files are never read.

## Reading (HomePort)

- HomePort checks the manifest about once a minute. It needs no reload signal, since file watching isn't reliable on
  every Docker mount.
- It loads only what a valid manifest names.
- **Path safety (Suite condition 1):** `certificate` and `key` must be relative paths inside the folder: no `..`, nothing
  absolute. HomePort refuses a path whose real location (after following symlinks) is outside the folder.
- **Checks before use (Suite condition 4):** HomePort refuses, keeps the last good certificate and warns in its UI when:
  - the manifest `version` is unknown;
  - the key doesn't match the certificate;
  - `fingerprint` doesn't match the leaf it loaded;
  - `names` don't match the certificate's names;
  - the certificate is expired or not yet valid.
- A missing or unreadable manifest also means keeping the last good certificate.
- An entry removed from a valid manifest means HomePort stops using that certificate.

## Permissions (Suite condition 2)

- The keys are readable by HomePort's uid (1654) only, and written by the agent.
- If a shared group is ever needed, it is a dedicated group with only Rigging's agent and HomePort in it, never a general
  group: any container in that group could read every private key.
- Folders are `0750` or tighter, keys `0640` or tighter (`0600` when no group is used).

## Keys never leave the folder (Suite condition 5)

HomePort doesn't copy keys into `/config`, its backups, exports or logs. The mount sits outside `/config`, because
`/config/certs` is part of HomePort's backups. Rigging doesn't include keys in its own backups, audit log, plans or
logs either; its records hold only names, dates and fingerprints.

## Alerts

Rigging sends expiry alerts (Settings > Expiring, and the Logbook once C6 events exist). HomePort warns only when it
can't use a certificate it was given. HomePort's Certificates page shows whether the folder is mounted and readable.

## Adding the mount (Suite condition 6)

Rigging adds the read-only mount to HomePort as one click, "Hand certificates to HomePort", shown as a plan the admin
approves, like Rig. On a host where HomePort runs from its own Compose folder (Josh's NAS: `/volume1/docker/homeport`,
updated with `docker compose` and `HOMEPORT_TAG` in a root-only `.env`), the step must:

- edit that same Compose file, so the next HomePort update keeps the mount (one source of truth);
- keep whichever `HOMEPORT_TAG` is set when the step runs, never one captured when the plan was made;
- back up the Compose file and `.env` first, and never show or log what's in `.env`;
- finish by itself on the agent: recreating HomePort cuts off the admin's page, since Rigging is reached through the
  gate. The agent waits for HomePort to be healthy and puts the old Compose file back if it isn't;
- reuse Redeploy's writable-layer guard.

Unrig of this step refuses, or warns clearly, while HomePort is serving HTTPS from the folder.

Until that step is designed and built, Rigging shows the exact Compose line to add and then checks that the folder is
mounted and readable.

## Open before building

- Josh approves this design.
- How the mount step edits a Compose file it doesn't own, under Rigging's narrow-operation rules: its own design.
- HTTP-01 per app through the gate: its own design.
