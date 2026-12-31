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
      "fingerprint": "<64 lowercase hex digits: SHA-256 of the leaf's DER>",
      "updatedAt": "2027-01-01T03:00:05Z",
      "previous": {
        "certificate": "josh-nas-wildcard/20261002T030000Z/fullchain.pem",
        "key": "josh-nas-wildcard/20261002T030000Z/privkey.pem",
        "fingerprint": "<64 lowercase hex digits>",
        "notAfter": "2026-12-31T03:00:00Z"
      }
    }
  ]
}
```

- `previous` is optional. It names the generation that was live before this one, so HomePort has something to fall back
  on after a restart. HomePort keeps no copy of keys, so its in-memory "last good" certificate is lost when it restarts.
- `fingerprint` is the SHA-256 of the leaf certificate's DER bytes, written as 64 lowercase hex digits with no prefix
  or separators. Readers compare it ignoring case.
- `notAfter` must equal the leaf certificate's own not-after time (UTC, to the second).
- `names` is compared with the certificate's DNS names as a set, ignoring order and case.
- Within version 1, unknown fields are ignored. A change that readers must understand gets a new `version`.
- Size limits: 64 KiB for the manifest and for each PEM file. Anything bigger is refused.

## Writing (Rigging)

1. Write the new generation's files into a new `<id>/<generation>/` folder, then flush the files and their folders to
   disk, so a power cut can't leave the manifest pointing at empty files.
2. **Check before publishing:** run the same checks the reader runs (see "Checks before use" below) on the new
   generation. If any check fails, don't publish: keep the current manifest, show the failure in Settings > Expiring,
   and remove the bad generation.
3. Write the new manifest to a temp file **in the same directory** as `manifest.json` (named
   `.manifest.json.tmp-<random>`), flush it, then rename it over `manifest.json`, and flush the directory. Rename is
   only atomic on one filesystem, so the temp file never lives elsewhere. The new entry's `previous` names the
   generation that was live until now.
4. Only then remove generations that the new manifest no longer names, as `certificate` or as `previous`. Rigging never
   deletes a generation the live manifest still names.

HomePort ignores any file whose name starts with `.`, so temp files are never read.

To retire a compromised key, Rigging publishes a replacement certificate. It doesn't empty the list. The replacement
entry has no `previous`, and Rigging deletes the compromised generation right after the switch, so HomePort can never
fall back to it.

## Reading (HomePort)

- HomePort checks the manifest about once a minute. It needs no reload signal, since file watching isn't reliable on
  every Docker mount.
- It loads only what a valid manifest names.
- **Path safety (Suite condition 1):** `certificate` and `key` must be relative paths inside the folder: no `..`,
  nothing absolute. HomePort refuses symlinks entirely, anywhere on the path, so nothing can point outside the folder.
  Rigging never writes symlinks there.
- **Checks before use (Suite condition 4):** HomePort refuses a certificate, and warns in its UI, when:
  - the manifest `version` is unknown;
  - the key doesn't match the certificate;
  - `fingerprint` or `notAfter` doesn't match the leaf it loaded;
  - `names` don't match the certificate's names;
  - the certificate is expired or not yet valid;
  - a file is over the size limit.
- **When a check fails**, HomePort uses, in this order: the certificate it already has in memory, then the entry's
  `previous` (after the same checks, with a warning). After a restart, if a certificate's only problem is that it has
  expired and nothing better passes, HomePort serves it with a warning. Only when none of these is usable does it
  serve no certificate for those names.
- A missing or unreadable manifest also means keeping the certificate it already has.
- **Removing entries:** an entry removed from a valid manifest means HomePort stops using that certificate, except when
  it is the last one. In that case HomePort keeps using it and warns until an admin turns HTTPS off in HomePort.
- **Expiry while in use:** if the certificate in use expires and nothing newer passes the checks, HomePort keeps serving
  it and warns. A browser warning is easier to recover from than no HTTPS. Rigging's expiry alerts should make this
  rare.

## Permissions (Suite condition 2)

- **Only Rigging's agent and HomePort ever mount the folder** (read-only for HomePort), or any folder above it. This is
  the real protection: uid 1654 is the default app user in Microsoft's .NET images, so other .NET containers, including
  Rigging's own, can share it. Rigging's exposure audit will flag any other container that mounts the folder or a
  parent of it (a new check, built with this contract).
- The keys are readable by HomePort's uid (1654) only, and written by the agent.
- If a shared group is ever needed, it is a dedicated group with only Rigging's agent and HomePort in it, never a general
  group: any container in that group could read every private key.
- Folders are `0750` or tighter, keys `0640` or tighter (`0600` when no group is used).

## Keys never leave the folder (Suite condition 5)

HomePort doesn't copy keys into `/config`, its backups, exports or logs. The mount sits outside `/config`, because
`/config/certs` is part of HomePort's backups. Rigging doesn't include keys in its own backups, audit log, plans or
logs either; its records hold only names, dates and fingerprints.

The folder never sits inside the agent's `/state`, because the docs tell people to back that folder up. Rigging refuses
a certificate folder path inside `/state` or inside any other folder it backs up.

## Alerts

Rigging sends expiry alerts (Settings > Expiring, and the Logbook once C6 events exist). HomePort warns only when it
can't use a certificate it was given, and keeps its own expiry warning for certificates Rigging doesn't supply. HomePort's Certificates page shows whether the folder is mounted and readable.

## Adding the mount (Suite condition 6)

Rigging adds the read-only mount to HomePort as one click, "Hand certificates to HomePort", shown as a plan the admin
approves, like Rig. On a host where HomePort runs from its own Compose folder (Josh's NAS: `/volume1/docker/homeport`,
updated with `docker compose` and `HOMEPORT_TAG` in a root-only `.env`), the step must:

- edit that same Compose file, so the next HomePort update keeps the mount (one source of truth);
- keep whichever `HOMEPORT_TAG` is set when the step runs, never one captured when the plan was made;
- back up the Compose file and `.env` first, and never show or log what's in `.env`;
- not race a HomePort update: stop before starting if HomePort isn't healthy, and stop before writing if the Compose
  file or `.env` changed after the backup;
- finish by itself on the agent: recreating HomePort cuts off the admin's page, since Rigging is reached through the
  gate. The agent waits for HomePort to be healthy. If it isn't, the agent puts the old Compose file back, recreates
  the container again and waits for it to be healthy, then reports the result;
- reuse Redeploy's writable-layer guard.

Unrig of this step refuses, or warns clearly, while HomePort is serving HTTPS from the folder.

Until that step is designed and built, Rigging shows the exact Compose line to add and then checks that the folder is
mounted and readable.

## Open before building

- Josh approves this design.
- How the mount step edits a Compose file it doesn't own, under Rigging's narrow-operation rules: its own design.
- HTTP-01 per app through the gate: its own design.
