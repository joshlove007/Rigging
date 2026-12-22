<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/branding/rigging-logo-dark.svg">
    <img src="docs/branding/rigging-logo-light.svg" alt="Rigging" width="360">
  </picture>
</p>

# Rigging

**Wiring for your own cloud.** Rigging connects the apps you already run to the rest of your setup: a DNS name, a
certificate, a reverse-proxy route, a sign-in rule, a single sign-on client, a portal tab, a health check and a
backup policy. One plan, approved by a person, and every step can be undone.

Rigging doesn't run your apps and isn't a container manager. Keep using the tool you like for that (Arcane, Komodo,
Portainer, the docker CLI). Rigging owns the wiring around your containers, not the runtime under them.

> **Status: early design.** There's nothing to install yet. The design proposal is in [docs/design.md](docs/design.md)
> once it's merged; the first milestone is read-only discovery ("what's running, and what is it wired to?").

## Part of a suite, useful alone

| Part | What it does |
| --- | --- |
| [HomePort](https://github.com/joshlove007/HomePort) | The portal: launcher, tabs, search, notifications and the built-in gate |
| [SHIP](https://github.com/joshlove007/SHIP) | Identity: accounts, two-factor, Active Directory self-service, and an OIDC provider |
| **Rigging** | The wiring: DNS, certificates, routes, gate rules, sign-in clients, tabs, health and backups |

Each one stands alone, and every integration between them is optional. Bring your own containers, proxy, DNS and
sign-in.

## Principles

- **Ease above all.** Wiring an app should take minutes and no hand-edited files.
- **Bring your own.** Works with the runtimes, proxies, DNS hosts and identity providers you already have.
- **Secure by design.** A small agent on each host holds the power and acts only on plans a person approved. The web
  UI can propose, never apply.
- **Open source.** Apache-2.0, with published contracts for adapters and recipes.

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE) and [CONTRIBUTING.md](CONTRIBUTING.md) for the clean-room rules.
