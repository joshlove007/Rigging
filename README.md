<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/branding/rigging-logo-dark.svg">
    <img src="docs/branding/rigging-logo-light.svg" alt="Rigging" width="360">
  </picture>
</p>

# Rigging

**The backend of your own cloud.** SHIP manages your users, HomePort is your portal, and Rigging manages what's behind
them: containers, hosts, DNS and routing. It connects the apps you already run to the rest of your setup, with a DNS
name, a gate route and a portal tab in one step, and every step can be undone.

Rigging works through the tools you already use (Arcane for containers, Azure DNS, HomePort's gate), and everything it
changes is audited.

> **Status: v0.** Rigging finds the apps on your hosts and shows how each one is reached and what needs attention. An
> admin can start, stop, restart and redeploy apps [through Arcane](docs/configuration.md#arcane), install Uptime Kuma or
> whoami, manage Rigging's own [Azure DNS records](docs/configuration.md#dns-records-azure-dns), manage
> [UniFi port forwards](docs/configuration.md#router-unifi) and
> [publish an app](docs/configuration.md#rigging-an-app) in one step. The design is in [docs/design.md](docs/design.md).

## Quick start

1. Start the control plane with [deploy/compose.yaml](deploy/compose.yaml) (`docker compose up -d`) and create an
   admin with `docker exec -it rigging dotnet Rigging.Web.dll admin create <name>`. It prints a one-time enrollment code.
2. Sign in from your local network, enter the enrollment code, set up two-factor sign-in, and go to **Hosts > Add host**.
3. Run the pair command on the host, check the 6 words match, and start the agent with
   [deploy/agent.compose.yaml](deploy/agent.compose.yaml).

The full steps, including Docker Desktop, are in [deploy/README.md](deploy/README.md). Every setting is in
[docs/configuration.md](docs/configuration.md), and what each part can and can't do is in
[docs/security-model.md](docs/security-model.md).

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
- **Secure by design.** A small agent on each host holds the power and only runs named, audited operations. It never
  overwrites what Rigging didn't create.
- **Open source.** Apache-2.0, with published contracts for adapters and recipes.

## License

[Apache-2.0](LICENSE). See [NOTICE](NOTICE) and [CONTRIBUTING.md](CONTRIBUTING.md) for the clean-room rules.
