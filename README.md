<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/konfora-logo-sombre.svg">
    <img alt="konfora" src="docs/logo/konfora-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Checks that your infrastructure is secure**: score, findings and proposed fixes.
Version 0.0.1-alpha. *[Français](README.fr.md)*

| Dashboard | Fix preview |
|---|---|
| ![Dashboard](docs/images/dashboard-en-dark.png) | ![Fix preview](docs/images/fix-en-dark.png) |

## Install

[Latest release](https://github.com/komavil/konfora/releases)

| System | File |
|---|---|
| VMware | `konfora-<version>.ova` |
| Proxmox VE, Hyper-V, XCP-ng, KVM, server | `konfora-<version>-amd64.iso` |
| USB drive, no installation | `konfora-<version>-usb-amd64.img.xz` |
| Docker | `ghcr.io/komavil/konfora` |

```sh
git clone https://github.com/komavil/konfora && cd konfora/deploiement && cp .env.exemple .env && docker compose up -d
```

## Features

- **240 rules**, with their sources
- **Score** per device and for the whole estate
- **Findings** explained, dated exceptions
- **Fixes**, applied only after approval
- **Alerts** by e-mail
- **Reports** in CSV and JSON
- **Sign-in**: local accounts, two-factor codes, Active Directory, Keycloak
- **Backup**, encrypted, by hand or scheduled
- **Updates** from the interface
- **Theme**: light or dark
- **Languages**: English, French

## Works with

VMware vSphere, Proxmox VE, Hyper-V, XCP-ng, KVM, Linux, iDRAC, iLO, XCC, Cisco and Dell OS10 switches, Windows Server.

Tried in simulation only, not yet on real equipment.

## Documentation

[Network ports](docs/ports.en.md) · [Build](docs/building.md) · [Changelog](CHANGELOG.md)

## License

[AGPL-3.0-or-later](LICENSE) — Gregory Roche and Claude Code.

> **Artificial intelligence is amazing — don't trust it.** Written with the help of an AI: check your backups 😊
