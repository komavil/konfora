<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/konfora-logo-sombre.svg">
    <img alt="konfora" src="docs/logo/konfora-logo-clair.svg" height="64">
  </picture>
</h1>

**by [Komavil](https://komavil.eu)** · [GitHub](https://github.com/komavil) · [YouTube](https://www.youtube.com/@komavil)

**Vérifie que l'infrastructure est bien sécurisée** : score, écarts et corrections proposées.
Version 0.0.1-alpha. *[English](README.md)*

| Tableau de bord | Aperçu d'une correction |
|---|---|
| ![Tableau de bord](docs/images/dashboard-fr-dark.png) | ![Aperçu d'une correction](docs/images/fix-fr-dark.png) |

## Installation

[Dernière version](https://github.com/komavil/konfora/releases)

| Système | Fichier |
|---|---|
| VMware | `konfora-<version>.ova` |
| Proxmox VE, Hyper-V, XCP-ng, KVM, serveur | `konfora-<version>-amd64.iso` |
| Clé USB, sans installation | `konfora-<version>-usb-amd64.img.xz` |
| Docker | `ghcr.io/komavil/konfora` |

```sh
git clone https://github.com/komavil/konfora && cd konfora/deploiement && cp .env.exemple .env && docker compose up -d
```

## Fonctions

- **240 règles**, avec leurs sources
- **Score** par équipement et pour tout le parc
- **Écarts** expliqués, exceptions datées
- **Corrections**, appliquées seulement après validation
- **Alertes** par e-mail
- **Rapports** CSV et JSON
- **Connexion** : comptes locaux, double authentification, Active Directory, Keycloak
- **Sauvegarde** chiffrée, à la main ou planifiée
- **Mises à jour** depuis l'interface
- **Thème** : clair ou sombre
- **Langues** : français, anglais

## Compatible avec

VMware vSphere, Proxmox VE, Hyper-V, XCP-ng, KVM, Linux, iDRAC, iLO, XCC, switchs Cisco et Dell OS10, Windows Server.

Essayé en simulation seulement, pas encore sur de vrais équipements.

## Documentation

[Ports réseau](docs/ports.md) · [Construction](docs/building.md) · [Versions](CHANGELOG.md)

## Licence

[AGPL-3.0-or-later](LICENSE) — Gregory Roche et Claude Code.

> **L'intelligence artificielle est formidable, ne lui faites pas confiance.** Écrit avec l'aide d'une IA : vérifiez vos sauvegardes 😊
