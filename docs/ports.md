# konfora — Ports et flux réseau

konfora lit la configuration des équipements par leur API (HTTPS, certificat approuvé) ou par SSH (clé d'hôte approuvée), ou reçoit le fichier d'un script de collecte envoyé par le navigateur. Aucun agent. Appliance : 443 seulement ; conteneur : HTTP sur 8080 derrière un reverse proxy TLS.

### Appliance immuable (.ova ou .iso)

VM sur VMware, Proxmox, Hyper-V, XCP-ng ou KVM, ou serveur physique : interface en HTTPS sur 443, connexions sortantes vers les équipements audités et les services.

![Appliance immuable (.ova ou .iso)](images/ports-appliance-fr.svg)

### Conteneur Docker derrière un reverse proxy TLS

Interface par le proxy (SSO possible) ; mêmes connexions sortantes que l'appliance.

![Conteneur Docker derrière un reverse proxy TLS](images/ports-conteneur-fr.svg)

_TCP ━━ · UDP ╍╍ · Autre (série, Bluetooth, local…) ┈┈ — la flèche part de qui ouvre la connexion ; pastille en tirets : optionnel._

## Flux

| Source → Destination | Port | Protocole |
|---|---|---|
| Poste de l'administrateur → konfora _(optionnel)_ — appliance : accès système, fermé d'usine, ouvert pour une durée | 22 | TCP |
| Navigateur → konfora — interface et API en HTTPS, envoi des fichiers de collecte | 443 | TCP |
| Reverse proxy (conteneur) → Conteneur konfora — conteneur : interface et API en HTTP | 8103 → 8080 | TCP |
| konfora → vCenter, ESXi, BMC, XCP-ng _(optionnel)_ — API vSphere, Redfish (iDRAC, iLO, XCC), XenAPI | 443 | TCP |
| konfora → Proxmox VE _(optionnel)_ — API Proxmox VE (jeton) | 8006 | TCP |
| konfora → Linux, KVM, switchs _(optionnel)_ — SSH en lecture seule, clé d'hôte approuvée | 22 | TCP |
| konfora → Serveur SMTP _(optionnel)_ — alertes par e-mail | 587 / 465 / 25 | TCP |
| Navigateur → Fournisseur OIDC _(optionnel)_ | 443 | TCP |
| konfora → Fournisseur OIDC _(optionnel)_ | 443 | TCP |
| konfora → Contrôleurs AD _(optionnel)_ — connexion par l'AD : LDAPS, ou LDAP + StartTLS | 636 / 389 | TCP |
| konfora → NAS / serveur de sauvegarde _(optionnel)_ — sauvegarde de l'application vers un partage SMB 2/3 | 445 | TCP |
| konfora → NAS / serveur de sauvegarde _(optionnel)_ — sauvegarde vers un export NFS v3 | 111 / 2049 + mountd | TCP |
| konfora → NAS / serveur de sauvegarde _(optionnel)_ — sauvegarde vers un serveur SFTP (clé d'hôte épinglée) | 22 | TCP |
| konfora → github.com / api.github.com _(optionnel)_ — mises à jour (images signées de l'appliance) | 443 | TCP |
| konfora → security-tracker.debian.org, api.osv.dev _(optionnel)_ — suivi des vulnérabilités | 443 | TCP |
| konfora → Serveurs NTP _(optionnel)_ — appliance | 123 | UDP |
| konfora → Serveurs DNS — résolution des noms des équipements | 53 | UDP |
| konfora → Serveur syslog _(optionnel)_ — renvoi des journaux (option) | 514 | UDP |

**À savoir**

- Aucun agent sur les équipements : konfora se connecte à eux, avec un compte en lecture seule de préférence. Les serveurs Windows / Hyper-V et les switchs sans accès réseau sont audités par fichier : le script de collecte ou l'export de configuration est envoyé depuis le navigateur sur 443, konfora n'ouvre aucune connexion vers eux.
- Une écriture vers un équipement n'a lieu que pour appliquer une correction validée par un administrateur (même port que la lecture).
- Appliance immuable : seul 443/TCP est ouvert (ping et réponse DHCP en plus) ; aucun port 80, SSH fermé d'usine (accès système). Le service écoute sur 8443, joignable seulement au travers de la redirection du pare-feu.

_Logos : Simple Icons (CC0). Les noms et logos cités sont des marques de leurs propriétaires respectifs, utilisés pour désigner les produits._

_Généré par tools/docs/schema-ports.py à partir de tools/docs/ports_data.py._
