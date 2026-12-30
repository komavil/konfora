# SPDX-License-Identifier: AGPL-3.0-or-later
"""Appliance immuable konfora : ce qui lui est propre. Le moteur root (configuration signée, premier démarrage, socket de la page
« Système immuable », mises en service, console) est commun : ksocle.appliance, jamais recopié ici.

Un seul port public, 443 (interface et API) ; aucune action ni commande de console propre. La clé maîtresse du coffre
(identifiants des équipements audités) est créée par le service dans son dossier de données (secrets/, 0600) et suit la
sauvegarde .kbak."""
from ksocle.appliance import Travail, declarer

declarer(
    nom='konfora', uid=973, depot='komavil/konfora',
    travaux={'correction': Travail('correction en cours sur un équipement', 'correction in progress on a device', 3600),
             'audit': Travail('audit en cours', 'audit in progress', 2 * 3600),
             'sauvegarde': Travail('sauvegarde en cours', 'backup in progress', 6 * 3600)})
