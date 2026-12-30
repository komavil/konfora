# SPDX-License-Identifier: AGPL-3.0-or-later
"""Outils communs aux analyseurs de configuration de switch (texte de « show running-config »).

Découpage : lignes de premier niveau et leurs sous-lignes indentées (blocs `interface …`, `line vty …`) ; le contenu
des bannières (`banner login ^C … ^C`) est sauté (il peut contenir n'importe quel texte) ; les commentaires `!` sont
ignorés, sauf la ligne « ! Version … » d'OS10 lue par l'analyseur concerné.

Règle de sûreté : un analyseur ne renvoie que des faits sans secret (booléens, nombres, noms d'algorithme, nom
d'hôte) ; la configuration brute n'est jamais gardée ni renvoyée. `algorithme_cisco` traduit un type de mot de
passe Cisco en nom d'algorithme sans lire la valeur qui suit."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

LIMITE_LIGNES = 200_000

# types de mot de passe Cisco (Cisco Guide to Harden Cisco IOS Devices, « Enhanced Password Security » et
# « Use of Type 7 Passwords ») : 0 = en clair, 5 = MD5, 7 = réversible (Vigenère), 8 = PBKDF2-SHA-256, 9 = scrypt
TYPES_CISCO = {"0": "clair", "5": "md5", "7": "type7", "8": "pbkdf2", "9": "scrypt", "4": "sha256-faible"}
# préfixes crypt(3) (OS10, EOS) : $1$ MD5, $5$ SHA-256, $6$ SHA-512
CRYPT = {"$1$": "md5", "$5$": "sha256", "$6$": "sha512", "$y$": "yescrypt"}
FORTS = ("scrypt", "pbkdf2", "sha512", "sha256", "yescrypt")


@dataclass
class Bloc:
    tete: str
    lignes: list[str] = field(default_factory=list)


def texte(contenu: bytes) -> str:
    t = contenu.decode("utf-8", "replace")
    return t.replace("\r\n", "\n").replace("\r", "\n")


def blocs(t: str) -> list[Bloc]:
    """Blocs de premier niveau ; sous-lignes (indentées) rattachées au dernier bloc, bannières sautées."""
    sortie: list[Bloc] = []
    lignes = t.split("\n")[:LIMITE_LIGNES]
    i = 0
    while i < len(lignes):
        brut = lignes[i].rstrip()
        i += 1
        if not brut.strip():
            continue
        s = brut.strip()
        if s.startswith("!") or s == "exit" or s == "end":
            continue
        m = re.match(r"^banner\s+(\S+)(?:\s+(.*))?$", s)
        if not brut[:1].isspace() and m and m.group(1) not in ("disable",):
            reste = (m.group(2) or "").strip()
            sortie.append(Bloc(f"banner {m.group(1)}" + (" disable" if reste == "disable" else "")))
            if reste and reste != "disable":
                delim = "^C" if reste.startswith("^C") else reste[0]
                apres = reste[len(delim):]
                if delim not in apres:                # bannière sur plusieurs lignes : sauter jusqu'au délimiteur
                    while i < len(lignes) and delim not in lignes[i]:
                        i += 1
                    i += 1
            continue
        if brut[:1].isspace() and sortie:
            sortie[-1].lignes.append(s)
        else:
            sortie.append(Bloc(s))
    return sortie


def entete(bs: list[Bloc], motif: str) -> list[Bloc]:
    r = re.compile(motif)
    return [b for b in bs if r.match(b.tete)]


def a(bs: list[Bloc], motif: str) -> bool:
    return bool(entete(bs, motif))


def premier(bs: list[Bloc], motif: str):
    r = re.compile(motif)
    for b in bs:
        m = r.match(b.tete)
        if m:
            return m
    return None


def algorithme_cisco(type_: str | None) -> str:
    return TYPES_CISCO.get(type_ or "0", "inconnu")


def algorithme_crypt(valeur: str) -> str:
    for p, nom in CRYPT.items():
        if valeur.startswith(p):
            return nom
    return "inconnu"


def nom_sur(v: str | None, maxi: int = 80) -> str | None:
    """Nom d'hôte / version : caractères imprimables simples, borné."""
    if not v:
        return None
    s = re.sub(r"[^A-Za-z0-9._:()+-]", "", v)[:maxi]
    return s or None
