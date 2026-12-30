# SPDX-License-Identifier: AGPL-3.0-or-later
"""konfora : audit de conformité et de durcissement d'une infrastructure (hyperviseurs, systèmes, BMC, switchs),
score, écarts, correction proposée avec aperçu, appliquée seulement après validation d'un administrateur."""
import os as _os
import sys as _sys

_VENDOR = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), '_vendor')
if _VENDOR not in _sys.path:
    _sys.path.insert(0, _VENDOR)       # ksocle figé (docs/ksocle.md) : prioritaire sur toute copie installée
