# SPDX-License-Identifier: AGPL-3.0-or-later
"""konfora-ctl (installé dans l'image : /usr/local/bin/konfora-ctl) : secours du compte administrateur.

    docker exec konfora konfora-ctl enroll-code [--new]
    docker exec konfora konfora-ctl reset-admin
    docker exec konfora konfora-ctl version
"""
import sys
from pathlib import Path

from ksocle.admin.ctl import secours

# app.main n'est jamais importé ici : il ouvrirait et migrerait les bases, dans une commande au délai court
if __name__ == "__main__":
    sys.exit(secours("konfora", str(Path(__file__).with_name("main.py"))))
