# Conformité des licences OSS — FIRMSTRIKE

> **Règle d'or** : GPL/AGPL/LGPL (et copyleft de manière générale) ne sont
> **jamais liés** (linkage/import) à la distribution Python FIRMSTRIKE.
> Ils ne peuvent exister qu'en **`mode: sub`** : binaires externes appelés en
> subprocess via `core.tools.ToolsWrapper`. Apache/MIT/BSD (et faibles
> copyleft après revue) peuvent être liés (`mode: lib`).

Ce document fait foi ; `scripts/audit_licenses.py` l'applique automatiquement
en CI et bloque tout commit en violation.

## Comment l'audit fonctionne

```bash
python scripts/audit_licenses.py           # rapport humain, exit 0/1/2
python scripts/audit_licenses.py --json    # rapport machine
```

Trois contrôles :

| # | Contrôle | Source | Violation si… |
|---|---|---|---|
| 1 | Dépendances déclarées | `pyproject.toml` | SPDX inconnu dans `KNOWN_LICENSES`, ou copyleft dur (GPL/AGPL/LGPL/SSPL) sans waiver |
| 2 | Imports Python | `src/firmstrike/**.py` | import d'un package copyleft dur (même non déclaré) |
| 3 | Outils externes | `firmstrike.tools.yaml` | `license` ou `mode` manquant, `mode` invalide, ou copyleft dur avec `mode != sub` |

- **Copyleft dur** (`gpl`, `agpl`, `lgpl`, `sspl`, `cecill`) → **violation**.
- **Copyleft faible** (`mpl-`, `epl-`, `cddl`, `osl-`) → **avertissement**
  (revue juridique recommandée, ex. `paho-mqtt` EPL-2.0).
- **`license: UNKNOWN`** (outil à vérifier : FirmLens, EMBA, Ablation,
  dellpwn, iotbreach, EXPLIoT…) → **avertissement** ; l'intégration est
  interdite tant que le SPDX n'est pas confirmé.

## Dépendances Python déclarées (SPDX)

| Package | SPDX | Mode |
|---|---|---|
| typer | MIT | lib |
| sqlalchemy | MIT | lib |
| alembic | MIT | lib |
| pydantic | MIT | lib |
| pyyaml | MIT | lib |
| cryptography | Apache-2.0 | lib |
| httpx | BSD-3-Clause | lib |
| rich | MIT | lib |
| pyvisa / pyvisa-py (extra `m1`) | MIT | lib |
| pyserial (extra `m1`) | BSD-3-Clause | lib |
| lief (extra `m3`) | Apache-2.0 | lib |
| pwntools (extra `m8`) | BSD-3-Clause | lib |
| pytest | MIT | dev |
| pytest-asyncio | Apache-2.0 | dev |
| pytest-cov / coverage | MIT / Apache-2.0 | dev |
| ruff | MIT | dev |
| mypy | MIT | dev |
| types-PyYAML | Apache-2.0 | dev |

### Écarts documentés (deviations)

1. **`python-gnupg` (GPL-3.0-or-later) n'est PAS une dépendance**, alors
   qu'il apparaissait dans la liste initiale de la Phase 0. Motif : la règle
   d'or interdit tout lien avec du code copyleft dans un cœur Apache-2.0
   commercial. **Phase 1** exécute `gpg` en subprocess (`mode: sub`) via
   `core.tools`, exactement comme `flashrom` ou `nmap`.
   L'audit bloquerait d'ailleurs `import gnupg` (testé dans
   `tests/test_audit_licenses.py`).

## Outils externes

La liste complète (M1–M9, licence + mode + arguments) est dans
[`firmstrike.tools.yaml`](../firmstrike.tools.yaml). Installation/détection :
`bash scripts/install_tools.sh --check`.

Récapitulatif des intégrations copyleft (toutes `mode: sub`) :
flashrom, picocom, ubireader, unsquashfs, **trufflehog (AGPL)**, cve-bin-tool,
radare2, rizin, cwe_checker, QEMU, Firmadyne/FAT/FirmAE, gdb/gdbserver,
Frida (LGPL), boofuzz, nmap, **masscan (AGPL)**, killerbee, zigpy, pandoc…

## Waivers

`WAIVERS` dans `scripts/audit_licenses.py` : **vide**. Toute future dérogation
doit y être ajoutée avec sa justification et être approuvée en revue.

## Ajouter un nouvel outil — checklist

1. Vérifier le SPDX (upstream `LICENSE`).
2. Copyleft dur → `firmstrike.tools.yaml` avec `mode: sub`, jamais d'import.
3. Permissif → `mode: lib` possible ; ajouter le package à `KNOWN_LICENSES`
   s'il devient une dépendance Python.
4. Mettre à jour ce document.
5. `python scripts/audit_licenses.py` doit passer avant le commit.
