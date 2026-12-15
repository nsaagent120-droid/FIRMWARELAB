# Contribuer à FIRMSTRIKE

## Développement

```bash
pip install -e ".[dev,all]"
ruff check --fix . && ruff format .
mypy src
pytest
python scripts/audit_licenses.py
```

Ces quatre contrôles tournent en CI ; un PR ne peut être merge vert sinon.

## Règles non négociables

1. **Licences** : aucun nouveau package sans SPDX dans `KNOWN_LICENSES`
   (`scripts/audit_licenses.py`) ni entrée dans `firmstrike.tools.yaml`.
   Copyleft dur → **jamais importé**, uniquement `mode: sub`.
   `docs/licenses.md` mis à jour dans le même commit.
2. **Éthique** : aucune action réseau/matériel sans `PolicyEngine.check()`
   + entrée `audit_log`. Pas de scan Internet-wide, d'énumération de masse
   hors scope signé, de malware ou de persistence.
3. **Typage** : `mypy --strict` exigé sur `core/` et `aial/` (tout `src/`
   passe strict aujourd'hui).
4. **Erreurs** : exceptions typées dans `core/errors.py`, jamais de
   `except: pass`.
5. **Secrets** : jamais en clair dans logs/DB/fichiers — format
   `<REDACTED:SECRET_ID>`.
6. **Honnêteté** : une fonctionnalité non vérifiable est marquée
   `verified=false` et documentée ; pas de faux positif.

## Commits

Conventionnels : `feat:`, `fix:`, `test:`, `docs:`, `chore:` (en anglais ou
français, choix cohérent dans le dépôt). Une phase validée = un commit +
un tag de phase.

## Points de contrôle humains

Le plan de phases comporte des checkpoints obligatoires (démos) : aucune
phase suivante ne démarre sans validation du fondateur. Chaque checkpoint
produit un `DEMO.md` (fait / reproduction / attendu / limites).

## Structure

```text
src/firmstrike/{cli,core,modules,aial,tests}
scripts/{audit_licenses.py,install_tools.sh}
docs/
```

Les placeholders de commandes non encore implémentées sortent en **exit 1**
avec la phase cible : ne jamais simuler un succès.
