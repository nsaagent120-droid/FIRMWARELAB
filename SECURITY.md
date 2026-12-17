# Sécurité — FIRMSTRIKE

## Signaler une vulnérabilité

Utilisez les **GitHub Security Advisories** privés du dépôt
(`nsaagent120-droid/FIRMWARELAB`) ou contactez l'équipe de maintien de façon
privée. **Pas de divulgation publique avant un correctif.**

Délai de réponse cible : 5 jours ouvrés.

## Périmètre

- Le cœur FIRMSTRIKE (CLI, core, aial, modules) est un outil **défensif**.
- Les failles concernent : contournement du PolicyEngine, falsification de
  l'audit log, fuite de secrets vers un provider IA cloud, exécution hors
  scope signé, exfiltration de données d'analyse.
- Les vulnérabilités des **firmwares analysés** et des **outils externes
  tiers** relèvent de leurs projets respectifs.

## Versions supportées

| Version | Support |
|---|---|
| `main` (dev) | ✅ |
| `v0.x` | ✅ (correctifs critiques) |
| `< v0.1.0` | ❌ |

## Garde-fous attendus (invariants de conception)

1. Toute action réseau/matériel passe par `PolicyEngine.check()`.
2. `authorized.yaml` doit être signé GPG et non expiré.
3. L'audit log est chaîné (SHA-256) et signé ; toute altération est détectée.
4. Aucun secret n'est stocké en clair ni envoyé à un provider cloud sans
   opt-in explicite (`ai_secret_upload: false` par défaut).
5. Les outils GPL/AGPL/LGPL ne sont jamais liés (voir `docs/licenses.md`).

## Revue de sécurité (Phase 14 — audit)

Méthodologie : SAST **bandit** (`bandit -r src/firmstrike -c bandit.toml`),
audit de dépendances **pip-audit**, + revue manuelle ciblée (injection de
commandes, SQL, traversal de chemins, crypto, secrets, isolation).

### Findings corrigés

| ID | Sévérité | Finding | Correctif |
|---|---|---|---|
| F-01 | **HIGH** | zip-slip dans `_extract_cpio` : nom de membre issu du firmware non validé (`out_dir / name`) — un firmware malveillant pouvait écrire hors du répertoire d'extraction | `_safe_member_path()` : rejette absolu/`..`/drive-letter + vérification `resolve().relative_to(root)` ; entries rejetées avec warning (`zip-slip guard`) |
| F-02 | MEDIUM | sha1/md5 dans `intake` sans `usedforsecurity=False` (B324) | `usedforsecurity=False` + justification inline (cross-check d'intégrité de dumps, jamais une décision de sécurité) |
| F-03 | MEDIUM | mode ECB dans `m6_crypto/decrypt` (B305) | `# nosec` justifié : ECB est la *cible* d'analyse des firmware legacy, jamais un défaut |
| F-04 | MEDIUM | sous-processus de plugins copyleft héritaient de tout l'environnement (clés API, `FIRMSTRIKE_CONFIRM_KEY`) | env **allow-listé** pour `plugin_host` (PATH/HOME/LANG/PYTHON*/FIRMSTRIKE_HOME uniquement) ; prouvé par test `env_probe` |
| F-05 | LOW | vulnérabilités pip/setuptools dans l'environnement de dev | `pip install -U pip setuptools` (dev only — rien dans le wheel) |
| F-06 | LOW | bruit bandit (Fps connus) | `bandit.toml` documenté : skips explicites + exclusions tests ; la liste est revue à chaque passe |

### Zones vérifiées propres

- **Commandes** : aucun `shell=True` / `os.system` / `eval` / `exec` /
  `pickle` / `yaml.load` non sûr en production ; tous les `subprocess` en
  liste d'arguments (`shell=False`).
- **SQL** : uniquement SQLAlchemy ORM + une requête `text()` statique
  (version alembic) — aucun string-formatting SQL.
- **Timing** : comparisons de tokens/signatures via
  `hmac.compare_digest` / `secrets.compare_digest`.
- **Dépendances runtime** : **0 vulnérabilité** connue (pip-audit) —
  seuls pip/setuptools (dev) étaient concernés (F-05).
- **Rapports HTML** : `html.escape(..., quote=True)` systématique (pas de XSS
  stocké dans les rapports locaux).
- **Extraction** : pas de `ZipFile` en production ; gzip/raw/manuel
  utilisent des noms générés ; le volume écrit est borné par la taille
  de l'entrée (pas d'amplification zip-bomb).
- **Redaction AIAL** + **audit log chaîné** (Phases 4/1) inchangés.

### Revue de sécurité

Pour signaler une vulnérabilité : voir l'onglet *Security* du dépôt
(dépôt privé, contact mainteneur). Les vulnérabilités des firmwares
analysés restent de la responsabilité de leurs éditeurs.

### Rejouer l'audit

```bash
.venv/bin/bandit -r src/firmstrike -c bandit.toml   # SAST → 0 finding
.venv/bin/pip-audit                                  # dépendances → 0 runtime
.venv/bin/pytest -q                                  # 388+ tests
```
