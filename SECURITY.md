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
