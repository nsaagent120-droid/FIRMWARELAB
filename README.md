<p align="center">
  <img src="assets/logo.svg" alt="FIRMSTRIKE — firmware audit, white-hat" width="420">
</p>

# FIRMSTRIKE

> **Outil white-hat d'analyse offensive, de validation d'exploit et de
> remédiation automatique pour firmware et systèmes embarqués**
> (IoT, OT, mobile, radio, crypto embarquée).

FIRMSTRIKE n'a pas pour vocation de réinventer les outils existants : il
**orchestre** les meilleurs OSS de référence (binwalk, Ghidra, QEMU, Qiling,
pwntools, trufflehog, AFL++, …) et apporte ce qui manque à l'écosystème :

- **Corrélation cross-phase** — un secret trouvé en M2 alimente le module
  crypto (M6), qui alimente la validation (M10)…
- **Boucle IA vérifiée** — l'IA propose des hypothèses, le moteur OSS les
  prouve ; aucune hypothèse non testée n'entre dans les findings.
- **Conformité licence automatisée** — `scripts/audit_licenses.py` bloque
  toute violation copyleft (règle d'or : GPL/AGPL/LGPL = subprocess, jamais
  de linkage). Voir [`docs/licenses.md`](docs/licenses.md).
- **Garde-fous légaux** — PolicyEngine (scope signé GPG), audit_log
  tamper-evident (hash chaîné + signature), rate-limiting, budget IA
  plafonné, watermark sur les PoC générés, kill switch à deadline.

**Statut : Phases 0–14 complètes — `v0.14.0`** (389 tests, bandit 0 finding,
pip-audit 0 vulnérabilité, ruff + mypy strict au vert). Voir
[`DEMO.md`](DEMO.md) pour les preuves d'acceptance phase par phase et
[`SECURITY.md`](SECURITY.md) pour l'audit de sécurité.

---

## ⚠️ Avertissement légal

FIRMSTRIKE est un outil d'**audit de sécurité défensif destiné aux
propriétaires légitimes des systèmes testés** (fabricants, CERT/CSIRT,
pentesters mandatés). Toute action offensive exige :

1. un périmètre (`authorized.yaml`) **signé GPG** et non expiré ;
2. une décision `ALLOW`/`REQUIRE_CONFIRMATION` du PolicyEngine ;
3. une entrée dans l'**audit log** (hash chaîné + signature) ;
4. pour l'émulation/matériel : le **jeton de confirmation** opérateur
   (`FIRMSTRIKE_CONFIRM_TOKEN` + `--confirm`, comparaison en temps constant).

L'usage contre des systèmes sans autorisation est interdit. Aucune
fonctionnalité de scan Internet-wide, d'énumération de masse sans scope
signé, de malware ou de persistence n'est fournie ni acceptée en
contribution.

---

## Installation

```bash
# Développement (Python 3.11+)
git clone https://github.com/nsaagent120-droid/FIRMSTRIKE.git
cd FIRMSTRIKE
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,all]"

# Binaires externes (binwalk, Ghidra, QEMU, …) — détection seule par défaut
bash scripts/install_tools.sh --check

# Base locale + migration
firmstrike db init
firmstrike db migrate
```

Conteneur (reproductible, sans dépendance hôte) :

```bash
docker build -t firmstrike .
docker run --rm -v "$PWD:/work" -w /work firmstrike scan --firmware fw.bin
```

> Le Dockerfile est écrit pour `python:3.11-slim` + `build-essential` +
> `gnupg` ; il n'a pas pu être buildé dans le bac à sable de développement
> (pas de démon Docker) — build local recommandé avant usage.

---

## Utilisation

```bash
firmstrike --help
```

### Commandes

| Commande | Phase | Rôle |
| --- | --- | --- |
| `firmstrike scan --firmware FW` | M2/M4/M9 | pipeline statique complet (secrets, triage, fichiers, CPE/CVE, ETSI, SARIF) |
| `firmstrike diff --old A --new B` | M8 | diff de dumps flasheurs (régions stables / instables) — impl. `m6_crypto/flash_diff` |
| `firmstrike crypto recover --keyfile K` | M6 | extraction DVAR (printable), KMS, scan de primitives |
| `firmstrike reverse --firmware FW` | M3 | arch/OS/ABI, headless Ghidra, endpoints, CWE-checker |
| `firmstrike aial …` | M7 | boucle IA vérifiée : providers, budget, analyse, test offline |
| `firmstrike validate --finding FS-…` | M10 | validation policy-gated (static/émulation/matériel) + PoC watermarké + régression |
| `firmstrike remediate --finding FS-…` | M11 | stratégie + patches candidats + rollback SHA-256 + build sandbox |
| `firmstrike attack --target T --firmware FW` | M12 | **planification** offensive dans le scope signé (jamais d'exécution auto) |
| `firmstrike db init\|migrate\|stats` | M5 | base SQLite locale + migrations |
| `firmstrike audit verify\|export` | M5 | audit log tamper-evident (hash chaîné) |
| `firmstrike regress --baseline B --fail-on F` | M13 | gate de non-régression entre deux scans (exit 1) |
| `firmstrike delta --baseline B` | M13 | delta OTA : amélioré / non amélioré / détérioré |
| `firmstrike dossier --finding FS-…` | M13 | dossier de sécurité : vie complète du finding |
| `firmstrike attest [--out R]` | M14 | attestation machine honnête (outils manquants = impact explicite) |
| `firmstrike sbom --firmware FW [--kev K]` | M14 | SBOM CycloneDX 1.5 + priorisation KEV locale (`not_loaded` si absent) |
| `firmstrike advisory --finding FS-…` | M14 | brouillon d'advisory CERT (« not yet proven » honnête) |
| `firmstrike threat-model [--out T]` | M12 | modèle STRIDE lié aux preuves (vide = « not cleared », pas « clean ») |
| `firmstrike attack … --threat-model T` | M12 | embarque le modèle STRIDE dans le plan |
| `firmstrike plugins [--run N]` | — | registre de plugins : audit de licence au chargement, copyleft en subprocess isolé |
| `firmstrike approve --operation flash …` | — | règle deux personnes : 2 approbateurs distincts avant tout flash |
| `firmstrike token --purpose P` | — | jeton de confirmation signé, date-limité (`fs2.…`) |
| `firmstrike propose-scope --firmware FW` | — | proposition `authorized.yaml` issue du firmware (inerte, à relire + signer) |
| `firmstrike intake --image D [--second D2]` | M1 | ingest de dump : classement, hash, double-read anti-brique, custody JSON |
| `firmstrike emu-plan --binary E` | M4 | readiness d'émulation : qemu requis / disponible — honnête `blocked` |
| `firmstrike fuzz-plan --firmware FW` | M5 | plan de campagne de fuzzing (graines, cibles) — jamais exécuté |
| `firmstrike surface --firmware FW` | M7 | inventaire de surface statique — `packets_sent: 0` |
| `firmstrike exploit-triage --binary E` | M8 | tri-state NX/PIE/RELRO/canary via lief — rien n'est exécuté |

### Garde-fous (toujours actifs)

- **Scope** : `authorized.yaml` signé (GPG), non expiré — sans GPG les
  signatures échouent *fail-closed* ;
- **Politique** : chaque action passe par `PolicyEngine.check()` ;
  famille inconnue → `DENY` ; sans scope valide → `DENY` ;
- **Kill switch** : deadline monotone sur les validations (typé
  `KillSwitchError`) ;
- **Budget IA** : plafond quotidien vérifié *avant* tout appel payant ;
- **Watermarks** : chaque PoC/payload porte l'empreinte déterministe de
  l'ID de finding (rejouable, vérifiable) ;
- **Mode planning** : `attack` ne produit que des artefacts JSON ; aucune
  étape offensive n'est exécutée automatiquement.

### Comportement honnête des outils absents

Un outil externe absent dégrade le résultat, jamais la vérité :
`skipped` / `tool unavailable` / `available=False`, avec la raison exacte
(`ToolNotFoundError` typé). Voir [`docs/TOOLS.md`](docs/TOOLS.md) pour la
matrice complète.

---

## Développement

```bash
ruff check src/ scripts/          # lint
ruff format --check src/ scripts/ # format
mypy src                          # types stricts
pytest -q                         # 298 tests
python scripts/audit_licenses.py  # licences
bash -n scripts/install_tools.sh  # shell
```

## Architecture

```
src/firmstrike/
├── core/        # errors, db, policy (scope GPG), audit, evidence,
│                # signing, tools (auto-remplacement), orchestrator
├── modules/     # m2_static, m3_reverse, m6_crypto (diff, DVAR, KMS…),
│                # m9_reporting, m10_validation, m11_remediation,
│                # m12_attack_planning
│                # (m1/m4/m5/m7/m8 : placeholders — non implémentés)
├── aial/        # IA vérifiée : redact, sanitize, budget, providers,
│                # router, verification_loop
├── migrations/  # migrations DB manuelles (pas d'alembic.ini)
├── cli/         # commandes typer
└── tests/       # acceptance tests (offline, fixtures locales)
```

Le détail des phases, contrats et preuves est dans [`DEMO.md`](DEMO.md).

## Licence

Voir [`LICENSE`](LICENSE) (Apache-2.0) et [`docs/licenses.md`](docs/licenses.md)
pour la politique « GPL = subprocess, jamais de linkage ».
