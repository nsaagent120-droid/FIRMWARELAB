# Matrice des outils externes

Règle d'or : **un outil absent dégrade le résultat, jamais la vérité**.
Chaque absence produit un état explicite (`skipped`, `tool unavailable`,
`available=False`) avec la raison exacte — jamais un faux positif ni un
faux « ok ».

| Outil | Utilisé par | Apporte | Si absent |
| --- | --- | --- | --- |
| `gpg` | PolicyEngine (scope), audit_log signatures | vérification des scopes signés, signatures d'audit | signatures **fail-closed** : scope invalide → actions réseau/matériel `DENY` ; entrée d'audit marquée « GPG unavailable » |
| `binwalk` | M2 scan (extraction) | extraction des archives firmware | triage/extraction `skipped` avec la raison |
| `ghidra` (`analyzeHeadless`) | M3 reverse | desassembly, endpoints, flux symbole | `available=False`, méthode `unavailable` — les endpoints retournés sont `symbol-flow` (lecture de symboles) |
| `cwe-checker` | M3 reverse | classes CWE dynamiques | `available=False`, rapport honnête |
| `qemu-system-arm` / `qemu-arm-static` | M10 validation (émulation) | preuve d'exploitabilité émulée | verdict `skipped` + `tool unavailable: qemu` |
| `flashrom` | M10 validation (matériel) | lecture/écriture flash en lab | verdict `skipped` + `tool unavailable: flashrom` |
| `gcc` / `clang` | M11 sandbox build | compilation de vérification (`-Wall -Wextra -Werror`) | `available=False` — jamais de « build verified » sans compilo |
| `lief` (Python) | M3 arch, M11 binary patch | parsing ELF, patch NX (`PF_X` sur `PT_GNU_STACK`) | `ToolNotFoundError("lief")` typé |
| `httpx` + clés API | M7 AIAL | appels LLM (chaîne ollama→openai→anthropic) | `aial test` → exit 1 avec l'erreur réseau réelle (`Errno 111`, etc.) |
| `afl-fuzz` (aflplusplus) | M5 `fuzz-plan` | campagne de fuzzing licence-safe (Apache-2.0) | plan `status=blocked` avec la raison exacte — jamais de faux chiffres de couverture |
| `qemu-*-static` (mapping M4) | M4 `emu-plan` | émulation de l'ELF cible | `emu-plan: blocked — qemu-arm-static not installed…` (plan honnête, aucun émulateur lancé) |
| `lief` (Python) | M4 `emu-plan`, M8 `exploit-triage` | arch/PIE/entrée, tri-state NX/PIE/RELRO/canary | erreur typée — jamais de verdict sans parsing |
| Docker | distribution | image reproductible | Dockerfile fourni, non buildé sans démon Docker |

## Vérification

```bash
bash scripts/install_tools.sh --check   # inventaire + statut de chaque outil
```

Les tests de la suite (`pytest -q`) sont **entièrement offline** : ils
mockent les outils absents (fixtures `tmp PATH`, `httpx.MockTransport`,
`FakeSigner`) afin que la CI ne dépende d'aucun binaire externe.
