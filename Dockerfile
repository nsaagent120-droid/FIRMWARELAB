# FIRMSTRIKE — image reproductible (analyse offline + CLI)
# Build:  docker build -t firmstrike .
# Run:    docker run --rm -v "$PWD:/work" -w /work firmstrike scan --firmware fw.bin
FROM python:3.11-slim

# Outillage système : compilation de vérification (M11), GPG (scopes signés),
# git (versionnage), binaires de base pour les fixtures de test.
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        gnupg \
        git \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/firmstrike

# D'abord les métadonnées (cache de couches : requirements inchangés → hit)
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
COPY scripts ./scripts
COPY firmstrike.policy.yaml.example ./firmstrike.policy.yaml.example
COPY authorized.yaml.example ./authorized.yaml.example
COPY firmstrike.tools.yaml ./

RUN pip install --no-cache-dir .

# Base locale au premier lancement (volume monté par l'utilisateur)
ENV FIRMSTRIKE_HOME=/data
RUN mkdir -p /data
VOLUME ["/data"]

WORKDIR /work
ENTRYPOINT ["firmstrike"]
CMD ["--help"]
