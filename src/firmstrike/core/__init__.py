"""FIRMSTRIKE core services (Phase 1).

Planned contents:

- ``policy``      — PolicyEngine (scope enforcement, signed authorized.yaml)
- ``audit``       — tamper-evident audit log (SHA-256 hash chain + GPG)
- ``db``          — SQLAlchemy models + Alembic migrations
- ``evidence``    — evidence store (local/S3, hash-verified on read)
- ``tools``       — subprocess wrapper enforcing the licence rule (SUB only)
- ``orchestrator``— pipeline runner correlating findings across phases
"""
