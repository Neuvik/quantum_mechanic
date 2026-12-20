# Release Notes

| | |
|---|---|
| **Version** | 2026.11.0 |
| **Issued** | 2026-09-14 |
| **Last reviewed** | 2026-11-28 |
| **Status** | Active |

---

## 2026.11.0 — 2026-11-27

First release on the new CalVer scheme (`YEAR.MONTH.PATCH`). This release hardens
credential storage and makes the technique catalog's MITRE ATT&CK mapping
accurate and consistent, with blue-team detection guidance on every technique.

### New Features

- **Encryption at rest for stored credentials** — credential secret material in
  the workspace database is now encrypted (Fernet) with a machine-local key;
  existing plaintext entries migrate on access.
- **Blue-team detection guidance on every technique** — each technique's page now
  documents how it works and the audit events defenders should watch, with honest
  notes where a technique leaves little tenant telemetry (e.g. pre-auth recon).
- **Multi-ID ATT&CK mapping** — techniques that span two behaviours can carry a
  primary technique plus secondary IDs.
- **`collection/get_secrets` now sweeps the secondary places keys hide** — beyond
  the managed secret stores it also reads (read-only) AWS SSM Parameter Store,
  Lambda/ECS env, EC2 user-data and CloudFormation; Azure App/Function settings,
  connection strings and Automation variables; GCP GCE metadata, Cloud Functions
  and Cloud Run env; and OCI Vault. Scope a run with `--param sources=<csv>`.

### Changes

- **Corrected ATT&CK mappings across ~20 techniques** — mappings now match each
  technique's actual API behaviour and prefer the most specific sub-technique. The
  `MITRE` column in the Techniques page reflects the new IDs.
- **Conditional Access techniques consolidated** — the single-policy detail view is
  `discovery/entra_enum_ca_policy` (by `--id`/`--name`), sharing one implementation
  with `discovery/entra_enum_conditional_access_policies`.
- **`discovery/entra_enum_identity` removed** — its capability is now part of
  `discovery/entra_whoami`. Use `run discovery/entra_whoami`.
- **`lateral_movement/cross_cloud_pivot` lists AWS only** — only the AWS→GCP
  (Workload Identity Federation) pivot is implemented.
- **`discovery/gcp_enum_api_key` is read-only by default** — it issues only GET
  probes unless you pass `--param active=true`, which also runs probes that can
  create a Firebase user, incur billing, or send a message.

### Bug Fixes

- **Entra whoami next-steps: directory-wide read roles now trigger the user-enum
  hint** — the Global Reader / Global Administrator check previously never fired.

---

## v1.0.0 — 2026-09-14

General availability release. Quantum Mechanic ships a cross-cloud offensive
security framework covering AWS, Azure, Entra ID, GCP, and OCI with 46
techniques spanning discovery, escalation, lateral movement, collection,
credential access, exfiltration, and persistence.

### What ships in this release

- Interactive `qm` shell
- Headless `qm --agent` JSON mode
- Workspace management
- Credential import and activation across AWS, Azure, Entra, GCP, and OCI
- 46 techniques within the public release boundary
- Entra identity pipeline: FOCI expansion, scope bundles, CA-bypass detection,
  browser CDP session import
- Evidence capture and inline `report`
- Optional local RAG support through the `agent` extra

### Install

```bash
uv sync
uv run qm
```

Optional local RAG support:

```bash
uv sync --extra agent
```

---

## v1.0-rc3 — 2026-08-07

Public release candidate.

### What changed

- Corrected the public release packaging metadata and documentation to identify
  `v1.0-rc3`.
- Added authorized-use guidance, a security disclosure policy, a contributor
  code of conduct, and continuous-integration checks.
- Corrected the Azure service-principal import example, safe-check technique
  example, evidence-path tactic example, report technique ID, and state-location
  documentation.

### Install

```bash
uv sync
uv run qm
```

---

## v1.0-rc2 — 2026-08-04

Public release candidate.

### What ships in this release

- Interactive `qm` shell
- Headless `qm --agent` JSON mode
- Workspace management
- Credential import and activation across AWS, Azure, Entra, GCP, and OCI
- Discovery, collection, escalation, lateral movement, exfiltration, and persistence techniques within the public release boundary
- Evidence capture and inline `report`
- Optional local RAG support through the `agent` extra

### Public release notes

- The public repository now ships a dedicated public `Makefile` and
  `.gitignore` instead of trimmed private artifacts.
- The optional `ask`/RAG stack has been separated from the base install.
  Run `uv sync --extra agent` only if you want local agent features.
- Public docs now describe Entra explicitly as a first-class surface.
- Public docs were aligned with the actual shipped command set and current
  version number.

### Install

```bash
uv sync
uv run qm
```

Optional local RAG support:

```bash
uv sync --extra agent
```

> **Note:** The optional local RAG dependencies can require a substantial
> download. They are not needed for the base shell or JSON agent interface.

---

## Change Log

| Rev | Date | Change |
|-----|------|--------|
| v1.0.0 | 2026-09-14 | General availability release. |
| v1.0-rc3 | 2026-08-07 | Documented rc3 release changes. |
| v1.0-rc2 | 2026-08-04 | Public release-candidate documentation and packaging aligned to the shipped command set and optional agent extra |
