<div align="center">

# ⚛️ Quantum Mechanic

**One shell for the entire cloud kill chain.**

Import a credential → enumerate what you can reach → escalate where the permissions let you →
pivot where they don't → walk out with a finding-grade report.
**AWS · Azure · Entra ID · GCP · OCI**, from a single prompt.

<br/>

[![Release](https://img.shields.io/badge/release-2026.11.0-6f42c1)](docs/wiki/Release-Notes.md)
[![CI](https://github.com/Neuvik/quantum_mechanic/actions/workflows/ci.yml/badge.svg)](https://github.com/Neuvik/quantum_mechanic/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.12+-3776ab?logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE.md)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-Cloud-d9472b)](docs/wiki/Techniques.md)
[![Clouds](https://img.shields.io/badge/clouds-AWS%20·%20Azure%20·%20Entra%20·%20GCP%20·%20OCI-ff9900)](docs/wiki/Credentials.md)

[**Getting Started**](docs/wiki/Getting-Started.md) ·
[**Techniques**](docs/wiki/Techniques.md) ·
[**Shell Reference**](docs/wiki/Shell-Reference.md) ·
[**MCP Server**](docs/wiki/MCP-Server.md) ·
[**Release Notes**](docs/wiki/Release-Notes.md)

</div>

---

> ### ⚠️ Authorized use only
> Quantum Mechanic is built for **authorized security assessments, lab environments, and sanctioned
> red team operations.** You are responsible for having documented permission before pointing it at
> anything. Comply with applicable law, your engagement contract, and the rules of the systems you test.

---

```console
$ uv run qm
qm> workspace create acme-assessment
qm[acme-assessment]> import aws --profile pentester
qm[acme-assessment][aws:pentester]> run discovery/whoami        ✓ arn:aws:iam::...:user/pentester
qm[acme-assessment][aws:pentester]> run discovery/enum_iam      ✓ 42 principals, 7 over-permissioned
qm[acme-assessment][aws:pentester]> run escalation/assume_role_chain
qm[acme-assessment][aws:pentester]> report                      ✓ credential chain · timeline · findings
```

## Why Quantum Mechanic

A typical cloud assessment sprawls across five browser tabs and six half-integrated tools, with the
evidence trail living in your terminal scrollback and a folder of screenshots you hope you remembered
to take. **QM collapses that into one shell.** Every API call is logged, every credential chain is
tracked, and the evidence pipeline runs whether or not you remember to save things — so the engagement
report is a command, not a weekend.

## ✨ Highlights

- **🛰️ Cross-cloud by design.** 45+ techniques across **7 ATT&CK tactics** and **5 clouds**, driven
  from one prompt with one consistent command grammar — no re-learning a tool per provider.
- **🔑 Credential chains as first-class objects.** Import, acquire, pivot, and expand tokens; QM tracks
  lineage (FOCI → Graph → ARM, assume-role hops, cross-cloud pivots) so your report shows the *full path*.
- **🧭 Honest results.** `✓` means success, `⚠` means partial, `✗` names the exact scope or permission
  you're missing — and the runner can offer to *fix* a denied Entra call by walking the FOCI family.
- **🧾 Reporting built in.** `report` renders the credential-chain tree, technique timeline, and findings
  table inline from the workspace database. No post-processing.
- **🛡️ Blue-team aware.** Every technique's docs spell out the audit events defenders should watch —
  honest about where a technique leaves little telemetry.
- **🤖 Automatable.** Headless JSON (`--agent`) and a native **MCP server** so Claude Desktop/Code and
  other MCP clients can drive the catalog directly.

## 🆕 What's new in 2026.11.0

First release on the CalVer scheme (`YEAR.MONTH.PATCH`).

- **MCP server (`qm mcp serve`)** — expose the technique catalog as tools to any MCP client.
- **Encryption at rest** for stored credential material (Fernet, machine-local key).
- **Blue-team detection guidance on every technique**, with accurate, consistent MITRE ATT&CK mapping.
- **`collection/get_secrets` sweeps the secondary places keys hide** — SSM Parameter Store, Lambda/ECS
  env, EC2 user-data, Azure App/Function settings & Automation variables, GCP metadata, and more.

→ Full details in the [Release Notes](docs/wiki/Release-Notes.md).

## 🚀 Quick Start

```bash
# Install and launch
uv sync
uv run qm

# Create an engagement workspace
qm> workspace create acme-assessment

# Import credentials (pick your provider)
qm[acme-assessment]> import aws --profile pentester
# or: import azure --default
# or: import gcp --default
# or: import oci --profile DEFAULT
# or: acquire entra interactive

# Confirm identity, then enumerate
qm[acme-assessment][aws:pentester]> run discovery/whoami
qm[acme-assessment][aws:pentester]> techniques
qm[acme-assessment][aws:pentester]> run discovery/enum_iam

# Generate the engagement report
qm[acme-assessment][aws:pentester]> report
```

**Operator flow:**

```
workspace create ─► import / acquire creds ─► discovery/whoami  (always first)
      ─► discovery (enum_iam, enum_compute, enum_storage, …)
      ─► escalation / lateral movement as the permissions allow
      ─► collect loot & evidence ─► report
```

## ☁️ Supported Providers

| Provider | Auth methods |
|----------|--------------|
| **AWS** | Named profiles, access keys, STS sessions |
| **Azure** | CLI sessions, service principals |
| **Entra ID** | Interactive / device-code OAuth, token import, browser CDP session import, FOCI expansion |
| **GCP** | Application default credentials, service account keys |
| **OCI** | Config file profiles |

## 🤖 Agent Mode & MCP Server

Headless JSON interface for automation and CI/CD:

```bash
uv run qm --agent capabilities
uv run qm --agent --workspace acme-assessment run discovery/whoami
```

Run QM as a [Model Context Protocol](https://modelcontextprotocol.io) server over stdio, exposing its
techniques as tools to MCP clients (Claude Desktop/Code, …):

```bash
uv sync --extra mcp
uv run qm mcp serve --workspace acme-assessment            # all techniques (non-safe flagged)
uv run qm mcp serve --workspace acme-assessment --safe-only # safe techniques only
```

The optional local RAG `ask` command lives behind the `agent` extra: `uv sync --extra agent`.
See [Agent Mode](docs/wiki/Agent-Mode.md) and [MCP Server](docs/wiki/MCP-Server.md).

## 📚 Documentation

The full operator wiki lives in [`docs/`](docs/):

| | |
|---|---|
| 🏁 [Getting Started](docs/wiki/Getting-Started.md) | Install, first workspace, first run |
| ⌨️ [Shell Reference](docs/wiki/Shell-Reference.md) | Every command, every flag |
| 🔑 [Credentials](docs/wiki/Credentials.md) | Import, switch, inspect credentials |
| 🧰 [Techniques](docs/wiki/Techniques.md) | Browse, run, and understand techniques |
| 🧾 [Evidence](docs/wiki/Evidence.md) | How QM records notes and attack paths |
| 📊 [Report](docs/wiki/Report.md) | Engagement narrative and findings |
| 🤖 [Agent Mode](docs/wiki/Agent-Mode.md) | The `ask` command and RAG agent |
| 🔌 [MCP Server](docs/wiki/MCP-Server.md) | Expose techniques to MCP clients |

## 🧪 Tests

```bash
uv run pytest tests/unit/ -q     # unit tests
make test                         # public test target
```

## 🤝 Contributing

Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md). Please read the
[Code of Conduct](CODE_OF_CONDUCT.md) and report security issues per our [Security Policy](SECURITY.md).

## 📄 License

**AGPL-3.0-or-later.** See [LICENSE.md](LICENSE.md) and [docs/wiki/License.md](docs/wiki/License.md).

<div align="center">
<br/>
Built by <a href="https://neuvik.com">Neuvik</a> · for authorized offensive security work.
</div>
