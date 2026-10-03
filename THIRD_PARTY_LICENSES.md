# Third-Party Dependency and License Record

DPN Operational Control does not vendor its Python dependencies into this repository. They are installed from their upstream distributions. DPN-owned source code remains separate from those packages.

## Direct runtime dependencies

| Dependency | Requirement | License family | Purpose |
| --- | --- | --- | --- |
| FastAPI | `fastapi>=0.115` | MIT | HTTP API and WebSocket application framework |
| Uvicorn | `uvicorn[standard]>=0.54.0` | BSD-3-Clause | ASGI server |
| Pydantic | `pydantic>=2.8` | MIT | Request/configuration data validation |
| psutil | `psutil>=7.2.2` | BSD-3-Clause | Host/process telemetry |
| pywebview | `pywebview>=5.3` | BSD-3-Clause | Desktop-hosted web UI |
| pywin32 | `pywin32>=312` on Windows | PSF / mixed notices in upstream tree | Windows service and platform integration |
| PyJWT | `PyJWT>=2.15.0` | MIT | JWT encoding/validation |
| cryptography | `cryptography>=43.0` | Apache-2.0 OR BSD-3-Clause | RSA signing and cryptographic primitives |

## Development/test dependencies

| Dependency | Requirement | License family | Purpose |
| --- | --- | --- | --- |
| pytest | `pytest>=8.0,<10` | MIT | Python test runner |
| HTTPX | `httpx>=0.28.1,<1` | BSD-3-Clause | FastAPI/TestClient HTTP test support |
| Ruff | `ruff>=0.16.9,<1` | MIT | Correctness-focused Python lint gate |
| Bandit | `bandit>=1.9.4,<2` | Apache-2.0 | Python static security analysis |
| pip-audit | `pip-audit>=2.10.1,<3` | Apache-2.0 | Known-vulnerability dependency audit |

## Security/build tooling

| Component | Version | License family | Purpose |
| --- | --- | --- | --- |
| Gitleaks | 8.28.0 | MIT | Full-history secret scanning in GitHub Actions |

The Gitleaks release archive is downloaded from upstream and verified against its pinned SHA-256 digest before installation.

## Supply-chain evidence

CI resolves and audits the runtime dependency graph and generates a CycloneDX SBOM artifact. This provides reviewable dependency evidence; it is not a claim that artifacts are cryptographically signed or independently attested.

## Release discipline

- Review the exact installed dependency graph before a production release, because transitive dependencies may change when minimum-version ranges resolve to newer packages.
- Preserve upstream copyright and license notices required by each dependency.
- Do not copy third-party source into DPN-owned directories without adding the corresponding notice and provenance.
- For reproducible production builds, create a reviewed lock/constraints file from the approved environment and retain the dependency audit and SBOM with the release.
