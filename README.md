# SecureConfigAI

**AI-Powered Windows Endpoint Security Configuration Assessment
Platform**

SecureConfigAI is a Windows endpoint security-configuration assessment
platform. It collects configuration evidence from Windows endpoints,
evaluates that evidence against a versioned security baseline using a
deterministic control engine, calculates security posture and risk
metrics, and presents findings through a web dashboard and reports.

The platform combines a deterministic assessment engine with an
**advisory-only AI explanation layer**. The deterministic engine is
authoritative: AI can explain findings and suggest remediation, but it
cannot change a control verdict, severity, score, or finding.

------------------------------------------------------------------------

## Project Team

### Students

| No. | name |
|---:|---|---|
| 1 |**Khalid Waleed Abdulraqeeb Al-Sanadi** |
| 2 |**Ibrahim Jibran Ahmed Nasher Al-Absi** |
| 3 |**Ibrahim Nasser Muthanna Al-Mithali** |

### Project Supervisor

**Mahmoud Hadeesh** |
------------------------------------------------------------------------

## Project Overview

SecureConfigAI addresses the need to understand and assess the security
configuration of Windows endpoints. Rather than acting as a traditional
vulnerability scanner, it evaluates selected Windows security settings
against defined baseline requirements.

``` text
Windows Endpoint
      |
      v
Evidence Collection
      |
      v
Evidence Contract and Validation
      |
      v
Deterministic Control Assessment
      |
      v
Control Verdicts
      |
      v
Posture / Coverage / Compliance
      |
      v
Risk Assessment
      |
      v
Findings
      |
      +------> AI Explanation and Recommendations
      |
      v
Reports / Dashboard / API
```

### Core principles

-   **Evidence-driven assessment:** a control verdict must be supported
    by collected evidence.
-   **Deterministic decisions:** the same evidence, effective baseline,
    and engine version produce reproducible assessment results.
-   **Visible uncertainty:** missing or insufficient evidence is not
    silently treated as a failed control.
-   **AI is advisory only:** AI returns explanatory text and
    recommendations; it does not make assessment decisions.
-   **Security and traceability:** authentication, authorization, audit
    logging, evidence validation, and controlled release packaging are
    part of the platform.

------------------------------------------------------------------------

## Main Features

-   Windows endpoint security-configuration assessment.
-   Python-based scanner orchestration with PowerShell collectors.
-   Structured evidence and configuration snapshots.
-   Evidence validation and provenance checks.
-   Versioned security baseline containing control definitions and
    expected states.
-   Deterministic assessment of security controls.
-   Security posture, assessment coverage, compliance, and risk metrics.
-   Findings with evidence, expected values, severity, and remediation
    guidance.
-   User authentication using JWT-based access tokens and refresh-token
    handling.
-   Role-based authorization and resource-ownership checks.
-   Audit logging with a tamper-evident hash chain.
-   React dashboard for scans, devices, controls, policies, findings,
    and reports.
-   Optional AI explanations and recommendations.
-   API documentation through FastAPI OpenAPI/Swagger UI.
-   Automated tests and release-hygiene tooling.

------------------------------------------------------------------------

## Technology Stack

  -----------------------------------------------------------------------
  Component                           Technologies
  ----------------------------------- -----------------------------------
  Backend                             FastAPI, SQLAlchemy 2, Pydantic v2,
                                      Alembic

  Database                            PostgreSQL

  Frontend                            React 18, TypeScript, Vite 7

  Routing                             React Router 7

  Client data management              TanStack Query 5

  Scanner                             Python orchestration and PowerShell
                                      collectors

  AI                                  OpenAI-compatible /
                                      DeepSeek-compatible provider
                                      configuration

  Testing                             pytest, SQLite test isolation,
                                      PostgreSQL integration tests

  Code quality                        Ruff

  Release tooling                     Python release builder and SHA-256
                                      manifest
  -----------------------------------------------------------------------

**PostgreSQL is the required normal application database.** The
application does not silently fall back to SQLite. SQLite is accepted
only for tests when `APP_ENV=test` and an explicit test database URL is
provided.

------------------------------------------------------------------------

## System Architecture

### 1. Windows Scanner

The Scanner runs on the Windows endpoint. It orchestrates PowerShell
collectors, gathers configuration evidence, normalizes collector output,
and produces structured scan results and configuration snapshots.

Its responsibilities include:

-   Running the configured collectors.
-   Recording collector status and errors.
-   Applying execution time and resource bounds.
-   Normalizing collected values.
-   Producing scan-result and snapshot files.
-   Calculating snapshot checksums.
-   Optionally adding an HMAC evidence-authenticity envelope when
    signing is configured.

### 2. Backend

The FastAPI backend coordinates the application. It manages users,
devices, scans, API requests, evidence ingestion, database persistence,
reports, and communication with the assessment and AI services.

A scan-start request is accepted asynchronously. The API creates a
queued scan record and returns `202 Accepted`; the scan manager then
starts the Scanner process and tracks its lifecycle.

### 3. Assessment Engine

The assessment layer resolves the effective baseline, evaluates evidence
against control requirements, determines control states, and builds the
assessment results.

The assessment engine is deterministic. AI is not part of the
control-verdict or scoring decision path.

### 4. Database

PostgreSQL is the source of truth for normal application operation.
SQLAlchemy models represent application data, while Alembic manages
database schema migrations.

### 5. Frontend

The React and TypeScript frontend provides the user interface for
authentication, dashboard metrics, scans, devices, controls, policies,
findings, reports, and AI-assisted explanations.

### 6. AI Advisory Layer

The optional AI layer receives assessment findings and relevant context
and returns explanatory text or recommendations. It does not write
assessment verdicts, severities, scores, or findings.

------------------------------------------------------------------------

## Quick Start

The following instructions describe a local Windows development setup.

### Prerequisites

-   Windows 10 or Windows 11.
-   Python version supported by the project's locked dependencies.
-   Node.js and npm compatible with the frontend lockfile.
-   PostgreSQL installed and running.
-   PowerShell available on the Windows endpoint.
-   Git (recommended).
-   Optional: an API key for a supported AI provider.

> Run scans with the privileges required by the collectors you want to
> exercise. Some Windows configuration areas may be unavailable to a
> non-elevated process.

### 1. Create the PostgreSQL databases

Run the following SQL once as a PostgreSQL administrator, for example
through pgAdmin 4's Query Tool:

``` sql
CREATE ROLE secureconfigai LOGIN PASSWORD '<a strong password>';

CREATE DATABASE secureconfigai_db OWNER secureconfigai;
GRANT CONNECT ON DATABASE secureconfigai_db TO secureconfigai;

CREATE DATABASE secureconfigai_test OWNER secureconfigai;
```

pgAdmin 4 is an administration client for the PostgreSQL server. The
application connects directly to PostgreSQL through SQLAlchemy; it does
not connect to pgAdmin.

### 2. Configure and run the backend

From the project root:

``` powershell
cd backend

python -m venv .venv

.\.venv\Scripts\python.exe -m pip install -r requirements.lock

Copy-Item .env.example .env
```

Edit `backend/.env` and configure at least:

-   `DATABASE_URL` with the PostgreSQL connection string and the real
    database password.
-   `JWT_SECRET_KEY` with a randomly generated secret of at least 32
    characters.

Configure optional settings only when needed. Do not commit `.env` or
real credentials to source control.

Run database migrations:

``` powershell
.\.venv\Scripts\python.exe -m alembic upgrade head
```

Start the backend:

``` powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8001
```

Backend endpoints:

-   Health: `http://127.0.0.1:8001/health`
-   OpenAPI / Swagger UI: `http://127.0.0.1:8001/docs`

### 3. Configure and run the frontend

Open another terminal:

``` powershell
cd frontend
npm ci
npm run dev
```

The development frontend is available at:

`http://localhost:5173`

Create a production build with:

``` powershell
npm run build
```

The production bundle is generated in `frontend/dist/`.

### 4. Run a Windows assessment

For a manual Scanner run, use the project launcher from the project
root:

``` powershell
.\RUN_SCANNER.bat
```

The manual output is written under:

`scanner/manual_scan_output/`

Alternatively, start an assessment through the application API:

``` text
POST /api/v1/scans/start
```

The endpoint returns `202 Accepted`. The client can then poll the
scan-status endpoint:

``` text
GET /api/v1/scans/{id}/status
```

The application dashboard can also be used to start and monitor scans.

------------------------------------------------------------------------

## Assessment States

The assessment engine uses five control states:

  -----------------------------------------------------------------------
  State                               Meaning
  ----------------------------------- -----------------------------------
  `compliant`                         The available evidence demonstrates
                                      that the control meets its expected
                                      requirement.

  `non_compliant`                     The available evidence demonstrates
                                      that the control does not meet its
                                      expected requirement.

  `unknown`                           There is insufficient evidence to
                                      determine whether the control meets
                                      the requirement.

  `not_applicable`                    The control is demonstrably not
                                      applicable, or an applicable
                                      exemption is recorded.

  `error`                             A collection or evaluation error
                                      prevents a reliable verdict.
  -----------------------------------------------------------------------

A missing value is not automatically a failure. The engine requires
usable evidence before returning a `compliant` or `non_compliant`
verdict. Collector health is considered when evaluating controls.

`not_applicable` must be supported by applicability evidence or a
recorded exemption; silence or missing data is not enough.

------------------------------------------------------------------------

## The Decision Engine and Scoring

The shipped baseline contains:

-   **28 controls**
-   **Total control weight: 217**
-   **Baseline version: 1.0.0**
-   Baseline file: `backend/app/data/baseline/global_baseline_v1.json`

The scoring engine calculates separate metrics. They should not be
interpreted as interchangeable.

### Security Posture

Posture is the weighted percentage of assessed applicable control weight
that is compliant:

``` text
Posture = (Compliant Weight / Assessed Applicable Weight) * 100
```

### Assessment Coverage

Coverage measures how much of the total applicable control weight was
assessed:

``` text
Coverage = (Assessed Applicable Weight / Total Applicable Weight) * 100
```

Coverage is independent of posture. A high posture score with low
coverage does not mean the whole endpoint has been assessed.

### Compliance

Compliance is the unweighted percentage of assessed controls that are
compliant:

``` text
Compliance = (Compliant Assessed Controls / Assessed Controls) * 100
```

### Risk

Risk is aggregated over failing controls using a bounded Noisy-OR model:

``` text
Risk = 100 * (1 - product(1 - L * impact_i))
```

Where:

``` text
impact_i = severity_impact * category_exposure * asset_criticality / 125
```

-   `L` is the configured risk likelihood.
-   `impact_i` is the impact contribution for a failing control.
-   Asset criticality is a per-device input from 1 to 5.
-   The resulting Risk Score is bounded from 0 to 100.

Findings are derived from the same control results used by the scoring
engine, preventing the findings list and score calculations from using
different control verdicts.

For the detailed derivation and implementation notes, see
[`SCORING_METHODOLOGY.md`](SCORING_METHODOLOGY.md).

------------------------------------------------------------------------

## Baseline and Policy Management

The security baseline defines the expected configuration requirements
used by the assessment engine.

The platform distinguishes between:

-   **Global Baseline:** the default set of control requirements.
-   **Global Overrides:** approved changes to baseline values at the
    global level.
-   **Device Exemptions:** recorded exceptions for a particular device
    and control.
-   **Effective Baseline:** the resolved set of requirements actually
    used when assessing a device.

The Policies interface provides the user-facing management workflow. The
backend API enforces access control for policy operations, while the
baseline service resolves the effective values used by assessment.

The baseline pack cites the following sources by name and URL:

-   CIS Controls v8.1.
-   CIS Windows 11 Enterprise Benchmark.
-   Microsoft Security Baseline for Windows 11.
-   NIST SP 800-53 Revision 5.

The exact benchmark revision used to derive each control is not recorded
in the current control set. The project therefore does not claim a
specific benchmark revision number.

------------------------------------------------------------------------

## Evidence Integrity and Authenticity

SecureConfigAI distinguishes integrity from authenticity.

### Integrity --- SHA-256 checksum

Every configuration snapshot carries a SHA-256 checksum over its
content. This can detect corruption or changes when compared with a
trusted checksum.

A SHA-256 checksum alone does **not** prove who created a file. Anyone
who can modify the file can also calculate a new checksum.

The API reports `integrity_verified`; it does not describe a checksum as
a digital signature.

### Authenticity --- Optional HMAC-SHA-256

Authenticity verification is optional. To enable it, configure the same
`EVIDENCE_SIGNING_KEY` (at least 32 characters) for both Scanner and
Backend.

When configured, Scanner adds an HMAC-SHA-256 envelope over:

``` text
evidence_digest | scan_id | timestamp | scanner_version | nonce
```

Backend recomputes the digest from the received bytes and verifies the
MAC. The upload response reports `authenticity_verified` when the check
succeeds.

Important limitations:

-   HMAC uses a shared secret and is symmetric.
-   A shared key does not provide non-repudiation.
-   Without a server-issued nonce or another suitable freshness
    mechanism, HMAC alone does not prevent replay.
-   HMAC provides integrity/authenticity verification, not encryption or
    confidentiality.

------------------------------------------------------------------------

## Authentication, Authorization, and Audit Logging

### Authentication

The backend authenticates users and issues JWT-based tokens.
Refresh-token handling supports rotation and reuse detection.

### Authorization

Authentication does not automatically grant access to every resource.
Backend authorization checks roles and resource ownership before
protected operations are allowed.

### Audit Logging

Security-relevant actions are recorded in the audit trail. The audit
implementation uses a hash-chained sequence of records and supports
structural verification.

The verification endpoint is:

``` text
GET /api/v1/admin/audit-logs/verify
```

The audit implementation documents hash-chained rows for 41 actions.
Refer to `backend/app/core/audit.py` and `SECURITY_MODEL.md` for
implementation details.

------------------------------------------------------------------------

## AI Advisory Layer

The AI provider is optional and lazily constructed. Provider calls are
timeout-bounded and use a bounded budget.

The AI layer can:

-   Explain why a finding matters.
-   Describe the evidence and expected state in natural language.
-   Suggest remediation steps.
-   Help users interpret assessment results.

The AI layer cannot:

-   Change a control verdict.
-   Change a finding severity.
-   Change Security Posture, Coverage, Compliance, or Risk scores.
-   Create or modify authoritative assessment findings.

If the AI provider is unavailable, deterministic assessment remains
available. AI explanations and recommendations may be unavailable, but
the authoritative assessment does not depend on the AI provider.

Provider configuration is managed through environment settings. Never
place provider API keys in frontend source code or commit them to Git.

------------------------------------------------------------------------

## Project Structure

The following is a high-level view of the repository:

``` text
SecureConfigAI/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   └── v1/
│   │   ├── core/
│   │   ├── data/
│   │   │   └── baseline/
│   │   ├── db/
│   │   ├── services/
│   │   └── ...
│   ├── alembic/
│   │   └── versions/
│   ├── tests/
│   ├── tools/
│   ├── requirements.txt
│   ├── requirements.lock
│   └── alembic.ini
├── frontend/
│   ├── src/
│   │   ├── api/
│   │   ├── auth/
│   │   ├── components/
│   │   ├── hooks/
│   │   ├── pages/
│   │   ├── state/
│   │   └── ...
│   ├── package.json
│   └── vite.config.ts
├── scanner/
│   ├── base/
│   ├── examples/
│   ├── cli.py
│   ├── collectors.py
│   ├── normalizer.py
│   ├── report.py
│   ├── snapshot.py
│   └── ...
├── docs/
│   ├── API_CONTRACT.md
│   ├── SCANNER_OUTPUT_SPEC.md
│   └── ...
├── scripts/
│   ├── rotate_secrets.py
│   ├── scan_secrets.py
│   ├── build_release.py
│   └── benchmark_api.py
├── .github/
│   └── workflows/
├── RUN_SCANNER.bat
├── START_BACKEND.bat
├── SCORING_METHODOLOGY.md
├── SECURITY_MODEL.md
├── README.md
└── LICENSE
```

Some generated, local, or environment-specific files are intentionally
omitted from this overview.

------------------------------------------------------------------------

## Tests and Quality Gates

Run backend tests from the `backend` directory.

### Backend tests --- SQLite test isolation

``` powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -q
```

The test fixture uses a temporary SQLite database for isolated tests.
The normal application database remains PostgreSQL.

### Enable PostgreSQL integration tests

Set the test database URL:

``` powershell
$env:TEST_DATABASE_URL = "postgresql+psycopg://secureconfigai:<pw>@localhost:5432/secureconfigai_test"
```

Then run:

``` powershell
.\.venv\Scripts\python.exe -m pytest -q
```

The PostgreSQL integration test refuses to use a database whose name
does not contain `test`.

### Lint and formatting

From the project root:

``` powershell
python -m ruff check backend scanner scripts
python -m ruff format --check backend scanner scripts
```

### Secret scanning

``` powershell
python scripts/scan_secrets.py
```

### Release archive

``` powershell
python scripts/build_release.py
```

### API benchmark

``` powershell
python scripts/benchmark_api.py --scans 30
```

### Reported test status

The supplied V4 project notes report:

-   **221 tests pass** with SQLite isolation.
-   The same suite passes with the PostgreSQL integration test enabled.

Test status should be re-run and recorded for the exact commit being
submitted. A historical test result does not guarantee that later code
changes still pass.

------------------------------------------------------------------------

## Measured Performance

The following measurements are reported for the documented test machine
and conditions: PostgreSQL 17, in-process client.

  ---------------------------------------------------------------------------
  Measure                                    Result                    Target
  ----------------------- ------------------------- -------------------------
  Scan wall clock                            14.6 s                   \< 45 s
  (non-elevated,                                    
  inventory off)                                    

  `scan_result.json` size                    8.9 KB                   \< 1 MB

  Database bytes per                        18.8 KB                 \< 250 KB
  assessment                                        

  `GET /scans?limit=25`   17.8 KB; 31--39 ms median        \< 50 KB; \< 50 ms

  `GET /scans/trend`              7.9 KB; 17--24 ms                  \< 30 ms

  `POST /scans/start`       98 B; 23--44 ms (`202`)                 \< 200 ms

  Dashboard initial load    296 KB raw / 92 KB gzip                 \< 300 KB
  (built assets)                                    
  ---------------------------------------------------------------------------

The earlier research report measured 313.6 seconds per scan, 35 MB scan
output, approximately 31 MB per scan in database storage, and 27.9 MB /
3.07 seconds for the history endpoint.

See [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) for measurement
conditions and raw numbers. These values are environment-specific and
should not be treated as universal performance guarantees.

------------------------------------------------------------------------

## V4 Security-Hardening Release

V4 is a security-hardening release. Headline changes versus V3 include:

-   Atomic refresh-token rotation with race-proof reuse detection.
-   Lockout-counter decay.
-   Optionally keyed (HMAC) audit chain with structural verification.
-   Bounded AI provider budget.
-   Credential-rotation CLI: `scripts/rotate_secrets.py`.
-   Admin session-revocation endpoint.
-   Dependency lock without unexplained packages.

See [`docs/V4_RELEASE_NOTES.txt`](docs/V4_RELEASE_NOTES.txt) for the
release summary.

The shipped archive is built with the allow-list release tool. The tool
excludes secrets, databases, evidence files, virtual environments,
caches, and other generated artifacts.

------------------------------------------------------------------------

## Known Limitations

The following limitations are documented in the supplied V4 project
notes.

1.  **In-process scan worker:** the scan worker uses
    `ThreadPoolExecutor`. Job state is stored durably in PostgreSQL;
    queued rows survive a restart and interrupted runs are failed during
    startup recovery. Throughput is bounded by one service process. The
    `ScanJobManager` exposes `submit`, `cancel`, and `recover_stale`,
    allowing a future move to a broker.
2.  **Elevated collection:** the measured scan was non-elevated. TPM and
    access-control collectors reported unavailable, and their controls
    correctly returned `unknown`. An elevated run is needed to exercise
    those collectors.
3.  **Windows update source:** patch state comes from `Get-HotFix`,
    which may miss updates delivered outside the Windows Update
    catalogue. The collector records its source. The Windows Update
    Agent API is a possible future improvement.
4.  **Symmetric evidence authenticity:** HMAC uses a shared key.
    Non-repudiation would require an asymmetric signature and a trusted
    timestamping approach such as RFC 3161 timestamps.
5.  **Process-local rate limiter:** the rate limiter is appropriate for
    a single-node deployment. A multi-instance deployment would need a
    shared store.
6.  **Login limiter:** account lockout is database-backed, but the login
    limiter is not.
7.  **Historical SQLite files:** `backend/secureconfigai.db` and
    `test_secureconfigai.db` are preserved as historical data. They are
    gitignored and excluded from the release archive; the application
    does not use them as its normal database.

These limitations are documented to make the system's current boundaries
clear and to identify future engineering work.

------------------------------------------------------------------------

## Release Hygiene

The release builder uses an allow-list to copy approved project files
into a staging directory. It refuses forbidden artifacts, scans the
staged tree for credentials, and writes a `MANIFEST.sha256` file.

The release process excludes, among other things:

-   `.env` files and secrets.
-   Database files.
-   Python virtual environments.
-   `node_modules`.
-   Frontend build output such as `dist`.
-   Caches.
-   Generated scanner output and evidence files.

`.gitignore` provides an additional safeguard, but it is not the only
release-protection mechanism.

Before publishing or sharing a release, run:

``` powershell
python scripts/scan_secrets.py
python scripts/build_release.py
```

Review the generated manifest and release contents before distribution.

------------------------------------------------------------------------

## Documentation

Additional project documentation includes:

-   [`SCORING_METHODOLOGY.md`](SCORING_METHODOLOGY.md) --- scoring and
    risk methodology.
-   [`SECURITY_MODEL.md`](SECURITY_MODEL.md) --- security design and
    platform security posture.
-   [`docs/API_CONTRACT.md`](docs/API_CONTRACT.md) --- API contract.
-   [`docs/SCANNER_OUTPUT_SPEC.md`](docs/SCANNER_OUTPUT_SPEC.md) ---
    Scanner output specification.
-   [`docs/PERFORMANCE.md`](docs/PERFORMANCE.md) --- performance
    measurements and conditions.
-   [`docs/V4_RELEASE_NOTES.txt`](docs/V4_RELEASE_NOTES.txt) --- V4
    release summary.
-   [`TROUBLESHOOTING.md`](TROUBLESHOOTING.md) --- troubleshooting
    guidance, if present in the repository.

------------------------------------------------------------------------

## License

MIT License --- see [`LICENSE`](LICENSE).

Before public distribution, confirm the licensing requirements with the
project authors and the awarding institution.
