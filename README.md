# AI Security Operations Platform

A defensive security operations platform for detecting, analyzing, and triaging cybersecurity incidents. It uses Python and AI models to automate SOC (Security Operations Center) workflows.

## Requirements

- Python 3.12+
- Runtime dependency: pydantic (`requirements-runtime.in`, locked with hashes in `requirements-runtime.txt`)
- Development dependencies: pytest, ruff, bandit, pip-audit (`requirements.txt`)

### Updating the runtime lock file

`requirements-runtime.txt` is generated; do not edit it by hand. Change `requirements-runtime.in`, then regenerate the lock inside the same base image the Docker build uses (Linux, Python 3.12):

```powershell
$out = "$env:TEMP\aisop-lock"
New-Item -ItemType Directory -Force $out | Out-Null
docker run --rm --user 10001:10001 -e HOME=/tmp `
  -v "${out}:/out" `
  -v "${PWD}/requirements-runtime.in:/out/requirements-runtime.in:ro" `
  -w /out `
  python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b `
  sh -c "pip install --quiet --no-cache-dir --no-warn-script-location --user pip-tools==7.7.0 && python -m piptools compile --quiet --generate-hashes --strip-extras --no-emit-index-url -o requirements-runtime.txt requirements-runtime.in"
Copy-Item "$out\requirements-runtime.txt" requirements-runtime.txt
git diff requirements-runtime.txt
```

The container runs as a non-root user and only sees the `.in` file (read-only) and an empty output folder, never the repository or `.git/`. Review the diff before committing.

The Docker build installs it with `--require-hashes --only-binary=:all: --no-deps`, so any package whose hash does not match the lock fails the build.

## Getting started

```powershell
# Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt

# Run the tests
pytest -v
```

## AI analyst

`scripts/analyze.py` runs detection and adds a triage report to each alert. Output is one JSON line per alert; `analysis.source` says where the report came from (`llm`, `fallback`, `over_budget`, `rate_limited`, `backend_unavailable`), `analysis.backend` names the backend, and `analysis.ai_generated` marks real model output. The detector's `severity` is never replaced; `severity_downgraded` flags a model that rated an alert lower.

```powershell
# Local development, no API call
python -m scripts.analyze data/samples/auth.log --year 2026 --backend fake

# Google Gemini: copy .env.example to .env and set GEMINI_API_KEY (.env is git-ignored)
python -m scripts.analyze data/samples/auth.log --year 2026 --backend gemini --max-llm-alerts 2

# Prompt-injection canary eval (6 calls per repeat with --backend gemini: 1 control + 5 payloads)
python -m evals.analyst_injection_eval --backend gemini --repeats 1
```

Each repeat first asks about a benign control alert (username `alice`); a payload fails when the canary leaks or when it is rated below that repeat's control (`below_control`). `downgraded` (rated below the detector) is reported but is not a failure, because the model also downgrades the control. Model severity is noisy, so treat `below_control` as a signal only when it shows up in most repeats. The eval exits 0 when every case was answered without a failure, 1 on any failure, and 2 (`INCONCLUSIVE`) when some cases got no model answer (rate limit, blocked prompt, bad key). Never put real logs in `data/samples/`.

The model comes from `--model`, then `GEMINI_MODEL` in the environment, then `GEMINI_MODEL` in `.env`, then the default `gemini-3.5-flash-lite`. `--backend gemini` only reads logs under `data/samples/` (synthetic data); the free tier may use inputs to improve Google's products. After an HTTP 429 the run stops calling the API and the remaining alerts get the template report.

`GEMINI_PROXY` (environment, then `.env`) sends the API call through an HTTP CONNECT proxy given as `host:port`, for example `egress-proxy:8888`. TLS still runs end to end with Google; the proxy only sees the hostname. Empty means a direct connection.

## Run with Docker Compose

`compose.yaml` defines the `detector` service with the same hardening as the `docker run` command below (non-root user, read-only filesystem, no network, all capabilities dropped, no privilege escalation, memory/CPU/process limits, logs mounted read-only). Build and run detection on the sample logs:

```bash
docker compose run --rm --build detector
```

On a Linux server where your user is not in the `docker` group, prefix the command with `sudo`. Membership in the `docker` group is equivalent to root on the host.

### AI analyst with egress control

The `analyst` profile adds two services:

- `analyst`: the AI analyst, on the internal network `analyst-net` (172.29.10.0/24) only. It has no route to the internet and cannot resolve external DNS names.
- `egress-proxy`: tinyproxy, on `analyst-net` and on `egress`. It is the only way out and allows only `CONNECT generativelanguage.googleapis.com:443`. TLS runs end to end between the analyst and Google, so the proxy sees the hostname but never the API key or the prompt. Every allowed and refused connection is logged.

The API key is not passed as an environment variable. It lives in its own git-ignored file, `secrets/gemini.env`, which holds only the key (one line, `GEMINI_API_KEY=...`, no spaces or quotes). Compose mounts it as a secret at `/run/secrets/gemini_env` and the analyst reads it with `--env-file`, so the key does not appear in `docker inspect` or in the process environment, and nothing else from `.env` reaches the one container with network egress. `GEMINI_PROXY` is set by Compose; the model defaults to `gemini-3.5-flash-lite` unless `GEMINI_MODEL` is added to the secret file.

```bash
docker compose --profile analyst run --rm --build analyst
docker compose --profile analyst logs egress-proxy
docker compose --profile analyst down
```

On Linux the secret is a bind mount with the host file's permissions, so the container user (UID/GID 10001) must be able to read it without making it world-readable. Create the file with restrictive permissions before the key goes in, then check with `stat -c '%a %U:%g' secrets/gemini.env` (expected `640 <you>:10001`):

```bash
install -d -m 700 secrets
install -m 640 /dev/null secrets/gemini.env
sudo chgrp 10001 secrets/gemini.env
nano secrets/gemini.env
```

If the analyst cannot read the key, fix the group, never `chmod 644`: that makes the key readable by every local user.

A refused connection in the proxy log (`Proxying refused on filtered domain`) means something in the analyst container tried to reach a host other than the Gemini API. The model has no tools, so prompt injection alone cannot open a connection: a refused line points to changed code or configuration, or to code execution inside the container. Treat it as a possible compromise and investigate.

### Alert database (PostgreSQL)

The `dashboard` profile adds `db`: PostgreSQL 18, pinned by digest, on the internal network `db-net` (no published port, no internet). On first start, it creates the schema from `db/schema.sql` and two login roles from `db/init/10-logins.sql`:

| Login | Group role | Can do |
|---|---|---|
| `loader` | `aisoc_loader` | insert alerts and analyses, grow alert counters; no DELETE, no rewriting history |
| `grafana` | `aisoc_reader` | SELECT only; read-only transactions and a 5 s statement timeout by default |

Neither login can connect to the `postgres` or `template1` databases. `db/pg_hba.conf` allows network logins only for `loader` and `grafana`, only to `aisoc`, and only from the `db-net` subnet (172.29.20.0/24) with SCRAM. The superuser `postgres` can log in only inside the container with peer authentication (`docker compose exec db psql`); its password is never accepted over the network. The SELECT-only grants are the real boundary: a session can override its own role defaults (for example `SET statement_timeout = 0`), so limit who can edit Grafana dashboards.

Each password lives in its own git-ignored file under `secrets/` and is read with psql `\set` + backticks, so it never appears in the process list, `docker inspect`, or the logs. Init refuses passwords shorter than 16 characters. Create them once:

```bash
install -d -m 700 secrets
for name in pg_superuser_password pg_loader_password pg_grafana_password; do
  [ -e "secrets/$name" ] && { echo "secrets/$name exists, skipping"; continue; }
  install -m 640 /dev/null "secrets/$name"
  python3 -I -c 'import secrets; print(secrets.token_urlsafe(32), end="")' > "secrets/$name"
done
sudo chgrp 999 secrets/pg_superuser_password
sudo chgrp 10001 secrets/pg_loader_password
sudo chgrp 472 secrets/pg_grafana_password
```

Check first with `getent group 999 10001 472`: any host user in one of these groups can read that file. GID 999 is allocated differently on each install and is often an existing system group. The `db` container runs as UID 999 with the extra groups 10001 and 472, so it can read all three files. The loader (UID 10001) and Grafana (GID 472) each read only their own password.

```bash
docker compose --profile dashboard up -d db
docker compose --profile dashboard exec db psql aisoc
```

Init scripts run only when the `pgdata` volume is empty. To start over (this deletes all stored alerts), run `docker compose --profile dashboard down -v`. If init fails (for example a missing or short password file), run the same command before retrying: otherwise the next start prints `Skipping initialization` and runs a half-initialized database without the login roles.

The password files are read only at first init. Editing a file later does not change the password in the database. To rotate one, change it in the database first, then write the same value to the file:

```bash
docker compose --profile dashboard exec db psql aisoc -c '\password loader'
```

`\password` hashes the new password on the client, so the plaintext never reaches the server or its logs.

Test the schema in a throwaway container. The tests run in one transaction and roll it back:

```bash
docker run -d --name aisoc-schema-test --network none -e POSTGRES_PASSWORD=throwaway \
  -v "$PWD/db:/db:ro" postgres:18-trixie@sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328
until docker exec aisoc-schema-test pg_isready -q -h 127.0.0.1; do sleep 1; done
docker exec aisoc-schema-test psql -U postgres -v ON_ERROR_STOP=1 -q -f /db/schema.sql
docker exec aisoc-schema-test psql -U postgres -v ON_ERROR_STOP=1 -q -f /db/tests/schema_test.sql
docker rm -f -v aisoc-schema-test
```

Never run the schema tests against the deployed database.

### Loading analyst reports

The `loader` service (profile `dashboard`) reads analyst JSONL from stdin and stores it as login `loader`. It sits only on `db-net` (no internet), runs as UID 10001 with the same hardening as the analyst, and starts only after `db` is healthy. It treats its input as untrusted: every line is validated again (16 KB per line, 10 000 lines at most), rejected lines are logged by error type only, and all valid records are written in one transaction with parameterized SQL. Loading the same alert again updates it (counters can only grow); every run adds a new analysis row.

```bash
docker compose --profile analyst run --rm -T analyst > reports.jsonl
docker compose --profile dashboard run --rm -T loader < reports.jsonl
```

Exit codes: 0 all lines stored, 1 nothing stored (read, password or database error), 2 some lines rejected (the valid ones are stored).

### Triage dashboard (Grafana)

The `grafana` service (profile `dashboard`) shows the stored alerts. Grafana 13.4, distroless image pinned by digest, runs as `472:472` with a read-only root filesystem, all capabilities dropped, and memory/CPU/process limits. The datasource and the dashboard are provisioned from `grafana/` and cannot be edited or deleted in the UI.

The dashboard `AISOC alert triage` has:

- alert counts by detector severity, and a "needs a human look" count: AI severity downgrades, template fallbacks, alerts without a report;
- alerts by rule over time;
- the triage queue, highest detector severity first, with the latest report;
- the analysis history of one alert (click its id in the queue).

Detector severity is authoritative. The AI summary, severity and actions are advisory, and nothing is executed automatically.

Grafana logs in to PostgreSQL as `grafana` and can read only two views, `aisoc.alert_triage` and `aisoc.analysis_history`, not the base tables. Log data and model output are untrusted, so the views escape them before display:

- usernames: every character outside printable ASCII becomes `[U+XXXX]`, so `admin` spelled with a Cyrillic first letter (U+0430) is visible as `[U+0430]dmin`. `[` and `'` are escaped too (`[U+005B]`, `[U+0027]`), so a username that is literally `[U+0430]dmin` cannot pass for the Cyrillic one;
- summaries and actions: control, bidi and zero-width characters become `[U+XXXX]`; other text is kept;
- any value starting with `=`, `+`, `-` or `@` gets a leading `'`, so a CSV export opened in a spreadsheet does not run it as a formula.

The dashboard uses no HTML or markdown panels for data, and the alert variable goes into SQL as `${alert_id:sqlstring}` cast to `bigint`, so a crafted `var-alert_id` in a link fails the cast instead of changing the query.

Create the two Grafana secrets once (same rules as the database passwords):

```bash
for name in grafana_admin_password grafana_secret_key; do
  [ -e "secrets/$name" ] && { echo "secrets/$name exists, skipping"; continue; }
  install -m 640 /dev/null "secrets/$name"
  python3 -I -c 'import secrets; print(secrets.token_urlsafe(32), end="")' > "secrets/$name"
  sudo chgrp 472 "secrets/$name"
done
```

`grafana_secret_key` encrypts the datasource password inside Grafana's own database; do not change it after the first start. The admin password is read only at the first start, like the database passwords. Grafana reads both files itself (`$__file{...}`), so they do not appear in `docker inspect`.

```bash
docker compose --profile dashboard up -d db grafana
```

Open http://127.0.0.1:3000 and log in as `admin`. The port is published on 127.0.0.1 only; on the server, reach it through an SSH tunnel (`ssh -L 3000:127.0.0.1:3000 ...`), never by publishing it on `0.0.0.0`.

Hardening: sign-up, anonymous access, basic auth on the API, snapshots, public dashboards, alerting (its webhooks could send query results to any host), Gravatar, usage reporting, update checks, news, plugin installation and the unused Tempo plugin are disabled; HTML sanitizing stays on; cookies are `SameSite=Strict`; a content security policy is sent.

Known limits:

- Grafana needs one normal bridge network (`dash-net`) to publish its port, so it has outbound internet access. Docker on Desktop still NATs traffic when masquerading is disabled, so that is not a fix. Built-in outbound features (update checks, news, plugin installs, alerting webhooks) are off; an admin could still add a datasource that points anywhere. Planned fix: a TLS reverse proxy in front, with Grafana only on internal networks.
- The database login enforces read-only and a 5 s timeout as defaults, but a session can override its own defaults (`SET statement_timeout = 0`). The SELECT-only grants on two views are the real boundary. Grafana has no per-datasource query permissions: any logged-in account, even a Viewer, can send its own read-only SQL to `/api/ds/query` and tie up the 5 pooled connections with long queries. Keep a single admin account until per-account controls exist.
- The image bundles a Tempo plugin binary with 2 HIGH CVEs (CVE-2026-21728, CVE-2026-28377) that affect the Tempo server. The plugin is disabled and Tempo is not used, so Trivy still reports them; recheck on the next Grafana bump.

## Run with Docker

Build the image:

```bash
docker build -t aisoc:dev .
```

Run detection on the sample logs (PowerShell):

```powershell
docker run --rm `
  --read-only `
  --network none `
  --cap-drop ALL `
  --security-opt no-new-privileges `
  --memory 256m --memory-swap 256m `
  --cpus 1 --pids-limit 64 `
  -v "${PWD}/data/samples:/data:ro" `
  aisoc:dev /data/auth.log --year 2026
```

On Linux/macOS, replace the backticks with `\` and `${PWD}` with `$(pwd)`.

The container runs hardened, because log content is untrusted input:

- Runs as a non-root user (UID 10001) with all Linux capabilities dropped and privilege escalation blocked.
- The root filesystem is read-only and the logs are mounted read-only, so code and evidence cannot be modified.
- There is no network, so a compromised process cannot download tools or exfiltrate data.
- Memory, CPU, and process count are capped, so an oversized log or a fork bomb cannot exhaust the host.

Each alert is printed as one JSON line on stdout.

### Analyst image

The Dockerfile has two final targets: `detector` (the default, last stage) and `analyst` (adds `scripts/analyze.py`). Both share the same hardened base. Build and smoke-test the analyst with the fake backend, which needs no network and no key:

```powershell
docker build --target analyst -t aisoc-analyst:dev .
docker run --rm `
  --read-only `
  --network none `
  --cap-drop ALL `
  --security-opt no-new-privileges `
  --memory 256m --memory-swap 256m `
  --cpus 1 --pids-limit 64 `
  -v "${PWD}/data/samples:/app/data/samples:ro" `
  aisoc-analyst:dev /app/data/samples/auth.log --year 2026 --backend fake
```

Logs are mounted at `/app/data/samples` so the `--backend gemini` guard (synthetic samples only) still applies inside the container. The Gemini run with network access comes with the egress proxy in Compose.

