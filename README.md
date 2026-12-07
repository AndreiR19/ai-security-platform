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

