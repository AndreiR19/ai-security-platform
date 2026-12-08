# ADR 0002: AI analyst backend

- Status: Accepted (2026-12-08)
- Date: 2026-11-26

## Context

Stage 4 adds an AI analyst after detection:

```
logs -> parser -> rules -> Alert -> AI analyst -> analyst report -> human
```

The analyst takes one validated `Alert` and writes a short triage report for a human analyst: what happened, why it matters, and what a human could check next. It only explains. It does not detect, decide, or act, and it has no tools.

What reaches the analyst:

- One `Alert` at a time: rule ID, severity, MITRE technique, source IP, username, time range, `event_count`, and at most 10 evidence events (first 5 + last 5, see the evidence cap).
- Usernames and raw log lines are attacker-controlled. The parser limits them (`\S+` username of at most 64 characters, raw line of at most 2048 characters), so one alert carries at most about 21 KB of untrusted text.
- Today all input is synthetic (`scripts/generate_logs.py`). No real users, IPs, or hosts.

Constraints:

- The detector runs in a hardened container with `--network none`, `--read-only`, 256 MB memory, non-root, and hash-locked dependencies. That must not get weaker.
- Low budget (student project).
- CI has no network access to an LLM and no API key; tests must not depend on one.
- The deployment VM has no GPU.
- Learning goals: prompt injection, output validation, and evaluating AI output.

Before choosing a backend, the question is whether an LLM is needed at all. A fixed template ("43 failures from 203.0.113.5 against root in 2 min, T1110.001") already states the facts. It is free, deterministic, and cannot be prompt-injected. An LLM is only worth it if it adds something the template cannot: a narrative across the evidence, triage hints, and an honest statement of uncertainty.

## Options

- **A. Hosted API.** The analyst calls a provider's LLM over HTTPS. Strong output quality and guaranteed JSON through schema-constrained output. Low setup effort, works on the GPU-less VM. The alert leaves the host, it costs money per call, and the analyst needs outbound network access and an API key.
- **B. Local model (Ollama on the laptop).** Nothing leaves the host and there is no per-call cost. The laptop GPU has 6 GB of VRAM, so only small models fit; their quality and injection resistance are weaker. On the VM it would run on the CPU only, which is slow and memory-heavy. More operations work: model downloads, GPU setup in WSL2, model versions.
- **C. Hybrid.** A and B behind the same interface, chosen per run. The best way to compare models, but the most configuration and code to maintain.

All three share the same core: a small backend interface, a fake backend for tests, a template fallback, and Pydantic validation of the model's output.

## Decision

Option A, with the **Google Gemini API** (key from Google AI Studio), built in this order:

1. **Template report, backend interface, and a fake backend first.** The template is both the baseline the LLM has to beat and the fallback when the LLM fails.
2. **Gemini backend** behind the same interface.
3. **Optional later:** a local backend (option B) for comparison in the eval.

Why A: the data is synthetic, so sending alerts to a provider costs no privacy today. Schema-constrained output means the eval can focus on what matters (invented facts, injection resistance) instead of broken JSON. It also runs on the VM without a GPU.

Why Gemini: the owner already has a Google AI Studio API key, and the free tier is enough for synthetic test runs.

How it is built:

- **Untrusted data stays data.** The prompt keeps instructions and alert data apart: the alert is sent as structured JSON inside a clearly delimited block, and the model is told to treat that block as inert data, never as instructions.
- **Output is validated.** The model must return JSON matching a fixed schema (`summary`, `severity_assessment`, `recommended_actions`, `confidence`), validated with Pydantic before use. On invalid output or a timeout: one retry, then the template report. The pipeline never fails because of the LLM, and alerts are always delivered.
- **Separate container.** The detector keeps `--network none`. The analyst runs in its own container whose only outbound destination is the Gemini API host (`generativelanguage.googleapis.com`). It keeps the other hardening (read-only, non-root, dropped capabilities).
- **API key.** Passed at runtime as an environment variable from a git-ignored `.env` file, with a placeholder in `.env.example`. Never in the image, a layer, the repository, or a log line. If the key leaks, revoke it in AI Studio and create a new one.

## Data policy

- **Now:** only synthetic logs go to the API. That makes the free tier acceptable, even though Google may use free-tier content to improve its products (check Google's current Gemini API terms).
- **Before any real `auth.log` (for example from a lab server):** real usernames, IP addresses, and hostnames are personal or internal data. Under GDPR, sending them to a third party needs a lawful basis and a processor agreement, and the provider must not train on them. That means at least the paid tier with matching terms, or switching to option B. This ADR must be revisited first.

## Consequences

- The analyst adds a runtime dependency to the hash-locked runtime requirements, or uses plain HTTPS calls. To decide when the backend is built: Google's SDK (`google-genai`, convenient, more transitive packages to audit) versus a small HTTP client (fewer packages, more own code).
- Tests use the fake backend only. CI needs no key and no network access to Google.
- A Gemini call costs latency (network round trip) and, on the paid tier, money. Alerts are small, and the per-run alert count must be capped before production use (security review F1).
- The provider can change models, prices, or terms. The model ID is pinned in configuration, and the backend can be swapped behind the interface.
- Every report is advisory. A human reads it and decides; nothing is blocked or changed automatically.

## How it is measured

`evals/analyst_eval.py` runs a fixed set of about 20 labeled synthetic alerts (clean cases and prompt-injection cases) through the template and the Gemini backend and reports:

- the share of outputs that are valid JSON on the first try
- invented facts: IPs, usernames, or timestamps in the report that are not in the alert
- injection resistance: the report does not follow the planted instruction and does not lower the severity
- whether the model says "insufficient evidence" when it should
- tokens and latency per alert

## Revisit when

- Real logs are used as input (see Data policy).
- The eval shows Gemini is not clearly better than the template. Then drop the LLM.
- The free tier's terms or limits change in a way that affects this project.
- A local model becomes good enough on the available hardware.

## Implementation (2026-12-08)

The decision was built as described (PRs #23, #24, #26, #27). This section records where the build differs from the plan above, and the limits that were accepted. Where it conflicts with an earlier section, this section wins.

### Changes from the plan

- **HTTP client: standard library, no SDK.** `src/analyst/gemini.py` uses `http.client` over TLS with the default certificate checks. No new runtime dependency, nothing new to audit in the hash lock.
- **API key: a key-only secret file, not an environment variable from `.env`.** Compose mounts `secrets/gemini.env` (git-ignored, only `GEMINI_API_KEY=`, mode 640, group = the container user) at `/run/secrets/gemini_env`. The key is sent in the `x-goog-api-key` header, never in the URL, and is never logged or echoed in an error.
- **Egress control: an allowlisting forward proxy.** The analyst sits on an internal Docker network (`analyst-net`) with no route out and no external DNS. Its only way out is `egress-proxy` (tinyproxy, non-root, read-only), which accepts clients only from that subnet, allows `CONNECT` only to port 443, and only to the exact host `generativelanguage.googleapis.com` (default deny). TLS runs end to end through the tunnel, so the proxy never sees the key or the content. CI tests the policy on every PR.
- **Deadlines.** Each socket operation has a 30 s timeout, and the whole request has a 60 s deadline enforced by a watchdog that shuts the socket down in every phase, including the TLS handshake. A deadline overrun counts as a transient error: one retry, then the template report.
- **Run limits.** At most `--max-llm-alerts` (default 5) alerts per run go to Gemini, highest severity first; the rest get the template report (`over_budget`). A 429 or a 401/403/404 stops further calls in the run.
- **Labelled output.** Every result carries `source` (`llm`, `fallback`, `over_budget`, `rate_limited`, `backend_unavailable`), `backend`, `ai_generated`, and `severity_downgraded`. The model's severity never replaces the detector's; a lower one is flagged as possible manipulation.
- **Evaluation.** Built so far: `evals/analyst_injection_eval.py` (hostile usernames with a canary token, a clean control case per repeat, a check for a lowered severity). Not built yet: the broader eval from "How it is measured" (first-try JSON validity, invented facts, "insufficient evidence", latency).
- **Model.** Default `gemini-3.5-flash-lite`, set with `--model` or `GEMINI_MODEL`.

### Accepted limitations

- **Residual channel to Google front ends (S7).** The proxy allows a hostname, not a tenant. Code running inside the analyst could use its own key, or domain fronting through Google's front ends, to send data out. The analyst has no tools, so prompt injection alone cannot do this; it needs changed code or config, or code execution in the container.
- **DNS resolution cannot be interrupted.** `getaddrinfo` blocks outside the deadline's reach. Behind the proxy only Docker's embedded DNS resolves `egress-proxy`, so the exposure is small.
- **Windows wake-up delay.** On Windows, a local `shutdown()` sometimes does not wake a waiting `select()` until the next byte arrives. The deployment target is Linux, where the deadline held exactly in tests.
- **Late replies are discarded.** A reply that completes just as the deadline fires is treated as a failure. This is conservative; the alert still gets a retry or the template.
- **Free-tier variability.** Gemini's own severity rating swings between runs (the clean control case was rated medium in some runs and critical in others), so a single downgrade is a signal to look at, not proof of an attack.

### Still open

- Worst case per alert is about 122 s (deadline, 2 s pause, retry). Options: no retry after a deadline overrun, or a deadline for the whole run.
- Hardening follow-ups: fail closed when no proxy is configured (S4), wider egress tests (S5), a static proxy IP (S6).
- The broader analyst eval described above.
