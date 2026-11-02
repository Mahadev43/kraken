# Kraken Security Center — Phase 1

Phase 1 adds a localhost-first Fastify backend to the original Kraken CLI, a shared Zod contract package, a typed registry for the original calculator and Nmap capabilities, and persistent SQLite execution history. The original CLI remains in `tool/`; its Ollama URL, model and approved discovery subnet can now be configured with environment variables while retaining the original defaults.

## Requirements

- Node.js 20+ (Node 22 recommended)
- npm
- Nmap for network scanning (optional for starting the API)
- A local Ollama server for AI features (optional; the health endpoint reports its actual availability)
- Native build prerequisites required by `better-sqlite3` if a prebuilt binary is unavailable

No Docker, MCP, cloud AI, automatic model downloads, root execution, or automated remediation is used.

## Install and configure

```bash
npm install
cp .env.example .env
# Edit .env if required; keep HOST=127.0.0.1 unless you intentionally configure a trusted interface.
npm run build
```

`OLLAMA_URL` defaults to `http://127.0.0.1:11434`, `OLLAMA_MODEL` defaults to the original `qwen2.5:7b`, and `APPROVED_SUBNET` defaults to the original `192.168.31.0/24`. Kraken does not pull or switch models. `DATABASE_PATH` defaults to `./data/kraken.sqlite`. Configuration is validated at API startup. The API listens on `127.0.0.1:8787` by default.

## Run

```bash
npm run dev:api
# or, after building:
npm run start -w @kraken/api
```

Original CLI:

```bash
cd tool && npm install && npm run dev
```

The CLI still asks for interactive approval before network scans. Arithmetic expressions use a strict parser (no `eval`/`Function`) and deterministic calculation requests bypass the model. Nmap scans request XML output and only report port states parsed from a complete successful XML document; failed, timed-out, truncated, or malformed output is not presented as verified findings. API network-scan requests require `approved: true`, are revalidated server-side, and are restricted to localhost/private IPv4 for host scans or exactly the configured subnet for discovery. Do not expose the unauthenticated API to an untrusted network.

## API routes

- `GET /api/health` — database, Ollama reachability/model availability, Nmap availability, uptime and version. It does not run a model generation request.
- `GET /api/tools` — only implemented registry tools and metadata.
- `POST /api/tools/:toolId/run` — validated calculator or approved Nmap operation. Unknown tools and extra fields are rejected.
- `GET /api/history?limit=20&offset=0&toolId=calculator&status=success` — bounded, paginated execution history.
- `GET /api/history/:id` — one saved execution record.

Example calculator call:

```bash
curl -sS -X POST http://127.0.0.1:8787/api/tools/calculator/run \
  -H 'content-type: application/json' \
  -d '{"arguments":{"a":2,"b":3}}'
```

Example local Nmap call (executes a real scan if Nmap is installed):

```bash
curl -sS -X POST http://127.0.0.1:8787/api/tools/nmap-tcp/run \
  -H 'content-type: application/json' \
  -d '{"arguments":{"target":"127.0.0.1","approved":true}}'
```

## Tests and checks

```bash
npm run check
npm run build
npm test
```

The API tests use a temporary SQLite database and mocked Nmap XML fixtures; they do not run network scans against any target and do not require Ollama. The CLI tests exercise arithmetic parsing, call deduplication/limits, target validation, and mocked Nmap XML parsing. Nmap integration availability depends on whether `nmap` is installed. The original CLI uses the same default model and endpoint; set `OLLAMA_URL`, `OLLAMA_MODEL`, and `APPROVED_SUBNET` in its environment when needed.

## Verified timeout and output limits

- CLI Ollama chat request: 120 seconds.
- CLI Nmap TCP scan: 30 seconds; service scan and subnet discovery: 60 seconds. Nmap output is capped at 12,000 bytes and stderr at 3,000 bytes.
- API Ollama health check: 1.8 seconds; Nmap version check: 3 seconds.
- API Nmap TCP scan: 30 seconds; service scan and subnet discovery: 60 seconds. Command stdout is capped at 12,000 bytes and stderr at 4,000 bytes. The API request timeout is 65 seconds.
- Nmap subprocesses receive SIGTERM on timeout/overflow, with a delayed SIGKILL fallback.

## Scope and limitations

Phase 1 only. The registry includes calculator and the original Nmap TCP, service-detection and approved-subnet discovery operations. Other security utilities are intentionally not registered as executable tools in this phase. The API has no user authentication; localhost binding is therefore important. `approved: true` records explicit approval by the API caller, but it is not a cryptographic authorization mechanism. Database history is local and has no retention cleanup in this phase. No frontend, scheduler, continuous monitoring, firewall modification, file quarantine, or remediation is included.
