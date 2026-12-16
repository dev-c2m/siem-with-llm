# Installation

English | [한국어](ko/install.md)

There are two ways to install: with Python, or with Docker. Either way, you provide the LLM server yourself.

## LLM server requirements

siem-with-llm does not install or start an LLM server. It only takes the server's address. The server must meet these conditions.

- **OpenAI-compatible API:** `POST <address>/v1/chat/completions`
- **It returns logprobs:** it must honor `logprobs: true` and `top_logprobs` (default 20) in the request. siem-with-llm reads the probabilities of "Yes" and "No", not text written by the model. A server or API that does not return probabilities cannot be used
- **Reasoning (thinking) mode is off:** with it on, the model starts with its reasoning instead of Yes/No, and the probabilities cannot be read
- **Concurrency:** `llm.concurrency: auto` in the config reads the slot count from the llama.cpp server's `/props`. For other servers it uses 4, so set the right number for your server

### Server status

| Server | Status |
|---|---|
| llama.cpp (`llama-server`) | The server used for the measurements. Newer builds are faster: going from b12359 to b13335 made prompt reading about 28% faster on the same PC |
| Ollama, MLX (`mlx_lm.server`), vLLM | Known to support logprobs, but not checked with this tool. Check with `siem-with-llm check` first |
| LM Studio | From public sources (2026-12), its chat completions appear not to return candidate token probabilities (`top_logprobs`), so it likely cannot be used. Not checked directly |

Which model and server were measured is in [benchmarks](benchmarks.md).

## Install with Python

Python 3.10 or newer is required. The only dependency is PyYAML.

Linux / macOS:

```bash
git clone https://github.com/dev-c2m/siem-with-llm.git
cd siem-with-llm
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

Windows (PowerShell):

```powershell
git clone https://github.com/dev-c2m/siem-with-llm.git
cd siem-with-llm
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install .
```

The question packs and mapping files live in the repository, so installing from PyPI (`pip install siem-with-llm`) is not supported. Clone the repository and install from it.

### Create the config file

```bash
cp config.example.yaml config.yaml
```

Change at least these two. Everything else is in [configuration](configuration.md).

- `llm.base_url`: the LLM server address (the environment variable `SIEM_WITH_LLM_URL` wins if set)
- `sources`: which SIEMs send alerts. For Wazuh, uncomment the `wazuh: mappings/wazuh.yaml` line

Secrets (API keys, passwords) never go in the config file. Put them in environment variables.

| Environment variable | Use |
|---|---|
| `SIEM_WITH_LLM_URL` | LLM server address. Wins over `llm.base_url` in the config |
| `SIEM_WITH_LLM_API_KEY` | When the LLM server needs an API key |
| `SIEM_WITH_LLM_INGEST_KEY` | API key for receiving alerts. Required when `service.host` is not loopback |
| `SIEM_WITH_LLM_INDEXER_PASSWORD` | When writing verdicts to the Wazuh indexer (the `wazuh_indexer` output) |

The names can be changed with `api_key_env` and `password_env` in the config.

### Run

```bash
siem-with-llm serve --config config.yaml
```

By default it receives alerts on `http://127.0.0.1:8787`. To stop it, press Ctrl+C (or send SIGTERM from a service manager). Alerts that were being judged are judged after the next start.

## Docker

The image contains only the siem-with-llm service, not an LLM server. Run these from the repository root.

Linux / macOS:

```bash
export SIEM_WITH_LLM_URL=http://host.docker.internal:8080
export SIEM_WITH_LLM_INGEST_KEY='<a long random key>'
docker compose -f deploy/docker/compose.yaml up -d --build
```

Windows (PowerShell):

```powershell
$env:SIEM_WITH_LLM_URL = "http://host.docker.internal:8080"
$env:SIEM_WITH_LLM_INGEST_KEY = "<a long random key>"
docker compose -f deploy/docker/compose.yaml up -d --build
```

- **LLM server address:** inside the container, `127.0.0.1` is the container itself. An LLM server running outside the container on the same PC is reached as `host.docker.internal` (the Compose file makes this name work on Linux too). For an LLM on another server, use its address
- **The ingest key is required,** because inside the container the service listens on `0.0.0.0`. Compose refuses to start without the key or the LLM address
- **Port:** published only on the host's `127.0.0.1:8787`. If a SIEM on another server must send alerts, change `ports` in `compose.yaml`
- **Data:** the judgment database (`siem-with-llm.db`) and the JSONL output (`judgments.jsonl`) stay in `/data` on the `siem-data` volume
- **Default config:** `/app/config.yaml` in the image receives two sources, `generic` and `wazuh`, and writes only JSONL
- **Your own config:** uncomment the `./my-config.yaml:/app/config.yaml:ro` line in `compose.yaml` and create `deploy/docker/my-config.yaml`. Relative paths in the config are relative to `/app` (`question_packs/web.yaml`, `mappings/wazuh.yaml`). Keep the database and output paths under `/data/`
- To write verdicts to the Wazuh indexer, also mount the indexer CA certificate file into the container (`ca_cert`) and set `SIEM_WITH_LLM_INDEXER_PASSWORD`

## Check the install

```bash
siem-with-llm check --config config.yaml
```

It checks, one by one, the config file, the question pack, mapping and block-exempt files, the ingest key conditions, the LLM connection and logprobs, and (if configured) the Wazuh indexer login, search and write permissions, and shows each as `OK` / `WARN` / `FAIL` / `SKIP`. If anything is `FAIL`, the exit code is 1. The last line gives the number of warnings.

With Docker:

```bash
docker compose -f deploy/docker/compose.yaml exec siem-with-llm siem-with-llm check --config /app/config.yaml
```

Judge the 12 example alerts (the LLM server must be running):

```bash
siem-with-llm judge --config config.yaml --input datasets/synthetic-web.jsonl
```

Each alert gives one JSON line (verdict, probabilities, reason). To see whether the service is up:

```bash
curl http://127.0.0.1:8787/healthz
```

`{"status": "ok", "pending": 0}` means it is fine. If something is wrong, you get HTTP 503 and a `problems` list.

## Windows note

On Windows, the service takes the listening port exclusively (SO_EXCLUSIVEADDRUSE). No other process can take over the same port, and if the port is already in use, the start fails.
