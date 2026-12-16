# Changelog

## 0.1.0

First public release.

### Judging

- Each alert gets Yes/No questions, and only the probability of "Yes" is read from the LLM's logprobs; the model writes no text
- Question pack `web` version 3 for web attack alerts: `attack`, `success`, `failed`, `benign`. All questions of an alert go in one request (`llm.batch_questions`)
- Fixed verdict rules turn the probabilities, the status code and device blocks into one verdict: `tp_success_suspect`, `tp_failed`, `fp`, `uncertain`, `block_exempt_check`, `unjudged`. Each verdict carries the rule that applied and a one-line reason
- `fp` only when P(attack) ≤ 0.05, the response is 4xx (except 499) and no device blocked the request
- Block-exempt IP list: blocks and attacks from those IPs always go to a person

### Service

- HTTP API: `POST /v1/events/<source>`, `POST /v1/feedback`, `GET /v1/judgments/<source>/<event_id>`, `GET /healthz`, `GET /metrics` (Prometheus)
- SQLite queue: duplicates dropped; when behind, higher levels first, then turns by source IP, then newest first; alerts that wait past `max_age_s` are marked `unjudged`
- Outputs: JSONL, syslog (RFC 5424 over UDP or TCP), and the Wazuh indexer (`ai.*` fields on the original alert, or a separate index)
- Ingest key; without one the service listens only on loopback and refuses browser requests
- Connects only to the configured targets; no telemetry
- Alert content is deleted once judged; `service.retention_days` deletes old unlabeled judgments
- The config file is checked at start: unknown keys and values of the wrong type or range stop the service

### Modes and feedback

- Per-rule modes: `observe`, `prioritize`, `auto_close` (with a 2% review sample)
- Promotion to `auto_close` only by a person, against a bar (labeled judgments, `fp` precision with a Wilson lower bound, no missed true positives); `pinned_observe` rules never rise
- Automatic demotion to `observe` when an auto-closed `fp` gets a true-positive label, and when the model, question pack, prompt layout or verdict rules change
- Analyst labels from a CSV (a Wazuh Discover export works as it is) or over HTTP; labels are written back into the Wazuh alert
- Audit log of every mode change

### Commands

- `judge`, `eval`, `serve`, `modes list/set/history`, `feedback import`, `check`, `mapping test`, `backup`

### Integrations and packaging

- Wazuh 4.x: integration script with a spool for when the service is down, indexer role, template and mapping files
- Generic JSON mapping for other SIEMs
- Docker image and Compose file
- Datasets: `synthetic-web`, `injection-web`, `injection-wazuh`, `wazuh-lab`
- Documentation in English and Korean

### Caveats

See [caveats](README.md#caveats) and the [known limitations](SECURITY.md#known-limitations) in the security policy.
