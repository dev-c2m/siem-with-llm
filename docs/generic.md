# Other SIEMs

English | [한국어](ko/generic.md)

SIEMs other than Wazuh connect through the HTTP API. It works if the SIEM can POST alerts as JSON (a webhook, an alert action, a script and so on). Each SIEM names its fields differently, so a **mapping file** lines them up.

Verdicts go out as a JSONL file or syslog ([configuration](configuration.md#outputs)). Have the SIEM read those in, and you can see alerts and verdicts together. The verdict for one alert can also be fetched with the [verdict lookup API](#look-up-a-verdict-get-v1judgmentssourceevent_id). Only Wazuh has the feature that attaches verdicts directly to the SIEM's alert documents.

## HTTP API

The default address is `http://127.0.0.1:8787`. If `service.host` is set to an address that is not loopback, the ingest key is required.

**Authentication:** `X-API-Key: <key>` or `Authorization: Bearer <key>`. Without an ingest key (possible only on loopback), alerts are taken without authentication, but requests from a browser are blocked.

### Send alerts: `POST /v1/events/<source>`

`<source>` is a name in `sources` in the config. The body is one JSON object or a list of objects.

```bash
curl -X POST http://127.0.0.1:8787/v1/events/generic \
  -H "X-API-Key: $SIEM_WITH_LLM_INGEST_KEY" -H "Content-Type: application/json" \
  -d '{"id": "evt-1", "rule_id": "100200", "level": 10, "description": "SQL injection attempt",
       "src_ip": "192.0.2.10", "method": "GET", "url": "/item.php?no=1%20OR%201=1", "status": 403}'
```

| Response | Meaning |
|---|---|
| `202` | Accepted. `{"accepted": 1, "duplicates": 0, "rejected": []}`. If only some are rejected, `rejected` gives their position and reason |
| `400` | The body is not JSON, or every alert was rejected (a required value missing and so on) |
| `401` | The ingest key is missing or wrong |
| `403` | A request to a service without an ingest key that came from a browser (`Origin` header) or with another host name (`Host`) |
| `404` | A source that is not in the config |
| `405` | A request that is not POST |
| `413` | The body is larger than `service.max_body_bytes` |
| `503` | The queue is full (`service.max_queue`). Send again later |

If the same `event_id` comes again from the same source, it is dropped as a duplicate (`duplicates`). So resending the same alert after a failure is safe. Received alerts go into the queue (SQLite) and are judged in order, separately. The response does not wait for the verdict.

### Look up a verdict: `GET /v1/judgments/<source>/<event_id>`

If the alert has been judged, you get the same JSON as the [JSONL output](configuration.md#jsonl); if not yet, `404`.

### Add labels: `POST /v1/feedback`

```bash
curl -X POST http://127.0.0.1:8787/v1/feedback \
  -H "X-API-Key: $SIEM_WITH_LLM_INGEST_KEY" -H "Content-Type: application/json" \
  -d '[{"source": "generic", "event_id": "evt-1", "label": "tp_failed", "analyst": "kim"}]'
```

`label` is one of `tp_success`, `tp_failed` or `fp`. The response is `{"recorded": 1, "missed_tp": 0, "demoted": []}`. `missed_tp` counts judgments that were `fp` but turned out to be true positives, and rules sent back to observe because of them appear in `demoted`. To add many at once from a CSV, use `siem-with-llm feedback import` ([operations](operations.md#feedback)).

### Status: `GET /healthz`, `GET /metrics`

`/healthz` needs no authentication and returns `{"status": "ok", "pending": <alerts waiting>}` (200) or `{"status": "degraded", "problems": [...]}` (503). `/metrics` gives metrics in Prometheus format ([operations](operations.md#metrics)).

## Mapping files

A mapping file says which field of a SIEM alert holds what. Copy `mappings/generic.yaml` and change the paths on the right to match your SIEM.

```yaml
name: mysiem               # mapping name
source_siem: mysiem        # SIEM that produced the alert (for display)
event_id: alert.id         # path of the alert's unique id (required)
# event_id_scope: host.name  # if the id is unique only per server, the scope field; the key becomes <id>@<scope>
fields:
  rule_id: rule.id         # required
  level: rule.severity
  description: rule.name
  timestamp: "@timestamp"
  src_ip: [source.ip, client.ip]   # several paths: the first one with a value is used
  url: http.request.url
  method: http.request.method
  user_agent: http.user_agent
  status: http.response.status_code
  device_action: event.action
untrusted: [description, method, url, user_agent]
```

- **Paths:** dots point into nested fields (`rule.id`). With a list of paths, the first one with a value is used
- **Required:** a mapping file must have `name`, `source_siem`, `event_id` and `fields.rule_id`. An alert in which the `event_id` or `rule_id` value cannot be found is rejected (`rejected`)
- **Missing fields count as "unknown".** But without `status` there is no `fp` (→ no auto-close either), and without `device_action` a device block cannot be used in the verdict
- **`untrusted`:** fields that an attacker can change. The prompt puts them in a separate "untrusted" block. List every field that carries request content. If a rule puts the request URI in its description, list `description` too

### Available fields

| Field | Contents |
|---|---|
| `rule_id` | SIEM rule id (required). Modes and promotion are managed per rule |
| `level` | Rule level (integer). When judging falls behind, higher levels go first |
| `description` | Rule description |
| `timestamp` | Alert time (ISO 8601) |
| `src_ip` | Source IP. Used for the block-exempt check and the count of alerts from the same IP |
| `dst` | Destination (host, IP) |
| `asset` | Target asset name |
| `method`, `url`, `user_agent` | The HTTP request |
| `status` | HTTP status code (integer) |
| `resp_bytes`, `baseline_bytes` | Response size, usual response size |
| `ip_reputation` | Source reputation |
| `device_action` | Security device action (`blocked` and so on). Compared with `policy.blocked_actions` |
| `log` | The original log line. Always goes in as untrusted |

### Check

```bash
siem-with-llm mapping test --config config.yaml --mapping mappings/mysiem.yaml alert.json
```

`alert.json` is one SIEM alert (JSON) or several lines (JSONL). It shows the mapped fields, the fields not found and their paths, and the messages that would go to the LLM (with the default config, one set of messages per alert carrying all questions). The LLM is not called. When it is right, add it to `sources` in the config.

```yaml
sources:
  mysiem: mappings/mysiem.yaml
```

The ingest path becomes `/v1/events/mysiem`.

### Measure accuracy

Measuring accuracy on a few dozen of your own labeled alerts is recommended. Make a JSONL file with a `label` (`tp_success`, `tp_failed`, `fp`) on each alert, then:

```bash
siem-with-llm eval --config config.yaml --dataset my-alerts.jsonl --mapping mappings/mysiem.yaml
```

Keep real logs outside the repository.
