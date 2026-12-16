# Configuration

English | [한국어](ko/configuration.md)

The configuration is one YAML file. Copy `config.example.yaml` and edit it. Relative paths in the config file are **relative to the folder the config file is in**. If there is an unknown key (a misspelled setting name included), or a value has the wrong type or range, the service stops at start with an error. The error message names the key.

Secrets never go in the config file. The config holds only the names of environment variables (`api_key_env`, `password_env`), and the values go in those variables.

## llm

| Key | Default | Description |
|---|---|---|
| `base_url` | (required) | LLM server address, starting with `http://` or `https://`. The environment variable `SIEM_WITH_LLM_URL` wins if set |
| `model` | `""` | Only when the server needs a model name |
| `api_key_env` | `SIEM_WITH_LLM_API_KEY` | Name of the environment variable holding the key, when the server needs an API key |
| `timeout_s` | `30` | How long to wait for the response to one request (seconds) |
| `concurrency` | `auto` | Requests sent at a time. `auto` reads the slot count from llama.cpp's `/props`, or uses 4 if it cannot. Set a number for other servers |
| `top_logprobs` | `20` | Number of candidate tokens to fetch (2 or more). Yes and No must be among the candidates for their probabilities to be read |
| `batch_questions` | `true` | Asks all questions of an alert in one request. The model reads the alert only once, which was about 2 times faster on the measured PC. With `false`, each question is a separate request. Changing it counts as a change of judge ([operations](operations.md#when-the-judge-changes)) |

## question_pack

Path of the question pack file (required). The repository has one, `question_packs/web.yaml` (for web attack alerts, 4 questions). If you change the questions, raise the pack's `version` and [measure](benchmarks.md) again. When the question pack changes, auto-close rules go back to observe ([operations](operations.md#when-the-judge-changes)).

## block_exempt_cidrs_file

File with the block-exempt IPs. One CIDR or IP per line; `#` starts a comment. Leave it empty if you have none.

List the ranges that your WAF or firewall is set not to block (partners, internal scanners and so on). Of the alerts from these IPs, those that a device blocked or that look like an attack go to a person as `block_exempt_check`, whatever the mode. Alerts judged not to be attacks follow the same rules as any other IP. "Blocked although exempt" or "an attack from an exempt IP" is itself something to check.

## enrich

| Key | Default | Description |
|---|---|---|
| `src_window_s` | `300` | Time window (seconds) for counting alerts from the same source IP. The count goes into the prompt for reference only; the verdict rules do not use it |

## policy

Values for the rules that turn probabilities into a verdict. All thresholds and rates are 0-1.

| Key | Default | Description |
|---|---|---|
| `t_attack` | `0.5` | P(attack) at or above this counts as an attack |
| `t_success` | `0.5` | P(success) at or above this is a suspected success |
| `t_benign` | `0.7` | An attack that is not a suspected success but also has P(benign) at or above this is a contradiction, so `uncertain` |
| `t_failed` | `0.5` | For an attack with P(failed) below this, the outcome is unknown, so `uncertain` |
| `min_confidence` | `0.7` | A verdict whose confidence is below this becomes `uncertain` |
| `min_coverage` | `0.5` | If the probabilities of Yes and No together are below this among the candidate tokens, that answer cannot be used (the model wants to say something else) |
| `fp_min_confidence` | `0.95` | For `fp`, 1 − P(attack) must be at least this. Must be at least `min_confidence` |
| `auto_close_min_confidence` | `0.95` | Minimum confidence of an `fp` that is auto-closed in auto_close mode |
| `review_sample_rate` | `0.02` | Share of auto-close candidates sent back to a person (`review_sample`) |
| `blocked_actions` | `[blocked, deny, drop, "403"]` | If the device action (`device_action`) is one of these, the request counts as blocked. A blocked attack counts as failed, and the `failed` question is not asked |

**`"403"` in `blocked_actions`:** Wazuh alerts have no device action field, so a request that ModSecurity blocked shows up only as status 403. The Wazuh mapping therefore also puts the status code in the device action slot, and the default includes `"403"`. Note that where the application itself returns 403, those alerts also look "blocked". Quote it so it is a string.

**Do not lower `fp_min_confidence`.** An attacker can lower P(attack) with text put in the request. In the measurements, injected text brought P(attack) down to 0.175-0.21. With the threshold near 0.8, such attacks with a 4xx response could become `fp` (auto-close candidates). On the measured datasets, lowering 0.95 to 0.7 changed no verdict ([benchmarks](benchmarks.md)).

### Verdict rules

The first rule that matches, from the top, decides the verdict.

1. The source is a block-exempt IP and a device blocked the request → `block_exempt_check`
2. A required question (attack, success, benign) has an unusable answer (LLM error, an answer that is not Yes/No, low coverage) → `uncertain`
3. The source is a block-exempt IP and it looks like an attack → `block_exempt_check`
4. An attack and a suspected success → `tp_success_suspect`
5. Not an attack → `fp` only if **all** of the following hold, otherwise `uncertain`
   - 1 − P(attack) ≥ `fp_min_confidence`
   - The status code is 4xx (except 499: the client hung up, so the server may have run the request)
   - No device blocked it (a block means the device saw an attack, so a person looks)
6. An attack but not a success:
   - It looks both like an attack and normal → `uncertain`
   - A device blocked it → `tp_failed`
   - There are signs of failure (P(failed) ≥ `t_failed`) → `tp_failed`, otherwise → `uncertain`
7. The verdict's confidence is below `min_confidence` → `uncertain`

Each verdict comes with the rule that applied (`policy_rule`) and a one-line reason (`reason`, in English).

**A source that sends no status code never gets `fp`** (rule 5). Auto-close never happens for that source either.

## service

Settings for `siem-with-llm serve`.

| Key | Default | Description |
|---|---|---|
| `host` | `127.0.0.1` | Listening address. If it is not loopback, the service refuses to start without an ingest API key |
| `port` | `8787` | Listening port |
| `api_key_env` | `SIEM_WITH_LLM_INGEST_KEY` | Name of the environment variable holding the ingest API key |
| `db_path` | `siem-with-llm.db` | SQLite file: queue, judgments, feedback, modes, audit log |
| `max_age_s` | `600` | Alerts that waited longer than this are recorded as `unjudged` without the LLM |
| `max_queue` | `10000` | When the queue holds this many, new alerts get 503 and `/healthz` reports `queue full` |
| `max_body_bytes` | `1000000` | Maximum request body size |
| `retention_days` | `0` | Deletes finished alerts and unlabeled judgments older than this. 0 deletes nothing |

**What `retention_days` does not delete:** judgments with a label (analyst feedback), auto-closed `fp` judgments (so that a late true-positive label can still demote the rule), feedback, modes, the audit log. The alert content itself is deleted as soon as the judgment is done.

Without an ingest key (possible only on loopback), requests from a browser on the same PC (with an `Origin` header, or a `Host` that is not loopback) get 403. Other OS users on the same PC are not stopped, so set a key on a shared server.

## sources

Source names and their mapping files. At least one is required. The source name becomes the ingest path: `POST /v1/events/<name>`.

```yaml
sources:
  generic: mappings/generic.yaml
  wazuh: mappings/wazuh.yaml
```

A mapping file says which field of a SIEM alert holds what. How to write one is in [other SIEMs](generic.md#mapping-files).

**Level:** when judging falls behind, alerts with a higher level are judged first. Alerts with no level (no `level` in the generic mapping) or a level outside the 32-bit integer range count as "level unknown" and go last. Levels from different sources are compared as plain numbers, so if one service takes SIEMs with different scales, make the levels match in the mappings.

The top-level `mapping:` key of earlier versions is gone. Move it to `sources: {generic: <mapping file>}`.

## outputs

Where verdicts go. There can be several.

### jsonl

```yaml
- type: jsonl
  path: output/judgments.jsonl
```

One verdict is one JSON line.

```json
{"event_id": "...", "source": "wazuh", "rule_id": "31103", "verdict": "tp_failed", "confidence": 0.93,
 "ai_action": "none", "risk_score": 50, "mode": "observe",
 "probs": {"attack": 0.99, "success": 0.01, "failed": 0.93, "benign": 0.02}, "model": "...",
 "judged_at": "2026-12-15T08:00:00Z", "verdict_label": "True positive (attack failed)",
 "alert_time": "2026-12-15T07:59:58Z", "policy_rule": "attack_failed", "reason": "...",
 "feedback_key": "wazuh:..."}
```

- `ai_action`: `none` (observe mode), `prioritize` (shown to people as priority), `auto_close` (closed automatically), `review_sample` (an auto-close candidate sent to a person as a sample)
- `risk_score`: 0-100, a sorting aid. It is only a little better than sorting by level, so do not trust the ranking
- `feedback_key`: the key for adding an analyst label (`<source>:<event_id>`)

### syslog

```yaml
- type: syslog
  host: 192.0.2.50     # an IP address is recommended
  port: 514
  protocol: udp        # udp or tcp
```

RFC 5424 format; the message body is the JSON above. Over UDP, if `host` is a name, messages go to one of its addresses only (IPv4 first). UDP gives no error even when nobody is listening, so an IP address is the safe choice. TCP tries the name's addresses in turn.

### wazuh_indexer

Adds the verdict to the Wazuh alert document as an `ai` object. See [Wazuh](wazuh.md#4-write-verdicts-into-wazuh-alerts-optional).

```yaml
- type: wazuh_indexer
  url: https://192.0.2.30:9200
  username: siem-with-llm
  password_env: SIEM_WITH_LLM_INDEXER_PASSWORD
  ca_cert: root-ca.pem
  verify_hostname: true
  write_to_alert: true
  judgment_index: siem-with-llm-judgments
  max_wait_s: 300
  # index_pattern: wazuh-alerts-4.x-*
  # sources: [wazuh]
```

| Key | Default | Description |
|---|---|---|
| `url` | (required) | Indexer address |
| `username` | (required) | Indexer user that writes the verdicts |
| `password_env` | `SIEM_WITH_LLM_INDEXER_PASSWORD` | Name of the environment variable holding the password. A `password` in the config file makes the service refuse to start |
| `ca_cert` | | The indexer's CA certificate file |
| `verify_hostname` | `true` | `false` only when the certificate lacks this host name (the certificate chain is still checked) |
| `write_to_alert` | `true` | With `false`, alerts are left alone and verdicts go to `judgment_index` instead |
| `judgment_index` | `siem-with-llm-judgments` | Index used when `write_to_alert: false` |
| `max_wait_s` | `300` | How long to wait for the alert to arrive in the indexer. Time while the indexer was down does not count, and waiting verdicts stay in the database across restarts |
| `index_pattern` | `wazuh-alerts-4.x-*` | Alert index pattern |
| `sources` | sources that use the Wazuh mapping | Sources sent to this output |

Keep one `wazuh_indexer` output per indexer (host:port). Choose sources with `sources`.

## promotion

The bar for raising a rule to auto_close. See [operations](operations.md#modes).

| Key | Default | Description |
|---|---|---|
| `min_samples` | `500` | Labeled judgments of the rule |
| `min_fp_judgments` | `30` | Labeled `fp` judgments |
| `min_fp_precision` | `0.99` | Precision of `fp` judgments. It is compared using the lower 95% bound (Wilson), so 0.99 needs about 380 correct `fp` in a row |
| `max_missed_tp` | `0` | Most judgments allowed that were `fp` but turned out to be true positives |

## pinned_observe

Rules kept in observe at all times. Even a forced promotion (`--force`) does not raise them.

```yaml
pinned_observe: ["wazuh:31103", "generic:100200"]
```

## verdict_labels

Display names shown next to the verdict (`verdict_label`). The verdict values themselves do not change.

```yaml
verdict_labels:
  tp_success_suspect: True positive (possible success)
  tp_failed: True positive (attack failed)
  fp: False positive
  uncertain: Needs review
  block_exempt_check: Block-exempt IP (check)
  unjudged: Not judged
```
