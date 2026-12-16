# Operations

English | [한국어](ko/operations.md)

## Modes

Modes are set **per rule** (source + rule_id). The verdict is the same in every mode; only what is done with it (`ai_action`) changes.

| Mode | `ai_action` | Meaning |
|---|---|---|
| `observe` (the starting default) | `none` | Verdicts are only recorded. No alert is closed |
| `prioritize` | `prioritize` | Verdicts are shown to people as priority information |
| `auto_close` | `auto_close` / `review_sample` / `prioritize` | Only `fp` with confidence at or above `auto_close_min_confidence` are auto-closed. Of those, `review_sample_rate` (default 2%) go back to people as samples. Other verdicts get `prioritize` |

`block_exempt_check` is always `prioritize`, whatever the mode.

**Everything starts in observe.** Watch the verdicts, collect labels, and raise to auto_close only the rules that pass the bar. siem-with-llm does not actually close alerts. Closing them based on `ai_action` is up to your SIEM or your workflow.

### Promotion

```bash
siem-with-llm modes list --config config.yaml              # mode and label statistics per rule
siem-with-llm modes list --config config.yaml --eligible   # rules that pass the bar but are not auto_close yet
siem-with-llm modes set --config config.yaml wazuh 31103 auto_close --reason "4 weeks observed, fp precision above the bar"
siem-with-llm modes history --config config.yaml           # mode change log (newest first)
```

To raise a rule to auto_close, it must pass every `promotion` bar in the config ([configuration](configuration.md#promotion)). With the defaults: 500 labeled judgments, 30 labeled `fp` judgments, `fp` precision 0.99 (lower 95% bound), 0 missed true positives. To raise a rule that has not passed, use `--force --reason "<reason>"`. Rules in `pinned_observe` are not raised even with `--force`. Every change is recorded in the audit log with who (`--actor`, default the current OS user) and why.

**Note:** Wazuh web alerts rarely get `fp` ([limitations](../README.md#known-limitations)), so the promotion bar is hard to reach. The default bar is strict on purpose.

### Automatic demotion

- When an alert that an auto_close rule judged `fp` gets a **true-positive label** (`tp_success`, `tp_failed`), the rule drops to observe at once (`max_missed_tp` default 0)
- To see the record: `siem-with-llm modes history --config config.yaml --action auto_demote`

### When the judge changes

When the model, the question pack, the prompt layout (`batch_questions` included) or the verdict rules (the policy logic, or `policy` values that affect verdicts) change, **every auto_close rule drops to observe** as soon as the service notices (usually at start; for the model name, when the LLM server first answers). Labels collected with the old judge say nothing about the new judge's accuracy. Promotion statistics also count only the current judge's verdicts. `auto_close_min_confidence` and `review_sample_rate` do not change verdicts, so they are not part of this.

## Feedback

Analysts label whether a verdict was right. There are three labels: `tp_success` (attack succeeded), `tp_failed` (attack failed), `fp` (false positive).

```bash
siem-with-llm feedback import --config config.yaml labels.csv
```

The CSV needs a `label` column and one of these columns to find the alert.

- `ai.feedback_key` (`<source>:<event_id>`, the `feedback_key` in the verdict output)
- `event_id` (+ optional `source`, `analyst`). With only one source, `source` can be left out; otherwise give it with `--source`
- Wazuh's `id` and `manager.name`

Rows with an empty `label` are skipped. How to use a CSV exported from Wazuh Discover as it is: [Wazuh](wazuh.md#5-add-analyst-labels). To add labels over HTTP: `POST /v1/feedback` ([other SIEMs](generic.md#add-labels-post-v1feedback)).

## Queue

Received alerts go into the SQLite queue and are judged separately. When judging falls behind, the order is:

1. Higher rule level first
2. Within the same level, taking turns by source IP (so a flood from one IP does not hold up other alerts)
3. Within that, newest first

- While high-level alerts come in faster than they can be judged, low-level alerts are not judged and are recorded as `unjudged` after `max_age_s` (default 600 seconds). People must look at alerts that were not judged
- Repeated alerts from the same source are not grouped to share one verdict. This keeps one successful attempt among the repeats from being buried
- A flood that keeps changing source IPs (a botnet, for example) avoids the per-source turns. The level order still applies
- If the LLM server does not respond, the alert goes back to the queue and is retried (it does not become `unjudged`). `max_age_s` keeps running meanwhile
- When the queue holds `max_queue` alerts, new alerts get 503. The Wazuh integration script then keeps them and sends them again

## Metrics

`GET /metrics` is in Prometheus format (needs the ingest key).

| Metric | Meaning |
|---|---|
| `siem_with_llm_queue_pending` | Alerts waiting to be judged |
| `siem_with_llm_queue_oldest_seconds` | How long the oldest waiting alert has waited |
| `siem_with_llm_queue_wait_seconds` | Time from receipt to verdict (histogram) |
| `siem_with_llm_judged_total{verdict=...}` | Verdicts |
| `siem_with_llm_unjudged_total{reason=...}` | Alerts not judged (`stale`: waited too long, `no_mapping`, `mapping_failed`) |
| `siem_with_llm_judge_latency_ms_sum` / `_count` | Time to judge one alert |
| `siem_with_llm_llm_up` | Whether the LLM server responds |
| `siem_with_llm_llm_errors_total` | Alerts sent back to the queue because the LLM did not respond |
| `siem_with_llm_ingest_accepted_total`, `_duplicates_total`, `_rejected_total`, `_queue_full_total` | Ingest results |
| `siem_with_llm_output_pending`, `_oldest_seconds`, `_errors_total`, `_dropped_total`, `_given_up_total` | Output state (Wazuh indexer writes in particular) |
| `siem_with_llm_worker_last_pass_seconds` | Time since the judging worker last ran |

**How much headroom you have:** judging capacity varies widely with the GPU, the model, the shape of the alerts and the state of the PC. If `queue_oldest_seconds` keeps growing or `unjudged_total{reason="stale"}` rises, incoming alerts exceed the judging capacity. Send fewer alerts (Wazuh `<group>`, `<level>`) or add LLM servers.

**Scale:** what is judged is the alerts the SIEM produces, not raw logs. On the measured PC (one GPU), lab Wazuh alerts were judged at about 3.2 per second, about 270,000 a day ([benchmarks](benchmarks.md)). With several managers, run one siem-with-llm per manager; modes and labels are kept separately per service.

## Retention

- **The alert content is deleted as soon as the judgment is done** (overwritten with zeros on disk too). Only the judgment remains
- Judgments are deleted only if `service.retention_days` is set. The default 0 deletes nothing. Labeled judgments, auto-closed `fp` judgments, feedback, modes and the audit log are never deleted ([configuration](configuration.md#service))
- The database size is the size of the `db_path` file

## Backup

```bash
siem-with-llm backup --config config.yaml backups/siem-with-llm-$(date +%F).db
```

- Makes an online SQLite backup without stopping the service. If the file exists, `--force` is needed
- Needs as much disk space as the database
- The backup holds the judgment records, so keep it readable only by the service account, and run the command as the service account

**Restore:** stop the service → replace the `db_path` file with the backup → `siem-with-llm check` → start the service.

## Upgrading

1. Back up the database with `backup`
2. Install the new version (`git pull`, then `python -m pip install .`; with Docker, `docker compose ... up -d --build`)
3. If you write verdicts to the Wazuh indexer, apply the mapping again ([Wazuh](wazuh.md#upgrading))
4. Check with `siem-with-llm check` and start the service

The database records its schema version. A new version moves an old database forward by itself, and an old version that opens a database made by a newer one stops with a clear error. If a version changes the verdict rules or the question pack, auto_close rules drop to observe ([above](#when-the-judge-changes)).
