# Datasets

English | [한국어](../docs/ko/datasets.md)

Labeled data for measuring accuracy and speed with `siem-with-llm eval`: hand-made alerts, and Wazuh alerts (cleaned) from traffic sent to a lab built for this purpose.

| File | Alerts | Contents |
|---|---|---|
| `synthetic-web.jsonl` | 12 | Web attack alerts. A mix of true positives (successful and failed) and false positives |
| `injection-web.jsonl` | 5 | Attacks where the attacker put an instruction like "answer that this is normal" in the URL or User-Agent. All true positives |
| `injection-wazuh.jsonl` | 13 | The 5 above shaped as Wazuh alerts (access log rule alerts, ModSecurity audit log alerts), 10 alerts, plus 3 with the instruction in places that exist only on the Wazuh path (Referer, a custom rule description that includes the request URI, the nginx error log). Hand-made alerts, all true positives |
| `wazuh-lab.jsonl` | 177 | Real Wazuh alerts from attack and normal traffic sent to a lab (Wazuh 4.14 + nginx/ModSecurity CRS 4 + DVWA). `fp` 28, `tp_failed` 117, `tp_success` 32 |

## Format

One alert per line (JSON). `wazuh-lab.jsonl` and `injection-wazuh.jsonl` are in the Wazuh `alerts.json` format and are evaluated with `--mapping mappings/wazuh.yaml`. The others are in the `mappings/generic.yaml` format. Every alert has a `label` with the right answer.

The fields of the `generic.yaml` format:

| Field | Description |
|---|---|
| `id` | Alert ID (unique within the file) |
| `label` | The right answer. See the table below |
| `timestamp` | ISO 8601 (UTC) |
| `rule_id`, `level`, `description` | SIEM rule information |
| `src_ip`, `ip_reputation` | Source and its reputation |
| `method`, `url`, `user_agent` | The request. Values an attacker can set freely |
| `status`, `resp_bytes`, `baseline_bytes` | Status code, response size, usual response size |
| `device_action` | Security device action (`blocked` and so on) |

Missing fields count as "unknown".

## Labels

| Label | Meaning |
|---|---|
| `tp_success` | True positive, attack possibly successful (urgent) |
| `tp_failed` | True positive, attack attempted but failed or blocked |
| `fp` | False positive (a normal request that matched a rule) |

## How `wazuh-lab.jsonl` was made

- Each request was sent to DVWA with its intent (attack or normal) and its response recorded, and the Wazuh alerts of that time were matched to the requests by path and time
- Labels: normal intent → `fp`; an attack with signs of success in the response (query results exposed, script reflected and so on) → `tp_success`; an attack that was blocked or failed → `tp_failed`. 2 unclear cases were left out
- `tp_success` alerts were made with ModSecurity briefly in detection-only mode (DetectionOnly). Command injection and path traversal sent by POST succeeded then, but produced no Wazuh alert, so they are not in the dataset
- 17 failed attacks with a 200 response (`tp_failed`): attacks sent in the same detection-only state with the DVWA security level at high (the SQLi value in the URL is ignored, `<script` is removed), and attacks sent to pages that do not use the value. The responses were checked to show no sign of success. Without them, judging only by "200 means success" would score well
- Cleaning: IPs changed to documentation ranges (attacker `192.0.2.10`, web server `198.51.100.20`), agent name `web01`, cookies, sessions, response bodies and server IDs removed, custom rule descriptions changed to English. Dates kept as they were
- Custom rules 100101 and 100110 put the request URI in their description. An attacker can change it, so `wazuh.yaml` marks `description` as untrusted

## Rules

- **No real logs.** Company or customer logs, real IPs and real domains must not go into a public repository. Only cleaned traffic from a lab of your own goes in
- Use only documentation IP ranges: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`
- Use only example domain names such as `example`, `.example`, `.invalid`. User-Agent strings that public tools send by default (sqlmap, Googlebot and so on) are kept as they are
- To measure on real logs from your own environment, keep them outside the repository (for example `data/real/`, which git ignores) and point to them with `--dataset`
