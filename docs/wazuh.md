# Wazuh

English | [한국어](ko/wazuh.md)

How to connect Wazuh 4.x. There are two parts.

1. **Sending alerts (required):** the Wazuh manager sends alerts to siem-with-llm
2. **Writing verdicts into Wazuh alerts (optional):** the verdict is added to the original alert document as `ai.*` fields, so the dashboard shows alerts and verdicts together

The files for the integration are in `integrations/wazuh/` in the repository. You install them yourself, in the order below. The commands run on the Wazuh manager and indexer servers (root needed).

```
Wazuh manager ──(integration script, HTTP)──> siem-with-llm ──> LLM server
                                                   │
Wazuh indexer <──(verdicts as ai.* fields)─────────┘
     │
Wazuh dashboard (Discover shows alerts and ai.* together)
```

## 1. Prepare siem-with-llm

Add Wazuh to `sources` in the config.

```yaml
sources:
  wazuh: mappings/wazuh.yaml
```

If the manager and siem-with-llm are on **different servers**, open the service to other servers. The ingest key is then required.

```yaml
service:
  host: 0.0.0.0
  port: 8787
```

```bash
export SIEM_WITH_LLM_INGEST_KEY='<a long random key>'   # for example: openssl rand -hex 32
siem-with-llm serve --config config.yaml
```

Let only the manager's IP reach port 8787 through the firewall. Ingest is plain HTTP, so it must not cross networks outside your control.

### Check the mapping (recommended)

Copy one alert line from the manager's `/var/ossec/logs/alerts/alerts.json` into a file and check it. The LLM is not called.

```bash
siem-with-llm mapping test --config config.yaml --source wazuh alert.json
```

It shows the mapped fields, the fields not found and their paths, and the message that would go to the LLM, word for word. If your decoders put values in other fields, copy `mappings/wazuh.yaml` and fix the paths.

## 2. Install the integration script (manager)

Copy the two files from the repository to `/var/ossec/integrations/` on the manager.

```bash
sudo install -o root -g wazuh -m 750 \
  integrations/wazuh/custom-siem-with-llm integrations/wazuh/custom-siem-with-llm.py \
  /var/ossec/integrations/
```

- `custom-siem-with-llm`: a launcher that runs the script below with the Python bundled in Wazuh (`/var/ossec/framework/python/bin/python3`)
- `custom-siem-with-llm.py`: the script that sends one alert to siem-with-llm. Standard library only

## 3. Add the integration to ossec.conf (manager)

Back it up first.

```bash
sudo cp -p /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak-siem-with-llm
```

Put this just before the last `</ossec_config>` in `/var/ossec/etc/ossec.conf`.

```xml
<integration>
  <name>custom-siem-with-llm</name>
  <hook_url>http://192.0.2.40:8787/v1/events/wazuh</hook_url>
  <api_key>INGEST KEY</api_key>
  <group>web</group>
  <alert_format>json</alert_format>
</integration>
```

- `hook_url`: the siem-with-llm address. On the same server, `http://127.0.0.1:8787/v1/events/wazuh`. The `wazuh` at the end of the path is the name in `sources`
- `api_key`: the same value as `SIEM_WITH_LLM_INGEST_KEY`. Without an ingest key (same server, loopback), delete the line. Anyone who can read ossec.conf can see this key
- `group`: which alerts to send. The question pack is for web attacks, so sending only the `web` group is recommended. Wazuh's `<level>` and `<rule_id>` narrow it further
- `alert_format`: must be `json`

Restart the manager.

```bash
sudo systemctl restart wazuh-manager
```

Check that `/var/ossec/logs/ossec.log` shows no integration errors and that alerts arrive in the siem-with-llm log.

### When the service is down

If the script cannot reach siem-with-llm or gets 408, 429 or 5xx, it keeps the alert in `/var/ossec/tmp/siem-with-llm-spool` (at most 5000; when full, the oldest are dropped). After the next successful send, it resends the kept alerts, oldest first, 20 at a time. Sending the same alert twice is safe: siem-with-llm drops duplicates. Alerts that got a response that would fail again, such as 400, 401, 403 or 413, are not kept.

### Throughput limit

Wazuh runs the integration script once per alert, one after another. In the measured environment, the manager could send about 2.75 alerts per second (about 240,000 a day). That is close to the judging speed of the measured PC (about 3.2 per second on one GPU), so with more alerts than that, the manager side may fall behind first. Narrow the alerts you send with `<group>` and `<level>`. The order of judging when it falls behind is in [operations](operations.md#queue).

## 4. Write verdicts into Wazuh alerts (optional)

The verdict is added to the original alert document as an `ai` object. The dashboard can then search and filter on `ai.verdict` and so on.

### 4-1. Create the mapping and the user in the indexer (indexer, admin)

Run these from `integrations/wazuh/` in the repository. `curl -u admin` asks for the admin password each time (it does not end up in the shell history). If the indexer is on another server, change the address and the CA path.

```bash
cd integrations/wazuh
IDX=https://127.0.0.1:9200
CA=/etc/wazuh-indexer/certs/root-ca.pem
J='Content-Type: application/json'

# Template for alert indices created from now on, and the ai.* mapping for existing alert indices
curl --cacert $CA -u admin -X PUT "$IDX/_template/siem-with-llm-ai" -H "$J" -d @ai-template.json
curl --cacert $CA -u admin -X PUT "$IDX/wazuh-alerts-4.x-*/_mapping" -H "$J" -d @ai-mapping.json

# Role that writes verdicts
curl --cacert $CA -u admin -X PUT "$IDX/_plugins/_security/api/roles/siem_with_llm" -H "$J" -d @role.json

# User that writes verdicts (type the password without it showing; no double quotes or backslashes)
read -rs PW
printf '{"password": "%s", "description": "siem-with-llm judgment writer"}' "$PW" |
  curl --cacert $CA -u admin -X PUT "$IDX/_plugins/_security/api/internalusers/siem-with-llm" -H "$J" -d @-
unset PW

# Give the user the role
curl --cacert $CA -u admin -X PUT "$IDX/_plugins/_security/api/rolesmapping/siem_with_llm" -H "$J" \
  -d '{"users": ["siem-with-llm"]}'
```

Each must answer `"status":"OK"` or `"acknowledged":true`. You can also create them in the dashboard (Security → Roles / Internal users).

**What the role allows:** the `siem_with_llm` role can read and change alert documents. siem-with-llm changes only the `ai` field of an alert document and leaves the other fields alone. The permissions are kept to the minimum.

- Cluster: `indices:data/read/msearch` (finding alerts), `indices:data/write/bulk` (writing)
- Alert indices (`wazuh-alerts-4.x-*`): `read`, `indices:data/write/bulk[s]`, `indices:data/write/update`
- Judgment index (`siem-with-llm-judgments`, only with `write_to_alert: false`): `index`, `create_index`

The role cannot change mappings, so **`ai.*` fields missing from the mapping cannot be written** (the indexer answers 403). That is why the mapping above is needed, and it is applied again at every upgrade ([below](#upgrading)).

### 4-2. Configure siem-with-llm

Copy the indexer's CA certificate (`/etc/wazuh-indexer/certs/root-ca.pem`) to the siem-with-llm server and add the output.

```yaml
outputs:
  - type: jsonl
    path: output/judgments.jsonl
  - type: wazuh_indexer
    url: https://192.0.2.30:9200
    username: siem-with-llm
    password_env: SIEM_WITH_LLM_INDEXER_PASSWORD
    ca_cert: root-ca.pem
```

```bash
export SIEM_WITH_LLM_INDEXER_PASSWORD='<the password set in 4-1>'
siem-with-llm check --config config.yaml
```

`check` tests the indexer login, alert search, write permission and the `ai` mapping. With no alerts yet, the write test is `SKIP`, so run it again after the first alert arrives. The other keys are in [configuration](configuration.md#wazuh_indexer).

### How verdicts are written

- The verdict is often ready before the alert reaches the indexer (Filebeat sends it a few seconds later). The verdict stays in the queue and is retried until the alert shows up, and is given up after `max_wait_s` (default 300 seconds). Waiting verdicts stay in the database across restarts
- The alert is looked up in the index for the UTC date of the alert time and the index for the day before. If it is not found within 60 seconds, the whole pattern (`wazuh-alerts-4.x-*`) is searched
- If the indexer itself has a problem (unreachable, wrong password, no permission, overloaded), all writes pause and the log gets one line. Paused time does not count toward `max_wait_s`
- If you do not want the original alerts changed, set `write_to_alert: false`. Verdicts then go to `judgment_index` instead

### Viewing in the dashboard

Once, at first, refresh the fields under Dashboard Management → Index patterns → `wazuh-alerts-*` so that the `ai.*` fields show up. Useful searches (DQL) in Discover:

| Use | Search |
|---|---|
| Alerts for people | `ai.verdict:(tp_success_suspect or uncertain or block_exempt_check or unjudged)` |
| Possible successes | `ai.verdict:tp_success_suspect` |
| Cleared failed attacks | `ai.verdict:tp_failed` |
| Auto-close samples to review | `ai.ai_action:review_sample` |
| Judgments without a label yet | `ai.verdict:* and not ai.feedback.label:*` |

Each verdict has `ai.policy_rule` (the rule that applied) and `ai.reason` (a one-line reason in English).

## 5. Add analyst labels

When analysts label whether a verdict was right, per-rule accuracy builds up and becomes the evidence for promoting a rule to auto-close ([operations](operations.md#feedback)). In Wazuh, the easiest way is a CSV export from Discover.

1. Search Discover for the alerts to label
2. Save the search (Save). **The CSV export is enabled only for a saved search**
3. Download it with Reporting → Generate CSV. Including the `ai.feedback_key` column is the safest (if you pick no columns, every field is exported, this one included)
4. Add a `label` column to the CSV and put one of `tp_success` (attack succeeded), `tp_failed` (attack failed) or `fp` (false positive) for each alert. Empty rows are skipped
5. Import it

```bash
siem-with-llm feedback import --config config.yaml labels.csv
```

- The label is also written back into the original alert as `ai.feedback` (`label`, `at`). The analyst's name is not written (everyone who opens the dashboard could see it)
- The alert is found by the `ai.feedback_key` column, or by Wazuh's `id` and `manager.name`
- **Do not open the CSV in Excel and save it.** Excel cuts the 16-digit alert id to 15 digits, so it points to another alert. If you must edit it, export the `ai.feedback_key` column too and save as "CSV UTF-8"

## Upgrading

A new version may add new fields to the verdict. The role cannot change mappings, so at every upgrade **run the template and mapping lines of 4-1 again**, then check with `check`.

- For alerts in old indices without the new mapping, only the label writes are given up with 403; verdicts are still written
- `check` gives `FAIL` only when the index of the newest alert lacks fields, and `WARN` when only old indices do

## Changing outputs

If you remove the `wazuh_indexer` output from the config or change its `url`, verdicts and labels waiting for the old output are not sent and stay in the database. Before changing it, check that `siem_with_llm_output_pending` in `/metrics` is 0.

## Security notes

- The ingest key is in ossec.conf in plain text. Do not make the file's permissions wider than the default (root:wazuh)
- The indexer password goes only in an environment variable. A `password` in the config file makes the service refuse to start
- There is no option to turn off TLS verification. Set the CA certificate. Use `verify_hostname: false` only when the certificate lacks the host name (the chain is still checked)
- The alert content that siem-with-llm judges (URL, User-Agent, log lines) can be changed by an attacker. The prompt puts it in a separate "untrusted" block. The limits are in [security](../SECURITY.md)
