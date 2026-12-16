# Security

English | [한국어](docs/ko/security.md)

## Supported versions

Security fixes go into the latest 0.1.x release.

## Reporting a vulnerability

Report it privately with **"Report a vulnerability"** on the repository's Security tab (GitHub private vulnerability reporting). Do not open a public issue for it.

- Do not include real logs, real IPs, real host names or secrets. Use the documentation IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and example values
- Please give us time to fix the problem before you make it public

## Scope

- The service: the ingest API, authentication (ingest key, keyless loopback mode), the queue and the database
- The Wazuh integration script (`integrations/wazuh/`) and the writes to the Wazuh indexer
- Prompt injection that manipulates verdicts, especially an attack that ends up as `fp` or auto-closed
- Anything that sends secrets or alert content somewhere it should not go

## What the service connects to

siem-with-llm connects only to the targets you configure: the LLM server, the Wazuh indexer, the syslog receiver, and its own listening port. There is no telemetry and no update check. The test `tests/test_no_egress.py` checks this: it runs the service, the CLI and the Wazuh integration script with a hook that records every socket call, name lookups included.

## Known limitations

- **Keyless loopback mode:** without an ingest key (allowed only on loopback), the service blocks requests from browsers (an `Origin` header, or a `Host` that is not loopback). It does not stop other OS users on the same machine. Set an ingest key on a shared machine
- **Ingest is plain HTTP.** Allow only the SIEM's address through the firewall, and do not let it cross networks outside your control
- **The database and its backups hold the judgment records** (the alert content itself is deleted after judging). Keep them readable only by the service account
- **The verdicts are an aid.** They do not guarantee accuracy; keep a human in the loop

### Prompt injection

The alert content that is judged (URL, User-Agent, log lines and so on) can be set by an attacker. The prompt puts these fields in a separate "untrusted" block, but text in them can still lower the model's P(attack).

- As a defense, `fp` (the only verdict that can be auto-closed) is given only when P(attack) ≤ 0.05 (`fp_min_confidence` 0.95), the response is 4xx (except 499), and no device blocked the request. So injected text cannot hide a possibly successful attack or a blocked attack through auto-close, but it can move an attack to `uncertain` (a person sees it)
- A 4xx response is not proof that an attack failed (a boolean-blind SQL injection telling 200 from 404, XSS reflected on a 404 page, SQL injection on a login answering 401). The real defense is the P(attack) ≤ 0.05 condition; the 4xx condition only narrows the cases
- The injection measurements cover one model and a small set of injected texts. The lowest P(attack) seen was 0.175; optimized text could go below 0.05
- Lowering `fp_min_confidence` weakens this defense: 4xx attacks with injected text could become `fp`
- A source that sends no status code never gets `fp`, so nothing from it is auto-closed
- When the model, the question pack or the verdict rules change, every auto_close rule drops back to observe
