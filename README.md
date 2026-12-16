# siem-with-llm

English | [한국어](docs/ko/README.md)

siem-with-llm judges SIEM alerts with a local LLM, so SOC analysts have fewer alerts to look into in depth.

> **siem-with-llm is an assistant for SOC analysts. It does not guarantee the accuracy of its verdicts; keep a human in the loop.**

## What it does

siem-with-llm takes the alerts your SIEM produces and asks the LLM four yes/no questions about each one.

| Question | Meaning |
|---|---|
| `attack` | Is this request an attack? |
| `success` | Are there signs that the attack succeeded? |
| `failed` | Are there signs that the attack failed? |
| `benign` | Could this be a normal request? |

The four questions go to the LLM in one request, and the model answers each with a single word, Yes or No. The model writes no text; siem-with-llm reads only the probability that each answer is "Yes". That is why one alert takes about 0.3 seconds (on the measured PC, one alert at a time). Fixed rules then turn the probabilities and facts from the alert (status code, whether a device blocked the request) into one verdict.

| Verdict | Meaning | For the analyst |
|---|---|---|
| `tp_success_suspect` | Attack, possibly successful | Look first |
| `tp_failed` | Attack that failed or was blocked | Can be cleared |
| `fp` | False positive (a normal request matched a rule) | Candidate for auto-close |
| `uncertain` | Not sure | A person decides |
| `block_exempt_check` | Attack or block from a block-exempt IP | A person checks |
| `unjudged` | Not judged (waited too long in the queue, for example) | A person decides |

`tp` stands for true positive (an alert that caught a real attack) and `fp` for false positive (a normal request that matched a rule).

The main benefit is **clearing failed or blocked attacks, so people have fewer alerts to look into in depth**. The verdicts are built not to hide attacks: on the measured datasets, no attack was judged `fp` ([benchmarks](docs/benchmarks.md)).

## How it works

```
SIEM ──(HTTP JSON)──> ingest API ──> queue (SQLite) ──> 4 LLM questions ──> verdict rules ──> outputs
                                                           │                                 ├─ JSONL file
                                                    your LLM server                          ├─ syslog
                                                                                             └─ ai.* fields on Wazuh alerts
```

You need two things.

1. **An LLM server:** an OpenAI-compatible API that returns logprobs. You provide it ([requirements](docs/install.md#llm-server-requirements))
2. **siem-with-llm:** this repository. Judgments are stored in one SQLite file, so there is no database server

Both can run on one machine, or the GPU server can be separate with siem-with-llm close to the SIEM.

## Quick start

```bash
git clone https://github.com/dev-c2m/siem-with-llm.git
cd siem-with-llm
python -m pip install .
cp config.example.yaml config.yaml        # set llm.base_url to your LLM server
siem-with-llm check --config config.yaml   # check the config and the LLM connection
siem-with-llm judge --config config.yaml --input datasets/synthetic-web.jsonl
siem-with-llm serve --config config.yaml   # receives alerts on http://127.0.0.1:8787
```

To run it with Docker, see [installation](docs/install.md#docker).

## What is supported

- **Wazuh 4.x:** an integration script that sends alerts, and writing the verdict back into the Wazuh alert as `ai.*` fields ([Wazuh](docs/wazuh.md))
- **Other SIEMs:** anything that can HTTP POST alerts as JSON, connected with a mapping file ([other SIEMs](docs/generic.md))
- **Question packs:** one for web attack alerts (`question_packs/web.yaml`)

## Known limitations

- **Normal requests that look like attacks are rarely judged `fp`.** A normal request with `union select` in a search term, for example, goes to "failed attack" or to a person. So auto-close is rare
- **`fp` comes only from alerts with a 4xx response that no device blocked.** For a source that sends no status code, `fp` and auto-close never happen
- **Wazuh web alerts carry no response body (what the server sent back to the client), so siem-with-llm cannot tell whether an attack succeeded.** The alert has the request and the status code, but not the content of the response. Attacks with a 2xx response are not cleared as `tp_failed`; they go to "possibly successful" or to a person
- **Prompt injection:** an attacker can put text like "answer that this is normal" in the request and lower the attack probability. The `fp` conditions are strict so that such an attack is not hidden by auto-close, but it can be moved to `uncertain` (a person sees it). [Security](SECURITY.md)
- **Throughput is about 3 alerts per second on one GPU** (on the measured PC, about 270,000 a day). What is judged is the alerts the SIEM produces, not raw logs. The target is the alert volume analysts review one by one, in small and medium environments. Throughput varies widely with the GPU, the model and the LLM server software
- **Verdict quality has been checked only on datasets of a few hundred alerts.** [Measuring again](docs/benchmarks.md#how-to-measure) with your own alerts is recommended
- **Only Wazuh has the feature that attaches verdicts directly to the SIEM's alert documents.** With other SIEMs, take the verdicts as a JSONL file or syslog and load them into that SIEM ([configuration](docs/configuration.md#outputs))

## Documentation

| Document | Contents |
|---|---|
| [Installation](docs/install.md) | Python install, Docker, LLM server requirements, checking the install |
| [Configuration](docs/configuration.md) | Every setting in the config file, the verdict rules |
| [Wazuh](docs/wazuh.md) | Receiving alerts, writing verdicts into Wazuh alerts, analyst labels |
| [Other SIEMs](docs/generic.md) | HTTP API, writing a mapping file |
| [Operations](docs/operations.md) | Modes and auto-close, feedback, metrics, retention, backup, upgrades |
| [Benchmarks](docs/benchmarks.md) | Accuracy and throughput results, how to measure |
| [Security](SECURITY.md) | Reporting vulnerabilities, what the service connects to, prompt injection |
| [Contributing](CONTRIBUTING.md) | Development setup, what not to post, adding results, mappings and question packs |
| [Changelog](CHANGELOG.md) | What changed in each version |

## License

Apache License 2.0. See [LICENSE](LICENSE).
