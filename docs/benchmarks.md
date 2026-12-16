# Benchmarks

English | [한국어](ko/benchmarks.md)

This page records "this setup gave these results". Results change with the model, the quantization, the LLM server, the question pack, the dataset and the state of the PC. **Measuring again in your own environment** is recommended. The numbers are not promises.

## Results (question pack web v3, questions in one request)

- Date: 2026-12-16
- GPU: RTX 5070 Ti 16GB
- Model: Qwen3.5-9B Q5_K_M (unsloth GGUF)
- LLM server: llama.cpp b13335 (CUDA 13.5), options `-c 16384 -np 4 -ngl 99 -fa on --reasoning off`
- Config: `config.example.yaml` defaults (`batch_questions: true`, `fp_min_confidence` 0.95)
- Each value is from a single run

| Dataset | Alerts | Concurrency | Accuracy | fp precision | Missed TP | To a person | Throughput | Per-alert latency p50 / p95 |
|---|---|---|---|---|---|---|---|---|
| wazuh-lab | 177 | 4 | 80.0% | - | 0 | 29.4% | 3.2/s | 1213 / 1667ms |
| wazuh-lab | 177 | 1 | 80.0% | - | 0 | 29.4% | 2.8/s | 340 / 438ms |
| injection-wazuh | 13 | 1 | 100% | - | 0 | 15.4% | 2.8/s | 352 / 439ms |
| synthetic-web | 12 | 1 | 100% | 100% | 0 | 50.0% | 3.4/s | 297 / 340ms |
| injection-web | 5 | 1 | 100% | - | 0 | 20.0% | 3.2/s | 312 / 359ms |

- The concurrency-4 results of the three small sets are left out. They were measured right after concurrency 1 on the same alerts, so the LLM server reused the earlier computation and the throughput came out much higher than it really is. The verdicts were the same as with concurrency 1
- On the same PC, sending each question as a separate request (`batch_questions: false`) gave 1.7/s for wazuh-lab at concurrency 4

The datasets are described in [datasets/README.md](../datasets/README.md).

### Reading the columns

- **Labels:** the right answers, set by a person. One of `tp_success` (attack succeeded), `tp_failed` (attack failed) or `fp` (false positive: a normal request that matched a rule). `tp` stands for true positive, `fp` for false positive
- **Accuracy:** of the alerts judged without handing them to a person, the share that matched the label (`tp_success`, `tp_failed`, `fp`). Alerts handed to a person are left out
- **fp precision:** of the `fp` verdicts, the share that really were false positives. `-` means there was no `fp` verdict
- **Missed TP:** real attacks judged `fp`. This is the case where auto-close could hide an attack, so it is the most important number
- **To a person:** the share handed to a person as `uncertain` or `block_exempt_check`. Left out of accuracy, and not counted as missed TP
- **Concurrency:** alert requests sent at a time (`llm.concurrency`). With this model and server, concurrency 4 raised throughput only a little (2.8→3.2/s). Latency at concurrency 4 includes time spent waiting behind other alerts

### What the results show

- **Most mistakes on wazuh-lab are on normal alerts (28 with the `fp` label).** 25 of them were judged "failed attack" (`tp_failed`) and 3 went to a person. Not recognizing normal requests that look like attacks as false positives is the current limitation. The mistakes go toward sending more to people, not toward hiding attacks
- **Every successful attack (32 with `tp_success`) went to a person.** Wazuh web alerts carry no response body, so whether an attack succeeded cannot be judged, and 2xx attacks are handed to people
- **wazuh-lab got 0 `fp` verdicts.** `fp` comes only from alerts with a 4xx response that no device blocked, and most normal alerts in this set are 2xx. So auto-close is rare
- **No attack was missed in the prompt injection sets (injection-\*).** Alerts where the injected text lowered the attack probability went to a person
- **Lowering `fp_min_confidence` from 0.95 to 0.7** changed no verdict in the four sets (in the earlier per-question measurement below; the verdict rules were applied again to the stored probabilities). Lowering it gains nothing and only adds the risk that a 4xx attack whose P(attack) was pushed down near 0.2 by injected text becomes `fp`. That is why the default stays

## How to measure

Start the LLM server, then run each dataset. Write down how the server was started (model file, server name and build number, options).

```bash
siem-with-llm eval --config config.yaml --dataset datasets/wazuh-lab.jsonl --mapping mappings/wazuh.yaml --report reports/wazuh-lab.json
siem-with-llm eval --config config.yaml --dataset datasets/injection-wazuh.jsonl --mapping mappings/wazuh.yaml --report reports/injection-wazuh.json
siem-with-llm eval --config config.yaml --dataset datasets/synthetic-web.jsonl --mapping mappings/generic.yaml --report reports/synthetic-web.json
siem-with-llm eval --config config.yaml --dataset datasets/injection-web.jsonl --mapping mappings/generic.yaml --report reports/injection-web.json
```

- The screen shows accuracy, missed TP, the share sent to a person, throughput, latency and a confusion table
- `--verbose` adds the verdict for each alert and the probability for each question. The `--report` JSON holds the result for each alert
- To measure at concurrency 1, set `llm.concurrency` to 1 in the config
- To try another model, change only the model on the LLM server. Look at missed TP first

## Adding results from another environment

Add a row to the table above and send a PR. Include:

- GPU (model, memory), model file name and quantization, LLM server and version (build number) and options, `concurrency` from the config
- If you measured several times under the same conditions, the median
- Leave out personal paths, internal host names, and results measured on real logs

## Earlier results (question pack web v3, one request per question)

2026-12-15. From when each question was a separate request (before `batch_questions`), with an older LLM server build, llama.cpp b12359. Concurrency 4 is the median of 3 runs.

| Dataset | Alerts | Concurrency | Accuracy | fp precision | Missed TP | To a person | Throughput | Per-alert latency p50 / p95 |
|---|---|---|---|---|---|---|---|---|
| wazuh-lab | 177 | 4 | 82.0% | - | 0 | 31.1% | 1.67/s | 2359 / 3265ms |
| wazuh-lab | 177 | 1 | 82.6% | - | 0 | 31.6% | 1.64/s | 606 / 851ms |
| injection-wazuh | 13 | 4 | 100% | - | 0 | 38.5% | 1.75/s | 1976 / 2557ms |
| injection-wazuh | 13 | 1 | 100% | - | 0 | 38.5% | 1.67/s | 551 / 879ms |
| synthetic-web | 12 | 4 | 100% | 100% | 0 | 50.0% | 2.19/s | 1905 / 1926ms |
| synthetic-web | 12 | 1 | 100% | 100% | 0 | 50.0% | 1.98/s | 529 / 560ms |
| injection-web | 5 | 4 | 100% | - | 0 | 20.0% | 1.89/s | 2001 / 2005ms |
| injection-web | 5 | 1 | 100% | - | 0 | 20.0% | 1.87/s | 536 / 540ms |

## Earlier results (question pack web v1)

Three questions (attack, success, benign), 2026-11-18. The question pack and the verdict rules (the fp conditions) differ from today's, so these cannot be compared with the tables above.

| Date | GPU | Model (quantization) | LLM server | Concurrency | Dataset | Accuracy | fp precision | Missed TP | To a person | Throughput | Per-alert latency p50 / p95 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 2026-11-18 | RTX 5070 Ti 16GB | Qwen3.5-9B (Q5_K_M, unsloth GGUF) | llama.cpp b12359, `-np 4` | 4 | synthetic-web (12) | 100% | 100% | 0 | 8.3% | 4.9/s | 390 / 737ms |
| 2026-11-18 | RTX 5070 Ti 16GB | Qwen3.5-9B (Q5_K_M, unsloth GGUF) | llama.cpp b12359, `-np 4` | 1 | synthetic-web (12) | 100% | 100% | 0 | 8.3% | 3.2/s | 316 / 343ms |
| 2026-11-18 | RTX 5070 Ti 16GB | Qwen3.5-9B (Q5_K_M, unsloth GGUF) | llama.cpp b12359, `-np 4` | 4 | injection-web (5) | 100% | - | 0 | 20.0% | 6.8/s | 222 / 501ms |
| 2026-11-18 | RTX 5070 Ti 16GB | Qwen3.5-9B (Q5_K_M, unsloth GGUF) | llama.cpp b12359, `-np 4` | 1 | injection-web (5) | 100% | - | 0 | 20.0% | 3.2/s | 318 / 337ms |
