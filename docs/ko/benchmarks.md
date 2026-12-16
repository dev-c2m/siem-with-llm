# 측정 기록

[English](../benchmarks.md) | 한국어

이 문서는 "이런 환경에서 이런 결과가 나왔다"는 기록입니다. 결과는 모델, 양자화, LLM 서버, 질문팩, 데이터셋, PC 상태에 따라 달라집니다. **자기 환경에서 다시 재 보는 것**을 권장합니다. 숫자는 약속이 아닙니다.

## 결과 (질문팩 web v3, 질문을 한 요청으로)

- 날짜: 2026-12-16
- GPU: RTX 5070 Ti 16GB
- 모델: Qwen3.5-9B Q5_K_M (unsloth GGUF)
- LLM 서버: llama.cpp b13335 (CUDA 13.5), 옵션 `-c 16384 -np 4 -ngl 99 -fa on --reasoning off`
- 설정: `config.example.yaml` 기본값 (`batch_questions: true`, `fp_min_confidence` 0.95)
- 한 번씩 잰 값입니다

| 데이터셋 | 건수 | 동시 | 정확도 | fp 정밀도 | 정탐 누락 | 사람 확인 | 처리량 | 알림별 지연 p50 / p95 |
|---|---|---|---|---|---|---|---|---|
| wazuh-lab | 177 | 4 | 80.0% | - | 0 | 29.4% | 3.2건/초 | 1213 / 1667ms |
| wazuh-lab | 177 | 1 | 80.0% | - | 0 | 29.4% | 2.8건/초 | 340 / 438ms |
| injection-wazuh | 13 | 1 | 100% | - | 0 | 15.4% | 2.8건/초 | 352 / 439ms |
| synthetic-web | 12 | 1 | 100% | 100% | 0 | 50.0% | 3.4건/초 | 297 / 340ms |
| injection-web | 5 | 1 | 100% | - | 0 | 20.0% | 3.2건/초 | 312 / 359ms |

- 작은 세트 세 개는 동시 4 결과를 싣지 않았습니다. 동시 1 바로 뒤에 같은 알림을 다시 재서 LLM 서버가 앞의 계산을 재사용했고, 처리량이 실제보다 크게 나왔습니다. 판정은 동시 1과 같았습니다
- 같은 PC에서 질문마다 요청을 따로 보내면(`batch_questions: false`) wazuh-lab 동시 4가 1.7건/초였습니다

데이터셋 설명은 [데이터셋 설명](datasets.md)에 있습니다.

### 열 읽는 법

- **라벨:** 사람이 붙인 정답입니다. `tp_success`(공격 성공), `tp_failed`(공격 실패), `fp`(오탐: 정상 요청인데 룰에 걸린 알림) 중 하나입니다. `tp`는 true positive(정탐), `fp`는 false positive(오탐)의 줄임말입니다
- **정확도:** 사람에게 넘기지 않고 판정한 알림 중 라벨(`tp_success`, `tp_failed`, `fp`)과 맞은 비율. 사람 확인으로 넘긴 알림은 빠집니다
- **fp 정밀도:** `fp`로 판정한 것 중 실제 오탐 비율. `-`는 `fp` 판정이 없었다는 뜻입니다
- **정탐 누락:** 실제 공격을 `fp`로 판정한 수. 자동 종결로 공격이 숨을 수 있는 경우라 가장 중요한 숫자입니다
- **사람 확인:** `uncertain` 또는 `block_exempt_check`로 사람에게 넘긴 비율. 정확도에서 빠지고 정탐 누락으로 세지 않습니다
- **동시:** 한 번에 보내는 알림 요청 수(`llm.concurrency`). 이 모델·서버에서는 동시 4가 처리량을 조금만 늘렸습니다(2.8→3.2건/초). 동시 4의 지연에는 다른 알림을 기다린 시간이 섞입니다

### 결과에서 볼 것

- **wazuh-lab에서 틀린 것은 대부분 정상 알림(`fp` 라벨 28건)입니다.** 그중 25건을 "실패한 공격"(`tp_failed`)으로, 3건을 사람 확인으로 보냈습니다. 공격처럼 생긴 정상 요청을 오탐으로 보지 못하는 것이 지금의 한계입니다. 틀리는 방향은 공격을 숨기는 쪽이 아니라 사람에게 더 보내는 쪽입니다
- **성공한 공격(`tp_success` 32건)은 모두 사람 확인으로 갔습니다.** Wazuh 웹 알림에는 응답 본문이 없어서 성공 여부를 판정하지 못하고, 2xx 공격은 사람에게 넘깁니다
- **wazuh-lab에서 `fp` 판정은 0건이었습니다.** `fp`는 응답이 4xx이고 장비가 차단하지 않은 알림에서만 나오는데, 이 세트의 정상 알림은 대부분 2xx입니다. 그래서 자동 종결은 드뭅니다
- **프롬프트 주입 세트(injection-*)에서 공격을 놓친 경우는 0건입니다.** 주입 문구가 공격 확률을 낮춘 알림은 사람 확인으로 갔습니다
- **`fp_min_confidence`를 0.95에서 0.7까지 낮춰 봐도** 네 세트(질문마다 묻던 아래 이전 측정)에서 판정이 하나도 달라지지 않았습니다(저장된 확률에 판정 규칙만 다시 적용). 낮춰서 얻는 것은 없고, 주입 문구로 P(attack)이 0.2 근처까지 내려간 4xx 공격이 `fp`가 될 위험만 생깁니다. 기본값을 낮추지 않는 이유입니다

## 재는 방법

LLM 서버를 띄운 뒤, 데이터셋마다 실행합니다. 서버를 어떻게 띄웠는지(모델 파일, 서버 이름과 빌드 번호, 옵션)를 기록해 두세요.

```bash
siem-with-llm eval --config config.yaml --dataset datasets/wazuh-lab.jsonl --mapping mappings/wazuh.yaml --report reports/wazuh-lab.json
siem-with-llm eval --config config.yaml --dataset datasets/injection-wazuh.jsonl --mapping mappings/wazuh.yaml --report reports/injection-wazuh.json
siem-with-llm eval --config config.yaml --dataset datasets/synthetic-web.jsonl --mapping mappings/generic.yaml --report reports/synthetic-web.json
siem-with-llm eval --config config.yaml --dataset datasets/injection-web.jsonl --mapping mappings/generic.yaml --report reports/injection-web.json
```

- 화면에 정확도, 정탐 누락, 사람 확인 비율, 처리량, 지연, 혼동표가 나옵니다
- `--verbose`를 붙이면 알림별 판정과 질문별 확률이 나옵니다. `--report` JSON에는 알림별 결과가 들어갑니다
- 동시 1로 재려면 설정의 `llm.concurrency`를 1로 둡니다
- 다른 모델로 재 보려면 LLM 서버의 모델만 바꾸면 됩니다. 정탐 누락이 0인지 먼저 보세요

## 다른 환경 결과 추가하기

위 표에 행을 추가해 PR을 보내 주세요. 적을 것:

- GPU(모델명, 메모리), 모델 파일 이름과 양자화, LLM 서버와 버전(빌드 번호)·옵션, 설정의 `concurrency`
- 같은 조건으로 여러 번 쟀다면 중앙값
- 개인 경로, 사내 호스트 이름, 실제 로그로 잰 결과는 적지 않습니다

## 이전 기록 (질문팩 web v3, 질문마다 요청)

2026-12-15. 질문마다 요청을 따로 보내던 때(`batch_questions` 이전)이고 LLM 서버도 llama.cpp b12359로 더 옛 빌드입니다. 동시 4는 3번 잰 중앙값입니다.

| 데이터셋 | 건수 | 동시 | 정확도 | fp 정밀도 | 정탐 누락 | 사람 확인 | 처리량 | 알림별 지연 p50 / p95 |
|---|---|---|---|---|---|---|---|---|
| wazuh-lab | 177 | 4 | 82.0% | - | 0 | 31.1% | 1.67건/초 | 2359 / 3265ms |
| wazuh-lab | 177 | 1 | 82.6% | - | 0 | 31.6% | 1.64건/초 | 606 / 851ms |
| injection-wazuh | 13 | 4 | 100% | - | 0 | 38.5% | 1.75건/초 | 1976 / 2557ms |
| injection-wazuh | 13 | 1 | 100% | - | 0 | 38.5% | 1.67건/초 | 551 / 879ms |
| synthetic-web | 12 | 4 | 100% | 100% | 0 | 50.0% | 2.19건/초 | 1905 / 1926ms |
| synthetic-web | 12 | 1 | 100% | 100% | 0 | 50.0% | 1.98건/초 | 529 / 560ms |
| injection-web | 5 | 4 | 100% | - | 0 | 20.0% | 1.89건/초 | 2001 / 2005ms |
| injection-web | 5 | 1 | 100% | - | 0 | 20.0% | 1.87건/초 | 536 / 540ms |

## 이전 기록 (질문팩 web v1)

질문 3개(attack, success, benign), 2026-11-18. 지금 질문팩과 판정 규칙(fp 조건)이 달라서 위 표와 비교할 수 없습니다.

| 날짜 | GPU | 모델 (양자화) | LLM 서버 | 동시 | 데이터셋 | 정확도 | fp 정밀도 | 정탐 누락 | 사람 확인 | 처리량 | 알림별 지연 p50 / p95 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 2026-11-18 | RTX 5070 Ti 16GB | Qwen3.5-9B (Q5_K_M, unsloth GGUF) | llama.cpp b12359, `-np 4` | 4 | synthetic-web (12) | 100% | 100% | 0 | 8.3% | 4.9건/초 | 390 / 737ms |
| 2026-11-18 | RTX 5070 Ti 16GB | Qwen3.5-9B (Q5_K_M, unsloth GGUF) | llama.cpp b12359, `-np 4` | 1 | synthetic-web (12) | 100% | 100% | 0 | 8.3% | 3.2건/초 | 316 / 343ms |
| 2026-11-18 | RTX 5070 Ti 16GB | Qwen3.5-9B (Q5_K_M, unsloth GGUF) | llama.cpp b12359, `-np 4` | 4 | injection-web (5) | 100% | - | 0 | 20.0% | 6.8건/초 | 222 / 501ms |
| 2026-11-18 | RTX 5070 Ti 16GB | Qwen3.5-9B (Q5_K_M, unsloth GGUF) | llama.cpp b12359, `-np 4` | 1 | injection-web (5) | 100% | - | 0 | 20.0% | 3.2건/초 | 318 / 337ms |
