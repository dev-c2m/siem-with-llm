# 운영

[English](../operations.md) | 한국어

## 모드

모드는 **룰별로**(소스 + rule_id) 정합니다. 판정은 모드와 상관없이 같고, 판정을 보고 무엇을 할지(`ai_action`)만 달라집니다.

| 모드 | `ai_action` | 뜻 |
|---|---|---|
| `observe` (처음 기본값) | `none` | 판정만 기록합니다. 아무 알림도 닫지 않습니다 |
| `prioritize` | `prioritize` | 판정을 사람에게 우선순위 정보로 보여 줍니다 |
| `auto_close` | `auto_close` / `review_sample` / `prioritize` | 확신도가 `auto_close_min_confidence` 이상인 `fp`만 자동 종결. 그중 `review_sample_rate`(기본 2%)는 표본으로 사람에게 되돌림. 나머지 판정은 `prioritize` |

`block_exempt_check`는 모드와 상관없이 항상 `prioritize`입니다.

**처음에는 모두 observe입니다.** 판정을 지켜보고 라벨을 쌓은 뒤, 기준을 넘은 룰만 auto_close로 올립니다. siem-with-llm은 알림을 실제로 닫지 않습니다. `ai_action`을 보고 닫는 것은 SIEM이나 사용자의 처리 흐름입니다.

### 승격

```bash
siem-with-llm modes list --config config.yaml              # 룰별 모드와 라벨 통계
siem-with-llm modes list --config config.yaml --eligible   # 기준을 넘었는데 아직 auto_close가 아닌 룰
siem-with-llm modes set --config config.yaml wazuh 31103 auto_close --reason "4주 관찰, fp 정밀도 기준 넘음"
siem-with-llm modes history --config config.yaml           # 모드 변경 기록(최신순)
```

auto_close로 올리려면 그 룰이 설정의 `promotion` 기준을 모두 넘어야 합니다([설정](configuration.md#promotion)). 기본값으로는 라벨 달린 판정 500건, 라벨 달린 `fp` 판정 30건, `fp` 정밀도 0.99(95% 하한), 놓친 정탐 0건입니다. 기준을 못 넘었는데 올려야 하면 `--force --reason "<이유>"`를 씁니다. `pinned_observe`에 있는 룰은 `--force`로도 올라가지 않습니다. 모든 변경은 누가(`--actor`, 기본 현재 OS 사용자) 왜 했는지 감사 기록에 남습니다.

**참고:** Wazuh 웹 알림에서는 `fp`가 드물게 나와서([유의사항](README.md#유의사항)) 승격 기준이 쉽게 채워지지 않습니다. 기본 기준은 일부러 엄격하게 두었습니다.

### 자동 강등

- auto_close 룰에서 `fp`로 판정한 알림에 **정탐 라벨**(`tp_success`, `tp_failed`)이 들어오면 그 룰은 바로 observe로 내려갑니다(`max_missed_tp` 기본 0)
- 기록 보기: `siem-with-llm modes history --config config.yaml --action auto_demote`

### 판정기가 바뀌면

모델, 질문팩, 프롬프트 구성(`batch_questions` 포함), 판정 규칙(정책 로직이나 판정에 영향을 주는 `policy` 값)이 바뀌면 서비스가 이를 알아차리는 대로(보통 시작할 때, 모델 이름은 LLM 서버가 처음 응답할 때) **모든 auto_close 룰을 observe로 내립니다.** 옛 판정기로 쌓은 라벨은 새 판정기의 정확도를 말해 주지 않기 때문입니다. 승격 통계도 지금 판정기의 판정만 셉니다. `auto_close_min_confidence`와 `review_sample_rate`는 판정을 바꾸지 않으므로 여기에 들지 않습니다.

## 피드백

분석가가 판정이 맞았는지 라벨을 붙입니다. 라벨은 `tp_success`(공격 성공), `tp_failed`(공격 실패), `fp`(오탐) 셋입니다.

```bash
siem-with-llm feedback import --config config.yaml labels.csv
```

CSV에는 `label` 열과, 알림을 찾는 열 중 하나가 있어야 합니다.

- `ai.feedback_key` (`<소스>:<event_id>`, 판정 출력의 `feedback_key`)
- `event_id` (+ 선택 `source`, `analyst`). 소스가 하나뿐이면 `source`는 없어도 되고, 아니면 `--source`로 줍니다
- Wazuh의 `id`와 `manager.name`

`label`이 빈 줄은 건너뜁니다. Wazuh Discover에서 내보낸 CSV를 그대로 쓰는 방법은 [Wazuh 연동](wazuh.md#5-분석가-라벨-넣기)에 있습니다. HTTP로 넣으려면 `POST /v1/feedback`([다른 SIEM 연결](generic.md#라벨-넣기-post-v1feedback)).

## 대기열

받은 알림은 SQLite 대기열에 들어가고, 판정은 따로 진행됩니다. 판정이 밀리면 이 순서로 판정합니다.

1. 룰 레벨 높은 것부터
2. 같은 레벨에서는 출발지 IP별로 차례를 돌며(한 IP의 폭주가 다른 알림을 막지 않게)
3. 그 안에서는 최신 것부터

- 높은 레벨 알림이 판정 속도보다 빨리 들어오는 동안 낮은 레벨 알림은 판정되지 않고, `max_age_s`(기본 600초)가 지나면 `unjudged`로 기록됩니다. 판정 못 한 알림은 사람이 봐야 합니다
- 같은 출발지의 반복 알림을 묶어서 판정을 나눠 붙이지 않습니다. 반복 중 성공한 한 건이 묻히지 않게 하려는 것입니다
- 출발지 IP를 계속 바꾸는 폭주(봇넷 등)는 출발지별 차례를 피합니다. 레벨 순서는 그대로 적용됩니다
- LLM 서버가 응답하지 않으면 알림을 대기열로 되돌리고 다시 시도합니다(`unjudged`로 만들지 않음). 그동안에도 `max_age_s`는 지나갑니다
- 대기열이 `max_queue`만큼 차면 새 알림에 503을 돌려줍니다. Wazuh 연동 스크립트는 이때 알림을 보관했다가 다시 보냅니다

## 지표

`GET /metrics`는 Prometheus 형식입니다(수신 키 필요).

| 지표 | 뜻 |
|---|---|
| `siem_with_llm_queue_pending` | 판정 대기 중인 알림 수 |
| `siem_with_llm_queue_oldest_seconds` | 가장 오래 기다린 알림의 대기 시간 |
| `siem_with_llm_queue_wait_seconds` | 수신부터 판정까지 걸린 시간(히스토그램) |
| `siem_with_llm_judged_total{verdict=...}` | 판정 수 |
| `siem_with_llm_unjudged_total{reason=...}` | 판정 못 한 수(`stale`: 너무 오래 기다림, `no_mapping`, `mapping_failed`) |
| `siem_with_llm_judge_latency_ms_sum` / `_count` | 알림 하나 판정 시간 |
| `siem_with_llm_llm_up` | LLM 서버 응답 여부 |
| `siem_with_llm_llm_errors_total` | LLM이 응답하지 않아 대기열로 되돌린 수 |
| `siem_with_llm_ingest_accepted_total`, `_duplicates_total`, `_rejected_total`, `_queue_full_total` | 수신 결과 |
| `siem_with_llm_output_pending`, `_oldest_seconds`, `_errors_total`, `_dropped_total`, `_given_up_total` | 출력(특히 Wazuh indexer 쓰기) 상태 |
| `siem_with_llm_worker_last_pass_seconds` | 판정 작업이 마지막으로 돈 뒤 지난 시간 |

**자기 환경의 여유 보기:** 판정 용량은 GPU, 모델, 알림 모양, PC 상태에 따라 크게 다릅니다. `queue_oldest_seconds`가 계속 늘거나 `unjudged_total{reason="stale"}`가 늘면 들어오는 알림이 판정 용량을 넘은 것입니다. 보내는 알림을 줄이거나(Wazuh `<group>`, `<level>`), LLM 서버를 늘리세요.

**규모:** 판정 대상은 원본 로그가 아니라 SIEM이 만든 알림입니다. 측정한 PC(GPU 한 장)에서 실험실 Wazuh 알림 기준 초당 약 3.2건, 하루 약 27만 건이었습니다([측정 기록](benchmarks.md)). 여러 매니저가 있으면 매니저마다 siem-with-llm을 하나씩 두고, 모드와 라벨은 서비스마다 따로 관리됩니다.

## 보관

- **원본 알림 내용은 판정이 끝나면 바로 지웁니다**(디스크에서도 0으로 덮어씀). 판정 결과만 남습니다
- 판정 기록은 `service.retention_days`를 켜야 지웁니다. 기본값 0은 지우지 않습니다. 라벨 달린 판정, 자동 종결된 `fp` 판정, 피드백, 모드, 감사 기록은 지우지 않습니다([설정](configuration.md#service))
- DB 크기는 `db_path` 파일 크기로 봅니다

## 백업

```bash
siem-with-llm backup --config config.yaml backups/siem-with-llm-$(date +%F).db
```

- 서비스를 멈추지 않고 SQLite 온라인 백업을 만듭니다. 파일이 이미 있으면 `--force`가 필요합니다
- DB 크기만큼 디스크가 필요합니다
- 백업 파일에는 판정 기록이 들어 있으니 서비스 계정만 읽을 수 있게 두고, 서비스 계정으로 실행하세요

**복원:** 서비스를 멈춤 → `db_path` 파일을 백업 파일로 바꿈 → `siem-with-llm check` → 서비스 시작.

## 업그레이드

1. `backup`으로 DB를 백업합니다
2. 새 버전을 설치합니다(`git pull` 후 `python -m pip install .`, Docker는 `docker compose ... up -d --build`)
3. Wazuh indexer에 판정을 쓰고 있으면 매핑을 다시 적용합니다([Wazuh 연동](wazuh.md#업그레이드할-때))
4. `siem-with-llm check`로 확인하고 서비스를 시작합니다

DB에는 스키마 버전이 기록됩니다. 옛 DB는 새 버전이 자동으로 옮기고, 새 버전이 만든 DB를 옛 버전이 열면 분명한 오류로 멈춥니다. 판정 규칙이나 질문팩이 바뀐 버전이면 auto_close 룰이 observe로 내려갑니다([위](#판정기가-바뀌면)).
