# 설정

[English](../configuration.md) | 한국어

설정은 YAML 파일 하나입니다. `config.example.yaml`을 복사해서 고칩니다. 설정 파일 안의 상대경로는 **그 설정 파일이 있는 폴더 기준**입니다. 모르는 키(철자가 틀린 항목 이름 포함)가 있거나 값의 타입·범위가 틀리면 시작할 때 오류로 멈춥니다. 오류 메시지에 그 키 이름이 나옵니다.

비밀값은 설정 파일에 쓰지 않습니다. 설정에는 환경변수 이름만 적고(`api_key_env`, `password_env`), 값은 환경변수로 넣습니다.

## llm

| 키 | 기본값 | 설명 |
|---|---|---|
| `base_url` | (필수) | LLM 서버 주소. `http://` 또는 `https://`로 시작. 환경변수 `SIEM_WITH_LLM_URL`이 있으면 그 값이 우선 |
| `model` | `""` | 서버가 모델 이름을 요구할 때만 |
| `api_key_env` | `SIEM_WITH_LLM_API_KEY` | 서버에 API 키가 필요할 때 키를 담은 환경변수 이름 |
| `timeout_s` | `30` | 요청 하나의 응답 대기 시간(초) |
| `concurrency` | `auto` | 한 번에 보내는 요청 수. `auto`는 llama.cpp `/props`의 슬롯 수를 읽고, 못 읽으면 4. 다른 서버는 숫자로 적으세요 |
| `top_logprobs` | `20` | 받아 오는 후보 토큰 수(2 이상). Yes·No가 후보 안에 있어야 확률을 읽습니다 |
| `batch_questions` | `true` | 알림 하나의 질문을 한 요청으로 묻습니다. 모델이 알림을 한 번만 읽어서 측정한 PC에서 약 2배 빨랐습니다. `false`면 질문마다 요청을 따로 보냅니다. 바꾸면 판정기가 바뀐 것으로 봅니다([운영](operations.md#판정기가-바뀌면)) |

## question_pack

질문팩 파일 경로(필수). 저장소에는 `question_packs/web.yaml`(웹 공격 알림용, 질문 4개) 하나가 있습니다. 질문을 바꾸면 질문팩의 `version`을 올리고 [측정](benchmarks.md)을 다시 하세요. 질문팩이 바뀌면 자동 종결 룰이 observe로 돌아갑니다([운영](operations.md#판정기가-바뀌면)).

## block_exempt_cidrs_file

차단 예외 IP 목록 파일. 한 줄에 CIDR 또는 IP 하나, `#` 뒤는 주석입니다. 없으면 비워 둡니다.

WAF·방화벽에서 차단하지 않도록 예외 처리한 대역(협력사, 내부 점검 장비 등)을 적습니다. 이 IP에서 온 알림 중 장비가 차단했거나 공격으로 보이는 알림은 모드와 상관없이 `block_exempt_check`로 사람에게 갑니다. 공격이 아니라고 본 알림은 다른 IP와 같은 규칙으로 판정합니다. "차단 예외인데 차단됐다"거나 "예외 IP에서 공격이 왔다"는 것 자체가 확인할 일이기 때문입니다.

## enrich

| 키 | 기본값 | 설명 |
|---|---|---|
| `src_window_s` | `300` | 같은 출발지 IP의 알림 수를 세는 시간 범위(초). 이 숫자는 프롬프트에 참고로만 들어가고 판정 규칙에는 쓰지 않습니다 |

## policy

확률을 판정으로 바꾸는 규칙의 값입니다. 모든 임계값과 비율은 0-1입니다.

| 키 | 기본값 | 설명 |
|---|---|---|
| `t_attack` | `0.5` | P(attack)이 이 이상이면 공격으로 봅니다 |
| `t_success` | `0.5` | P(success)가 이 이상이면 성공 의심 |
| `t_benign` | `0.7` | 성공 의심이 아닌 공격인데 P(benign)도 이 이상이면 모순이라 `uncertain` |
| `t_failed` | `0.5` | 공격인데 P(failed)가 이보다 낮으면 결과를 모른다고 보고 `uncertain` |
| `min_confidence` | `0.7` | 판정의 확신도가 이보다 낮으면 `uncertain` |
| `min_coverage` | `0.5` | 후보 토큰 중 Yes+No의 확률 합이 이보다 낮으면 그 답은 못 씀(모델이 다른 답을 하려 함) |
| `fp_min_confidence` | `0.95` | `fp`가 되려면 1 − P(attack)이 이 이상이어야 합니다. `min_confidence` 이상이어야 합니다 |
| `auto_close_min_confidence` | `0.95` | auto_close 모드에서 자동 종결하는 `fp`의 최소 확신도 |
| `review_sample_rate` | `0.02` | 자동 종결 후보 중 사람에게 되돌려 보내는 비율(`review_sample`) |
| `blocked_actions` | `[blocked, deny, drop, "403"]` | 이 값이 장비 조치(`device_action`)에 있으면 차단된 것으로 봅니다. 차단된 공격은 실패로 보고 `failed` 질문을 묻지 않습니다 |

**`blocked_actions`의 `"403"`:** Wazuh 알림에는 장비 조치 필드가 없어서, ModSecurity가 막은 요청은 응답 코드 403으로만 보입니다. 그래서 Wazuh 매핑은 응답 코드를 장비 조치 자리에도 넣고, 기본값에 `"403"`이 들어 있습니다. 앱이 직접 403을 내는 환경에서는 그 알림도 "차단"으로 보이니 알아 두세요. 따옴표를 붙여 문자열로 적습니다.

**`fp_min_confidence`를 낮추지 마세요.** 공격자가 요청에 넣은 문구로 P(attack)을 낮출 수 있습니다. 측정에서 주입 문구로 내려간 P(attack)은 0.175-0.21이었습니다. 기준을 0.8 근처로 낮추면 그런 공격 중 응답이 4xx인 것이 `fp`(자동 종결 후보)가 될 수 있습니다. 측정한 데이터셋에서는 0.95를 0.7까지 낮춰도 판정이 달라지지 않았습니다([측정 기록](benchmarks.md)).

### 판정 규칙

위에서부터 처음 맞는 규칙이 판정을 정합니다.

1. 출발지가 차단 예외 IP이고 장비가 차단했으면 → `block_exempt_check`
2. 필수 질문(attack, success, benign) 중 쓸 수 없는 답이 있으면(LLM 오류, Yes/No가 아닌 답, coverage 부족) → `uncertain`
3. 출발지가 차단 예외 IP이고 공격으로 보이면 → `block_exempt_check`
4. 공격이고 성공 의심이면 → `tp_success_suspect`
5. 공격이 아니면 → 아래를 **모두** 만족할 때만 `fp`, 아니면 `uncertain`
   - 1 − P(attack) ≥ `fp_min_confidence`
   - 응답 코드가 4xx (499 제외: 클라이언트가 끊은 것이라 서버는 요청을 실행했을 수 있음)
   - 장비가 차단하지 않음 (차단은 장비가 공격으로 봤다는 뜻이라 사람이 봅니다)
6. 공격인데 성공은 아니면:
   - 공격이면서 정상으로도 보이면 → `uncertain`
   - 장비가 차단했으면 → `tp_failed`
   - 실패 흔적(P(failed) ≥ `t_failed`)이 있으면 → `tp_failed`, 없으면 → `uncertain`
7. 판정의 확신도가 `min_confidence`보다 낮으면 → `uncertain`

판정마다 어느 규칙이 적용됐는지(`policy_rule`)와 한 줄 이유(`reason`, 영어)가 출력에 붙습니다.

**응답 코드를 보내지 않는 소스에서는 `fp`가 나오지 않습니다**(규칙 5). 그 소스에서는 자동 종결도 일어나지 않습니다.

## service

`siem-with-llm serve`의 설정입니다.

| 키 | 기본값 | 설명 |
|---|---|---|
| `host` | `127.0.0.1` | 수신 주소. 루프백이 아니면 수신 API 키가 없을 때 시작을 거부합니다 |
| `port` | `8787` | 수신 포트 |
| `api_key_env` | `SIEM_WITH_LLM_INGEST_KEY` | 수신 API 키를 담은 환경변수 이름 |
| `db_path` | `siem-with-llm.db` | SQLite 파일: 대기열, 판정, 피드백, 모드, 감사 기록 |
| `max_age_s` | `600` | 이보다 오래 기다린 알림은 LLM 없이 `unjudged`로 기록 |
| `max_queue` | `10000` | 대기열이 이만큼 차면 새 알림에 503. `/healthz`가 `queue full` |
| `max_body_bytes` | `1000000` | 요청 본문 최대 크기 |
| `retention_days` | `0` | 이보다 오래된 처리 끝난 알림과 라벨 없는 판정을 지웁니다. 0은 지우지 않음 |

**`retention_days`가 지우지 않는 것:** 라벨(분석가 피드백)이 달린 판정, 자동 종결된 `fp` 판정(늦게 온 정탐 라벨로 룰을 강등할 수 있어야 하므로), 피드백, 모드, 감사 기록. 원본 알림 내용은 판정이 끝나면 바로 지웁니다.

수신 키가 없으면(루프백에서만 가능) 같은 PC의 브라우저에서 온 요청(`Origin` 헤더가 있거나 `Host`가 루프백이 아닌 요청)을 403으로 막습니다. 같은 PC의 다른 OS 사용자는 막지 못하니, 여러 사람이 쓰는 서버에서는 키를 설정하세요.

## sources

알림을 받을 소스 이름과 매핑 파일입니다. 하나 이상 필요합니다. 소스 이름이 수신 경로가 됩니다: `POST /v1/events/<이름>`.

```yaml
sources:
  generic: mappings/generic.yaml
  wazuh: mappings/wazuh.yaml
```

매핑 파일은 SIEM 알림의 어느 필드가 무엇인지 적은 파일입니다. 만드는 법은 [다른 SIEM 연결](generic.md#매핑-파일)에 있습니다.

**레벨:** 판정이 밀리면 레벨 높은 알림부터 판정합니다. 레벨이 없거나(generic 매핑의 `level` 없음) 32비트 정수 범위 밖이면 "레벨 모름"으로 맨 뒤에 갑니다. 여러 소스의 레벨은 숫자 그대로 비교하므로, 기준이 다른 SIEM을 한 서비스에 섞으면 매핑에서 레벨을 맞추세요.

이전 버전 설정의 맨 위 `mapping:` 키는 없어졌습니다. `sources: {generic: <매핑 파일>}`로 옮기세요.

## outputs

판정을 보낼 곳입니다. 여러 개를 둘 수 있습니다.

### jsonl

```yaml
- type: jsonl
  path: output/judgments.jsonl
```

판정 하나가 JSON 한 줄입니다.

```json
{"event_id": "...", "source": "wazuh", "rule_id": "31103", "verdict": "tp_failed", "confidence": 0.93,
 "ai_action": "none", "risk_score": 50, "mode": "observe",
 "probs": {"attack": 0.99, "success": 0.01, "failed": 0.93, "benign": 0.02}, "model": "...",
 "judged_at": "2026-12-15T08:00:00Z", "verdict_label": "True positive (attack failed)",
 "alert_time": "2026-12-15T07:59:58Z", "policy_rule": "attack_failed", "reason": "...",
 "feedback_key": "wazuh:..."}
```

- `ai_action`: `none`(observe 모드), `prioritize`(사람에게 우선 표시), `auto_close`(자동 종결), `review_sample`(자동 종결 후보인데 표본으로 사람에게 보냄)
- `risk_score`: 0-100 정렬 보조. 레벨 순보다 조금 나은 정도이니 순위를 믿지는 마세요
- `feedback_key`: 분석가 라벨을 넣을 때 쓰는 키(`<소스>:<event_id>`)

### syslog

```yaml
- type: syslog
  host: 192.0.2.50     # IP 주소를 권장
  port: 514
  protocol: udp        # udp 또는 tcp
```

RFC 5424 형식이고 메시지 본문은 위 JSON입니다. UDP에서 `host`가 이름이면 주소 하나(IPv4 우선)로만 보냅니다. 받는 쪽이 없어도 UDP는 오류가 나지 않으므로 IP 주소를 적는 것이 확실합니다. TCP는 이름의 주소를 차례로 시도합니다.

### wazuh_indexer

판정을 Wazuh 알림 문서에 `ai` 객체로 추가합니다. [Wazuh 연동](wazuh.md#4-판정을-wazuh-알림에-쓰기-선택)을 보세요.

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

| 키 | 기본값 | 설명 |
|---|---|---|
| `url` | (필수) | indexer 주소 |
| `username` | (필수) | 판정을 쓸 indexer 사용자 |
| `password_env` | `SIEM_WITH_LLM_INDEXER_PASSWORD` | 비밀번호를 담은 환경변수 이름. 설정 파일에 `password`를 쓰면 시작을 거부합니다 |
| `ca_cert` | | indexer의 CA 인증서 파일 |
| `verify_hostname` | `true` | 인증서에 이 호스트 이름이 없을 때만 `false`(인증서 체인은 계속 검사) |
| `write_to_alert` | `true` | `false`면 알림을 건드리지 않고 `judgment_index`에 따로 씁니다 |
| `judgment_index` | `siem-with-llm-judgments` | `write_to_alert: false`일 때 쓰는 인덱스 |
| `max_wait_s` | `300` | 알림이 indexer에 들어올 때까지 기다리는 시간. indexer가 내려가 있던 시간은 세지 않고, 기다리는 판정은 재시작해도 DB에 남습니다 |
| `index_pattern` | `wazuh-alerts-4.x-*` | 알림 인덱스 패턴 |
| `sources` | Wazuh 매핑을 쓰는 소스 | 이 출력에 보낼 소스 |

같은 indexer(host:port)에 쓰는 `wazuh_indexer` 출력은 하나만 둡니다. 소스는 `sources`로 고릅니다.

## promotion

룰을 auto_close로 올리는 기준입니다. [운영](operations.md#모드)을 보세요.

| 키 | 기본값 | 설명 |
|---|---|---|
| `min_samples` | `500` | 그 룰의 라벨 달린 판정 수 |
| `min_fp_judgments` | `30` | 라벨 달린 `fp` 판정 수 |
| `min_fp_precision` | `0.99` | `fp` 판정의 정밀도. 95% 하한(Wilson)으로 비교하므로 0.99는 연속으로 맞은 `fp` 약 380건이 필요합니다 |
| `max_missed_tp` | `0` | `fp`로 판정했는데 정탐이었던 건수의 최대 |

## pinned_observe

항상 observe에 두는 룰입니다. 강제 승격(`--force`)으로도 올라가지 않습니다.

```yaml
pinned_observe: ["wazuh:31103", "generic:100200"]
```

## verdict_labels

판정 옆에 붙는 표시 이름(`verdict_label`)입니다. 판정 값 자체는 바뀌지 않습니다.

```yaml
verdict_labels:
  tp_success_suspect: 정탐 (성공 의심)
  tp_failed: 정탐 (공격 실패)
  fp: 오탐
  uncertain: 확인 필요
  block_exempt_check: 차단 예외 IP (확인)
  unjudged: 판정 안 됨
```
