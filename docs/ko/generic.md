# 다른 SIEM 연결

[English](../generic.md) | 한국어

Wazuh가 아닌 SIEM은 HTTP API로 연결합니다. SIEM이 알림을 JSON으로 POST할 수 있으면(웹훅, 알림 액션, 스크립트 등) 됩니다. SIEM마다 필드 이름이 다르므로 **매핑 파일**로 맞춥니다.

판정은 JSONL 파일이나 syslog로 내보냅니다([설정](configuration.md#outputs)). SIEM이 이것을 읽어 들이게 하면 알림과 판정을 같이 볼 수 있습니다. 알림 하나의 판정은 [판정 조회 API](#판정-조회-get-v1judgments소스event_id)로도 가져옵니다. 판정을 SIEM의 알림 문서에 직접 붙이는 기능은 Wazuh용만 있습니다.

## HTTP API

기본 주소는 `http://127.0.0.1:8787`입니다. `service.host`를 루프백이 아닌 주소로 열면 수신 키가 필수입니다.

**인증:** `X-API-Key: <키>` 또는 `Authorization: Bearer <키>`. 수신 키를 설정하지 않았으면(루프백에서만 가능) 인증 없이 받지만, 브라우저에서 온 요청은 막습니다.

### 알림 보내기: `POST /v1/events/<소스>`

`<소스>`는 설정의 `sources` 이름입니다. 본문은 JSON 객체 하나 또는 객체 목록입니다.

```bash
curl -X POST http://127.0.0.1:8787/v1/events/generic \
  -H "X-API-Key: $SIEM_WITH_LLM_INGEST_KEY" -H "Content-Type: application/json" \
  -d '{"id": "evt-1", "rule_id": "100200", "level": 10, "description": "SQL injection attempt",
       "src_ip": "192.0.2.10", "method": "GET", "url": "/item.php?no=1%20OR%201=1", "status": 403}'
```

| 응답 | 뜻 |
|---|---|
| `202` | 받음. `{"accepted": 1, "duplicates": 0, "rejected": []}`. 일부만 거부되면 `rejected`에 위치와 이유 |
| `400` | 본문이 JSON이 아니거나, 모든 알림이 거부됨(필수 값 없음 등) |
| `401` | 수신 키가 없거나 틀림 |
| `403` | 수신 키 없는 서비스에 브라우저(`Origin` 헤더)나 다른 호스트 이름(`Host`)으로 온 요청 |
| `404` | 설정에 없는 소스 |
| `405` | POST가 아닌 요청 |
| `413` | 본문이 `service.max_body_bytes`보다 큼 |
| `503` | 대기열이 가득 참(`service.max_queue`). 나중에 다시 보내세요 |

같은 소스에서 같은 `event_id`가 다시 오면 중복으로 버립니다(`duplicates`). 그래서 실패했을 때 같은 알림을 다시 보내도 안전합니다. 받은 알림은 대기열(SQLite)에 들어가고, 판정은 순서대로 따로 진행됩니다. 응답은 판정을 기다리지 않습니다.

### 판정 조회: `GET /v1/judgments/<소스>/<event_id>`

판정이 끝났으면 [JSONL 출력](configuration.md#jsonl)과 같은 JSON, 아직이면 `404`입니다.

### 라벨 넣기: `POST /v1/feedback`

```bash
curl -X POST http://127.0.0.1:8787/v1/feedback \
  -H "X-API-Key: $SIEM_WITH_LLM_INGEST_KEY" -H "Content-Type: application/json" \
  -d '[{"source": "generic", "event_id": "evt-1", "label": "tp_failed", "analyst": "kim"}]'
```

`label`은 `tp_success`, `tp_failed`, `fp` 중 하나입니다. 응답은 `{"recorded": 1, "missed_tp": 0, "demoted": []}`입니다. `missed_tp`는 `fp`로 판정했는데 정탐이었던 건수이고, 그 때문에 observe로 내려간 룰이 `demoted`에 나옵니다. CSV로 한꺼번에 넣으려면 `siem-with-llm feedback import`를 씁니다([운영](operations.md#피드백)).

### 상태: `GET /healthz`, `GET /metrics`

`/healthz`는 인증 없이 부를 수 있고 `{"status": "ok", "pending": <대기 건수>}`(200) 또는 `{"status": "degraded", "problems": [...]}`(503)를 돌려줍니다. `/metrics`는 Prometheus 형식 지표입니다([운영](operations.md#지표)).

## 매핑 파일

SIEM 알림의 어느 필드가 무엇인지 적습니다. `mappings/generic.yaml`을 복사해서 오른쪽 경로를 자기 SIEM에 맞게 고칩니다.

```yaml
name: mysiem               # 매핑 이름
source_siem: mysiem        # 알림을 만든 SIEM 이름(표시용)
event_id: alert.id         # 알림 고유 id 경로 (필수)
# event_id_scope: host.name  # id가 서버마다만 고유하면 범위 필드. 판정 키가 <id>@<범위>가 됨
fields:
  rule_id: rule.id         # 필수
  level: rule.severity
  description: rule.name
  timestamp: "@timestamp"
  src_ip: [source.ip, client.ip]   # 여러 경로: 처음 값이 있는 것을 씀
  url: http.request.url
  method: http.request.method
  user_agent: http.user_agent
  status: http.response.status_code
  device_action: event.action
untrusted: [description, method, url, user_agent]
```

- **경로:** 점으로 중첩 필드를 가리킵니다(`rule.id`). 목록으로 여러 경로를 주면 처음 값이 있는 것을 씁니다
- **필수:** 매핑 파일에는 `name`, `source_siem`, `event_id`, `fields.rule_id`가 있어야 합니다. 알림에서 `event_id`나 `rule_id` 값을 못 찾으면 그 알림은 거부됩니다(`rejected`)
- **없는 필드는 "모름"으로 처리합니다.** 다만 `status`가 없으면 `fp`가 나오지 않고(→ 자동 종결도 없음), `device_action`이 없으면 장비 차단을 판정에 쓰지 못합니다
- **`untrusted`:** 공격자가 바꿀 수 있는 필드. 프롬프트에서 "신뢰하지 않는 값" 블록에 따로 들어갑니다. 요청 내용이 들어가는 필드는 모두 넣으세요. 룰 설명에 요청 URI를 넣는 룰이 있으면 `description`도 넣습니다

### 쓸 수 있는 필드

| 필드 | 내용 |
|---|---|
| `rule_id` | SIEM 룰 id (필수). 모드와 승격은 룰별로 관리됩니다 |
| `level` | 룰 레벨(정수). 판정이 밀릴 때 높은 것부터 판정 |
| `description` | 룰 설명 |
| `timestamp` | 알림 시각(ISO 8601) |
| `src_ip` | 출발지 IP. 차단 예외 확인과 같은 IP 알림 수에 씀 |
| `dst` | 목적지(호스트, IP) |
| `asset` | 대상 자산 이름 |
| `method`, `url`, `user_agent` | HTTP 요청 |
| `status` | HTTP 응답 코드(정수) |
| `resp_bytes`, `baseline_bytes` | 응답 크기, 평소 응답 크기 |
| `ip_reputation` | 출발지 평판 |
| `device_action` | 보안 장비 조치(`blocked` 등). `policy.blocked_actions`와 비교 |
| `log` | 원본 로그 줄. 항상 신뢰하지 않는 값으로 들어감 |

### 확인

```bash
siem-with-llm mapping test --config config.yaml --mapping mappings/mysiem.yaml alert.json
```

`alert.json`은 SIEM 알림 하나(JSON) 또는 여러 줄(JSONL)입니다. 매핑된 필드, 못 찾은 필드와 경로, LLM에 가는 메시지가 나옵니다(기본 설정에서는 알림 하나에 질문을 모두 담은 메시지 한 벌). LLM은 부르지 않습니다. 맞으면 설정의 `sources`에 넣습니다.

```yaml
sources:
  mysiem: mappings/mysiem.yaml
```

수신 경로는 `/v1/events/mysiem`이 됩니다.

### 정확도 재기

라벨을 붙인 자기 알림 몇십 건으로 정확도를 재 보는 것을 권장합니다. 알림마다 `label`(`tp_success`, `tp_failed`, `fp`)을 넣은 JSONL을 만들고:

```bash
siem-with-llm eval --config config.yaml --dataset my-alerts.jsonl --mapping mappings/mysiem.yaml
```

실제 로그는 저장소에 넣지 말고 저장소 밖에 두세요.
