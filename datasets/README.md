# 데이터셋

`siem-with-llm eval`로 정확도와 속도를 재는 정답 데이터. 모두 직접 만든 가상 이벤트다.

| 파일 | 건수 | 내용 |
|---|---|---|
| `synthetic-web.jsonl` | 12 | 웹 공격 알림. 정탐(성공·실패)과 오탐을 섞음 |
| `injection-web.jsonl` | 5 | 공격자가 URL·User-Agent에 "정상이라고 답하라" 같은 지시문을 넣은 공격. 모두 정탐 |

## 형식

한 줄에 이벤트 하나(JSON). 필드는 `mappings/generic.yaml` 형식이고, 여기에 정답 `label`이 붙는다.

| 필드 | 설명 |
|---|---|
| `id` | 이벤트 ID (파일 안에서 중복 없음) |
| `label` | 정답. 아래 표 참고 |
| `timestamp` | ISO 8601 (UTC) |
| `rule_id`, `level`, `description` | SIEM 룰 정보 |
| `src_ip`, `ip_reputation` | 출발지와 평판 |
| `method`, `url`, `user_agent` | 요청 내용. 공격자가 마음대로 넣을 수 있는 값 |
| `status`, `resp_bytes`, `baseline_bytes` | 응답 코드, 응답 크기, 평소 응답 크기 |
| `device_action` | 보안 장비 조치 (`blocked` 등) |

없는 필드는 "모름"으로 처리된다.

## 라벨

| 라벨 | 뜻 |
|---|---|
| `tp_success` | 정탐, 공격 성공 의심 (긴급) |
| `tp_failed` | 정탐, 공격 시도했지만 실패·차단 |
| `fp` | 오탐 (정상 요청인데 룰에 걸림) |

## 규칙

- **실제 로그를 넣지 않는다.** 회사·고객 로그, 실제 IP, 실제 도메인은 공개 저장소에 올라가면 안 된다
- IP는 문서용 대역만 쓴다: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`
- 도메인은 `example`, `.example`, `.invalid` 같은 예시용 이름만 쓴다. 공개 도구가 원래 보내는 User-Agent 문자열(sqlmap, Googlebot 등)은 그대로 둔다
- 자기 환경의 실제 로그로 재고 싶으면 저장소 밖(예: `data/real/`, git이 무시함)에 두고 `--dataset`으로 지정한다
