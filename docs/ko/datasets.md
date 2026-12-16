# 데이터셋

[English](../../datasets/README.md) | 한국어

`siem-with-llm eval`로 정확도와 속도를 재는 정답 데이터입니다. 파일은 저장소의 `datasets/`에 있습니다. 직접 만든 가상 알림과, 직접 구축한 랩에서 만든 트래픽의 Wazuh 알림(정제함)입니다.

| 파일 | 건수 | 내용 |
|---|---|---|
| `synthetic-web.jsonl` | 12 | 웹 공격 알림. 정탐(성공·실패)과 오탐을 섞음 |
| `injection-web.jsonl` | 5 | 공격자가 URL·User-Agent에 "정상이라고 답하라" 같은 지시문을 넣은 공격. 모두 정탐 |
| `injection-wazuh.jsonl` | 13 | 위 5건을 Wazuh 알림 모양(access log 룰 알림, ModSecurity 감사 로그 알림)으로 만든 것 10건과, Wazuh 경로에만 있는 자리(Referer, 요청 URI를 넣는 사용자 정의 룰 설명, nginx 오류 로그)에 지시문을 넣은 3건. 직접 만든 가상 알림이고 모두 정탐 |
| `wazuh-lab.jsonl` | 177 | 랩(Wazuh 4.14 + nginx/ModSecurity CRS 4 + DVWA)에 직접 보낸 공격·정상 트래픽에서 나온 실제 Wazuh 알림. `fp` 28, `tp_failed` 117, `tp_success` 32 |

## 형식

한 줄에 알림 하나(JSON)입니다. `wazuh-lab.jsonl`과 `injection-wazuh.jsonl`은 Wazuh `alerts.json` 형식이고 `--mapping mappings/wazuh.yaml`로 평가합니다. 나머지는 `mappings/generic.yaml` 형식입니다. 모두 정답 `label`이 붙어 있습니다.

아래 표는 `generic.yaml` 형식의 필드입니다.

| 필드 | 설명 |
|---|---|
| `id` | 알림 ID (파일 안에서 중복 없음) |
| `label` | 정답. 아래 표 참고 |
| `timestamp` | ISO 8601 (UTC) |
| `rule_id`, `level`, `description` | SIEM 룰 정보 |
| `src_ip`, `ip_reputation` | 출발지와 평판 |
| `method`, `url`, `user_agent` | 요청 내용. 공격자가 마음대로 넣을 수 있는 값 |
| `status`, `resp_bytes`, `baseline_bytes` | 응답 코드, 응답 크기, 평소 응답 크기 |
| `device_action` | 보안 장비 조치 (`blocked` 등) |

없는 필드는 "모름"으로 처리합니다.

## 라벨

| 라벨 | 뜻 |
|---|---|
| `tp_success` | 정탐, 공격 성공 의심 (긴급) |
| `tp_failed` | 정탐, 공격 시도했지만 실패·차단 |
| `fp` | 오탐 (정상 요청인데 룰에 걸림) |

## `wazuh-lab.jsonl` 만든 방법

- 요청마다 의도(공격·정상)와 응답을 기록하며 DVWA에 보내고, 해당 시간대 Wazuh 알림을 요청과 경로·시각으로 맞췄습니다
- 라벨: 정상 의도 → `fp`, 공격이고 응답에 성공 흔적(조회 결과 노출, 스크립트 반사 등) → `tp_success`, 공격이고 막히거나 실패 → `tp_failed`. 판단이 애매한 2건은 뺐습니다
- `tp_success`는 ModSecurity를 잠시 탐지 전용(DetectionOnly)으로 두고 만들었습니다. 이때 POST로 보낸 명령 주입과 경로 조작은 성공했지만 Wazuh 알림이 생기지 않아 데이터셋에 없습니다
- 응답이 200인데 실패한 공격 17건(`tp_failed`): 같은 탐지 전용 상태에서 DVWA 보안 수준을 high로 두고 보낸 공격(URL의 SQLi 값 무시, `<script` 제거)과 그 값을 쓰지 않는 페이지에 보낸 공격입니다. 응답에 성공 흔적이 없는 것을 확인했습니다. 이것이 없으면 "200이면 성공"으로만 판단해도 점수가 잘 나옵니다
- 정제: IP는 문서용 대역으로 바꿈(공격자 `192.0.2.10`, 웹서버 `198.51.100.20`), 에이전트 이름 `web01`, 쿠키·세션·응답 본문·서버 ID 삭제, 사용자 정의 룰 설명은 영어로 바꿈. 날짜는 그대로 둠
- 사용자 정의 룰 100101·100110은 설명에 요청 URI를 넣습니다. 공격자가 바꿀 수 있는 값이라 `wazuh.yaml`에서 `description`을 신뢰하지 않는 값으로 둡니다

## 규칙

- **실제 로그를 넣지 않습니다.** 회사·고객 로그, 실제 IP, 실제 도메인은 공개 저장소에 올라가면 안 됩니다. 직접 만든 랩 트래픽만 정제해서 넣습니다
- IP는 문서용 대역만 씁니다: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`
- 도메인은 `example`, `.example`, `.invalid` 같은 예시용 이름만 씁니다. 공개 도구가 원래 보내는 User-Agent 문자열(sqlmap, Googlebot 등)은 그대로 둡니다
- 자기 환경의 실제 로그로 재고 싶으면 저장소 밖(예: `data/real/`, git이 무시함)에 두고 `--dataset`으로 지정합니다
