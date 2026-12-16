# Wazuh 연동

[English](../wazuh.md) | 한국어

Wazuh 4.x와 연결하는 방법입니다. 두 부분으로 나뉩니다.

1. **알림 보내기 (필수):** Wazuh 매니저가 알림을 siem-with-llm으로 보냅니다
2. **판정을 Wazuh 알림에 쓰기 (선택):** 판정을 원본 알림 문서에 `ai.*` 필드로 추가해서, 대시보드에서 알림과 판정을 같이 봅니다

연동에 필요한 파일은 저장소의 `integrations/wazuh/`에 있습니다. 설치는 아래 순서대로 직접 합니다. 명령은 Wazuh 매니저·indexer 서버에서 실행합니다(root 권한 필요).

```
Wazuh 매니저 ──(연동 스크립트, HTTP)──> siem-with-llm ──> LLM 서버
                                             │
Wazuh indexer <──(판정을 ai.* 필드로)──────────┘
     │
Wazuh 대시보드 (Discover에서 알림과 ai.* 같이 보기)
```

## 1. siem-with-llm 준비

설정의 `sources`에 Wazuh를 넣습니다.

```yaml
sources:
  wazuh: mappings/wazuh.yaml
```

매니저와 siem-with-llm이 **다른 서버**에 있으면 다른 서버에서 받을 수 있게 엽니다. 이때 수신 키가 필수입니다.

```yaml
service:
  host: 0.0.0.0
  port: 8787
```

```bash
export SIEM_WITH_LLM_INGEST_KEY='<길고 무작위한 키>'   # 예: openssl rand -hex 32
siem-with-llm serve --config config.yaml
```

방화벽에서 매니저 IP만 8787에 들어오게 하세요. 수신은 HTTP이므로 망 밖을 지나가면 안 됩니다.

### 매핑 확인 (권장)

매니저의 `/var/ossec/logs/alerts/alerts.json`에서 알림 한 줄을 복사해 파일로 저장하고 확인합니다. LLM은 부르지 않습니다.

```bash
siem-with-llm mapping test --config config.yaml --source wazuh alert.json
```

매핑된 필드, 못 찾은 필드와 그 경로, LLM에 가는 메시지가 그대로 나옵니다. 자기 환경의 디코더가 다른 필드에 값을 넣으면 `mappings/wazuh.yaml`을 복사해서 경로를 고칩니다.

## 2. 연동 스크립트 설치 (매니저)

저장소의 두 파일을 매니저의 `/var/ossec/integrations/`에 복사합니다.

```bash
sudo install -o root -g wazuh -m 750 \
  integrations/wazuh/custom-siem-with-llm integrations/wazuh/custom-siem-with-llm.py \
  /var/ossec/integrations/
```

- `custom-siem-with-llm`: Wazuh에 들어 있는 Python(`/var/ossec/framework/python/bin/python3`)으로 아래 스크립트를 실행하는 실행기
- `custom-siem-with-llm.py`: 알림 하나를 siem-with-llm에 보내는 스크립트. 표준 라이브러리만 씁니다

## 3. ossec.conf에 연동 추가 (매니저)

먼저 백업합니다.

```bash
sudo cp -p /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak-siem-with-llm
```

`/var/ossec/etc/ossec.conf`의 마지막 `</ossec_config>` 바로 앞에 넣습니다.

```xml
<integration>
  <name>custom-siem-with-llm</name>
  <hook_url>http://192.0.2.40:8787/v1/events/wazuh</hook_url>
  <api_key>수신 키</api_key>
  <group>web</group>
  <alert_format>json</alert_format>
</integration>
```

- `hook_url`: siem-with-llm 주소. 같은 서버면 `http://127.0.0.1:8787/v1/events/wazuh`. 경로 끝의 `wazuh`는 설정의 `sources` 이름입니다
- `api_key`: `SIEM_WITH_LLM_INGEST_KEY`와 같은 값. 수신 키를 쓰지 않으면(같은 서버, 루프백) 줄을 지웁니다. ossec.conf를 읽을 수 있는 사람은 이 키를 볼 수 있습니다
- `group`: 보낼 알림. 질문팩이 웹 공격용이므로 `web` 그룹만 보내는 것을 권장합니다. Wazuh의 `<level>`, `<rule_id>`로 더 좁힐 수 있습니다
- `alert_format`: 반드시 `json`

매니저를 재시작합니다.

```bash
sudo systemctl restart wazuh-manager
```

`/var/ossec/logs/ossec.log`에 연동 오류가 없는지, siem-with-llm 로그에 알림이 들어오는지 확인합니다.

### 서비스가 멈춰 있을 때

siem-with-llm에 닿지 못하거나 408·429·5xx를 받으면, 스크립트는 알림을 `/var/ossec/tmp/siem-with-llm-spool`에 보관합니다(최대 5000건, 넘치면 오래된 것부터 버림). 다음에 보내기가 성공하면 보관한 알림을 오래된 순서로 20건씩 다시 보냅니다. 같은 알림을 두 번 보내도 siem-with-llm이 중복을 버립니다. 400·401·403·413처럼 다시 보내도 실패할 응답을 받은 알림은 보관하지 않습니다.

### 처리량 한계

Wazuh는 연동 스크립트를 알림마다 하나씩 차례로 실행합니다. 측정한 환경에서 매니저가 보낼 수 있는 속도는 초당 약 2.75건(하루 약 24만 건)이었습니다. 측정한 PC의 판정 속도(GPU 한 장 초당 약 3.2건)와 비슷해서, 이보다 많은 알림이 몰리면 매니저 쪽이 먼저 밀릴 수 있습니다. 보내는 알림을 `<group>`, `<level>`로 좁히세요. 판정이 밀릴 때 순서는 [운영](operations.md#대기열)에 있습니다.

## 4. 판정을 Wazuh 알림에 쓰기 (선택)

판정을 원본 알림 문서에 `ai` 객체로 추가합니다. 대시보드에서 `ai.verdict` 등으로 검색·필터할 수 있게 됩니다.

### 4-1. indexer에 매핑과 사용자 만들기 (indexer, 관리자)

저장소의 `integrations/wazuh/`에서 실행합니다. `curl -u admin`은 실행할 때마다 관리자 비밀번호를 묻습니다(명령 기록에 남지 않음). indexer가 다른 서버면 주소와 CA 경로를 바꿉니다.

```bash
cd integrations/wazuh
IDX=https://127.0.0.1:9200
CA=/etc/wazuh-indexer/certs/root-ca.pem
J='Content-Type: application/json'

# 새로 만들어질 알림 인덱스용 템플릿과, 이미 있는 알림 인덱스의 ai.* 매핑
curl --cacert $CA -u admin -X PUT "$IDX/_template/siem-with-llm-ai" -H "$J" -d @ai-template.json
curl --cacert $CA -u admin -X PUT "$IDX/wazuh-alerts-4.x-*/_mapping" -H "$J" -d @ai-mapping.json

# 판정을 쓰는 역할
curl --cacert $CA -u admin -X PUT "$IDX/_plugins/_security/api/roles/siem_with_llm" -H "$J" -d @role.json

# 판정을 쓰는 사용자 (비밀번호를 화면에 보이지 않게 입력; 큰따옴표·역슬래시는 넣지 마세요)
read -rs PW
printf '{"password": "%s", "description": "siem-with-llm judgment writer"}' "$PW" |
  curl --cacert $CA -u admin -X PUT "$IDX/_plugins/_security/api/internalusers/siem-with-llm" -H "$J" -d @-
unset PW

# 사용자에게 역할 연결
curl --cacert $CA -u admin -X PUT "$IDX/_plugins/_security/api/rolesmapping/siem_with_llm" -H "$J" \
  -d '{"users": ["siem-with-llm"]}'
```

모두 `"status":"OK"` 또는 `"acknowledged":true`가 나와야 합니다. 대시보드에서 직접 만들어도 됩니다(Security → Roles / Internal users).

**역할이 하는 일:** `siem_with_llm` 역할은 알림 문서를 읽고 고칠 수 있습니다. siem-with-llm은 알림 문서의 `ai` 필드만 바꾸고 다른 필드는 건드리지 않습니다. 권한은 최소로 두었습니다.

- 클러스터: `indices:data/read/msearch`(알림 찾기), `indices:data/write/bulk`(쓰기)
- 알림 인덱스(`wazuh-alerts-4.x-*`): `read`, `indices:data/write/bulk[s]`, `indices:data/write/update`
- 판정 인덱스(`siem-with-llm-judgments`, `write_to_alert: false`일 때만): `index`, `create_index`

역할에 매핑 변경 권한이 없으므로 **매핑에 없는 `ai.*` 필드는 쓰지 못합니다**(indexer가 403). 그래서 위의 매핑 적용이 필요하고, 업그레이드할 때마다 다시 적용합니다([아래](#업그레이드할-때)).

### 4-2. siem-with-llm 설정

indexer의 CA 인증서(`/etc/wazuh-indexer/certs/root-ca.pem`)를 siem-with-llm 서버에 복사하고 출력을 추가합니다.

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
export SIEM_WITH_LLM_INDEXER_PASSWORD='<4-1에서 정한 비밀번호>'
siem-with-llm check --config config.yaml
```

`check`가 indexer 로그인, 알림 검색, 쓰기 권한, `ai` 매핑을 확인합니다. 아직 알림이 없으면 쓰기 확인은 `SKIP`이니, 첫 알림이 들어온 뒤 다시 실행하세요. 다른 키는 [설정](configuration.md#wazuh_indexer)에 있습니다.

### 판정을 쓰는 방식

- 알림이 indexer에 들어가기 전에(Filebeat가 몇 초 뒤에 보냄) 판정이 끝나는 일이 많습니다. 판정은 대기열에 남아 알림이 보일 때까지 다시 시도하고, `max_wait_s`(기본 300초)가 지나면 포기합니다. 대기 중인 판정은 재시작해도 DB에 남습니다
- 알림 시각의 UTC 날짜 인덱스와 그 전날 인덱스에서 찾습니다. 60초 안에 못 찾으면 패턴 전체(`wazuh-alerts-4.x-*`)에서 찾습니다
- indexer 자체의 문제(연결 안 됨, 비밀번호 틀림, 권한 없음, 과부하)면 쓰기를 모두 잠시 멈추고 로그를 한 번만 남깁니다. 멈춘 시간은 `max_wait_s`에 세지 않습니다
- 원본 알림을 바꾸기 싫으면 `write_to_alert: false`로 두세요. 판정이 `judgment_index`에 따로 쌓입니다

### 대시보드에서 보기

처음 한 번, Dashboard Management → Index patterns → `wazuh-alerts-*` → 필드 새로 고침을 해야 `ai.*` 필드가 보입니다. Discover에서 쓸 만한 검색(DQL) 예시:

| 용도 | 검색 |
|---|---|
| 사람이 볼 알림 | `ai.verdict:(tp_success_suspect or uncertain or block_exempt_check or unjudged)` |
| 성공 의심 | `ai.verdict:tp_success_suspect` |
| 정리된 실패 공격 | `ai.verdict:tp_failed` |
| 자동 종결 표본 검토 | `ai.ai_action:review_sample` |
| 아직 라벨 없는 판정 | `ai.verdict:* and not ai.feedback.label:*` |

판정마다 `ai.policy_rule`(적용된 규칙)과 `ai.reason`(영어 한 줄 이유)이 붙습니다.

## 5. 분석가 라벨 넣기

분석가가 판정이 맞았는지 라벨을 붙이면, 룰별 정확도가 쌓이고 자동 종결 승격의 근거가 됩니다([운영](operations.md#피드백)). Wazuh에서는 Discover에서 CSV로 내보내 넣는 것이 가장 쉽습니다.

1. Discover에서 라벨을 붙일 알림을 검색합니다
2. 검색을 저장합니다(Save). **저장해야 CSV 내보내기가 켜집니다**
3. Reporting → Generate CSV로 내려받습니다. `ai.feedback_key` 열을 넣어 두면 가장 확실합니다(열을 안 고르면 모든 필드가 나오고 거기에 포함됩니다)
4. CSV에 `label` 열을 추가하고 알림마다 `tp_success`(공격 성공), `tp_failed`(공격 실패), `fp`(오탐) 중 하나를 적습니다. 비워 둔 줄은 건너뜁니다
5. 넣습니다

```bash
siem-with-llm feedback import --config config.yaml labels.csv
```

- 라벨은 원본 알림의 `ai.feedback`(`label`, `at`)에도 다시 써집니다. 분석가 이름은 쓰지 않습니다(대시보드를 여는 모든 사람이 볼 수 있으므로)
- 알림을 찾는 열은 `ai.feedback_key`, 또는 Wazuh의 `id`와 `manager.name`입니다
- **CSV를 Excel로 열어 저장하지 마세요.** Excel이 16자리 알림 id를 15자리로 잘라 다른 알림을 가리키게 됩니다. 편집해야 하면 `ai.feedback_key` 열을 같이 내보내고, "CSV UTF-8"로 저장하세요

## 업그레이드할 때

새 버전이 판정에 새 필드를 추가할 수 있습니다. 역할에는 매핑 변경 권한이 없으므로, 업그레이드할 때마다 4-1의 **템플릿과 매핑 두 줄을 다시 실행**하고 `check`로 확인합니다.

- 매핑을 다시 적용하지 않은 옛 인덱스의 알림은 라벨 쓰기만 403으로 포기되고, 판정은 계속 써집니다
- `check`는 가장 최근 알림의 인덱스에 필드가 빠졌을 때만 `FAIL`이고, 옛 인덱스만 빠졌으면 `WARN`입니다

## 출력을 바꿀 때

`wazuh_indexer` 출력을 설정에서 빼거나 `url`을 바꾸면, 옛 출력 앞으로 대기하던 판정·라벨은 보내지지 않고 DB에 남습니다. 바꾸기 전에 `/metrics`의 `siem_with_llm_output_pending`이 0인지 확인하세요.

## 보안 주의

- ossec.conf에 수신 키가 평문으로 들어갑니다. 파일 권한을 기본값(root:wazuh)보다 넓히지 마세요
- indexer 비밀번호는 환경변수로만 넣습니다. 설정 파일에 `password`를 쓰면 시작을 거부합니다
- TLS 검증을 끄는 옵션은 없습니다. CA 인증서를 지정하세요. 인증서에 호스트 이름이 없을 때만 `verify_hostname: false`(체인은 계속 검사)
- siem-with-llm이 판정에 쓰는 알림 내용(URL, User-Agent, 로그 줄)은 공격자가 바꿀 수 있는 값입니다. 프롬프트에서 "신뢰하지 않는 값" 블록에 따로 넣습니다. 한계는 [보안 안내](security.md)에 있습니다
