# 설치

[English](../install.md) | 한국어

설치 방법은 두 가지입니다. Python으로 직접 설치하거나 Docker로 실행합니다. 어느 쪽이든 LLM 서버는 따로 준비해야 합니다.

## LLM 서버 요구 조건

siem-with-llm은 LLM 서버를 설치하거나 실행하지 않습니다. 주소만 받아서 씁니다. 서버는 아래 조건을 만족해야 합니다.

- **OpenAI 호환 API:** `POST <주소>/v1/chat/completions`
- **logprobs를 돌려줄 것:** 요청의 `logprobs: true`, `top_logprobs`(기본 20)에 응답해야 합니다. siem-with-llm은 모델이 쓴 글이 아니라 "Yes"와 "No"의 확률을 읽습니다. 확률을 주지 않는 서버나 API에서는 판정할 수 없습니다
- **생각(reasoning) 모드를 끌 것:** 켜져 있으면 모델이 Yes/No 대신 생각 과정부터 출력해서 확률을 읽을 수 없습니다
- **동시 처리 수:** 설정의 `llm.concurrency: auto`는 llama.cpp 서버의 `/props`에서 슬롯 수를 읽습니다. 다른 서버는 4를 쓰므로, 서버에 맞는 숫자를 직접 적으세요

### 서버별 상태

| 서버 | 상태 |
|---|---|
| llama.cpp (`llama-server`) | 측정에 쓴 서버입니다. 최근 빌드일수록 빠릅니다: b12359에서 b13335로 올리자 같은 PC에서 읽기 속도가 약 28% 빨라졌습니다 |
| Ollama, MLX (`mlx_lm.server`), vLLM | logprobs를 지원한다고 알려져 있지만 이 도구로 확인하지 않았습니다. `siem-with-llm check`로 먼저 확인하세요 |
| LM Studio | 공개 자료를 찾아본 범위(2026-12)에서는 chat completions가 후보 토큰 확률(`top_logprobs`)을 주지 않는 것으로 보여, 쓰지 못할 가능성이 큽니다. 직접 확인하지는 않았습니다 |

어떤 모델과 서버로 측정했는지는 [측정 기록](benchmarks.md)에 있습니다.

## Python으로 설치

Python 3.10 이상이 필요합니다. 의존성은 PyYAML 하나입니다.

Linux / macOS:

```bash
git clone https://github.com/dev-c2m/siem-with-llm.git
cd siem-with-llm
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

Windows (PowerShell):

```powershell
git clone https://github.com/dev-c2m/siem-with-llm.git
cd siem-with-llm
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install .
```

질문팩과 매핑 파일이 저장소 안에 있으므로 PyPI 설치(`pip install siem-with-llm`)는 지원하지 않습니다. 저장소를 받아서 설치하세요.

### 설정 파일 만들기

```bash
cp config.example.yaml config.yaml
```

최소한 아래 두 가지를 고칩니다. 나머지 항목은 [설정](configuration.md)에 있습니다.

- `llm.base_url`: LLM 서버 주소 (환경변수 `SIEM_WITH_LLM_URL`이 있으면 그 값이 우선)
- `sources`: 어떤 SIEM에서 알림을 받을지. Wazuh면 `wazuh: mappings/wazuh.yaml` 줄의 주석을 풉니다

설정 파일에는 비밀값(API 키, 비밀번호)을 쓰지 않습니다. 환경변수로 넣습니다.

| 환경변수 | 용도 |
|---|---|
| `SIEM_WITH_LLM_URL` | LLM 서버 주소. 설정의 `llm.base_url`보다 우선 |
| `SIEM_WITH_LLM_API_KEY` | LLM 서버에 API 키가 필요할 때 |
| `SIEM_WITH_LLM_INGEST_KEY` | 알림 수신 API 키. `service.host`가 루프백이 아니면 필수 |
| `SIEM_WITH_LLM_INDEXER_PASSWORD` | Wazuh indexer에 판정을 쓸 때 (`wazuh_indexer` 출력) |

이름은 설정의 `api_key_env`, `password_env`로 바꿀 수 있습니다.

### 실행

```bash
siem-with-llm serve --config config.yaml
```

기본으로 `http://127.0.0.1:8787`에서 알림을 받습니다. 멈추려면 Ctrl+C(서비스 관리자에서는 SIGTERM)를 보냅니다. 판정 중이던 알림은 다음 시작 때 이어서 판정합니다.

## Docker

이미지에는 siem-with-llm 서비스만 들어 있습니다. LLM 서버는 들어 있지 않습니다. 저장소 루트에서 실행합니다.

Linux / macOS:

```bash
export SIEM_WITH_LLM_URL=http://host.docker.internal:8080
export SIEM_WITH_LLM_INGEST_KEY='<길고 무작위한 키>'
docker compose -f deploy/docker/compose.yaml up -d --build
```

Windows (PowerShell):

```powershell
$env:SIEM_WITH_LLM_URL = "http://host.docker.internal:8080"
$env:SIEM_WITH_LLM_INGEST_KEY = "<길고 무작위한 키>"
docker compose -f deploy/docker/compose.yaml up -d --build
```

- **LLM 서버 주소:** 컨테이너 안에서 `127.0.0.1`은 컨테이너 자신입니다. 같은 PC에서 컨테이너 밖에 띄운 LLM 서버는 `host.docker.internal`로 접근합니다(Compose 파일이 Linux에서도 이 이름을 쓸 수 있게 해 둡니다). 다른 서버의 LLM이면 그 주소를 씁니다
- **수신 키는 필수입니다.** 컨테이너 안에서 서비스가 `0.0.0.0`으로 열리기 때문입니다. 키나 LLM 주소가 없으면 Compose가 시작을 거부합니다
- **포트:** 호스트의 `127.0.0.1:8787`에만 열립니다. 다른 서버의 SIEM이 보내야 하면 `compose.yaml`의 `ports`를 바꾸세요
- **데이터:** 판정 DB(`siem-with-llm.db`)와 JSONL 출력(`judgments.jsonl`)은 `siem-data` 볼륨의 `/data`에 남습니다
- **기본 설정:** 이미지 안의 `/app/config.yaml`은 `generic`과 `wazuh` 두 소스를 받고 JSONL로만 출력합니다
- **자기 설정 쓰기:** `compose.yaml`의 `./my-config.yaml:/app/config.yaml:ro` 줄 주석을 풀고 `deploy/docker/my-config.yaml`을 만듭니다. 설정 안의 상대경로는 `/app` 기준입니다(`question_packs/web.yaml`, `mappings/wazuh.yaml`). DB와 출력 경로는 `/data/` 아래로 두세요
- Wazuh indexer에 판정을 쓰려면 indexer CA 인증서 파일도 컨테이너에 연결하고(`ca_cert`), `SIEM_WITH_LLM_INDEXER_PASSWORD`를 설정합니다

## 설치 확인

```bash
siem-with-llm check --config config.yaml
```

설정 파일, 질문팩·매핑·차단 예외 파일, 수신 키 조건, LLM 연결과 logprobs, (설정했다면) Wazuh indexer 로그인·검색·쓰기 권한을 하나씩 확인해서 `OK` / `WARN` / `FAIL` / `SKIP`으로 보여 줍니다. 하나라도 `FAIL`이면 종료 코드 1입니다. 마지막 줄에 경고 수가 붙습니다.

Docker에서는:

```bash
docker compose -f deploy/docker/compose.yaml exec siem-with-llm siem-with-llm check --config /app/config.yaml
```

예제 알림 12건을 판정해 봅니다(LLM 서버가 떠 있어야 합니다).

```bash
siem-with-llm judge --config config.yaml --input datasets/synthetic-web.jsonl
```

알림마다 JSON 한 줄(판정, 확률, 이유)이 나옵니다. 서비스가 떠 있는지는:

```bash
curl http://127.0.0.1:8787/healthz
```

`{"status": "ok", "pending": 0}`이면 정상입니다. 문제가 있으면 HTTP 503과 `problems` 목록이 나옵니다.

## Windows 참고

Windows에서는 수신 포트를 독점(SO_EXCLUSIVEADDRUSE)합니다. 다른 프로세스가 같은 포트를 가로챌 수 없고, 포트가 이미 쓰이고 있으면 시작이 실패합니다.
