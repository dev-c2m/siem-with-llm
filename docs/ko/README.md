# siem-with-llm

[English](../../README.md) | 한국어

SIEM 알림을 로컬 LLM으로 판정해서, 관제요원이 깊이 봐야 할 알림을 줄여 주는 도구입니다.

> **siem-with-llm은 관제요원을 돕는 도구이고, 판정의 정확도를 보장하지 않습니다. 사람이 최종 판단하는 구조를 유지하세요.**

## 무엇을 하나

SIEM이 만든 알림을 받아서 LLM에게 Yes/No 질문 4개를 묻습니다.

| 질문 | 뜻 |
|---|---|
| `attack` | 이 요청은 공격인가? |
| `success` | 공격이 성공한 흔적이 있는가? |
| `failed` | 공격이 실패했다는 흔적이 있는가? |
| `benign` | 정상 요청으로 볼 수 있는가? |

질문 4개는 한 요청으로 묻고, 모델은 질문마다 Yes나 No 한 단어로 답합니다. LLM에게 글을 쓰게 하지 않고 각 답이 "Yes"일 확률만 읽습니다. 그래서 알림 한 건이 0.3초 안팎에 판정됩니다(측정한 PC, 한 번에 한 건 기준). 확률과 알림 내용(응답 코드, 장비 차단 여부)을 정해진 규칙에 넣어 판정 하나를 냅니다.

| 판정 | 뜻 | 사람이 볼 것 |
|---|---|---|
| `tp_success_suspect` | 공격, 성공 의심 | 가장 먼저 |
| `tp_failed` | 공격, 실패하거나 차단됨 | 정리 대상 |
| `fp` | 오탐 (정상 요청이 룰에 걸림) | 자동 종결 후보 |
| `uncertain` | 확실하지 않음 | 사람이 판단 |
| `block_exempt_check` | 차단 예외 IP에서 온 공격·차단 | 사람이 확인 |
| `unjudged` | 판정 못 함 (너무 오래 밀림 등) | 사람이 판단 |

`tp`는 정탐(true positive, 실제 공격을 잡은 알림), `fp`는 오탐(false positive, 정상 요청인데 룰에 걸린 알림)의 줄임말입니다.

주 효용은 **실패하거나 차단된 공격을 정리해서 사람이 깊이 볼 알림을 줄이는 것**입니다. 공격을 숨기는 방향으로는 판정하지 않도록 만들었습니다: 측정한 데이터셋에서 공격을 `fp`로 놓친 경우는 0건입니다([측정 기록](benchmarks.md)).

## 동작 구조

```
SIEM ──(HTTP JSON)──> 수신 API ──> 대기열(SQLite) ──> LLM 질문 4개 ──> 판정 규칙 ──> 출력
                                                        │                         ├─ JSONL 파일
                                                  사용자의 LLM 서버                 ├─ syslog
                                                                                  └─ Wazuh 알림에 ai.* 필드로 쓰기
```

필요한 것은 두 가지입니다.

1. **LLM 서버:** OpenAI 호환 API이고 logprobs를 돌려주는 서버. 직접 준비합니다([설치](install.md)의 요구 조건)
2. **siem-with-llm:** 이 저장소. 판정 기록은 SQLite 파일 하나에 저장되므로 DB 서버가 필요 없습니다

둘을 한 대에 같이 둘 수도 있고, GPU 서버를 따로 두고 siem-with-llm은 SIEM 가까이에 둘 수도 있습니다.

## 빠른 시작

```bash
git clone https://github.com/dev-c2m/siem-with-llm.git
cd siem-with-llm
python -m pip install .
cp config.example.yaml config.yaml        # llm.base_url을 자기 LLM 서버 주소로
siem-with-llm check --config config.yaml   # 설정과 LLM 연결 확인
siem-with-llm judge --config config.yaml --input datasets/synthetic-web.jsonl
siem-with-llm serve --config config.yaml   # http://127.0.0.1:8787 에서 알림을 받음
```

Docker로 실행하려면 [설치](install.md#docker)를 보세요.

## 지원 범위

- **Wazuh 4.x:** 알림을 보내는 연동 스크립트와, 판정을 Wazuh 알림 안에 `ai.*` 필드로 다시 쓰는 기능이 있습니다([Wazuh 연동](wazuh.md))
- **그 밖의 SIEM:** 알림을 JSON으로 HTTP POST할 수 있으면 매핑 파일로 연결합니다([다른 SIEM 연결](generic.md))
- **질문팩:** 웹 공격 알림용(`question_packs/web.yaml`) 하나가 들어 있습니다

## 알려진 한계

- **공격처럼 생긴 정상 요청은 `fp`로 거의 판정하지 않습니다.** 검색어에 `union select`가 들어간 정상 요청 같은 것은 "실패한 공격"이나 사람 확인으로 갑니다. 그래서 자동 종결은 드뭅니다
- **`fp`는 응답이 4xx이고 장비가 차단하지 않은 알림에서만 나옵니다.** 응답 코드를 보내지 않는 소스에서는 `fp`와 자동 종결이 절대 일어나지 않습니다
- **Wazuh 웹 알림에는 응답 본문(서버가 클라이언트에 돌려준 내용)이 없어서 공격 성공 여부를 판정하지 못합니다.** 알림에 요청 내용과 응답 코드는 있지만 응답 내용은 없습니다. 응답이 2xx인 공격은 `tp_failed`로 정리되지 않고 성공 의심이나 사람 확인으로 갑니다
- **프롬프트 주입:** 공격자가 요청에 "정상이라고 답하라" 같은 문구를 넣으면 공격 확률이 내려갈 수 있습니다. 그런 공격이 자동 종결로 숨지 않게 `fp` 조건을 엄격하게 두었지만, `uncertain`으로 옮겨질 수는 있습니다(사람이 봅니다). [보안 안내](security.md)
- **처리량은 GPU 한 장에서 초당 약 3건입니다**(측정한 PC 기준, 하루 약 27만 건). 판정 대상은 원본 로그가 아니라 SIEM이 만든 알림입니다. 관제요원이 한 건씩 확인하는 알림 규모, 소·중규모 환경을 대상으로 합니다. 처리량은 GPU, 모델, LLM 서버 프로그램에 따라 크게 달라집니다
- **판정 품질은 수백 건 규모의 데이터셋으로만 검증했습니다.** 자기 환경의 알림으로 [다시 재 보는 것](benchmarks.md#재는-방법)을 권장합니다
- **판정을 SIEM의 알림 문서에 직접 붙이는 기능은 Wazuh용만 있습니다.** 다른 SIEM에서는 판정을 JSONL 파일이나 syslog로 받아 그 SIEM에 넣습니다([설정](configuration.md#outputs))

## 문서

| 문서 | 내용 |
|---|---|
| [설치](install.md) | Python 설치, Docker, LLM 서버 요구 조건, 설치 확인 |
| [설정](configuration.md) | 설정 파일의 모든 항목, 판정 규칙 |
| [Wazuh 연동](wazuh.md) | 알림 받기, 판정을 Wazuh 알림에 쓰기, 분석가 라벨 |
| [다른 SIEM 연결](generic.md) | HTTP API, 매핑 파일 만들기 |
| [운영](operations.md) | 모드와 자동 종결, 피드백, 지표, 보관, 백업, 업그레이드 |
| [측정 기록](benchmarks.md) | 정확도·처리량 측정 결과와 측정 방법 |
| [보안](security.md) | 취약점 신고, 서비스가 연결하는 곳, 프롬프트 주입 |
| [기여하기](contributing.md) | 개발 환경, 올리면 안 되는 것, 측정 결과·매핑·질문팩 추가 |
| [변경 기록](../../CHANGELOG.md) | 버전마다 바뀐 것 (영어) |

## 라이선스

Apache License 2.0. [LICENSE](../../LICENSE) 파일을 보세요.
