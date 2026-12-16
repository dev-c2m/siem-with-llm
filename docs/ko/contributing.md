# 기여하기

[English](../../CONTRIBUTING.md) | 한국어

버그 신고, 다른 환경의 측정 결과, 다른 SIEM용 매핑, 수정 모두 환영합니다.

## 실제 데이터를 올리지 마세요

이슈와 PR은 공개됩니다. **실제 로그, 실제 IP, 실제 호스트 이름, 실제 도메인, 비밀값(API 키, 비밀번호, 수신 키)을 넣지 마세요.**

- IP는 문서용 대역을 씁니다: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`
- 도메인은 `example.com`, `.example`, `.invalid` 같은 예시용 이름을 씁니다
- 알림을 보여 줘야 하면 같은 모양으로 가상 알림을 만들거나, 실제 알림을 먼저 정제합니다(IP, 호스트·에이전트 이름, 쿠키, 세션 id, 응답 본문)

보안 문제는 이슈가 아니라 비공개 신고로 알려 주세요: [보안](security.md).

## 개발 환경

Python 3.10 이상.

```bash
git clone https://github.com/dev-c2m/siem-with-llm.git
cd siem-with-llm
python -m pip install -e ".[dev]"
python -m pytest
```

테스트에는 GPU나 LLM 서버가 필요 없습니다. 정해진 확률을 돌려주는 가짜 백엔드(`src/siem_with_llm/backends/fake.py`)를 씁니다. CI는 Python 3.10과 3.13에서 테스트를 돌리고, Docker 이미지도 빌드해서 띄워 봅니다.

## 코드와 커밋

- 코드 안은 모두 영어입니다: 주석, docstring, 오류·로그 메시지, CLI 출력, 테스트, 저장소에 들어가는 설정·매핑·질문팩 파일
- 주석은 코드만 보고는 알 수 없는 "왜"에만 씁니다
- 커밋 메시지는 [Conventional Commits](https://www.conventionalcommits.org/ko/v1.0.0/)를 따릅니다: `<타입>[(범위)]: <설명>`, 예: `fix(api): check auth before reading the body`. 영어로, 명령형, 소문자로 시작, 끝에 마침표 없이 씁니다
- 코드와 함께 테스트를 추가하거나 고치고, `python -m pytest`가 통과하게 합니다
- PR 하나에 변경 하나

## 문서

모든 문서는 영어와 한국어(`docs/ko/`)로 있고, 셋째 줄에서 서로 연결됩니다. 한쪽을 고치면 다른 쪽도 고치거나, 다른 언어는 아직이라고 PR에 적어 주세요. `tests/test_docs.py`가 링크, 짝 문서, 문서에 적힌 명령이 있는지를 확인합니다.

## 측정 결과

다른 GPU, 모델, LLM 서버의 결과를 환영합니다. [재는 방법](benchmarks.md#재는-방법)대로 재고 [다른 환경 결과 추가하기](benchmarks.md#다른-환경-결과-추가하기)대로 행을 추가해 주세요. 실제 로그로 잰 결과는 보내지 마세요.

## 매핑과 질문팩

- **다른 SIEM용 매핑:** `mappings/generic.yaml`을 복사하고 [다른 SIEM 연결](generic.md#매핑-파일)을 따릅니다. 가상 알림으로 `siem-with-llm mapping test`를 돌려 확인하고, 그 알림 하나를 PR에 넣어 주세요. 공격자가 정할 수 있는 필드는 모두 `untrusted`에 넣습니다
- **질문팩:** `question_packs/web.yaml`을 복사합니다. 질문마다 Yes나 No 한 단어로 답할 수 있어야 합니다. 질문을 바꾸면 `version`을 올리고, `datasets/`의 데이터셋으로 잰 `siem-with-llm eval` 결과를 붙여 주세요. 정탐 누락(공격을 `fp`로 판정)은 0이어야 합니다
- **데이터셋:** [데이터셋](datasets.md#규칙)의 규칙을 따릅니다
