"""질문팩: 분석가의 판단 체크리스트를 Yes/No 질문으로 바꾼 YAML 파일."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

REQUIRED_KEYS = ("attack", "success", "benign")


class PackError(ValueError):
    """질문팩 파일이 잘못됐을 때."""


@dataclass(frozen=True)
class Question:
    key: str
    text: str


@dataclass(frozen=True)
class QuestionPack:
    name: str
    version: int
    system_prompt: str
    questions: tuple[Question, ...]

    def get(self, key: str) -> Question:
        for q in self.questions:
            if q.key == key:
                return q
        raise KeyError(key)


def load_pack(path: Path) -> QuestionPack:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as e:
        raise PackError(f"질문팩을 읽을 수 없음: {path}: {e}") from e
    if not isinstance(data, dict):
        raise PackError(f"질문팩 형식이 잘못됨: {path}")
    for key in ("name", "version", "system_prompt", "questions"):
        if data.get(key) in (None, ""):
            raise PackError(f"질문팩에 '{key}'가 없음: {path}")
    if not isinstance(data["version"], int):
        raise PackError(f"'version'은 정수여야 함: {path}")
    raw_qs = data["questions"]
    if not isinstance(raw_qs, list):
        raise PackError(f"'questions'는 목록이어야 함: {path}")
    questions: list[Question] = []
    for i, q in enumerate(raw_qs, 1):
        if not isinstance(q, dict) or not q.get("key") or not q.get("text"):
            raise PackError(f"{i}번째 질문에 key 또는 text가 없음: {path}")
        questions.append(Question(key=str(q["key"]), text=str(q["text"]).strip()))
    keys = [q.key for q in questions]
    dup = {k for k in keys if keys.count(k) > 1}
    if dup:
        raise PackError(f"질문 key 중복: {', '.join(sorted(dup))}")
    missing = [k for k in REQUIRED_KEYS if k not in keys]
    if missing:
        raise PackError(f"필수 질문 없음: {', '.join(missing)}")
    return QuestionPack(name=str(data["name"]), version=data["version"],
                        system_prompt=str(data["system_prompt"]).strip(), questions=tuple(questions))
