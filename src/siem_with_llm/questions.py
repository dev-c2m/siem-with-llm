"""Question packs: an analyst's triage checklist as Yes/No questions, stored as YAML."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

REQUIRED_KEYS = ("attack", "success", "benign")


class PackError(ValueError):
    """Invalid question pack file."""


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
        raise PackError(f"cannot read question pack {path}: {e}") from e
    if not isinstance(data, dict):
        raise PackError(f"invalid question pack: {path}")
    for key in ("name", "version", "system_prompt", "questions"):
        if data.get(key) in (None, ""):
            raise PackError(f"question pack has no '{key}': {path}")
    if not isinstance(data["version"], int):
        raise PackError(f"'version' must be an integer: {path}")
    raw_qs = data["questions"]
    if not isinstance(raw_qs, list):
        raise PackError(f"'questions' must be a list: {path}")
    questions: list[Question] = []
    for i, q in enumerate(raw_qs, 1):
        if not isinstance(q, dict) or not q.get("key") or not q.get("text"):
            raise PackError(f"question {i} has no key or text: {path}")
        questions.append(Question(key=str(q["key"]), text=str(q["text"]).strip()))
    keys = [q.key for q in questions]
    dup = {k for k in keys if keys.count(k) > 1}
    if dup:
        raise PackError(f"duplicate question keys: {', '.join(sorted(dup))}")
    missing = [k for k in REQUIRED_KEYS if k not in keys]
    if missing:
        raise PackError(f"required questions missing: {', '.join(missing)}")
    return QuestionPack(name=str(data["name"]), version=data["version"],
                        system_prompt=str(data["system_prompt"]).strip(), questions=tuple(questions))
