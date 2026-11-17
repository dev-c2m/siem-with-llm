"""명령줄 도구.

  siem-with-llm judge --config config.yaml --input events.jsonl     이벤트를 판단해 JSONL로 출력
  siem-with-llm eval  --config config.yaml --dataset datasets/x.jsonl  정답 데이터셋으로 정확도·속도 측정
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

from . import __version__
from .backends.openai_compat import OpenAICompatBackend
from .config import Config, ConfigError, load_config
from .engine import Judge
from .enrich import Enricher, load_partner_cidrs
from .evaluate import EvalReport, evaluate
from .mapping import MappingError, load_mapping, normalize
from .models import LABELS, MODES, Alert, Judgment
from .questions import PackError, load_pack


class InputError(ValueError):
    """입력 파일 내용이 잘못됐을 때 (줄 번호 포함)."""


def _read_jsonl(path: Path) -> list[tuple[int, dict]]:
    out = []
    try:
        lines = Path(path).read_text(encoding="utf-8-sig").splitlines()
    except OSError as e:
        raise InputError(f"파일을 읽을 수 없음: {path}: {e}") from e
    for no, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError as e:
            raise InputError(f"{path} line {no}: JSON이 아님: {e}") from e
        if not isinstance(obj, dict):
            raise InputError(f"{path} line {no}: JSON 객체가 아님")
        out.append((no, obj))
    return out


def _build_judge(cfg: Config, seed: int | None) -> tuple[Judge, object]:
    mapping = load_mapping(cfg.mapping)
    pack = load_pack(cfg.question_pack)
    backend = OpenAICompatBackend(cfg.llm.base_url, model=cfg.llm.model, api_key=cfg.llm.api_key(),
                                  timeout_s=float(cfg.llm.timeout_s), top_logprobs=int(cfg.llm.top_logprobs))
    enricher = Enricher(load_partner_cidrs(cfg.partner_cidrs_file), window_s=cfg.src_window_s)
    rng = random.Random(seed)
    return Judge(pack, backend, enricher, cfg.policy, concurrency=int(cfg.llm.concurrency), rng=rng), mapping


def _normalize_rows(path: Path, rows: list[tuple[int, dict]], mapping) -> list[Alert]:
    alerts = []
    for no, raw in rows:
        try:
            alerts.append(normalize(raw, mapping))
        except MappingError as e:
            raise InputError(f"{path} line {no}: {e}") from e
    return alerts


def _judgment_record(j: Judgment) -> dict:
    d = j.decision
    return {
        "event_id": j.alert.event_id,
        "verdict": d.verdict,
        "confidence": round(d.confidence, 4),
        "ai_action": d.ai_action,
        "risk_score": d.risk_score,
        "probs": {k: (None if r.p_yes is None else round(r.p_yes, 4)) for k, r in j.probes.items()},
        "model": j.model,
        "latency_ms": round(j.latency_ms, 1),
    }


def cmd_judge(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    judge, mapping = _build_judge(cfg, args.seed)
    alerts = _normalize_rows(Path(args.input), _read_jsonl(Path(args.input)), mapping)
    for j in judge.judge(alerts, mode_for=lambda a: args.mode):
        print(json.dumps(_judgment_record(j), ensure_ascii=False), flush=True)
    return 0


def _fmt(v: float | None, pct: bool = True) -> str:
    if v is None:
        return "-"
    return f"{v * 100:.1f}%" if pct else f"{v:.0f}"


def _print_report(r: EvalReport, dataset: Path, model: str) -> None:
    print(f"데이터셋: {dataset.name}  모델: {model}  알림 {r.n}건")
    print(f"  정확도(3분류, 사람 확인 제외)  {_fmt(r.accuracy_3class)}")
    print(f"  정확도(정탐/오탐)              {_fmt(r.accuracy_2class)}")
    print(f"  오탐 판정의 정밀도             {_fmt(r.fp_precision)}")
    print(f"  정탐 누락                      {r.missed_tp}건 {', '.join(r.missed_tp_ids)}".rstrip())
    print(f"  사람 확인으로 넘긴 비율        {_fmt(r.escalation_rate)} ({r.n_escalated}건)")
    print(f"  지연 시간 p50 / p95            {r.latency_p50_ms:.0f}ms / {r.latency_p95_ms:.0f}ms")
    verdicts = sorted({v for row in r.confusion.values() for v in row})
    if verdicts:
        print("\n  정답 \\ 판정  " + "  ".join(f"{v:>22}" for v in verdicts))
        for label in LABELS:
            row = r.confusion.get(label, {})
            if row:
                print(f"  {label:<12}  " + "  ".join(f"{row.get(v, 0):>22}" for v in verdicts))


def cmd_eval(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    judge, mapping = _build_judge(cfg, args.seed)
    path = Path(args.dataset)
    rows = _read_jsonl(path)
    labels: dict[str, str] = {}
    for no, raw in rows:
        label = raw.get("label")
        if label not in LABELS:
            raise InputError(f"{path} line {no}: 라벨 '{label}'은 {', '.join(LABELS)} 중 하나여야 함")
    alerts = _normalize_rows(path, rows, mapping)
    for (no, raw), a in zip(rows, alerts):
        if a.event_id in labels:
            raise InputError(f"{path} line {no}: id 중복 '{a.event_id}'")
        labels[a.event_id] = raw["label"]
    judgments = judge.judge(alerts)
    report = evaluate(judgments, labels)
    _print_report(report, path, judge.backend.model_name)
    if args.report:
        out = Path(args.report)
        out.parent.mkdir(parents=True, exist_ok=True)
        payload = {"dataset": path.name, "model": judge.backend.model_name,
                   "question_pack": f"{judge.pack.name} v{judge.pack.version}", **report.to_dict()}
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="siem-with-llm", description="SIEM 이벤트를 로컬 LLM으로 정탐/오탐 판단")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    j = sub.add_parser("judge", help="이벤트 파일(JSONL)을 판단해 한 줄에 하나씩 JSON으로 출력")
    j.add_argument("--config", required=True)
    j.add_argument("--input", required=True)
    j.add_argument("--mode", choices=MODES, default="observe")
    j.add_argument("--seed", type=int, default=0)
    j.set_defaults(func=cmd_judge)

    e = sub.add_parser("eval", help="정답 데이터셋으로 정확도와 속도 측정")
    e.add_argument("--config", required=True)
    e.add_argument("--dataset", required=True)
    e.add_argument("--report", help="결과를 JSON으로 저장할 경로")
    e.add_argument("--seed", type=int, default=0)
    e.set_defaults(func=cmd_eval)
    return ap


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8")
            except (ValueError, OSError):
                pass
    args = _parser().parse_args(argv)
    try:
        return args.func(args)
    except (ConfigError, MappingError, PackError, InputError, ValueError, OSError) as e:
        print(f"오류: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
