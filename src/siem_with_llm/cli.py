"""명령줄 도구.

  siem-with-llm judge --config config.yaml --input events.jsonl     이벤트를 판단해 JSONL로 출력
  siem-with-llm eval  --config config.yaml --dataset datasets/x.jsonl  정답 데이터셋으로 정확도·속도 측정
  siem-with-llm serve --config config.yaml                          판정 서비스 실행 (수신 API + 워커)
  siem-with-llm modes list|set|history --config config.yaml         룰별 모드 보기·바꾸기·변경 기록
  siem-with-llm feedback import --config config.yaml labels.csv     분석가 피드백 CSV 가져오기
"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .config import Config, ConfigError, load_config
from .engine import Judge
from .evaluate import EvalReport, evaluate
from .feedback import import_feedback_csv
from .mapping import MappingError, load_mapping, normalize
from .models import LABELS, MODES, Alert, Judgment
from .modes import RuleModes
from .questions import PackError
from .service import Service, build_judge, open_store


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
    return build_judge(cfg, seed), mapping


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


def _print_report(r: EvalReport, dataset: Path, model: str, elapsed_s: float, concurrency: int) -> None:
    print(f"데이터셋: {dataset.name}  모델: {model}  알림 {r.n}건")
    rate = f"초당 {r.n / elapsed_s:.1f}건" if elapsed_s > 0 else "-"
    print(f"  전체 처리 시간                 {elapsed_s:.2f}초 ({rate})")
    print(f"  정확도(3분류, 사람 확인 제외)  {_fmt(r.accuracy_3class)}")
    print(f"  정확도(정탐/오탐)              {_fmt(r.accuracy_2class)}")
    print(f"  오탐 판정의 정밀도             {_fmt(r.fp_precision)}")
    print(f"  정탐 누락                      {r.missed_tp}건 {', '.join(r.missed_tp_ids)}".rstrip())
    print(f"  사람 확인으로 넘긴 비율        {_fmt(r.escalation_rate)} ({r.n_escalated}건)")
    note = f" (동시 {concurrency}개라 다른 알림 대기 시간 포함)" if concurrency > 1 else ""
    print(f"  알림별 지연 p50 / p95          {r.latency_p50_ms:.0f}ms / {r.latency_p95_ms:.0f}ms{note}")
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
    t0 = time.perf_counter()
    judgments = judge.judge(alerts)
    elapsed_s = time.perf_counter() - t0
    report = evaluate(judgments, labels)
    _print_report(report, path, judge.backend.model_name, elapsed_s, judge.concurrency)
    if args.verbose:
        print()
        for j in judgments:
            rec = _judgment_record(j)
            print(f"  {rec['event_id']:<6} 정답={labels[j.alert.event_id]:<11} 판정={rec['verdict']:<24} "
                  f"신뢰도={rec['confidence']:.2f}  " + " ".join(f"{k}={v}" for k, v in rec["probs"].items()))
    if args.report:
        out = Path(args.report)
        out.parent.mkdir(parents=True, exist_ok=True)
        payload = {"dataset": path.name, "model": judge.backend.model_name,
                   "question_pack": f"{judge.pack.name} v{judge.pack.version}",
                   "concurrency": judge.concurrency, "elapsed_s": round(elapsed_s, 3),
                   **report.to_dict(),
                   "results": [dict(_judgment_record(j), label=labels[j.alert.event_id]) for j in judgments]}
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    svc = Service(load_config(Path(args.config)))
    svc.start()
    host, port = svc.address
    print(f"수신 대기: http://{host}:{port}", flush=True)
    try:
        while True:  # Windows에서는 시간 제한 없는 Event.wait()가 Ctrl+C를 받지 못할 수 있어 짧게 끊어 잔다
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("종료 중...", flush=True)
    finally:
        svc.stop()
    return 0


def _rule_modes(cfg: Config):
    store = open_store(cfg.service)
    return store, RuleModes(store, cfg.promotion, cfg.pinned_observe)


def cmd_modes_list(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    store, modes = _rule_modes(cfg)
    try:
        rules = sorted(set(store.list_rules()) | set(cfg.pinned_observe))
        print("source  rule_id  mode  표본  일치율(3분류)  오탐정밀도  정탐누락  자동종결가능")
        for source, rule_id in rules:
            st = modes.stats(source, rule_id)
            pinned = " (고정)" if (source, rule_id) in cfg.pinned_observe else ""
            ok = "예" if st.eligible_auto_close else "아니오 (" + ", ".join(st.reasons) + ")"
            print(f"{source}  {rule_id}  {st.mode}{pinned}  {st.n_labeled}  {_fmt(st.agreement_3class)}  "
                  f"{_fmt(st.fp_precision)}  {st.missed_tp}  {ok}")
    finally:
        store.close()
    return 0


def cmd_modes_set(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    store, modes = _rule_modes(cfg)
    try:
        before = modes.set_mode(args.source, args.rule_id, args.mode, args.actor, datetime.now(timezone.utc),
                                force=args.force, reason=args.reason)
    finally:
        store.close()
    print(f"{args.source}:{args.rule_id} {before} → {args.mode}")
    return 0


def cmd_modes_history(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    store = open_store(cfg.service)
    try:
        for a in store.list_audit(args.limit):
            rule = f"{a['source']}:{a['rule_id']}" if a["source"] else "-"
            print(f"{a['at'].isoformat()}  {a['actor']}  {a['action']}  {rule}  "
                  f"{json.dumps(a['detail'], ensure_ascii=False)}")
    finally:
        store.close()
    return 0


def cmd_feedback_import(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    store, modes = _rule_modes(cfg)
    try:
        r = import_feedback_csv(Path(args.csv), store, modes, datetime.now(timezone.utc),
                                default_source=args.source)
    finally:
        store.close()
    print(f"피드백 {r.n}건 (판정과 연결 {r.matched}건, 정탐 누락 {r.missed_tp}건, 강등 {r.demoted}건)")
    return 0


def _default_actor() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - 사용자 이름을 못 얻는 환경
        return "unknown"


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
    e.add_argument("--verbose", action="store_true", help="알림별 판정과 질문별 확률도 출력")
    e.set_defaults(func=cmd_eval)

    sv = sub.add_parser("serve", help="판정 서비스 실행: 수신 API로 이벤트를 받아 큐에서 판정")
    sv.add_argument("--config", required=True)
    sv.set_defaults(func=cmd_serve)

    m = sub.add_parser("modes", help="룰별 모드(observe, prioritize, auto_close) 관리")
    msub = m.add_subparsers(dest="modes_command", required=True)
    ml = msub.add_parser("list", help="룰마다 모드와 피드백 통계")
    ml.add_argument("--config", required=True)
    ml.set_defaults(func=cmd_modes_list)
    ms = msub.add_parser("set", help="룰의 모드 바꾸기 (감사 로그에 남음)")
    ms.add_argument("--config", required=True)
    ms.add_argument("source")
    ms.add_argument("rule_id")
    ms.add_argument("mode", choices=MODES)
    ms.add_argument("--force", action="store_true", help="auto_close 기준 미달이어도 올림 (--reason 필수)")
    ms.add_argument("--reason", help="바꾸는 이유")
    ms.add_argument("--actor", default=_default_actor(), help="바꾸는 사람 (기본: 현재 사용자)")
    ms.set_defaults(func=cmd_modes_set)
    mh = msub.add_parser("history", help="모드 변경 기록 (최신순)")
    mh.add_argument("--config", required=True)
    mh.add_argument("--limit", type=int, default=20)
    mh.set_defaults(func=cmd_modes_history)

    f = sub.add_parser("feedback", help="분석가 피드백(정답 라벨)")
    fsub = f.add_subparsers(dest="feedback_command", required=True)
    fi = fsub.add_parser("import", help="CSV 가져오기 (열: event_id, label, 선택 source, analyst)")
    fi.add_argument("--config", required=True)
    fi.add_argument("csv")
    fi.add_argument("--source", help="CSV에 source 열이 없을 때 쓸 source")
    fi.set_defaults(func=cmd_feedback_import)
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
