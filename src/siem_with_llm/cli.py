"""Command-line interface.

  siem-with-llm judge --config config.yaml --input events.jsonl      judge events, print JSONL
  siem-with-llm eval  --config config.yaml --dataset datasets/x.jsonl  accuracy and speed on labeled data
  siem-with-llm serve --config config.yaml                           run the service (ingest API + worker)
  siem-with-llm modes list|set|history --config config.yaml          per-rule modes and their change log
  siem-with-llm feedback import --config config.yaml labels.csv      import analyst labels from CSV
  siem-with-llm mapping test --config config.yaml alert.json         mapped fields and prompts, no LLM call
  siem-with-llm check --config config.yaml                           check the config, LLM server and indexer
  siem-with-llm backup --config config.yaml backup.db                copy the database, also while serving
"""

from __future__ import annotations

import argparse
import dataclasses
import getpass
import json
import logging
import signal
import sqlite3
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .backup import backup_database
from .check import FAIL, WARN, run_checks
from .config import Config, ConfigError, load_config
from .engine import Judge, PromptPlan, plan_prompts
from .evaluate import EvalReport, evaluate
from .feedback import import_feedback_csv
from .mapping import MAPPABLE_FIELDS, Mapping, MappingError, load_mapping, normalize
from .models import LABELS, MODES, Alert, Judgment
from .modes import AUDIT_ACTIONS, RuleModes
from .policy import is_blocked
from .prompt import build_batched_messages, build_messages
from .questions import PackError, QuestionPack, load_pack
from .service import Service, build_enricher, build_judge, feedback_targets_for, open_store
from .store import SchemaError


class InputError(ValueError):
    """Invalid input file content (with the line number)."""


def _read_jsonl(path: Path) -> list[tuple[int, dict]]:
    out = []
    try:
        lines = Path(path).read_text(encoding="utf-8-sig").splitlines()
    except OSError as e:
        raise InputError(f"cannot read {path}: {e}") from e
    for no, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except ValueError as e:
            raise InputError(f"{path} line {no}: not JSON: {e}") from e
        if not isinstance(obj, dict):
            raise InputError(f"{path} line {no}: not a JSON object")
        out.append((no, obj))
    return out


def _mapping_path(cfg: Config, source: str | None, mapping_path: str | None) -> Path:
    if mapping_path and source is not None:
        raise InputError("use --source or --mapping, not both")
    if mapping_path:
        return Path(mapping_path)
    if source is not None:
        if source not in cfg.sources:
            raise InputError(f"unknown source {source!r} (sources: {', '.join(sorted(cfg.sources))})")
        return cfg.sources[source]
    if len(cfg.sources) == 1:
        return next(iter(cfg.sources.values()))
    raise InputError(f"the config has several sources ({', '.join(sorted(cfg.sources))}): "
                     "pick one with --source or give a mapping file with --mapping")


def _build_judge(cfg: Config, seed: int | None, source: str | None = None,
                 mapping_path: str | None = None) -> tuple[Judge, Mapping]:
    mapping = load_mapping(_mapping_path(cfg, source, mapping_path))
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
        "policy_rule": d.policy_rule,
        "reason": d.reason,
        "probs": {k: (None if r.p_yes is None else round(r.p_yes, 4)) for k, r in j.probes.items()},
        "model": j.model,
        "latency_ms": round(j.latency_ms, 1),
    }


def cmd_judge(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    judge, mapping = _build_judge(cfg, args.seed, args.source)
    alerts = _normalize_rows(Path(args.input), _read_jsonl(Path(args.input)), mapping)
    for j in judge.judge(alerts, mode_for=lambda a: args.mode):
        print(json.dumps(_judgment_record(j), ensure_ascii=False), flush=True)
    return 0


def _fmt(v: float | None, pct: bool = True) -> str:
    if v is None:
        return "-"
    return f"{v * 100:.1f}%" if pct else f"{v:.0f}"


def _print_report(r: EvalReport, dataset: Path, model: str, elapsed_s: float, concurrency: int) -> None:
    print(f"Dataset: {dataset.name}  model: {model}  alerts: {r.n}")
    rate = f"{r.n / elapsed_s:.1f}/s" if elapsed_s > 0 else "-"
    print(f"  Total time                       {elapsed_s:.2f}s ({rate})")
    print(f"  Accuracy (3-class, judged only)  {_fmt(r.accuracy_3class)}")
    print(f"  Accuracy (attack vs benign)      {_fmt(r.accuracy_2class)}")
    print(f"  Precision of fp verdicts         {_fmt(r.fp_precision)}")
    print(f"  Missed true positives            {r.missed_tp} {', '.join(r.missed_tp_ids)}".rstrip())
    print(f"  Escalated to a human             {_fmt(r.escalation_rate)} ({r.n_escalated})")
    note = f" (concurrency {concurrency}: includes waiting for other alerts)" if concurrency > 1 else ""
    print(f"  Per-alert latency p50 / p95      {r.latency_p50_ms:.0f}ms / {r.latency_p95_ms:.0f}ms{note}")
    verdicts = sorted({v for row in r.confusion.values() for v in row})
    if verdicts:
        print("\n  label \\ verdict  " + "  ".join(f"{v:>22}" for v in verdicts))
        for label in LABELS:
            row = r.confusion.get(label, {})
            if row:
                print(f"  {label:<15}  " + "  ".join(f"{row.get(v, 0):>22}" for v in verdicts))


def cmd_eval(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    judge, mapping = _build_judge(cfg, args.seed, args.source, args.mapping)
    path = Path(args.dataset)
    rows = _read_jsonl(path)
    labels: dict[str, str] = {}
    for no, raw in rows:
        label = raw.get("label")
        if label not in LABELS:
            raise InputError(f"{path} line {no}: label '{label}' must be one of: {', '.join(LABELS)}")
    alerts = _normalize_rows(path, rows, mapping)
    for (no, raw), a in zip(rows, alerts):
        if a.event_id in labels:
            raise InputError(f"{path} line {no}: duplicate id '{a.event_id}'")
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
            print(f"  {rec['event_id']:<6} label={labels[j.alert.event_id]:<11} verdict={rec['verdict']:<24} "
                  f"confidence={rec['confidence']:.2f}  " + " ".join(f"{k}={v}" for k, v in rec["probs"].items()))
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


def _stop_on_signal(signum, frame):
    raise KeyboardInterrupt


def install_stop_signals() -> None:
    """SIGTERM (docker stop, systemctl stop) shuts down like Ctrl+C instead of killing mid-batch."""
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _stop_on_signal)


def cmd_serve(args: argparse.Namespace) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    svc = Service(load_config(Path(args.config)))
    install_stop_signals()
    svc.start()
    host, port = svc.address
    print(f"Listening on http://{host}:{port}", flush=True)
    try:
        # Short sleeps instead of an untimed Event.wait(): on Windows that wait may ignore Ctrl+C.
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        print("Shutting down...", flush=True)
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
        stats = [modes.stats(source, rule_id) for source, rule_id in rules]
        if args.eligible:
            # A pinned rule can never be promoted, so it is no candidate even when its numbers are good.
            stats = [st for st in stats if st.eligible_auto_close and st.mode != "auto_close"
                     and (st.source, st.rule_id) not in cfg.pinned_observe]
            if not stats:
                print("no rule is ready for auto_close")
                return 0
        print("source  rule_id  mode  labeled  agreement(3-class)  fp_precision(lower)  missed_tp  auto_close_ok")
        for st in stats:
            source, rule_id = st.source, st.rule_id
            pinned = " (pinned)" if (source, rule_id) in cfg.pinned_observe else ""
            ok = "yes" if st.eligible_auto_close else "no (" + ", ".join(st.reasons) + ")"
            print(f"{source}  {rule_id}  {st.mode}{pinned}  {st.n_labeled}  {_fmt(st.agreement_3class)}  "
                  f"{_fmt(st.fp_precision)}({_fmt(st.fp_precision_low)})  {st.missed_tp}  {ok}")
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
    print(f"{args.source}:{args.rule_id} {before} -> {args.mode}")
    return 0


def cmd_modes_history(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    store = open_store(cfg.service)
    try:
        for a in store.list_audit(args.limit, action=args.action):
            rule = f"{a['source']}:{a['rule_id']}" if a["source"] else "-"
            print(f"{a['at'].isoformat()}  {a['actor']}  {a['action']}  {rule}  "
                  f"{json.dumps(a['detail'], ensure_ascii=False)}")
    finally:
        store.close()
    return 0


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def cmd_feedback_import(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    source = args.source
    if source is None and len(cfg.sources) == 1:
        source = next(iter(cfg.sources))
    targets = feedback_targets_for(cfg)
    store, modes = _rule_modes(cfg)
    try:
        r = import_feedback_csv(Path(args.csv), store, modes, datetime.now(timezone.utc),
                                default_source=source, sources=cfg.sources, targets=targets)
    finally:
        store.close()
    print(f"Imported {_plural(r.n, 'label')} ({r.matched} matched a judgment, {r.missed_tp} missed true positives, "
          f"{r.demoted} rules demoted)")
    if r.skipped:
        print(f"{_plural(r.skipped, 'row')} without a label skipped")
    if r.duplicates:
        print(f"{_plural(r.duplicates, 'row')} repeating an earlier row's alert and label skipped")
    if r.unmatched_ids:
        print(f"warning: {_plural(r.unmatched_ids, 'row')} named by the id column matched no judgment. Those "
              "alerts may not be judged yet (e.g. below the level that is judged), or, if the CSV was opened in "
              "Excel, it may have cut the ids to 15 digits (1793610025.112971 becomes 1793610025.11297); then "
              "export from Discover again and import it unopened, or export ai.feedback_key", file=sys.stderr)
    if r.queued:
        print(f"{_plural(r.queued, 'label')} queued for the Wazuh indexer: the service writes them into the alerts "
              "while it runs, or when it starts next")
    return 0


def _read_alert_file(path: Path) -> list[tuple[int, dict]]:
    """One JSON object (pretty-printed is fine), or JSONL such as Wazuh's alerts.json."""
    try:
        obj = json.loads(path.read_text(encoding="utf-8-sig"))
    except OSError as e:
        raise InputError(f"cannot read {path}: {e}") from e
    except ValueError:
        return _read_jsonl(path)
    return [(1, obj)] if isinstance(obj, dict) else _read_jsonl(path)


_SHOW_CHARS = 200


def _show(value: object) -> str:
    if isinstance(value, datetime):
        value = value.isoformat()
    s = str(value).replace("\r", "\\r").replace("\n", "\\n")
    return s if len(s) <= _SHOW_CHARS else s[:_SHOW_CHARS] + "...[shortened here; the prompts show what is sent]"


def _print_plan(n: int, line: int, mapping_file: Path, mapping: Mapping, plan: PromptPlan, cfg: Config,
                pack: QuestionPack) -> None:
    a = plan.alert
    print(f"Alert {n} (line {line}), mapping {mapping_file.name}, source_siem {a.source_siem}")
    print(f"  {'event_id':<15} {_show(a.event_id)}")
    for f in dataclasses.fields(Alert):
        if f.name not in MAPPABLE_FIELDS:
            continue
        value = getattr(a, f.name)
        if value is not None:
            note = "  (untrusted)" if f.name in a.untrusted_fields else ""
            print(f"  {f.name:<15} {_show(value)}{note}")
        elif f.name in mapping.fields:
            print(f"  {f.name:<15} -  (not found: {', '.join(mapping.fields[f.name])})")
        else:
            print(f"  {f.name:<15} -  (not in the mapping)")
    enr = plan.enrichment
    print("Added by siem-with-llm")
    print(f"  {'block_exempt':<15} {'yes' if enr.src_is_block_exempt else 'no'}")
    print(f"  {'src_alerts':<15} {enr.src_alert_count}  (counted in this file; the service counts its queue)")
    if is_blocked(a, cfg.policy):
        skipped = f"; not asked: {', '.join(plan.skipped)}" if plan.skipped else ""
        print(f"  {'blocked':<15} yes (device_action {a.device_action} is in policy.blocked_actions){skipped}")
    else:
        print(f"  {'blocked':<15} no")
    if cfg.llm.batch_questions:
        print(f"Prompt (question pack {pack.name} v{pack.version}), exactly as sent; all questions in one request")
        system, user = build_batched_messages(pack, plan.text, plan.questions)
        print("=== system ===")
        print(system["content"])
        print("=== user, all questions ===")
        print(user["content"])
        return
    print(f"Prompts (question pack {pack.name} v{pack.version}), exactly as sent; every question has the same "
          "system message")
    for i, q in enumerate(plan.questions):
        system, user = build_messages(pack, plan.text, q)
        if i == 0:
            print("=== system ===")
            print(system["content"])
        print(f"=== user, question {q.key} ===")
        print(user["content"])


def cmd_mapping_test(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    mapping_file = _mapping_path(cfg, args.source, args.mapping)
    mapping = load_mapping(mapping_file)
    pack = load_pack(cfg.question_pack)
    path = Path(args.alert_file)
    rows = _read_alert_file(path)
    if not rows:
        raise InputError(f"{path}: no alerts")
    plans = plan_prompts(_normalize_rows(path, rows, mapping), pack, build_enricher(cfg), cfg.policy)
    for n, ((line, _), plan) in enumerate(zip(rows, plans), 1):
        if n > 1:
            print()
        _print_plan(n, line, mapping_file, mapping, plan, cfg, pack)
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    failed = warned = 0
    for r in run_checks(Path(args.config)):
        print(f"{r.status:<5}{r.name}: {r.detail}", flush=True)
        failed += r.status == FAIL
        warned += r.status == WARN
    summary = "all checks passed" if not failed else f"{failed} check{'s' if failed > 1 else ''} failed"
    print(summary + (f", {warned} warning{'s' if warned > 1 else ''}" if warned else ""))
    return 1 if failed else 0


def cmd_backup(args: argparse.Namespace) -> int:
    cfg = load_config(Path(args.config))
    print(backup_database(cfg.service.db_path, args.out, force=args.force).summary())
    return 0


def _default_actor() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001
        return "unknown"


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="siem-with-llm",
                                 description="Triage SIEM alerts as true/false positives with a local LLM")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = ap.add_subparsers(dest="command", required=True)

    j = sub.add_parser("judge", help="judge events from a JSONL file, print one JSON line per event")
    j.add_argument("--config", required=True)
    j.add_argument("--input", required=True)
    j.add_argument("--source", help="source whose mapping reads the events (default: the only source)")
    j.add_argument("--mode", choices=MODES, default="observe")
    j.add_argument("--seed", type=int, default=0)
    j.set_defaults(func=cmd_judge)

    e = sub.add_parser("eval", help="measure accuracy and speed on a labeled dataset")
    e.add_argument("--config", required=True)
    e.add_argument("--dataset", required=True)
    e.add_argument("--source", help="source whose mapping reads the dataset (default: the only source)")
    e.add_argument("--mapping", help="mapping file for the dataset, instead of a source's")
    e.add_argument("--report", help="write the results as JSON to this path")
    e.add_argument("--seed", type=int, default=0)
    e.add_argument("--verbose", action="store_true", help="also print each verdict and question probability")
    e.set_defaults(func=cmd_eval)

    sv = sub.add_parser("serve", help="run the service: receive events over HTTP and judge them from a queue")
    sv.add_argument("--config", required=True)
    sv.set_defaults(func=cmd_serve)

    m = sub.add_parser("modes", help="per-rule modes (observe, prioritize, auto_close)")
    msub = m.add_subparsers(dest="modes_command", required=True)
    ml = msub.add_parser("list", help="mode and feedback statistics for each rule")
    ml.add_argument("--config", required=True)
    ml.add_argument("--eligible", action="store_true",
                    help="only rules that meet the auto_close criteria but are not in auto_close yet")
    ml.set_defaults(func=cmd_modes_list)
    ms = msub.add_parser("set", help="change a rule's mode (recorded in the audit log)")
    ms.add_argument("--config", required=True)
    ms.add_argument("source")
    ms.add_argument("rule_id")
    ms.add_argument("mode", choices=MODES)
    ms.add_argument("--force", action="store_true",
                    help="promote to auto_close even if the criteria are not met (requires --reason)")
    ms.add_argument("--reason", help="why the mode is changed")
    ms.add_argument("--actor", default=_default_actor(), help="who changes it (default: current user)")
    ms.set_defaults(func=cmd_modes_set)
    mh = msub.add_parser("history", help="mode change log, newest first")
    mh.add_argument("--config", required=True)
    mh.add_argument("--limit", type=int, default=20)
    mh.add_argument("--action", choices=AUDIT_ACTIONS,
                    help="only this kind of change, e.g. auto_demote for rules sent back to observe")
    mh.set_defaults(func=cmd_modes_history)

    f = sub.add_parser("feedback", help="analyst feedback (ground-truth labels)")
    fsub = f.add_subparsers(dest="feedback_command", required=True)
    fi = fsub.add_parser("import", help="import a CSV with a label column and one of: ai.feedback_key, event_id "
                                        "(optional source, analyst), or Wazuh's id and manager.name; a CSV "
                                        "exported from Discover works once a label column is added")
    fi.add_argument("--config", required=True)
    fi.add_argument("csv")
    fi.add_argument("--source", help="source of rows without a feedback key or source column "
                                     "(default: the only source)")
    fi.set_defaults(func=cmd_feedback_import)

    mp = sub.add_parser("mapping", help="mapping files")
    mpsub = mp.add_subparsers(dest="mapping_command", required=True)
    mt = mpsub.add_parser("test", help="show how a mapping reads alerts and the prompts the LLM would get "
                                       "(the LLM is not called)")
    mt.add_argument("--config", required=True)
    mt.add_argument("--source", help="source whose mapping reads the alerts (default: the only source)")
    mt.add_argument("--mapping", help="mapping file to test, instead of a source's")
    mt.add_argument("alert_file", help="one JSON alert, or JSONL with one alert per line")
    mt.set_defaults(func=cmd_mapping_test)

    c = sub.add_parser("check", help="check the config, the LLM server and the indexer permissions; "
                                     "exit code 1 if anything fails")
    c.add_argument("--config", required=True)
    c.set_defaults(func=cmd_check)

    b = sub.add_parser("backup", help="copy the database to a file; safe while the service runs")
    b.add_argument("--config", required=True)
    b.add_argument("--force", action="store_true", help="replace the file if it exists")
    b.add_argument("out", help="file to write the copy to")
    b.set_defaults(func=cmd_backup)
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
    except (ConfigError, MappingError, PackError, InputError, SchemaError, ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except sqlite3.Error as e:
        print(f"error: database: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
