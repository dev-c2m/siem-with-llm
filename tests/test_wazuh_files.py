import json
from datetime import datetime, timezone
from pathlib import Path

from siem_with_llm.outputs import ai_fields, output_record
from siem_with_llm.questions import load_pack
from siem_with_llm.store import JudgmentRecord

DIR = Path(__file__).parents[1] / "integrations" / "wazuh"
T0 = datetime(2026, 11, 18, tzinfo=timezone.utc)


def load(name):
    return json.loads((DIR / name).read_text(encoding="utf-8"))


def test_template_covers_ai_fields():
    rec = output_record(JudgmentRecord("wazuh", "1", "31103", "fp", 0.9, "none", 0, "observe",
                                       {"attack": 0.1, "success": 0.0, "benign": 0.9}, "m", 1.0, T0))
    tpl = load("ai-template.json")
    assert tpl["index_patterns"] == ["wazuh-alerts-4.x-*"] and tpl["order"] == 1
    ai = tpl["mappings"]["properties"]["ai"]["properties"]
    assert set(ai) == set(ai_fields(rec))
    assert load("ai-mapping.json")["properties"]["ai"]["properties"] == ai


def test_probs_cover_every_shipped_question():
    # An unmapped key makes the indexer user add a mapping, which its role forbids (HTTP 403).
    keys = {q.key for p in (DIR.parents[1] / "question_packs").glob("*.yaml") for q in load_pack(p).questions}
    probs = load("ai-template.json")["mappings"]["properties"]["ai"]["properties"]["probs"]["properties"]
    assert keys and keys <= set(probs), sorted(keys - set(probs))


def test_role_is_minimal():
    role = load("role.json")
    assert role["cluster_permissions"] == []
    actions = [a for p in role["index_permissions"] for a in p["allowed_actions"]]
    assert actions and not any("*" in a or a in ("all", "indices_all", "write", "delete") for a in actions)


def test_role_allows_update_by_query_writes():
    # Measured on Wazuh 4.14: _update_by_query rewrites documents through these shard-level actions.
    alerts = next(p for p in load("role.json")["index_permissions"] if p["index_patterns"] == ["wazuh-alerts-4.x-*"])
    assert {"read", "indices:data/write/update/byquery", "indices:data/write/bulk[s]",
            "indices:data/write/index"} == set(alerts["allowed_actions"])
