import json
from datetime import datetime, timezone
from pathlib import Path

from siem_with_llm.outputs import SHIPPED_PROB_KEYS, ai_field_paths, ai_fields, output_record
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
    assert set(ai) == set(ai_fields(rec)) | {"feedback"}  # ai.feedback is written when an analyst labels the alert
    assert load("ai-mapping.json")["properties"]["ai"]["properties"] == ai
    # policy_rule is for filtering a dashboard; reason is a sentence for a human to read and search.
    assert ai["policy_rule"] == {"type": "keyword"} and ai["reason"] == {"type": "text"}
    assert ai["feedback_key"] == {"type": "keyword"}
    assert ai["feedback"] == {"properties": {"label": {"type": "keyword"}, "at": {"type": "date"}}}


def _leaves(props, prefix):
    out = set()
    for name, spec in props.items():
        if "properties" in spec:
            out |= _leaves(spec["properties"], f"{prefix}{name}.")
        else:
            out.add(f"{prefix}{name}")
    return out


def test_ai_field_paths_match_the_template():
    # `check` compares the alert indices' mappings with ai_field_paths, so it must name what the template maps.
    ai = load("ai-template.json")["mappings"]["properties"]["ai"]["properties"]
    assert ai_field_paths(ai["probs"]["properties"]) == _leaves(ai, "ai.")
    # `check` names the fields beyond these as ones to add to the mapping files.
    assert set(SHIPPED_PROB_KEYS) == set(ai["probs"]["properties"])


def test_probs_cover_every_shipped_question():
    # An unmapped key makes the indexer user add a mapping, which its role forbids (HTTP 403).
    keys = {q.key for p in (DIR.parents[1] / "question_packs").glob("*.yaml") for q in load_pack(p).questions}
    probs = load("ai-template.json")["mappings"]["properties"]["ai"]["properties"]["probs"]["properties"]
    assert keys and keys <= set(probs), sorted(keys - set(probs))


def test_role_is_minimal():
    role = load("role.json")
    # Feedback uses the same scripted _bulk update as judgments: no new permission.
    assert role == {"cluster_permissions": ["indices:data/read/msearch", "indices:data/write/bulk"],
                    "index_permissions": [
                        {"index_patterns": ["wazuh-alerts-4.x-*"],
                         "allowed_actions": ["read", "indices:data/write/bulk[s]", "indices:data/write/update"]},
                        {"index_patterns": ["siem-with-llm-judgments"], "allowed_actions": ["index", "create_index"]}]}
    # _msearch and _bulk are cluster-level actions in the security plugin; nothing else is.
    assert role["cluster_permissions"] == ["indices:data/read/msearch", "indices:data/write/bulk"]
    actions = [a for p in role["index_permissions"] for a in p["allowed_actions"]]
    assert actions and not any("*" in a or a in ("all", "indices_all", "write", "delete") for a in actions)


def test_role_allows_bulk_writes_to_alerts():
    # The sink finds each alert with _msearch and rewrites its ai field with a _bulk update.
    alerts = next(p for p in load("role.json")["index_permissions"] if p["index_patterns"] == ["wazuh-alerts-4.x-*"])
    assert {"read", "indices:data/write/bulk[s]", "indices:data/write/update"} == set(alerts["allowed_actions"])
