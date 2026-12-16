import re
import shutil
from pathlib import Path

import pytest
import yaml

from siem_with_llm.config import ConfigError, check_bind_security, load_config

ROOT = Path(__file__).parents[1]
DOCKER = ROOT / "deploy" / "docker"


def _dockerignore() -> list[str]:
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    return [x.strip() for x in lines if x.strip() and not x.startswith("#")]


def test_dockerignore_sends_only_what_the_image_needs():
    lines = _dockerignore()
    assert lines[0] == "*"  # everything is left out unless named below
    allowed = {x[1:] for x in lines if x.startswith("!")}
    assert allowed == {"pyproject.toml", "README.md", "LICENSE", "src/", "question_packs/", "mappings/",
                       "deploy/docker/config.yaml"}


def test_dockerfile_copies_only_allowed_paths():
    allowed = {x[1:].rstrip("/") for x in _dockerignore() if x.startswith("!")}
    text = (DOCKER / "Dockerfile").read_text(encoding="utf-8")
    copied = set()
    for line in re.findall(r"^COPY\s+(.+)$", text, re.MULTILINE):
        copied.update(line.split()[:-1])
    assert copied and copied <= allowed, copied - allowed
    assert re.search(r"^USER\s+(?!root\b|0\b)\S+", text, re.MULTILINE)  # not root


def test_compose_takes_secrets_from_the_environment():
    text = (DOCKER / "compose.yaml").read_text(encoding="utf-8")
    env = yaml.safe_load(text)["services"]["siem-with-llm"]["environment"]
    assert env["SIEM_WITH_LLM_INGEST_KEY"].startswith("${SIEM_WITH_LLM_INGEST_KEY:?")
    assert env["SIEM_WITH_LLM_URL"].startswith("${SIEM_WITH_LLM_URL:?")
    assert all(v.startswith("${" + k) for k, v in env.items())  # no value written in the file


def test_compose_publishes_on_loopback_only():
    svc = yaml.safe_load((DOCKER / "compose.yaml").read_text(encoding="utf-8"))["services"]["siem-with-llm"]
    assert all(p.startswith("127.0.0.1:") for p in svc["ports"])


def _container_config(tmp_path: Path) -> Path:
    # Lay out /app and /data under tmp_path: the container paths do not exist here.
    app = tmp_path / "app"
    shutil.copytree(ROOT / "question_packs", app / "question_packs")
    shutil.copytree(ROOT / "mappings", app / "mappings")
    text = (DOCKER / "config.yaml").read_text(encoding="utf-8")
    (app / "config.yaml").write_text(text.replace("/data/", f"{(tmp_path / 'data').as_posix()}/"),
                                     encoding="utf-8")
    return app / "config.yaml"


def test_container_config_loads(tmp_path):
    env = {"SIEM_WITH_LLM_INGEST_KEY": "k" * 24, "SIEM_WITH_LLM_URL": "http://llm:8080"}
    cfg = load_config(_container_config(tmp_path), env=env)
    assert cfg.service.host == "0.0.0.0"
    assert set(cfg.sources) == {"generic", "wazuh"}
    assert cfg.llm.base_url == "http://llm:8080"
    assert cfg.service.db_path == tmp_path / "data" / "siem-with-llm.db"
    check_bind_security(cfg.service, env)


def test_container_config_needs_an_ingest_key(tmp_path):
    cfg = load_config(_container_config(tmp_path), env={})
    with pytest.raises(ConfigError, match="SIEM_WITH_LLM_INGEST_KEY"):
        check_bind_security(cfg.service, env={})
