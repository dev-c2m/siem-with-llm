"""User documentation: links resolve, English and Korean pages pair up, documented commands exist."""

import argparse
import re
from pathlib import Path

import pytest

from siem_with_llm.cli import _parser

ROOT = Path(__file__).parents[1]
KO = ROOT / "docs" / "ko"
# English page -> its Korean twin
PAIRS = {ROOT / "README.md": KO / "README.md", ROOT / "SECURITY.md": KO / "security.md",
         ROOT / "CONTRIBUTING.md": KO / "contributing.md", ROOT / "datasets" / "README.md": KO / "datasets.md",
         **{p: KO / p.name for p in sorted((ROOT / "docs").glob("*.md"))}}
ENGLISH_ONLY = [ROOT / "CHANGELOG.md"]
DOCS = [*PAIRS, *PAIRS.values(), *ENGLISH_ONLY]
FENCE = re.compile(r"^```.*?^```", re.M | re.S)


def _text(doc: Path) -> str:
    return doc.read_text(encoding="utf-8")


def _anchor(heading: str) -> str:
    # GitHub's rule: lower case, drop punctuation, spaces become hyphens
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


def _anchors(doc: Path) -> set[str]:
    return {_anchor(m.group(1)) for m in re.finditer(r"^#+\s+(.*)$", FENCE.sub("", _text(doc)), re.M)}


def _links(doc: Path) -> list[str]:
    return re.findall(r"\]\(([^)\s]+)\)", FENCE.sub("", _text(doc)))


def test_every_page_has_a_twin():
    assert sorted(p.name for p in KO.glob("*.md")) == sorted(p.name for p in PAIRS.values())


@pytest.mark.parametrize("doc", DOCS, ids=lambda d: str(d.relative_to(ROOT)))
def test_relative_links_resolve(doc):
    for link in _links(doc):
        if re.match(r"https?://|mailto:", link):
            continue
        path, _, frag = link.partition("#")
        target = (doc.parent / path).resolve() if path else doc
        assert target.exists(), f"{link}: no such file"
        if frag and target.suffix == ".md":
            assert frag in _anchors(target), f"{link}: no such heading"


@pytest.mark.parametrize("en", PAIRS, ids=lambda d: str(d.relative_to(ROOT)))
def test_pages_link_to_each_other_at_the_top(en):
    ko = PAIRS[en]
    en_line = _text(en).splitlines()[2]
    ko_line = _text(ko).splitlines()[2]
    assert re.fullmatch(r"English \| \[한국어\]\((\S+)\)", en_line), en_line
    assert re.fullmatch(r"\[English\]\((\S+)\) \| 한국어", ko_line), ko_line
    assert (en.parent / re.search(r"\((\S+)\)", en_line).group(1)).resolve() == ko.resolve()
    assert (ko.parent / re.search(r"\((\S+)\)", ko_line).group(1)).resolve() == en.resolve()


def test_readme_states_the_disclaimer():
    assert "does not guarantee the accuracy of its verdicts" in _text(ROOT / "README.md")


@pytest.mark.parametrize("doc", [*PAIRS, *ENGLISH_ONLY], ids=lambda d: str(d.relative_to(ROOT)))
def test_english_pages_are_english(doc):
    text = _text(doc).replace("[한국어](", "")
    assert not re.search(r"[가-힣]", text)


def _subcommands(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return dict(action.choices)
    return {}


def test_documented_commands_exist():
    commands = _subcommands(_parser())
    code = []
    for doc in DOCS:
        text = _text(doc)
        code += [line.strip() for block in FENCE.findall(text) for line in block.splitlines()]
        code += re.findall(r"`([^`\n]+)`", FENCE.sub("", text))
    used = [line.split()[1:3] for line in code if re.match(r"siem-with-llm [a-z]", line)]
    assert used
    for words in used:
        assert words[0] in commands, words
        nested = _subcommands(commands[words[0]])
        if nested:
            assert len(words) > 1 and words[1] in nested, words
