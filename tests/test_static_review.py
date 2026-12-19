"""Offline controls for the repository's existing CI checks. No SQL is executed."""
import sys

import pytest

from vsai.acip import sast_cli
from vsai.acip.sast_analyzer import analyze_python_source

pytestmark = pytest.mark.fast


def statement(fragment='parts.append("category = ?")', extra=""):
    return f'''
def select_items(db, category):
    text = "SELECT title FROM items"
    parts = []
    values = []
    if category:
        {fragment}
        values.append(category)
    {extra}
    if parts:
        text += " WHERE " + " AND ".join(parts)
    text += " ORDER BY title"
    db.execute(text, values)
'''


def test_fixed_fragments_with_separate_values():
    obs, = analyze_python_source(statement())
    assert obs.payload["parameterized"] is True


@pytest.mark.parametrize("extra", [
    "parts.append(category)", "parts.extend([category])", "alias = parts",
    "parts[0] = category", "parts = [category]", "text += category",
    "text = category", "mutate(parts)", "text += str(category)", "consume(locals())",
])
def test_unproven_composition_still_requires_review(extra):
    obs, = analyze_python_source(statement(extra=extra))
    assert obs.payload["parameterized"] is False


def test_observed_issue_blocks_ci_without_claiming_confirmation(tmp_path, monkeypatch, capsys):
    target = tmp_path / "sample.py"
    target.write_text(statement("parts.append(category)"))
    monkeypatch.setattr(sys, "argv", ["sast_cli", "--target", str(target), "--fail-on-high"])
    with pytest.raises(SystemExit) as exc:
        sast_cli.main()
    assert exc.value.code == 1
    output = capsys.readouterr().out
    assert "OBSERVED=1" in output and "CONFIRMED=0" in output


def test_incomplete_analysis_cannot_pass_ci(tmp_path, monkeypatch, capsys):
    target = tmp_path / "invalid.py"
    target.write_text("def incomplete(")
    monkeypatch.setattr(sys, "argv", ["sast_cli", "--target", str(tmp_path), "--fail-on-high"])
    with pytest.raises(SystemExit) as exc:
        sast_cli.main()
    assert exc.value.code == 2
    assert "incomplete(" not in capsys.readouterr().err
