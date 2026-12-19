"""Local disclosure decisions, using only synthetic records."""
import json
from pathlib import Path
from stat import S_IMODE

import pytest

from vsai.web.observation_export import ExportBlocked, write_protected_run
from vsai.web.observation_model import NormalizedObservationBundle

pytestmark = pytest.mark.fast


@pytest.fixture
def group():
    bundle = NormalizedObservationBundle(
        bundle_id="synthetic", target_app_id="example", collector_kind="har_archive",
        collected_at_utc="2026-01-01T00:00:00Z",
        unmeasured_cost_notes=("redact user@example.test",),
    )
    return [bundle], {"privacy_audit_passed": True, "privacy_audit_issues": []}


def export(directory: Path, groups, **changes):
    args = {"manifest": {"run": "local"}, "result": {"passed": True}, "report": "정상 업무"}
    write_protected_run(directory, groups=groups, **{**args, **changes})


@pytest.mark.parametrize("key", [None, "example"])
def test_private_export_preserves_formats_and_masks_original(tmp_path, group, key):
    export(tmp_path, {key: group})
    assert len(list(tmp_path.iterdir())) == 5
    for path in tmp_path.iterdir():
        assert not S_IMODE(path.stat().st_mode) & 0o077
        assert "user@example.test" not in path.read_text()
    saved = json.loads((tmp_path / "sanitized_observation_bundles.json").read_text())
    rows = saved if key is None else saved[key]
    assert rows == [group[0][0].model_dump(mode="json")]
    assert "[REDACTED_EMAIL]" in rows[0]["unmeasured_cost_notes"][0]


@pytest.mark.parametrize("audit", [
    {}, {"privacy_audit_passed": False, "privacy_audit_issues": []},
    {"privacy_audit_passed": True, "privacy_audit_issues": ["sample-private"]},
    {"privacy_audit_passed": 1, "privacy_audit_issues": []},
    {"privacy_audit_passed": True, "privacy_audit_issues": [], "records": [{"password": "sample-private"}]},
])
def test_one_bad_group_withholds_all_artifacts(tmp_path, group, audit):
    with pytest.raises(ExportBlocked) as exc:
        export(tmp_path, {"first": group, "last": (group[0], audit)})
    assert "sample-private" not in str(exc.value)
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("changes", [
    {"manifest": {"nested": [{"Access_Token": "sample-private"}]}},
    {"result": {"msg": "sample-private%2540example.test"}},
    {"report": "sample-private@example.test"},
])
def test_final_output_checked_before_first_write(tmp_path, group, changes):
    with pytest.raises(ExportBlocked) as exc:
        export(tmp_path, {None: group}, **changes)
    assert "sample-private" not in str(exc.value)
    assert not list(tmp_path.iterdir())


def test_bundle_rechecked_even_with_passing_audit(tmp_path, group):
    bundles, _ = group
    bundles[0] = bundles[0].model_copy(update={"bundle_id": "sample-private@example.test"})
    with pytest.raises(ExportBlocked, match="bundle_protection_failed"):
        export(tmp_path, {None: group})
    assert not list(tmp_path.iterdir())


def test_collision_rolls_back_only_new_files(tmp_path, group):
    original = tmp_path / "manifest.json"
    original.write_text("preserve")
    with pytest.raises(FileExistsError):
        export(tmp_path, {None: group})
    assert list(tmp_path.iterdir()) == [original]
    assert original.read_text() == "preserve"
