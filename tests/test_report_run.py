"""Local run management with temporary output and synthetic inputs only."""
import json

import pytest

from vsai.arena.environments.stack_a import v43_normal_pilot as pilot
from vsai.web.har_importer import HarObservationCollector, generate_business_workflow_report
from vsai.web.report_run import HAR_REPORT, LOCAL_REPORT, load_run_result, publish_artifacts, record_run

pytestmark = pytest.mark.fast


@pytest.fixture
def imported():
    return HarObservationCollector(
        har_source={"log": {"version": "1.2", "entries": []}}
    ).import_har_with_metadata(target_app_id="local")


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_har_shared_root_and_legacy_paths(imported, tmp_path):
    in_memory = generate_business_workflow_report(imported)
    assert in_memory["output_dir"] is None
    assert in_memory["report"]["run_id"].startswith("har_workflow_v43_")
    for name, options in [
        ("run-1", {"runs_root": tmp_path}),
        ("explicit", {"output_dir": tmp_path / "explicit"}),
    ]:
        output = generate_business_workflow_report(imported, run_id="run-1", **options)
        folder = tmp_path / name
        assert output["output_dir"] == str(folder)
        status = read(folder / "run_status.json")
        manifest = read(folder / "manifest.json")
        assert status["status"] == "completed"
        assert status["finished_at_utc"] is not None
        assert status["run_id"] == manifest["run_id"] == output["report"]["run_id"] == "run-1"
        assert status["kind"] == manifest["kind"] == HAR_REPORT.kind
        assert read(folder / manifest["result_file"]) == load_run_result(folder) == output["report"]
        assert (folder / manifest["report_file"]).read_text() == output["markdown"]
        assert set(manifest["artifacts"]) == {p.name for p in folder.iterdir()} - {"run_status.json"}
        before = {p: p.read_bytes() for p in folder.iterdir()}
        with pytest.raises(FileExistsError):
            generate_business_workflow_report(imported, run_id="run-1", **options)
        assert all(p.read_bytes() == data for p, data in before.items())


@pytest.mark.parametrize("bad", ["", ".", "..", "../other", "/absolute", "a/b", "a\\b", "a\n"])
def test_run_id_cannot_escape_root(bad, tmp_path):
    with pytest.raises(ValueError):
        pilot.run_stack_a_v43_normal_pilot(run_id=bad, runs_root=tmp_path)
    assert not list(tmp_path.iterdir())


def test_conflicting_output_options_rejected_before_writing(tmp_path, imported):
    with pytest.raises(ValueError):
        generate_business_workflow_report(imported, runs_root=tmp_path, output_dir=tmp_path / "other")
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("error,state", [(KeyboardInterrupt, "interrupted"), (RuntimeError, "failed")])
def test_lifecycle_keeps_original_failure_and_records_only_state(tmp_path, monkeypatch, error, state):
    folder = tmp_path / "example"
    status_file = folder / "run_status.json"

    def fail():
        current = read(status_file)
        assert current["status"] == "running"
        assert current["finished_at_utc"] is None
        raise error("sample exception text")

    monkeypatch.setattr(pilot, "build_default_stack_a_blueprint", fail)
    with pytest.raises(error, match="sample exception text"):
        pilot.run_stack_a_v43_normal_pilot(run_id="example", runs_root=tmp_path)
    assert list(folder.iterdir()) == [status_file]
    assert read(status_file)["status"] == state
    assert "sample exception text" not in status_file.read_text()
    with pytest.raises(RuntimeError, match="not complete"):
        load_run_result(folder)


def test_incomplete_run_and_manifest_publication_failure(tmp_path, imported, monkeypatch):
    with pytest.raises(RuntimeError, match="Incomplete"):
        with record_run(HAR_REPORT, runs_root=tmp_path, run_id="partial"):
            pass
    assert read(tmp_path / "partial/run_status.json")["status"] == "failed"

    def fail_link(source, target, *, src_dir_fd, dst_dir_fd, follow_symlinks):
        assert target == "manifest.json" and src_dir_fd == dst_dir_fd
        assert not follow_symlinks
        assert (tmp_path / "new" / HAR_REPORT.result).is_file()
        assert not (tmp_path / "new" / target).exists()
        raise OSError("simulated storage error")

    monkeypatch.setattr("vsai.web.report_run.os.link", fail_link)
    with pytest.raises(OSError, match="storage error"):
        generate_business_workflow_report(imported, run_id="new", runs_root=tmp_path)
    folder = tmp_path / "new"
    assert [p.name for p in folder.iterdir()] == ["run_status.json"]
    assert read(folder / "run_status.json")["status"] == "failed"


def test_completed_is_not_a_passing_verdict(tmp_path, local_artifacts):
    with record_run(LOCAL_REPORT, runs_root=tmp_path) as run:
        files = local_artifacts(run)
        publish_artifacts(run.directory, files)
    assert read(run.directory / "run_status.json")["status"] == "completed"
    assert load_run_result(run.directory)["overall_passed"] is False


def test_result_cannot_be_mixed_between_runs(tmp_path, imported):
    for name in ("first", "second"):
        generate_business_workflow_report(imported, runs_root=tmp_path, run_id=name)
    first = tmp_path / "first"
    result = first / HAR_REPORT.result
    result.write_bytes((tmp_path / "second" / HAR_REPORT.result).read_bytes())
    with pytest.raises(ValueError, match="identity mismatch"):
        load_run_result(first)
    manifest = read(first / "manifest.json")
    manifest["result_file"] = "../second/" + HAR_REPORT.result
    (first / "manifest.json").write_text(json.dumps(manifest))
    with pytest.raises(ValueError, match="manifest mismatch"):
        load_run_result(first)


@pytest.mark.parametrize("name", ["../outside", "/absolute", "nested/file", "a\\b", "bad\x00name", "run_status.json"])
def test_reject_bad_artifact_names_before_writing(tmp_path, name):
    with pytest.raises(ValueError, match="Invalid report filenames"):
        publish_artifacts(tmp_path, {"first": "ok", name: "data", "manifest.json": "{}"})
    assert not list(tmp_path.iterdir())


def test_linked_output_directory_is_not_a_run(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(ValueError):
        publish_artifacts(link, {"result.json": "{}", "manifest.json": "{}"})
    assert not list(target.iterdir())


def test_directory_change_cannot_redirect_artifacts(tmp_path, monkeypatch):
    import os

    folder, moved, other = (tmp_path / n for n in ("run", "moved", "other"))
    folder.mkdir()
    other.mkdir()
    original_open = os.open

    def swap_after_first_write(path, flags, *args, **kwargs):
        fd = original_open(path, flags, *args, **kwargs)
        if flags & os.O_CREAT and not moved.exists():
            folder.rename(moved)
            folder.symlink_to(other, target_is_directory=True)
        return fd

    monkeypatch.setattr(os, "open", swap_after_first_write)
    publish_artifacts(folder, {"first": "1", "second": "2", "manifest.json": "{}"})
    assert not list(other.iterdir())
    assert {p.name for p in moved.iterdir()} == {"first", "second", "manifest.json"}


def test_finalization_will_not_write_status_to_replacement_link(tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(ValueError, match="Linked report directory"):
        with record_run(HAR_REPORT, runs_root=tmp_path, run_id="run") as run:
            run.directory.rename(tmp_path / "moved")
            run.directory.symlink_to(other, target_is_directory=True)
    assert not list(other.iterdir())
    with pytest.raises(ValueError, match="Linked report directory"):
        load_run_result(tmp_path / "run")
