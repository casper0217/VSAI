"""No downloaded catalog, network, browser, model, or historical run required."""
import hashlib
import json
from pathlib import Path

import pytest

from vsai.acip import kb_sync
from vsai.core.skill_loader import SkillLoader
from vsai.knowledge.corpus import inspect_local_kb_source_metadata, load_existing_2819_documents
from vsai.knowledge.inventory import inspect_inventory, main

pytestmark = pytest.mark.fast


@pytest.fixture
def catalog(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    root = Path("data/kb")
    root.mkdir(parents=True)
    xml, kev = root / "cwec_v5.0.xml", root / "kev.json"
    xml.write_text('<Weakness_Catalog Version="7.2"><Weakness ID="45" Name="Example"/>'
                   '</Weakness_Catalog>')
    kev.write_text(json.dumps({"catalogVersion": "2025.04.01", "vulnerabilities": [
        {"cveID": "CVE-2025-1234", "shortDescription": "local example"},
        {"cveID": "CVE-2025-1235", "shortDescription": "other example"},
    ]}))
    index = Path("logs/kb_index.json")
    kb_sync.sync_kb_to_index(kb_sync.parse_mitre_cwe_xml(xml) + kb_sync.parse_cisa_kev_json(kev))
    return index, xml, kev


def test_inventory_matches_loader_and_keeps_research_separate(catalog, capsys):
    index, _, _ = catalog
    original = index.read_bytes()
    assert main([]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["status"] == "matched"
    assert report["index"]["sha256"] == hashlib.sha256(original).hexdigest()
    assert report["sources"]["mitre_cwe"]["indexed_version"] == "CWE-v7.2"
    assert report["sources"]["cisa_kev"]["matched_count"] == 2
    assert report["default"]["total_documents"] == len(SkillLoader().load_all(True)) == 23
    assert report["default"]["by_origin_kind"] == {
        "official_source_record": 3, "internal_authored_summary": 20}
    expanded = report["research_with_expansion"]
    assert expanded["by_origin_kind"] == {
        "official_source_record": 3, "internal_authored_summary": 78, "untrusted_remote_summary": 6}
    assert expanded["unknown_version_count"] == 32
    assert index.read_bytes() == original


@pytest.mark.parametrize("data,reason", [
    (b'{', "invalid_json"), (b'\xff', "invalid_json"), (b'{}', "expected_list"),
    (b'[{"id":"one","id":"two"}]', "invalid_json"),
    (b'[null]', "invalid_record"), (b'[{"id":"private-marker"}]', "invalid_record"),
])
def test_bad_index_never_overwritten_or_echoed(catalog, data, reason, capsys):
    index, _, _ = catalog
    index.write_bytes(data)
    assert main([]) == 2
    output = capsys.readouterr().out
    assert "private-marker" not in output
    report = json.loads(output)
    assert report["status"] == "invalid" and report["index"]["reason"] == reason
    assert report["default"]["total_documents"] == 20
    with pytest.warns(RuntimeWarning, match="invalid"):
        assert len(SkillLoader().load_all(True)) == 20
    with pytest.raises(ValueError):
        kb_sync.sync_kb_to_index([])
    assert index.read_bytes() == data


@pytest.mark.parametrize("change", ["duplicate", "blank", "unknown", "wrong_type", "extra"])
def test_one_bad_row_rejects_whole_snapshot(catalog, change):
    index, _, _ = catalog
    rows = json.loads(index.read_bytes())
    if change == "duplicate":
        rows.append(rows[0])
    else:
        rows[-1].update({"blank": {"body": " "}, "unknown": {"id": "unclassified"},
                         "wrong_type": {"keywords": "bad"}, "extra": {"extra": True}}[change])
    index.write_text(json.dumps(rows))
    snapshot = kb_sync.read_index()
    assert snapshot.status == "invalid" and not snapshot.skills


def test_missing_empty_and_unreadable_are_different(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    index = tmp_path / "index"
    for state, code in [("missing", 1), ("empty", 1), ("unreadable", 2)]:
        if state == "empty":
            index.write_text("[]")
        if state == "unreadable":
            index.unlink()
            index.mkdir()
        assert main(["--index-path", str(index)]) == code
        report = json.loads(capsys.readouterr().out)
        assert report["status"] == state
        assert report["default"]["total_documents"] == 20
        assert report["research_with_expansion"]["total_documents"] == 84


def test_same_path_replacement_and_malformed_source_clear_version(catalog):
    _, xml, kev = catalog
    previous = inspect_local_kb_source_metadata()
    xml.write_text('<Weakness_Catalog Version="9.1">')
    kev.write_text(kev.read_text().replace("2025.04.01", "2025.06.01"))
    updated = inspect_local_kb_source_metadata()
    assert previous["cisa_kev"]["source_file_sha256"] != updated["cisa_kev"]["source_file_sha256"]
    assert updated["cisa_kev"]["version"] == "CISA-KEV-2025.06.01"
    assert updated["mitre_cwe"]["version"] == "UNKNOWN"
    assert inspect_inventory()["status"] == "source_error"
    xml.unlink()
    report = inspect_inventory()
    assert report["status"] == "unverified"
    assert report["default"]["unknown_version_count"] == 1


def test_mismatch_is_not_verified_by_newly_computed_document_hashes(catalog):
    index, _, _ = catalog
    rows = json.loads(index.read_bytes())
    rows[1]["keywords"] = ["changed"]
    rows[1]["source_path"] = "/untrusted/path"
    index.write_text(json.dumps(rows))
    report = inspect_inventory()
    assert report["index"]["structure"] == "valid"
    assert report["status"] == "source_mismatch"
    source = report["sources"]["cisa_kev"]
    assert source["matched_count"] == 1
    assert source["indexed_version"] == "UNKNOWN"
    assert report["default"]["unknown_version_count"] == 2
    docs = load_existing_2819_documents(skills_dir=SkillLoader().skills_dir)
    assert {d.provenance.version for d in docs if d.category == "cisa_kev"} == {"UNKNOWN"}


def test_partial_and_unknown_version_do_not_pass_as_full(catalog):
    index, xml, _ = catalog
    rows = json.loads(index.read_bytes())
    index.write_text(json.dumps(rows[:-1]))
    report = inspect_inventory()
    assert report["status"] == "partial"
    assert report["sources"]["cisa_kev"]["source_count"] == 2
    xml.write_text(xml.read_text().replace(' Version="7.2"', ''))
    assert inspect_inventory()["status"] == "unverified"


def test_atomic_update_preserves_last_good_index(catalog, monkeypatch):
    index, _, _ = catalog
    before = index.read_bytes()
    records = kb_sync.load_synced_kb()
    changed = records[0].model_copy(update={"title": "updated"})

    def fail(*args):
        raise OSError("simulated interrupted publication")

    with monkeypatch.context() as ctx:
        ctx.setattr(kb_sync.os, "replace", fail)
        with pytest.raises(OSError):
            kb_sync.sync_kb_to_index([changed])
    assert index.read_bytes() == before
    assert list(index.parent.iterdir()) == [index]
    kb_sync.sync_kb_to_index([changed])
    assert kb_sync.load_synced_kb() == [changed, *records[1:]]


@pytest.mark.parametrize("bad", [b'{"count":2,"vulnerabilities":[]}',
                                  b'{"count":1,"count":0,"vulnerabilities":[]}'])
def test_inconsistent_catalog_is_not_accepted(catalog, bad):
    _, _, kev = catalog
    kev.write_bytes(bad)
    with pytest.raises(ValueError):
        kb_sync.parse_cisa_kev_json(kev)
    assert inspect_inventory()["status"] == "source_error"


def test_unencodable_text_cannot_crash_inventory(catalog):
    index, _, _ = catalog
    rows = json.loads(index.read_bytes())
    rows[0]["title"] = chr(0xD800)
    index.write_text(json.dumps(rows))
    assert inspect_inventory()["status"] == "invalid"
