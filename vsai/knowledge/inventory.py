"""Read-only inventory of the default catalog and the optional research pack."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
from typing import Any

from vsai.acip.kb_sync import read_index
from vsai.core.skill_loader import SkillLoader
from vsai.knowledge.corpus import (
    build_expanded_official_knowledge_pack,
    check_index_sources,
    skill_to_knowledge_document,
    summarize_corpus_manifest,
)
from vsai.knowledge.schemas import SecurityKnowledgeDocument


def _summary(docs: list[SecurityKnowledgeDocument]) -> dict[str, Any]:
    manifest = summarize_corpus_manifest(docs)
    fields = ("total_documents", "by_category", "by_origin_kind", "by_metadata_verification_status",
              "corpus_manifest_sha256", "content_integrity_failures_count")
    return {
        **{key: manifest[key] for key in fields},
        "document_checks_passed": manifest["official_only_clean"],
        "unknown_version_count": sum(d.provenance.version == "UNKNOWN" for d in docs),
    }


def inspect_inventory(
    *,
    index_path: str | Path = "logs/kb_index.json",
    skills_dir: str | Path | None = None,
    kev_json_path: str | Path = "data/kb/kev.json",
    cwe_xml_path: str | Path = "data/kb/cwec_v5.0.xml",
) -> dict[str, Any]:
    snapshot = read_index(index_path)
    loader = SkillLoader(skills_dir)
    bundled = loader.load_all()
    skills = loader.merge_synced(bundled, snapshot.skills)
    synced = skills[len(bundled):]
    checks = check_index_sources(synced, kev_json_path=kev_json_path, cwe_xml_path=cwe_xml_path)
    metadata = {kind: check.indexed_metadata for kind, check in checks.items()}
    counts = Counter("cisa_kev" if s.id.startswith("cisa_kev_") else "mitre_cwe" for s in synced)
    sources = {
        kind: {
            "comparison": check.status,
            "indexed_count": counts[kind],
            "source_count": check.source_count,
            "matched_count": check.matched_count,
            "source_file_sha256": check.metadata["source_file_sha256"],
            "source_version": check.metadata["version"],
            "indexed_version": metadata[kind]["version"],
            "collected_at_utc": check.metadata["collected_at_utc"],
        }
        for kind, check in checks.items()
    }
    docs = [skill_to_knowledge_document(s, local_source_meta=metadata) for s in skills]
    ids = {d.doc_id for d in docs}
    expanded = docs + [d for d in build_expanded_official_knowledge_pack() if d.doc_id not in ids]
    default, research = _summary(docs), _summary(expanded)
    shadowed = len(snapshot.skills) - len(synced)
    status = snapshot.status
    if not bundled or len(ids) != len(docs) or shadowed or not all(
        summary["document_checks_passed"] for summary in (default, research)
    ):
        status = "catalog_error"
    elif snapshot.status == "valid":
        states = {c.status for c in checks.values()}
        if "mismatch" in states:
            status = "source_mismatch"
        elif "invalid" in states or "unreadable" in states:
            status = "source_error"
        elif "missing" in states or any(metadata[k]["version"] == "UNKNOWN" for k in counts):
            status = "unverified"
        elif states != {"matched"}:
            status = "partial"
        else:
            status = "matched"
    return {
        "status": status,
        "index": {"structure": snapshot.status, "reason": snapshot.reason, "sha256": snapshot.sha256,
                  "records": len(snapshot.skills), "shadowed_ids": shadowed},
        "sources": sources,
        "default": default,
        "research_with_expansion": research,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index-path", default="logs/kb_index.json")
    parser.add_argument("--cwe-xml", default="data/kb/cwec_v5.0.xml")
    parser.add_argument("--cisa-kev", default="data/kb/kev.json")
    args = parser.parse_args(argv)
    report = inspect_inventory(index_path=args.index_path, cwe_xml_path=args.cwe_xml,
                               kev_json_path=args.cisa_kev)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if report["status"] == "matched":
        return 0
    return 1 if report["status"] in {"missing", "empty", "unverified", "partial"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
