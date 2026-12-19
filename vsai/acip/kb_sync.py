from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import tempfile
import warnings
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from vsai.core.skill_loader import Skill
from vsai.core.skill_router import SkillRouter


WORD_RE = re.compile(r"[a-zA-Z0-9_-]{3,}")


def _extract_keywords(text: str, limit: int = 15) -> list[str]:
    stop = {"the", "and", "for", "with", "that", "this", "from", "are", "not", "can", "into", "when"}
    seen: list[str] = []
    for tok in WORD_RE.findall(text.lower()):
        if tok not in stop and tok not in seen:
            seen.append(tok)
        if len(seen) >= limit:
            break
    return seen


def _strip_ns(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def parse_mitre_cwe_xml(xml_path: str | Path, max_items: int | None = None) -> list[Skill]:
    """MITRE 공식 CWE XML(cwec_v4.*.xml)을 파싱해 Skill 지식 객체 목록으로 변환."""
    return cwe_skills_from_root(ET.parse(Path(xml_path)).getroot(), xml_path, max_items)


def cwe_skills_from_root(root: ET.Element, xml_path: str | Path, max_items: int | None = None) -> list[Skill]:
    skills: list[Skill] = []

    for elem in root.iter():
        if _strip_ns(elem.tag) != "Weakness":
            continue
        cwe_num = elem.attrib.get("ID", "").strip()
        name = elem.attrib.get("Name", "").strip()
        if not cwe_num or not name:
            continue

        desc_parts: list[str] = []
        mitigation_parts: list[str] = []

        for child in elem:
            ctag = _strip_ns(child.tag)
            if ctag in ("Description", "Extended_Description"):
                txt = " ".join("".join(child.itertext()).split())
                if txt:
                    desc_parts.append(txt)
            elif ctag == "Potential_Mitigations":
                for mit in child:
                    if _strip_ns(mit.tag) == "Mitigation":
                        for mchild in mit:
                            if _strip_ns(mchild.tag) == "Description":
                                mtxt = " ".join("".join(mchild.itertext()).split())
                                if mtxt:
                                    mitigation_parts.append(f"- {mtxt}")

        body = (
            f"# CWE-{cwe_num}: {name}\n\n"
            f"## 공식 설명\n{' '.join(desc_parts) or '설명 없음'}\n\n"
            f"## 공식 완화책 (Potential Mitigations)\n"
            + ("\n".join(mitigation_parts[:5]) if mitigation_parts else "- 공식 완화책 정보 없음")
        )
        keywords = [f"cwe-{cwe_num}"] + _extract_keywords(f"{name} {' '.join(desc_parts)}")

        skills.append(
            Skill(
                id=f"mitre_cwe_{cwe_num}",
                owasp=f"CWE-{cwe_num}",
                title=name,
                body=body,
                source_path=str(xml_path),
                access_level="standard",
                keywords=keywords,
            )
        )
        if max_items is not None and len(skills) >= max_items:
            break

    return skills


def parse_mitre_cwe_csv(csv_path: str | Path, max_items: int | None = None) -> list[Skill]:
    """MITRE 공식 CWE CSV(699.csv, 1000.csv 등)을 파싱해 Skill 목록으로 변환."""
    skills: list[Skill] = []
    with Path(csv_path).open("r", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            cwe_num = (row.get("CWE-ID") or row.get("ID") or "").strip().removeprefix("CWE-")
            name = (row.get("Name") or "").strip()
            if not cwe_num or not name:
                continue

            desc = (row.get("Description") or "").strip()
            ext = (row.get("Extended Description") or "").strip()
            mit = (row.get("Potential Mitigations") or "").strip()

            body = (
                f"# CWE-{cwe_num}: {name}\n\n"
                f"## 공식 설명\n{desc} {ext}".strip()
                + f"\n\n## 공식 완화책\n{mit or '공식 완화책 정보 없음'}"
            )
            keywords = [f"cwe-{cwe_num}"] + _extract_keywords(f"{name} {desc}")
            skills.append(
                Skill(
                    id=f"mitre_cwe_{cwe_num}",
                    owasp=f"CWE-{cwe_num}",
                    title=name,
                    body=body,
                    source_path=str(csv_path),
                    access_level="standard",
                    keywords=keywords,
                )
            )
            if max_items is not None and len(skills) >= max_items:
                break

    return skills


def parse_cisa_kev_json(json_path: str | Path, max_items: int | None = None) -> list[Skill]:
    """CISA KEV 공식 JSON(known_exploited_vulnerabilities.json)을 파싱해 Skill 목록으로 변환."""
    raw = read_catalog_json(Path(json_path).read_bytes())
    return kev_skills_from_catalog(raw, json_path, max_items)


def kev_skills_from_catalog(raw: dict[str, Any], json_path: str | Path, max_items: int | None = None) -> list[Skill]:
    vulns = raw.get("vulnerabilities") or []
    skills: list[Skill] = []

    for item in vulns:
        cve_id = str(item.get("cveID", "")).strip()
        if not cve_id:
            continue
        vendor = str(item.get("vendorProject", "")).strip()
        product = str(item.get("product", "")).strip()
        vname = str(item.get("vulnerabilityName", "")).strip()
        desc = str(item.get("shortDescription", "")).strip()
        action = str(item.get("requiredAction", "")).strip()
        cwes = [str(c).strip() for c in (item.get("cwes") or []) if str(c).strip()]

        body = (
            f"# {cve_id} ({vendor} {product}) — {vname}\n\n"
            f"- **연관 CWE:** {', '.join(cwes) or '미지정'}\n"
            f"- **설명:** {desc}\n"
            f"- **CISA 필수 조치:** {action}"
        )
        kw_src = f"{cve_id} {vendor} {product} {vname} {' '.join(cwes)} {desc}"
        skills.append(
            Skill(
                id=f"cisa_kev_{cve_id.lower().replace('-', '_')}",
                owasp=cwes[0] if cwes else cve_id,
                title=f"{cve_id}: {vname}",
                body=body,
                source_path=str(json_path),
                access_level="standard",
                keywords=[cve_id.lower()] + [c.lower() for c in cwes] + _extract_keywords(kw_src, limit=12),
            )
        )
        if max_items is not None and len(skills) >= max_items:
            break

    return skills


@dataclass(frozen=True)
class IndexSnapshot:
    status: Literal["missing", "unreadable", "invalid", "empty", "valid"]
    skills: tuple[Skill, ...] = ()
    sha256: str | None = None
    reason: str | None = None


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate JSON key")
    return obj


def read_catalog_json(data: bytes) -> dict[str, Any]:
    catalog = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_keys)
    if not isinstance(catalog, dict) or not isinstance(catalog.get("vulnerabilities"), list):
        raise ValueError("Invalid KEV catalog")
    if "count" in catalog and (type(catalog["count"]) is not int
                               or catalog["count"] != len(catalog["vulnerabilities"])):
        raise ValueError("Incorrect KEV catalog count")
    return catalog


def _validate_record(item: dict[str, Any]) -> Skill:
    skill = Skill.model_validate(item, strict=True)
    if (not re.fullmatch(r"(?:mitre_cwe_[0-9]+|cisa_kev_cve_[0-9]{4}_[0-9]{4,})", skill.id)
            or skill.access_level not in {"standard", "restricted"}
            or not all(v.strip() for v in (skill.title, skill.body, skill.owasp, skill.source_path))
            or item.keys() - Skill.model_fields.keys()):
        raise ValueError("invalid synchronized record")
    # JSON escape sequences can decode to lone surrogates that break hashing/output.
    skill.model_dump_json()
    return skill


def read_index(index_path: str | Path = "logs/kb_index.json") -> IndexSnapshot:
    """Read one complete index. Never expose raw records or filesystem errors in diagnostics."""
    path = Path(index_path)
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        return IndexSnapshot("unreadable" if path.is_symlink() else "missing")
    except OSError:
        return IndexSnapshot("unreadable")
    digest = hashlib.sha256(data).hexdigest()
    try:
        rows = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_keys)
    except (ValueError, RecursionError):
        return IndexSnapshot("invalid", sha256=digest, reason="invalid_json")
    if not isinstance(rows, list):
        return IndexSnapshot("invalid", sha256=digest, reason="expected_list")
    if not rows:
        return IndexSnapshot("empty", sha256=digest)
    try:
        skills = tuple(_validate_record(row) for row in rows)
    except ValueError:
        return IndexSnapshot("invalid", sha256=digest, reason="invalid_record")
    if len({s.id for s in skills}) != len(skills):
        return IndexSnapshot("invalid", sha256=digest, reason="duplicate_id")
    return IndexSnapshot("valid", skills, digest)


def load_synced_kb(index_path: str | Path = "logs/kb_index.json") -> list[Skill]:
    snapshot = read_index(index_path)
    if snapshot.status not in {"valid", "missing"}:
        warnings.warn(f"KB index {snapshot.status} ({snapshot.reason or 'no_records'}). "
                      "Synchronized records excluded. Run python -m vsai.knowledge.inventory.",
                      RuntimeWarning, stacklevel=2)
    return list(snapshot.skills)


def sync_kb_to_index(
    skills: list[Skill],
    index_path: str | Path = "logs/kb_index.json",
    use_chroma: bool = False,
) -> dict[str, int]:
    """파싱된 공식 지식 베이스를 오프라인 JSON 인덱스 및 선택적 ChromaDB에 영속 저장."""
    idx_file = Path(index_path)
    idx_file.parent.mkdir(parents=True, exist_ok=True)

    snapshot = read_index(idx_file)
    if snapshot.status in {"unreadable", "invalid"} or idx_file.is_symlink():
        raise ValueError("Cannot update an unreadable, invalid or linked KB index")
    merged = {s.id: s for s in snapshot.skills}
    for skill in skills:
        merged[skill.id] = _validate_record(skill.model_dump())

    all_skills = list(merged.values())
    # Publish only a fully written file, keeping the previous index on failure.
    tmp = tempfile.NamedTemporaryFile(dir=idx_file.parent, delete=False, mode="w", encoding="utf-8")
    temp_path = Path(tmp.name)
    try:
        with tmp:
            json.dump([s.model_dump() for s in all_skills], tmp, ensure_ascii=False, indent=2)
        os.replace(temp_path, idx_file)
    finally:
        temp_path.unlink(missing_ok=True)

    if use_chroma and all_skills:
        SkillRouter(all_skills, use_chroma=True)

    return {"added_or_updated": len(skills), "total_indexed": len(all_skills)}


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI 공식 보안 지식 베이스(MITRE CWE / CISA KEV) RAG 동기화")
    parser.add_argument("--cwe-xml", default=None, help="MITRE 공식 CWE XML 경로 (cwec_v4.*.xml)")
    parser.add_argument("--cwe-csv", default=None, help="MITRE 공식 CWE CSV 경로 (699.csv, 1000.csv 등)")
    parser.add_argument("--cisa-kev", default=None, help="CISA KEV 공식 JSON 경로")
    parser.add_argument("--index-path", default="logs/kb_index.json", help="오프라인 지식 인덱스 저장 경로")
    parser.add_argument("--max-items", type=int, default=None, help="소스당 최대 임포트 건수 제한")
    parser.add_argument("--use-chroma", action="store_true", help="ChromaDB(logs/chroma_db)에도 동시 색인")
    args = parser.parse_args()

    collected: list[Skill] = []
    if args.cwe_xml:
        collected.extend(parse_mitre_cwe_xml(args.cwe_xml, max_items=args.max_items))
    if args.cwe_csv:
        collected.extend(parse_mitre_cwe_csv(args.cwe_csv, max_items=args.max_items))
    if args.cisa_kev:
        collected.extend(parse_cisa_kev_json(args.cisa_kev, max_items=args.max_items))

    if not collected:
        print("[VSAI KB Sync] --cwe-xml, --cwe-csv, --cisa-kev 중 하나 이상을 지정하세요.")
        return

    stats = sync_kb_to_index(collected, index_path=args.index_path, use_chroma=args.use_chroma)
    print(
        f"[VSAI KB Sync] 완료: 반영={stats['added_or_updated']}건 / "
        f"총 색인={stats['total_indexed']}건 (저장={args.index_path})"
    )


if __name__ == "__main__":
    main()
