from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from pydantic import BaseModel, Field


class Skill(BaseModel):
    """OWASP Top 10:2025 기반 독립 점검 절차(Playbook) 모델."""

    id: str
    owasp: str
    title: str
    body: str
    source_path: str
    access_level: str = "standard"
    keywords: list[str] = Field(default_factory=list)


class SkillLoader:
    """vsai/skills/*.md 파일을 로드하여 에이전트가 참조할 수 있게 관리."""

    def __init__(self, skills_dir: str | Path | None = None) -> None:
        if skills_dir is None:
            skills_dir = Path(__file__).resolve().parent.parent / "skills"
        self.skills_dir = Path(skills_dir)

    def load_all(self, include_synced_kb: bool = False, kb_index_path: str | Path = "logs/kb_index.json") -> list[Skill]:
        skills: list[Skill] = []
        if self.skills_dir.exists():
            for path in sorted(self.skills_dir.rglob("*.md")):
                skills.append(self._parse_skill_file(path))

        if include_synced_kb:
            from vsai.acip.kb_sync import load_synced_kb

            return self.merge_synced(skills, load_synced_kb(kb_index_path))
        return skills

    @staticmethod
    def merge_synced(bundled: list[Skill], synced: Iterable[Skill]) -> list[Skill]:
        """Keep bundled IDs first, including when inspecting a single index snapshot."""
        existing_ids = {s.id for s in bundled}
        return bundled + [s for s in synced if s.id not in existing_ids]

    @staticmethod
    def _parse_skill_file(path: Path) -> Skill:
        text = path.read_text(encoding="utf-8")
        meta: dict[str, str] = {}
        body = text

        if text.startswith("---"):
            parts = text.split("---", 2)
            if len(parts) == 3:
                for line in parts[1].strip().splitlines():
                    if ":" in line:
                        k, v = line.split(":", 1)
                        meta[k.strip()] = v.strip()
                body = parts[2].strip()

        raw_keywords = meta.get("keywords", "")
        keywords = [kw.strip() for kw in raw_keywords.split(",") if kw.strip()]

        return Skill(
            id=meta.get("id", path.stem),
            owasp=meta.get("owasp", "General"),
            title=meta.get("title", path.stem),
            body=body,
            source_path=str(path),
            access_level=meta.get("access_level", "standard"),
            keywords=keywords,
        )
