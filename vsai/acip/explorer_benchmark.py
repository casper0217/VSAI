from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vsai.core.explorer import ExplorationEngine


@dataclass(frozen=True)
class SimulatedEndpoint:
    """SIMULATION 전용 합성 경로 후보 (네트워크 요청 없음)."""

    url: str
    depth: int
    has_valid_finding: bool
    reward: float
    reflection: str


def build_default_simulation_catalog() -> list[SimulatedEndpoint]:
    """요청 예산 제약 하에서 결정론적 규칙 vs UCB1 탐색 효율을 비교하기 위한 합성 경로 집합.

    - 4개 경로군(/docs, /blog, /help, /static)은 특이사항이 없는 저가치 페이지
    - 1개 경로군(/internal-reports)은 URL 키워드 보너스가 약하지만 실제 유효 발견이 밀집된 구간
    """
    catalog: list[SimulatedEndpoint] = []
    for i in range(1, 9):
        catalog.append(
            SimulatedEndpoint(
                url=f"http://127.0.0.1:9999/blog/post-{i}",
                depth=1,
                has_valid_finding=False,
                reward=-0.5,
                reflection="정적 콘텐츠 — 특이 사항 없음",
            )
        )
        catalog.append(
            SimulatedEndpoint(
                url=f"http://127.0.0.1:9999/docs/page-{i}",
                depth=1,
                has_valid_finding=False,
                reward=-0.5,
                reflection="공개 문서 — 특이 사항 없음",
            )
        )
        catalog.append(
            SimulatedEndpoint(
                url=f"http://127.0.0.1:9999/help/faq-{i}",
                depth=1,
                has_valid_finding=False,
                reward=-0.5,
                reflection="도움말 페이지 — 특이 사항 없음",
            )
        )
    for i in range(1, 9):
        catalog.append(
            SimulatedEndpoint(
                url=f"http://127.0.0.1:9999/records/item-{i}",
                depth=1,
                has_valid_finding=(i <= 6),
                reward=7.0 if i <= 6 else 1.0,
                reflection="유효 접근통제 검토 후보 발견" if i <= 6 else "정상",
            )
        )
    return catalog


def run_offline_explorer_comparison(
    budget: int = 12,
    catalog: list[SimulatedEndpoint] | None = None,
    tmp_dir: str | Path = "logs",
) -> dict[str, Any]:
    """SIMULATION 전용 오프라인 비교 실험: 동일 경로 후보·동일 예산에서 deterministic vs ucb1 비교.

    평가 지표 (Option B 재검토 기준):
      - unique_valid_findings: 예산 내 유효하다고 판정된 고유 발견 수
      - requests_to_first_valid_finding: 첫 유효 발견까지의 요청 수 (미발견 시 None)
    """
    items = catalog or build_default_simulation_catalog()
    by_url = {e.url: e for e in items}
    out_dir = Path(tmp_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    results: dict[str, dict[str, Any]] = {}
    for strategy in ("deterministic", "ucb1"):
        db_file = out_dir / f"sim_explorer_{strategy}.db"
        if db_file.exists():
            db_file.unlink()

        exp = ExplorationEngine(
            allowed_hosts=["127.0.0.1"],
            db_path=db_file,
            target_netloc="127.0.0.1:9999",
            strategy=strategy,
        )
        for ep in items:
            exp.add_candidate(ep.url, depth=ep.depth)

        visited: list[str] = []
        valid_found: list[str] = []
        first_valid_step: int | None = None

        for step in range(1, budget + 1):
            node = exp.select_next()
            if node is None:
                break
            ep = by_url[node.url]
            visited.append(node.url)
            exp.record_outcome(node.url, reward=ep.reward, reflection=ep.reflection)
            if ep.has_valid_finding:
                valid_found.append(node.url)
                if first_valid_step is None:
                    first_valid_step = step

        results[strategy] = {
            "budget": budget,
            "requests_used": len(visited),
            "unique_valid_findings": len(set(valid_found)),
            "requests_to_first_valid_finding": first_valid_step,
            "visited_sample": visited[:6],
        }

    return {
        "mode": "SIMULATION",
        "catalog_size": len(items),
        "total_valid_in_catalog": sum(1 for e in items if e.has_valid_finding),
        "budget": budget,
        "comparison": results,
    }
