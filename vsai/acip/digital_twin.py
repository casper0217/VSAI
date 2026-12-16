from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any


@dataclass
class TwinAsset:
    """디지털 트윈 추상 자산 노드 (실제 시스템 실행과 무관한 방어 위험 평가 모델)."""

    asset_id: str
    zone: str  # 예: dmz, app, data, admin
    criticality: float  # 1.0 ~ 10.0
    logging_enabled: bool = False
    controls: list[str] = field(default_factory=list)


@dataclass
class TwinEdge:
    """자산 간 네트워크/IAM 도달 가능성 관계 (가정 및 확인 여부 명시)."""

    source: str
    target: str
    relation: str  # 예: network_allow, iam_role_assume, db_access
    blocked_by_segmentation: bool = False
    verified: bool = False
    assumption: str = ""


class DigitalTwinGraph:
    """ACIP v3.1 Section 06: RCE·횡적 이동에 따른 합성 피해 범위 및 방어 효과 평가 모델.

    - 실제 공격 명령이나 침투 절차를 생성하지 않음.
    - 출력: 합성 피해 범위(Blast Radius), 격리/권한 축소 전후 차이, 탐지 로그 커버리지, 미확인 가정 목록.
    """

    def __init__(self) -> None:
        self.assets: dict[str, TwinAsset] = {}
        self.edges: list[TwinEdge] = []

    def add_asset(self, asset: TwinAsset) -> None:
        self.assets[asset.asset_id] = asset

    def add_edge(self, edge: TwinEdge) -> None:
        self.edges.append(edge)

    def estimate_blast_radius(self, entry_asset_id: str) -> dict[str, Any]:
        """특정 자산의 가상 침해 가정 시 도달 가능한 합성 피해 범위와 탐지 커버리지 계산."""
        if entry_asset_id not in self.assets:
            raise KeyError(f"등록되지 않은 자산 ID: {entry_asset_id}")

        visited: set[str] = {entry_asset_id}
        queue: deque[str] = deque([entry_asset_id])
        traversed_edges: list[TwinEdge] = []

        while queue:
            curr = queue.popleft()
            for edge in self.edges:
                if edge.source != curr or edge.blocked_by_segmentation:
                    continue
                traversed_edges.append(edge)
                if edge.target not in visited and edge.target in self.assets:
                    visited.add(edge.target)
                    queue.append(edge.target)

        reachable_assets = [self.assets[aid] for aid in sorted(visited)]
        total_impact = round(sum(a.criticality for a in reachable_assets), 2)
        logged_count = sum(1 for a in reachable_assets if a.logging_enabled)
        detection_coverage = round(logged_count / len(reachable_assets), 4)
        unverified_assumptions = [
            f"{e.source}->{e.target} ({e.relation}): {e.assumption or '미확인 가정'}"
            for e in traversed_edges
            if not e.verified
        ]

        return {
            "entry_asset": entry_asset_id,
            "reachable_assets": [a.asset_id for a in reachable_assets],
            "reachable_count": len(reachable_assets),
            "synthetic_impact_score": total_impact,
            "detection_log_coverage": detection_coverage,
            "unverified_assumptions": unverified_assumptions,
            "disclaimer": "합성 디지털 트윈 기반 추정치이며 실환경의 확정 침해 경로가 아님.",
        }

    def compare_segmentation_effect(
        self, entry_asset_id: str, edges_to_block: list[tuple[str, str]]
    ) -> dict[str, Any]:
        """네트워크 분리 / 최소 권한(Least Privilege) 적용 전후의 피해 범위 변화량 비교."""
        before = self.estimate_blast_radius(entry_asset_id)

        block_set = set(edges_to_block)
        toggled: list[TwinEdge] = []
        for edge in self.edges:
            if (edge.source, edge.target) in block_set and not edge.blocked_by_segmentation:
                edge.blocked_by_segmentation = True
                toggled.append(edge)

        after = self.estimate_blast_radius(entry_asset_id)

        # 원본 그래프 상태 복원
        for edge in toggled:
            edge.blocked_by_segmentation = False

        impact_reduction = round(
            before["synthetic_impact_score"] - after["synthetic_impact_score"], 2
        )
        return {
            "entry_asset": entry_asset_id,
            "blocked_edges": [f"{s}->{t}" for s, t in edges_to_block],
            "before_impact": before["synthetic_impact_score"],
            "after_impact": after["synthetic_impact_score"],
            "impact_reduction": impact_reduction,
            "before_reachable": before["reachable_assets"],
            "after_reachable": after["reachable_assets"],
            "before_detection_coverage": before["detection_log_coverage"],
            "after_detection_coverage": after["detection_log_coverage"],
        }
