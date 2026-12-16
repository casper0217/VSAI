"""서비스 계정 A의 데이터 서비스 B 읽기 권한을 비교하는 합성 파일럿."""
import json

from vsai.acip.digital_twin import DigitalTwinGraph, TwinAsset, TwinEdge
from vsai.acip.remediation_pilot import BlueTeamLogRecord, assess_detection


def run_service_policy_pilot() -> dict:
    graph = DigitalTwinGraph()
    for name in ("service-A", "data-B", "required-service"):
        graph.add_asset(TwinAsset(name, "simulation", 1))
    graph.add_edge(TwinEdge("service-A", "data-B", "read"))
    graph.add_edge(TwinEdge("service-A", "required-service", "read"))
    comparison = graph.compare_segmentation_effect("service-A", [("service-A", "data-B")])
    # 명시적 합성 감사 이벤트. 그래프 도달 가능성만으로 이벤트를 생성하지 않는다.
    record = BlueTeamLogRecord(
        path="/data-B", actor="service-A", status_code=403, request_id="fixture-after-1",
        alert_triggered=False, timestamp="2026-01-01T00:00:00Z",
    )
    after_execution = {"service-A": {"request_id": "fixture-after-1", "status_code": 403}}
    return {
        "scenario": "service-A → data-B (read)",
        "mode": "SIMULATION",
        "evidence_source": "synthetic_fixture",
        "before": {
            "policy_version": "fixture-v1",
            "reachable": comparison["before_reachable"],
            "detection": assess_detection("/data-B", {}, []).model_dump(),
        },
        "after": {
            "policy_version": "fixture-v2",
            "reachable": comparison["after_reachable"],
            "raw_event": record.model_dump(),
            "detection": assess_detection("/data-B", after_execution, [record]).model_dump(),
        },
    }


if __name__ == "__main__":
    print(json.dumps(run_service_policy_pilot(), ensure_ascii=False, indent=2))
