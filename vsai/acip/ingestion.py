from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from vsai.acip.schemas import ExecutionMode, Observation


class IngestionSchemaError(ValueError):
    """잘못된 입력 스키마를 거부할 때 발생하는 예외."""


def load_synthetic_dataset(
    dataset_path: str | Path,
) -> tuple[str, list[Observation], dict[str, str]]:
    """오프라인 합성 데이터셋을 읽어 (dataset_version, observations, ground_truth)를 반환.

    주의: ground_truth(정답 라벨)는 LLM 입력 및 RAG와 엄격히 분리하여 evaluation에만 전달함.
    """
    raw = json.loads(Path(dataset_path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or "cases" not in raw or not isinstance(raw["cases"], list):
        raise IngestionSchemaError("데이터셋 최상위 스키마에 'cases' 리스트가 필요합니다.")

    dataset_version = str(raw.get("dataset_version", "pilot-v0.1"))
    observations: list[Observation] = []
    ground_truth: dict[str, str] = {}

    for idx, case in enumerate(raw["cases"]):
        if not isinstance(case, dict):
            raise IngestionSchemaError(f"cases[{idx}]는 JSON 객체여야 합니다.")

        for req_key in ("case_id", "source_id", "asset_id", "artifact_type", "payload", "expected_label"):
            if req_key not in case:
                raise IngestionSchemaError(f"cases[{idx}]에 필수 필드 '{req_key}'가 누락되었습니다.")

        payload: dict[str, Any] = case["payload"]
        if not isinstance(payload, dict):
            raise IngestionSchemaError(f"cases[{idx}].payload는 객체여야 합니다.")

        artifact_hash = hashlib.sha256(
            json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()

        obs = Observation(
            id=str(case["case_id"]),
            source_id=str(case["source_id"]),
            artifact_hash=artifact_hash,
            environment=ExecutionMode.OFFLINE_MOCK,
            asset_id=str(case["asset_id"]),
            artifact_type=case["artifact_type"],
            payload=payload,
        )
        observations.append(obs)
        ground_truth[obs.id] = str(case["expected_label"])

    return dataset_version, observations, ground_truth
