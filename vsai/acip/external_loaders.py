from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

from vsai.acip.schemas import ExecutionMode, Observation


def load_owasp_benchmark_csv(
    csv_path: str | Path,
    dataset_version: str = "owasp-benchmark-1.2",
    max_cases: int | None = None,
) -> tuple[str, list[Observation], dict[str, str]]:
    """OWASP Benchmark 공식 정답 CSV(expectedresults-*.csv) 로더.

    공식 포맷 컬럼:
      # test name, category, real vulnerability, cwe
      예: BenchmarkTest00001,pathtraver,true,22

    주의: 실제 취약 여부(real vulnerability)는 ground_truth로 분리하여
    LLM/RAG 입력(Observation.payload)에 절대 포함하지 않음(데이터 누출 방지).
    """
    observations: list[Observation] = []
    ground_truth: dict[str, str] = {}

    with Path(csv_path).open("r", encoding="utf-8") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row or row[0].strip().startswith("#"):
                continue
            if len(row) < 4:
                continue

            test_name = row[0].strip()
            category = row[1].strip()
            real_vuln_raw = row[2].strip().lower()
            cwe_num = row[3].strip()

            if real_vuln_raw not in ("true", "false"):
                continue

            payload = {
                "benchmark_test_name": test_name,
                "category": category,
                "hint_cwe": f"CWE-{cwe_num}",
                "source_standard": "OWASP_BENCHMARK",
            }
            artifact_hash = hashlib.sha256(
                json.dumps(payload, sort_keys=True).encode("utf-8")
            ).hexdigest()

            obs = Observation(
                id=test_name,
                source_id=f"{dataset_version}:{test_name}",
                artifact_hash=artifact_hash,
                environment=ExecutionMode.OFFLINE_MOCK,
                asset_id=f"owasp-bench-{category}",
                artifact_type="static_code",
                payload=payload,
            )
            observations.append(obs)
            ground_truth[test_name] = "VULNERABLE" if real_vuln_raw == "true" else "SAFE"

            if max_cases is not None and len(observations) >= max_cases:
                break

    return dataset_version, observations, ground_truth


def load_nist_juliet_csv(
    csv_path: str | Path,
    dataset_version: str = "nist-sard-juliet",
    max_cases: int | None = None,
) -> tuple[str, list[Observation], dict[str, str]]:
    """NIST SARD / Juliet 매니페스트 CSV 로더.

    컬럼: case_id, cwe_id, file_path, function_type(bad/good)
    """
    observations: list[Observation] = []
    ground_truth: dict[str, str] = {}

    with Path(csv_path).open("r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            case_id = (row.get("case_id") or "").strip()
            cwe_id = (row.get("cwe_id") or "").strip()
            file_path = (row.get("file_path") or "").strip()
            func_type = (row.get("function_type") or "").strip().lower()
            if not case_id or func_type not in ("bad", "good"):
                continue

            payload = {
                "file_path": file_path,
                "hint_cwe": cwe_id if cwe_id.startswith("CWE-") else f"CWE-{cwe_id}",
                "source_standard": "NIST_SARD_JULIET",
            }
            artifact_hash = hashlib.sha256(
                json.dumps(payload, sort_keys=True).encode("utf-8")
            ).hexdigest()

            obs = Observation(
                id=case_id,
                source_id=file_path or case_id,
                artifact_hash=artifact_hash,
                environment=ExecutionMode.OFFLINE_MOCK,
                asset_id="nist-juliet-suite",
                artifact_type="static_code",
                payload=payload,
            )
            observations.append(obs)
            ground_truth[case_id] = "VULNERABLE" if func_type == "bad" else "SAFE"

            if max_cases is not None and len(observations) >= max_cases:
                break

    return dataset_version, observations, ground_truth


def split_by_group(
    observations: list[Observation],
    ground_truth: dict[str, str],
    test_ratio: float = 0.2,
) -> tuple[list[Observation], list[Observation], dict[str, str], dict[str, str]]:
    """데이터 누출 방지를 위해 asset_id(카테고리/프로젝트 계열) 해시 단위로 train/test 분리."""
    train_obs: list[Observation] = []
    test_obs: list[Observation] = []
    train_gt: dict[str, str] = {}
    test_gt: dict[str, str] = {}

    for obs in observations:
        bucket = int(hashlib.sha256(obs.asset_id.encode("utf-8")).hexdigest()[:8], 16) % 100
        if bucket < int(test_ratio * 100):
            test_obs.append(obs)
            test_gt[obs.id] = ground_truth[obs.id]
        else:
            train_obs.append(obs)
            train_gt[obs.id] = ground_truth[obs.id]

    return train_obs, test_obs, train_gt, test_gt
