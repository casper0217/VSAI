from __future__ import annotations

import argparse
import sys
from pathlib import Path

from vsai.acip.evidence import EvidenceEngine
from vsai.acip.sast_analyzer import analyze_python_source
from vsai.acip.schemas import FindingStatus


def scan_directory(target_dir: str | Path) -> list[dict[str, str]]:
    """지정된 디렉터리의 .py 파일들을 Python AST + EvidenceEngine으로 정적 분석."""
    root = Path(target_dir)
    engine = EvidenceEngine()
    confirmed_issues: list[dict[str, str]] = []

    py_files = [root] if root.is_file() else sorted(root.rglob("*.py"))
    for py_file in py_files:
        try:
            code = py_file.read_text(encoding="utf-8")
            obs_list = analyze_python_source(code, source_id=str(py_file), asset_id=str(py_file))
        except SyntaxError:
            continue

        for obs in obs_list:
            _, finding = engine.analyze_observation(obs)
            if finding.status in (FindingStatus.OBSERVED, FindingStatus.CONFIRMED):
                confirmed_issues.append(
                    {
                        "file": str(py_file),
                        "line": str(obs.payload.get("line", 1)),
                        "cwe_id": finding.cwe_id,
                        "severity": finding.severity,
                        "remediation": finding.remediation,
                    }
                )
    return confirmed_issues


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI / ACIP CI/CD SAST Security Gate")
    parser.add_argument("--target", default="vsai", help="스캔할 파일 또는 디렉터리 (기본값: vsai)")
    parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="HIGH/CRITICAL CONFIRMED 이슈 발견 시 exit code 1 반환 (CI/CD 배포 차단용)",
    )
    args = parser.parse_args()

    issues = scan_directory(args.target)
    print(f"[VSAI SAST Gate] 대상='{args.target}' | CONFIRMED 이슈={len(issues)}건")
    for item in issues:
        print(
            f"  - [{item['severity']}] {item['cwe_id']} @ {item['file']}:{item['line']} "
            f"→ {item['remediation']}"
        )

    high_or_crit = [i for i in issues if i["severity"] in ("HIGH", "CRITICAL")]
    if args.fail_on_high and high_or_crit:
        print(f"[VSAI SAST Gate] HIGH/CRITICAL 이슈 {len(high_or_crit)}건으로 빌드를 차단합니다.")
        sys.exit(1)


if __name__ == "__main__":
    main()
