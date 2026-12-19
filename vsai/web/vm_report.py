"""Recheck a saved Stack A VM record locally, without starting QEMU or a model."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re

from vsai.arena.environments.vm_browser import DisplayMismatch
from vsai.arena.environments.vm_stack import AUDIT_SCHEMA, WorkflowMismatch, check_response, check_saved_audit
from vsai.web.browser_coverage import describe_pages, page_summary
from vsai.web.observation_model import BrowserPageCounts
from vsai.web.page_counts import SCHEMA as PAGE_SCHEMA
from vsai.web.report_run import (
    DEFAULT_RUNS_ROOT, VM_REPORT, _parse, publish_artifacts, record_run, utc_now,
)

_MAX_BYTES = 64 * 1024
SCOPE_LIMIT = ("SQLite 원본과 개별 감사 행은 저장본에 없어 다시 확인할 수 없습니다. "
               "이 검사는 앱의 보안 수준을 판정하지 않습니다.")
_REASONS = {
    "audit_unavailable": ("missing", "저장된 감사 건수는 응답 수와 같지만 개별 감사 기록이 없어 요청별 일치는 미확인입니다."),
    "audit_missing": ("missing", "요청별 감사 기록이 빠져 있어 응답과 전부 대조할 수 없습니다."),
    "audit_mismatch": ("mismatch", "감사 기록의 요청 번호, 사용자 구분, 메서드, 경로, 응답 코드 또는 순서가 예상과 다릅니다."),
    "empty": ("missing", "완료 기록이 비어 있습니다."),
    "fields": ("missing", "실행 환경이나 완료 여부를 확인할 필드가 빠졌습니다."),
    "steps": ("missing", "초기 상태, 두 차례 변경과 복원에 필요한 다섯 시점이 모두 남아 있지 않습니다."),
    "screen": ("missing", "브라우저 버전, 화면 파일 해시 또는 화면 상태가 빠졌습니다."),
    "responses": ("missing", "예상한 API 응답이 일부 빠졌습니다."),
    "storage": ("missing", "업무 상태, DB 해시, 감사 건수 또는 세션 수가 빠졌습니다."),
    "digest": ("mismatch", "입력 파일의 해시가 지정한 기준과 다릅니다."),
    "environment": ("mismatch", "같은 부팅에서의 복원, 네트워크 격리 또는 종료 후 디스크 확인 조건과 다릅니다."),
    "sequence": ("mismatch", "업무 번호, 단계 순서 또는 DB 복원 해시가 예상과 다릅니다."),
    "display": ("mismatch", "화면 표시와 상태 속성이 변경 전후의 예상값과 다르거나 브라우저 버전이 다릅니다."),
    "http": ("mismatch", "요청 번호, 응답 순서, 처리 결과 또는 대상 업무가 예상과 다릅니다."),
    "counts": ("mismatch", "저장 상태, 감사 건수 또는 세션 수가 해당 단계의 예상값과 다릅니다."),
    "interrupted": ("interrupted", "VM 검사가 완료되기 전에 중단됐습니다."),
    "before-edit": ("interrupted", "업무 변경 전 화면의 응답을 모두 확인하지 못했습니다."),
    "edit": ("interrupted", "업무 변경 단계에서 중단됐습니다. 저장 여부는 미확인입니다."),
    "edit-response": ("interrupted", "업무 변경 요청의 응답 완료를 확인하지 못했습니다."),
    "edit-lists": ("interrupted", "업무 변경 응답 후 업무와 공지 목록의 응답을 모두 확인하지 못했습니다."),
    "edit-ui": ("interrupted", "업무 변경 후 목록 응답을 받았지만 화면 상태 확인을 마치지 못했습니다."),
    "reload": ("interrupted", "새로고침 단계에서 검사가 중단됐습니다. 화면과 응답의 일치는 미확인입니다."),
    "before-reload": ("interrupted", "새로고침 전 화면의 응답을 모두 확인하지 못했습니다."),
    "reload-session": ("interrupted", "새로고침 후 세션 응답을 확인하지 못했습니다."),
    "reload-lists": ("interrupted", "새로고침 후 업무와 공지 목록의 응답을 모두 확인하지 못했습니다."),
    "reload-ui": ("interrupted", "새로고침 후 목록 응답을 받았지만 화면 상태 확인을 마치지 못했습니다."),
    "login": ("interrupted", "복원 후 두 번째 로그인에서 검사가 중단됐습니다. 원인은 확인되지 않았습니다."),
    "invalid": ("invalid", "기록 형식이 잘못됐거나 선택한 검사 범위와 다른 필드가 있습니다."),
}
_LABELS = ("처음", "첫 변경", "첫 복원", "두 번째 변경", "두 번째 복원")
_ACTIONS = {
    "missing": "해당 실행의 전체 기록이 있는지 확인하세요. 빠진 값은 0으로 계산하지 않았습니다.",
    "mismatch": "같은 실행의 원래 기록과 대조하고 차이가 생긴 지점을 확인하세요.",
    "interrupted": "중단된 단계의 실행 로그를 확인하세요. 이후 단계는 성공으로 세지 않았습니다.",
    "invalid": "VM 검사에서 내보낸 원본 파일인지, 브라우저와 서버 중 올바른 범위를 선택했는지 확인하세요.",
}
_BASE = {"qemu", "acceleration", "guest_interfaces", "same_boot", "memory_and_disk", "workflow",
         "disk_checked_after_shutdown", "kernel_sha256", "initrd_sha256", "elapsed_seconds"}
_STEP = {"phase", "item", "sha256", "responses", "status", "audit_count", "session_count"}


def _digest(value) -> bool:
    return isinstance(value, str) and bool(re.fullmatch("[a-f0-9]{64}", value))


def _problem(data: dict, browser: bool) -> dict | None:
    """Admit only the known VM fields and reapply the live HTTP/DOM acceptance rules."""
    if _BASE - data.keys():
        return {"held": "fields"}
    if browser and "frontend_sha256" not in data:
        return {"held": "screen"}
    required = _BASE | ({"frontend_sha256"} if browser else set())
    detailed = "audit_schema" in data
    if detailed:
        if data["audit_schema"] != AUDIT_SCHEMA:
            return {"held": "invalid"}
        required.add("audit_schema")
    pages = "page_schema" in data
    if pages:
        if not browser or not detailed or data["page_schema"] != PAGE_SCHEMA:
            return {"held": "invalid"}
        required.add("page_schema")
    elapsed = data["elapsed_seconds"]
    if (data.keys() != required or type(elapsed) not in (float, int) or not 0 < elapsed < math.inf
            or not isinstance(data["qemu"], str) or not re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,4}){2}", data["qemu"])
            or not all(_digest(data[key]) for key in required if key.endswith("_sha256"))):
        return {"held": "invalid"}
    if (data["same_boot"] is not True or data["disk_checked_after_shutdown"] is not True
            or data["guest_interfaces"] != ["lo"] or data["acceleration"] != "tcg"
            or data["memory_and_disk"] != ["BASELINE", "MODIFIED", "BASELINE", "MODIFIED", "BASELINE"]):
        return {"held": "environment"}
    steps = data["workflow"]
    if not isinstance(steps, list) or len(steps) < 5:
        return {"held": "steps"}
    if len(steps) != 5:
        return {"held": "sequence"}
    previous = []
    for index, row in enumerate(steps):
        changed = index in (1, 3)
        ui = browser and changed
        if not isinstance(row, dict) or "phase" not in row:
            return {"held": "steps", "step": index}
        if "responses" not in row:
            return {"held": "responses", "step": index}
        if _STEP - row.keys():
            return {"held": "storage", "step": index}
        if ui and not {"ui", "version"} <= row.keys():
            return {"held": "screen", "step": index}
        if detailed and "audit_events" not in row:
            return {"held": "audit_missing", "step": index}
        fields = _STEP | ({"ui", "version"} if ui else set()) | ({"audit_events"} if detailed else set())
        if pages and ui:
            if "pages" not in row:
                return {"held": "screen", "step": index}
            fields.add("pages")
        if row.keys() != fields:
            return {"held": "invalid", "step": index}
        count = (13 if browser else 4) if changed else 0
        if not isinstance(row["responses"], list) or len(row["responses"]) < count:
            return {"held": "responses", "step": index}
        if (type(row["audit_count"]) is not int or row["audit_count"] != count
                or type(row["session_count"]) is not int or row["session_count"] != int(changed)
                or row["status"] != ("in_progress" if changed else "open")):
            return {"held": "counts", "step": index}
        if ui:
            if not isinstance(row["ui"], list) or len(row["ui"]) < 4:
                return {"held": "screen", "step": index}
            if index == 3 and row["version"] != steps[1]["version"]:
                return {"held": "display", "step": index}
        # The guest wire format has fixed key order. Saved JSON object order is immaterial.
        keys = ("item", "responses", "sha256") + (("ui", "version") if ui else ())
        if pages and ui:
            keys += ("pages",)
        packet = json.dumps({k: row[k] for k in keys}, separators=(",", ":"), allow_nan=False)
        try:
            previous.append(check_response(b"STACK " + packet.encode(), row["phase"], previous, browser=browser))
        except (RuntimeError, WorkflowMismatch):
            return {"held": "sequence", "step": index}
        except DisplayMismatch:
            return {"held": "display", "step": index}
        except ValueError:
            return {"held": "http", "step": index}
        if detailed:
            events = row["audit_events"]
            if not isinstance(events, list) or len(events) < count:
                return {"held": "audit_missing", "step": index}
            try:
                check_saved_audit(previous[-1], events)
            except ValueError:
                return {"held": "audit_mismatch", "step": index}
    return None


def _review(raw: bytes, browser: bool, expected: str | None) -> dict:
    if expected is not None and hashlib.sha256(raw).hexdigest() != expected:
        return {"held": "digest"}
    if not raw.strip():
        return {"held": "empty"}
    if re.search(rb"(?m)^VM check incomplete after [0-9]+\.[0-9]+s: [^\r\n]+", raw):
        if re.search(rb"(?m)^VM check incomplete after [0-9]+\.[0-9]+s: Browser unverified at repeat/sign-in(?:, HTTP |\r?$)", raw):
            return {"held": "login"}
        stage = re.search(rb"(?m)^VM check incomplete after [0-9]+\.[0-9]+s: Browser unverified at "
                          rb"(?:change|repeat)/(control-reload|reload|before-reload|reload-session|"
                          rb"reload-lists|reload-ui|before-edit|edit|edit-response|edit-lists|edit-ui)(?:, HTTP |\r?$)", raw)
        if browser and stage:
            name = stage[1].decode("ascii")
            return {"held": "reload" if name == "control-reload" else name}
        return {"held": "interrupted"}
    try:
        data = _parse(raw)
        problem = _problem(data, browser)
        if problem:
            return problem
        # New reviews require independent rows, even if every schema marker was removed.
        return data if "audit_schema" in data else {"held": "audit_unavailable"}
    except (ValueError, TypeError, OverflowError, RecursionError):
        return {"held": "invalid"}


def _result(manifest: dict, evidence: dict) -> dict:
    browser = manifest["mode"] == "browser"
    result = {key: manifest[key] for key in ("run_id", "mode", "source_sha256", "expected_sha256")}
    if "audit_schema" in manifest:
        result["audit_schema"] = manifest["audit_schema"]
    if "held" in evidence:
        problem = evidence["held"]
        state, reason = _REASONS[problem]
        if "step" in evidence:
            reason = f"{_LABELS[evidence['step']]} 단계에서 확인을 멈췄습니다. " + reason
        action = _ACTIONS[state]
        if problem in ("audit_missing", "audit_unavailable"):
            action = "해당 실행에서 요청별 감사 기록을 저장했는지 확인하세요. 건수만으로는 대조할 수 없습니다."
        elif problem == "audit_mismatch":
            action = "해당 단계의 요청 번호별로 응답과 감사 기록을 대조하세요. 총건수가 같아도 일치를 보장하지 않습니다."
        return dict(result, state=state, reason=problem, facts=reason, action=action)
    steps = evidence["workflow"]
    count = sum(len(row["responses"]) for row in steps)
    screens = sum(len(row.get("ui", [])) for row in steps) if browser else None
    restores = sum(row["phase"] == "verify" for row in steps)
    timeline = [{k: row[k] for k in ("status", "audit_count", "session_count")} for row in steps]
    facts = (f"두 차례에 걸쳐 화면을 {screens}번 확인했습니다. 변경 전후에 새로고침해도 화면과 응답의 업무 상태가 일치했습니다."
             if browser else "서버 전용 기록으로 화면 상태는 확인하지 않았습니다.")
    if "audit_schema" in evidence:
        matched = sum(len(row["audit_events"]) for row in steps)
        result["audit_matched"] = matched
        facts += f" API 응답 {count}건을 요청 번호별로 대조해 감사 기록 {matched}건과 일치함을 확인했습니다. "
    else:
        # Preserve the exact rendered bytes of reports created before request-level evidence.
        facts += f" 같은 업무의 API 응답 {count}건과 기록된 감사 건수 합계가 같습니다. "
    facts += "두 번 복원한 뒤 모두 DB 해시가 초기값과 같고 세션과 감사 기록은 0건입니다."
    if "page_schema" in evidence:
        pages = [BrowserPageCounts.model_validate(page) for row in steps for page in row.get("pages", [])]
        result["page_coverage"] = page_summary(pages)
        facts += " " + " ".join(describe_pages(result["page_coverage"]))
    return dict(result, state="consistent", reason=None, facts=facts,
                timeline=timeline, counts=dict(responses=count, screen_checks=screens, restores=restores))


def scope_limit(result: dict) -> str:
    if "audit_schema" not in result:
        return SCOPE_LIMIT
    if result["state"] != "consistent":
        return "요청별 대조를 완료하지 못했습니다. 앱의 보안 수준은 판정하지 않습니다."
    return ("저장한 감사 항목만 대조했습니다. 폐기된 SQLite 원본은 다시 확인할 수 없습니다. "
            "이 검사는 앱의 보안 수준을 판정하지 않습니다.")


def markdown(result: dict) -> str:
    mode = "브라우저와 서버" if result["mode"] == "browser" else "서버 전용"
    ok = result["state"] == "consistent"
    title = "저장 기록 일치" if ok else "판단 보류"
    lines = [f"# VM 실행 검토 · {title}", "", f"검사 범위는 {mode}입니다.", "", result["facts"], ""]
    if ok:
        lines += ["## 확인한 근거", "", "| 확인 시점 | 업무 상태 | 감사 건수 | 세션 수 |",
                  "| --- | --- | ---: | ---: |"]
        for label, step in zip(_LABELS, result["timeline"], strict=True):
            state = "진행 중" if step["status"] == "in_progress" else "열림"
            lines.append(f"| {label} | {state} | {step['audit_count']} | {step['session_count']} |")
        if "audit_matched" in result:
            lines += ["", "## 요청별 대조", "",
                      "서버가 남긴 감사 기록에서 요청 번호, 로그인 전 또는 업무 소유자 구분, HTTP 메서드, 경로, 응답 코드를 확인했습니다."]
            if result["mode"] == "browser":
                lines.append("동시에 읽는 업무와 공지 목록은 두 요청의 완료 순서가 바뀌어도 각각의 요청 번호와 내용이 맞아야 합니다.")
            else:
                lines.append("서버 전용 응답에는 요청 번호와 응답 코드가 있습니다. 메서드와 경로는 정해진 업무 절차를 기준으로 대조했습니다.")
        lines += ["", "실행 당시 호스트가 종료 후 디스크를 대조했다고 기록돼 있습니다.", ""]
    else:
        lines += ["## 사람이 확인할 사항", "", result["action"], "",
                  "보류된 입력은 복사하지 않고 사유와 파일 해시만 남겼습니다.", ""]
    lines += ["## 확인 범위의 한계", "", scope_limit(result), ""]
    if result["expected_sha256"] is None:
        lines.append("별도 기준 해시가 없어 입력 파일의 변경 여부는 확인하지 않았습니다.")
    elif result["reason"] != "digest":
        lines.append("입력 파일의 SHA-256이 지정한 기준과 일치합니다.")
    lines += ["", f"입력 SHA-256 `{result['source_sha256']}`", ""]
    return "\n".join(lines)


def verify_saved(manifest: dict, result: dict, evidence: dict, digest: str, document: bytes) -> None:
    expected = manifest["expected_sha256"]
    source = manifest["source_sha256"]
    if (manifest["mode"] not in ("browser", "server") or not _digest(source)
            or expected is not None and not _digest(expected)):
        raise ValueError("Invalid VM metadata")
    if "audit_schema" in manifest and manifest["audit_schema"] != AUDIT_SCHEMA:
        raise ValueError("Unknown audit schema")
    if ("page_schema" in manifest or "page_schema" in evidence) and (
            manifest.get("page_schema") != PAGE_SCHEMA or evidence.get("page_schema") != PAGE_SCHEMA):
        raise ValueError("Invalid page schema")
    if "held" in evidence:
        if evidence.keys() - {"held", "step"} or ("step" in evidence and (
                type(evidence["step"]) is not int or not 0 <= evidence["step"] < len(_LABELS))):
            raise ValueError("Invalid hold details")
        problem = evidence["held"]
        if problem not in _REASONS or (problem == "digest") != (expected is not None and source != expected):
            raise ValueError("Invalid hold")
    else:
        if (manifest.get("audit_schema") != evidence.get("audit_schema")
                or source != digest or expected is not None and source != expected
                or _problem(evidence, manifest["mode"] == "browser") is not None):
            raise ValueError("VM record mismatch")
    checked = _result(manifest, evidence)
    if (json.dumps(result, sort_keys=True, allow_nan=False) != json.dumps(checked, sort_keys=True)
            or document != markdown(checked).encode()):
        raise ValueError("VM report mismatch")


def write_report(path: Path, *, browser: bool = True, expected: str | None = None,
                 runs_root: Path = DEFAULT_RUNS_ROOT) -> tuple[Path, dict]:
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular file and an optional SHA-256")
    with path.open("rb") as stream:
        raw = stream.read(_MAX_BYTES + 1)
    return publish_review(raw, browser=browser, expected=expected, runs_root=runs_root)


def publish_review(raw: bytes, *, browser: bool, runs_root: Path, expected: str | None = None) -> tuple[Path, dict]:
    """Validate the same bytes for a live VM run and a later offline import."""
    if expected is not None and not _digest(expected):
        raise ValueError("Invalid reference digest")
    if len(raw) > _MAX_BYTES:
        raise ValueError("VM record exceeds size limit")
    evidence = _review(raw, browser, expected)
    with record_run(VM_REPORT, runs_root=runs_root) as run:
        manifest = dict(run.manifest(utc_now()), audit_schema=AUDIT_SCHEMA, mode="browser" if browser else "server",
                        source_sha256=hashlib.sha256(raw).hexdigest(), expected_sha256=expected)
        if "page_schema" in evidence:
            manifest["page_schema"] = PAGE_SCHEMA
        result = _result(manifest, evidence)
        publish_artifacts(run.directory, {
            "manifest.json": json.dumps(manifest, indent=2),
            VM_REPORT.result: json.dumps(result, indent=2, ensure_ascii=False),
            VM_REPORT.markdown: markdown(result),
            "vm_evidence.json": json.dumps(evidence) if "held" in evidence else raw.decode(),
        })
    return run.directory, result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="VM 실행 JSON 또는 중단 기록")
    parser.add_argument("--server", action="store_true", help="서버 전용 기록 검사")
    parser.add_argument("--sha256", help="별도로 보관한 입력 파일의 SHA-256")
    parser.add_argument("--runs-root", type=Path, default=DEFAULT_RUNS_ROOT)
    args = parser.parse_args()
    try:
        directory, result = write_report(args.source, browser=not args.server,
                                         expected=args.sha256, runs_root=args.runs_root)
    except (ValueError, RuntimeError, OSError):
        parser.error("입력 파일과 해시, 보고서 저장 위치를 확인하세요.")
    print("저장 기록 일치" if result["state"] == "consistent" else "판단 보류")
    print(result["facts"])
    print(directory / VM_REPORT.markdown)
    return 0 if result["state"] == "consistent" else 1


if __name__ == "__main__":
    raise SystemExit(main())
