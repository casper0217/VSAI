"""Host-side synthetic input, runtime allowlist and independent VM acceptance checks."""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
from pathlib import Path
import shutil
import sys

from vsai.core.finding_groups import finding_section
from vsai.core.report_references import ReferenceReport
from vsai.core.report_summary import describe_result

# Only these product files enter the guest. In particular, no test, scorer, prior run or model.
_PRODUCT = (
    "__init__.py", "acip/__init__.py", "acip/schemas.py", "core/__init__.py",
    "core/finding_groups.py", "core/report_summary.py", "core/report_references.py",
    "core/skill_loader.py", "dashboard/__init__.py", "dashboard/results.py",
)
_PACKAGES = ("pydantic", "pydantic_core", "annotated_types", "typing_inspection", "typing_extensions")
_LIBS = ("libc.so.6", "libm.so.6", "libz.so.1", "libexpat.so.1", "libgcc_s.so.1",
         "libpthread.so.0", "libdl.so.2", "librt.so.1", "libcrypto.so.3", "libuuid.so.1",
         "liblzma.so.5", "libzstd.so.1", "libbz2.so.1.0")
_STDLIB = ("collections", "compression", "email", "encodings", "html", "importlib", "json",
           "pathlib", "re", "string", "sysconfig", "urllib", "zipfile", "zoneinfo")


def fixture() -> tuple[bytes, bytes]:
    """Fixed data, with no clock, run directory, environment or account input."""
    row = dict(id="F1", cwe_id="unclassified", asset_id="sample", severity="INFO",
               status="INCONCLUSIVE", evidence_ids=["E1", "E2"],
               claim="요청 접수 기록이 있습니다.", additional_claims=["저장 완료 기록이 없습니다."],
               remediation="담당자에게 저장 기록을 요청하세요.")
    data = dict(report_name="report.md", run_id="offline", finding_format=1,
                snapshots=[dict(url="https://example.invalid/", status_code=200)],
                findings=[row], role_comparisons=[], ai_requested=False, analysis_count=0,
                report_counts=dict(page_attempts=1, page_failures=0, duplicates=0, limit_reached=False,
                                   comparison_failures=0, ai_selected=0, ai_failures=0, ai_refusals=0))
    refs = ReferenceReport.build([], [])
    data["references"] = refs.model_dump()
    markdown = "\n\n".join(("# 합성 방어 보고서", describe_result(data).markdown(), refs.markdown(),
                            finding_section([row]), "")).encode()
    data["report_sha256"] = hashlib.sha256(markdown).hexdigest()
    raw = json.dumps(data, sort_keys=True, ensure_ascii=False).encode()
    if len(raw) > 4096 or raw.count(b'"E2"') != 1:
        raise ValueError("Unexpected synthetic record layout")
    return raw.ljust(4096), markdown


def expected(phase: str, inputs: tuple[bytes, bytes]) -> dict:
    """Only the host knows which outcomes and evidence are acceptable."""
    raw, md = inputs
    if phase == "change":
        raw = raw.replace(b'"E2"', b'"E9"')
    elif phase == "document":
        md += b"changed\n"
    elif phase not in ("ready", "verify"):
        raise ValueError("Unexpected review phase")
    valid = phase in ("ready", "verify")
    return dict(json_sha256=hashlib.sha256(raw).hexdigest(), markdown_sha256=hashlib.sha256(md).hexdigest(),
                state="saved" if valid else "unverified",
                findings=[["INCONCLUSIVE", ["E1", "E2"], "요청 접수 기록이 있습니다.",
                           ["저장 완료 기록이 없습니다."]]] if valid else [],
                limits="추가 근거가 필요한 항목 1건" if valid else None,
                action="‘판정과 근거’에서 부족한 기록을 확인해 담당자에게 요청하세요." if valid else None)


def check_response(line: bytes, phase: str, inputs: tuple[bytes, bytes]) -> dict:
    # Compare canonical bytes so extra fields, duplicate keys and type changes cannot pass.
    if not line.startswith(b"REVIEW "):
        raise RuntimeError(f"Guest reader did not return a report at {phase}")
    result = expected(phase, inputs)
    if line != b"REVIEW " + json.dumps(result, sort_keys=True, separators=(",", ":")).encode():
        raise RuntimeError(f"VM review mismatch at {phase}")
    return json.loads(line[7:])


def stage(root: Path, inputs: tuple[bytes, bytes]) -> None:
    """Assemble the trusted Ubuntu x86-64 runtime. Never copy a venv or checkout wholesale."""
    python = Path(sys.executable).resolve()
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    if python != Path("/usr/bin") / version:
        raise ValueError("VM review requires a venv based on Ubuntu /usr/bin/python3")

    def copy(source: Path, name: str) -> None:
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(0o755 if source == python or name.startswith("lib64/") else 0o644)

    copy(python, "usr/bin/python3")
    copy(Path("/lib64/ld-linux-x86-64.so.2"), "lib64/ld-linux-x86-64.so.2")
    for lib in _LIBS:
        copy(Path("/usr/lib/x86_64-linux-gnu") / lib, "lib/x86_64-linux-gnu/" + lib)
    std = Path("/usr/lib") / version
    for directory in (std, *(std / name for name in _STDLIB)):
        for path in directory.glob("*.py" if directory == std else "**/*.py"):
            if path.stem in sys.stdlib_module_names or directory != std or path.name.startswith("_sysconfigdata_"):
                copy(path, path.relative_to("/").as_posix())
    for name in ("_bz2", "_decimal", "_hashlib", "_hmac", "_lzma", "_uuid", "_zoneinfo", "_zstd"):
        for path in (std / "lib-dynload").glob(name + ".*.so"):
            copy(path, path.relative_to("/").as_posix())
    for name in _PACKAGES:
        package = importlib.metadata.distribution(name)
        for path in package.files or ():
            if (path.parts[0] in (name, name + ".py") and ".." not in path.parts
                    and path.suffix in (".py", ".so") and "tests" not in path.parts):
                copy(Path(package.locate_file(path)), "app/" + path.as_posix())
    _stage_product(root, inputs)


def _stage_product(root: Path, inputs: tuple[bytes, bytes]) -> None:
    for file in _PRODUCT:
        dest = root / "app/vsai" / file
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path(__file__).resolve().parents[2] / file, dest)
    shutil.copyfile(Path(__file__).with_name("vm_review_guest.py"), root / "probe.py")
    (root / "case").mkdir()
    (root / "case/latest_scan.json").write_bytes(inputs[0])
    (root / "case/report.md").write_bytes(inputs[1])
