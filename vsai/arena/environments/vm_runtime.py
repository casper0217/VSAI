"""Small allowlisted Python runtime shared by opt-in offline VM checks."""
from __future__ import annotations

import importlib.metadata
from pathlib import Path
import shutil
import sys

_PACKAGES = ("pydantic", "pydantic_core", "annotated_types", "typing_inspection", "typing_extensions")
_LIBS = ("libc.so.6", "libm.so.6", "libz.so.1", "libexpat.so.1", "libgcc_s.so.1",
         "libpthread.so.0", "libdl.so.2", "librt.so.1", "libcrypto.so.3", "libuuid.so.1",
         "liblzma.so.5", "libzstd.so.1", "libbz2.so.1.0")
_STDLIB = ("collections", "compression", "email", "encodings", "html", "importlib", "json",
           "pathlib", "re", "string", "sysconfig", "urllib", "zipfile", "zoneinfo")


def stage_python(root: Path, *, libraries=(), packages=(), extensions=(), distributions=()) -> None:
    """Assemble the trusted Ubuntu x86-64 runtime. Never copy a venv or checkout wholesale."""
    python = Path(sys.executable).resolve()
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    if python != Path("/usr/bin") / version:
        raise ValueError("VM application checks require a venv based on Ubuntu /usr/bin/python3")

    def copy(source: Path, name: str) -> None:
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(0o755 if source == python or name.startswith("lib64/") else 0o644)

    copy(python, "usr/bin/python3")
    copy(Path("/lib64/ld-linux-x86-64.so.2"), "lib64/ld-linux-x86-64.so.2")
    for lib in _LIBS + libraries:
        copy(Path("/usr/lib/x86_64-linux-gnu") / lib, "lib/x86_64-linux-gnu/" + lib)
    std = Path("/usr/lib") / version
    for directory in (std, *(std / name for name in _STDLIB + packages)):
        for path in directory.glob("*.py" if directory == std else "**/*.py"):
            if path.stem in sys.stdlib_module_names or directory != std or path.name.startswith("_sysconfigdata_"):
                copy(path, path.relative_to("/").as_posix())
    for name in ("_bz2", "_decimal", "_hashlib", "_hmac", "_lzma", "_uuid", "_zoneinfo", "_zstd") + extensions:
        for path in (std / "lib-dynload").glob(name + ".*.so"):
            copy(path, path.relative_to("/").as_posix())
    for name in _PACKAGES + distributions:
        package = importlib.metadata.distribution(name)
        module = "opentelemetry" if name == "opentelemetry-api" else name
        for path in package.files or ():
            if (path.parts[0] in (module, module + ".py") and ".." not in path.parts
                    and path.suffix in (".py", ".so") and "tests" not in path.parts):
                copy(Path(package.locate_file(path)), "app/" + path.as_posix())
