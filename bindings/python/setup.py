"""Wheel tagging for the dislmdb package.

The Python code is pure, but a wheel bundles the native libdislmdb (staged into
``dislmdb/_lib`` by ``make stage-bindings``), so it must carry the platform tag
of the machine that built it (``py3-none-<platform>``), never ``any``.
"""

from __future__ import annotations

from pathlib import Path

from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel

_LIB_DIR = Path(__file__).resolve().parent / "dislmdb" / "_lib"
_LIB_NAMES = ("libdislmdb.so", "libdislmdb.dylib")


class PlatformWheel(bdist_wheel):  # type: ignore[misc]
    def finalize_options(self) -> None:
        super().finalize_options()
        self.root_is_pure = False

    def get_tag(self) -> tuple[str, str, str]:
        _, _, plat = super().get_tag()
        return "py3", "none", plat

    def run(self) -> None:
        if not any((_LIB_DIR / name).is_file() for name in _LIB_NAMES):
            raise SystemExit(
                "dislmdb: no native library in dislmdb/_lib; "
                "run `make stage-bindings` from the repository root first"
            )
        super().run()


setup(cmdclass={"bdist_wheel": PlatformWheel})
