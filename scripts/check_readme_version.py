#!/usr/bin/env python3
"""Verify that README installation snippets match the @version declared in each package mix.exs."""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

PACKAGES = [
    ("refract", ROOT / "refract" / "mix.exs", ROOT / "refract" / "README.md"),
    ("refract_c", ROOT / "refract_c" / "mix.exs", ROOT / "refract_c" / "README.md"),
]


def project_version(mix_exs: pathlib.Path) -> str:
    match = re.search(r'@version\s+"([^"]+)"', mix_exs.read_text())
    if not match:
        sys.exit(f"no @version in {mix_exs}")
    return match.group(1)


def major_minor(version: str) -> str:
    parts = version.split("-")[0].split(".")
    return ".".join(parts[:2])


def check_package(app: str, mix_exs: pathlib.Path, readme: pathlib.Path) -> bool:
    version = project_version(mix_exs)
    prerelease = "-" in version
    pattern = re.compile(rf"\{{:{re.escape(app)},\s*\"([^\"]+)\"\}}")
    found = []
    for lineno, line in enumerate(readme.read_text().splitlines(), 1):
        match = pattern.search(line)
        if match:
            found.append((lineno, match.group(1)))

    if not found:
        print(f"error: no {{:{app}, \"...\"}} requirement found in {readme.relative_to(ROOT)}")
        return False

    ok = True
    print(f"{mix_exs.relative_to(ROOT)}: {version}")
    for lineno, req in found:
        stripped = req.strip()
        if stripped.startswith("~>"):
            req_ver = stripped[2:].strip()
            stale = major_minor(req_ver) != major_minor(version)
        elif stripped.startswith((">=", "<=", ">", "<", "==")):
            stale = False
        else:
            stale = req != version and ("-" in req or prerelease)

        mark = "stale" if stale else "ok"
        print(f'  {readme.relative_to(ROOT)}:{lineno}: {{:{app}, "{req}"}}  [{mark}]')
        if stale:
            ok = False
    return ok


def main() -> int:
    all_ok = True
    for app, mix_exs, readme in PACKAGES:
        if not check_package(app, mix_exs, readme):
            all_ok = False
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
