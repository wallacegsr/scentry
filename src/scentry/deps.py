"""What a vulnerable dependency's finding can say beyond the advisory: the version that
fixes it, and whether the project names the package itself or only gets it through
another package. Both go to the AI's model (ai.py) and the exports, so that "upgrade it"
can become "it's a direct dependency, fixed in 0.7.5". Everything here is read from
osv-scanner's JSON report and the scanned tree, both untrusted: parsed as data, cut to
size, never run.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path, PurePosixPath
from typing import Any

MAX_FIXES = 5  # versions kept per advisory
MAX_MANIFESTS = 200  # files read when looking for direct dependencies
MAX_MANIFEST = 1_000_000  # bytes
SKIP_DIRS = {".git", "node_modules", "target", "vendor", "third_party", "dist", "build",
             ".venv", "venv", "__pycache__"}  # fmt: skip
_VERSION = re.compile(r"^[A-Za-z0-9.+~:_-]{1,64}$")


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def _key(name: str) -> str:
    """A package name as registries compare them: Cargo and PyPI treat - and _ alike."""
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def version_key(version: str) -> tuple:
    """Enough of a version's order to pick the lowest fix above another version."""
    head = re.split(r"[+]", version, maxsplit=1)[0]
    release, _, pre = head.partition("-")
    nums = tuple(int(n) for n in re.findall(r"\d+", release)[:6])
    return nums + (0,) * (6 - len(nums)) + (0 if pre else 1,)


def fixes(doc: Any) -> dict[tuple[str, str], list[str]]:
    """The versions each advisory says fix it, by (package, id) for the id and each of its
    aliases, from osv-scanner's JSON report. An advisory without a fixed version has none."""
    out: dict[tuple[str, str], list[str]] = {}
    for result in _list(doc.get("results") if isinstance(doc, dict) else None):
        for pkg in _list(result.get("packages") if isinstance(result, dict) else None):
            info = pkg.get("package") if isinstance(pkg, dict) else None
            name = info.get("name") if isinstance(info, dict) else None
            if not isinstance(name, str):
                continue
            for v in _list(pkg.get("vulnerabilities")):
                if not isinstance(v, dict) or not isinstance(v.get("id"), str):
                    continue
                fixed: list[str] = []
                for a in _list(v.get("affected")):
                    named = (a.get("package") or {}).get("name") if isinstance(a, dict) else None
                    if not isinstance(named, str) or _key(named) != _key(name):
                        continue
                    for r in _list(a.get("ranges")):
                        for e in _list(r.get("events") if isinstance(r, dict) else None):
                            f = e.get("fixed") if isinstance(e, dict) else None
                            if isinstance(f, str) and _VERSION.match(f) and f not in fixed:
                                fixed.append(f)
                for i in [v["id"], *(a for a in _list(v.get("aliases")) if isinstance(a, str))]:
                    out.setdefault((_key(name), i.upper()), [])
                    for f in fixed:
                        if f not in out[(_key(name), i.upper())]:
                            out[(_key(name), i.upper())].append(f)
    return {k: sorted(v, key=version_key)[:MAX_FIXES] for k, v in out.items()}


def fixed_in(found: dict[tuple[str, str], list[str]], package: str, ids: list[str],
             current: str | None) -> str | None:  # fmt: skip
    """The lowest version that fixes one advisory (any of its ids), above `current`."""
    versions = {v for i in ids for v in found.get((_key(package), i.upper()), [])}
    if current:
        versions = {v for v in versions if version_key(v) > version_key(current)}
    return min(versions, key=version_key) if versions else None


# --- direct dependencies -----------------------------------------------------------------

_LOCK_KINDS = {
    "Cargo.lock": {"Cargo.toml"},
    "package-lock.json": {"package.json"}, "yarn.lock": {"package.json"},
    "pnpm-lock.yaml": {"package.json"}, "npm-shrinkwrap.json": {"package.json"},
    "poetry.lock": {"pyproject.toml"}, "uv.lock": {"pyproject.toml"},
    "Pipfile.lock": {"Pipfile"}, "go.sum": {"go.mod"}, "go.mod": {"go.mod"},
    "Gemfile.lock": {"Gemfile"}, "composer.lock": {"composer.json"},
    "requirements.txt": {"requirements.txt"},
}  # fmt: skip
_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _names_in(path: Path) -> set[str]:
    """The packages a manifest names itself."""
    try:
        if path.stat().st_size > MAX_MANIFEST:
            return set()
        text = path.read_text("utf-8", "replace")
    except OSError:
        return set()
    names: set[str] = set()
    try:
        if path.name == "Cargo.toml":
            doc = tomllib.loads(text)
            tables = [doc]
            tables += [t for t in (doc.get("target") or {}).values() if isinstance(t, dict)]
            ws = doc.get("workspace")
            if isinstance(ws, dict):
                tables.append(ws)
            for t in tables:
                for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                    deps = t.get(key)
                    if isinstance(deps, dict):
                        for alias, spec in deps.items():
                            real = spec.get("package") if isinstance(spec, dict) else None
                            names.add(real if isinstance(real, str) else alias)
        elif path.name in ("package.json", "composer.json"):
            doc = json.loads(text)
            for key in ("dependencies", "devDependencies", "optionalDependencies",
                        "peerDependencies", "require", "require-dev"):  # fmt: skip
                deps = doc.get(key) if isinstance(doc, dict) else None
                if isinstance(deps, dict):
                    names.update(k for k in deps if isinstance(k, str))
        elif path.name == "pyproject.toml":
            doc = tomllib.loads(text)
            project = doc.get("project") or {}
            reqs = list(_list(project.get("dependencies")))
            for group in (project.get("optional-dependencies") or {}).values():
                reqs += _list(group)
            for group in (doc.get("dependency-groups") or {}).values():
                reqs += _list(group)
            poetry = ((doc.get("tool") or {}).get("poetry") or {})
            names.update(k for k in (poetry.get("dependencies") or {}) if isinstance(k, str))
            for r in reqs:
                if isinstance(r, str) and (m := _REQUIREMENT.match(r)):
                    names.add(m[1])
        elif path.name == "go.mod":
            for line in text.splitlines():
                parts = line.split("//")[0].split()
                indirect = "indirect" in line.split("//", 1)[-1] if "//" in line else False
                if parts and not indirect:
                    module = parts[1] if parts[0] == "require" and len(parts) > 2 else parts[0]
                    if "/" in module or "." in module:
                        names.add(module)
        elif is_requirements(path.name):
            for line in text.splitlines():
                if not line.lstrip().startswith(("#", "-")) and (m := _REQUIREMENT.match(line)):
                    names.add(m[1])
        elif path.name in ("Gemfile", "Pipfile"):
            for m in re.finditer(r"^\s*gem\s+['\"]([^'\"]+)['\"]", text, re.MULTILINE):
                names.add(m[1])
            if path.name == "Pipfile":
                doc = tomllib.loads(text)
                for key in ("packages", "dev-packages"):
                    names.update(k for k in (doc.get(key) or {}) if isinstance(k, str))
    except (ValueError, AttributeError, TypeError):
        return set()
    return names


_REQUIREMENTS_FILE = re.compile(r"(?:^|[._-])requirements?(?:[._-][\w.-]*)?\.txt$", re.IGNORECASE)


def is_requirements(path: str) -> bool:
    """A pip requirements file (requirements.txt, requirements-dev.txt,
    requirements_runtime_manifest.txt, dev-requirements.txt): a list of what to install,
    often with ranges, not the versions installed. Given no lockfile, osv-scanner works
    out the rest of the dependencies and their versions itself (resolved())."""
    return bool(_REQUIREMENTS_FILE.search(PurePosixPath(path).name))


def direct_names(tree: Path, lockfile: str) -> set[str] | None:
    """The packages the project names itself in the manifests a lockfile belongs to (its
    folder's and those below it: a workspace's members), as _key()s; None when none can
    be read. A requirements file is its own manifest, read alone."""
    if is_requirements(lockfile):
        path = tree / lockfile
        try:
            if path.is_symlink() or not path.resolve().is_relative_to(tree.resolve()):
                return None
        except OSError:
            return None
        return {_key(n) for n in _names_in(path)} if path.is_file() else None
    kinds = _LOCK_KINDS.get(PurePosixPath(lockfile).name)
    if not kinds:
        return None
    try:
        root = (tree / lockfile).parent.resolve()
        if not root.is_relative_to(tree.resolve()):
            return None
    except OSError:
        return None
    found: set[str] = set()
    read = 0
    stack = [root]
    while stack and read < MAX_MANIFESTS:
        folder = stack.pop()
        try:
            entries = sorted(folder.iterdir())
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir() and entry.name not in SKIP_DIRS and len(entry.parts) < 40:
                stack.append(entry)
            elif entry.name in kinds and entry.is_file():
                read += 1
                found |= {_key(n) for n in _names_in(entry)}
    return found if read else None


def is_direct(names: set[str] | None, package: str) -> bool | None:
    """Whether the project names the package itself; None when that can't be told."""
    if names is None:
        return None
    return _key(package) in names

