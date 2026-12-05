from __future__ import annotations

from importlib import metadata

import freeze_platform_requirements as tool


def test_requirement_name_handles_ranges_extras_and_comments() -> None:
    assert tool.requirement_name("PyJWT>=2.9,<3") == "pyjwt"
    assert tool.requirement_name("argon2_cffi >= 23.1  # hash") == "argon2-cffi"
    assert tool.requirement_name("pymongo[srv]>=4.10") == "pymongo"
    assert tool.requirement_name("# comment only") is None
    assert tool.requirement_name("-r other.txt") is None
    assert tool.requirement_name("") is None


def test_shipped_requirements_file_is_parseable() -> None:
    names = tool.read_requirement_names(tool.REQUIREMENTS)
    assert {"pymongo", "argon2-cffi", "pyjwt", "cryptography"} <= set(names)


def test_closure_follows_transitive_dependencies_and_skips_extras() -> None:
    graph = {
        "app": ["libA>=1", "libB; python_version < '2'", "libC; extra == 'dev'"],
        "liba": ["libD"],
        "libb": [],
        "libc": [],
        "libd": None,
    }
    versions = {"app": "1.0", "liba": "2.0", "libd": "3.0", "libb": "9.9", "libc": "9.9"}

    def requires(name: str):
        return graph[name]

    def version(name: str) -> str:
        if name not in versions:
            raise metadata.PackageNotFoundError(name)
        return versions[name]

    pins = tool.dependency_closure(["App"], requires=requires, version=version)
    assert pins == {"app": "1.0", "liba": "2.0", "libd": "3.0"}


def test_missing_optional_dependency_is_ignored_not_fatal() -> None:
    def requires(name: str):
        return ["ghost>=1"] if name == "app" else []

    def version(name: str) -> str:
        if name != "app":
            raise metadata.PackageNotFoundError(name)
        return "1.0"

    assert tool.dependency_closure(["app"], requires=requires, version=version) == {"app": "1.0"}


def test_lock_round_trip_and_check() -> None:
    text = tool.render_lock({"alpha": "1.0", "beta": "2.5"})
    assert tool.parse_lock(text) == {"alpha": "1.0", "beta": "2.5"}
    assert text.splitlines()[-2:] == ["alpha==1.0", "beta==2.5"]

    installed = {"alpha": "1.0", "beta": "2.6"}

    def version(name: str) -> str:
        if name not in installed:
            raise metadata.PackageNotFoundError(name)
        return installed[name]

    assert tool.check_lock(text, version) == ["beta: locked 2.5, installed 2.6"]
    assert tool.check_lock(text + "gamma==1\n", version)[-1] == "gamma: locked 1, not installed"
