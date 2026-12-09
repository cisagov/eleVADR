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


def test_hashed_lock_round_trip_and_hash_check() -> None:
    hashes = {"alpha": ["aa11", "bb22"], "beta": ["cc33"]}
    text = tool.render_lock({"alpha": "1.0", "beta": "2.5"}, hashes)
    assert "alpha==1.0 \\\n    --hash=sha256:aa11 \\\n    --hash=sha256:bb22\n" in text
    assert tool.parse_lock(text) == {"alpha": "1.0", "beta": "2.5"}
    assert tool.parse_lock_hashes(text) == hashes

    def version(name: str) -> str:
        return {"alpha": "1.0", "beta": "2.5"}[name]

    assert tool.check_lock(text, version, require_hashes=True) == []
    unhashed = tool.render_lock({"alpha": "1.0"})
    assert tool.check_lock(unhashed, lambda name: "1.0") == []
    assert tool.check_lock(unhashed, lambda name: "1.0", require_hashes=True) == ["alpha: no --hash entries in the lock"]


def test_fetch_hashes_collects_every_file_digest() -> None:
    import io
    import json

    payload = {"urls": [{"digests": {"sha256": "b2"}}, {"digests": {"sha256": "a1"}}, {"digests": {"sha256": "b2"}}]}

    def opener(url: str, timeout: int):
        assert url == "https://pypi.org/pypi/pkg/1.2.3/json"
        return io.BytesIO(json.dumps(payload).encode())

    assert tool.fetch_hashes("pkg", "1.2.3", opener=opener) == ["a1", "b2"]

    def empty(url: str, timeout: int):
        return io.BytesIO(b'{"urls": []}')

    try:
        tool.fetch_hashes("pkg", "1.2.3", opener=empty)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for a release with no files")


def test_check_ranges_flags_pins_outside_the_requirement_ranges() -> None:
    lock = tool.render_lock({"alpha": "1.5", "beta": "3.0"})
    assert tool.check_ranges("alpha>=1,<2\nbeta>=3  # ok\n", lock) == []
    problems = tool.check_ranges("alpha>=2\ngamma>=1\n", lock)
    assert len(problems) == 2
    assert "alpha: locked 1.5 does not satisfy" in problems[0]
    assert "gamma: required by requirements-platform.txt but missing from the lock" in problems[1]


def test_shipped_lock_is_hashed_and_consistent_with_the_requirement_ranges() -> None:
    lock_text = tool.LOCK.read_text(encoding="utf-8")
    hashes = tool.parse_lock_hashes(lock_text)
    assert hashes and all(hashes.values()), "every pin must carry --hash entries (run freeze_platform_requirements.py)"
    assert tool.check_ranges(tool.REQUIREMENTS.read_text(encoding="utf-8-sig"), lock_text) == []
