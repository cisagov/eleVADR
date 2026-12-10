import json
from backend.integration.http_reference_server import _json_fallback


def test_unusual_values_become_writable_json():
    payload = {"a": {3, 1, 2}, "b": b"x"}
    text = json.dumps(payload, default=_json_fallback)
    assert json.loads(text)["a"] == [1, 2, 3]
