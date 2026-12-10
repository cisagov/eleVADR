from __future__ import annotations

"""Regression guard for the single authoritative Detection Context compiler.

Older prototypes duplicated detector-metadata compilation in TypeScript and then
compared that output byte-for-byte with the Python adapter.  That architecture
was intentionally removed: the frontend now sends one normalized raw v3 profile
and ``backend.adapters.detection_context_adapter`` is the sole owner of
profile -> AnalysisContext.metadata compilation.

These tests keep the useful parity guarantee without reintroducing a second
policy compiler into the frontend.
"""

import json
from pathlib import Path
import unittest

from backend.adapters.detection_context_adapter import compile_detection_context_metadata
from backend.integration.analysis_request import compile_analysis_request
from backend.tests.frontend_request import build_frontend_request

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "backend" / "reference" / "contract_profiles"


class AdapterParityTests(unittest.TestCase):
    def test_all_reference_profiles_use_one_authoritative_backend_compiler(self) -> None:
        fixtures = sorted(FIXTURES.glob("*.json"))
        self.assertGreaterEqual(len(fixtures), 9)
        for fixture in fixtures:
            with self.subTest(profile=fixture.name):
                raw_profile = json.loads(fixture.read_text(encoding="utf-8"))
                request = build_frontend_request(fixture)

                # The frontend boundary is the raw normalized profile, not a
                # detector-policy metadata object.
                self.assertEqual(request["contractVersion"], "elevadr.detection-context.analysis.v1")
                self.assertEqual(request["profile"]["schemaVersion"], 3)
                self.assertNotIn("asset_inventory", request)
                self.assertNotIn("ics_write_policy", request)
                self.assertNotIn("public_to_public_policy", request)

                # Once the frontend request crosses the boundary, metadata must
                # be exactly what the authoritative Python adapter produces from
                # that same normalized profile.
                from_request = compile_analysis_request(request)
                from_profile = compile_detection_context_metadata(request["profile"])
                self.assertEqual(from_request, from_profile)

                # Sanity check that normalization did not change the profile ID.
                self.assertEqual(request["profile"].get("id"), raw_profile.get("id"))


if __name__ == "__main__":
    unittest.main()
