"""TC-STAGE5-020: Check the public presentation vectors and their hashes."""

from __future__ import annotations

import hashlib
import json
import os
import unittest

from tests import VDETER_ROOT

VECTOR_ROOT = os.path.join(VDETER_ROOT, "tests", "vectors", "presentation")

STAGE5_BASELINE_ID = "VDETER-STAGE5-SERVICE-INTEGRATION-BL-001"
STAGE5_BASELINE_VERSION = "0.1.4"

#: 승인 문서 §6.6의 독립 golden vector SHA-256 (production codec으로 생성 금지).
APPROVED_VECTOR_SHA256 = {
    "GV-STAGE5-PRES-OPAQUE-001": {
        "application": "f742b965f156c10374bc23aea96e3a8aff8facd6fc079defeaa30219ad86f211",
        "wire": "890f598700c95a02a21c6dab71240a92682a8cb5abcce45a40852eb28f656248",
    },
    "GV-STAGE5-PRES-X509-001": {
        "wire": "374b10e619ca33c6584c3eaf8510aa7bdcf8b54e54bdea5dae3796b8aaa65501",
    },
    "GV-STAGE5-PRES-AIS1-001": {
        "application": "fbe7fca9aefeec9de1f97e9287fb7af4c1393529c46d3d582e6c4ebbed32f3bf",
        "wire": "095d988bff18222e77415f0cfe516d66025cdca20d296096d67076c031779780",
    },
}


class Stage5GoldenVectorManifestAuditTest(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(VECTOR_ROOT, "manifest.json"), "r", encoding="utf-8") as handle:
            self.manifest = json.load(handle)

    def test_TC_STAGE5_020_manifest_matches_approved_constants_and_files(self):
        self.assertEqual(STAGE5_BASELINE_ID, self.manifest["baseline_id"])
        self.assertEqual(STAGE5_BASELINE_VERSION, self.manifest["baseline_version"])
        for vector_id, expected in APPROVED_VECTOR_SHA256.items():
            entry = self.manifest["vectors"][vector_id]
            for kind, digest in expected.items():
                with self.subTest(vector=vector_id, kind=kind):
                    self.assertEqual(digest, entry[kind]["sha256"])
                    artifact = os.path.join(VECTOR_ROOT, entry[kind]["file"])
                    payload = open(artifact, "rb").read()
                    self.assertEqual(entry[kind]["bytes"], len(payload))
                    self.assertEqual(digest, hashlib.sha256(payload).hexdigest())


if __name__ == "__main__":
    unittest.main()
