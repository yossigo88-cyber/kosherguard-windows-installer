import unittest
from build29.supervision_evidence import inspect_evidence


class EvidenceTests(unittest.TestCase):
    def test_passes_only_explicit_supervised_nonremovable_enrollment(self):
        result = inspect_evidence({
            "source": "device export",
            "is_supervised": True,
            "is_mdm_removable": False,
            "mdm_enrolled": True,
            "evidence": ["activation enrollment record", "device info export"]
        })
        self.assertEqual(result["status"], "PASS")

    def test_removable_is_not_target(self):
        result = inspect_evidence({
            "source": "device export", "is_supervised": True,
            "is_mdm_removable": True, "mdm_enrolled": True, "evidence": []
        })
        self.assertEqual(result["status"], "NOT_PROVEN")

    def test_unsupervised_nonremovable_claim_is_invalid(self):
        result = inspect_evidence({
            "source": "export", "is_supervised": False,
            "is_mdm_removable": False, "mdm_enrolled": True, "evidence": []
        })
        self.assertEqual(result["status"], "INVALID")

    def test_missing_fields_never_default_to_success(self):
        self.assertEqual(inspect_evidence({})["status"], "INVALID")

    def test_not_enrolled_is_not_success(self):
        result = inspect_evidence({
            "source": "export", "is_supervised": True,
            "is_mdm_removable": False, "mdm_enrolled": False, "evidence": []
        })
        self.assertEqual(result["status"], "INVALID")

    def test_non_object_is_invalid(self):
        self.assertEqual(inspect_evidence([])["status"], "INVALID")


if __name__ == "__main__":
    unittest.main()
