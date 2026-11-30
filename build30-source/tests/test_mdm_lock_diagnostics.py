import plistlib
import unittest

import setup_engine as engine


def make_profile(removal=True, include_mdm=True, include_password=False):
    payloads = []
    if include_mdm:
        payloads.append({"PayloadType": "com.apple.mdm"})
    if include_password:
        payloads.append({"PayloadType": "com.apple.profileRemovalPassword"})
    return plistlib.dumps({
        "PayloadType": "Configuration",
        "PayloadRemovalDisallowed": removal,
        "PayloadContent": payloads,
    })


class MdmLockDiagnosticsTests(unittest.TestCase):
    def test_ios_policy_rejection_is_reported(self):
        notes = engine.mdm_lock_diagnostics(
            {"IsSupervised": True, "ConfigurationSource": 2, "IsMDMUnremovable": False},
            make_profile(True),
            "REFUSED: A profile containing an MDM payload must be removable",
            False,
        )
        self.assertTrue(any("iOS explicitly rejected" in x for x in notes))
        self.assertTrue(any("manual/Configurator-style" in x for x in notes))

    def test_profilelist_presence_is_not_lock_proof(self):
        notes = engine.mdm_lock_diagnostics(
            {"IsSupervised": True, "ConfigurationSource": 1, "IsMDMUnremovable": True},
            make_profile(True),
            "ACCEPTED",
            True,
        )
        self.assertTrue(any("does NOT prove it is non-removable" in x for x in notes))

    def test_password_payload_is_reported(self):
        notes = engine.mdm_lock_diagnostics(
            {"IsSupervised": True, "ConfigurationSource": 2},
            make_profile(True, include_password=True),
            "ACCEPTED",
            True,
        )
        self.assertTrue(any("profile-removal-password payload=True" in x for x in notes))

    def test_removable_outer_profile_is_reported(self):
        notes = engine.mdm_lock_diagnostics(
            {"IsSupervised": True, "ConfigurationSource": 2},
            make_profile(False),
            "ACCEPTED",
            True,
        )
        self.assertTrue(any("outer PayloadRemovalDisallowed=False" in x for x in notes))


if __name__ == "__main__":
    unittest.main()
