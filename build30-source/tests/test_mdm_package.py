import tempfile
import unittest
from pathlib import Path

from mdm_package import create_package, inspect_package, MANIFEST_NAME


class MdmPackageTests(unittest.TestCase):
    def test_round_trip_is_mdm_only(self):
        with tempfile.TemporaryDirectory() as folder:
            path = create_package(Path(folder) / "KosherGuard-MDM.kgpkg")
            manifest = inspect_package(path)
            self.assertFalse(manifest["personal_device_data"])
            self.assertFalse(manifest["contains_enrollment_secret"])
            self.assertTrue(manifest["requires_fresh_server_profile"])

    def test_rejects_extra_payloads(self):
        import zipfile
        with tempfile.TemporaryDirectory() as folder:
            path = create_package(Path(folder) / "bad.kgpkg")
            with zipfile.ZipFile(path, "a") as archive:
                archive.writestr("phone-backup.zip", b"not allowed")
            with self.assertRaises(ValueError):
                inspect_package(path)


if __name__ == "__main__":
    unittest.main()
