import copy
import json
import unittest
from setup_candidate import prepare, Blocked, PATCH

# Synthetic fixture only. No real phone data, server address or certificate.
URL = 'https://enroll.example.test/start'
CURRENT = {'IsSupervised': True, 'ConfigurationSource': 2,
           'IsMDMUnremovable': 1, 'IsMandatory': True,
           'SupervisorHostCertificates': [b'SYNTHETIC-PUBLIC-CERT-NOT-REAL'],
           'OrganizationMagic': 'synthetic', 'OrganizationName': 'Synthetic owner',
           'AllowPairing': True, 'CloudConfigurationUIComplete': True,
           'ConfigurationWasApplied': True, 'UnrelatedSentinel': 'preserve-me'}

class Tests(unittest.TestCase):
    def setUp(self):
        self.current = copy.deepcopy(CURRENT)
        self.flags = dict(entrypoint_contract_verified=True,
                          existing_enrollment_absent=True, current_state_fresh=True,
                          same_test_device_confirmed=True, unresolved_attempt=False)
    def build(self, url=URL):
        return prepare(self.current, url, **self.flags)
    def test_exact_patch(self):
        candidate, report = self.build()
        expected = copy.deepcopy(CURRENT)
        expected.update(PATCH)
        expected['ConfigurationURL'] = URL
        self.assertEqual(candidate, expected)
        self.assertFalse(report['live_execution_allowed'])
    def test_original_not_mutated(self):
        self.build()
        self.assertEqual(self.current, CURRENT)
    def test_preserves_supervisor(self):
        candidate, _ = self.build()
        self.assertEqual(candidate['SupervisorHostCertificates'], CURRENT['SupervisorHostCertificates'])
        self.assertEqual(candidate['OrganizationMagic'], CURRENT['OrganizationMagic'])
    def test_not_supervised_refused(self):
        self.current['IsSupervised'] = False
        with self.assertRaises(Blocked): self.build()
    def test_certificate_missing_refused(self):
        self.current.pop('SupervisorHostCertificates')
        with self.assertRaises(Blocked): self.build()
    def test_unverified_endpoint_refused(self):
        self.flags['entrypoint_contract_verified'] = False
        with self.assertRaises(Blocked): self.build()
    def test_stale_readback_refused(self):
        self.flags['current_state_fresh'] = False
        with self.assertRaises(Blocked): self.build()
    def test_wrong_device_refused(self):
        self.flags['same_test_device_confirmed'] = False
        with self.assertRaises(Blocked): self.build()
    def test_existing_enrollment_refused(self):
        self.flags['existing_enrollment_absent'] = False
        with self.assertRaises(Blocked): self.build()
    def test_uncertain_attempt_refused(self):
        self.flags['unresolved_attempt'] = True
        with self.assertRaises(Blocked): self.build()
    def test_unsafe_urls_refused(self):
        for url in ['http://enroll.example.test/start',
                    'https://user:synthetic-secret@enroll.example.test/start',
                    URL+'?token=synthetic-secret', URL+'#synthetic-secret',
                    'https://enroll.example.test:8443/start', 'https://enroll.example.test/\n']:
            with self.subTest(url_kind='synthetic'), self.assertRaises(Blocked): self.build(url)
    def test_conflicting_endpoint_refused(self):
        self.current['ConfigurationURL'] = 'https://other.example.test/start'
        with self.assertRaises(Blocked): self.build()
    def test_report_has_no_owner_values(self):
        _, report = self.build()
        text = json.dumps(report)
        for value in [URL, CURRENT['OrganizationName'], CURRENT['OrganizationMagic'], 'preserve-me', 'SYNTHETIC-PUBLIC-CERT']:
            self.assertNotIn(value, text)
    def test_no_success_overclaim(self):
        _, report = self.build()
        for key in ['device_operations_performed','mdm_enrollment_implemented',
                    'setup_assistant_launch_implemented','data_preservation_verified',
                    'removal_enforcement_verified','live_execution_allowed']:
            self.assertIs(report[key], False)
    def test_unrelated_fields_preserved(self):
        candidate, _ = self.build()
        for key in set(CURRENT) - set(PATCH): self.assertEqual(candidate[key], CURRENT[key])
    def test_bad_source_refused(self):
        for value in [True, '2', 0, 1]:
            self.current['ConfigurationSource'] = value
            with self.assertRaises(Blocked): self.build()
    def test_lock_not_fabricated(self):
        self.current['IsMDMUnremovable'] = False
        with self.assertRaises(Blocked): self.build()
    def test_optional_completion_flag_not_guessed(self):
        self.current['PostSetupProfileWasInstalled'] = True
        candidate, _ = self.build()
        self.assertIs(candidate['PostSetupProfileWasInstalled'], True)
    def test_flags_default_fail_closed(self):
        with self.assertRaises(Blocked): prepare(CURRENT, URL)

if __name__ == '__main__': unittest.main()
