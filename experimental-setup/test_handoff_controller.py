"""Synthetic tests only. No real URL, token, identity, network or device."""
import unittest
from itertools import product
from handoff_controller import Controller, Rejected, device_adapter
from setup_candidate import prepare

DEVICE = 'synthetic-device'
URL = 'https://enroll.invalid/profile'
TOKEN = 'synthetic-value-not-a-credential'

def pairing(**changes):
    result = dict(purpose='enroll', configurationUrl=URL, management='remote',
                  completionToken=TOKEN, dropProfiles=[], importSteps=[])
    result.update(changes)
    return result

def status(**changes):
    result = dict(configurationWasApplied=False, postSetupProfileWasInstalled=False,
                  hasEnrollmentProfile=False, serverCheckedIn=False)
    result.update(changes)
    return result

def started():
    c = Controller(DEVICE, dict(Controller.BASELINE))
    c.accept_pairing(DEVICE, pairing())
    c.mark_attempt(DEVICE)
    return c

def waiting():
    c = started()
    c.observe(DEVICE, 'restore_response', {'accepted': True})
    for event in ('reboot', 'disconnected', 'reconnected', 'supervision_done'):
        c.observe(DEVICE, event)
    return c

class Tests(unittest.TestCase):
    def test_in_memory_integration_with_candidate(self):
        c = Controller(DEVICE, dict(Controller.BASELINE))
        c.accept_pairing(DEVICE, pairing())
        handoff = c.mark_attempt(DEVICE)
        original = dict(IsSupervised=True, SupervisorHostCertificates=[b'synthetic-cert'],
                        ConfigurationSource=2, IsMandatory=True, IsMDMUnremovable=1,
                        CloudConfigurationUIComplete=True, ConfigurationWasApplied=True)
        candidate, report = prepare(original, handoff.configuration_url,
            entrypoint_contract_verified=True, existing_enrollment_absent=True,
            current_state_fresh=True, same_test_device_confirmed=True)
        self.assertEqual(candidate['ConfigurationURL'], URL)
        self.assertFalse(candidate['CloudConfigurationUIComplete'])
        self.assertFalse(candidate['ConfigurationWasApplied'])
        self.assertFalse(report['live_execution_allowed'])
        self.assertTrue(original['CloudConfigurationUIComplete'])
        self.assertNotIn(TOKEN, repr(candidate) + repr(report))

    def test_all_status_combinations(self):
        for configured, post, profile, checkin in product((False, True), repeat=4):
            c = waiting()
            c.observe(DEVICE, 'status', status(configurationWasApplied=configured,
                postSetupProfileWasInstalled=post, hasEnrollmentProfile=profile,
                serverCheckedIn=checkin))
            self.assertEqual(c.report()['completion_observed'], post and profile and checkin)
            self.assertFalse(c.report()['evidence_independently_verified'])

    def test_incomplete_baseline_refused(self):
        for key in Controller.BASELINE:
            b = dict(Controller.BASELINE)
            b[key] = not b[key]
            with self.assertRaises(Rejected): Controller(DEVICE, b)
            del b[key]
            with self.assertRaises(Rejected): Controller(DEVICE, b)

    def test_no_mdm_url_substitution(self):
        for field in ('CheckInURL', 'ServerURL'):
            p = pairing()
            p[field] = p.pop('configurationUrl')
            with self.assertRaises(Rejected):
                Controller(DEVICE, dict(Controller.BASELINE)).accept_pairing(DEVICE, p)

    def test_unsafe_pairing_refused(self):
        for change in ({'purpose':'remove'}, {'configurationUrl':None},
            {'configurationUrl':'http://enroll.invalid'}, {'completionToken':''},
            {'dropProfiles':['synthetic']}, {'importSteps':['synthetic']},
            {'configurationUrl':'https://user:password@enroll.invalid'}):
            with self.assertRaises(Rejected):
                Controller(DEVICE, dict(Controller.BASELINE)).accept_pairing(DEVICE, pairing(**change))

    def test_wrong_reconnection_refused(self):
        c = started()
        c.observe(DEVICE, 'restore_response', {'accepted':True})
        c.observe(DEVICE, 'reboot')
        c.observe(DEVICE, 'disconnected')
        with self.assertRaises(Rejected): c.observe('other-synthetic-device', 'reconnected')
        self.assertFalse(c.report()['completion_observed'])

    def test_uncertainty_consumes_attempt(self):
        c = started()
        c.mark_uncertain(DEVICE)
        self.assertTrue(c.report()['attempt_consumed'])
        with self.assertRaises(Rejected): c.mark_attempt(DEVICE)
        self.assertFalse(c.report()['automatic_retry_allowed'])

    def test_restore_is_not_enrollment(self):
        c = waiting()
        self.assertFalse(c.report()['enrollment_installed_observed'])
        self.assertFalse(c.report()['completion_observed'])
        with self.assertRaises(Rejected): started().observe(DEVICE, 'supervision_done')

    def test_timeout_is_not_success(self):
        for configured, threshold in ((False, 300), (True, 15)):
            c = waiting()
            c.observe(DEVICE, 'status', status(configurationWasApplied=configured))
            c.advance(threshold)
            self.assertEqual(c.report()['state'], 'recovery_required')
            self.assertFalse(c.report()['completion_observed'])
            with self.assertRaises(Rejected): c.mark_attempt(DEVICE)

    def test_partial_install_not_server_success(self):
        c = waiting()
        c.observe(DEVICE, 'status', status(postSetupProfileWasInstalled=True, hasEnrollmentProfile=True))
        self.assertTrue(c.report()['enrollment_installed_observed'])
        self.assertFalse(c.report()['completion_observed'])
        c.observe(DEVICE, 'status', status(postSetupProfileWasInstalled=True,
                  hasEnrollmentProfile=True, serverCheckedIn=True))
        self.assertTrue(c.report()['completion_observed'])

    def test_privacy_and_unimplemented_adapter(self):
        c = Controller(DEVICE, dict(Controller.BASELINE))
        c.accept_pairing(DEVICE, pairing())
        h = c.mark_attempt(DEVICE)
        with self.assertRaises(NotImplementedError) as error: device_adapter(h)
        text = repr(c) + repr(h) + repr(c.report()) + str(error.exception)
        for value in (URL, TOKEN, DEVICE): self.assertNotIn(value, text)
        self.assertTrue(c.report()['attempt_consumed'])
        self.assertFalse(c.report()['device_adapter_implemented'])

    def test_regression_refused(self):
        c = waiting()
        c.observe(DEVICE, 'status', status(postSetupProfileWasInstalled=True,
                  hasEnrollmentProfile=True, serverCheckedIn=True))
        with self.assertRaises(Rejected): c.observe(DEVICE, 'status', status())
        self.assertFalse(c.report()['completion_observed'])

if __name__ == '__main__': unittest.main()
