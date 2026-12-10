"""OFFLINE EXPERIMENT MODEL ONLY -- not an iPhone installer.
No device API, restore, network, reboot, persistence or enrollment operation.
Build an IN-MEMORY comparison candidate for the alternate setup-stage hypothesis.
Its acceptance and actual Setup Assistant launch mechanism are unverified.
Never supply credentials or token-bearing addresses. No arbitrary inputs are logged.
"""
from copy import deepcopy
from urllib.parse import urlsplit

# Chosen from prior conditional/alternate template analysis. This is a hypothesis,
# not an Apple-supported configuration contract and not proven for this test phone.
PATCH = {
    'CloudConfigurationUIComplete': False,
    'ConfigurationWasApplied': False,
    'AwaitDeviceConfigured': False,
}

class Blocked(ValueError):
    pass


def require(value, code):
    if not value:
        raise Blocked(code)


def prepare(current, enrollment_entrypoint, *, entrypoint_contract_verified=False,
            existing_enrollment_absent=False, current_state_fresh=False,
            same_test_device_confirmed=False, unresolved_attempt=False):
    """Return a candidate IN MEMORY, never send or serialize it.
    Preserve supervision/certificate identity and every unrelated existing field.
    Fail closed unless caller has independently established the entrypoint contract
    and current state. These supplied booleans do not verify anything themselves.
    Do not use ServerURL/CheckInURL as an assumed profile-retrieval address.
    """
    require(isinstance(current, dict), 'CURRENT_CONFIGURATION_REQUIRED')
    require(current_state_fresh is True and same_test_device_confirmed is True,
            'FRESH_SAME_DEVICE_READBACK_REQUIRED')
    require(existing_enrollment_absent is True and unresolved_attempt is False,
            'RECONCILE_ENROLLMENT_BEFORE_PREPARATION')
    require(current.get('IsSupervised') is True, 'ALREADY_SUPERVISED_TEST_PHONE_REQUIRED')
    certificates = current.get('SupervisorHostCertificates')
    require(isinstance(certificates, list) and len(certificates) == 1 and
            isinstance(certificates[0], bytes) and bool(certificates[0]),
            'PRESERVE_EXISTING_SUPERVISOR_IDENTITY')
    require(type(current.get('ConfigurationSource')) is int and
            current['ConfigurationSource'] == 2, 'SOURCE_NOT_ESTABLISHED_FOR_THIS_MODEL')
    require(current.get('IsMandatory') is True, 'EXISTING_MANDATORY_STATE_REQUIRED')
    lock = current.get('IsMDMUnremovable')
    require(lock is True or type(lock) is int and lock == 1,
            'EXISTING_LOCK_REQUEST_REQUIRED_NOT_PROOF_OF_ENFORCEMENT')
    require(entrypoint_contract_verified is True, 'ENROLLMENT_ENTRYPOINT_CONTRACT_NOT_VERIFIED')
    require(isinstance(enrollment_entrypoint, str) and
            1 <= len(enrollment_entrypoint) <= 2048 and
            all(ord(c) >= 33 and ord(c) != 127 for c in enrollment_entrypoint),
            'ENTRYPOINT_INVALID')
    try:
        parsed = urlsplit(enrollment_entrypoint)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise Blocked('ENTRYPOINT_INVALID') from None
    # No token-carrying endpoint collection in this offline prototype. Credentials
    # embedded in the path cannot be recognized reliably; caller must not supply them.
    require(parsed.scheme == 'https' and bool(host) and not parsed.username and
            not parsed.password and not parsed.query and not parsed.fragment and
            (port is None or port == 443), 'PUBLIC_HTTPS_ENTRYPOINT_REQUIRED_NO_CREDENTIALS')
    previous = current.get('ConfigurationURL')
    require(previous in (None, '', enrollment_entrypoint), 'EXISTING_ENTRYPOINT_CONFLICT')
    candidate = deepcopy(current)
    candidate.update(PATCH)
    candidate['ConfigurationURL'] = enrollment_entrypoint
    # Do NOT speculate on optional post-setup fields; preserve existing values.
    changed = sorted(k for k in candidate if current.get(k) != candidate[k])
    require(set(changed) <= set(PATCH) | {'ConfigurationURL'}, 'UNEXPECTED_CHANGE')
    report = {
        'mode': 'OFFLINE_IN_MEMORY_ONLY',
        'changed_field_names': changed,
        'supervision_identity_preserved': True,
        'device_operations_performed': False,
        'entrypoint_value_in_report': False,
        'profile_retrieval_verified_by_this_code': False,
        'setup_assistant_launch_implemented': False,
        'mdm_enrollment_implemented': False,
        'data_preservation_verified': False,
        'removal_enforcement_verified': False,
        'live_execution_allowed': False,
        'blockers': ['VERIFY_ENTRYPOINT_AND_REQUEST_RESPONSE_CONTRACT',
                     'ESTABLISH_SAFE_SETUP_HANDOFF_ON_CURRENT_TEST_DEVICE',
                     'IMPLEMENT_BOUNDED_LOGGING_AND_ONE_ATTEMPT_LEDGER',
                     'VERIFY_WINDOWS_AND_DEVICE_BEHAVIOR'],
    }
    return candidate, report


if __name__ == '__main__':
    print('Offline experiment model only. No phone connection, candidate output or installation.')
    print('Live setup handoff is not implemented. Do not run previous restore/install packages.')
