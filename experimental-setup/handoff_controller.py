"""Offline observation model only; no I/O, device adapter, or truth verification."""
import math
from urllib.parse import urlsplit


class Rejected(ValueError):
    """Fixed, non-sensitive rejection text."""


class Handoff:
    """Sensitive in-memory plumbing. Never serialize or log this object."""
    __slots__ = ("configuration_url", "completion_token", "management",
                 "drop_profiles", "import_steps")

    def __init__(self, url, token):
        self.configuration_url = url
        self.completion_token = token
        self.management = "remote"
        self.drop_profiles = ()
        self.import_steps = ()

    def __repr__(self):
        return "<Handoff redacted>"


def device_adapter(handoff):
    """Deliberately unavailable. Never connect this prototype to a device."""
    raise NotImplementedError("Device adapter is not implemented")


class Controller:
    __slots__ = ("_device", "_handoff", "_state", "_attempted", "_installed",
                 "_checkin", "_elapsed", "_configuration_applied")
    BASELINE = {"current_state_fresh": True, "same_test_device_confirmed": True,
                "entrypoint_contract_verified": True,
                "existing_enrollment": False, "unresolved_attempt": False}
    STATUS = {"configurationWasApplied", "postSetupProfileWasInstalled",
              "hasEnrollmentProfile", "serverCheckedIn"}

    def __init__(self, device_ref, observations):
        self._state = "blocked"
        self._attempted = False
        self._installed = self._checkin = self._configuration_applied = False
        self._elapsed = 0.0
        self._handoff = None
        if type(device_ref) is not str or not device_ref:
            raise Rejected("Invalid device reference")
        if (type(observations) is not dict or
                set(observations) != set(self.BASELINE) or
                any(type(observations[k]) is not bool or observations[k] != v
                    for k, v in self.BASELINE.items())):
            raise Rejected("Baseline evidence is incomplete or unsafe")
        self._device = device_ref
        self._state = "ready"

    def __repr__(self):
        return "<Controller redacted>"

    def _reject(self, message="Invalid observation or transition"):
        self._state = "blocked"
        raise Rejected(message)

    def _guard(self, device_ref, states):
        if type(device_ref) is not str or device_ref != self._device:
            self._reject("Device reference mismatch")
        if self._state not in states:
            self._reject()

    def _move(self, state):
        if state != self._state:
            self._elapsed = 0.0
        self._state = state

    @staticmethod
    def _valid_url(value):
        if (type(value) is not str or not value or
                any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value)):
            return False
        try:
            parsed = urlsplit(value)
            port = parsed.port
            return bool(parsed.scheme == "https" and parsed.hostname and
                        not parsed.username and not parsed.password and
                        not parsed.fragment and (port is None or port > 0))
        except ValueError:
            return False

    def accept_pairing(self, device_ref, result):
        self._guard(device_ref, {"ready"})
        keys = {"purpose", "configurationUrl", "management", "completionToken",
                "dropProfiles", "importSteps"}
        if type(result) is not dict or set(result) != keys:
            self._reject("Incomplete pairing result")
        if (type(result["purpose"]) is not str or result["purpose"] != "enroll" or
                type(result["management"]) is not str or
                result["management"] != "remote" or
                not self._valid_url(result["configurationUrl"]) or
                type(result["completionToken"]) is not str or
                not result["completionToken"] or
                type(result["dropProfiles"]) is not list or result["dropProfiles"] or
                type(result["importSteps"]) is not list or result["importSteps"]):
            self._reject("Unsafe or unsupported pairing result")
        self._handoff = Handoff(result["configurationUrl"], result["completionToken"])
        self._move("paired")

    def mark_attempt(self, device_ref):
        """Latch BEFORE any hypothetical mutation; caller must retain the latch."""
        self._guard(device_ref, {"paired"})
        if self._attempted:
            self._reject("Attempt already consumed")
        self._attempted = True
        self._move("attempt_marked")
        return self._handoff

    def observe(self, device_ref, event, data=None):
        """Only supplied observations, not independently verified device facts."""
        states = {"restore_response": {"attempt_marked"},
                  "reboot": {"restore_responded"},
                  "disconnected": {"reboot_observed"},
                  "reconnected": {"disconnected"},
                  "supervision_done": {"reconnected"},
                  "status": {"enrolling", "configuring", "enrollment_verified"}}
        if type(event) is not str or event not in states:
            self._reject()
        self._guard(device_ref, states[event])
        if data is None:
            data = {}
        if type(data) is not dict:
            self._reject()
        if event == "restore_response":
            if set(data) != {"accepted"} or type(data["accepted"]) is not bool:
                self._reject()
            self._move("restore_responded" if data["accepted"] else "uncertain")
        elif event == "status":
            if set(data) != self.STATUS or any(type(v) is not bool for v in data.values()):
                self._reject("Incomplete enrollment observations")
            installed = data["postSetupProfileWasInstalled"] and data["hasEnrollmentProfile"]
            if ((self._installed and not installed) or
                    (self._checkin and not data["serverCheckedIn"]) or
                    (self._configuration_applied and not data["configurationWasApplied"])):
                self._reject("Contradictory enrollment observations")
            self._installed = installed
            self._checkin = data["serverCheckedIn"]
            self._configuration_applied = data["configurationWasApplied"]
            self._move("enrollment_verified" if installed else
                       "configuring" if self._configuration_applied else "enrolling")
        else:
            if data:
                self._reject()
            self._move({"reboot": "reboot_observed", "disconnected": "disconnected",
                        "reconnected": "reconnected", "supervision_done": "enrolling"}[event])

    def advance(self, seconds):
        """Synthetic elapsed time in current UI phase, not a success signal."""
        if (self._state not in {"enrolling", "configuring"} or
                type(seconds) not in {int, float}):
            self._reject()
        try:
            valid = math.isfinite(seconds) and seconds >= 0
            elapsed = self._elapsed + seconds
            valid = valid and math.isfinite(elapsed)
        except (OverflowError, ValueError):
            valid = False
        if not valid:
            self._reject()
        self._elapsed = elapsed
        threshold = 15 if self._state == "configuring" else 300
        if self._elapsed >= threshold:
            self._move("recovery_required")

    def mark_uncertain(self, device_ref):
        self._guard(device_ref, {"attempt_marked", "restore_responded", "reboot_observed",
                                 "disconnected", "reconnected", "enrolling", "configuring",
                                 "enrollment_verified"})
        self._move("uncertain")

    def report(self):
        complete = self._state == "enrollment_verified" and self._installed and self._checkin
        return {"state": self._state, "attempt_consumed": self._attempted,
                "enrollment_installed_observed": self._installed,
                "server_check_in_observed": self._checkin,
                "completion_observed": complete, "evidence_independently_verified": False,
                "automatic_retry_allowed": False, "device_adapter_implemented": False}
