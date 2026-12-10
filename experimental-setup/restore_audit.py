"""Per-instance audit for the pinned backup restore transport.
No import of a native library or device operation on import. Local send-return
and terminal protocol completion are NOT readback, enrollment or safety proof.
"""
import copy
from contextlib import asynccontextmanager
from dataclasses import dataclass

class RestoreAuditError(RuntimeError):
    pass

@dataclass(frozen=True)
class RestorePolicy:
    system_files: bool
    @property
    def options(self):
        if type(self.system_files) is not bool:
            raise RestoreAuditError('Invalid restore policy')
        return {'RestoreShouldReboot': False, 'RestoreDontCopyBackup': True,
                'RestorePreserveSettings': True, 'RestoreSystemFiles': self.system_files,
                'RemoveItemsNotRestored': False}
    @property
    def kwargs(self):
        return dict(system=self.options['RestoreSystemFiles'], reboot=False,
                    copy=False, settings=True, remove=False, skip_apps=True, password='')

PRESERVE_LEGACY_SCOPE = RestorePolicy(False)
EXPERIMENTAL_SETUP_SYSTEM_FILES = RestorePolicy(True)

class _Audit:
    def __init__(self, identifier, policy):
        if type(identifier) is not str or not identifier:
            raise RestoreAuditError('Missing device identity')
        self.expected = {'MessageName': 'Restore', 'TargetIdentifier': identifier,
                         'SourceIdentifier': identifier, 'Options': policy.options}
        self.send_attempted = False
        self.send_returned = False
        self.loop_started = False
        self.terminal_returned = False
        self.poisoned = False

    def fail(self):
        self.poisoned = True
        raise RestoreAuditError('Restore audit failed; do not retry this attempt')

    def require_complete(self):
        if self.poisoned or not (self.send_attempted and self.send_returned and self.loop_started and self.terminal_returned):
            self.fail()

    def receipt(self):
        self.require_complete()
        return {'restore_send_attempted': True, 'restore_send_returned': True,
                'terminal_protocol_success_observed': True,
                'device_acceptance_or_readback_verified': False,
                'server_enrollment_verified': False, 'data_preservation_verified': False}

class _LinkProxy:
    def __init__(self, link, audit):
        self._link, self._audit = link, audit
    def __getattr__(self, name):
        return getattr(self._link, name)
    async def send_process_message(self, message):
        a = self._audit
        # Block non-Restore process requests too: this scope never authorizes erase.
        if a.poisoned or a.send_attempted or type(message) is not dict or message != a.expected:
            a.fail()
        # Equality alone treats 1 == True. Match canonical types as well.
        if type(message.get('Options')) is not dict or any(type(v) is not bool for v in message['Options'].values()):
            a.fail()
        if any(type(message.get(k)) is not str for k in ('MessageName','TargetIdentifier','SourceIdentifier')):
            a.fail()
        a.send_attempted = True  # A failed await may still have written bytes.
        try:
            await self._link.send_process_message(copy.deepcopy(message))
        except BaseException:
            a.poisoned = True
            raise
        a.send_returned = True
    async def dl_loop(self, *args, **kwargs):
        a = self._audit
        if a.poisoned or not a.send_returned or a.loop_started:
            a.fail()
        a.loop_started = True
        try:
            result = await self._link.dl_loop(*args, **kwargs)
        except BaseException:
            a.poisoned = True
            raise
        a.terminal_returned = True
        return result  # None is a valid successful Content.

def audited_service_class(base_class):
    """Create a per-service subclass, never globally patch the upstream library.
    Intended for exactly pymobiledevice3 11.70.0; Native checks installed version.
    """
    class AuditedRestoreService(base_class):
        async def restore(self, *args, **kwargs):
            raise RestoreAuditError('Use audited_restore with an explicit policy')

        @asynccontextmanager
        async def device_link(self, *args, **kwargs):
            async with super().device_link(*args, **kwargs) as link:
                audit = getattr(self, '_restore_audit', None)
                if audit is None:
                    raise RestoreAuditError('Use audited_restore for this service')
                yield _LinkProxy(link, audit)

        async def audited_restore(self, backup_directory, identifier, *, policy):
            # A service instance is single-attempt even after a no-op or failure.
            if getattr(self, '_audit_used', False):
                raise RestoreAuditError('Restore service cannot be reused')
            self._audit_used = True
            if type(policy) is not RestorePolicy:
                raise RestoreAuditError('Explicit restore policy required')
            if getattr(self.lockdown, 'udid', None) != identifier:
                raise RestoreAuditError('Restore identity mismatch')
            audit = _Audit(identifier, policy)
            self._restore_audit = audit
            try:
                await super().restore(backup_directory=backup_directory,
                                      source=identifier, **policy.kwargs)
                audit.require_complete()
                return audit.receipt()
            except BaseException:
                audit.poisoned = True
                raise
    return AuditedRestoreService
