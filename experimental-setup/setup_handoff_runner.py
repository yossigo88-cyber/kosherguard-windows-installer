"""One-attempt restore orchestration. No data-preservation or recovery guarantee.
All real device operations are injected. No operation runs on import.
"""
import inspect
import os
from pathlib import Path
import stat

MARKER = 'DO-NOT-REPEAT-SETUP-HANDOFF.json'
MARKER_BYTES = b'{"attempt_consumed":true,"automatic_retry":false}\n'
CERTS = 'SupervisorHostCertificates'
ORG = 'OrganizationMagic'
CLOUD_FLAGS = ('IsSupervised', 'CloudConfigurationUIComplete',
               'ConfigurationWasApplied', 'PostSetupProfileWasInstalled')

class HandoffError(RuntimeError):
    pass

class _Invalid(Exception):
    pass

def _require(condition):
    if not condition:
        raise _Invalid()

async def _call(function, *args):
    result = function(*args)
    return await result if inspect.isawaitable(result) else result

def _identity(cloud):
    _require(type(cloud) is dict)
    certs, org = cloud.get(CERTS), cloud.get(ORG)
    _require(type(certs) is list and bool(certs) and
             all(type(c) is bytes and bool(c) for c in certs))
    _require(type(org) is str and bool(org))
    return tuple(certs), org

def _state(device, serial, result, expected, empty):
    _require(getattr(device, 'paired', None) is True)
    _require(type(result) in (tuple, list) and len(result) == 3)
    values, cloud, profiles = result
    _require(type(values) is dict and type(cloud) is dict and type(profiles) is dict)
    _require(type(values.get('UniqueDeviceID')) is str and values['UniqueDeviceID'] == serial)
    _require(values.get('ProductType') in ('iPhone10,1', 'iPhone10,4') and
             values.get('ProductVersion') == '16.7.16')
    _require(cloud.get('IsSupervised') is True and _identity(cloud) == expected)
    _require(profiles.get('Status') == 'Acknowledged')
    metadata = profiles.get('ProfileMetadata')
    _require(type(metadata) is dict and
             all(type(k) is str and type(v) is dict for k, v in metadata.items()))
    _require(not empty or not metadata)
    for flag in CLOUD_FLAGS:
        _require(flag not in cloud or type(cloud[flag]) is bool)
    return cloud, len(metadata)

def _fingerprint(validate):
    value = validate()
    _require(type(value) in (str, bytes) and bool(value))
    return value

def _safe_directory(info):
    _require(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode))
    _require(not (getattr(info, 'st_file_attributes', 0) & 0x400))

class _Guard:
    """Anchor POSIX operations by dir-fds; pin Windows ancestors by handles."""
    def __init__(self, path):
        path = Path(path)
        _require(path.is_absolute() and '..' not in path.parts)
        self.path = path
        self.parts = [Path(path.anchor)]
        for part in path.parts[1:]:
            self.parts.append(self.parts[-1] / part)
        self.fds, self.handles, self.identities = [], [], []

    def __enter__(self):
        try:
            if os.name == 'nt':
                self._windows_open()
            else:
                _require(hasattr(os, 'O_NOFOLLOW') and hasattr(os, 'O_DIRECTORY'))
                flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                self.fds.append(os.open(self.parts[0], flags))
                for part in self.path.parts[1:]:
                    self.fds.append(os.open(part, flags, dir_fd=self.fds[-1]))
            for path in self.parts:
                info = os.lstat(path)
                _safe_directory(info)
                self.identities.append((info.st_dev, info.st_ino))
            self.check()
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def _windows_open(self):
        import ctypes
        from ctypes import wintypes as w
        _require(not str(self.path).startswith('\\\\'))
        kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        create = kernel.CreateFileW
        create.argtypes = (w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID,
                           w.DWORD, w.DWORD, w.HANDLE)
        create.restype = w.HANDLE
        close = kernel.CloseHandle
        close.argtypes, close.restype = (w.HANDLE,), w.BOOL
        self._close_handle = close
        for path in self.parts:
            _safe_directory(os.lstat(path))
            handle = create(str(path), 0, 3, None, 3, 0x02200000, None)
            _require(handle != ctypes.c_void_p(-1).value)
            self.handles.append(handle)
            _safe_directory(os.lstat(path))

    def check(self):
        for index, path in enumerate(self.parts):
            info = os.lstat(path)
            _safe_directory(info)
            _require((info.st_dev, info.st_ino) == self.identities[index])
            if self.fds:
                anchored = os.fstat(self.fds[index])
                _require((anchored.st_dev, anchored.st_ino) == self.identities[index])

    def unused(self, report):
        self.check()
        try:
            if self.fds:
                os.stat(MARKER, dir_fd=self.fds[-1], follow_symlinks=False)
            else:
                os.lstat(self.path / MARKER)
        except FileNotFoundError:
            return
        report['prior_attempt_marker_observed'] = True
        raise _Invalid()

    def consume(self, report):
        self.check()
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
        try:
            fd = (os.open(MARKER, flags, 0o600, dir_fd=self.fds[-1]) if self.fds else
                  os.open(self.path / MARKER, flags | getattr(os, 'O_BINARY', 0), 0o600))
        except FileExistsError:
            report['prior_attempt_marker_observed'] = True
            raise _Invalid() from None
        report['attempt_consumed'] = True
        try:
            remaining = MARKER_BYTES
            while remaining:
                written = os.write(fd, remaining)
                _require(written > 0)
                remaining = remaining[written:]
            os.fsync(fd)
            opened = os.fstat(fd)
            _require(stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1)
            observed = (os.stat(MARKER, dir_fd=self.fds[-1], follow_symlinks=False)
                        if self.fds else os.lstat(self.path / MARKER))
            _require((opened.st_dev, opened.st_ino) == (observed.st_dev, observed.st_ino))
            _require(not (getattr(observed, 'st_file_attributes', 0) & 0x400))
            if self.fds:
                os.fsync(self.fds[-1])
            self.check()
            report['attempt_marker_flushed'] = True
        finally:
            os.close(fd)

    def __exit__(self, *unused):
        while self.fds:
            os.close(self.fds.pop())
        while self.handles:
            _require(bool(self._close_handle(self.handles.pop())))

async def _execute_once(runtime, serial, expected_cloud, restore_root: Path,
                  guard_root: Path, validate_staged, consent, report):
    """Execute one restore/restart. Reboot observation is NOT enrollment proof."""
    if type(report) is not dict:
        raise HandoffError('Invalid report destination')
    report.clear()
    report.update(status='PREFLIGHT', attempt_consumed=False, attempt_marker_flushed=False,
                  prior_attempt_marker_observed=False, restore_protocol_completed=False,
                  restart_request_completed=False, actual_reboot_observed=False,
                  post_state_observed=False, any_profile_observed=False, profile_count=0,
                  uncertain=False, automatic_retry_allowed=False,
                  server_enrollment_verified=False, data_preservation_verified=False,
                  management_removal_verified=False, selective_backup_is_recovery_backup=False,
                  restore_experiment=True)
    failed = False
    try:
        _require(type(serial) is str and bool(serial))
        _require(callable(validate_staged))
        expected = _identity(expected_cloud)
        restore_root = Path(restore_root)
        _require(restore_root.is_absolute())
        with _Guard(guard_root) as guard:
            guard.unused(report)
            await _call(runtime.usb, serial)
            device = await _call(runtime.connect, serial)
            _require(getattr(device, 'paired', None) is True)
            _state(device, serial, await _call(runtime.state, device), expected, True)
            _require(await _call(runtime.encryption_enabled, device) is False)
            fingerprint = _fingerprint(validate_staged)
            accepted = consent() if callable(consent) else consent
            _require(accepted is True)
            await _call(runtime.usb, serial)
            device = await _call(runtime.connect, serial)
            _require(getattr(device, 'paired', None) is True)
            cloud, count = _state(device, serial, await _call(runtime.state, device), expected, True)
            _require(await _call(runtime.encryption_enabled, device) is False)
            current = _fingerprint(validate_staged)
            _require(type(current) is type(fingerprint) and current == fingerprint)
            for key in CLOUD_FLAGS:
                if key in cloud:
                    report['pre_' + key] = cloud[key]
            guard.consume(report)
            report['status'] = 'RESTORE_IN_PROGRESS'
            await _call(runtime.restore, device, restore_root)
            report['restore_protocol_completed'] = True
            report['status'] = 'RESTART_IN_PROGRESS'
            await _call(runtime.restart, device)
            report['restart_request_completed'] = True
            report['status'] = 'WAITING_FOR_REBOOT'
            reconnected = await _call(runtime.wait_reconnect, serial)
            await _call(runtime.usb, serial)
            report['actual_reboot_observed'] = True
            _require(getattr(reconnected, 'paired', None) is True)
            cloud, count = _state(reconnected, serial,
                                  await _call(runtime.state, reconnected), expected, False)
            report['post_state_observed'] = True
            report['profile_count'] = count
            report['any_profile_observed'] = count > 0
            for key in CLOUD_FLAGS:
                if key in cloud:
                    report['post_' + key] = cloud[key]
            guard.check()
        report['status'] = 'REBOOT_AND_IDENTITY_OBSERVED'
    except BaseException as error:
        if report['attempt_consumed']:
            report['uncertain'] = True
            report['status'] = 'UNCERTAIN_DO_NOT_REPEAT'
        elif not isinstance(error, Exception):
            raise
        else:
            report['status'] = 'BLOCKED_BEFORE_ATTEMPT'
        failed = True
    if failed:
        raise HandoffError('Setup handoff stopped; consult the redacted report')
    return report


class _OwnedConnections:
    """Own returned lockdown connections, not the injected runtime itself."""
    def __init__(self, runtime):
        self.runtime, self.pending = runtime, []

    def __getattr__(self, name):
        return getattr(self.runtime, name)

    async def close_all(self):
        pending, self.pending = self.pending, []
        failure = None
        for device in pending:
            try:
                await _call(device.close)
            except BaseException as error:
                if failure is None:
                    failure = error
        if failure is not None:
            if not isinstance(failure, Exception):
                raise failure
            raise HandoffError('Device connection cleanup failed')

    async def connect(self, serial):
        await self.close_all()
        device = await _call(self.runtime.connect, serial)
        self.pending.append(device)
        return device

    async def wait_reconnect(self, serial):
        await self.close_all()
        device = await _call(self.runtime.wait_reconnect, serial)
        self.pending.append(device)
        return device


async def execute(runtime, serial, expected_cloud, restore_root: Path,
                  guard_root: Path, validate_staged, consent, report):
    """Own and close each returned connection once, including failed attempts.
    Runtime must clean up any connections that it opens but fails to return.
    """
    owned, failure, result = _OwnedConnections(runtime), None, None
    try:
        result = await _execute_once(owned, serial, expected_cloud, restore_root,
                                     guard_root, validate_staged, consent, report)
    except BaseException as error:
        failure = error
    try:
        await owned.close_all()
    except BaseException as error:
        if failure is None:
            failure = error
    if failure is not None:
        attempted = type(report) is dict and report.get('attempt_consumed') is True
        if not attempted and not isinstance(failure, Exception):
            raise failure
        if type(report) is dict:
            report['uncertain'] = attempted
            report['status'] = ('UNCERTAIN_DO_NOT_REPEAT' if attempted else
                                'BLOCKED_BEFORE_ATTEMPT')
        raise HandoffError('Setup handoff stopped; consult the redacted report')
    return result
