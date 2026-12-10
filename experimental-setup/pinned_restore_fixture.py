"""Test fixture: method bodies from pymobiledevice3 11.70.0, not installed library.
Source commit 65d0d8236e0217435fd02e37c715f3854ea1fd8d:
https://raw.githubusercontent.com/doronz88/pymobiledevice3/65d0d8236e0217435fd02e37c715f3854ea1fd8d/pymobiledevice3/services/mobilebackup2.py
Retrieved for offline audit tests. Docstrings/type annotations omitted; restore,
request-app-reinstall and assert-backup-exists statement bodies retained.
Notification/AFC contexts are injected test doubles, never native connections.
This does NOT test installed Windows dependencies or DeviceLink wire transport.
"""
import plistlib
import posixpath
from pathlib import Path
RESTORE_APPLICATIONS_PATH = '/iTunesRestore/RestoreApplications.plist'
NotificationProxyService = None
AfcService = None

class PinnedRestoreMethods:
    async def restore(self, backup_directory='.', system=False, reboot=True,
                      copy=True, settings=True, remove=False, password='',
                      source='', progress_callback=lambda x: None, skip_apps=False):
        backup_directory = Path(backup_directory)
        source = source if source else self._udid
        self._assert_backup_exists(backup_directory, source)
        async with (
            self.device_link(backup_directory) as dl,
            NotificationProxyService(self.lockdown) as notification_proxy,
            AfcService(self.lockdown) as afc,
            self._backup_lock(afc, notification_proxy),
        ):
            manifest_plist_path = backup_directory / source / 'Manifest.plist'
            with open(manifest_plist_path, 'rb') as fd:
                manifest = plistlib.load(fd)
            is_encrypted = manifest.get('IsEncrypted', False)
            options = {
                'RestoreShouldReboot': reboot,
                'RestoreDontCopyBackup': not copy,
                'RestorePreserveSettings': settings,
                'RestoreSystemFiles': system,
                'RemoveItemsNotRestored': remove,
            }
            if is_encrypted:
                if password:
                    options['Password'] = password
                else:
                    self.logger.error('Backup is encrypted, please supply password.')
                    return
            await dl.send_process_message({
                'MessageName': 'Restore',
                'TargetIdentifier': self.lockdown.udid,
                'SourceIdentifier': source,
                'Options': options,
            })
            applications = None
            if not skip_apps:
                info_plist_path = backup_directory / source / 'Info.plist'
                applications = plistlib.loads(info_plist_path.read_bytes()).get('Applications')
            await self._request_app_reinstall(afc, applications)
            await dl.dl_loop(progress_callback)

    @staticmethod
    async def _request_app_reinstall(afc, applications):
        if applications is None:
            if await afc.exists(RESTORE_APPLICATIONS_PATH):
                await afc.rm_single(RESTORE_APPLICATIONS_PATH)
            return
        await afc.makedirs(posixpath.dirname(RESTORE_APPLICATIONS_PATH))
        await afc.set_file_contents(RESTORE_APPLICATIONS_PATH, plistlib.dumps(applications))

    @staticmethod
    def _assert_backup_exists(backup_directory, identifier):
        device_directory = backup_directory / identifier
        assert (device_directory / 'Info.plist').exists()
        assert (device_directory / 'Manifest.plist').exists()
        assert (device_directory / 'Status.plist').exists()
