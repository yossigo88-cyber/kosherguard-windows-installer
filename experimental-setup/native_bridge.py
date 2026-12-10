"""Bounded Windows adapter. Instantiation is explicit, never at import.
No erase, profile install, trust creation, or automatic restore retry.
"""
import asyncio
import contextlib
import selective_device as device_api

class NativeRuntime:
    def __init__(self, backend=None, *, staged_candidate=None):
        if staged_candidate is not None:
            from offline_stage import StagedCandidate
            if type(staged_candidate) is not StagedCandidate:
                raise ValueError('Bound offline stage required')
        self.staged_candidate = staged_candidate
        self.backend = backend if backend is not None else device_api.Native()
        # Returned connections belong to the caller/runner, never this adapter.
        self.observer = None
        self.restart_dispatched = False

    async def usb(self, serial):
        return await asyncio.wait_for(self.backend.usb(serial), 15)

    async def connect(self, serial):
        device = await asyncio.wait_for(self.backend.connect(serial), 20)
        return device

    async def state(self, device):
        return await asyncio.wait_for(self.backend.state(device), 30)

    async def encryption_enabled(self, device):
        return await asyncio.wait_for(device.get_value('com.apple.mobile.backup', 'WillEncrypt'), 15)

    async def capture(self, device, root):
        # Selective retention is NOT a complete recovery backup. No retry on failure.
        return await asyncio.wait_for(self.backend.capture(device, root), 1800)

    async def restore(self, device, root):
        # Timeout may follow a partial write. Caller must retain its consumed marker.
        if self.staged_candidate is None:
            operation = self.backend.restore
        else:
            from pathlib import Path
            if Path(root) / device.udid != self.staged_candidate.path:
                raise RuntimeError('Restore parent does not match bound stage')
            self.staged_candidate.validate_staged()
            operation = self.backend.restore_setup_stage
        receipt = await asyncio.wait_for(operation(device, root), 600)
        required = ('restore_send_attempted', 'restore_send_returned',
                    'terminal_protocol_success_observed')
        if type(receipt) is not dict or any(receipt.get(k) is not True for k in required):
            raise RuntimeError('Restore completion was not positively observed')
        return receipt

    async def restart(self, device):
        if self.restart_dispatched or self.observer is not None:
            raise RuntimeError('Restart cannot be repeated')
        ready = asyncio.Event()
        self.observer = asyncio.create_task(self.backend.observe_reboot(device.udid, ready))
        await asyncio.wait_for(ready.wait(), 15)
        if self.observer.done():
            await self.observer
            raise RuntimeError('Observer ended before dispatch')
        self.restart_dispatched = True
        await asyncio.wait_for(self.backend.restart(device), 30)

    async def wait_reconnect(self, serial):
        if not self.restart_dispatched or self.observer is None:
            raise RuntimeError('No restart observer')
        await asyncio.wait_for(self.observer, 310)
        return await self.connect(serial)

    async def close(self):
        errors = False
        if self.observer is not None:
            if not self.observer.done():
                self.observer.cancel()
            try:
                await self.observer
            except asyncio.CancelledError:
                pass
            except Exception:
                errors = True
        return not errors
