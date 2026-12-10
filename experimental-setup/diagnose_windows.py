"""TEMPORARY Windows CI diagnostic. Reveals the inner causes hidden behind the
redacted SELECTIVE_CAPTURE_REJECTED code and the TemporaryDirectory cleanup
PermissionError (WinError 32) seen in the experimental test run. Not product code.
Run: python diagnose_windows.py
"""
import contextlib
import gc
import platform
import shutil
import sqlite3
import sys
import tempfile
import time
import traceback
import unittest
from pathlib import Path

print('PLATFORM:', platform.platform())
print('PYTHON:', sys.version)
print('CWD:', Path.cwd())

import backup_format as fmt
import selective_device
import experimental_stage as stage
import test_experimental_setup as T


def attempt(label, fn):
    try:
        result = fn()
        print('ATTEMPT', label, ': OK', '' if result is None else repr(result)[:120])
    except Exception as exc:
        print('ATTEMPT', label, ': RAISED', type(exc).__name__, 'code=', getattr(exc, 'code', None), 'msg=', str(exc)[:300])
        traceback.print_exc()


def three_open_modes(db_path):
    def plain():
        with contextlib.closing(sqlite3.connect(db_path)) as db:
            rows = db.execute('PRAGMA integrity_check').fetchall()
        return rows
    def uri_ro():
        with contextlib.closing(sqlite3.connect(db_path.resolve().as_uri() + '?mode=ro', uri=True)) as db:
            rows = db.execute('PRAGMA integrity_check').fetchall()
        return rows
    def uri_ro_immutable():
        with contextlib.closing(sqlite3.connect(db_path.resolve().as_uri() + '?mode=ro&immutable=1', uri=True)) as db:
            rows = db.execute('PRAGMA integrity_check').fetchall()
        return rows
    attempt('open plain', plain)
    attempt('open uri mode=ro', uri_ro)
    attempt('open uri mode=ro immutable=1', uri_ro_immutable)


print('=== 1. fixture built by write_capture (writer ctx manager exits, no explicit close) ===')
tmp = tempfile.mkdtemp()
source = T.write_capture(tmp)
print('writer connection object still referenced after write_capture returns?', end=' ')
# Count live sqlite connections via gc to see whether the writer was freed.
conns = [o for o in gc.get_objects() if isinstance(o, sqlite3.Connection)]
print('live sqlite3.Connection objects:', len(conns))
attempt('validate_selective (fixture as tests build it)', lambda: selective_device.validate_selective(source, T.SERIAL, expected_cloud=T.CLOUD))
three_open_modes(Path(source) / 'Manifest.db')
attempt('immediate rmtree of fixture tree', lambda: shutil.rmtree(tmp))
gc.collect()
attempt('rmtree after gc.collect()', lambda: shutil.rmtree(tmp, ignore_errors=False) if Path(tmp).exists() else 'already gone')
shutil.rmtree(tmp, ignore_errors=True)

print('=== 2. retry/transience check on a fresh fixture ===')
tmp = tempfile.mkdtemp()
source = T.write_capture(tmp)
for i in range(6):
    try:
        selective_device.validate_selective(source, T.SERIAL, expected_cloud=T.CLOUD)
        print('validate attempt', i, ': OK')
        break
    except Exception as exc:
        print('validate attempt', i, ':', type(exc).__name__, getattr(exc, 'code', None), str(exc)[:200])
        time.sleep(0.5)
for i in range(6):
    try:
        shutil.rmtree(tmp)
        print('rmtree attempt', i, ': OK')
        break
    except Exception as exc:
        print('rmtree attempt', i, ':', type(exc).__name__, str(exc)[:200])
        gc.collect()
        time.sleep(0.5)
shutil.rmtree(tmp, ignore_errors=True)

print('=== 3. spy on validate_selective during the real test suite ===')
orig_validate = selective_device.validate_selective


def spy(*args, **kwargs):
    try:
        return orig_validate(*args, **kwargs)
    except Exception as exc:
        print('SPY validate_selective raised:', type(exc).__name__, 'code=', getattr(exc, 'code', None), 'msg=', str(exc)[:300])
        raise


selective_device.validate_selective = spy
suite = unittest.TestLoader().loadTestsFromName('test_experimental_setup')
result = unittest.TextTestRunner(verbosity=1).run(suite)
print('SUITE RESULT: ran', result.testsRun, 'failures', len(result.failures), 'errors', len(result.errors))
print('DIAGNOSTIC COMPLETE')
