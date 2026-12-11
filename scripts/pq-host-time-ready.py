#!/usr/bin/env python3
"""Optional host bootstrap helper. Root-only; no clock or application changes.
Install only through the reviewed deployment module. Apps mount the directory
read-only and validate this boot-bound marker before opening their PQ runtime.
"""
import json
import fcntl
import os
import re
import secrets
import stat
import subprocess
import sys
import time

DIRECTORY = '/run/pq-host-time'
TARGET = DIRECTORY + '/ready.json'

class NotReady(Exception):
    pass

def sample():
    with open('/proc/sys/kernel/random/boot_id', encoding='ascii') as source:
        boot = source.read().strip()
    with open('/proc/uptime', encoding='ascii') as source:
        uptime = source.read().split()[0]
    with open('/sys/class/rtc/rtc0/since_epoch', encoding='ascii') as source:
        rtc = source.read().strip()
    if not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', boot) or not re.fullmatch(r'\d+\.\d{2}', uptime) or not rtc.isdigit():
        raise NotReady('host_time_sample_invalid')
    return {'bootId': boot, 'monotonicMs': round(float(uptime) * 1000),
            'wallTimeMs': time.time_ns() // 1000000, 'rtcTimeMs': int(rtc) * 1000}

def same_boot_ready(marker, observed):
    expected = {'version', 'bootId', 'monotonicMs', 'wallTimeMs', 'source', 'maxCorrectionMs', 'maxSkewPpm'}
    if not isinstance(marker, dict) or set(marker) != expected or type(marker['version']) is not int or marker['version'] != 1 or marker['source'] != 'chrony-waitsync' or marker['maxCorrectionMs'] != 10 or marker['maxSkewPpm'] != 100:
        raise NotReady('host_time_marker_invalid')
    if not isinstance(marker['bootId'], str) or not re.fullmatch(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}', marker['bootId']):
        raise NotReady('host_time_marker_invalid')
    if any(type(marker[name]) is not int or marker[name] < 0 for name in ['monotonicMs', 'wallTimeMs']):
        raise NotReady('host_time_marker_invalid')
    elapsed = observed['monotonicMs'] - marker['monotonicMs']
    return marker['bootId'] == observed['bootId'] and elapsed >= 0 and abs((observed['wallTimeMs'] - marker['wallTimeMs']) - elapsed) <= 2000 and abs(observed['wallTimeMs'] - observed['rtcTimeMs']) <= 10000

def synchronized(run=subprocess.run):
    env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
    waited = run(['/usr/bin/chronyc', '-n', 'waitsync', '60', '0.01', '100', '1'], env=env, capture_output=True, timeout=65, check=False)
    if waited.returncode:
        raise NotReady('host_time_not_synchronized')
    tracked = run(['/usr/bin/chronyc', '-n', 'tracking'], env=env, capture_output=True, timeout=5, check=False)
    if tracked.returncode or len(tracked.stdout) > 8192:
        raise NotReady('host_time_not_synchronized')
    text = tracked.stdout.decode('ascii', errors='strict')
    reference = re.search(r'^Reference ID\s*:\s*([0-9A-Fa-f]{8})\b', text, re.M)
    leap = re.search(r'^Leap status\s*:\s*Normal\s*$', text, re.M)
    if not reference or reference.group(1).upper() == '7F7F0101' or not leap:
        raise NotReady('host_time_not_synchronized')

def read_existing():
    try:
        fd = os.open(TARGET, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o444 or not 0 < before.st_size <= 2048:
            raise NotReady('host_time_marker_permissions')
        raw = os.read(fd, 2049)
        after, named = os.fstat(fd), os.lstat(TARGET)
        fields = lambda value: (value.st_dev, value.st_ino, value.st_size, value.st_uid, value.st_mode, value.st_nlink, value.st_mtime_ns, value.st_ctime_ns)
        if len(raw) != before.st_size or fields(before) != fields(after) or fields(before) != fields(named):
            raise NotReady('host_time_marker_changed')
        value = json.loads(raw)
        if (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode() != raw:
            raise NotReady('host_time_marker_invalid')
        return value
    finally:
        os.close(fd)

def _publish_locked(repair=False, sample_clock=sample, wait=synchronized):
    if os.geteuid() != 0:
        raise NotReady('host_time_root_required')
    try:
        os.mkdir(DIRECTORY, 0o755)
    except FileExistsError:
        pass
    directory = os.lstat(DIRECTORY)
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o022 or os.path.realpath(DIRECTORY) != DIRECTORY:
        raise NotReady('host_time_marker_permissions')
    old = read_existing()
    if old is not None and not repair:
        if same_boot_ready(old, sample_clock()):
            return {'status': 'already_ready', 'bootId': old['bootId']}
        raise NotReady('host_time_operator_repair_required')
    wait()
    observed = sample_clock()
    if abs(observed['wallTimeMs'] - observed['rtcTimeMs']) > 10000:
        raise NotReady('host_time_rtc_unconfirmed')
    marker = {'version': 1, 'bootId': observed['bootId'], 'monotonicMs': observed['monotonicMs'], 'wallTimeMs': observed['wallTimeMs'],
              'source': 'chrony-waitsync', 'maxCorrectionMs': 10, 'maxSkewPpm': 100}
    raw = (json.dumps(marker, sort_keys=True, separators=(',', ':')) + '\n').encode()
    temporary = DIRECTORY + '/.ready-' + secrets.token_hex(16) + '.tmp'
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444)
    try:
        os.fchmod(fd, 0o444)
        with os.fdopen(fd, 'wb', closefd=False) as target:
            target.write(raw)
            target.flush()
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, TARGET)
    parent = os.open(DIRECTORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(parent)
    finally:
        os.close(parent)
    if read_existing() != marker:
        raise NotReady('host_time_marker_changed')
    return {'status': 'ready', 'bootId': marker['bootId']}

def publish(repair=False, sample_clock=sample, wait=synchronized):
    if os.geteuid() != 0:
        raise NotReady('host_time_root_required')
    try:
        os.mkdir(DIRECTORY, 0o755)
    except FileExistsError:
        pass
    directory = os.lstat(DIRECTORY)
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != 0 or directory.st_mode & 0o022 or os.path.realpath(DIRECTORY) != DIRECTORY:
        raise NotReady('host_time_marker_permissions')
    lock_name = DIRECTORY + '/publisher.lock'
    fd = os.open(lock_name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        opened, named = os.fstat(fd), os.lstat(lock_name)
        if not stat.S_ISREG(opened.st_mode) or opened.st_uid != 0 or opened.st_nlink != 1 or stat.S_IMODE(opened.st_mode) != 0o600 or opened.st_size != 0 or (opened.st_dev, opened.st_ino) != (named.st_dev, named.st_ino):
            raise NotReady('host_time_marker_permissions')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise NotReady('host_time_publisher_busy') from None
        return _publish_locked(repair, sample_clock, wait)
    finally:
        os.close(fd)

def main(argv):
    repair = argv == ['--replace-after-clock-repair', '--business-quiesced']
    if argv and not repair:
        raise NotReady('host_time_arguments_invalid')
    return publish(repair)

if __name__ == '__main__':
    try:
        print(json.dumps({'ok': True, **main(sys.argv[1:])}, separators=(',', ':')))
    except Exception as error:
        code = str(error) if isinstance(error, NotReady) else 'host_time_unavailable'
        print(json.dumps({'ok': False, 'error': code}, separators=(',', ':')))
        # Retry only incomplete synchronization, never a malformed marker or
        # same-boot clock repair. Apps remain closed while the marker is absent.
        sys.exit(75 if code in {'host_time_not_synchronized', 'host_time_rtc_unconfirmed'} else 1)
