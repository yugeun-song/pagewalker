#!/usr/bin/env python3
"""Boot the pagewalker self-test in an isolated QEMU guest."""

import argparse
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path

MACHINES = {
    'x86_64': ('q35', 'ttyS0', 'max'),
    'aarch64': ('virt', 'ttyAMA0', 'max'),
    'riscv64': ('virt', 'ttyS0', 'rv64'),
}


class RunInterrupted(Exception):
    pass


def stop_run(signum, _frame):
    raise RunInterrupted(signum)


def positive(text):
    value = int(text, 0)
    if value < 1:
        raise argparse.ArgumentTypeError('expected a positive integer')
    return value


def create_initramfs(args, directory):
    files = {'init': args.selftest, 'pagewalker.ko': args.module}
    if args.fixture is not None:
        files['pagewalker_fixture.ko'] = args.fixture
    if args.cli is not None:
        files['pagewalkerctl'] = args.cli

    guest = directory / 'root'
    guest.mkdir()
    for name, source in files.items():
        path = guest / name
        shutil.copyfile(source, path)
        path.chmod(0o644 if name.endswith('.ko') else 0o755)

    archive = directory / 'initramfs.cpio'
    with archive.open('wb') as output:
        subprocess.run(
            ['cpio', '--quiet', '-o', '-H', 'newc'],
            cwd=guest,
            input='\n'.join(files) + '\n',
            text=True,
            stdout=output,
            check=True,
        )
    return archive


def run_guest(args, archive):
    machine, console, cpu = MACHINES[args.arch]
    if args.accel == 'kvm':
        cpu = 'host'
    if args.cpu is not None:
        cpu = args.cpu

    params = [
        f'console={console}',
        'rdinit=/init',
        'quiet',
        'oops=panic',
        'panic_on_warn=1',
        'panic=-1',
        f'PW_SEED={args.seed}',
        f'PW_ITERATIONS={args.iterations}',
    ]
    devices = []
    if args.fixture is not None:
        params.extend(('PW_REQUIRE_FIXTURES=1', 'no_hash_pointers'))
        devices = ['-device', 'pci-testdev', '-device', 'nvme,serial=pagewalker-test']
    if args.cli is not None:
        params.append('PW_CHECK_CLI=1')
    params.extend(args.append)

    command = [
        f'qemu-system-{args.arch}',
        '-no-user-config',
        '-M',
        machine,
        '-accel',
        args.accel,
        '-cpu',
        cpu,
        '-smp',
        str(args.cpus),
        '-m',
        str(args.memory),
        '-kernel',
        str(args.kernel.resolve()),
        '-initrd',
        str(archive),
        '-append',
        ' '.join(params),
        '-display',
        'none',
        '-serial',
        'stdio',
        '-monitor',
        'none',
        '-nic',
        'none',
        '-no-reboot',
        *devices,
    ]
    with subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        text=True,
        errors='replace',
    ) as guest:
        try:
            print(f'=> QEMU {args.arch}/{args.accel}, PID {guest.pid}', flush=True)
            log, _ = guest.communicate(timeout=args.timeout)
        except subprocess.TimeoutExpired:
            guest.kill()
            log, _ = guest.communicate()
            print(log, end='', flush=True)
            print(f'VM test timed out after {args.timeout} seconds', file=sys.stderr)
            return 1
        except BaseException:
            guest.kill()
            raise

    print(log, end='', flush=True)
    if guest.returncode != 0 or 'SELFTEST: ALL PASS' not in log or 'Kernel panic' in log:
        return 1
    if args.expect_level is not None and not re.search(
        rf'^  paging +: {args.expect_level}-level,', log, re.MULTILINE
    ):
        print(f'Guest did not use {args.expect_level}-level paging', file=sys.stderr)
        return 1
    for name in args.require_case:
        if not re.search(rf'^CASE[ \t]+{re.escape(name)}[ \t]+PASS\b', log, re.MULTILINE):
            print(f'Required case did not pass: {name}', file=sys.stderr)
            return 1
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True, help='guest Linux boot image')
    parser.add_argument('--module', type=Path, required=True, help='matching pagewalker.ko')
    parser.add_argument('--selftest', type=Path, required=True, help='static guest selftest')
    parser.add_argument(
        '--fixture', type=Path, help='matching pagewalker_fixture.ko (require PCI tests)'
    )
    parser.add_argument(
        '--cli', type=Path, help='static guest pagewalkerctl for fixture output checks'
    )
    parser.add_argument('--arch', choices=MACHINES, default=platform.machine())
    parser.add_argument('--accel', choices=('tcg', 'kvm'), default='tcg')
    parser.add_argument('--cpu', help='override the QEMU CPU model and features')
    parser.add_argument('--cpus', type=positive, default=min(4, os.cpu_count() or 1))
    parser.add_argument('--memory', type=positive, default=2048, help='guest RAM in MiB')
    parser.add_argument('--seed', type=positive, default=0xD1B54A32D192ED03)
    parser.add_argument('--iterations', type=positive, default=1536)
    parser.add_argument('--timeout', type=positive, default=180, help='seconds per guest boot')
    parser.add_argument('--append', default=[], action='append', help='extra guest kernel argument')
    parser.add_argument('--expect-level', type=int, choices=(3, 4, 5))
    parser.add_argument(
        '--require-case', default=[], action='append', help='require named case to pass'
    )
    args = parser.parse_args()

    if args.arch not in MACHINES:
        parser.error('set --arch to a supported guest architecture')
    if args.seed >= 1 << 64 or args.iterations > 1_000_000:
        parser.error('--seed must fit in 64 bits and --iterations must be at most 1000000')
    if args.cli is not None and args.fixture is None:
        parser.error('--cli requires --fixture')

    signal.signal(signal.SIGINT, stop_run)
    signal.signal(signal.SIGTERM, stop_run)
    try:
        scratch = Path('/dev/shm')
        if not scratch.is_dir() or not os.access(scratch, os.W_OK):
            scratch = None
        with tempfile.TemporaryDirectory(prefix='pagewalker-vm-', dir=scratch) as directory:
            return run_guest(args, create_initramfs(args, Path(directory)))
    except (OSError, subprocess.CalledProcessError) as error:
        print(f'VM test setup failed: {error}', file=sys.stderr)
        return 1
    except RunInterrupted as stopped:
        return 128 + stopped.args[0]


if __name__ == '__main__':
    sys.exit(main())
