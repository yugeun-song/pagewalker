#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
import argparse
import glob
import hashlib
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile

SYMVERS = re.compile(r'0x[0-9a-f]{8}\t\S+\t\S+\t\S+')
TARGETS = ('vmlinux', 'scripts/mod/empty.o')
ENV = {k: v for k, v in os.environ.items() if k not in ('MAKEFLAGS', 'MAKELEVEL', 'MFLAGS')}
MISSING_KCONFIG = re.compile(r'can.t open file "([^"]+)"')
STAND_IN_LIMIT = 200
MAKE_VARIABLES = ('ARCH', 'CROSS_COMPILE', 'LLVM', 'CC', 'LD')


def fail(tree, why):
    print(f'{tree} is not a usable kernel tree: {why}')
    sys.exit(1)


def stop(why):
    print(why, file=sys.stderr)
    sys.exit(1)


def read(path, limit=1 << 20):
    try:
        with open(path, errors='replace') as f:
            return f.read(limit)
    except OSError:
        return None


def run(*argv):
    try:
        done = subprocess.run(
            argv, capture_output=True, text=True, timeout=120, env=ENV, cwd=tempfile.gettempdir()
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return done.stdout.strip() if done.returncode == 0 else None


def elf(path):
    try:
        with open(path, 'rb') as f:
            head = f.read(20)
    except OSError:
        return None
    if len(head) < 20 or head[:4] != b'\x7fELF' or head[4] not in (1, 2) or head[5] not in (1, 2):
        return None
    machine = struct.unpack('<H' if head[5] == 1 else '>H', head[18:20])[0]
    endian = 'le' if head[5] == 1 else 'be'
    return f'{32 * head[4]}-{endian}-{machine}'


def machine(path):
    m = re.search(r'Machine:\s+(.+)', run('readelf', '-h', path) or '')
    return m.group(1).strip() if m else 'an unknown machine'


def settings(text):
    return {k: v.strip('"') for k, v in re.findall(r'^(CONFIG_\w+)=(.*)$', text or '', re.M)}


def kernelversion(tree, src, minimum):
    head = read(os.path.join(src, 'Makefile'), 4096) or ''
    keys = dict(
        re.findall(r'^(VERSION|PATCHLEVEL|SUBLEVEL|EXTRAVERSION) =[ \t]*(\S*)[ \t]*$', head, re.M)
    )
    nums = [keys.get(k, '') for k in ('VERSION', 'PATCHLEVEL', 'SUBLEVEL')]
    if not all(n.isdigit() for n in nums):
        fail(tree, "its Makefile does not define the kernel's VERSION, PATCHLEVEL and SUBLEVEL")
    found = '.'.join(nums) + keys.get('EXTRAVERSION', '')
    if (int(nums[0]), int(nums[1])) < minimum:
        fail(tree, f'kernel {found} is older than the minimum version {minimum[0]}.{minimum[1]}')
    return found


def srcarch(src, arch):
    top = read(os.path.join(src, 'Makefile')) or ''
    alias = dict(re.findall(r'^ifeq \(\$\(ARCH\),(\w+)\)\s*\n\s*SRCARCH\s*:=\s*(\w+)', top, re.M))
    return alias.get(arch, arch)


def subarch(src):
    text = (read(os.path.join(src, 'scripts/subarch.include')) or '').replace('\\\n', ' ')
    m = re.search(r'^SUBARCH := \$\(shell (.+)\)\s*$', text, re.M)
    return run('sh', '-c', m.group(1).replace('$$', '$')) if m else None


def reference(tree):
    present = [p for p in TARGETS if os.path.exists(os.path.join(tree, p))]
    kinds = {p: elf(os.path.join(tree, p)) for p in present}
    broken = [p for p, k in kinds.items() if k is None]
    if broken:
        fail(tree, f'{" and ".join(broken)} is not an ELF file')
    if len(set(kinds.values())) > 1:
        fail(tree, f'{" and ".join(present)} were built for different targets')
    return next(iter(kinds.values()), 'none')


def symbols(tree):
    for name, kind in (('Module.symvers', 'module'), ('vmlinux.symvers', 'vmlinux')):
        path = os.path.join(tree, name)
        if os.path.exists(path):
            if not SYMVERS.match(read(path, 4096) or ''):
                fail(tree, f'{name} is not a symbol version list')
            return kind
    return 'none'


def prepared(tree, src, found):
    release = (read(os.path.join(tree, 'include/config/kernel.release')) or '').strip()
    if not release.startswith(found):
        fail(
            tree,
            f'include/config/kernel.release holds {release or "nothing"}, the source is {found}',
        )
    conf = settings(read(os.path.join(tree, 'include/config/auto.conf')))
    if conf.get('CONFIG_MODULES') != 'y':
        fail(tree, 'its configuration does not enable CONFIG_MODULES')
    if '#define CONFIG_MODULES 1' not in (
        read(os.path.join(tree, 'include/generated/autoconf.h')) or ''
    ):
        fail(tree, 'include/generated/autoconf.h does not enable CONFIG_MODULES')
    for tool in ('scripts/basic/fixdep', 'scripts/mod/modpost'):
        path = os.path.join(tree, tool)
        if not (os.access(path, os.X_OK) and elf(path)):
            fail(tree, f'{tool} is not a built program')
    arches = sorted(
        p.split(os.sep)[-3] for p in glob.glob(os.path.join(tree, 'arch/*/include/generated'))
    )
    if len(arches) != 1:
        fail(tree, f'it has generated headers for {len(arches)} architectures instead of one')
    read_by_kconfig = set(
        re.findall(
            r'^\s*arch/([^/\s]+)/Kconfig',
            read(os.path.join(tree, 'include/config/auto.conf.cmd')) or '',
            re.M,
        )
    )
    if read_by_kconfig and arches[0] not in read_by_kconfig:
        fail(tree, f'arch/{arches[0]} is generated, but kconfig read arch/{min(read_by_kconfig)}')
    for header in ('include/linux/module.h', 'include/linux/kconfig.h'):
        if not os.path.isfile(os.path.join(src, header)):
            fail(tree, f'{header} is missing')
    return ['kind=prepared', f'release={release}', f'symvers={symbols(tree)}'], conf, arches[0]


def configured(tree, found, want):
    text = read(os.path.join(tree, '.config')) or ''
    head = re.search(r'^# Linux/(\S+) (\S+) Kernel Configuration$', text, re.M)
    if head and head.group(2) != found:
        fail(tree, f'.config was made for {head.group(2)}, the source is {found}')
    if not head and not want:
        fail(tree, '.config does not say which ARCH it was made for; pass ARCH=')
    conf = settings(text)
    if conf.get('CONFIG_MODULES') != 'y':
        fail(tree, 'its .config does not enable CONFIG_MODULES')
    return ['kind=configured', 'symvers=none'], conf, head.group(1) if head else want


def toolchain(tree, src, conf, arch, given):
    if any(given.values()):
        return {k: v for k, v in given.items() if v and (k != 'llvm' or v != '0')}, []
    if conf.get('CONFIG_CC_IS_CLANG') == 'y':
        major = int(conf.get('CONFIG_CLANG_VERSION') or 0) // 10000
        tools = (
            'clang',
            'ld.lld',
            'llvm-ar',
            'llvm-nm',
            'llvm-objcopy',
            'llvm-objdump',
            'llvm-readelf',
            'llvm-strip',
        )
        if major and all(shutil.which(f'{t}-{major}') for t in tools):
            return {'llvm': f'-{major}'}, []
        if all(shutil.which(t) for t in tools):
            return {'llvm': '1'}, []
        fail(tree, 'it was built with clang, and the LLVM tools kbuild needs are not installed')
    name = (conf.get('CONFIG_CC_VERSION_TEXT') or 'gcc').split()[0]
    m = re.fullmatch(r'(.*?)gcc(-[\d.]+)?', name)
    if not m:
        fail(tree, f'it was built with {name}, which is neither gcc nor clang')
    prefix = m.group(1)
    if m.group(2) and shutil.which(name):
        return {'cross': prefix, 'cc': name}, []
    if shutil.which(prefix + 'gcc'):
        return {'cross': prefix}, [f'{name}:{prefix}gcc'] if m.group(2) else []
    if prefix and arch == subarch(src) and shutil.which('gcc'):
        return {}, [f'{name}:gcc']
    fail(tree, f'it was built with {name}, and neither it nor {prefix}gcc is installed')


def tool_commands(tc):
    llvm = tc.get('llvm', '')
    prefix = llvm if llvm.endswith('/') else ''
    suffix = llvm if llvm.startswith('-') else ''
    cc = tc.get('cc') or (f'{prefix}clang{suffix}' if llvm else tc.get('cross', '') + 'gcc')
    ld = tc.get('ld') or (f'{prefix}ld.lld{suffix}' if llvm else tc.get('cross', '') + 'ld')
    return cc, ld


def verify_toolchain(tree, src, tc, arch):
    cc, ld = tool_commands(tc)
    try:
        cc_words = shlex.split(cc)
        ld_words = shlex.split(ld)
    except ValueError as error:
        fail(tree, f"invalid toolchain command: {error}")
    if not cc_words or not shutil.which(cc_words[0]):
        fail(tree, f'C compiler {cc!r} was not found. Select CC=, CROSS_COMPILE= or LLVM=')
    if not ld_words or not shutil.which(ld_words[0]):
        fail(tree, f'linker {ld!r} was not found. Install it or set LD=')
    if run('sh', os.path.join(src, 'scripts', 'ld-version.sh'), *ld_words) is None:
        fail(tree, f'{ld} did not pass the Kbuild linker check')
    family = run('sh', os.path.join(src, 'scripts', 'cc-version.sh'), *cc_words)
    if not family or family.split()[0] not in ('GCC', 'Clang'):
        fail(tree, f'{cc} did not pass the Kbuild compiler check')
    if family.startswith('GCC '):
        triple = run(*cc_words, '-dumpmachine')
        if not triple or not re.search(r'(?:^|-)linux(?:-|$)', triple):
            fail(tree, f'{cc} reports {triple or "no target triple"} instead of a Linux target')
        machine = triple.split('-')[0]
        known = {
            'x86': r'(?:x86_64|amd64|i[3-6]86)',
            'arm64': r'(?:aarch64(?:_be)?|arm64)',
            'riscv': r'riscv(?:32|64)',
        }
        if arch in known and not re.fullmatch(known[arch], machine):
            fail(tree, f'Kbuild needs ARCH={arch}, but {cc} targets {triple}')


def tool_versions(src, conf, tc):
    cc, ld = tool_commands(tc)
    family = (
        'CONFIG_CLANG_VERSION' if conf.get('CONFIG_CC_IS_CLANG') == 'y' else 'CONFIG_GCC_VERSION'
    )
    linker = 'CONFIG_LLD_VERSION' if conf.get('CONFIG_LD_IS_LLD') == 'y' else 'CONFIG_LD_VERSION'
    checks = [('cc', 'cc-version.sh', cc, family), ('ld', 'ld-version.sh', ld, linker)]
    if (conf.get('CONFIG_PAHOLE_VERSION') or '0') != '0':
        checks.append(('pahole', 'pahole-version.sh', 'pahole', 'CONFIG_PAHOLE_VERSION'))
    if conf.get('CONFIG_RUST') == 'y':
        checks.append(('rustc', 'rustc-version.sh', 'rustc', 'CONFIG_RUSTC_VERSION'))
    differs = []
    compiler = "unknown"
    for name, script, tool, key in checks:
        out = run('sh', os.path.join(src, 'scripts', script), *shlex.split(tool))
        if name == "cc" and out:
            compiler = out.split()[0].lower()
        host = out.split()[-1] if out else 'none'
        if host != conf.get(key):
            differs.append(f'{name}:{conf.get(key) or "none"}>{host}')
    return differs, compiler


def check(opts):
    tree = os.path.realpath(opts.tree)
    if not os.path.isdir(tree):
        fail(tree, 'no such directory')
    src = os.path.join(tree, 'source') if os.path.isdir(os.path.join(tree, 'source')) else tree
    found = kernelversion(tree, src, tuple(map(int, opts.min_version.split('.'))))
    if not all(
        os.path.isfile(os.path.join(src, 'scripts', f))
        for f in ('Kbuild.include', 'Makefile.build')
    ):
        fail(tree, 'it lacks kbuild (scripts/Kbuild.include, scripts/Makefile.build)')
    if os.path.exists(os.path.join(tree, 'include/config/kernel.release')):
        info, conf, arch = prepared(tree, src, found)
    elif os.path.exists(os.path.join(tree, '.config')):
        info, conf, arch = configured(tree, found, opts.arch)
    else:
        fail(
            tree, 'it is kernel source that was never configured; configure it in place or with O='
        )
    if opts.llvm and not (
        opts.llvm in ('0', '1') or opts.llvm.startswith('-') or opts.llvm.endswith('/')
    ):
        fail(
            tree,
            f"invalid LLVM value '{opts.llvm}' (expected 0, 1, -<version>, or <dir>/)",
        )
    base = srcarch(src, arch)
    if opts.arch and srcarch(src, opts.arch) != base:
        fail(tree, f'it is configured for {arch}, but ARCH={opts.arch}')
    if opts.supported_arches:
        allowed = [a.strip() for a in opts.supported_arches.split(',') if a.strip()]
        if base not in allowed:
            fail(tree, f'architecture {base} is not supported (supported: {", ".join(allowed)})')
    if opts.require_64bit and conf.get('CONFIG_64BIT') != 'y':
        fail(tree, 'its configuration does not enable CONFIG_64BIT (64-bit kernel required)')
    if not os.path.isfile(os.path.join(src, 'arch', base, 'Makefile')):
        fail(tree, f'arch/{base}/Makefile is missing')
    ref = reference(tree)
    if opts.release and 'kind=prepared' in info and f'release={opts.release}' not in info:
        fail(tree, f'it was built as {info[1]}, not release={opts.release}')
    if opts.elf not in ('', 'none', ref):
        fail(
            tree,
            f"its vmlinux is {machine(os.path.join(tree, 'vmlinux'))}, not the original's target",
        )
    given = {'cross': opts.cross, 'llvm': opts.llvm, 'cc': opts.cc}
    tc, fallback = toolchain(tree, src, conf, base, given)
    if opts.ld:
        tc['ld'] = opts.ld
    is_64_bit = conf.get("CONFIG_64BIT") == "y"
    artifact_arch = {
        "x86": "x86_64" if is_64_bit else "i386",
        "arm64": "aarch64",
        "riscv": "riscv64" if is_64_bit else "riscv32",
    }.get(base, base)
    if opts.native:
        system = os.uname()
        host_arch = {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(system.machine, system.machine)
        if system.sysname != 'Linux' or artifact_arch != host_arch:
            fail(tree, f'target is {artifact_arch}-linux and host is {host_arch}-{system.sysname.lower()}')
    verify_toolchain(tree, src, tc, base)
    differs, compiler = tool_versions(src, conf, tc)
    digest = hashlib.sha1(
        tree.encode() + b'\0' + (read(os.path.join(tree, '.config')) or '').encode()
    )
    info += [
        f'version={found}',
        f'arch={opts.arch or arch}',
        f'srcarch={base}',
        f'artifactarch={artifact_arch}',
        f'compiler={compiler}',
        f'src={src}',
        f'id={found}-{base}-{digest.hexdigest()[:8]}',
        f'elf={ref}',
    ]
    if all(os.path.isfile(os.path.join(src, d, 'Makefile')) for d in ('init', 'kernel')):
        info.append('sources=1')
    if src != tree and not os.path.exists(os.path.join(src, '.config')):
        info.append('clean=1')
    info += [f'{k}={v}' for k, v in tc.items()]
    info += [f'fallback={",".join(fallback)}'] if fallback else []
    info += [f'tools={",".join(differs)}'] if differs else []
    if compiler in ('gcc', 'clang') and compiler != compiler_family(conf):
        # The tree hands flags for its own compiler to every module, so another
        # compiler needs a configuration made for it: a reconfigured copy of a
        # prepared tree (see retarget), or vmlinux built from an adjusted .config.
        info.append('retarget=1')
    print(' '.join(info))


def check_elf(opts):
    kdir = os.path.realpath(opts.kdir)
    ref = reference(kdir)
    if ref == 'none':
        print(f'{opts.file}: {kdir} has no vmlinux or scripts/mod/empty.o to compare against')
        return
    got = elf(opts.file)
    if got != ref:
        target = next(
            os.path.join(kdir, p) for p in TARGETS if os.path.exists(os.path.join(kdir, p))
        )
        print(
            f'{opts.file} is built for {machine(opts.file)} ({got}), but {kdir} targets '
            f'{machine(target)} ({ref})'
        )
        sys.exit(1)


def compiler_family(conf):
    return 'clang' if conf.get('CONFIG_CC_IS_CLANG') == 'y' else 'gcc'


def compiler_name(conf):
    family = compiler_family(conf)
    key = 'CONFIG_CLANG_VERSION' if family == 'clang' else 'CONFIG_GCC_VERSION'
    code = int(conf.get(key) or 0)
    return f'{family} {code // 10000}.{code // 100 % 100}.{code % 100}' if code else family


def shown(path):
    here = os.getcwd()
    return os.path.relpath(path, here) if path.startswith(here + os.sep) else path


def configure_copy(copy, assignments, src):
    # A tree built with O= names its own directory in its Makefile. make runs
    # in its sources with O= set to the copy instead, which writes the copy a
    # Makefile that names the copy.
    make = ['make', '-C', src, f'O={copy}'] if src else ['make', '-C', copy]
    make += assignments
    # Distribution header packages drop the Kconfig files of other architectures,
    # but kconfig opens every source line, even one inside "if ARM". Empty
    # stand-ins for those files leave this architecture's configuration as it is.
    # kconfig reads them from the sources, so a tree built with O= gets none.
    stand_ins = 0
    while True:
        done = subprocess.run([*make, 'olddefconfig'], capture_output=True, text=True, env=ENV)
        if done.returncode == 0:
            break
        output = (done.stdout + done.stderr).strip()
        missing = MISSING_KCONFIG.search(output)
        if not missing or src or stand_ins == STAND_IN_LIMIT:
            stop(f'kconfig failed in {copy}:\n{output[-2000:]}')
        path = os.path.realpath(os.path.join(copy, missing.group(1)))
        if not path.startswith(copy + os.sep) or os.path.exists(path):
            stop(f'kconfig cannot open {missing.group(1)} in {copy}')
        os.makedirs(os.path.dirname(path), exist_ok=True)
        open(path, 'w').close()
        stand_ins += 1
    done = subprocess.run([*make, 'syncconfig'], capture_output=True, text=True, env=ENV)
    if done.returncode != 0:
        stop(f'syncconfig failed in {copy}:\n{(done.stdout + done.stderr).strip()[-2000:]}')
    return stand_ins


def keep_gcc_plugins_off(copy):
    # A configuration made for clang never chose gcc plugins, and a tree that
    # clang prepared has neither the plugins nor generated/gcc-plugins.h, which
    # every object includes once they are on. olddefconfig would turn them on
    # by default, so the copy keeps them off, as the configuration had them.
    path = os.path.join(copy, '.config')
    if not re.search(r'^CONFIG_GCC_PLUGINS=y$', read(path) or '', re.M):
        with open(path, 'a') as f:
            f.write('# CONFIG_GCC_PLUGINS is not set\n')


def output_directory(copy):
    makefile = read(os.path.join(copy, 'Makefile')) or ''
    m = re.search(r'^export KBUILD_OUTPUT = (.+)$', makefile, re.M)
    return os.path.realpath(m.group(1)) if m else copy


def make_copy(tree, copy, stamp, assignments, family, src):
    if os.path.islink(copy) or (os.path.exists(copy) and not os.path.isdir(copy)):
        stop(f'{copy} is not a directory; remove it to continue')
    if os.path.isdir(copy):
        if not os.path.isfile(stamp) and os.listdir(copy):
            stop(f'{copy} holds files that retarget did not write; remove it to continue')
        shutil.rmtree(copy)
    print(f'=> kernel tree: reconfiguring a copy of {tree} for {family} in {shown(copy)}/')
    os.makedirs(copy)
    with open(stamp, 'w') as f:
        f.write('incomplete\n')
    done = subprocess.run(
        ['cp', '-a', '--reflink=auto', tree + '/.', copy], capture_output=True, text=True
    )
    if done.returncode != 0:
        stop(f'copying {tree} to {copy} failed: {done.stderr.strip()}')
    if family == 'gcc':
        keep_gcc_plugins_off(copy)
    stand_ins = configure_copy(copy, assignments, src)
    if output_directory(copy) != copy:
        stop(f'{copy}/Makefile still builds in {output_directory(copy)}')
    if stand_ins:
        print(f'=> kernel tree: empty stand-ins replace {stand_ins} Kconfig files {tree} lacks')
    got = compiler_family(settings(read(os.path.join(copy, '.config'))))
    if got != family:
        stop(f'{copy} was configured for {got}, not {family}')


def retarget(opts):
    tree = os.path.realpath(opts.tree)
    copy = os.path.realpath(opts.copy)
    if os.path.commonpath([tree, copy]) in (tree, copy):
        stop(f'the kernel tree {tree} and its copy {copy} must not contain each other')
    # A tree built with O= keeps its sources, scripts included, in source/.
    sources = os.path.join(tree, 'source')
    src = os.path.realpath(sources) if os.path.isdir(sources) else None
    values = {}
    for assignment in opts.assignments:
        name, equals, value = assignment.partition('=')
        if not equals or name not in MAKE_VARIABLES:
            stop(
                f'unexpected argument {assignment!r}; expected NAME=value for one of '
                f'{", ".join(MAKE_VARIABLES)}'
            )
        values[name] = value
    given = {
        'cross': values.get('CROSS_COMPILE', ''),
        'llvm': values.get('LLVM', ''),
        'cc': values.get('CC', ''),
        'ld': values.get('LD', ''),
    }
    tc = {k: v for k, v in given.items() if v and (k != 'llvm' or v != '0')}
    cc, ld = tool_commands(tc)
    scripts = os.path.join(src or tree, 'scripts')
    cc_version = run('sh', os.path.join(scripts, 'cc-version.sh'), *shlex.split(cc))
    ld_version = run('sh', os.path.join(scripts, 'ld-version.sh'), *shlex.split(ld))
    if not cc_version or not ld_version:
        stop(f'{cc} or {ld} did not pass the Kbuild toolchain checks')
    family = cc_version.split()[0].lower()
    config = read(os.path.join(tree, '.config')) or ''
    digest = hashlib.sha1(config.encode()).hexdigest()
    expected = '\n'.join([tree, digest, cc_version, ld_version, *opts.assignments])
    stamp = os.path.join(copy, '.retarget')
    if read(stamp) != expected:
        make_copy(tree, copy, stamp, opts.assignments, family, src)
        with open(stamp, 'w') as f:
            f.write(expected)
    print(toolchain_note(tree, copy, opts.native, 'built with'))


def toolchain_note(tree, copy, native, verb):
    adjusted = settings(read(os.path.join(copy, '.config')))
    original = compiler_name(settings(read(os.path.join(tree, '.config'))))
    subject = 'the running kernel' if native else tree
    text = (
        f'=> note: {subject} was {verb} {original}, not {compiler_name(adjusted)}; '
        f'the modules assume a {compiler_family(adjusted)}-built kernel'
    )
    if native:
        text += ', so they likely differ from the one this machine runs'
    return text


def note(opts):
    tree = os.path.realpath(opts.tree)
    print(toolchain_note(tree, os.path.realpath(opts.copy), opts.native, 'configured with'))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest='cmd', required=True)
    c = sub.add_parser('check')
    c.add_argument('--min-version', required=True)
    for flag in ('--arch', '--cross', '--llvm', '--cc', '--ld', '--release', '--elf', '--supported-arches'):
        c.add_argument(flag, default='')
    c.add_argument('--require-64bit', action='store_true')
    c.add_argument('--native', action='store_true')
    c.add_argument('tree')
    e = sub.add_parser('elf')
    e.add_argument('kdir')
    e.add_argument('file')
    r = sub.add_parser('retarget')
    r.add_argument('--native', action='store_true')
    r.add_argument('tree')
    r.add_argument('copy')
    r.add_argument('assignments', nargs='*')
    n = sub.add_parser('note')
    n.add_argument('--native', action='store_true')
    n.add_argument('tree')
    n.add_argument('copy')
    opts = ap.parse_args()
    if opts.cmd == 'check':
        check(opts)
    elif opts.cmd == 'elf':
        check_elf(opts)
    elif opts.cmd == 'retarget':
        retarget(opts)
    elif opts.cmd == 'note':
        note(opts)
    else:
        ap.error(f'unknown command: {opts.cmd}')


if __name__ == '__main__':
    main()
