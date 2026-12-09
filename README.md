# pagewalker

> **Security warning.** With root privileges, `pagewalker` reads arbitrary process and kernel memory (including keys, credentials, and kernel internals). Run it **only in an isolated, disposable VM or QEMU guest**, never on a production or shared host.

A Linux kernel module (`pagewalker.ko`) and user-space CLI (`pagewalkerctl`) that walk page tables step by step, decode every architecture-specific entry flag, verify each slot by physical read-back, and optionally dump mapped memory as hex, UTF-8/CJK text, or raw bytes.

## Targets

- **OS / Kernel**: Linux 6.18 (LTS) through mainline (tested against 6.18.63, 7.3, and 7.4-rc2; requires Linux `>= 6.0` headers with typed accessors `pgdp_get`/`pmdp_get_lockless`/`ptep_get`).
- **Architectures** (64-bit only; compile-time `#error` elsewhere):
  - **x86-64**: 4- and 5-level (LA57) paging; 4 KiB (PTE), 2 MiB (PMD), 1 GiB (PUD) leaves.
  - **arm64**: ≤48-bit PA kernels (`CONFIG_ARM64_PA_BITS_52` kernel walks return `-EOPNOTSUPP`); 4 KiB granule with 4 KiB/2 MiB/1 GiB leaves plus 64 KiB cont-PTE and 32 MiB cont-PMD contiguous encodings.
  - **riscv64**: Sv39/Sv48/Sv57 paging; 4 KiB/2 MiB/1 GiB leaves, 64 KiB NAPOT contiguous encoding, and 512 GiB P4D terapage.
- **Toolchains**: GCC or Clang (GNU11 for user-space via `build.mk`; kernel module matches `KDIR`'s architecture and toolchain automatically via `kernel/check-kernel-tree.py`).

## Layout

| Path | Contents |
|---|---|
| `include/pagewalker_common.h` | shared `ioctl` ABI structs and constants |
| `kernel/` | `pagewalker_device.c` (char device `/dev/pagewalker` + ioctl dispatch), `walk.{c,h}` (arch-neutral walk + bulk read), `arch.h` (per-arch helpers), `profile.mk`, `check-kernel-tree.py`, `clang-compdb.py` |
| `user/` | `pagewalkerctl.{c,h}` (CLI), `abi_layout.h`, `report.{c,h}` (walk report + flag decode), `dump.{c,h}` (hex/CJK/raw dump), `symbols.{c,h}` (`/proc/kallsyms` + ELF resolution), `read.{c,h}` (bulk read driver), `selftest.c` (static QEMU self-test) |
| `Makefile`, `build.mk` | top-level build integrating Kbuild (`kernel/`) and shared user-space Make rules (`build.mk`) |
| `scripts/` | `audit-binaries.py`, `check-column-limit.py` |

User binaries go to `bin/<arch>-linux-<cc>/<mode>/{pagewalkerctl,selftest}`
and objects to `build/<target>/`. The module goes to
`bin/<arch>-linux-<cc>/modules/<mode>/<kernel-release>/pagewalker.ko`.
Kbuild keeps its working files in `kernel/`.

## Build and run

By default, the module uses the running kernel's exact release and build tree.
Install matching headers if the build reports that this tree is missing. Name a
different kernel with `KVER=` or `KDIR=`. The build checks the requested release,
architecture and toolchain before invoking Kbuild and reports incompatibilities.

`LLVM=1` or `CC=` may name another compiler than the one that built `KDIR`, for
example clang for a running kernel built with GCC. The module then builds against
a copy of `KDIR` reconfigured for that compiler in `build/kernel/`, and the build
notes that the module assumes a kernel built with it. Load such a module in a VM
that runs that kernel.

The `user` goal alone uses GNU Make's native `CC` (normally `cc`). Supply
`CROSS_COMPILE=` or an explicit `CC=` for a different Linux target.

For Clang cross builds, `LLVM=1 CROSS_COMPILE=<prefix>` derives the target
and sysroot from the matching GCC toolchain. Set `SYSROOT=<dir>` to select
headers and libraries explicitly. The same sysroot is used by QEMU user mode.

GNU builds use BFD and GNU `readelf`, and Debug uses gprof where it links.
Clang builds use LLD and `llvm-readelf`. Use GDB for GCC output and LLDB for
Clang output. On targets with the Clang XRay runtime, build with
`CFLAGS=-fxray-instrument LDFLAGS=-fxray-instrument`, set
`XRAY_OPTIONS="patch_premain=true xray_mode=xray-basic"` when running the binary
and analyze its trace with `llvm-xray account --instr_map=<binary> <trace>`.
This option applies to user programs. Use `make compile_commands.json` for a userspace-only compile database.
Use `KDIR=` to select the kernel build tree for a module or a combined database.

Run `source scripts/shell-completion.sh` in Bash or Zsh from the repository,
then use Tab after `make` for goals, build targets and options such as
`PROFILE=`. Use `make help` for command descriptions.

With `argcomplete` installed, the same Bash or Zsh script enables Tab completion
for `./scripts/runtime.py` and `./scripts/tools.py` when run from the checkout.


```bash
make                                              # module (debug) + CLI & selftest (debug, sanitize)
make release                                      # release module (.ko.debug split) + release CLI/selftest
make PROFILE=release                              # same; compdb, kernel, and user follow PROFILE
make kernel KDIR=/path/to/arm64-or-riscv64/tree   # cross-build module (ARCH/toolchain read from KDIR)
make kernel LLVM=1                                # clang module against a copy of KDIR reconfigured for clang
make user CROSS_COMPILE=aarch64-linux-gnu-        # cross-build user CLI and selftest
make selftest                                     # static PID-1 QEMU diagnostic binary
make compdb                                        # export user and kernel compile commands
make help                                         # all goals and variables
```

### Build types

- **User-space (`build.mk`, GNU11)**:
  - **Debug**: `-O0 -ggdb3`, `-pg`, frame pointers, no default hardening, `-no-pie -rdynamic`.
  - **Sanitize**: Debug plus `-fsanitize=<SANITIZE> -fno-sanitize-recover=all` (`address,undefined` by default; omits static `selftest`).
  - **Release**: `-O2 -g -fexceptions`, stack/CFI hardening, `_FORTIFY_SOURCE=3`, PIE, full RELRO, and LTO.
- **Kernel module (`kernel/profile.mk`)**:
  - **Debug**: `-DDEBUG -g3`, `-fno-inline -fno-optimize-sibling-calls -fno-builtin`, frame pointers, `-fstack-protector-all`, pattern stack init, per-module sanitizer switches, `W=1`.
  - **Release**: kernel flags plus `-g`, with debug info in `pagewalker.ko.debug` beside the module.

### Usage

Root and `CAP_SYS_RAWIO` are required (`/dev/pagewalker` is mode `0600`):

```bash
PW=./bin/x86_64-linux-gcc/debug/pagewalkerctl
sudo insmod "./bin/x86_64-linux-gcc/modules/debug/$(uname -r)/pagewalker.ko"
sudo $PW <pid> <0xaddr|symbol> [size]       # inspect a process address space
sudo $PW -k <symbol|0xaddr> [size]          # inspect the kernel address space
sudo rmmod pagewalker
```

| Flag | Effect |
|---|---|
| `-k, --kernel` | walk/read kernel address space via `/proc/kallsyms` (`_text`, `memblock`, `swapper_pg_dir`) or `0x` address |
| `-x, --hex` | hexdump with ASCII gutter (default) |
| `-c, --cjk` | hexdump with UTF-8/CJK-aware aligned text gutter |
| `-r, --raw` | raw bytes to stdout for piping (refuses a TTY unless `-F`) |
| `-w, --cols N` | bytes per line (`1`–`256`, default `16`) |
| `-g, --group N` | bytes per hex group (`0` disables, default `8`) |
| `-u, --upper` | uppercase hex |
| `--no-report` | print byte dump only |
| `--allow-mmio` | permit non-System-RAM frames on `-k` reads (off by default to avoid MMIO side effects) |

Process symbol resolution reads `.symtab` then `.dynsym` through `/proc/<pid>/root/…` (PIE/ASLR- and container-safe). File-scope globals/statics have ELF symbols; stack/heap locals require their runtime `%p` address.

```bash
sudo $PW -k _text 64                                         # kernel text hexdump
sudo $PW "$(pgrep -n bash)" environ 32 -c                    # process global symbol
sudo $PW -k _text 64 --raw | objdump -D -b binary -m i386:x86-64 -
```

## Verification

Use `python3 scripts/runtime.py run <path>` or `debug <path>` to open an existing
userspace binary. Boot the static self-test in a VM with the matching kernel
and module.

- `make selftest` builds a static, granule-agnostic test binary. Booted as PID 1 in a QEMU VM, it loads `pagewalker.ko` and validates 4 KiB / 64 KiB (cont-PTE / NAPOT) / 2 MiB / 1 GiB mappings, kernel `_text` reads, and unmapped/non-canonical rejections across x86-64, arm64, and riscv64.
- `python3 scripts/tools.py --help` lists audit, source checks, and editor commands.
- `make compdb` generates both root (`user/`) and `kernel/compile_commands.json` (stripped of GCC-only flags via `kernel/clang-compdb.py` and normalized through `/usr/src/linux` when present). `.clangd` disables `UnusedIncludes` for kernel/glibc internal header false positives. Use `python3 scripts/tools.py index --merge` for editor indexes.

## Features and limitations

- **Architecture-neutral walk & read-back**: walks under `mmap_read_lock` after verifying a live VMA, locks PTEs with `pmd_lock`, pins mapped folios before copying, and re-reads every table entry from its physical slot (`phys_to_virt`) for verification.
- **Fault-safe, RAM-gated reads**: uses `copy_from_kernel_nofault` and `page_is_ram` (refusing MMIO/reserved pages unless `--allow-mmio` on `-k`). Rejects swap, migration, non-present, and non-canonical addresses cleanly.
- **Per-entry flag decoding**: decodes x86 (`P RW/RO U/S A D PWT PCD G PS PAT NX`), arm64 (`V RO/RW U/S AF nG SH Cont DBM PXN UXN AI=n BLK` / table bits), and riscv (`V R W X U G A D NAPOT PBMT=NC/IO`).
- **Kernel logs**: module load/unload and rate-limited walk results appear in `dmesg`.
- **Limitations**:
  - arm64 52-bit PA (`CONFIG_ARM64_PA_BITS_52`) kernel walks return `-EOPNOTSUPP`.
  - `pagewalker.ko` is unsigned; sign and enroll a MOK under Secure Boot / kernel lockdown.
  - `--allow-mmio` applies to kernel (`-k`) reads only; process direct-map MMIO reads stop with a fault.
  - Snapshot semantics: each frame is pinned while copied, but a running target can modify memory between pages of a multi-page dump, and offline/DAX frames cannot be pinned.

### Direct ioctl integration

Include `include/pagewalker_common.h`, open `PAGEWALKER_PATH` (`/dev/pagewalker`), populate `struct pagewalker_request` (`pid` and `info.target_vaddr`), and issue `ioctl(fd, PAGEWALKER_IOC_GET_INFO, &req)`.

## Coding style

Follows [`c-programming/docs/coding-style.en.md`](https://github.com/yugeun-song/c-programming/blob/main/docs/coding-style.en.md) ([Korean edition](https://github.com/yugeun-song/c-programming/blob/main/docs/coding-style.ko.md)). `user/` uses 4-space indentation; `kernel/` and `include/` use Linux kernel 8-column hard tabs and kernel API conventions (`pr_fmt`, `u64`, `-errno` returns).
