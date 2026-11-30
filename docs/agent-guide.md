# pagewalker

A Linux kernel module and a user-space CLI that walk the page tables of a
running process and show, step by step, how a virtual address is
translated into a physical one. One source tree builds on x86-64, arm64
and riscv64.

- Read `README.md` first. Its opening warning says to run the tool only in
  an isolated, disposable environment such as a VM guest, because with
  root it reads almost any kernel or process memory. "Project Structure"
  maps the files, and "Build" lists the make goals.
- Build the module, the CLI and the self-test with `make`. Check the
  formatting with `make format-check` and unused code with `make unused`.
  `Makefile` and `build.mk` define these goals, and `make help` lists the
  others.
- C code follows the c-programming coding style. `kernel/` and `include/`
  build into the module and use the kernel's indentation: hard tabs, 8
  columns wide. `user/` indents with four spaces. Each of the three
  directories has its own `.clang-format` (`README.md`, "Coding style").
- `include/pagewalker_common.h` is the ioctl ABI that the module and the
  CLI share. `_Static_assert` lines in `kernel/pagewalker_device.c` and
  `user/abi_layout.h` repeat its layout, so an ABI change updates all
  three files.
- `README.md`, "Supported architectures", states the supported kernel
  versions. `LINUX_VERSION_CODE` checks in `kernel/walk.c` and
  `kernel/arch.h` select the API form of each kernel.
- `README.md` names `kernel/check-kernel-tree.py`, `kernel/clang-compdb.py`
  and `kernel/profile.mk` as the same files as in linux-kernel-samples,
  and `build.mk` as rules shared with other Make repositories. A change
  made only here makes the copies differ.
