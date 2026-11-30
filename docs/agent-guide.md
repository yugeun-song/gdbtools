# gdbtools

gdb extensions for low-level work, in two halves. `gdbtools/common/`
works against anything gdb can attach to. `gdbtools/linux_kernel/` is a
Linux early-boot debugger that resolves physical addresses to symbols
before the MMU is on.

- Read `README.md` first: it lists the commands, the install, every
  `GDBTOOLS_*` setting and the module layout. `docs/early-boot.md` is the
  full manual of the kernel half.
- The last section of `docs/early-boot.md`, "Design principles", states
  what every change keeps: pwndbg stays unmodified, every gdb call goes
  through the safe layer and does nothing on failure, and existing
  commands keep their behaviour. No command name replaces a gdb or pwndbg
  command (`README.md`, "Command names").
- `gdbtools/common/config.py` declares every `GDBTOOLS_*` setting in
  `_DECL`, and `README.md` repeats them as a table between the
  `gdbtools-env` markers. `python3 -B -m gdbtools.common.config` prints
  that table. `python3 -B -m gdbtools.common.config --check README.md`
  fails while the two differ.
- Code in `gdbtools/common/` works without the kernel half and does not
  import `gdbtools/linux_kernel/` at load time. Where the kernel half
  gives a richer answer, the code reaches it late: through
  `state.session()`, which is None when that half is not loaded, or
  through a guarded import, as `gdbtools/common/chain.py` does.
- Format with `shfmt -w .` and `ruff format .`; `.editorconfig` and
  `ruff.toml` hold their settings. kbuildlab's `tests/style.py`, given
  this checkout as its argument, fails while a formatter would change a
  file. This repository has no tests of its own. To try an edit, source
  `gdbtools.py` again inside gdb; re-sourcing reloads every module.
- Other repositories read this one. nvim-config's control-flow panel
  takes all its data from `cfgjson`, and kbuildlab's `attach` sources
  `gdbtools.py` and sets the `GDBTOOLS_*` settings. A change to the
  `cfgjson` output or to a setting name reaches both repositories.
