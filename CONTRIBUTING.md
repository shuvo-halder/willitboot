# Contributing to willitboot

Thanks for helping servers come back after reboot!

## Ground rules

- **Read-only, always.** A check must never modify the system.
- **Stdlib only.** No pip dependencies; it must run on a bare Ubuntu/Debian/Kali install.
- **Graceful degradation.** Missing tools/root/files => `SKIP` with a reason, never a crash or a false critical.
- **Every warning/critical needs a fix hint** a tired admin at 3am can act on.

## Adding a check

1. Write `check_<name>(ctx)` in `willitboot.py` returning a list of `Finding`.
2. Register it in `CHECKS`.
3. Add fixture-based tests in `tests/test_willitboot.py` (use `make_root()` / `good_root()`; `--root` fixtures must not touch the host).
4. Run `make test`.

## Pull requests

One check/fix per PR, tests included, sample output in the description if the CLI output changes.
