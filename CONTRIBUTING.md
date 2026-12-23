# Contributing to willitboot

Thanks for helping servers come back after reboot! willitboot is a
single-file, standard-library-only Python tool, so contributing is
simple: clone, edit, test, open a PR. No build step, no dependencies.

## Development setup

Requirements: Python ≥ 3.8 and git. That's it.

```bash
git clone https://github.com/shuvo-halder/willitboot.git
cd willitboot
python3 willitboot.py --help
sudo python3 willitboot.py        # try it on your own machine
```

Useful make targets:

```bash
make test       # run the unit tests
make deb        # build dist/willitboot_<version>_all.deb
sudo make install    # install to /usr/bin + man page (make uninstall to undo)
```

## Running the tests

```bash
make test
# equivalent to:
python3 -m unittest discover -s tests -v
```

Tests build fixture rootfs trees in temp directories
(`make_root()` / `good_root()` in `tests/test_willitboot.py`) and inject
fake command runners / disk-usage functions through the `Context`
object, so the suite never touches your real system and runs anywhere.

## Ground rules

These are non-negotiable — they are the reason people can trust the
verdict:

- **Read-only, always.** A check must never modify the system: no file
  writes, no service restarts, no package changes. External commands
  must be inspection or config-test commands, run via `ctx.run()` with
  a timeout, never through a shell.
- **Standard library only.** No pip dependencies; the tool must run on
  a bare Ubuntu/Debian/Kali install.
- **Degrade gracefully.** Missing tools/root/files ⇒ return a `skip`
  finding with the reason, never a crash and never a false critical.
  A false critical is the worst bug this tool can have.
- **Every warning/critical needs a fix hint** a tired admin at 3 a.m.
  can act on without searching the web: the exact command or the exact
  file and line to change.
- **Severity honesty.** `critical` means "this can plausibly stop the
  machine booting or lock you out." If it will probably boot, it is a
  `warn`. When unsure, choose the lower severity and explain in the PR.

## Adding a check

1. Write `check_<name>(ctx)` in `willitboot.py` returning a list of
   `Finding` objects:
   - Read files through `ctx.read(...)` / `ctx.p(...)` (paths relative
     to the root, no leading slash) so `--root` fixture mode works.
   - Check tool availability with `ctx.has_tool(name)` /
     `ctx.which(name)`; in fixture mode these return `None`/`False`
     unless a test injects them — design the check to `SKIP` then.
   - Run commands with `ctx.run(argv, timeout=...)`, which returns
     `(returncode, stdout, stderr)`.
   - If you parse command output, split the parser into its own
     `parse_<thing>(text)` function so it can be unit-tested with
     sample output (see `parse_pvs`, `parse_zpool_status`).
2. Register the check in the `CHECKS` list. Order in that list is the
   output order; place it near related checks.
3. Add tests in `tests/test_willitboot.py` using `make_root()` /
   `good_root()` and `ctx_for()`. Cover at least:
   - the healthy case (expect `ok`, no warn/critical),
   - the broken case (expect the exact severity and a non-empty fix),
   - the cannot-run case (expect `skip` with a reason).
4. Update the docs in the same PR: the checks table in `README.md` and
   the check list in `man/willitboot.1`.
5. Run `make test`, then run the tool on your own machine and paste the
   relevant output into the PR description.

## Fixing a false positive

Include a fixture test that reproduces the false positive before your
fix and passes after it. In the issue/PR, describe the real-world setup
(distro, bare metal/VM/VPS/container, relevant config snippet) so the
fixture stays faithful to reality.

## Commit style

- One logical change per commit; one check/fix per PR.
- Subject line: imperative, prefixed when it helps, e.g.
  `feat: add DKMS rebuild check`, `fix: fstab swap entries are warn, not critical`,
  `docs: document --root rescue mode`, `test: fixture for empty BootOrder`.
- Explain *why* in the body when the change is not obvious — especially
  severity changes.

## Pull request checklist

- [ ] `make test` passes (all tests, including new ones)
- [ ] New/changed behavior has fixture tests (healthy + broken + skip)
- [ ] No new dependencies; standard library only
- [ ] Check is read-only and degrades to `SKIP` when it cannot run
- [ ] Every new warn/critical has an actionable fix hint
- [ ] README checks table and man page updated if checks/flags changed
- [ ] Sample output in the PR description if CLI output changed

## Reporting issues

For bugs and false positives, include: full `sudo willitboot --json`
output (skim it first — it contains paths and hostnames), distro and
version, machine type (bare metal/VM/VPS/container), and the relevant
config snippet. Feature ideas are welcome too — especially checks born
from a real "machine didn't come back" story.
