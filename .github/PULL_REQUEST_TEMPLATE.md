## Summary

## Changes

## Related issues

<!-- Closes #NNN -->

## Noticed, not fixed

<!-- A real bug that could not ride along: `file:line`, a minimal repro, and why it was left. "None" if none. -->

## Testing

- [ ] `uv run pytest` (note any skipped container/binary suites)
- [ ] Not run (explain why)

## Checklist

See [CLAUDE.md](../CLAUDE.md) for the full conventions.

- [ ] New/changed behavior has a **real** regression test (containers/binaries/CLI, not mocks)
- [ ] Touched files keep **≥ 80%** coverage (codecov green)
- [ ] No hardcoded binary versions — read from `src/envdrift/constants.json` (Renovate-managed)
- [ ] `ruff check` / `ruff format` / `pyrefly` / `bandit` clean
- [ ] Docs (`docs/`) updated for any behavior change
- [ ] Bugs found along the way are fixed here, each with its test; no issue was opened from this PR
- [ ] No `FORCE_COLOR`-dependent integration output; no `importlib.reload()` of package modules
