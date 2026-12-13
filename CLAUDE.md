# Engineering conventions (envdrift)

@AGENTS.md

<!--
The bare `@AGENTS.md` line above is a Claude Code IMPORT, not a link: it inlines
AGENTS.md into context at session start. Keep it on its own line and never wrap
it in backticks or a code fence — import parsing skips code spans and fenced
blocks, so `@AGENTS.md` in backticks silently becomes inert text.

This used to be a prose "go read AGENTS.md" link. That relies on the agent
noticing the sentence and choosing to open the file, and in practice it did not
happen: an agent ran a large autonomous change here having only ever read this
summary. Anything an agent MUST have should be imported, not recommended.
-->

Guidance for contributors and AI agents (Claude Code, etc.) working in this repo.
These are the conventions we actually enforce — follow them on every change.

> **North star: reliability first.** Until the existing features are
> production-ready, every change is judged by whether it makes the tool *more
> reliable* — not more capable. Fail loud and fail closed; never report success
> while the real outcome failed; every bug fix ships a regression test that fails
> before the fix; no known-broken merges (even in a secondary artifact); fix the
> bugs you find in the same PR.
>
> **AGENTS.md is imported above, so it is already in your context** — the full
> operating guide (verify-then-fix discipline, real-backend battle-testing, the
> PR merge gate, stacked-PR/release-please mechanics, review-bot handling, and
> the `scripts/agent/` autonomy loop). This file is the summary; AGENTS.md is
> the depth. Keep the two in sync. Other agents (Codex, Cursor, …) read
> AGENTS.md directly, which is why it stays a separate file rather than being
> merged into this one.

## Testing

- **Real tests, not mocks of the behavior under test.** Integration tests drive
  real backends: the container stack (moto `:4566` / HashiCorp Vault `:8200`
  / Lowkey-Vault `:8443` via `tests/docker-compose.test.yml`), real binaries
  (`dotenvx`, `sops`, the secret scanners), or the real `envdrift` CLI as a
  subprocess. `unittest.mock`/`monkeypatch` is fine for env vars / cwd, not for
  faking the thing you're testing.
- **Markers:** `integration` (container/binary-backed), plus `aws` / `vault` /
  `azure` / `gcp` / `slow`. Container/cred tests must **skip-gate** cleanly when a
  binary or credential is absent (`shutil.which` / `importlib.util.find_spec` /
  `pytest.importorskip`) so the suite is green locally and runs fully in CI.
- **Every bug fix ships a real regression test.** A bug you find along the way is
  fixed in the same PR with its own test (see *Bugs found along the way*). Don't add
  an `xfail` for a bug you are leaving: an `xfail` names an issue, and PRs don't open
  issues. An existing `xfail` names an open issue; flip it to a passing assertion in
  the PR that fixes it.
- **Coverage:** touched files stay **≥ 80%** line coverage (codecov `patch` and
  `project` must stay green). Add focused unit tests for new lines/branches.
- **CI runs tests two ways.** PR `CI` splits them (`-m "not integration"` then
  `-m integration`); the `Publish` workflow runs the **whole suite in one
  process** (`uv run pytest`). Tests must be order-independent — never
  `importlib.reload()` a package module (e.g. `envdrift.vault`): it rebuilds
  enums/classes with a new identity and breaks unrelated tests in full-suite runs.
- **Integration subprocesses must be deterministic.** CI sets `FORCE_COLOR=1`;
  the integration `conftest.py` strips it (an autouse fixture) so CLI output is
  un-colorized and `--format json` stays parseable. Don't reintroduce a
  color-dependent assertion.

## External binary versions — never hardcode

- Pinned versions for the external tools (`dotenvx`, `sops`, `gitleaks`,
  `trufflehog`, `talisman`, `trivy`, `infisical`, `detect-secrets`) live in
  **`src/envdrift/constants.json`** and are bumped by **Renovate**
  (`renovate.json` custom managers). Most also carry a download-URL template
  there; `detect-secrets` is installed via pip (Renovate's `pypi` datasource).
  Add a Renovate manager when you add a tool.
- CI install steps and source code read the version/URL from `constants.json`
  (load it with `json` and pull the `<tool>_version` / `<tool>_download_urls`
  key) — do **not** pin a literal version in a workflow, install script, or test.
- Version-assertion tests read the expected value **dynamically** from
  `constants.json` (e.g. `assert installer.version == _get_<tool>_version()`), so
  Renovate bumps don't break CI.

## CLI & code

- `--format json` (and any machine-readable output) must emit clean JSON with no
  ANSI/Rich colorization, regardless of `FORCE_COLOR` / TTY.
- Resolve git-diff paths against `git rev-parse --show-toplevel` (they're
  repo-root-relative), but display/scan with paths relative to cwd so output
  stays short and config matching is stable.

## Bugs found along the way

- **Fix it in the same PR.** A bug in, or next to, the code you are changing gets
  its own regression test and its own commit in this PR. Don't open an issue for it.
- **Realism bar.** It is a bug worth a fix when a config or command a user would
  plausibly write hits it. A shape that only adversarial probing produces (several
  rare features stacked on one key, a file name nobody has) gets no fix, no test and
  no review round. If the docs promise otherwise, correct the docs.
- **Don't open issues from a PR.** A real bug that can't ride along (it needs the
  maintainer's decision, or it lives in an unrelated subsystem) goes under *Noticed,
  not fixed* in the PR description, with `file:line` and a minimal repro. The
  maintainer decides whether it becomes an issue.
- **Code health has one issue, #1045.** A declined CodeScene finding cites it. A
  hotspot it doesn't list is added there as a checklist line.

## Pull requests

- **Batch related fixes, by subsystem.** CodeRabbit reviews about one PR an hour and
  `main` merges serially, so each PR's overhead adds up. Ship backlog fixes in PRs of
  about 10–15 issues that touch related code, such as two user stories in one subsystem.
  Use one Conventional Commit per issue, each with its own regression test. A fix that
  stalls review moves to the next batch instead of holding the rest. Don't add an
  unrelated subsystem just to fill a batch, and keep refactors out of a batch of fixes.
- **One changelog line per fix.** The squash merge makes one commit of the batch, so
  list each fix's Conventional Commit header in the PR body between
  `BEGIN_COMMIT_OVERRIDE` and `END_COMMIT_OVERRIDE` lines. release-please then writes a
  changelog line for each fix. It reads only the override then, so a `Release-As:` footer
  the batch needs goes inside the override block too, and so does a `BREAKING CHANGE:`
  footer a fix carries, right under that fix's header. Put a blank line between one fix
  and the next: without it, release-please gives a footer to the batch's first fix.
- **Review before the bots do.** Each CodeRabbit finding costs an hour, so its one
  review should confirm a PR, not find its bugs. Before opening a PR, have the diff
  read by someone who did not write it (a fresh agent given only the diff and the
  issues), told to find what a reviewer would. Fix what is real, then open the PR.
- **Batch review fixes into one commit/push**, resolve threads online on GitHub,
  and wait for CodeRabbit + other bots to finish before pushing again.
- **Keep docs in sync** — update `docs/` in the same PR as the behavior change.
- The branch may be auto-updated with `main` (a merge commit appears on the
  remote); `git fetch` + rebase before pushing rather than racing it.

## Gotchas / hard-won lessons

These have bitten us in CI or review and aren't obvious from the code alone.

- **`Release-As:` footers must survive the squash.** This repo's squash settings are
  `squash_merge_commit_title: PR_TITLE` + `squash_merge_commit_message: PR_BODY` (verify with
  `gh api repos/<owner>/<repo> --jq .squash_merge_commit_message` if in doubt — the guidance
  below only holds for `PR_BODY`), so a version override belongs in the PR *body* as a
  standalone, unwrapped `Release-As: x.y.z` line. Hard-wrapping the body mid-sentence (or
  leaving the footer only in a branch commit message) silently loses it and release-please
  picks the normal bump instead (how #688 released as 10.18.0 instead of 11.0.0).
- **release-please force-pushes its release-PR branches.** On every push to
  `main` it rebases each open `release-please--branches--main--components--*`
  branch onto the new `main` and **regenerates** the CHANGELOG + manifest from
  commit subjects — discarding any manual commit you pushed there. To fix a
  changelog typo, wait until all release PRs merge, then edit the released
  section in a normal `docs(changelog)` PR (release-please won't rewrite already
  released sections) and `gh release edit <tag>` the published notes. Corollary:
  keep internal cluster/sprint labels out of Conventional-Commit subjects —
  they're copied verbatim into user-facing release notes.
- **CLI output assertions must be width-independent.** `CliRunner` unit tests
  that assert a phrase in `result.output` can pass locally and fail in CI: a
  long pytest `tmp_path` prefix pushes Rich's soft-wrap point into the phrase
  (`keys match vault` → `keys` + newline + `match vault`) at CI's narrower
  width. Collapse whitespace first — `" ".join(result.output.split())` — and
  assert `result.exit_code` explicitly (output-only checks miss failure-mode
  regressions that still print the expected text).
- **GitHub push-protection blocks realistic secret literals in fixtures.** A
  scanner test that embeds a real-looking key as one token gets the push
  rejected. Build the fixture by concatenation (e.g. `"AKIA" + "IOSF..."`) so
  the literal never appears whole in the source.
- **Docs CI runs markdownlint (MD013, 150-char prose).** Wrap long lines and run
  `make lint-docs` before pushing a `docs/` change; grep all docs for a repeated
  claim so every copy stays in sync.
- **A stricter guard/parser breaks pre-existing sibling tests.** When you tighten
  validation or a parser, grep the whole test tree and run
  `pytest -m "not integration"` — not just the file you touched — because other
  suites may assert the old behavior.
- **`pyrefly` skips `tests/` inside `.claude/worktrees/`.** A worktree under the
  gitignored `.claude/worktrees/` makes pyrefly's ignore resolution drop the whole `tests/`
  tree (`WARN Skipping include pattern … tests/**`), so a type error in a test
  file passes locally but fails the `Tests & Coverage` CI job. Create scratch
  worktrees as **siblings of the repo** (`../envdrift-<name>`), and always run the
  **full** `uv run pyrefly check` (never scope it to `src/...`) — test-file types
  are part of the gate.
- **Deleting a branch with an open child PR CLOSES the child permanently** (GitHub
  does not retarget it here). For stacked PRs: merge the parent **without**
  `--delete-branch`, `gh api -X PATCH repos/<owner>/<repo>/pulls/<child> -f base=main` while the child is
  still open, **then** delete the parent branch. See `AGENTS.md` §5.
- **Cross-platform bugs need proof on the target OS — and you may not have it.**
  Drive paths, cp1252, CRLF and `os.replace`-on-an-open-file bugs are Windows-only
  and cannot be proven from Linux/macOS. Check what you actually have before claiming a platform is verified —
  `python -c "import platform; print(platform.system())"` works from any
  shell (`uname`/`command -v` are Bash-only and absent in native PowerShell). If you
  cannot reach the target OS, say so plainly and rely on the CI cross-platform
  matrix (ubuntu/macos/windows) — but note it is `paths:`-gated to
  `src/**`/`tests/**`/`pyproject.toml`/`uv.lock` plus each workflow's own file,
  so a docs-only PR (or one touching some *other* workflow) gets no cross-OS
  coverage; use `workflow_dispatch` if you need one. A red run there is
  a real bug even though the check is not required. Never claim a platform was
  verified when it was not. See `AGENTS.md` §3 for the full rule; machine-specific
  setup lives in your untracked `CLAUDE.local.md`, not in this repo.

## CI, branch protection & merging

- `main` is **strict up-to-date** + **requires conversation resolution** + 12
  required checks: `Lint`, `Tests & Coverage`, the four
  `Integration Tests (Python 3.11/3.12/3.13/3.14)`, `semantic-pr`, `commitlint`,
  and the four `Analyze (python/go/javascript-typescript/actions)`. CodeScene,
  codecov, `Agent Lint`, `VS Code Lint`, cubic and the CodeRabbit check are
  **not** required — they don't block merge.
- `mergeStateStatus` decoded: **`UNSTABLE`** (only a non-required check is red) is
  still mergeable; **`BEHIND`** needs `gh pr update-branch`; green-but-**`BLOCKED`**
  is almost always an **unresolved review thread** (conversation resolution), not
  CI — `gh pr merge <n> --admin` prints the real reason ("A conversation must be
  resolved …") so you can diagnose without actually admin-merging.
- Strict up-to-date makes merging several PRs **serial**: each merge re-`BEHIND`s
  the rest, so it's `update-branch` → wait CI green → merge, one PR at a time.
- Transient infra failures — Docker Hub 429s, an "Initialize containers" step, the
  occasional `commitlint` hiccup — are not your code: `gh run rerun <id> --failed`.
- The "Auto-merge Version Bumps" workflow merges **only** PRs labelled both
  `version-bump-auto` and `minor-version-bump` and not `major-version-bump`
  (Renovate applies them to minor/patch updates; the workflow checks the labels,
  not the author). release-please PRs and lock-file-maintenance PRs must be
  merged by hand. Its merges use `GITHUB_TOKEN`, so the resulting push to `main`
  fires **no** `push` workflows: release-please doesn't regenerate the release PR
  and main CI doesn't run. Run `gh workflow run release-please.yml` to regenerate
  it; `gh pr update-branch` only syncs a `BEHIND` release PR and does not add the
  new commits to its changelog.

## CodeRabbit & review bots

- **One CodeRabbit review per PR.** CodeRabbit is rate-limited (~1 review/hour, for
  the whole repo). A PR merges once CodeRabbit has reviewed it, every finding is
  fixed with a regression test or rebutted with evidence, and its threads are
  resolved. A push that only fixes those findings needs no second pass: CodeRabbit
  confirms a fixed thread in its reply, which is not rate-limited. Ask for another
  review only when a push goes beyond the findings (a new approach, new feature code).
- **Check that the one review happened.** CodeRabbit **silently skips** commits
  pushed in a burst or while it is rate-limited — no "skipped" notice. Its
  walkthrough names the range it read (`between <40hex> and <40hex>`); the trailing
  SHA must be the head the PR had when you asked. A plain `@coderabbitai review` is a
  no-op unless auto-review is paused — use `@coderabbitai full review` to force one.
- Treat any unresolved review thread (CodeRabbit, Greptile, the review-bot) as the
  PR being **incomplete**: fix the underlying bug with a regression test, then
  resolve the thread — never resolve-to-unblock. An `update-branch` merge commit
  can re-trigger fresh review threads, so re-check after updating.

## Local gates (all must pass)

```bash
uv sync --all-extras          # required in a fresh git worktree, or pyrefly fails on vault SDK imports
uv run ruff check src tests
uv run ruff format --check .
uv run pyrefly check
uv run bandit -r src -c pyproject.toml
uv run pytest                 # full suite (containers via `make test-integration-up`)
```

Commits follow Conventional Commits (commitlint + `semantic-pr` enforce it).
commitlint also caps the **header at ≤ 100 chars and every body line at ≤ 100** —
hard-wrap commit bodies with real newlines (not one long paragraph); merge
commits are exempt.
