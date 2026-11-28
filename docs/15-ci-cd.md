# 15 — CI and CD

This is the standard for building, checking and shipping belfry and the
sentinel. The workflows, the Makefile and the scripts must meet it.
[11](11-install-update-and-releases.md) decides *what* happens when belfry
deploys and when a sentinel updates. This document is *how* the pipeline
makes it happen, and where each piece came from.

It is surveyed from the two sibling repositories whose shape belfry shares.
Each piece was learned the hard way there, and so were their own
predecessors:

- **[sum-app](https://github.com/jroedel/sum-app)**: push to deploy onto
  shared hosting with no root, which is belfry's half of
  [11](11-install-update-and-releases.md). It contributes CI, the deploy
  receiver behind a forced command, the three layers of superseding, the
  rollback, the secrets file, Dependabot with an automatic merge, and the
  Go version workflow. It took them from stewards, drop-in forms,
  mass-intentions and eumaeus.
- **[reconcile-checks](https://github.com/jroedel/reconcile-checks)**:
  signed releases of a Linux and Windows program that updates itself, which
  is the sentinel's half. It contributes the Windows CI job, the release
  built as a draft and published only after every gate passes, the gate
  that the binaries carry the real key, and the rule that nobody tags by
  hand. It took them from sion-backup.

## Principles

1. **A merge to `main` is a belfry deploy.** The pull request is the
   decision and the review; there is no second ceremony.
2. **A sentinel release is deliberate.** Sentinels update themselves,
   unattended, at sites nobody visits often, so a release is a separate
   decision: a person runs the Release workflow. Nobody makes a tag by
   hand.
3. **What deploys is exactly what CI tested**: the same commit and the same
   binary, not a rebuild.
4. **Every check that can silently pass is made to fail loudly in CI.** A
   check skipped because a tool is missing is a failure there, not a pass.
5. **A check that has nothing to check yet is grey, not green or red.**
   Steps that need Go code turn themselves on when the first command
   appears under `cmd/`.
6. **The pipeline is itself tested.** The shell scripts that deploy and
   sign have tests, and they run in CI.

## CI: every pull request, and `main`

`ci.yml`, triggered by `pull_request` (never `pull_request_target`, which
would run a stranger's code with this repository's secrets), by pushes to
`main`, and by `workflow_dispatch` for `go-version.yml`.

**Rules for every workflow**, from sum-app:

- Actions are **pinned to a commit SHA**, with the version in a comment.
  Dependabot moves both.
- `permissions: contents: read` at the top, widened **per job** only where
  a job needs more.
- **`timeout-minutes` on every job.** A browser test with no time limit
  once hung a sibling's CI for 42 minutes.
- `concurrency: ci-${{ github.ref }}` with `cancel-in-progress: true`. A
  newer push to the same branch cancels the older run.
- The CI workflow's **name is load-bearing**, because the deploy follows it
  by name. A test checks that the two names agree.

**The checks**, each a separate step so that a red run names what failed:

| Check | Make target | Why |
|---|---|---|
| `go.mod` tidy | `make tidy-check` | |
| `go vet` for Linux and Windows, gofmt | `make lint` | The Windows packages sit behind build tags a Linux vet never opens |
| staticcheck, pinned | `make staticcheck` | [11](11-install-update-and-releases.md) |
| Unit tests with the race detector | `make test-unit` | No network, no radios: the sentinel's fixture mode stands in |
| Every target system builds | `make cross` | linux/amd64, linux/arm64, windows/amd64, windows/arm64 |
| Shell tests | `make shell-test` | Runs every `scripts/*-test.sh`, so a new test needs no registration |
| Scripts | `make check-scripts` | Each script parsed by its own shell, then pinned ShellCheck |
| Workflows | `make check-workflows` | Pinned actionlint |
| The sentinel on Windows | (the `windows` job) | vet, tests, and `sentinel version` on a real Windows runner, from reconcile-checks |
| Scrub for real data | to come | [12](12-threat-model-and-privacy.md): addresses outside the documentation ranges, and a list of forbidden words kept outside the repository. Neither sibling has one; it is belfry's own |

**Vulnerabilities: `vuln.yml`**, from sum-app. govulncheck runs **daily**
and on changes, in its own workflow, and does not gate deploys. In a
sibling, gating on it once blocked the very Go release that fixed the
advisory. reconcile-checks runs it inside CI; sum-app's reasoning wins
here, because belfry deploys from every merge.

## Dependencies and Go itself

**`.github/dependabot.yml`**: `gomod` and `github-actions`, weekly on
Monday, **grouped** into one pull request per ecosystem, so that a week's
bumps can't conflict with each other on `go.mod`. There is no npm.

**`go-version.yml`**: Dependabot doesn't bump the `go` line in `go.mod`,
and a Go patch release is where the standard library's security fixes
arrive. Daily at 05:00 UTC, this workflow opens a `go-x.y.z` pull request
for a new patch release and dispatches CI on it. If that pull request
falls into conflict, the workflow closes it and opens it again, and it
closes older `go-x.y.z` pull requests as superseded. A new **minor**
release opens an issue for a person instead, because it changes the
language.

Once, by hand: Settings → Actions → General → "Allow GitHub Actions to
create and approve pull requests". Without it, the pull request is refused.

## Open questions

- The scrub check: where the forbidden-words list lives (a repository
  secret, or a file on the developer's machine fed to a pre-commit hook), and
  whether it runs on issues and pull request text as well as files.
