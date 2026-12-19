# Conforma CLI

Go CLI for verifying software supply chain artifacts — validates container image signatures,
provenance, and evaluates OPA/Rego policies. Built with `CGO_ENABLED=0`.

## Build & Test

```bash
make build                   # Build for current platform → dist/ec_<os>_<arch>
make test                    # Run unit + integration + generative tests
make lint                    # golangci-lint + addlicense + tekton-lint (0 warnings enforced)
make lint-fix                # Auto-fix lint issues
make ci                      # Full CI: test + lint-fix + acceptance
```

### Acceptance Tests

```bash
make acceptance              # Run all (Cucumber/Gherkin via Godog, 20m timeout)
make scenario_<name>         # Single scenario (replace spaces with underscores)
make feature_<name>          # All scenarios in a feature file
```

Flags: `-persist` keeps test env for debugging, `-restore` reruns against persisted env,
`-tags=@focus` runs tagged scenarios. Update snapshots: `UPDATE_SNAPS=true make acceptance`.

See `acceptance/README.md` for Testcontainers setup, WireMock stubbing, and snapshot testing details.

**macOS:** Acceptance tests require a Podman machine. Run `./hack/macos/setup-podman-machine.sh`
once for automated setup (creates machine with 4 CPUs, 8GB RAM, configures DNS and networks),
then `./hack/macos/run-acceptance-tests.sh` to run tests. See `hack/macos/README.md` for options
and `hack/macos/TROUBLESHOOTING.md` for detailed debugging.

### Test Tags

Tests use build tags with different timeouts:
- `unit` (30s), `integration` (15s), `generative` (30s), `acceptance` (20m)
- Run specific: `go test -tags=unit ./internal/evaluator -run TestName`

## Key Conventions

- **Developer prerequisites:** `jq` is required for the Claude Code PostToolUse hook (auto-formats `.go` files on edit).
- **Multi-module project:** root, `acceptance/`, `tools/` each have their own go.mod.
  Run `go mod tidy` in the right module.
- **Debug mode:** `EC_DEBUG=1` preserves `ec-work-*` temp directories for inspection.
  The `--debug` flag only increases log verbosity.
- **Product name:** This project is "Conforma CLI" (binary name: `ec`). Use "Conforma CLI" in new
  user-facing strings, error messages, and documentation. Legacy identifiers required for
  compatibility (e.g., `quay.io/enterprise-contract/ec-cli`, Tekton parameter names) must be
  preserved as-is.
- **ITS pipeline sync:** `pipelines/enterprise-contract/0.1/enterprise-contract.yaml` is the
  source of truth for the Enterprise Contract ITS pipeline. When changing it, run
  `hack/sync-build-definitions-pipeline.sh --check <build-definitions checkout>` and, if drift is
  reported, run the sync script and open a companion `konflux-ci/build-definitions` PR. See
  `hack/sync-build-definitions-pipeline.sh --help` for options, including preserving
  build-definitions task bundle digest pins.

## Go file header convention

Go source files in this repository place the SPDX license header comment
before the `//go:build` tag. This is the established convention across
all Go files — do not flag build tag placement as a style violation.

## License Header Enforcement

`make lint` runs `addlicense -check` on all git-tracked files. Every tracked file
must have an Apache 2.0 SPDX license header unless it is in the ignore list:
`dist/`, `acceptance/examples/`, `configs/`, `node_modules/`, `hack/**/charts/`,
`.tekton/`, `.ec/`.

This includes non-Go files such as `rpms.lock.yaml` and other YAML/JSON files.
When reviewing PRs that regenerate files (e.g., bot lockfile refreshes), verify
that license headers are preserved. A missing header will fail `make lint`.

## Security fix review expectations

Security bug fixes and vulnerability mitigations (PRs labeled `bug` +
`Possible security concern`, or referencing security-related Jira tickets
like EC-1842) should not be blocked on documentation updates.

Documentation gaps in files like `THREAT_MODEL.md`, `DESIGN.md`, and
user-facing docs should be flagged as informational comments (not
blocking change requests) when the PR's primary purpose is a security
fix. Authors are expected to create follow-up issues or PRs for
documentation updates after the security fix is merged.

## Konflux/MintMaker Tekton task update reviews

Automated Konflux/MintMaker PRs update Tekton task bundle references in
`.tekton/` pipeline files. These updates fall into two categories with
different risk profiles:

**Digest-only bumps and patch version bumps** (e.g., updating the
`@sha256:...` digest or moving from `0.3.1` to `0.3.2`) are low-risk.
The task name and interface are unchanged, so cross-file analysis is
unnecessary — review the bundle reference change itself.

**Task name changes or task substitutions** (e.g., `clair-scan` →
`roxctl-scan`) are higher-risk. When a task name changes, grep the
codebase for references to the old task name. Key locations where task
names appear as string literals:

- **Go source** (`benchmark/`, `cmd/`, `pkg/`) — task-name filtering in
  SLSA provenance attestation processing, e.g.,
  `benchmark/offliner/scans.go` filters by task name to extract scan
  results. Stale references silently return empty results rather than
  errors.
- **Shell scripts** (`hack/`) — developer utilities like
  `hack/view-clair-reports.sh` use `jq` selects on task names.
- **Documentation and test fixtures** (`docs/`, `pkg/schema/examples/`)
  — example JSON and AsciiDoc references to task names.

When stale references are found, distinguish **production code paths**
(Go source in `benchmark/`, `cmd/`, `pkg/` — higher priority, should
block merge) from **developer utility scripts** in `hack/` (lower
priority, can be addressed in follow-up work).

## hack/ Directory Conventions

Scripts in `hack/` are **attended developer utilities** intended for the development team, not
production runtime code. They automate tasks like dependency bumps, release branch management,
environment setup, and demo workflows. Developers run them interactively at a terminal.

**Target environment:** RHEL 8+ / Fedora workstations (Bash 4.4+ guaranteed). Backward
compatibility with older Bash versions (e.g., Bash 3.x on macOS default shell) is explicitly
not required.

**Accepted trade-offs for attended usage:**

- Unescaped dots in sed/grep patterns operating on controlled, predictable inputs
- Hardcoded branch lists that change infrequently and are updated manually
- `git add -A` or broad staging when the script controls the entire working tree context
- Reliance on modern Bash features (associative arrays, `readarray`, `${var,,}`, etc.)

**Reviewer guidance:** Robustness and portability findings at Low severity should be suppressed
for `hack/` scripts unless they affect correctness in the target environment (RHEL 8+ / Fedora).
Focus review on:

- **Logic errors** that produce wrong results
- **Data loss risks** (e.g., unsafe `rm -rf`, force-pushing to protected branches)
- **Git safety issues** (e.g., destructive operations without confirmation)
- **Security concerns** (e.g., credential handling, injection vulnerabilities)

Do not flag: Bash <4.4 compatibility, regex dot escaping on controlled inputs, broad `git add`
in scripts that manage their own working tree, or hardcoded values that are intentionally static.

## CGO and DNS Resolution

Binaries are built with `CGO_ENABLED=0` for portability. This uses Go's native DNS resolver,
which **cannot resolve second-level localhost domains** (e.g., `apiserver.localhost`).
Acceptance tests require `/etc/hosts` entries:

```
127.0.0.1 apiserver.localhost
127.0.0.1 rekor.localhost
```

## Benchmarks

Two benchmarks live under `benchmark/`:

- **simple/** — Single-component validation against the `@redhat` policy collection.
- **stress/** — Multi-component validation with configurable parallelism
  (`EC_STRESS_COMPONENTS`, `EC_STRESS_WORKERS`).

```bash
make benchmark              # Run simple benchmark
make benchmark_stress       # Run stress benchmark (via pattern rule)
make generate-baseline      # Run stress benchmark and write baseline.json
```

The stress benchmark has regression detection: `benchmark/stress/baseline.json` stores
reference metrics (peak RSS, ns/op) and `benchmark/stress/thresholds.json` defines
percentage thresholds. CI runs `benchmark/stress/compare.sh` to compare each run
against the baseline and fails the check on regression. Update the baseline with
`make generate-baseline` after intentional performance changes.

## Single-File Verification

```bash
golangci-lint run internal/evaluator/evaluator.go   # Lint a single file (fast)
gofmt -l internal/evaluator/evaluator.go            # Check formatting on a single file
```

## Design Documents

Read these before modifying the corresponding areas:

- [internal/evaluator/DESIGN.md](internal/evaluator/DESIGN.md) — rule filtering: why two resolvers, two-pass design, scoring precedence, adding filters
- [internal/validate/vsa/DESIGN.md](internal/validate/vsa/DESIGN.md) — deprecated VSA functionality: storage backends, DSSE signing rationale, expiration model
- [acceptance/README.md](acceptance/README.md) — acceptance test framework, Testcontainers, WireMock, snapshot testing

## Claude Code Skills

Skills live in `.claude/skills/<name>/SKILL.md`. They are **step-by-step executable workflows**
that Claude Code follows to complete a task — not reference documentation, how-to guides, or
API descriptions.

### Format

Every skill file has three parts:

**1. YAML frontmatter** with `name` (kebab-case, matches directory name) and `description`
(multi-line string listing trigger phrases so Claude Code knows when to invoke the skill):

```yaml
---
name: my-skill
description: >
  Short description. Use when users ask "trigger phrase 1", "trigger phrase 2",
  or need help with <topic>.
---
```

**2. Title and summary** — an `# H1` heading describing the skill's purpose, followed by a
one-line description of what the skill does:

````markdown
# Do the Thing

Determine what to do, execute it, and report results.
````

**3. Numbered step sections** — each `## Step N: Action` contains a brief explanation and,
typically, fenced code blocks (usually `bash`) with the concrete commands to run. The final step is always
`## Step N: Report [<topic>]`, describing what to summarize to the user:

````markdown
## Step 1: Do the first thing

Explanation of what this step accomplishes.

```bash
make build
```

## Step 2: Report results

Summarize:
- What happened
- Pass/fail status
- What needs attention
````

### Anti-patterns

- **How-to guides or reference docs:** Skills are not documentation — they are runbooks.
  "Here's how you could run tests" is wrong; "Run these tests and report the results" is right.
- **Missing trigger phrases:** Without them, Claude Code won't know when to invoke the skill.
- **Prose-only steps:** Action steps should generally include concrete commands, not just prose.
  Brief prose-only steps are acceptable when they establish context (e.g., classifying inputs).

See [.claude/skills/run-tests/SKILL.md](.claude/skills/run-tests/SKILL.md) as the canonical example.

## Troubleshooting

System-level issues that surface in acceptance tests:

| Problem | Fix |
|---------|-----|
| Go checksum mismatch | `go env -w GOPROXY='https://proxy.golang.org,direct'` |
| Podman container failures | Use user service: `systemctl enable --user --now podman.socket` |
| Too many containers (inotify) | `echo fs.inotify.max_user_watches=524288 \| sudo tee -a /etc/sysctl.conf` |
| Key limit errors | `echo kernel.keys.maxkeys=1000 \| sudo tee -a /etc/sysctl.conf` |

## Dependency Management

Go version updates are managed by both Renovate and Mintmaker (`red-hat-konflux[bot]`). The local `renovate.json` extends the org-level preset at `conforma/.github` with an additional `helpers:pinGitHubActionDigests` extension. The org-level config's dependency grouping strategy for Go has changed over time — config comments may reference a "go version" group that was never fully implemented. Do not propose changes to the Renovate or Mintmaker configuration for Go version management (e.g., adding package rules, re-enabling or disabling automated Go version bumps, or creating new dependency groups) without explicit maintainer approval.

## Retro filing

When running as the `retro` agent, invoke the `retro-filing-policy` skill
before writing output. It is loaded by the derived retro harness and is the
enforcement layer; this pointer is only reinforcement. Scores 0–3 are
summary-only, while scores 4–5 remain subject to the upstream duplicate and
recently-closed checks before filing.
