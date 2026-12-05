# Agent Homelab

## Repo Context

- Generate routing and login-protection configuration from service inventory. See [README.md](README.md) for the source and deployment boundaries.

## Repo-Specific Guidance

- Use the checks in [CONTRIBUTING.md](CONTRIBUTING.md) and the relevant local policies for the changed surface.

## Start and resume work

Start with [STATUS.md](STATUS.md). GitHub Issues are disabled on this fork.
Governed contributors track Agent Homelab work in the private work-tracker
repository configured in their workspace. The current entry point is the
legacy `ready:ops` queue. Confirm the ticket belongs to Agent Homelab and
check its active claim, holds and eligibility before starting.

At task start, resolve canonical work-tracker `main` to a commit SHA. Read
`WORKFLOW.md` from that exact commit and record the SHA with the task. Use the
pinned workflow for shared rules and the local policies below for this repo.

On the legacy issue, use the **Current checkpoint** permalink if the issue
declares one, or the latest verified owner checkpoint. Record the exact
comment permalink and verify its owner, branch, head and worktree state before
resuming. Once an enabled repo-local issue destination is verified, follow the
pinned selector through the mixed migration. After recorded cutover, resume
through the **Current checkpoint** permalink on the repo-local issue.

Append dated completions to [STATUS.md](STATUS.md) at merge and close accepted
work after readback.

## Policy Loading Contract

- `AGENTS.md` is a routing surface, not a one-time pointer.
- Re-read the relevant policy files under `docs/dev/policies/` at the start of any non-trivial turn.
- Re-read the relevant policy files when task scope changes mid-session.
- When behavior is ambiguous, prefer re-reading policy over improvising from stale assumptions.

## Policy Re-read Triggers

- re-read planning-related policy before opening, revising, or closing a substantive plan
- re-read documentation-related policy before changing docs, contracts, or canonical authorities
- re-read validation and closeout policy before claiming work complete
- re-read branch, commit, and integration policy before starting a multi-file or multi-step implementation slice

## Policy Entry

This repo keeps its durable repo-local policy under `docs/dev/policies/`.

Read and follow:
- `docs/dev/policies/0001-policy-management.md`
- `docs/dev/policies/0002-product-runtime-boundary.md`
- `docs/dev/policies/0003-remote-operations.md`
- `docs/dev/policies/0004-privacy-and-release.md`
- `docs/dev/policies/0005-validation.md`
- `docs/dev/policies/0006-git-and-closeout.md`
- `docs/dev/policies/0007-policy-upgrade-management.md`
- `docs/dev/policies/0008-policy-adoption-feedback-loop.md`
- `docs/dev/policies/0009-notes-and-memories.md`
- `docs/dev/policies/0010-graph-backed-memory-usage.md`
- `docs/dev/policies/0011-codegraph-usage.md`
- `docs/dev/policies/0013-goal-execution-governance.md`
- `docs/dev/policies/0014-parallel-plan-design.md`
- `docs/dev/policies/0016-architecture-guardrails.md`
- `docs/dev/policies/0017-documentation-change-control.md`
- `docs/dev/policies/0018-git-worktree-hygiene.md`
- `docs/dev/policies/0019-branch-and-integration-strategy.md`
- `docs/dev/policies/0020-multi-agent-reconciliation.md`
- `docs/dev/policies/0021-subagent-workflow-optimization.md`
- `docs/dev/policies/0022-turn-closeout.md`
- `docs/dev/policies/0023-validation-and-handoff.md`
- `docs/dev/policies/0024-upstream-fork-maintenance.md`
- `docs/dev/policies/0025-planning-discipline.md`
- `docs/dev/policies/0027-subagent-runtime-governance.md`

## Scope

- `AGENTS.md` includes repo-local guidance plus the policy entry section.
- The durable policy body lives under `docs/dev/policies/`.
- Keep repo-specific commands, environment details, and operational caveats in this file or adjacent local docs.
