# Agent Homelab status

Source snapshot 2026-12-05 at `bb80b4ce24c4fc55f9dfa0bf5d0f41dbf6d6ea3d`. Inventory-driven routing and login-protection configuration for self-hosted applications.

Append dated completion entries at merge. Keep task state and acceptance evidence on the owning issue.

## Done

- 2026-12-05 — Added WSL cutover evidence and rollback documentation ([PR #37](https://github.com/1baker/agent-homelab/pull/37)).
- 2026-12-01 — Bind the limited Windows busy task and attestation (#364) ([PR #34](https://github.com/1baker/agent-homelab/pull/34)).

## In progress

- GitHub Issues are disabled here. In the configured private work-tracker,
  follow the active Agent Homelab issue's **Current checkpoint** permalink.
  If a legacy issue has no explicit pointer, use its latest verified owner
  checkpoint. Keep live claim and progress details in the issue.

## Next

- In work-tracker, check the open legacy `ready:ops` queue. Confirm Agent
  Homelab owns the scope, then apply the pinned workflow's priority, hold and
  capacity rules. Use repo-local selection only when the issue destination is
  enabled and verified, and keep the legacy branch until recorded cutover.

## Blocked

- WSL rollout waits for the reviewed operator packet, access decision and service and exposure checks listed in [PR #37](https://github.com/1baker/agent-homelab/pull/37). The merged PR records Source preparation.
