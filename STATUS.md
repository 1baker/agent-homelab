# Agent Homelab status

Source snapshot 2026-12-05 at `bb80b4ce24c4fc55f9dfa0bf5d0f41dbf6d6ea3d`. Inventory-driven routing and login-protection configuration for self-hosted applications.

Append dated completion entries at merge. Keep task state and acceptance evidence on the owning issue.

## Done

- 2026-12-05 — Added WSL cutover evidence and rollback documentation ([PR #37](https://github.com/1baker/agent-homelab/pull/37)).
- 2026-12-01 — Bind the limited Windows busy task and attestation (#364) ([PR #34](https://github.com/1baker/agent-homelab/pull/34)).

## In progress

- Follow the owner checkpoint on the selected [open repository issue](https://github.com/1baker/agent-homelab/issues?q=is%3Aissue+is%3Aopen). After a recorded cutover, use the issue body's **Current checkpoint** permalink. Verify the claim before resuming.

## Next

- Start from [open repo-local ready work](https://github.com/1baker/agent-homelab/issues?q=is%3Aissue+is%3Aopen+label%3A%22ready-for-agent%22+label%3A%22tab%3Aops%22) where the scoped workflow uses those labels. Before cutover, check the legacy selector defined in your pinned contributor workflow as well. Apply current priority, owner and capacity checks before claiming.

## Blocked

- WSL rollout waits for the reviewed operator packet, access decision and service and exposure checks listed in [PR #37](https://github.com/1baker/agent-homelab/pull/37). The merged PR records Source preparation.
