# Interfaces with agent operations

Agent Homelab owns inventory, port allocation, network exposure, and ingress
authentication. The agent operations owner supplies service requirements and
owns the WSL wake snapshot producer. Changes to either interface require
evidence from both sides. Host releases remain separately approved and reversible.

## Wake snapshot C1 v1

The Ops publisher writes one bounded UTF-8 JSON record to its qualified private
state directory. The Homelab Windows reader uses the configured WSL snapshot
binding and accepts at most 4,096 bytes. The record describes observed work.
Host identity, privilege, and action approval come from separate bindings.

| Field | Meaning |
| --- | --- |
| `at` | Observation time, a nonnegative integer Unix epoch second. The writer truncates its wall-clock milliseconds to seconds. |
| `seq` | Nonnegative publisher sequence value. The current scheduled publisher uses the observation timestamp in milliseconds. It carries no independent identity or replay authority. |
| `reasons` | Unique members of `turn`, `handoff`, `pro`, `helper`, and `waiter`. These describe independently observed active work. |
| `busy` | Boolean true when the reason list is nonempty. False requires qualified idle evidence. |

C1 v1 is the closed four-field shape. There is no version field on the wire.
An additional field, unsupported reason, unexpected type, duplicate JSON key,
or inconsistent busy value fails validation. JSON `null` represents UNKNOWN.
A missing, unreadable, malformed, stale, or future record provides no idle
evidence. The writer publishes UNKNOWN when it cannot prove busy or idle, and
retains an existing record if its writer binding cannot be revalidated.

Both ends compare the same epoch seconds. The reader accepts age 0 through 300
seconds inclusive. The publisher also checks freshness and the narrower
deadline of any time-limited evidence before publication. A previously fresh
record ages out. Readers treat a clock mismatch as unqualified and retain
independent protections. See the [snapshot reader](../../src/agent_homelab/agent_wake_reader.py),
[record parser and freshness checks](../../src/agent_homelab/agent_wake.py),
and [Windows task binding and attestation](../../src/agent_homelab/agent_wake_windows_task.py).

## Service requirements and inventory

Ops supplies the service identity and owning node, protocol, observed upstream
address and port with provenance, required clients and routes, existing
authentication requirements, and available health evidence. A request should
identify the exact source revision or fixture digest and flag unknown operands.

Agent Homelab owns the selection and validates the result under
`schema_version: 1` of the [inventory schema](../../src/agent_homelab/homelab.schema.json)
and its semantic checks. The generated plan records the destination, desired
rendered tree digest, and previously observed destination digest if available.
The inventory owner separately supplies the exact inventory revision or
digest and a verified rollback reference for the previous tree. That reference
identifies the retained artifact or backup, its digest, and the destination
it restores. An observed digest alone does not establish that the previous
bytes are available to restore. Ops checks those references and its service
requirements before accepting the handoff. Missing port provenance, an
incompatible protocol, or an unverified preimage holds the affected handoff.
An offline plan does not qualify a live endpoint.

## Compatibility and rollback

Before a change, pin the current producer and consumer and the proposed
rollback pair. The minimum synthetic matrix exercises current/current, each
mixed pair, and prior/prior. Use the same valid, stale, future, unsupported,
duplicate-key and UNKNOWN wake cases for each pair. For the inventory
handoff, exercise one valid synthetic route and verify refusal of missing port
provenance. Both owners record their results against the exact source revisions.

The synthetic source compatibility window recorded on 2026-12-06 consists
of these four exact pairs. Each passed the wake and inventory cases above.

| Ops producer revision | Agent Homelab consumer revision | Source result |
| --- | --- | --- |
| `ec8f1c86b978780be902d02dc5172911877b5bb4` | `8507f5c5f10b4ac0bd3098ee87d80252495ec610` | Pass |
| `ec8f1c86b978780be902d02dc5172911877b5bb4` | `bb80b4ce24c4fc55f9dfa0bf5d0f41dbf6d6ea3d` | Pass |
| `e2bb93e5818e8d846e9f1c6a83917f81737ce69a` | `8507f5c5f10b4ac0bd3098ee87d80252495ec610` | Pass |
| `e2bb93e5818e8d846e9f1c6a83917f81737ce69a` | `bb80b4ce24c4fc55f9dfa0bf5d0f41dbf6d6ea3d` | Pass |

These are source results. Installed rollback is unqualified. Before an
operational rollback, separately verify the installed
artifacts and runtime bindings for the actual pair, plus any network or
deployment preimages. Keep the rollback hold when those pins or checks
are missing. For a wire-shape change, review the new version and an explicit
transition window before changing either producer or consumer.
