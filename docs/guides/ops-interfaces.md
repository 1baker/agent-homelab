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
independent protections. See the [record parser and freshness checks](../../src/agent_homelab/agent_wake.py)
and [Windows worker](../../src/agent_homelab/agent_wake_windows_worker.py).

## Service requirements and inventory

Ops supplies the service identity and owning node, protocol, observed upstream
address and port with provenance, required clients and routes, existing
authentication requirements, and available health evidence. A request should
identify the exact source revision or fixture digest and flag unknown operands.

Agent Homelab owns the selection and validates the result under the
[inventory schema](../../src/agent_homelab/homelab.schema.json) and its semantic
checks. The handoff back to Ops identifies the inventory revision or digest,
the rendered node tree and its digest, and the deployment plan with its exact
destination and prior tree reference. Ops checks those references and its
service requirements before accepting the handoff. Missing port provenance,
an incompatible protocol or an unverified preimage holds the affected handoff.
A successful fixture or offline plan does not qualify a live endpoint.

## Compatibility and rollback

Before a change, pin the current producer and consumer and the proposed
rollback pair. The minimum synthetic matrix exercises current/current, each
mixed pair, and prior/prior. Use the same valid, stale, future, unsupported,
duplicate-key and UNKNOWN wake cases for each pair. For the inventory
handoff, exercise one valid synthetic route and verify refusal of missing port
provenance. Both owners record their results against the exact source revisions.

An independent rollback is eligible only within the matrix of exact pairs
that passed. Before an operational rollback, separately verify the installed
artifacts and runtime bindings for the actual pair, plus any network or
deployment preimages. Keep the rollback hold when those pins or checks
are missing. For a wire-shape change, review the new version and an explicit
transition window before changing either producer or consumer.
