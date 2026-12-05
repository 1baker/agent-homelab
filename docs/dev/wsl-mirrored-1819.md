# WSL mirrored networking cutover

**State: OPEN**

## Current state

The existing NAT deployment remains the rollback baseline. Exact listener,
forward, route and identity evidence belongs in the private operator inventory.
Complete the service-to-consumer map and the owner-approved access list before
sizing the live change. Chief owns the operational application and PM owns
the restart. This plan defines the acceptance sequence for the later review
of the plan and operator scripts.

## Network alternatives

| Mode | Benefit | Exposure and recovery |
| --- | --- | --- |
| NAT with hardened reverse tunnels | Retains existing host-to-guest and private reverse-relay paths. | Narrow inbound exposure, with explicit additional forwarding for selected devices. This is the rollback mode. |
| Mirrored with explicit filters | Provides shared IPv4 localhost and supports the selected tailnet experience. | Wildcard guest binds can become reachable on additional interfaces if effective policy allows them. Qualify host/guest collisions, firewall merge behavior and both address families. |
| NAT with a separate guest tailnet identity | Permits identity-based guest access while keeping NAT. | Adds another enrolled device and direct guest route. Limit any grant to the bastion to the minimum required path. |

Mirrored is the selected target. Keep guest origins on loopback where
supported and use a specifically scoped tailnet entry point for each
approved service. Apply Hyper-V default-deny inbound policy to WSL and
confirm the effective result, including merged host policy. A source-prefix
restriction limits network scope. Tailscale grants restrict identities and
destination ports. Validate both layers and keep Bastion identity separate
from the operator's clients.
[WSL networking](https://learn.microsoft.com/en-us/windows/wsl/networking)
[Hyper-V firewall](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/hyper-v-firewall)
[Tailscale grants](https://tailscale.com/docs/features/access-control/grants)

## Owner inventory requirements

- For each Windows and WSL listener, record protocol, bind family, port,
  owner unit or process, consumer, existing delivery path and intended
  exposure. Include wildcard and multicast sockets, Docker-published ports,
  automatic localhost forwarding, other configured port forwarding, and
  Windows-only origins consumed from WSL.
- Separate approved tailnet paths, current Bastion loopback relays and
  local-only services. Keep browser driver, CDP, VNC, database, developer
  and agent-control origins local. Confirm which authenticated dashboard
  and viewer route serves the intended browser before granting access.
- Verify the code-generation UI and backend pair. A proposed tailnet-only
  UI path uses protected transport and a user-provided key only after UI
  handling and retention are qualified. Keep the backend process
  environment keyless. A credential-injecting proxy needs separate review.
- Keep unauthenticated model endpoints off the LAN and internet. Restrict
  the approved tailnet model endpoint by identity and destination port.
- For wildcard local-only listeners, identify their owning configuration
  and use explicit loopback where supported. Apply the same rule to
  approved private Docker host publishes. Preserve container-internal
  routes and outbound transport.

## Reverse relay hardening

Preserve loopback-only binds on the bastion and migrate the approved relay
units to a dedicated tunnel-only identity and key. Verify a key policy
with `restrict`, `port-forwarding` and the exact approved
`permitlisten` values, with no command or interactive session. Because
`port-forwarding` re-enables forwarding after `restrict`, confirm the
effective account policy allows remote forwarding only. Preserve the
separate interactive access and recovery routes. Archive the affected
configuration privately before applying a reviewed change. Test approved
forwards and confirm unexpected remote listen requests are refused.
[OpenSSH key format](https://man.openbsd.org/sshd.8#AUTHORIZED_KEYS_FILE_FORMAT)
[OpenSSH forwarding policy](https://man.openbsd.org/sshd_config.5#AllowTcpForwarding)

Qualify the failed DEV relay in a separate owner-reviewed packet. Preserve
its exact unit and drop-in preimages, verify all three DEV reverse legs and
their selected local upstreams, qualify the tunnel-only key, then set
`Restart=always` and retire only the obsolete mirrored-298
`STARTUP-HOLD` condition. Before admitting cutover, verify the exact
effective unit, one bounded recovery rehearsal and a successful response
through each intended relay. Restore the saved unit and drop-in if any
qualification fails. An active unit or a listening port alone is insufficient.

## Verification and rollback

1. Establish an owner baseline in NAT. Record effective firewall behavior,
   tailnet grants, TCP and UDP inventory, Docker publications, relay targets,
   and exact service ownership. Resolve known failed relays before marking
   the baseline ready. Preserve unrelated startup holds.
2. Rehearse the Windows-side rollback script with disposable inputs and
   stubbed operations. Preserve the exact NAT backup, filter state and
   affected rebinding configuration. A separate Windows supervisor must
   retain the recovery path when WSL goes away. Missing, expired or failed
   required checks trigger rollback once. Verify restored settings and
   service readback after the authorized recovery action.
3. Obtain two Native reviews at the same frozen plan-and-script revision
   before the live application. Chief stages the approved identity grants,
   filters and owner-approved rebinds. PM coordinates the quiet window and
   restart. Chief restores exact thread identities once. Any Linux or Docker
   rebind has its own owner-reviewed preimage, revert command and service
   readback. Hold cutover until both the rebind and its independent rollback
   have a verified packet, or leave that service unmodified. The Windows
   supervisor owns only the WSL config and reviewed Windows firewall delta.
4. Replay the baseline after restart. Check listener continuity, Windows and
   WSL localhost, authenticated dashboard and viewer, approved browser and
   agent status calls, lab-clock path, all reverse relays, model health and
   any registered capture and memory tools. Require the intended display
   owner, an idle healthy driver and clean CDP readback before accepting
   graphical service recovery. A historical display crash followed by CDP
   refusal calls for display qualification before the downstream check.
5. Exercise a bounded approved endpoint matrix. From an approved tailnet
   client, verify the intended authenticated paths. From a LAN client
   outside the tailnet, verify direct access is denied. From the bastion,
   verify its intended relay paths and denial of unrelated direct paths.
   Capture evidence for both IP families where supported. Missing evidence
   stays unknown and cannot pass a required check.
6. Keep the rollout open until Chief posts complete readback, the prescribed
   rollback criteria pass and the operator confirms the phone workflow.

The listener acquisition code, executable checklist, rollback rehearsal and
live readback are separate reviewable slices. This Source plan records no
live execution or environmental acceptance.

### Offline evidence verdict

The checklist evaluator reads one JSON object from stdin and emits one JSON
verdict on stdout. Its supervisor supplies the expected phase, exact boot
and attempt identifiers, approved scope SHA-256 and collection time bounds.
The evidence includes those same bindings, the observed network mode, its
Unix observation time, and the phase's required check names with normalized
outcomes. The collector owns the meaning and provenance of every check.
In particular, the registered-tool check documents expected registration
state and the positive checks for tools that are present.

A complete NAT baseline can return `baseline_ready`. Invalid or incomplete
baseline evidence returns `baseline_blocked`. After the switch, complete
mirrored-mode evidence can return `retain_mirrored`. Invalid, incomplete,
failed or stale post-switch evidence returns `rollback_required`. A
verdict is a data handoff to the independent Windows supervisor. It does
not execute commands, change settings or restart WSL.

### Windows-host rollback supervisor

The offline supervisor accepts the checklist verdict for the explicitly
armed post-switch attempt. It reserves that attempt in the owner's private
Windows state directory before dispatching any recovery work. Then it
restores the WSL configuration and firewall, verifies both, requests WSL
shutdown once and verifies the recovered baseline. Failure to verify restored
settings stops before shutdown. A crash or ambiguous operation leaves the
reservation in place for manual recovery.

The current implementation rehearses this sequence with stub operations.
A later owner launcher must bind the exact attempt and backup digests,
qualify the private Windows directory and provide bounded operations with
positive readback. Keep this supervisor outside WSL so it survives the
guest shutdown. The live Windows bindings require exact-head review.

### Per-target exposure evidence

A post-switch verdict requires the version 2 exposure matrix and its
exact SHA-256. Each fixed service role has its own target, including
authenticated dashboard and viewer paths, their denied shared-proxy
neighbor, Windows and WSL control and backend ports, expected DEV
absences, guest-local transport, and each production and DEV reverse
relay. Every other known shared-proxy path and current transient listener
from the protected inventory gets a distinct target before review.
Keep the existing Windows tailnet download route separate from the new
phone allowlist. The new authenticated routes are exactly the dashboard,
viewer, screenshot UI and Ollama. The retained download is the only
retained positive. Each Bastion positive is a named approved relay.
Additional inventory roles may be private or absent, and cannot extend
access. The owner requalifies the role and endpoint bindings when the
underlying inventory moves.

For each target, pin a digest of its private endpoint record, including
logical host, transport, address, port and route or Unix path as applicable.
Record the transport, expected lane and explicit IPv4 and IPv6 support in
the matrix. One distinct private digest binds each of the approved tailnet,
Bastion, non-tailnet LAN and owner baseline vantage identities. Observations
must return those same vantage and endpoint digests and the expected
result for each family, with `unsupported` only where explicitly reviewed.
The owner also supplies local evidence for Unix listeners and distinguishes
verified localhost or container custody from expected absence. Tailnet
application positives must confirm authentication. Unknown, missing and
extra observations require rollback even when aggregate checks pass.
Endpoint records and collector configurations stay in protected custody.

### Passive Windows baseline acquisition

The Windows PowerShell collector captures TCP listeners, UDP endpoints,
process names, configured portproxy rows and the WSL Hyper-V active policy.
A failed query is `unknown`. A successful empty query is `observed`
with an empty list. An observed firewall setting still requires policy
interpretation and independent exposure evidence. Keep the raw stdout in
private custody. Avoid committing listener addresses, rules or identities.

### Passive WSL baseline acquisition

The WSL collector records networking mode, socket binds and available
process owners, interface addresses, Docker publications and user-service
state. It emits no process command lines, environment values, interface
hardware addresses or service descriptions. Failed or unparseable
sections stay unknown. Keep the actual snapshot with the private Windows
evidence and compare both before running any service or exposure checks.

### Windows config rollback binding

The config restore primitive accepts an owner-selected `.wslconfig` and
separately preserved backup. Require the exact reviewed candidate and
backup digests. Stage the backup on the same volume, verify it, replace
the current file atomically and verify the restored bytes before
reporting success. The owner supervisor retains exclusive control of the
profile path and its parent directories throughout the operation.
Unexpected file identity or content stops recovery for operator review.

The fixture uses disposable Windows files only. Firewall restoration,
rollback admission and any WSL shutdown are separate owner-bound steps.

### Firewall rollback boundary

The owner must supply reviewed baseline and candidate snapshots of the
local WSL Hyper-V policy. Existing rules must match by name and complete,
canonical rule fingerprint. Candidate rules may only add the approved
cutover-owned names and change the inbound default. Abort before dispatch
if the current normalized state differs from the reviewed candidate.
Remove only the reviewed added rules and restore the previous default.
Require exact normalized readback before allowing restart.

The fixture uses stubbed policy reads and writes. The live supervisor
still needs qualified local-store bindings, a reviewed fingerprint
implementation covering all actionable rule fields, and an effective
policy readback that includes host and managed policy precedence. This
binding inherits the supervisor's once-only rollback reservation.

The WSL policy fingerprint collector reads the persistent and effective
Hyper-V stores separately. It binds the WSL creator identity, keeps a
separate fingerprint of non-inbound settings, and normalizes rule
property order and address and port lists. Enforcement counters and
store provenance are excluded from the rule fingerprint. Inbound-default
enumeration and fingerprints are inputs to owner verification. Preserve
the effective-store readback as a separate gate before any shutdown.

The Windows rollback binding uses the exact local WSL rule object when
removing an approved rule, and targets the WSL creator identity when
restoring the local default. It checks the reviewed effective policy
before dispatch and reads it back after restoring persistent settings.
Failure in either store stops the rollback sequence before WSL shutdown.
It is exercised with stubbed NetSecurity cmdlets. The owner must bind and
qualify the actual Windows launch, scope and preserved snapshots.

### Private Windows rollback packet

Pin the exact packet SHA-256, attempt, pre-switch Windows boot and
approved exposure-scope digest in the owner launcher. The launcher supplies
the independently observed post-switch Windows boot at execution. The
reviewed packet can freeze before restart and can still be validated if
WSL itself fails to boot. The packet references five local artifacts beside it:
the NAT backup, mirrored candidate, persistent/effective firewall
baseline and candidate, and approved exposure matrix. Verify each exact
SHA-256 and keep the packet and artifacts in one owner-exclusive Windows
directory. The validator rejects unapproved paths, alternate data stream
syntax, reparse points, extra fields, stale boot identities and a
mismatched networking mode. Treat validation as input admission only.
The Windows supervisor still owns execution, effect readback and recovery.

### Composed recovery rehearsal

The recovery coordinator verifies the reviewed packet before selecting any
operation. It evaluates WSL evidence against the exact exposure bytes read
from that packet. A positive report retains mirrored mode. A bound failure
starts once-only rollback, and absent or unqualified evidence remains
pending until the collection deadline. After the deadline, the independent
Windows boot identity allows rollback even if WSL never started. The
fixture exercises the full decision and sequencing path using fake
operations. The qualified Windows host still needs a protected launcher
to supply the trusted context and run its fixed Windows callbacks.

### Owner-side Windows operations

The Windows operation binding checks the current Windows SID, native boot
and profile before every callback. The protected request pins the profile
`.wslconfig` alias and exact target. Compare the alias with the real
profile and accept only the reviewed regular file or the reviewed absolute
symbolic link to a regular target. Stage and atomically replace the target on
its own volume. Verify the alias still resolves to the same file and read
back restored bytes.

Read and validate both config operands and both firewall stores, including
the reviewed rule delta, before replacing anything. Recheck the firewall
before config replacement. Check the expected intermediate persistent
snapshot before each rule or default write, and validate the exact native
rule fingerprint immediately before removal.
Before requesting shutdown or restarting, confirm restored config and
firewall readback. A callback failure stays in the once-only reservation
and requires the owner to reconcile the partial or uncertain outcome.

### Windows callback transport and terminal verdict

The launcher resolves native System32 through the Windows API before the
first PowerShell identity query. The identity query and all callbacks use
the same native PowerShell path and use a minimal child environment rooted
at System32. The bridge disables discovery and imports only the required
module manifests from the native PowerShell module directory. The bridge
carries a bounded private JSON
binding through stdin and uses one fixed operation name per callback.
Timeout, unexpected output or nonzero exit remains uncertain.

Reserve both terminal outcomes in the same attempt directory. Bind terminal
receipts to the exact owner request, rollback packet and actual post-switch
Windows boot. An incomplete, legacy, mismatched or uncertain reservation
never authorizes redispatch. A verified retain or rollback replays only under
the exact original binding.

### Windows owner launcher and recovery witness

Prepare a separately reviewed schema 2 owner request. Pin its digest and bind
the owner SID, baseline Windows boot, attempt, packet and exposure digests,
config alias and target, exact installed WSL distro, collector digest and
finite collection windows. Before evaluating post-switch evidence, a
protected Windows owner witness must record the actual guest boot for that
distro, attempt and request independently of the service collector. It
writes `post-switch-witness.json`; the service collector supplies
`post-switch.json` on the same verified boot. A missing witness cannot
retain mirrored mode.

On rollback the native actor shuts WSL down, confirms success, then starts
only the selected distro through the Windows system WSL command if the
reviewed window still has time remaining. The restart subprocess receives
the lesser of that remaining time and its normal callback limit. It reads
the new guest's kernel boot ID and uptime directly through that invocation.
An old boot, an uptime predating confirmed shutdown or a failed start leaves
the reservation for manual recovery. The launcher's new per-attempt
challenge binds the witnessed guest, Windows boot, owner request, distro,
scope and nonce. Run the exact bytes of the owner-reviewed
`recovery-collector.py` once under the current isolated native Python
interpreter with the challenge file path. The collector reads the challenge,
independently observes NAT and the required baseline services on that boot,
and returns one bounded JSON object. The supervisor checks freshness and
the exact challenge before recording success. A stale or synthetic baseline
file cannot supply the boot witness or prove recovery.

Chief must qualify the exact owner request, Windows witness and collector
implementation, runtime and data custody before arming a live attempt.
Offline fixtures use disposable symlinks, stubbed host operations and
synthetic proof. They establish the checks and sequencing in Source.
