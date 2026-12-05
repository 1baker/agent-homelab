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
   restart. Chief restores exact thread identities once.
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

A post-switch verdict also requires the exact reviewed exposure matrix.
Its SHA-256 must match the supervisor's scope binding. The version 1 matrix
uses a `targets` mapping from opaque target identifiers to `tailnet`,
`bastion`, or `private`. Every class must be present. Distinguish
application paths even when they share one proxy port. Model unrelated
proxy paths and control origins as private targets.

The post-switch evidence uses an `exposure` object with one
`allow` or `deny` observation per approved target from each of
`approved_tailnet`, `bastion`, and `lan`. The collector must bind its
actual vantage point and authenticate the positive application checks.
The evaluator allows only each identity's corresponding target class.
Unknown, missing or unexpected observations require rollback even if
the aggregate service checks claim success. Keep actual endpoints in the
private owner matrix.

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
time and actual user profile before every callback. Before requesting WSL
shutdown it rechecks the restored configuration digest and both firewall
stores. The shutdown callback invokes only the Windows system copy of WSL
with its shutdown option. A subprocess timeout or ambiguous result belongs
to the supervisor's existing reservation and manual-recovery path.

Keep this binding behind the approved supervisor. The caller supplies
the validated packet, private state directory, bounded subprocess
execution and independent post-recovery baseline proof. The Windows
callback fixture uses stub operations and makes no host changes.

### Windows callback transport

The Python supervisor builds callbacks around one fixed PowerShell
bridge. It passes a bounded private JSON binding on stdin and sends a
fixed operation name. PowerShell emits a short verified or uncertain
reply. The caller treats deadline expiry, unexpected output and nonzero
exit status as uncertain. The once-only supervisor retains custody after
uncertainty and does not repeat the callback. Post-recovery validation is
a separate owner-bound callback. Fixtures exercise both sides with the
actual Windows mutation callbacks stubbed.

The supervisor reserves both terminal outcomes in the same attempt
directory. A durable retain receipt preserves the verified cutover when
later evidence is missing. A durable rolled-back receipt prevents another
rollback or a late retain. An incomplete or uncertain reservation blocks
automatic redispatch and requires owner recovery.

### Windows owner launcher

Prepare a separately reviewed private owner request with its exact digest.
The request binds the owner SID, original Windows boot, attempt, reviewed
packet and exposure digests, and collection and recovery-proof windows.
The launcher queries the Windows owner and actual boot from PowerShell.
It accepts post-switch and recovery evidence from the protected collector
directory only when it matches that Windows boot. It stages exact approved
backup bytes only on the rollback path. Completion of rollback requires
fresh NAT service readback from a recovered guest. If that proof is absent
or uncertain, the recorded reservation leaves the attempt for the owner.

The current fixtures exercise timeout recovery, replay and proof refusal.
The launcher must be reviewed with its exact private runtime inputs
before any operator arms it.
