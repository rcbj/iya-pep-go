<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# iya-pep

The [iya-sts](https://github.com/rcbj/iya-sts) remote Policy Enforcement Point, embedded in a Go application. The design is in [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206). The package is not yet published.

## Modes

- **`local`** (the default) evaluates the bound application's XACML policies in process. It pulls `GET /xacml/pep/policies?scope=bound-application` and the realm's AuthZEN catalogue, and refreshes them on a `pep-policies-changed` Shared Signals event, at `fallbackPollMs` (5 minutes) while a stream is requested, or at `pollIntervalMs` (15 seconds) when the host has no signal stream.
- **`central`** asks iya-sts for every decision (`POST /access/v1/evaluation`). `permitCacheMs` may cache a Permit for at most 60 seconds. A failed evaluation or heartbeat drops every cached Permit until an evaluation succeeds.

### Policy revisions (`local`)

The service numbers every change to a realm's policies with a **revision**, one higher than any before it (iya-sts#2352), and `GET /xacml/pep/policies` carries it: a top-level `revision`, a `revision` on each policy row, and a `Policy-Revision` header on the `200` and the `304`. Two pulls answered by two nodes a moment apart can arrive in either order, and the revision is how the PEP tells the newer answer from the older one.

- **An older set is not installed.** A set whose `revision` is lower than the one held is discarded and the held set kept, unless three answers in a row agree on it (below). That is expected, not an error, and is counted in `Status().PullsRefused`. Only a strictly lower revision is refused: a set at the revision held under a new token is installed and its token adopted, because the service changes the token without raising the revision for a change that decides nothing (a description, an orphan mark).
- **A document never goes backwards.** The PEP keeps each held policy's revision, and refuses a set that sends one of them at an older revision; that refusal is reported on `Status().LastError` until a set is installed.
- **A `304` raises the revision held** when its `Policy-Revision` is higher (a change outside the application's policies). A lower one lowers it only after three agreeing answers (below).
- **When the service's revision goes down, the PEP follows it after three agreeing answers.** A restore of the service's database from a backup rolls the revision back with the policies, and a memory store that restarts numbers from 1 again. One stale answer from a node a moment behind is refused, but `pep.RegressionAgreements` (3) pulls in a row that name the same lower revision under the same token are the service, not a race: the PEP adopts that revision as its new floor and installs the set, its document revisions replacing the ones held. A `304` whose `Policy-Revision` is lower lowers the revision held after the same three. Any answer that installs normally, or names another revision or token, starts the count again. Pulls are serialised, so each of the three is asked after the one before was answered; with the default 15-second poll the PEP has recovered within about 45 seconds (sooner on a `pep-policies-changed` event, or by calling `PullNow`). The refusal is logged once at warn through `log/slog` when it starts for a revision and token, and the adoption once at warn.
- **The first pull is a full pull, and authoritative.** A pull sent with no held token installs whatever the service sends and replaces the revision and the document revisions held. The PEP has no public way to drop its token and force one; `PullSet` with a `Held` that has no `PolicyToken` makes one.
- **The per-document check runs whenever the answer numbers its rows**, even when it carries no top-level revision.
- **Two answers at the same revision with different tokens:** pulls are serialised, so the answer installed last was also asked last, and its token is kept.
- **`503 temporarily_unavailable` keeps the held set.** The service is still numbering a change; the PEP pulls again after `Retry-After` or at its next scheduled pull, whichever is sooner (never sooner than a second). `PullNow` returns no error for it, and it is counted in `Status().PullsDeferred`, not as a failure.
- **The heartbeat reports `policyRevision`**: the revision held, or `null` while none is. The service then counts the PEP current only while it holds the current token and the current revision.
- **`Status().PolicyRevision`** is the revision held (a `*int64`), beside `Status().SyncToken`. Nil while nothing is held, and from a service that sends no revisions.
- **A service from before revisions** sends none, and the PEP follows its sync token alone, exactly as before. A set without a revision is installed by its token and clears the revision held.
- **`central` mode** pulls no policies, so none of this applies to it, and its heartbeat sends no `policyRevision`.

Both modes take the same AuthZEN-shaped request. Only a Permit is HTTP 200. Deny, Unavailable, a missing policy, an unreachable PDP, a bad answer, an engine fault, and a panic while deciding are HTTP 403.

## Use

```go
import "github.com/rcbj/iya-pep-go"

cfg, err := new(pep.PepConfig).FromMap(section, "https://sts.example/realm/shop", "orders")
guard, err := pep.Create(cfg)
err = guard.Start()

subject, err := pep.Subject{}.UserOf("alice", claims) // claims is a map[string]any
decision := guard.Decide(subject, pep.Access{}.Of("read", "order", "42"))
switch decision.Kind() {
case pep.KindPermit:
	// discharge decision.Obligations(), then serve
default:
	// pep.KindDeny or pep.KindUnavailable: 403
}
status := decision.HTTPStatus() // or let the PEP choose: 200 for a Permit, 403 for anything else

guard.OnPolicyEventMap(payload) // a verified pep-policies-changed event
guard.Stop()
```

- **The subject** is a claims map the host library builds from its own sign-in. Only the claims the realm's catalogue declares are sent, because the service refuses an evaluation that names any other.
- **`Decide` never returns an error, and every failure is a 403.** No policy held yet, a service that can't be reached or answers badly, an engine fault, or a panic while deciding is Unavailable, never a Permit. A missing attribute is a Deny. A processing or syntax error is Unavailable.
- **A cached Permit does not outlive an outage.** In `central` mode with `permitCacheMs`, a failed evaluation or a failed heartbeat drops every cached Permit, and none is served until the service answers an evaluation again.
- **Obligations:** a Permit carries only obligations of the types named in `supportedObligations`. Anything else turns the Permit into a Deny.

### Plain Go values, or the package's own JSON

A host library holds its configuration, its claims and its events as `map[string]any`, so the package takes them as they are:

| Plain Go values | The package's own JSON types |
|---|---|
| `(*PepConfig).FromMap(map[string]any, pdpURL, application)` | `(*PepConfig).FromJSON(*Object, pdpURL, application)` |
| `Subject{}.UserOf(id, map[string]any)` (an error for a claim `encoding/json` cannot write) | `Subject{}.User(id, *Object)` |
| `(*Pep).OnPolicyEventMap(map[string]any)` | `(*Pep).OnPolicyEvent(Node)` |
| `NodeOf(any)`, `ObjectOf(map[string]any)` | `Load`, `ParseObject` |

A value goes through `encoding/json`, so a `float64` holding a whole number (what `json.Unmarshal` gives a number) is an integer, and `1000.5` is refused where an integer is required, as `FromJSON` refuses it.

## The PEP's credential

The PEP is a service account with a key of its own: EC P-256, or RSA of 2048 bits or more. With it, the PEP:
- signs an RFC 7523 self-assertion through the `sts-remote-pep` client;
- gets a DPoP-bound token for each audience: `xacml:pep`, `xacml:pep-audit` and `authzen:evaluate`.

The key is generated where the application runs and never leaves it. Only a certificate request goes to iya-sts: the key is certified, and the PEP bound to its application, with the management API's `issue-pep-credential` (`POST /admin-api/xacml/issue-pep-credential`), after the PEP's entry has joined the realm's remote-PEP group, which makes it a service account. Each library's install script (`configure_iya_sts.py --pep`) runs every step. `KeyThumbprint()` is the key's RFC 7638 thumbprint, so the host library can refuse a configuration where the PEP's key is one of its own (`PEMThumbprint` gives the thumbprint of a PEM key). `ReloadKey()` reads a rotated key at once; otherwise the file is checked every 30 seconds.

### Signatures it makes and verifies

The PEP signs its self-assertion and its DPoP proofs with ES256 or RS256, by the kind of key. It has no post-quantum algorithm: an ML-DSA or composite key is refused as a configuration error.

It verifies no signature itself. The service answers it over TLS, whose server certificate is checked, and it treats its access token as opaque. The host library verifies the signal stream before it calls the PEP. So the realm may sign its tokens in any algorithm, post-quantum ones included, without a change here.

## Configuration

`FromMap` (or `FromJSON`) reads a library's `pep` section. A member it does not know is refused, JSON keys are camelCase, and a legal zero stays zero. A number must be an integer: `1000.0`, `1e3` and a negative number are refused.

| Member | Default | Range | |
|---|---|---|---|
| `name` | (required) | 1 to 128 of `[A-Za-z0-9._-]` | The PEP's service account. |
| `mode` | `local` | `local` or `central` | `local` pulls the bound application's policies and decides in process; `central` asks the service for every decision. Both are always compiled. |
| `assertionKey` | (required) | a file | The path of the PEP's private key, in PEM. |
| `clientId` | `sts-remote-pep` | not empty | The client the assertion is made through. |
| `pdpUrl` | the library's issuer | an http(s) URL with no query or fragment | The service, with `/realm/<id>`. |
| `application` | the library's client | not empty | The application the PEP is bound to. |
| `pollIntervalMs` | 15000 | 1000 to 86400000 | `local` without a signal stream. |
| `fallbackPollMs` | 300000 | 1000 to 86400000 | `local` with one. |
| `heartbeatIntervalMs` | 30000 | 1000 to 86400000 | |
| `decisionRecords` | true | | `local`: each decision is sent to the service's audit log. |
| `permitCacheMs` | 0 | 0 to 60000 | `central` only; a `local` PEP with a cache is refused. |
| `permitCacheMaxEntries` | 10000 | 1 to 1000000 | `central`: the most Permits the cache holds. It is a least-recently-used cache: a hit makes a Permit the most recent, and an insert over the cap evicts the least recent. Expired Permits are dropped when read, from the cold end on an insert, and by a sweep each second. |
| `signals` | false | | The host hands over `pep-policies-changed` events. |
| `supportedObligations` | `[]` | strings | Obligation types the application discharges. A Permit carrying any other is a Deny. |
| `tlsCa` | | PEM certificates | Trust anchors for the service, added to the system roots. A block that is not a certificate refuses the configuration. |
| `timeoutMs` | 10000 | 100 to 86400000 | Each back-channel request. |

## Goroutine safety

- **One `*Pep` is shared by every request goroutine.** `Decide`, `OnPolicyEvent`, `SetEventStream`, `PullNow`, `Status`, `KeyThumbprint` and `ReloadKey` may be called from any number of goroutines at once, and `Start`, `Stop` and `Close` may race them and each other.
- **A Permit never outlives a policy change.** `OnPolicyEvent` and a failed evaluation or heartbeat clear the Permit cache and start a new generation; a central evaluation that was already in flight answers its caller but is not cached.
- **Pulls are serialised.** `PullNow`, the pull an event asks for and the background pull run one at a time, each from the set the last one installed, and each one's revision check and install are one step under the same lock, so of two pulls finishing in either order the PEP ends on the newer revision.
- **The configuration is read-only once `Create` has it.** Change a `PepConfig` before `Create`, never after; `Config()` returns the same object, for reading.
- **A `Decision`, `Subject` or `Access` belongs to one goroutine.** The PEP copies what it caches, so a caller may keep or change what it was given.

## Tests

```sh
docker build --target test .
```

- **The engine:** it must match the reference engine on every case of the pinned corpus (`src/test/resources/corpus/`, iya-sts's `xacml/pep-corpus` version 1).
- **The AuthZEN mapping:** held to the table the service and the container PEP are held to (`src/test/resources/authzen/`).
- **Both modes and the control plane:** run against a stub PDP (`central_test.go`, `local_test.go`).
- **Policy revisions:** `revisions_test.go`, against the same stub, including a restored (lower) revision adopted after three agreeing answers, a lower `304`, a full pull, and the single stale answer that is still refused.
- **The trust anchors:** `tls_test.go` reads `testdata/`.
- **Concurrency:** `concurrency_test.go` (`TestConcurrency…`): parallel decides for different subjects in both modes, a policy event and a service failure during a central evaluation, concurrent pulls (and pulls answered revisions N and N-1 in either order), the cache bound, and `Start`/`Stop` under load. The image runs the whole suite under `go test -race`, with and without `-tags iyapep`.

The image is `golang:1.27-bookworm`. The OASIS corpus under `src/test/resources/corpus/oasis/` is Apache-2.0; see `src/test/resources/corpus/PROVENANCE.md`.

## License

MIT, in `LICENSE`.
