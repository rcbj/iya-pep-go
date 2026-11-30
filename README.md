<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# iya-pep

The [iya-sts](https://github.com/rcbj/iya-sts) remote Policy Enforcement Point, embedded in a Go application. The design is in [iya-sts #1206](https://github.com/rcbj/iya-sts/issues/1206). The package is not yet published.

## Modes

- **`local`** (the default) evaluates the bound application's XACML policies in process. It pulls `GET /xacml/pep/policies?scope=bound-application` and the realm's AuthZEN catalogue, and refreshes them on a `pep-policies-changed` Shared Signals event, at `fallbackPollMs` (5 minutes) while a stream is requested, or at `pollIntervalMs` (15 seconds) when the host has no signal stream.
- **`central`** asks iya-sts for every decision (`POST /access/v1/evaluation`). `permitCacheMs` may cache a Permit for at most 60 seconds. A failed evaluation or heartbeat drops every cached Permit until an evaluation succeeds.

Both modes take the same AuthZEN-shaped request. Only a Permit is HTTP 200. Deny, Unavailable, a missing policy, an unreachable PDP, a bad answer, an engine fault, and a panic while deciding are HTTP 403.

## Use

```go
cfg, err := new(pep.PepConfig).FromJSON(section, "https://sts.example/realm/shop", "orders")
guard, err := pep.Create(cfg)
err = guard.Start()

decision := guard.Decide(pep.Subject{}.User("alice", claims), pep.Access{}.Of("read", "order", "42"))
status := decision.HTTPStatus() // 200 for a Permit, 403 for anything else

guard.OnPolicyEvent(payload)
guard.Stop()
```

`decide` does not return an error for a PEP failure. No policy held yet, a service that cannot be reached, an engine fault, or a panic while deciding is Unavailable, never a Permit. A missing attribute is a Deny. A processing or syntax error is Unavailable. A Permit whose obligation the host did not declare in `supportedObligations` is a Deny.

`FromJSON` reads a library's `pep` object. `name` and `assertionKey` are required. `mode` defaults to `local`, `clientId` to `sts-remote-pep`, `pollIntervalMs` to 15000, `fallbackPollMs` to 300000, `heartbeatIntervalMs` to 30000, `decisionRecords` to true, `permitCacheMs` to 0, `signals` to false, and `timeoutMs` to 10000. An unknown member is refused. JSON keys stay camelCase. A legal zero stays zero.

The assertion key is EC P-256 or RSA of at least 2048 bits. The PEP signs an RFC 7523 assertion through `sts-remote-pep` and uses a DPoP-bound token for `xacml:pep`, `xacml:pep-audit`, and `authzen:evaluate`. `KeyThumbprint` is the RFC 7638 thumbprint. `ReloadKey` re-reads a rotated key file.

## Tests

```sh
docker build --target test .
```

The image is `golang:1.27-bookworm`. The OASIS corpus under `src/test/resources/corpus/oasis/` is Apache-2.0; see `src/test/resources/corpus/PROVENANCE.md`.

## License

MIT, in `LICENSE`.
