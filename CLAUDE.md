<!--
SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
SPDX-License-Identifier: MIT
-->

# iya-pep-go

The embedded remote PEP (`github.com/rcbj/iya-pep-go`, package `pep`) for a Go application. The design is on rcbj/iya-sts#1206. The Rust crate is the authority for behaviour; this module is the Go port.

- **It knows no sign-in protocol.** The host builds the subject, verifies a Shared Signals event, and compares `KeyThumbprint` with its own keys.
- **`local` is the default.** The engine under `engine/` must match the pinned OASIS corpus in `src/test/resources/corpus/`. Do not edit that JSON, or `authzen_cases.json`.
- **Fail closed.** `Decide` never returns an error for a PEP failure. HTTP 200 is a Permit; everything else is 403. A panic while deciding is Unavailable. Central mode drops cached Permits when an evaluation or a heartbeat fails.
- **Tests run in the container:** `docker build --target test .`. Go is 1.27. The image is `golang:1.27-bookworm`.
- **Commits:** author `rcbjBlueMars <9321971+rcbjBlueMars@users.noreply.github.com>`, no Co-Authored-By trailer.
- **Branches:** work lands on `develop`. Do not create or push `main`. There is no publish workflow.
