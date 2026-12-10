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
- **Branches:** work lands on `develop` through pull requests. `main` is the release branch.
- **Releasing:** a pull request merged into `main` releases. When `Tests` passes on the merge commit, `.github/workflows/release.yml` runs `.github/scripts/release_decision.py`: the version is `VERSION` when that is ahead of the highest `vX.Y.Z` tag, otherwise one patch above it if a non-test `.go` file, `go.mod` or `go.sum` changed since that tag, otherwise nothing is released. It creates the tag and GitHub Release and asks `proxy.golang.org` to fetch the version. A direct push to `main` releases nothing. `v0.1.0` was released on 2026-12-02.

## Notes another agent kept about this repository

On rcbj's workstation the Grok agent records what it learns about this repository outside the repository: topic files under `~/.grok/memory-v2/` (the iya-sts and id-proto-debugger workspaces hold most of the library and iya-pep notes) and the full text of its sessions in `~/.grok/sessions/session_search.sqlite` (table `session_docs`). Before deciding something was never recorded, search them: `grep -ril TERM ~/.grok/memory-v2/workspaces/*/topics ~/.grok/memory-v2/global/topics`. They may be out of date; check what they say against this repository.
