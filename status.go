// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

// Status is what the PEP is doing, for a host's health page. It holds no secret.
// Times are milliseconds, and a nil pointer is "not yet".
type Status struct {
	Name        string
	Mode        Mode
	Application string
	Registered  bool
	Running     bool
	HoldsPolicy bool
	PolicyCount int
	SyncToken   string
	// PolicyRevision is local mode's repository revision of the set held
	// (iya-sts#2352): the one it was installed at, or a higher one a 304
	// named since. It goes down only when RegressionAgreements answers in a
	// row agree on a lower one (the service was restored, or its memory
	// store restarted). Nil while nothing is held, and from a service that
	// sends no revisions.
	PolicyRevision             *int64
	Decisions                  int64
	Allowed                    int64
	Refused                    int64
	Unavailable                int64
	Undischargeable            int64
	RecordsQueued              int
	KeyThumbprint              string
	LastError                  string
	PDPURL                     string
	ProtocolVersion            int
	EventStream                EventStream
	Uptime                     *int64
	SincePolicyUpdate          *int64
	SinceLastPull              *int64
	UntilNextPull              *int64
	SinceLastHeartbeat         *int64
	UntilNextHeartbeat         *int64
	SinceLastEvent             *int64
	CatalogueToken             string
	CatalogueSubjectProperties int
	Pulls                      int64
	PullsChanged               int64
	PullFailures               int64
	// PullsRefused counts policy sets the service answered that were not
	// installed: older than the revision held, or sending a document older
	// than the copy held.
	PullsRefused int64
	// PullsDeferred counts pulls the service asked to be made again (503
	// temporarily_unavailable while it numbers a change).
	PullsDeferred      int64
	Heartbeats         int64
	HeartbeatFailures  int64
	Registrations      int64
	EventsReceived     int64
	EventsIgnored      int64
	RecordsShipped     int64
	RecordsDropped     int64
	PermitCacheEntries int
	PermitCacheHits    int64
	MeanDecisionMicros int64
	MaxDecisionMicros  int64
}
