// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

// Status is what the PEP is doing, for a host's health page. It holds no secret.
// Times are milliseconds, and a nil pointer is "not yet".
type Status struct {
	Name                       string
	Mode                       Mode
	Application                string
	Registered                 bool
	Running                    bool
	HoldsPolicy                bool
	PolicyCount                int
	SyncToken                  string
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
	Heartbeats                 int64
	HeartbeatFailures          int64
	Registrations              int64
	EventsReceived             int64
	EventsIgnored              int64
	RecordsShipped             int64
	RecordsDropped             int64
	PermitCacheEntries         int
	PermitCacheHits            int64
	MeanDecisionMicros         int64
	MaxDecisionMicros          int64
}
