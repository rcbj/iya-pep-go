// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"sync"
	"time"
)

const (
	recordsBatch  = 500
	recordsBuffer = 10_000
)

// Records is the queue of decision records a local PEP pushes to
// POST /admin-api/pep-audit.
type Records struct {
	instance string
	mu       sync.Mutex
	queue    []*Object
	seq      int64
	dropped  int64
	shipped  int64
}

// NewRecords starts an empty queue for one PEP instance id.
func NewRecords(instance string) *Records {
	return &Records{instance: instance}
}

// Push copies record, stamps seq and at, and drops the oldest past the buffer.
func (r *Records) Push(record *Object) {
	copied := NewObject()
	if record != nil {
		copied = record.Copy()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	copied.Set("seq", IntNode(r.seq))
	copied.Set("at", StringNode(nowRFC3339()))
	if len(r.queue) >= recordsBuffer {
		r.queue = r.queue[1:]
		r.dropped++
	}
	r.queue = append(r.queue, copied)
}

// Queued is how many records are waiting.
func (r *Records) Queued() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.queue)
}

// Counts is shipped, dropped.
func (r *Records) Counts() (int64, int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.shipped, r.dropped
}

// Ship posts up to one batch and drops what the service acknowledged.
func (r *Records) Ship(credential *Credential, rawURL string) (int, error) {
	r.mu.Lock()
	n := len(r.queue)
	if n > recordsBatch {
		n = recordsBatch
	}
	batch := make([]*Object, n)
	for i := 0; i < n; i++ {
		batch[i] = r.queue[i]
	}
	r.mu.Unlock()
	if n == 0 {
		return 0, nil
	}
	events := make([]Node, n)
	for i := range batch {
		events[i] = ObjectNode(batch[i])
	}
	body := NewObject()
	body.Set("instance", StringNode(r.instance))
	body.Set("events", ArrayNode(events))
	answer, err := credential.Call(AudienceAudit, "POST", rawURL, "application/json", nil, JSONBody(ObjectNode(body)))
	if err != nil {
		return 0, err
	}
	if answer.Status != 200 {
		text := answer.Body
		if len(text) > 200 {
			text = text[:200]
		}
		return 0, NewPepException("refused", rawURL+" answered "+itoa(int64(answer.Status))+": "+text)
	}
	acknowledged := int64(0)
	if json, ok := answer.JSON(); ok && json.IsObject() {
		if ack, ok := json.Obj.Get("acknowledged"); ok && ack.IsIntegral() {
			if v, ok := ack.AsInt(); ok && v >= 0 {
				acknowledged = v
			}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	before := len(r.queue)
	for len(r.queue) > 0 {
		seqNode, ok := r.queue[0].Get("seq")
		seq, seqOK := seqNode.AsInt()
		if !ok || !seqOK || seq > acknowledged {
			break
		}
		r.queue = r.queue[1:]
	}
	gone := before - len(r.queue)
	r.shipped += int64(gone)
	return gone, nil
}

// NowRFC3339 is the current UTC time as yyyy-mm-ddThh:mm:ss.sssZ.
func NowRFC3339() string { return nowRFC3339() }

func nowRFC3339() string {
	millis := time.Now().UnixMilli()
	if millis < 0 {
		millis = 0
	}
	return formatRFC3339(millis)
}

func formatRFC3339(millis int64) string {
	secs := millis / 1000
	fraction := millis % 1000
	days := secs / 86_400
	rem := secs % 86_400
	year, month, day := CivilFromDays(days)
	return pad4(year) + "-" + pad2(month) + "-" + pad2(day) + "T" +
		pad2(rem/3600) + ":" + pad2((rem%3600)/60) + ":" + pad2(rem%60) + "." + pad3(fraction) + "Z"
}

// CivilFromDays is Howard Hinnant's civil-from-days. Year, month, day.
func CivilFromDays(days int64) (int64, int64, int64) {
	z := days + 719_468
	era := floorDiv(z, 146_097)
	doe := z - era*146_097
	yoe := (doe - doe/1460 + doe/36_524 - doe/146_096) / 365
	doy := doe - (365*yoe + yoe/4 - yoe/100)
	mp := (5*doy + 2) / 153
	day := doy - (153*mp+2)/5 + 1
	var month int64
	if mp < 10 {
		month = mp + 3
	} else {
		month = mp - 9
	}
	year := yoe + era*400
	if month <= 2 {
		year++
	}
	return year, month, day
}

func floorDiv(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

func pad2(n int64) string {
	if n < 10 {
		return "0" + stringOfInt(n)
	}
	return stringOfInt(n)
}

func pad3(n int64) string {
	if n < 10 {
		return "00" + stringOfInt(n)
	}
	if n < 100 {
		return "0" + stringOfInt(n)
	}
	return stringOfInt(n)
}

func pad4(n int64) string {
	s := stringOfInt(n)
	for len(s) < 4 {
		s = "0" + s
	}
	return s
}
