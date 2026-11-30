// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"container/list"
	"sync"
	"time"
)

// permitCache is central mode's Permit cache: a least-recently-used cache
// of at most max entries, each kept for at most ttl. Get and put are O(1).
//
// Every clear starts a new generation. A caller reads the generation before
// it asks the service and hands it to put, and a Permit whose generation is
// no longer current is not kept: it was decided under a policy that a
// policy event or a service failure has since cleared.
type permitCache struct {
	mu         sync.Mutex
	max        int
	ttl        time.Duration
	order      *list.List // front is the most recently used
	items      map[string]*list.Element
	generation uint64
}

type permitEntry struct {
	key      string
	at       time.Time
	decision Decision
}

func newPermitCache(max int, ttl time.Duration) *permitCache {
	if max < 1 {
		max = 1
	}
	return &permitCache{max: max, ttl: ttl, order: list.New(), items: map[string]*list.Element{}}
}

// currentGeneration is read before an evaluation is sent.
func (c *permitCache) currentGeneration() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.generation
}

// get answers a copy of an unexpired Permit and makes it the most recently
// used. An expired entry is dropped.
func (c *permitCache) get(key string, now time.Time) (Decision, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	element, ok := c.items[key]
	if !ok {
		return Decision{}, false
	}
	entry := element.Value.(*permitEntry)
	if c.expired(entry, now) {
		c.remove(element)
		return Decision{}, false
	}
	c.order.MoveToFront(element)
	return entry.decision.Copy(), true
}

// put keeps a Permit decided under generation, unless the cache was cleared
// since. Over the cap, the least recently used entry is evicted.
func (c *permitCache) put(key string, generation uint64, decision Decision, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if generation != c.generation {
		return false
	}
	// Expired entries at the cold end go first; this costs nothing when
	// there are none, and the worker's sweep catches the rest.
	for back := c.order.Back(); back != nil && c.expired(back.Value.(*permitEntry), now); back = c.order.Back() {
		c.remove(back)
	}
	if element, ok := c.items[key]; ok {
		element.Value = &permitEntry{key: key, at: now, decision: decision.Copy()}
		c.order.MoveToFront(element)
		return true
	}
	c.items[key] = c.order.PushFront(&permitEntry{key: key, at: now, decision: decision.Copy()})
	for c.order.Len() > c.max {
		c.remove(c.order.Back())
	}
	return true
}

// clear drops every entry and starts a new generation.
func (c *permitCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.order.Init()
	c.items = map[string]*list.Element{}
	c.generation++
}

// sweep drops every expired entry. The worker calls it once a tick.
func (c *permitCache) sweep(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	dropped := 0
	for element := c.order.Front(); element != nil; {
		next := element.Next()
		if c.expired(element.Value.(*permitEntry), now) {
			c.remove(element)
			dropped++
		}
		element = next
	}
	return dropped
}

func (c *permitCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

func (c *permitCache) expired(entry *permitEntry, now time.Time) bool {
	return now.Sub(entry.at) >= c.ttl
}

func (c *permitCache) remove(element *list.Element) {
	c.order.Remove(element)
	delete(c.items, element.Value.(*permitEntry).key)
}
