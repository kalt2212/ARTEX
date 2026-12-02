package taint

import (
	"hash/fnv"
	"sync"
	"time"
)

type SinkType string

const (
	SinkShell   SinkType = "shell"
	SinkNetwork SinkType = "network"
	SinkEval    SinkType = "eval"
)

const WindowSize = 16

// DefaultMaxEntries is the default upper bound on the number of window
// hashes retained by a Ledger. When the bound is reached, the oldest
// retained window is evicted (FIFO). Detection is therefore best-effort
// for very old sources.
const DefaultMaxEntries = 65536

type TaintLabel struct {
	SourceToolCallID string
	Sink             SinkType
	MatchedSnippet   string
	Timestamp        time.Time
}

type Ledger struct {
	mu         sync.RWMutex
	maxEntries int
	windows    map[uint64]string
	// ring holds inserted hashes in FIFO order. It grows up to maxEntries,
	// then wraps: next points at the oldest entry, which is evicted on insert.
	ring []uint64
	next int
}

// Option configures a Ledger.
type Option func(*Ledger)

// WithMaxEntries sets the maximum number of retained window hashes.
// Values <= 0 are ignored and DefaultMaxEntries is used.
func WithMaxEntries(n int) Option {
	return func(l *Ledger) {
		if n > 0 {
			l.maxEntries = n
		}
	}
}

func NewLedger(opts ...Option) *Ledger {
	l := &Ledger{
		maxEntries: DefaultMaxEntries,
		windows:    make(map[uint64]string),
	}
	for _, opt := range opts {
		opt(l)
	}
	return l
}

func hashWindow(b []byte) uint64 {
	h := fnv.New64a()
	_, _ = h.Write(b)
	return h.Sum64()
}

// insertLocked adds a hash, evicting the oldest one if the bound is reached.
// Caller must hold l.mu for writing.
func (l *Ledger) insertLocked(h uint64, toolCallID string) {
	if _, exists := l.windows[h]; exists {
		return
	}
	if len(l.ring) < l.maxEntries {
		l.ring = append(l.ring, h)
	} else {
		delete(l.windows, l.ring[l.next])
		l.ring[l.next] = h
		l.next = (l.next + 1) % l.maxEntries
	}
	l.windows[h] = toolCallID
}

func (l *Ledger) Observe(toolCallID string, output []byte) {
	if len(output) < WindowSize {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	for i := 0; i <= len(output)-WindowSize; i++ {
		l.insertLocked(hashWindow(output[i:i+WindowSize]), toolCallID)
	}
}

func (l *Ledger) Check(sink SinkType, input []byte) []TaintLabel {
	if len(input) < WindowSize {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()

	seenSources := make(map[string]bool)
	var labels []TaintLabel

	for i := 0; i <= len(input)-WindowSize; i++ {
		windowBytes := input[i : i+WindowSize]
		h := hashWindow(windowBytes)
		if sourceID, found := l.windows[h]; found {
			if !seenSources[sourceID] {
				seenSources[sourceID] = true
				labels = append(labels, TaintLabel{
					SourceToolCallID: sourceID,
					Sink:             sink,
					MatchedSnippet:   string(windowBytes),
					Timestamp:        time.Now().UTC(),
				})
			}
		}
	}
	return labels
}
