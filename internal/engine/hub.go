package engine

import (
	"sync"

	"github.com/NergYR/vigie/internal/model"
)

// Update is pushed to live clients (wall screens, dashboards) over SSE.
type Update struct {
	Kind string      `json:"kind"` // new, update, escalated, source, reload
	Vuln *model.Vuln `json:"vuln,omitempty"`
	Data any         `json:"data,omitempty"`
}

// Hub fans out updates to subscribers without ever blocking ingestion.
type Hub struct {
	mu   sync.Mutex
	subs map[chan Update]struct{}
}

func NewHub() *Hub { return &Hub{subs: map[chan Update]struct{}{}} }

// Subscribe returns a channel of updates and a cancel function.
func (h *Hub) Subscribe() (chan Update, func()) {
	ch := make(chan Update, 64)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		if _, ok := h.subs[ch]; ok {
			delete(h.subs, ch)
			close(ch)
		}
		h.mu.Unlock()
	}
}

// Publish delivers u to every subscriber; slow subscribers drop messages.
func (h *Hub) Publish(u Update) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- u:
		default:
		}
	}
}

// Count returns the number of connected clients.
func (h *Hub) Count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs)
}
