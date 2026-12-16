package core

import (
	"sync"
)

// EventType identifies a core runtime event sent to the UI/backend bridge.
type EventType string

const (
	EventState EventType = "state" // connecting, connected, disconnected
	EventLog   EventType = "log"   // INFO, WARN, ERROR, DEBUG, SKIP
	EventStats EventType = "stats" // active connections & bytes
	EventError EventType = "error" // fatal or recoverable errors
	EventEvent EventType = "event" // wg_config, raw_config, socks_ready, captcha_required, vk_auth_required, vk_anon_disabled, ready
	EventDiag  EventType = "diag"  // structured netdiag event
)

// DiagEvent is a public representation of a multi-step connection diagnostic update.
type DiagEvent struct {
	Ev      string            `json:"ev"`
	Run     int64             `json:"run"`
	Trigger string            `json:"trigger,omitempty"`
	Mode    string            `json:"mode,omitempty"`
	Step    string            `json:"step,omitempty"`
	Title   string            `json:"title,omitempty"`
	State   string            `json:"state,omitempty"`
	Text    string            `json:"text,omitempty"`
	Code    string            `json:"code,omitempty"`
	Sev     string            `json:"sev,omitempty"`
	Actions []string          `json:"actions,omitempty"`
	Facts   map[string]string `json:"facts,omitempty"`
}

// Event carries a single state/log/stats/control notification from Core.
type Event struct {
	Type EventType

	// state
	Status string

	// log
	Level   string
	Message string

	// event
	Name    string
	Data    string
	TurnIPs []string

	// stats
	Active    int32
	BytesUp   int64
	BytesDown int64

	// diag
	Diag *DiagEvent
}

// RuntimeHooks allows the embedding desktop host to intercept interactive flows
// (captcha solving, VK account WebView login, anonymous disabled warning, live diagnostics).
type RuntimeHooks struct {
	OnCaptchaSolve   func(mode, redirectURI, sessionToken string)
	OnVkAuthRequired func(link string)
	OnVkAnonDisabled func()
	OnDiagEvent      func(ev DiagEvent)
}

var (
	hooksMu sync.RWMutex
	hooks   RuntimeHooks
)

// SetRuntimeHooks registers host callbacks for interactive VK/diagnostic events.
func SetRuntimeHooks(h RuntimeHooks) {
	hooksMu.Lock()
	hooks = h
	hooksMu.Unlock()
}

func getRuntimeHooks() RuntimeHooks {
	hooksMu.RLock()
	h := hooks
	hooksMu.RUnlock()
	return h
}
