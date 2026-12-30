package audit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

type Event struct {
	ID               string    `json:"id"`
	CorrelationID    string    `json:"correlationId,omitempty"`
	EventType        string    `json:"eventType"`
	ActorUserID      string    `json:"actorUserId,omitempty"`
	ActorID          string    `json:"actorId,omitempty"`
	ActorType        string    `json:"actorType,omitempty"`
	ActorDisplayName string    `json:"actorDisplayName,omitempty"`
	SourceIP         string    `json:"sourceIp,omitempty"`
	UserAgent        string    `json:"userAgent,omitempty"`
	Action           string    `json:"action"`
	ObjectType       string    `json:"objectType"`
	ObjectID         string    `json:"objectId,omitempty"`
	IdempotencyKey   string    `json:"idempotencyKey,omitempty"`
	BeforeValue      any       `json:"beforeValue,omitempty"`
	AfterValue       any       `json:"afterValue,omitempty"`
	Diff             any       `json:"diff,omitempty"`
	Result           string    `json:"result"`
	ErrorCode        string    `json:"errorCode,omitempty"`
	ErrorMessage     string    `json:"errorMessage,omitempty"`
	PreviousHash     string    `json:"previousHash,omitempty"`
	EventHash        string    `json:"eventHash,omitempty"`
	HashAlgorithm    string    `json:"hashAlgorithm,omitempty"`
	CreatedAt        time.Time `json:"createdAt"`
}

type Appender interface {
	Append(ctx context.Context, event Event) (Event, error)
}

type MemoryAppender struct {
	mu     sync.RWMutex
	events []Event
}

func NewMemoryAppender() *MemoryAppender {
	return &MemoryAppender{}
}

func (a *MemoryAppender) Append(ctx context.Context, event Event) (Event, error) {
	select {
	case <-ctx.Done():
		return Event{}, ctx.Err()
	default:
	}

	if event.ID == "" {
		event.ID = newID()
	}
	if event.CreatedAt.IsZero() {
		event.CreatedAt = time.Now().UTC()
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, event)

	return event, nil
}

func (a *MemoryAppender) Events() []Event {
	a.mu.RLock()
	defer a.mu.RUnlock()

	out := make([]Event, len(a.events))
	copy(out, a.events)
	return out
}

func newID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return time.Now().UTC().Format("20060102150405.000000000")
	}
	return hex.EncodeToString(b)
}
