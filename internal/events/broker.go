// Package events distributes live updates to connected browsers.
package events

import (
	"errors"
	"sync"
)

// ErrTooManySubscribers is returned when the subscriber limit is reached.
var ErrTooManySubscribers = errors.New("too many live connections")

const subscriberBuffer = 64

// Broker fans out values of type T to subscribers. Slow subscribers miss
// values instead of blocking the publisher.
type Broker[T any] struct {
	mu          sync.Mutex
	subscribers map[chan T]struct{}
	limit       int
}

// NewBroker returns a broker that accepts at most limit subscribers.
func NewBroker[T any](limit int) *Broker[T] {
	return &Broker[T]{subscribers: map[chan T]struct{}{}, limit: limit}
}

// Subscribe registers a new subscriber. The returned function unsubscribes.
func (b *Broker[T]) Subscribe() (<-chan T, func(), error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.subscribers) >= b.limit {
		return nil, nil, ErrTooManySubscribers
	}
	channel := make(chan T, subscriberBuffer)
	b.subscribers[channel] = struct{}{}
	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			b.mu.Lock()
			defer b.mu.Unlock()
			delete(b.subscribers, channel)
		})
	}
	return channel, unsubscribe, nil
}

// Publish delivers value to every subscriber that has room for it.
func (b *Broker[T]) Publish(value T) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for channel := range b.subscribers {
		select {
		case channel <- value:
		default:
		}
	}
}
