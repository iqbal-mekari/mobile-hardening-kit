package main

import (
	"container/list"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"regexp"
	"sync"
	"time"
)

const (
	challengeTTL  = 120 * time.Second
	maxChallenges = 10000
)

var challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

type issuedChallenge struct {
	value     string
	expiresAt time.Time
}

// challengeStore holds unused challenges in memory. They do not survive a
// restart and are not shared between server instances.
type challengeStore struct {
	mu       sync.Mutex
	now      func() time.Time
	capacity int
	order    *list.List // oldest first; every entry has the same lifetime
	byValue  map[string]*list.Element
}

func newChallengeStore(now func() time.Time, capacity int) *challengeStore {
	return &challengeStore{now: now, capacity: capacity, order: list.New(), byValue: map[string]*list.Element{}}
}

// issue returns false when the store is full of unexpired challenges. It refuses
// new ones instead of evicting, so a flood cannot invalidate a challenge that a
// client already holds.
func (s *challengeStore) issue() (string, bool, error) {
	var random [32]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", false, err
	}
	value := base64.RawURLEncoding.EncodeToString(random[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for oldest := s.order.Front(); oldest != nil && !now.Before(oldest.Value.(issuedChallenge).expiresAt); oldest = s.order.Front() {
		s.remove(oldest)
	}
	if s.order.Len() >= s.capacity {
		return "", false, nil
	}
	s.byValue[value] = s.order.PushBack(issuedChallenge{value: value, expiresAt: now.Add(challengeTTL)})
	return value, true, nil
}

// consume removes the challenge and reports whether it was issued here, unused
// and unexpired. Lookup and removal share one critical section, so exactly one
// of several concurrent callers succeeds.
func (s *challengeStore) consume(value string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	element, ok := s.byValue[value]
	if !ok {
		return false
	}
	expiresAt := element.Value.(issuedChallenge).expiresAt
	s.remove(element)
	return s.now().Before(expiresAt)
}

func (s *challengeStore) remove(element *list.Element) {
	delete(s.byValue, element.Value.(issuedChallenge).value)
	s.order.Remove(element)
}

type challengeResponse struct {
	Challenge        string `json:"challenge"`
	ExpiresInSeconds int    `json:"expiresInSeconds"`
}

func (s *challengeStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeError(w, 405, "method_not_allowed", "Use POST /challenge")
		return
	}
	value, ok, err := s.issue()
	if err != nil {
		writeError(w, 500, "challenge_unavailable", "A challenge could not be created")
		return
	}
	if !ok {
		w.Header().Set("Retry-After", "30")
		writeError(w, 503, "challenge_capacity", "Too many outstanding challenges; try again later")
		return
	}
	writeJSON(w, 200, challengeResponse{Challenge: value, ExpiresInSeconds: int(challengeTTL / time.Second)})
}
