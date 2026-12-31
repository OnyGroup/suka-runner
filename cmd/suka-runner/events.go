package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"time"
)

// A provider-neutral, operator-signed delivery. No provider credentials are
// accepted and a delivery cannot supply commands, images, or execution flags.
type EventDelivery struct {
	Schema   int       `json:"schema"`
	ID       string    `json:"id"`
	IssuedAt time.Time `json:"issued_at"`
	Request  Request   `json:"request"`
}

func readEventKey(path string) ([]byte, error) {
	s, e := os.Lstat(path)
	if e != nil || !s.Mode().IsRegular() || s.Mode().Perm()&0077 != 0 || s.Size() != 32 {
		return nil, errors.New("event key must be an owner-only regular file of exactly 32 random bytes")
	}
	b, e := os.ReadFile(path)
	if e != nil || len(b) != 32 {
		return nil, errors.New("cannot read event key")
	}
	return b, nil
}

func verifyDelivery(body []byte, signature string, key []byte, now time.Time) (EventDelivery, error) {
	var event EventDelivery
	if len(key) != 32 || len(body) == 0 || len(body) > 65536 {
		return event, errors.New("event authentication failed")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("suka-event-v1\x00"))
	mac.Write(body)
	sig, e := hex.DecodeString(signature)
	if e != nil || !hmac.Equal(mac.Sum(nil), sig) {
		return event, errors.New("event authentication failed")
	}
	if strictDecode(body, &event) != nil || event.Schema != 1 || !idPattern.MatchString(event.ID) || event.Request.Event != "push" || event.IssuedAt.IsZero() {
		return event, errors.New("invalid signed delivery")
	}
	if event.IssuedAt.Before(now.Add(-5*time.Minute)) || event.IssuedAt.After(now.Add(30*time.Second)) {
		return event, errors.New("delivery outside freshness window")
	}
	return event, nil
}

func (r *Runner) signedEvent(w http.ResponseWriter, q *http.Request, key []byte) {
	if len(key) != 32 {
		writeJSON(w, 503, map[string]string{"error": "event intake disabled"})
		return
	}
	if r.workerCtx.Err() != nil {
		writeJSON(w, 503, map[string]string{"error": "worker stopped"})
		return
	}
	body, e := io.ReadAll(http.MaxBytesReader(w, q.Body, 65536))
	if e != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid delivery"})
		return
	}
	event, e := verifyDelivery(body, q.Header.Get("X-Suka-Signature"), key, time.Now().UTC())
	if e != nil {
		writeJSON(w, 401, map[string]string{"error": "delivery refused"})
		return
	}
	j, e := r.submit(event.Request, "event:"+event.ID)
	if e != nil {
		writeJSON(w, 400, map[string]string{"error": "job refused"})
		return
	}
	writeJSON(w, 202, j)
}
