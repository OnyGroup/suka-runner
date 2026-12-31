package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

func TestSignedEventAdmissionReplayAndExecution(t *testing.T) {
	p, req := fixture(t)
	req.Event = "push"
	r := testRunner(t, p)
	key := bytes.Repeat([]byte{7}, 32)
	event := EventDelivery{1, "0123456789abcdef0123456789abcdef", time.Now().UTC(), req}
	handler := r.handlerWithEvents("fixture-token", key)
	send := func(event EventDelivery, auth, mutation string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(event)
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte("suka-event-v1\x00"))
		mac.Write(body)
		sig := hex.EncodeToString(mac.Sum(nil))
		if mutation != "" {
			sig = mutation
		}
		q := httptest.NewRequest("POST", "/v1/events", bytes.NewReader(body))
		q.Header.Set("Authorization", auth)
		q.Header.Set("X-Suka-Signature", sig)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, q)
		return w
	}
	if w := send(event, "", ""); w.Code != 401 {
		t.Fatalf("unauthenticated: %d", w.Code)
	}
	if w := send(event, "Bearer fixture-token", "bad"); w.Code != 401 {
		t.Fatalf("bad HMAC: %d", w.Code)
	}
	stale := event
	stale.IssuedAt = time.Now().Add(-time.Hour)
	if w := send(stale, "Bearer fixture-token", ""); w.Code != 401 {
		t.Fatalf("stale event: %d", w.Code)
	}
	w := send(event, "Bearer fixture-token", "")
	if w.Code != 202 {
		t.Fatalf("accepted: %d", w.Code)
	}
	var j Job
	if json.Unmarshal(w.Body.Bytes(), &j) != nil {
		t.Fatal("bad job")
	}
	w = send(event, "Bearer fixture-token", "")
	var j2 Job
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &j2) != nil || j.ID != j2.ID {
		t.Fatal("replay duplicated job")
	}
	conflict := event
	conflict.Request.Profile = "slow"
	if w := send(conflict, "Bearer fixture-token", ""); w.Code != 400 {
		t.Fatalf("conflicting replay: %d", w.Code)
	}
	if j := waitJob(t, r, j.ID); j.Status != "succeeded" {
		t.Fatalf("synthetic event execution: %s", j.Status)
	}
	// Disable event intake unless explicitly configured.
	q := httptest.NewRequest("POST", "/v1/events", nil)
	q.Header.Set("Authorization", "Bearer fixture-token")
	w = httptest.NewRecorder()
	r.handler("fixture-token").ServeHTTP(w, q)
	if w.Code != 503 {
		t.Fatalf("disabled route: %d", w.Code)
	}
}
