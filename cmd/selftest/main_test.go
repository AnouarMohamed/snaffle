package main

import (
	"strings"
	"testing"
	"time"

	"snaffle/internal/inspect"

	"github.com/gopacket/gopacket/layers"
)

func TestSyntheticFrameProducesExpectedEvents(t *testing.T) {
	frame, err := syntheticFrame()
	if err != nil {
		t.Fatal(err)
	}
	inspector := inspect.New(inspect.Options{})
	events := inspector.Inspect(frame, layers.LinkTypeEthernet, time.Now())
	var foundHTTP, foundCredential, foundSession bool
	for _, event := range events {
		if event.Protocol == "HTTP" && strings.Contains(event.Message, "POST /login HTTP/1.1") {
			foundHTTP = true
		}
		if event.Heuristic && strings.Contains(event.Message, "password") {
			foundCredential = true
		}
		if event.Protocol == "session" && strings.Contains(event.Message, "lab-session-00010203") {
			foundSession = true
		}
	}
	if !foundHTTP || !foundCredential || !foundSession {
		t.Fatalf("events = %+v, want HTTP, password, and session events", events)
	}
}

func TestSelftestValidation(t *testing.T) {
	if err := run([]string{"-a", "bad-address"}); err == nil {
		t.Fatal("accepted malformed collector address")
	}
	if err := run([]string{"-tls-cert", "cert-only", "-a", "127.0.0.1:1"}); err == nil {
		t.Fatal("accepted incomplete client key pair")
	}
}
