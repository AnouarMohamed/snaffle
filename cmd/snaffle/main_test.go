package main

import (
	"context"
	"errors"
	"flag"
	"testing"
)

func TestRunVersionAndHelp(t *testing.T) {
	if err := run(context.Background(), []string{"version"}); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"help"}); err != nil {
		t.Fatal(err)
	}
}

func TestRunRejectsUnknownCommand(t *testing.T) {
	if err := run(context.Background(), []string{"unknown"}); err == nil {
		t.Fatal("unknown command was accepted")
	}
	if err := run(context.Background(), nil); err == nil {
		t.Fatal("missing command was accepted")
	}
}

func TestSniffValidation(t *testing.T) {
	tests := [][]string{
		{"sniff"},
		{"sniff", "-w", "capture.pcap", "-s", "0"},
		{"sniff", "-w", "capture.pcap", "-retry", "0s"},
		{"sniff", "-w", "capture.pcap", "-tls"},
		{"sniff", "-a", "not-an-address"},
	}
	for _, args := range tests {
		if err := run(context.Background(), args); err == nil {
			t.Errorf("run(%v) accepted invalid configuration", args)
		}
	}
}

func TestCollectValidation(t *testing.T) {
	tests := [][]string{
		{"collect", "-read-timeout", "0s"},
		{"collect", "-max-capture-mib", "0"},
		{"collect", "-max-flows", "0"},
		{"collect", "-tls-cert", "cert-only"},
	}
	for _, args := range tests {
		if err := run(context.Background(), args); err == nil {
			t.Errorf("run(%v) accepted invalid configuration", args)
		}
	}
}

func TestARPValidation(t *testing.T) {
	tests := [][]string{
		{"arp"},
		{"arp", "-t", "192.0.2.1", "-g", "192.0.2.2", "-p", "0s"},
		{"arp", "-t", "::1", "-g", "192.0.2.2"},
		{"arp", "-t", "192.0.2.1", "-g", "192.0.2.1"},
	}
	for _, args := range tests {
		if err := run(context.Background(), args); err == nil {
			t.Errorf("run(%v) accepted invalid configuration", args)
		}
	}
}

func TestFlagHelp(t *testing.T) {
	for _, args := range [][]string{{"sniff", "-h"}, {"collect", "-h"}, {"arp", "-h"}} {
		if err := run(context.Background(), args); err != flag.ErrHelp {
			t.Errorf("run(%v) error = %v, want flag.ErrHelp", args, err)
		}
	}
}

func TestTerminalError(t *testing.T) {
	want := context.DeadlineExceeded
	err := terminal(want)
	if err.Error() != want.Error() {
		t.Fatalf("error = %v", err)
	}
	var target *terminalError
	if !errors.As(err, &target) || !errors.Is(err, want) {
		t.Fatal("terminal error does not support errors.As/errors.Is")
	}
}
