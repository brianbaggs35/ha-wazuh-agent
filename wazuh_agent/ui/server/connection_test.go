package main

import (
	"context"
	"errors"
	"net"
	"reflect"
	"testing"
	"time"
)

type fakeDialer struct {
	fail  map[string]bool
	calls []string
}

func (f *fakeDialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	f.calls = append(f.calls, network+" "+address)
	if f.fail[address] {
		return nil, errors.New("connection refused")
	}
	client, server := net.Pipe()
	_ = server.Close()
	return client, nil
}

func summaryFor(addresses ...string) *Summary {
	return &Summary{Manager: SummaryManager{Addresses: addresses, Port: 1517, Protocol: "https"}}
}

func TestTargetsFromSummary(t *testing.T) {
	if got := TargetsFromSummary(nil); got != nil {
		t.Errorf("no summary, no targets: %v", got)
	}

	one := TargetsFromSummary(summaryFor("10.0.0.5"))
	want := []Target{{"10.0.0.5", 1517, "manager"}}
	if !reflect.DeepEqual(one, want) {
		t.Errorf("got %v want %v", one, want)
	}

	twice := TargetsFromSummary(summaryFor("10.0.0.5", "10.0.0.5"))
	if len(twice) != 1 {
		t.Errorf("the same target must not be tried twice: %v", twice)
	}
}

func TestCheckConnections(t *testing.T) {
	dialer := &fakeDialer{fail: map[string]bool{"10.0.0.6:1517": true}}
	targets := []Target{{"10.0.0.5", 1517, "manager"}, {"10.0.0.6", 1517, "manager"}}
	results := CheckConnections(context.Background(), dialer, targets, time.Second)

	if len(results) != 2 || !results[0].Tested || !results[0].Reachable {
		t.Fatalf("the first manager should be reachable: %+v", results)
	}
	if !results[1].Tested || results[1].Reachable || results[1].Note != "connection refused" {
		t.Errorf("the second manager should fail with the reason: %+v", results[1])
	}
	if !reflect.DeepEqual(dialer.calls, []string{"tcp 10.0.0.5:1517", "tcp 10.0.0.6:1517"}) {
		t.Errorf("calls: %v", dialer.calls)
	}
}

func TestCheckConnectionsWithNoTargets(t *testing.T) {
	if got := CheckConnections(context.Background(), &fakeDialer{}, nil, time.Second); got == nil || len(got) != 0 {
		t.Errorf("want an empty, non-nil list (it becomes [] in JSON), got %#v", got)
	}
}
