package main

import (
	"context"
	"strings"
	"testing"
)

func TestUnscopedLinkLocal(t *testing.T) {
	_, e := (&service{}).dialContext(context.Background(), "tcp", "[fe80::1]:8771")
	if e == nil || !strings.Contains(e.Error(), "interface scope") {
		t.Fatalf("got %v", e)
	}
}
