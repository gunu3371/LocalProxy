package main

import (
	"fmt"
	"syscall"
	"testing"
)

func TestSOCKSErrorReplies(t *testing.T) {
	for _, v := range []struct {
		err  error
		want byte
	}{{syscall.ENETUNREACH, 3}, {syscall.EHOSTUNREACH, 4}, {syscall.ECONNREFUSED, 5}, {syscall.EACCES, 2}, {fmt.Errorf("other"), 1}} {
		if got := socksReply(fmt.Errorf("dial: %w", v.err)); got != v.want {
			t.Fatalf("%v: %d", v.err, got)
		}
	}
}
