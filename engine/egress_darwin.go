package main

import (
	"fmt"
	"strings"
	"syscall"
)

func interfaceControl(index int) func(string, string, syscall.RawConn) error {
	return func(network, address string, raw syscall.RawConn) error {
		var bindErr error
		e := raw.Control(func(fd uintptr) {
			if strings.HasSuffix(network, "6") {
				bindErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, 125, index)
			} else {
				bindErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, 25, index)
			}
		})
		if e != nil {
			return e
		}
		if bindErr != nil {
			return fmt.Errorf("cellular interface binding: %w", bindErr)
		}
		return nil
	}
}
