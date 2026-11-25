package main

import "fmt"

const defaultWireGuardMTU = 1280

func wireGuardMTU(value int) (int, error) {
	if value == 0 {
		return defaultWireGuardMTU, nil
	}
	// IPv6 requires 1280; 1420 leaves room for WireGuard over IPv6 on a
	// 1500-byte local link. Smaller outer paths may still require 1280.
	if value < 1280 || value > 1420 {
		return 0, fmt.Errorf("WireGuard MTU must be between 1280 and 1420")
	}
	return value, nil
}
