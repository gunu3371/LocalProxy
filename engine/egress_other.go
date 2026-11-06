//go:build !darwin && !ios

package main

import "syscall"

func interfaceControl(index int) func(string, string, syscall.RawConn) error { return nil }
