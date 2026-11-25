package main

import (
	"errors"
	"net"
	"syscall"
)

func socksReply(err error) byte {
	switch {
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.ENETDOWN):
		return 3
	case errors.Is(err, syscall.EHOSTUNREACH):
		return 4
	case errors.Is(err, syscall.ECONNREFUSED):
		return 5
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return 2
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return 4
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return 6
	}
	return 1
}
