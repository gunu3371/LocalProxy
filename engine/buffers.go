package main

import (
	"io"
	"sync"
)

var tcpBuffers = sync.Pool{New: func() any { b := make([]byte, 128*1024); return &b }}
var udpBuffers = sync.Pool{New: func() any { b := make([]byte, 65535); return &b }}

// Hide WriterTo so the supplied pooled buffer is used on the TCP copy path.
type plainReader struct{ io.Reader }

func copyStream(dst io.Writer, src io.Reader) (int64, error) {
	b := tcpBuffers.Get().(*[]byte)
	defer tcpBuffers.Put(b)
	return io.CopyBuffer(dst, plainReader{src}, *b)
}
