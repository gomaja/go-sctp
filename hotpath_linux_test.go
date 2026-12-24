// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package sctp

import (
	"context"
	"errors"
	"runtime"
	"syscall"
	"testing"
)

// Include both ends of a 512-byte transfer in each timed iteration.
// This keeps queue depth bounded even for the nonblocking receiver.
func BenchmarkLoopbackSendMsgContext(b *testing.B) {
	for _, method := range []string{"RecvMsg", "TryRecvMsg", "ReadMsg"} {
		b.Run(method, func(b *testing.B) {
			tx, rx := connPair(b, &Config{NoDelay: new(true)}, nil)
			payload, buf := make([]byte, 512), make([]byte, 512)
			opts := SendOptions{Info: &SndInfo{PPID: 42}}
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			for b.Loop() {
				if n, err := tx.SendMsgContext(context.Background(), payload, opts); err != nil || n != len(payload) {
					b.Fatalf("sent %d: %v", n, err)
				}
				if method == "ReadMsg" {
					data, info, err := rx.ReadMsg(65535)
					if err != nil || len(data) != len(payload) || info.PPID != 42 {
						b.Fatalf("ReadMsg: %d bytes, %+v, %v", len(data), info, err)
					}
					continue
				}
				var n int
				var info MsgInfo
				var err error
				if method == "TryRecvMsg" {
					for {
						n, info, err = rx.TryRecvMsg(buf)
						if !errors.Is(err, syscall.EAGAIN) {
							break
						}
						runtime.Gosched()
					}
				} else {
					n, info, err = rx.RecvMsg(buf)
				}
				if err != nil || n != len(payload) || !info.EOR || info.Rcv.PPID != 42 {
					b.Fatalf("%s: %d bytes, %+v, %v", method, n, info, err)
				}
			}
		})
	}
}
