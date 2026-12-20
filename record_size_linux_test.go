// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package sctp

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"
)

// RFC 6083 §4.1 requires room for one 18,445-byte record. Exercise
// neighboring sizes too. The transport itself imposes no DTLS ceiling.
func TestRecordSizes(t *testing.T) {
	for _, auth := range []bool{false, true} {
		t.Run(fmt.Sprintf("auth=%t", auth), func(t *testing.T) {
			cfg := &Config{Authentication: new(false)}
			if auth {
				cfg = recordAuthConfig()
			}
			cfg.ReadBuffer = new(256 << 10)
			cfg.WriteBuffer = new(256 << 10)
			cfg.PartialDeliveryPoint = new(20000)
			cfg.FragmentsDisabled = new(false)
			cfg.Control = setMaxSeg(1200)
			c, peer := connPair(t, cfg, cfg)
			for _, conn := range []*Conn{c, peer} {
				limits, err := conn.MessageLimits()
				barrierOK(t, err)
				st, err := conn.Status()
				barrierOK(t, err)
				read, err := conn.ReadBuffer()
				barrierOK(t, err)
				write, err := conn.WriteBuffer()
				barrierOK(t, err)
				if st.AssocID != conn.assoc || limits.ReadBuffer != read || limits.WriteBuffer != write || limits.PartialDeliveryPoint != 20000 || limits.FragmentationPoint != st.FragmentationPoint || limits.FragmentsDisabled || limits.Interleaving || write < 65536 {
					t.Fatalf("status=%+v limits=%+v", st, limits)
				}
				if auth {
					a, err := conn.AuthState()
					barrierOK(t, err)
					barrierOK(t, a.RequireChunks(0, 192))
				}
			}
			for _, size := range []int{1, 255, 256, 257, 1400, 16384, 18444, 18445, 18446, 20000, 65535, 65536} {
				t.Run(fmt.Sprint(size), func(t *testing.T) {
					barrierOK(t, c.SetWriteDeadline(time.Now().Add(60*time.Second)))
					setReadDeadline(t, peer, 60*time.Second)
					p := patterned(size)
					snd := SndInfo{Stream: 2, PPID: uint32(0x10000 + size)}
					send := func(data []byte) {
						t.Helper()
						n, err := c.SendMsg(data, SendOptions{Info: &snd})
						if err != nil || n != len(data) {
							t.Fatalf("send: %d bytes %v", n, err)
						}
					}
					for _, capacity := range []int{1, 257, 4096, 65536} {
						send(p)
						buf := make([]byte, capacity)
						got := make([]byte, 0, size)
						for {
							n, mi, err := peer.RecvMsg(buf)
							if err != nil || n == 0 || !mi.HasRcv || mi.Notification || mi.Rcv.Stream != snd.Stream || mi.Rcv.PPID != snd.PPID || mi.Rcv.AssocID != peer.assoc {
								t.Fatalf("capacity=%d offset=%d: %d %+v %v", capacity, len(got), n, mi, err)
							}
							got = append(got, buf[:n]...)
							if len(got) > size || mi.EOR != (len(got) == size) {
								t.Fatalf("capacity=%d EOR=%t at %d/%d", capacity, mi.EOR, len(got), size)
							}
							if mi.EOR {
								break
							}
						}
						if !bytes.Equal(got, p) {
							t.Fatalf("capacity=%d: record corrupted", capacity)
						}
					}
					send(p)
					got, info, err := peer.ReadMsg(size)
					if err != nil || !bytes.Equal(got, p) || info.PPID != snd.PPID || info.Stream != snd.Stream {
						t.Fatalf("exact: %d %+v %v", len(got), info, err)
					}
					send(p)
					got, info, err = peer.ReadMsg(size - 1)
					if size == 1 {
						// ReadMsg(0) rejects its argument before taking a byte.
						wantReadError(t, err, syscall.EINVAL)
						got, _, err = peer.ReadMsg(1)
						if err != nil || !bytes.Equal(got, p) {
							t.Fatal(got, err)
						}
					} else if !errors.Is(err, ErrMessageTooLong) || !bytes.Equal(got, p[:size-1]) || info.PPID != snd.PPID || info.Stream != snd.Stream {
						t.Fatalf("short: %d %+v %v", len(got), info, err)
					}
					send([]byte("next"))
					got, _, err = peer.ReadMsg(4)
					if err != nil || string(got) != "next" {
						t.Fatalf("following record: %q %v", got, err)
					}
				})
			}
		})
	}
}

func TestRecordLimits(t *testing.T) {
	c, _ := connPair(t, &Config{ReadBuffer: new(65536), WriteBuffer: new(65536), Control: setMaxSeg(1200)}, nil)
	m, err := c.MessageLimits()
	barrierOK(t, err)
	_, err = c.Write(make([]byte, m.WriteBuffer+1))
	wantWriteError(t, err, syscall.EMSGSIZE)
	barrierOK(t, c.SetFragmentsDisabled(true))
	m, err = c.MessageLimits()
	barrierOK(t, err)
	if !m.FragmentsDisabled || m.FragmentationPoint == 0 || int(m.FragmentationPoint) >= m.WriteBuffer {
		t.Fatal(m)
	}
	_, err = c.Write(make([]byte, int(m.FragmentationPoint)+1))
	wantWriteError(t, err, syscall.EMSGSIZE)
	barrierOK(t, c.SetPartialDeliveryPoint(m.ReadBuffer/2))
	wantKernelError(t, "above half receive buffer", "set", c.SetPartialDeliveryPoint(m.ReadBuffer/2+1), syscall.EINVAL)
	cfg := &Config{ReadBuffer: new(65536), PartialDeliveryPoint: new(m.ReadBuffer/2 + 1)}
	l, err := cfg.Listen("sctp4", loopback4(0))
	if l != nil {
		_ = l.Close()
	}
	if !errors.Is(err, syscall.EINVAL) || !strings.Contains(err.Error(), "Config.PartialDeliveryPoint") {
		t.Fatalf("pre-bind validation: %v", err)
	}
}
