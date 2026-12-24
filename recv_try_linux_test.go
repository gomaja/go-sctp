// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package sctp

import (
	"bytes"
	"errors"
	"io"
	"os"
	"syscall"
	"testing"
	"time"
)

func TestTryRecvMsgEmptyBusyAndDeadline(t *testing.T) {
	c, _ := connPair(t, nil, nil)
	buf := make([]byte, 128)
	_, _, err := c.TryRecvMsg(nil)
	wantReadError(t, err, syscall.EINVAL)
	c.recv.mu.Lock()
	_, _, err = c.TryRecvMsg(buf)
	c.recv.mu.Unlock()
	wantReadError(t, err, ErrReceiveBusy)
	if errors.Is(err, syscall.EAGAIN) {
		t.Fatal("busy reader reported an empty queue")
	}
	setReadDeadline(t, c, 5*time.Second)
	n, info, err := c.TryRecvMsg(buf)
	wantReadError(t, err, syscall.EAGAIN)
	if n != 0 || info != (MsgInfo{}) {
		t.Fatal(n, info)
	}
	barrierOK(t, c.SetReadDeadline(time.Unix(1, 0)))
	_, _, err = c.TryRecvMsg(buf)
	wantReadError(t, err, os.ErrDeadlineExceeded)
	_, _, err = c.RecvMsg(buf)
	wantReadError(t, err, os.ErrDeadlineExceeded)
}

func TestTryRecvMsgFragments(t *testing.T) {
	c := scriptConn(t, nil)
	setReadDeadline(t, c, 5*time.Second)
	r := RcvInfo{AssocID: 7, Stream: 3, PPID: 0x12345678, SSN: 21, Unordered: true, TSN: 9, CumTSN: 8, Context: 17}
	script := &recvScript{steps: []recvStep{
		{err: syscall.EINTR},
		{data: []byte("ab"), rcv: &r},
		{err: syscall.EAGAIN},
		{data: []byte("cdef"), rcv: &r, flags: msgEOR},
		{data: []byte("g"), flags: msgEOR},
		{data: []byte("h"), rcv: &r, flags: msgCtrunc | msgEOR},
	}, done: syscall.EAGAIN}
	hookRecvmsg(t, script.recvmsg)
	var buf [1]byte
	for i, ch := range []byte("abcdef") {
		if i == 2 {
			n, info, err := c.TryRecvMsg(buf[:])
			wantReadError(t, err, syscall.EAGAIN)
			if n != 0 || info != (MsgInfo{}) || !c.recv.partial {
				t.Fatal(n, info, c.recv.partial)
			}
		}
		read := c.TryRecvMsg
		if i == 2 {
			read = c.RecvMsg
		}
		n, info, err := read(buf[:])
		if err != nil || n != 1 || buf[0] != ch || !info.HasRcv || info.Rcv != r || info.EOR != (i == 5) || info.Notification {
			t.Fatalf("piece %d: %q %+v %v", i, buf, info, err)
		}
	}
	n, info, err := c.TryRecvMsg(buf[:])
	if n != 1 || buf[0] != 'g' || err != nil || info.HasRcv || info.Rcv != (RcvInfo{}) {
		t.Fatal(n, buf, info, err)
	}
	n, info, err = c.TryRecvMsg(buf[:])
	wantReadError(t, err, ErrControlTruncated)
	if n != 1 || buf[0] != 'h' || !info.HasRcv || info.Rcv != r {
		t.Fatal(n, buf, info)
	}
}

func TestTryRecvMsgRetainedTail(t *testing.T) {
	c := scriptConn(t, nil, EventSenderDry)
	record := notif(EventSenderDry, sizeSenderDryEvent)
	script := &recvScript{steps: []recvStep{{data: record, flags: msgNotification | msgEOR}}, done: syscall.EAGAIN}
	hookRecvmsg(t, script.recvmsg)
	got := make([]byte, len(record))
	for i := range got {
		read := c.TryRecvMsg
		if i == 0 {
			read = c.RecvMsg
		}
		n, info, err := read(got[i : i+1])
		if err != nil || n != 1 || !info.Notification || info.HasRcv || info.EOR != (i == len(got)-1) || script.calls != 2 {
			t.Fatalf("byte %d: %+v %v calls=%d", i, info, err, script.calls)
		}
		if i == 0 {
			barrierOK(t, c.SetReadDeadline(time.Unix(1, 0)))
		}
	}
	if !bytes.Equal(got, record) {
		t.Fatalf("notification %x", got)
	}
	_, _, err := c.TryRecvMsg(got)
	wantReadError(t, err, os.ErrDeadlineExceeded)
}

func TestTryRecvMsgReentrantHandler(t *testing.T) {
	var c *Conn
	called := 0
	c = scriptConn(t, func(note Notification) error {
		called++
		if note.Type() != EventSenderDry {
			t.Fatalf("unexpected %T", note)
		}
		var buf [1]byte
		n, info, err := c.TryRecvMsg(buf[:])
		if err != nil || n != 1 || buf[0] != 'x' || !info.EOR {
			t.Fatal(n, info, err)
		}
		return nil
	}, EventSenderDry)
	hookRecvmsg(t, (&recvScript{steps: []recvStep{
		{data: notif(EventSenderDry, sizeSenderDryEvent), flags: msgNotification | msgEOR},
		{data: []byte("x"), flags: msgEOR},
	}, done: syscall.EAGAIN}).recvmsg)
	_, _, err := c.TryRecvMsg(make([]byte, 64))
	wantReadError(t, err, syscall.EAGAIN)
	if called != 1 {
		t.Fatal(called)
	}
}

func TestTryRecvMsgPartialAbortAndRestart(t *testing.T) {
	for _, tc := range []struct {
		name       string
		record     []byte
		want       error
		generation uint64
		subs       []EventType
	}{
		{"abort", notif(EventPartialDelivery, sizePDAPIEvent), ErrMessageInterrupted, 0, nil},
		{"hidden restart", assocChangeRecord(AssocRestart, 7, nil), syscall.EAGAIN, 1, nil},
		{"visible restart", assocChangeRecord(AssocRestart, 7, nil), nil, 1, []EventType{EventAssocChange}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := scriptConn(t, nil, tc.subs...)
			hookRecvmsg(t, (&recvScript{steps: []recvStep{
				{data: []byte("prefix")},
				{data: tc.record, flags: msgNotification | msgEOR},
			}, done: syscall.EAGAIN}).recvmsg)
			buf := make([]byte, 128)
			n, info, err := c.TryRecvMsg(buf)
			if err != nil || info.EOR || string(buf[:n]) != "prefix" {
				t.Fatal(n, info, err)
			}
			n, info, err = c.TryRecvMsg(buf)
			if !errors.Is(err, tc.want) || c.RestartGeneration() != tc.generation || c.recv.partial {
				t.Fatal(n, info, err, c.RestartGeneration())
			}
			if tc.want == nil && (!info.Notification || !info.EOR || !bytes.Equal(buf[:n], tc.record)) {
				t.Fatal(n, info)
			}
		})
	}
}

func TestTryRecvMsgCutNotification(t *testing.T) {
	c := scriptConn(t, nil, EventSenderDry)
	hookRecvmsg(t, (&recvScript{steps: []recvStep{{data: notif(EventSenderDry, sizeSenderDryEvent)[:8], flags: msgNotification}}, done: syscall.EAGAIN}).recvmsg)
	_, _, err := c.TryRecvMsg(make([]byte, 64))
	if !errors.Is(err, ErrShortNotification) || c.opened() {
		t.Fatalf("cut notification: %v open=%v", err, c.opened())
	}
}

func TestTryRecvMsgTerminal(t *testing.T) {
	for _, cause := range []error{syscall.ECONNRESET, io.EOF} {
		t.Run(cause.Error(), func(t *testing.T) {
			c := scriptConn(t, nil)
			step := recvStep{err: cause}
			if cause == io.EOF {
				step = recvStep{data: assocChangeRecord(AssocShutdownComplete, 7, nil), flags: msgNotification | msgEOR}
			}
			script := &recvScript{steps: []recvStep{step}}
			hookRecvmsg(t, script.recvmsg)
			for range 2 {
				_, _, err := c.TryRecvMsg(make([]byte, 128))
				if !errors.Is(err, cause) || script.calls != 1 {
					t.Fatal(err, script.calls)
				}
			}
		})
	}
}

// RFC 6458 §§3.1.4 and 6.1.7. Neither EAGAIN nor a rejected ReadMsg
// may consume the tail of a partial message or the next message.
func FuzzTryRecvMsgPartial(f *testing.F) {
	f.Add([]byte("abcd"), uint8(1), false)
	f.Add([]byte("ab"), uint8(255), true)
	c := scriptConn(f, nil)
	var script recvScript
	hookRecvmsg(f, script.recvmsg)
	f.Fuzz(func(t *testing.T, data []byte, width uint8, abort bool) {
		if len(data) < 2 || len(data) > 4096 {
			return
		}
		cut := len(data) / 2
		last := recvStep{data: data[cut:], flags: msgEOR}
		if abort {
			last = recvStep{data: notif(EventPartialDelivery, sizePDAPIEvent), flags: msgNotification | msgEOR}
		}
		script = recvScript{steps: []recvStep{
			{data: data[:cut]}, {err: syscall.EAGAIN}, last, {data: []byte("next"), flags: msgEOR},
		}}
		buf := make([]byte, 1+int(width))
		for offset := 0; offset < len(data); {
			if offset == cut {
				n, info, err := c.TryRecvMsg(buf)
				if n != 0 || info != (MsgInfo{}) || !errors.Is(err, syscall.EAGAIN) {
					t.Fatalf("gap: %d %+v %v", n, info, err)
				}
				if _, _, err := c.ReadMsg(16); !errors.Is(err, syscall.EINVAL) || script.step != 2 {
					t.Fatalf("partial ReadMsg: step %d, %v", script.step, err)
				}
			}
			n, info, err := c.TryRecvMsg(buf)
			if abort && offset == cut {
				if n != 0 || !errors.Is(err, ErrMessageInterrupted) {
					t.Fatalf("abort: %d %v", n, err)
				}
				break
			}
			end := len(data)
			if offset < cut {
				end = cut
			}
			want := data[offset:min(offset+len(buf), end)]
			if err != nil || !bytes.Equal(buf[:n], want) || info.EOR != (offset+n == len(data)) || info.Notification {
				t.Fatalf("offset %d: n=%d %+v %v", offset, n, info, err)
			}
			offset += n
		}
		if msg, _, err := c.ReadMsg(4); err != nil || string(msg) != "next" {
			t.Fatalf("following message: %q, %v", msg, err)
		}
	})
}
