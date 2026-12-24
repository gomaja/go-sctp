// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package sctp

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func beginBarrier(t *testing.T, c *Conn) *SendBarrier {
	t.Helper()
	b, err := c.BeginSendBarrier(testContext(t, 5*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func barrierOK(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestBarrierInitiallyDry(t *testing.T) {
	c, _ := connPair(t, nil, nil)
	b := beginBarrier(t, c)
	barrierOK(t, b.WaitSenderDry(testContext(t, time.Second)))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	wantWriteError(t, b.WaitSenderDry(ctx), context.Canceled)
	_, err := b.SendMsgContext(ctx, []byte("x"), SendOptions{})
	wantWriteError(t, err, context.Canceled)
	barrierOK(t, b.Release())
}

func TestBarrierPreservesMessages(t *testing.T) {
	c, peer := connPair(t, nil, nil)
	_, err := peer.Write([]byte("queued"))
	barrierOK(t, err)
	b := beginBarrier(t, c)
	barrierOK(t, b.WaitSenderDry(testContext(t, time.Second)))
	got, _ := recvWithin(t, c, time.Second)
	if string(got) != "queued" {
		t.Fatal(string(got))
	}
	barrierOK(t, b.Release())
}

func TestBarrierStaleDryNotification(t *testing.T) { checkStaleDry(t, 1) }
func TestBarrierRepeatedSubscribe(t *testing.T)    { checkStaleDry(t, 2) }

func checkStaleDry(t *testing.T, count int) {
	c, peer := connPair(t, &Config{WriteBuffer: new(256 << 10)}, &Config{ReadBuffer: new(closingReadBuffer)})
	for range count {
		barrierOK(t, c.Subscribe(EventSenderDry, true))
	}
	payload := fill(4096)
	queued := fillSendBufferStable(t, c, peer, payload)
	b := beginBarrier(t, c)
	for range count {
		awaitEvent(t, c, EventSenderDry)
	}
	// The peer's window remains closed until backlogDrain. A queued
	// notification cannot make even one live sample report success.
	dry, err := b.state.sample(t.Context())
	if err != nil || dry {
		t.Fatalf("stale event: dry=%v err=%v", dry, err)
	}
	wantWriteError(t, b.WaitSenderDry(testContext(t, 50*time.Millisecond)), context.DeadlineExceeded)
	backlogDrain(t, peer, payload, queued)
	barrierOK(t, b.WaitSenderDry(testContext(t, backlogWait)))
	barrierOK(t, b.Release())
}

func TestBarrierConcurrentSend(t *testing.T) {
	c, peer := connPair(t, nil, nil)
	raw := mustSyscallConn(t, c)
	b := beginBarrier(t, c)
	calls := countSendmsg(t)
	_, err := c.BeginSendBarrier(t.Context())
	wantWriteError(t, err, ErrSendBarrierActive)
	done := make(chan error, 6)
	go func() { _, err := c.Write([]byte("ordinary")); done <- err }()
	go func() { _, err := c.SendMsg([]byte("ordinary"), SendOptions{}); done <- err }()
	go func() { _, err := c.SendMsgContext(t.Context(), []byte("ordinary"), SendOptions{}); done <- err }()
	go func() { done <- raw.Write(func(uintptr) bool { t.Error("raw callback invoked"); return true }) }()
	go func() { done <- c.SetDefaultPrInfo(&PrInfo{}) }()
	go func() { done <- c.SetDefaultSndInfo(&SndInfo{}) }()
	for range 6 {
		select {
		case err := <-done:
			if !errors.Is(err, ErrSendBarrierActive) {
				t.Errorf("reservation: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("sender blocked")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("ordinary sendmsg reached kernel")
	}
	n, err := b.SendMsgContext(t.Context(), []byte("control"), SendOptions{Info: &SndInfo{PPID: 17}})
	if err != nil || n != 7 || calls.Load() != 1 {
		t.Fatalf("protected send: %d %v calls=%d", n, err, calls.Load())
	}
	got, info := recvWithin(t, peer, time.Second)
	if string(got) != "control" || info.PPID != 17 {
		t.Fatal(string(got), info)
	}
	barrierOK(t, b.Release())
	_, err = c.Write([]byte("after"))
	barrierOK(t, err)
}

// Hold the status query inside BeginSendBarrier until the ordinary
// writer reaches LockContext. Publication must precede its admission.
func TestBarrierQueuedSender(t *testing.T) {
	c, _ := connPair(t, nil, nil)
	entered, resume := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	defer unblock()
	hook := func(opt int) {
		if opt == optStatus {
			close(entered)
			<-resume
		}
	}
	testHookSockopt.Store(&hook)
	defer testHookSockopt.Store(nil)
	started := make(chan error, 1)
	var b *SendBarrier
	go func() { var err error; b, err = c.BeginSendBarrier(t.Context()); started <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no status query")
	}
	waiting := &observedDone{Context: t.Context(), entered: make(chan struct{})}
	done := make(chan error, 1)
	go func() { _, err := c.SendMsgContext(waiting, []byte("queued"), SendOptions{}); done <- err }()
	select {
	case <-waiting.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("writer did not queue")
	}
	unblock()
	barrierOK(t, <-started)
	contextResult(t, done, ErrSendBarrierActive)
	barrierOK(t, b.Release())
}

func TestBarrierContextWaitingForLock(t *testing.T) {
	c, _ := connPair(t, nil, nil)
	c.send.mu.Lock()
	defer c.send.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	waiting := &observedDone{Context: ctx, entered: make(chan struct{})}
	done := make(chan error, 1)
	go func() { _, err := c.BeginSendBarrier(waiting); done <- err }()
	select {
	case <-waiting.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("barrier did not queue")
	}
	cancel()
	contextResult(t, done, context.Canceled)
}

func TestBarrierReleaseTwice(t *testing.T) {
	c, _ := connPair(t, nil, nil)
	b := beginBarrier(t, c)
	copied := *b
	barrierOK(t, b.Release())
	next := beginBarrier(t, c)
	wantWriteError(t, copied.Release(), ErrSendBarrierReleased)
	wantWriteError(t, b.WaitSenderDry(t.Context()), ErrSendBarrierReleased)
	_, err := copied.SendMsgContext(t.Context(), []byte("x"), SendOptions{})
	wantWriteError(t, err, ErrSendBarrierReleased)
	_, err = c.Write([]byte("x"))
	wantWriteError(t, err, ErrSendBarrierActive)
	barrierOK(t, next.Release())
}

func TestBarrierConcurrentRelease(t *testing.T) {
	c, _ := connPair(t, nil, nil)
	b := beginBarrier(t, c)
	copied := *b
	entered, resume := make(chan struct{}), make(chan struct{})
	unblock := sync.OnceFunc(func() { close(resume) })
	defer unblock()
	hookSendmsg(t, func(_ int, m *syscall.Msghdr, _ int) (int, error) {
		close(entered)
		<-resume
		return int(m.Iov.Len), nil
	})
	done := make(chan error, 1)
	go func() { _, err := b.SendMsgContext(t.Context(), []byte("x"), SendOptions{}); done <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no protected send")
	}
	wantWriteError(t, copied.Release(), ErrSendBarrierActive)
	wantWriteError(t, copied.WaitSenderDry(t.Context()), ErrSendBarrierActive)
	unblock()
	barrierOK(t, <-done)
	barrierOK(t, b.Release())
}

func TestBarrierContextWhileDraining(t *testing.T) {
	checkInterruptedDrain(t, context.DeadlineExceeded)
}
func TestBarrierShutdown(t *testing.T) { checkInterruptedDrain(t, syscall.ESHUTDOWN) }
func TestBarrierAbort(t *testing.T)    { checkInterruptedDrain(t, net.ErrClosed) }

func checkInterruptedDrain(t *testing.T, cause error) {
	c, peer := connPair(t, &Config{WriteBuffer: new(256 << 10)}, &Config{ReadBuffer: new(closingReadBuffer)})
	fillSendBufferStable(t, c, peer, fill(4096))
	b := beginBarrier(t, c)
	barrierOK(t, c.SetDeadline(time.Unix(1, 0)))
	sampled := make(chan struct{})
	signal := sync.OnceFunc(func() { close(sampled) })
	hook := func(opt int) {
		if opt == optMeminfo {
			signal()
		}
	}
	testHookSockopt.Store(&hook)
	defer testHookSockopt.Store(nil)
	ctx := testContext(t, 5*time.Second)
	if cause == context.DeadlineExceeded {
		ctx = testContext(t, 250*time.Millisecond)
	}
	done := make(chan error, 1)
	go func() { done <- b.WaitSenderDry(ctx) }()
	select {
	case <-sampled:
	case <-time.After(5 * time.Second):
		t.Fatal("no backlog sample")
	}
	switch cause {
	case syscall.ESHUTDOWN:
		barrierOK(t, c.Shutdown())
	case net.ErrClosed:
		barrierOK(t, c.Abort())
	}
	contextResult(t, done, cause)
	if cause == context.DeadlineExceeded {
		_, _, err := c.TryRecvMsg(make([]byte, 1))
		wantReadError(t, err, os.ErrDeadlineExceeded)
		_, err = b.SendMsgContext(t.Context(), []byte("x"), SendOptions{NoWait: true})
		wantWriteError(t, err, os.ErrDeadlineExceeded)
	}
	barrierOK(t, b.Release())
}

func TestBarrierRestart(t *testing.T) {
	c, _ := connPair(t, nil, nil)
	b := beginBarrier(t, c)
	script := &recvScript{steps: []recvStep{{data: assocChangeRecord(AssocRestart, c.assoc, nil), flags: msgNotification | msgEOR}}, done: syscall.EAGAIN}
	hookRecvmsg(t, script.recvmsg)
	// Force restart observation between the two status reads.
	hook := func(opt int) {
		if opt == optMeminfo {
			_, _, err := c.TryRecvMsg(make([]byte, 128))
			wantReadError(t, err, syscall.EAGAIN)
		}
	}
	testHookSockopt.Store(&hook)
	defer testHookSockopt.Store(nil)
	wantWriteError(t, b.WaitSenderDry(t.Context()), ErrAssociationRestarted)
	if c.RestartGeneration() != 1 {
		t.Fatal("hidden restart lost")
	}
	_, err := b.SendMsgContext(t.Context(), []byte("x"), SendOptions{})
	wantWriteError(t, err, ErrAssociationRestarted)
	if err := b.SetActiveAuthKey(1); !errors.Is(err, ErrAssociationRestarted) {
		t.Fatal(err)
	}
	barrierOK(t, b.Release())
}

func TestBarrierAuthMutation(t *testing.T) {
	c, _ := connPair(t, authConfig(), authConfig())
	b := beginBarrier(t, c)
	raw := mustSyscallConn(t, c)
	for _, err := range []error{
		c.SetAuthKey(1, []byte("key")), c.SetActiveAuthKey(1), c.DeactivateAuthKey(1), c.DeleteAuthKey(1),
		InstallAuthKey(raw, 1, []byte("key")), ActivateAuthKey(raw, 1),
	} {
		if !errors.Is(err, ErrSendBarrierActive) {
			t.Fatal(err)
		}
	}
	barrierOK(t, b.Release())
}

func TestBarrierPeerAbortPreservesSocketError(t *testing.T) {
	c, peer := connPair(t, nil, nil)
	b := beginBarrier(t, c)
	barrierOK(t, peer.Abort())
	waitGone(t, c)
	err := b.WaitSenderDry(t.Context())
	wantWriteError(t, err, ErrDrainUncertain)
	if !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("missing SCTP_STATUS errno: %v", err)
	}
	// Only the receive path may consume and latch the peer's ABORT.
	_, _, err = c.TryRecvMsg(make([]byte, 128))
	wantReadError(t, err, syscall.ECONNRESET)
	wantWriteError(t, b.WaitSenderDry(t.Context()), syscall.ECONNRESET)
	barrierOK(t, b.Release())
}

func TestBarrierContextValidation(t *testing.T) {
	c, _ := connPair(t, nil, nil)
	var absent context.Context
	_, err := c.BeginSendBarrier(absent)
	wantWriteError(t, err, syscall.EINVAL)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = c.BeginSendBarrier(ctx)
	wantWriteError(t, err, context.Canceled)
	b := beginBarrier(t, c)
	wantWriteError(t, b.WaitSenderDry(absent), syscall.EINVAL)
	_, err = b.SendMsgContext(absent, []byte("x"), SendOptions{})
	wantWriteError(t, err, syscall.EINVAL)
	barrierOK(t, b.Release())
}

func TestRawWriteClosedWithBarrier(t *testing.T) {
	c, _ := connPair(t, nil, nil)
	raw := mustSyscallConn(t, c)
	b := beginBarrier(t, c)
	barrierOK(t, c.Abort())
	err := raw.Write(func(uintptr) bool { t.Error("closed writer invoked callback"); return true })
	if !errors.Is(err, net.ErrClosed) || errors.Is(err, ErrSendBarrierActive) {
		t.Fatalf("raw write = %v, want net.ErrClosed", err)
	}
	barrierOK(t, b.Release())
}

// The check and the system call it admits are one step: the latch mutex is
// held across both, so that no read can count a restart in between.
func TestWhileAssociatedHoldsLatch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Conn)
		want   error
	}{
		{"open", func(*Conn) {}, nil},
		{"restarted", func(c *Conn) { c.term.restart++ }, ErrAssociationRestarted},
		{"aborted by the peer", func(c *Conn) { c.term.err = syscall.ECONNRESET }, syscall.ECONNRESET},
		{"failed", func(c *Conn) { c.term.failed = true }, ErrDrainUncertain},
		{"ended", func(c *Conn) { c.term.ended = true }, syscall.ESHUTDOWN},
		{"shut", func(c *Conn) { c.life.shut.Store(true) }, syscall.ESHUTDOWN},
		{"closed", func(c *Conn) { c.life.state.Store(int32(lifeClosed)) }, net.ErrClosed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := fakeConn(&fakeRawConn{}, nil)
			restart := c.RestartGeneration()
			tc.change(c)
			ran, held := false, false
			err := c.whileAssociated(restart, func() {
				ran, held = true, !c.term.mu.TryLock()
				if !held {
					c.term.mu.Unlock()
				}
			})
			if err != tc.want || ran != (tc.want == nil) || ran && !held {
				t.Errorf("err=%v ran=%t held=%t, want %v", err, ran, held, tc.want)
			}
			if !c.term.mu.TryLock() {
				t.Fatal("the latch mutex is still held")
			}
			c.term.mu.Unlock()
		})
	}
}

// Key changes hold the latch mutex inside raw.Control. Run them against
// every other path that takes the latch, the send lock or the descriptor,
// and end the association under them: nothing may deadlock or race.
func TestBarrierAuthConcurrentTeardown(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(c, peer *Conn) error
	}{
		{"Close", func(c, _ *Conn) error { return c.Close() }},
		{"Abort", func(c, _ *Conn) error { return c.Abort() }},
		{"Shutdown", func(c, _ *Conn) error { return c.Shutdown() }},
		{"peer Abort", func(_, peer *Conn) error { return peer.Abort() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, peer := connPair(t, recordAuthConfig(), recordAuthConfig())
			raw := mustSyscallConn(t, c)
			var ended atomic.Bool
			var changed, received atomic.Int64
			// ok reports whether to go on, and fails the test for an error
			// that came before the association was ended.
			ok := func(what string, err error) bool {
				if err != nil && !ended.Load() {
					t.Errorf("%s: %v", what, err)
				}
				return err == nil
			}
			loops := []func() bool{
				func() bool {
					b, err := c.BeginSendBarrier(t.Context())
					if !ok("BeginSendBarrier", err) {
						return false
					}
					defer func() { ok("Release", b.Release()) }()
					key := uint16(1 + changed.Load()%2)
					for _, err := range []error{b.SetAuthKey(key, fill(64)), b.SetActiveAuthKey(key), b.SetActiveAuthKey(0), b.DeleteAuthKey(key)} {
						if !ok("key change", err) {
							return false
						}
						changed.Add(1)
					}
					_, err = b.SendMsgContext(t.Context(), []byte("protected"), SendOptions{NoWait: true})
					return errors.Is(err, syscall.EAGAIN) || ok("SendMsgContext", err)
				},
				func() bool {
					_, _, err := c.RecvMsg(make([]byte, 64))
					received.Add(1)
					return ok("RecvMsg", err)
				},
				func() bool {
					_, err := c.SendMsg([]byte("ordinary"), SendOptions{NoWait: true})
					return errors.Is(err, ErrSendBarrierActive) || errors.Is(err, syscall.EAGAIN) || ok("SendMsg", err)
				},
				func() bool { return ok("Control", raw.Control(func(uintptr) {})) },
				func() bool { _, err := c.AuthState(); return ok("AuthState", err) },
				func() bool { _, err := peer.Write([]byte("inbound")); return ok("peer Write", err) },
				func() bool { _, _, err := peer.RecvMsg(make([]byte, 64)); return ok("peer RecvMsg", err) },
			}
			var wg sync.WaitGroup
			for _, loop := range loops {
				wg.Go(func() {
					for loop() {
					}
				})
			}
			for deadline := time.Now().Add(20 * time.Second); changed.Load() < 200 || received.Load() < 200; {
				if t.Failed() || time.Now().After(deadline) {
					t.Errorf("stalled at %d key changes, %d reads", changed.Load(), received.Load())
					break
				}
				time.Sleep(time.Millisecond)
			}
			ended.Store(true)
			done := make(chan struct{})
			go func() {
				defer close(done)
				if err := tc.end(c, peer); err != nil {
					t.Errorf("ending the association: %v", err)
				}
				_ = c.Abort()
				_ = peer.Abort()
				wg.Wait()
			}()
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				stacks := make([]byte, 1<<20)
				t.Fatalf("deadlock:\n%s", stacks[:runtime.Stack(stacks, true)])
			}
		})
	}
}
