// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package sctp

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"syscall"
	"testing"
	"time"
)

func recordAuthConfig() *Config {
	cfg := authConfig()
	cfg.AuthChunks = []uint8{0, 192}
	cfg.PartialReliability = new(false)
	cfg.NoDelay = new(true)
	return cfg
}

func TestAuthStateDirections(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		local, peer               []uint8
		missingLocal, missingPeer []uint8
	}{
		{"both", []uint8{0, 192}, []uint8{0, 192}, nil, nil},
		{"local DATA", []uint8{192}, []uint8{0, 192}, []uint8{0}, nil},
		{"peer DATA", []uint8{0, 192}, []uint8{192}, nil, []uint8{0}},
		{"forward TSN", []uint8{0}, []uint8{0}, []uint8{192}, []uint8{192}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, peer := recordAuthConfig(), recordAuthConfig()
			local.AuthChunks, peer.AuthChunks = tc.local, tc.peer
			c, accepted := connPair(t, local, peer)
			a, err := c.AuthState()
			if err != nil || !a.Supported || a.AssocID != c.AssocID() || a.ActiveKey != 0 || a.Interleaving || a.PartialReliability || a.EndpointHMACError != nil || !slices.Equal(a.EndpointHMACIdentifiers, local.HMACIdentifiers) {
				t.Fatalf("dialed: %+v %v", a, err)
			}
			other, err := accepted.AuthState()
			if err != nil || !other.Supported || other.AssocID != accepted.AssocID() || !slices.Equal(a.PeerChunks, other.LocalChunks) || !slices.Equal(a.LocalChunks, other.PeerChunks) {
				t.Fatalf("accepted: %+v %v, dialed: %+v", other, err, a)
			}
			if readSysctl(t, "auth_enable") == "0" {
				if !errors.Is(other.EndpointHMACError, syscall.EACCES) {
					t.Fatalf("endpoint HMAC: %+v", other)
				}
			} else if other.EndpointHMACError != nil {
				t.Fatal(other.EndpointHMACError)
			}
			err = a.RequireChunks(0, 192)
			if tc.missingLocal == nil && tc.missingPeer == nil {
				barrierOK(t, err)
				barrierOK(t, other.RequireChunks(0, 192))
				return
			}
			var e *AuthChunkError
			if !errors.As(err, &e) || !slices.Equal(e.MissingLocal, tc.missingLocal) || !slices.Equal(e.MissingPeer, tc.missingPeer) {
				t.Fatalf("coverage: %v", err)
			}
		})
	}
}

func TestAuthStateDisabledPeer(t *testing.T) {
	c, _ := connPair(t, recordAuthConfig(), &Config{Authentication: new(false)})
	a, err := c.AuthState()
	if err != nil || a.Supported || a.RequireChunks(0) == nil {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestAuthStateInitialKey(t *testing.T) {
	cfg := recordAuthConfig()
	cfg.Control = func(_, _ string, raw syscall.RawConn) error {
		if err := InstallAuthKey(raw, 7, fill(64)); err != nil {
			return err
		}
		return ActivateAuthKey(raw, 7)
	}
	c, _ := connPair(t, cfg, cfg)
	a, err := c.AuthState()
	// Fresh-association policy belongs to the caller (RFC 6083 §4.8).
	if err != nil || a.ActiveKey != 7 {
		t.Fatalf("unexpected fresh key: %+v %v", a, err)
	}
}

func TestAuthStateRestartDuringInspection(t *testing.T) {
	c, _ := connPair(t, recordAuthConfig(), recordAuthConfig())
	hook := func(opt int) {
		if opt == optAuthActiveKey {
			c.term.mu.Lock()
			c.term.restart++
			c.term.mu.Unlock()
		}
	}
	testHookSockopt.Store(&hook)
	defer testHookSockopt.Store(nil)
	if a, err := c.AuthState(); a != nil || !errors.Is(err, ErrAssociationRestarted) {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestAuthKeyCleared(t *testing.T) {
	for _, on := range []bool{false, true} {
		cfg := &Config{Authentication: &on}
		c, _ := connPair(t, cfg, cfg)
		secret := fill(64)
		buf, err := encodeAuthKey(c.assoc, 5, secret, "SetAuthKey")
		barrierOK(t, err)
		c.send.mu.Lock()
		err = c.setAuthLocked(nil, optAuthKey, buf)
		c.send.mu.Unlock()
		if on && err != nil || !on && !errors.Is(err, syscall.EACCES) {
			t.Fatal(err)
		}
		if !bytes.Equal(buf, make([]byte, len(buf))) || !bytes.Equal(secret, fill(64)) {
			t.Fatal("temporary key retained or caller key modified")
		}
	}
	c, _ := connPair(t, authConfig(), authConfig())
	b := beginBarrier(t, c)
	calls := countSockopts(t)
	for _, secret := range [][]byte{nil, make([]byte, 65536)} {
		wantOpError(t, "barrier secret", "set", b.SetAuthKey(1, secret), syscall.EINVAL)
	}
	barrierOK(t, b.Release())
	for _, secret := range [][]byte{nil, make([]byte, 65536)} {
		wantOpError(t, "connection secret", "set", c.SetAuthKey(1, secret), syscall.EINVAL)
	}
	if calls.Load() != 0 {
		t.Fatal("invalid key reached socket")
	}
}

func TestAuthBarrierRotation(t *testing.T) {
	cfg := recordAuthConfig()
	cfg.Notifications = []EventType{EventAuthentication}
	c, peer := connPair(t, cfg, cfg)
	b := beginBarrier(t, c)
	ctx := testContext(t, 10*time.Second)
	secret := fill(64)
	barrierOK(t, b.SetAuthKey(1, secret))
	barrierOK(t, peer.SetAuthKey(1, secret))
	if key, err := c.ActiveAuthKey(); key != 0 || err != nil {
		t.Fatal(key, err)
	}
	barrierOK(t, b.WaitSenderDry(ctx))
	_, err := b.SendMsgContext(ctx, []byte("before"), SendOptions{})
	barrierOK(t, err)
	barrierOK(t, b.SetActiveAuthKey(1))
	if key, err := c.ActiveAuthKey(); key != 1 || err != nil {
		t.Fatal(key, err)
	}
	_, err = b.SendMsgContext(ctx, []byte("after"), SendOptions{})
	barrierOK(t, err)
	for _, want := range []string{"before", "after"} {
		got, _ := recvWithin(t, peer, 5*time.Second)
		if string(got) != want {
			t.Fatalf("got %q want %q", got, want)
		}
	}
	barrierOK(t, peer.SetActiveAuthKey(1))
	barrierOK(t, b.WaitSenderDry(ctx))
	barrierOK(t, b.DeactivateAuthKey(0))
	for {
		note := awaitEvent(t, c, EventAuthentication).(*AuthEvent)
		if note.Indication == AuthFreeKey {
			if note.AssocID != c.assoc || note.Key != 0 {
				t.Fatalf("wrong retirement: %+v", note)
			}
			break
		}
	}
	barrierOK(t, b.DeleteAuthKey(0))
	barrierOK(t, b.Release())
}

// Both keys work before retirement. After deactivation an unordered
// marker under the active key can pass the rejected packet's TSN gap.
func TestAuthDeactivationInbound(t *testing.T) {
	c, peer := connPair(t, recordAuthConfig(), recordAuthConfig())
	for _, conn := range []*Conn{c, peer} {
		barrierOK(t, conn.SetAuthKey(1, fill(64)))
		barrierOK(t, conn.SetAuthKey(2, fill(63)))
		barrierOK(t, conn.SetActiveAuthKey(2))
	}
	send := func(key uint16, p string) {
		_, err := peer.SendMsg([]byte(p), SendOptions{AuthKey: &key, Info: &SndInfo{Flags: SendUnordered | SendSACKImmediately}})
		barrierOK(t, err)
	}
	send(1, "accepted")
	if got, _ := recvWithin(t, c, 5*time.Second); string(got) != "accepted" {
		t.Fatal(string(got))
	}
	barrierOK(t, c.DeactivateAuthKey(1))
	send(1, "retired")
	send(2, "active")
	if got, _ := recvWithin(t, c, 5*time.Second); string(got) != "active" {
		t.Fatalf("delivered %q", got)
	}
	_, _, err := c.TryRecvMsg(make([]byte, 32))
	wantReadError(t, err, syscall.EAGAIN)
}

// A restart observed after SCTP_STATUS but before setsockopt invalidates
// the key transition, even if the kernel still reports the same ID.
func TestBarrierAuthRestartBeforeMutation(t *testing.T) {
	for _, opt := range []int{optAuthKey, optAuthActiveKey, optAuthDeactivateKey, optAuthDeleteKey} {
		t.Run(fmt.Sprint(opt), func(t *testing.T) {
			c, _ := connPair(t, recordAuthConfig(), recordAuthConfig())
			if opt != optAuthKey {
				barrierOK(t, c.SetAuthKey(1, fill(64)))
			}
			b := beginBarrier(t, c)
			hook := func(o int) {
				if o == opt {
					c.term.mu.Lock()
					c.term.restart++
					c.term.mu.Unlock()
				}
			}
			testHookSockopt.Store(&hook)
			defer testHookSockopt.Store(nil)
			var err error
			switch opt {
			case optAuthKey:
				err = b.SetAuthKey(1, fill(64))
			case optAuthActiveKey:
				err = b.SetActiveAuthKey(1)
			case optAuthDeactivateKey:
				err = b.DeactivateAuthKey(1)
			case optAuthDeleteKey:
				err = b.DeleteAuthKey(1)
			}
			testHookSockopt.Store(nil)
			if !errors.Is(err, ErrAssociationRestarted) || c.RestartGeneration() != 1 {
				t.Errorf("mutation: %v, generation %d", err, c.RestartGeneration())
			}
			barrierOK(t, b.Release())
			if key, err := c.ActiveAuthKey(); err != nil || key != 0 {
				t.Errorf("active key = %d, %v", key, err)
			}
			err = c.SetActiveAuthKey(1)
			if opt == optAuthKey {
				if !errors.Is(err, syscall.EINVAL) {
					t.Errorf("selecting unstaged key: %v", err)
				}
			} else if err != nil {
				t.Errorf("staged key no longer usable: %v", err)
			}
		})
	}
}
