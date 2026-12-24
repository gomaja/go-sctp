// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package sctp

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
)

// BeginSendBarrier waits for an admitted send and reserves the send path
// of the established association. Until Release, ordinary sends, raw Write,
// send default changes and connection AUTH changes fail with
// ErrSendBarrierActive. Cancellation after acquisition does not release it.
func (c *Conn) BeginSendBarrier(ctx context.Context) (*SendBarrier, error) {
	if ctx == nil {
		return nil, c.writeError(invalidArg("BeginSendBarrier needs a non-nil context"))
	}
	if err := ctx.Err(); err != nil {
		return nil, c.writeError(err)
	}
	if !c.opened() {
		return nil, c.writeError(net.ErrClosed)
	}
	if err := c.send.mu.LockContext(ctx); err != nil {
		return nil, c.writeError(err)
	}
	defer c.send.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, c.writeError(err)
	}
	if c.send.barrier != nil {
		return nil, c.writeError(ErrSendBarrierActive)
	}
	s := &sendBarrierState{conn: c, assoc: c.assoc, restart: c.RestartGeneration()}
	if err := c.checkAssociation(s.assoc, s.restart); err != nil {
		return nil, c.writeError(err)
	}
	if err := ctx.Err(); err != nil {
		return nil, c.writeError(err)
	}
	c.send.barrier = s
	return &SendBarrier{state: s}, nil
}

// associationErrorLocked inspects only the latch and lifecycle. Never
// consume SO_ERROR here. The receive and send syscalls own that error.
func (c *Conn) associationErrorLocked(restart uint64) error {
	switch {
	case lifeState(c.life.state.Load()) != lifeOpen:
		return net.ErrClosed
	case c.term.err != nil:
		return c.term.err
	case c.term.restart != restart:
		return ErrAssociationRestarted
	case c.term.failed:
		return ErrDrainUncertain
	case c.life.shut.Load() || c.term.ended:
		return syscall.ESHUTDOWN
	}
	return nil
}

func (c *Conn) associationError(restart uint64) error {
	c.term.mu.Lock()
	defer c.term.mu.Unlock()
	return c.associationErrorLocked(restart)
}

// whileAssociated runs call while the latch mutex is held, once it has found
// the association still open at restart generation restart; otherwise it
// returns how the association ended, and does not run it. The receive path
// counts a restart under the same mutex (endRecordLocked), so none can be
// observed between the check and call. Every recvmsg and sendmsg of the
// connection waits for call, which must be one system call that never waits
// and must take no lock.
func (c *Conn) whileAssociated(restart uint64, call func()) error {
	c.term.mu.Lock()
	defer c.term.mu.Unlock()
	if err := c.associationErrorLocked(restart); err != nil {
		return err
	}
	call()
	return nil
}

// checkAssociation brackets SCTP_STATUS (RFC 6458 §8.2.1) with the
// observed lifecycle. After teardown some getters return endpoint defaults.
func (c *Conn) checkAssociation(assoc AssocID, restart uint64) error {
	if err := c.associationError(restart); err != nil {
		return err
	}
	id, state, err := c.sock.status()
	if end := c.associationError(restart); end != nil {
		return end
	}
	switch {
	case err != nil:
		return errors.Join(ErrDrainUncertain, os.NewSyscallError("getsockopt", err))
	case id != assoc || id == 0:
		return ErrDrainUncertain
	case state >= StateShutdownPending && state <= StateShutdownAckSent:
		return syscall.ESHUTDOWN
	case state != StateEstablished:
		return ErrDrainUncertain
	}
	return nil
}

// checkLocked requires send.mu. The operation guard keeps ownership
// stable even when a drain drops send.mu between samples.
func (s *sendBarrierState) checkLocked() error {
	if s.conn.send.barrier != s {
		return ErrSendBarrierReleased
	}
	return s.conn.checkAssociation(s.assoc, s.restart)
}

// Release relinquishes the reservation, even after shutdown or restart.
// It never changes keys or rolls back an earlier send.
func (b *SendBarrier) Release() error {
	s, err := b.enter()
	if err != nil {
		return err
	}
	defer s.busy.Store(false)
	c := s.conn
	c.send.mu.Lock()
	defer c.send.mu.Unlock()
	if c.send.barrier != s {
		return c.writeError(ErrSendBarrierReleased)
	}
	c.send.barrier = nil
	s.released = true
	return nil
}

// WaitSenderDry waits for zero Linux send-memory charge on the original
// established association (RFC 6083 §§4.7, 4.9). It reads no messages and
// changes no deadlines or subscriptions. Retry or Release after cancellation.
//
// This is evidence of acknowledgment only for reliable messages on an
// unchanged association with exclusive socket ownership. Linux can purge
// DATA on restart before reporting AssocRestart, keeping the same ID
// (net/sctp/sm_statefuns.c, sctp_sf_do_dupcook_a). An unread restart can
// race even the final status check. Keep receiving and invalidate the
// higher-level transition on any restart.
func (b *SendBarrier) WaitSenderDry(ctx context.Context) error {
	s, err := b.enter()
	if err != nil {
		return err
	}
	defer s.busy.Store(false)
	if ctx == nil {
		return s.conn.writeError(invalidArg("WaitSenderDry needs a non-nil context"))
	}
	if err := pollSenderDry(ctx, s.sample); err != nil {
		return s.conn.writeError(err)
	}
	return nil
}

// sample checks one live backlog value. No lock spans the polling delay.
func (s *sendBarrierState) sample(ctx context.Context) (bool, error) {
	c := s.conn
	if err := c.send.mu.LockContext(ctx); err != nil {
		return false, err
	}
	defer c.send.mu.Unlock()
	if err := s.checkLocked(); err != nil {
		return false, err
	}
	backlog, err := c.sock.sendBacklog()
	if err != nil {
		if end := c.associationError(s.restart); end != nil {
			return false, end
		}
		return false, os.NewSyscallError("getsockopt", err)
	}
	if backlog.Charged != 0 {
		return false, nil
	}
	if err := s.checkLocked(); err != nil {
		return false, err
	}
	return true, nil
}

// SendMsgContext sends under the reservation with Conn.SendMsgContext's
// cancellation and deadline semantics. Call WaitSenderDry first when the
// protocol requires acknowledgment of earlier traffic.
func (b *SendBarrier) SendMsgContext(ctx context.Context, p []byte, opts SendOptions) (int, error) {
	s, err := b.enter()
	if err != nil {
		return 0, err
	}
	defer s.busy.Store(false)
	c := s.conn
	if ctx == nil {
		return 0, c.writeError(invalidArg("SendMsgContext needs a non-nil context"))
	}
	if err := ctx.Err(); err != nil {
		return 0, c.writeError(err)
	}
	var name [sizeSockaddrIn6]byte
	n, err := c.checkSend(p, &opts, &name)
	if err != nil {
		return 0, c.writeError(err)
	}
	if err := c.send.mu.LockContext(ctx); err != nil {
		return 0, c.writeError(err)
	}
	defer c.send.mu.Unlock()
	if err := s.checkLocked(); err != nil {
		return 0, c.writeError(err)
	}
	if err := ctx.Err(); err != nil {
		return 0, c.writeError(err)
	}
	sent, err := c.send.sendLocked(ctx, &c.sock, p, &opts, name[:n], 0)
	if err != nil {
		return sent, c.writeError(err)
	}
	return sent, nil
}
