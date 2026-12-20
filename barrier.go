// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package sctp

import (
	"context"
	"sync/atomic"
	"time"
)

// SendBarrier reserves one Conn's send path until Release. Copies share
// ownership. Only one operation may run at a time, including Release.
// Concurrent operations fail with ErrSendBarrierActive. The zero value
// behaves like a released barrier.
type SendBarrier struct {
	state *sendBarrierState
}

type sendBarrierState struct {
	conn     *Conn
	assoc    AssocID
	restart  uint64
	busy     atomic.Bool
	released bool // protected by busy
}

// enter excludes concurrent uses, including through a copy of the token.
func (b *SendBarrier) enter() (*sendBarrierState, error) {
	if b == nil || b.state == nil {
		return nil, opError("write", "sctp", nil, nil, ErrSendBarrierReleased)
	}
	s := b.state
	if !s.busy.CompareAndSwap(false, true) {
		return nil, opError("write", s.conn.sock.network, s.conn.LocalAddr(), s.conn.RemoteAddr(), ErrSendBarrierActive)
	}
	if s.released {
		s.busy.Store(false)
		return nil, opError("write", s.conn.sock.network, s.conn.LocalAddr(), s.conn.RemoteAddr(), ErrSendBarrierReleased)
	}
	return s, nil
}

const (
	drainPollMin = 200 * time.Microsecond
	drainPollMax = 5 * time.Millisecond
)

// pollSenderDry samples immediately and backs off only while DATA
// remains charged. Cancellation during the last sample wins over success.
func pollSenderDry(ctx context.Context, sample func(context.Context) (bool, error)) error {
	for delay := drainPollMin; ; delay = min(delay*2, drainPollMax) {
		if err := ctx.Err(); err != nil {
			return err
		}
		dry, err := sample(ctx)
		if err != nil {
			return err
		}
		if dry {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}
