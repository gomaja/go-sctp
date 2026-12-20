// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package sctp

import (
	"context"
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func TestBarrierCopiesShareOwnership(t *testing.T) {
	var zero SendBarrier
	if _, err := zero.enter(); !errors.Is(err, ErrSendBarrierReleased) {
		t.Fatal(err)
	}
	c := new(Conn)
	b := SendBarrier{state: &sendBarrierState{conn: c, assoc: 7, restart: 3}}
	other := b
	s, err := b.enter()
	if err != nil || s.conn != c || s.assoc != 7 || s.restart != 3 {
		t.Fatalf("ownership lost: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, err := other.enter(); done <- err }()
	if err := <-done; !errors.Is(err, ErrSendBarrierActive) {
		t.Fatal(err)
	}
	s.released = true
	s.busy.Store(false)
	for _, copy := range []SendBarrier{b, other} {
		if _, err := copy.enter(); !errors.Is(err, ErrSendBarrierReleased) {
			t.Fatal(err)
		}
	}
}

func TestDrainPollBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		last := time.Now()
		var delays []time.Duration
		err := pollSenderDry(t.Context(), func(context.Context) (bool, error) {
			delays = append(delays, time.Since(last))
			last = time.Now()
			return len(delays) == 8, nil
		})
		want := []time.Duration{0, 200, 400, 800, 1600, 3200, 5000, 5000}
		for i := range want {
			want[i] *= time.Microsecond
		}
		if err != nil || !slices.Equal(delays, want) {
			t.Fatalf("delays %v, error %v", delays, err)
		}
	})
}

func TestDrainPollCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		const limit = 1150 * time.Microsecond
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		defer cancel()
		calls := 0
		err := pollSenderDry(ctx, func(context.Context) (bool, error) { calls++; return false, nil })
		if !errors.Is(err, context.DeadlineExceeded) || calls != 3 || time.Since(start) != limit {
			t.Fatalf("calls=%d delay=%v err=%v", calls, time.Since(start), err)
		}
		ctx, cancelNow := context.WithCancel(t.Context())
		defer cancelNow()
		err = pollSenderDry(ctx, func(context.Context) (bool, error) { cancelNow(); return true, nil })
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled on last sample: %v", err)
		}
		err = pollSenderDry(ctx, func(context.Context) (bool, error) { t.Fatal("sample after cancellation"); return true, nil })
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}
