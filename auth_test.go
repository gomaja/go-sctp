// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package sctp

import (
	"errors"
	"math"
	"slices"
	"testing"
)

func TestNextAuthKeyID(t *testing.T) {
	for i := 0; i <= math.MaxUint16; i++ {
		if got, want := NextAuthKeyID(uint16(i)), uint16(i%math.MaxUint16+1); got != want {
			t.Fatalf("after %d got %d, want %d", i, got, want)
		}
	}
}

func TestRequireChunks(t *testing.T) {
	s := AuthState{Supported: true, LocalChunks: []uint8{0, 64, 255}, PeerChunks: []uint8{192, 0, 1}}
	if err := s.RequireChunks(0, 0); err != nil {
		t.Fatal(err)
	}
	var e *AuthChunkError
	err := s.RequireChunks(0, 192, 64, 192, 255, 194)
	if !errors.As(err, &e) || !slices.Equal(e.MissingLocal, []uint8{192, 194}) || !slices.Equal(e.MissingPeer, []uint8{64, 255, 194}) || e.Error() == "" {
		t.Fatalf("missing chunks: %v", err)
	}
	s.Supported = false
	if err := s.RequireChunks(0); err == nil {
		t.Fatal("accepted unnegotiated AUTH")
	}
}
