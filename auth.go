// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package sctp

import (
	"fmt"
	"math"
	"slices"
)

// AuthState describes one established association (RFC 4895 §§6.1–6.3).
// LocalChunks lists what the peer must authenticate. PeerChunks lists
// what we must authenticate. ActiveKey is the outbound key when Supported.
type AuthState struct {
	AssocID     AssocID
	Supported   bool
	LocalChunks []uint8
	PeerChunks  []uint8

	// These describe the current endpoint. An accepted socket can have
	// different preferences or return EACCES despite negotiated AUTH.
	// Neither field identifies the algorithm used on the wire.
	EndpointHMACIdentifiers []HMACID
	EndpointHMACError       error
	ActiveKey               uint16
	PartialReliability      bool
	Interleaving            bool
}

// AuthChunkError lists required chunks missing in each direction.
type AuthChunkError struct {
	MissingLocal []uint8
	MissingPeer  []uint8
}

func (e *AuthChunkError) Error() string {
	return fmt.Sprintf("sctp: missing authenticated chunks (local %v, peer %v)", e.MissingLocal, e.MissingPeer)
}

// RequireChunks checks that AUTH was negotiated and that both endpoints
// require every listed chunk. RFC 6083 §4.5 requires DATA (0) and, when
// using PR-SCTP, FORWARD-TSN (192). Extra chunks are permitted.
func (s *AuthState) RequireChunks(chunks ...uint8) error {
	if s == nil || !s.Supported {
		return fmt.Errorf("sctp: AUTH not negotiated: %w", ErrUnsupported)
	}
	var missing AuthChunkError
	var seen [256]bool
	for _, ch := range chunks {
		if seen[ch] {
			continue
		}
		seen[ch] = true
		if !slices.Contains(s.LocalChunks, ch) {
			missing.MissingLocal = append(missing.MissingLocal, ch)
		}
		if !slices.Contains(s.PeerChunks, ch) {
			missing.MissingPeer = append(missing.MissingPeer, ch)
		}
	}
	if len(missing.MissingLocal)+len(missing.MissingPeer) > 0 {
		return &missing
	}
	return nil
}

// NextAuthKeyID advances the shared key identifier per RFC 6083 §4.8.
// Zero is reserved for establishment. Callers must check for keys still in use.
func NextAuthKeyID(current uint16) uint16 {
	if current == math.MaxUint16 {
		return 1
	}
	return current + 1
}
