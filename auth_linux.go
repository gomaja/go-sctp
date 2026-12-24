// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package sctp

import "net"

// AuthState inspects the established association and rejects an observed
// restart or teardown during the queries. The results are observational.
// Endpoint HMAC preferences are reported separately even if unavailable.
func (c *Conn) AuthState() (*AuthState, error) {
	if !c.opened() {
		return nil, c.optionError("get", net.ErrClosed)
	}
	restart := c.RestartGeneration()
	if err := c.checkAssociation(c.assoc, restart); err != nil {
		return nil, c.argError("get", err)
	}
	a := &AuthState{AssocID: c.assoc}
	err := a.read(c)
	if end := c.checkAssociation(c.assoc, restart); end != nil {
		return nil, c.argError("get", end)
	}
	if err != nil {
		return nil, err
	}
	return a, nil
}

func (a *AuthState) read(c *Conn) (err error) {
	if a.Supported, err = c.AuthSupported(); err != nil {
		return err
	}
	if a.PartialReliability, err = c.PRSupported(); err != nil {
		return err
	}
	if a.Interleaving, err = c.InterleavingSupported(); err != nil {
		return err
	}
	if a.Supported {
		if a.LocalChunks, err = c.LocalAuthChunks(); err != nil {
			return err
		}
		if a.PeerChunks, err = c.PeerAuthChunks(); err != nil {
			return err
		}
		if a.ActiveKey, err = c.ActiveAuthKey(); err != nil {
			return err
		}
	}
	a.EndpointHMACIdentifiers, a.EndpointHMACError = c.HMACIdentifiers()
	return nil
}

// SetAuthKey installs a key under the reservation. The caller owns secret
// and is responsible for clearing it. The temporary syscall copy is cleared.
func (b *SendBarrier) SetAuthKey(key uint16, secret []byte) error {
	return b.changeAuthKey(optAuthKey, key, secret)
}

// SetActiveAuthKey selects the outbound key under the reservation.
func (b *SendBarrier) SetActiveAuthKey(key uint16) error {
	return b.changeAuthKey(optAuthActiveKey, key, nil)
}

// DeactivateAuthKey retires a key under the reservation. See
// Conn.DeactivateAuthKey for the effect on inbound traffic.
func (b *SendBarrier) DeactivateAuthKey(key uint16) error {
	return b.changeAuthKey(optAuthDeactivateKey, key, nil)
}

// DeleteAuthKey removes a retired key under the reservation.
func (b *SendBarrier) DeleteAuthKey(key uint16) error {
	return b.changeAuthKey(optAuthDeleteKey, key, nil)
}

func (b *SendBarrier) changeAuthKey(opt int, key uint16, secret []byte) error {
	s, err := b.enter()
	if err != nil {
		return err
	}
	defer s.busy.Store(false)
	return s.conn.changeAuthKey(s, opt, key, secret)
}

// changeAuthKey serializes all key mutations with admitted sends. Validate
// the secret before even querying the association. No key bytes are cached.
func (c *Conn) changeAuthKey(owner *sendBarrierState, opt int, key uint16, secret []byte) error {
	if !c.opened() {
		return c.optionError("set", net.ErrClosed)
	}
	c.send.mu.Lock()
	defer c.send.mu.Unlock()
	if c.send.barrier != owner {
		return c.argError("set", ErrSendBarrierActive)
	}
	if opt == optAuthKey {
		buf, err := encodeAuthKey(c.assoc, key, secret, "SetAuthKey")
		if err != nil {
			return c.argError("set", err)
		}
		return c.setAuthLocked(owner, opt, buf)
	}
	id := c.authKeyID(key)
	return c.setAuthLocked(owner, opt, id[:])
}

// setAuthLocked takes ownership of the encoded syscall argument. A barrier's
// change is refused once a restart or the end of its association has been
// observed, up to the setsockopt itself (setOptGuarded).
func (c *Conn) setAuthLocked(owner *sendBarrierState, opt int, buf []byte) error {
	defer clear(buf)
	if owner == nil {
		return c.setOpt(opt, buf)
	}
	if err := owner.checkLocked(); err != nil {
		return c.argError("set", err)
	}
	return c.setOptGuarded(owner.restart, opt, buf)
}
