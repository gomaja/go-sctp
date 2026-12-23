// Copyright 2019 Wataru Ishida. All rights reserved.
// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
// This file includes modifications by gomaja.

//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
// implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

// send_linux.go is a Conn's send path, SendMsg and Write, and the socket's
// default send parameters, which the send path caches: DefaultSndInfo,
// SetDefaultSndInfo, DefaultPrInfo and SetDefaultPrInfo.
//
// An uncontended send allocates nothing. The control message is encoded into
// the connection's own storage (sendState), under the connection's send lock,
// and the one sendmsg(2) runs in a callback bound once, when the Conn is
// built, so no closure is made per call. An Endpoint's SendMsg
// (endpoint_linux.go) uses the same storage and path, without the latch.

package sctp

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/gomaja/go-ctxsync"
)

// sendFlags is what every send passes to sendmsg(2).
//
// MSG_DONTWAIT makes a full send buffer an EAGAIN, which the send path
// turns into a wait in the runtime poller, where a deadline or Close can
// end it; a blocking sendmsg to a peer that has stopped reading would
// not return until the association failed, bounded only by the
// retransmission and shutdown-guard timers, and nothing could interrupt
// it. MSG_NOSIGNAL keeps a send to an association that is gone from
// raising SIGPIPE: the kernel reports EPIPE either way
// (net/sctp/socket.c: sctp_error sends the signal only without it), and
// the errno is what a caller can act on.
const sendFlags = syscall.MSG_DONTWAIT | syscall.MSG_NOSIGNAL

// testHookSendmsg, when a test sets it, is called in place of rawSendmsg
// by the send path, to count, inspect or script its system calls.
var testHookSendmsg func(fd int, msg *syscall.Msghdr, flags int) (int, error)

// testHookRestorePrInfo replaces the second setsockopt in setDefaultSndInfo.
var testHookRestorePrInfo func() error

// testHookSendInterrupt pauses an interrupt after it moved the deadline.
var testHookSendInterrupt func()

// testHookSendWriteReturn runs after raw.Write returns, before stopping
// the context callback.
var testHookSendWriteReturn func()

// noContext is the context of an ordinary send, SendMsg's, Write's and
// Endpoint.SendMsg's: none. Such a send checks no context, waits for the
// send lock until it gets it. Deadline bookkeeping is needed only on a
// buffer wait, where local shutdown can interrupt it (sendState.send).
var noContext context.Context

// sendState is a Conn's or an Endpoint's send storage, reused by every
// send under mu, the connection's send lock. It guards the storage from
// the start of encoding the control message until the raw write returns,
// so concurrent sends can never exchange stream, PPID or other metadata.
// Plain sends, context sends and raw writes share ctxsync.Mutex: a woken
// waiter retains its queue priority after losing to a new caller, and
// starvation mode hands ownership to the longest-waiting queued sender. The
// descriptor's write lock (internal/poll: FD.writeLock) is taken inside
// it, by raw.Write.
type sendState struct {
	mu              ctxsync.Mutex
	barrier         *sendBarrierState // reservation protected by mu, nil on Endpoints
	defSnd          SndInfo           // the socket's default SndInfo, as last read or set
	defPR           PrInfo            // the socket's default PrInfo, as last read or set
	defaultsInvalid bool              // the kernel defaults could not be reconciled

	cbuf [sndCmsgSpace]byte    // SNDINFO, PRINFO and AUTHINFO, the worst case
	name [sizeSockaddrIn6]byte // the destination for SendOptions.Path (Linux layout, sockaddr.go)
	msg  syscall.Msghdr        // points at iov, and at cbuf and name when a send uses them
	iov  syscall.Iovec         // points at b
	// flags, wait, n and err carry one send into attempt and its result
	// back out.
	flags int
	wait  bool // false for NoWait
	n     int
	err   error

	// term is the connection's association-error latch, or nil for an
	// Endpoint's socket, which has none: Linux never sets the socket error
	// of a one-to-many socket (net/sctp/sm_sideeffect.c:
	// sctp_cmd_set_sk_err), so each send reports its own error.
	term *termState
	fn   func(fd uintptr) bool // attempt, bound once

	// explicit is set for an Endpoint, whose sends always carry SNDINFO,
	// since that is where the association id travels (RFC 6458 §5.3.4).
	explicit bool

	// deadlineMu serializes caller deadline changes with interrupt and
	// restore. It is a leaf, taken inside mu, never in the opposite order.
	// interrupted keeps the past deadline in force until raw.Write ends:
	// runtime/netpoll.go: poll_runtime_pollWait retries a wake whose
	// deadline was reset before it could observe it.
	deadlineMu     sync.Mutex
	callerDeadline time.Time
	callerCrossed  bool // a caller write deadline passed during this send
	callerFirst    bool // a caller deadline crossed before interrupt, under deadlineMu
	parked         bool // Conn buffer wait, under deadlineMu
	shutdownWake   bool // local shutdown owns the past write deadline
	slow           bool // EAGAIN cleanup flag, set only by the send owner
	interrupted    bool
	writeDeadline  func(time.Time) error // os.File.SetWriteDeadline, bound once
	interruptFn    func()                // interrupt, bound once
	interruptDone  chan struct{}         // one completion per started interrupt
	ctx            context.Context       // this send only, under mu
	stop           func() bool           // nil until the first EAGAIN
}

// init prepares s for c's sends; newConn calls it for every connection,
// once the association id is known. It binds the attempt callback and
// reads the socket's default send parameters, which the association took
// from its endpoint when it was set up (net/sctp/associola.c:
// sctp_association_init), after Config was applied or, for an accepted,
// peeled or adopted socket, as whoever set it up left them; reading them
// back rather than copying Config also captures what Control set. On a
// socket whose association ended before Accept, no association is left to
// ask, and Linux answers with the socket's own defaults, which the
// accepted socket copied from the listener (net/sctp/socket.c:
// sctp_getsockopt_default_sndinfo and sctp_getsockopt_default_prinfo fall
// back to them on a one-to-one socket; sctp_sock_migrate copies them with
// sctp_copy_descendant): the defaults the association started with. A
// socket the defaults cannot be read from at all starts with zero
// defaults.
func (s *sendState) init(c *Conn) {
	s.bind(&c.term)
	s.writeDeadline = c.sock.file.SetWriteDeadline
	s.readDefaults(&c.sock)
}

// readDefaults reads the socket's default send parameters into the cache,
// leaving it as it was when they cannot be read. On a one-to-many socket
// association id 0 reads the endpoint's own defaults, those every
// association it creates starts with (net/sctp/socket.c:
// sctp_getsockopt_default_sndinfo, sctp_getsockopt_default_prinfo).
func (s *sendState) readDefaults(sock *socket) {
	_ = sock.control(s.loadDefaults)
}

// loadDefaults publishes the pair together, under mu or before first use.
func (s *sendState) loadDefaults(fd int) error {
	snd, err := getDefaultSndInfo(fd)
	if err != nil {
		return err
	}
	pr, err := getDefaultPrInfo(fd)
	if err != nil {
		if err == syscall.EPROTO {
			s.defaultsInvalid = true
		}
		return err
	}
	s.defSnd, s.defPR, s.defaultsInvalid = snd, pr, false
	return nil
}

// bind points s at the connection's latch, nil for an Endpoint, and binds
// the attempt callback: the part of init that needs no socket.
func (s *sendState) bind(term *termState) {
	s.interruptDone = make(chan struct{}, 1)
	s.interruptFn = s.interrupt
	s.term = term
	s.fn = s.attempt
	s.msg.Iov = &s.iov
	s.msg.Iovlen = 1
}

// SendMsg sends b as one message, with the per-message parameters in opts
// (RFC 6458 §§5.3, 9.12), and returns len(b) once the kernel has queued it.
// Unless opts.NoWait is set, it waits for send-buffer space, in the
// runtime poller, until the write deadline passes or the connection is
// closed. With NoWait, after acquiring the send lock a send that finds no
// space fails with syscall.EAGAIN, and nothing of the message is queued. A
// successful, uncontended SendMsg with a reused heap buffer makes no
// allocation with no Path zone or a numeric index after the first
// interface lookup. Even decimal zones can name interfaces. Loading
// or refreshing the interface table can allocate (see SendOptions.Path).
// A fresh local array escapes through iov.Base and costs one allocation.
// SendMsg keeps nothing of b or opts after it returns. On contention,
// the lock lazily creates its queue and uses pooled waiters. First use,
// higher peak contention or a pool refill can allocate.
//
// A nil opts.Info or opts.PR means the socket's default, in every
// combination (see SendOptions). A message has at least one byte: an
// empty b is refused with an error matching syscall.EINVAL before any
// system call (RFC 9260 §6.2). A message larger than the send buffer, or,
// with FragmentsDisabled, than the fragmentation point, fails with an
// error matching syscall.EMSGSIZE, and nothing of it is queued.
//
// opts.Path is refused, with an error matching syscall.EINVAL, on a
// connection peeled off an Endpoint, where Linux ignores the destination,
// and when it is not an address of the connection's family; a Path that is
// not one of the peer's addresses is refused by the kernel with
// syscall.EADDRNOTAVAIL. Once the association has ended, including one
// that ended before Accept, there is no peer to choose, and a send with
// Path fails as any other send does.
//
// A message longer than Linux's MAX_RW_COUNT (MaxInt32 rounded down to a
// page boundary) is refused with syscall.EMSGSIZE before any system call.
// An unexpected short send returns its count with io.ErrShortWrite; the
// tail is never retried, since that would be a second SCTP message.
//
// Every error is a *net.OpError with Op "write". Once the association has
// failed, every send returns the error Linux reported for it. New sends
// fail with syscall.ESHUTDOWN while shutdown is in progress and syscall.EPIPE
// once a gracefully ended association is gone. Local Shutdown also wakes
// a send already waiting for buffer space. A peer's SHUTDOWN does not wake
// that wait on Linux: it ends when SACKs free space, the association ends,
// or a deadline, context interruption or local close releases it.
//
// [Conn.SendMsgContext] is SendMsg with a context, which can end its wait
// for the send lock and for buffer space.
func (c *Conn) SendMsg(b []byte, opts SendOptions) (int, error) {
	return c.sendMsg(noContext, b, &opts)
}

// SendMsgContext is SendMsg with a context that can end its wait for the send
// lock and, unless opts.NoWait is set, for send-buffer space; the write
// deadline and Close also end the buffer wait. A nil ctx is refused with an
// error matching syscall.EINVAL. A ctx done on entry means nothing is
// validated or sent; ctx is checked again after taking the lock. Success is
// (len(b), nil). Except for io.ErrShortWrite, an error means nothing of the
// message was queued: RFC 6458 §3.1.4 makes sendmsg atomic unless explicit
// EOR is enabled, and Linux has no explicit EOR (see SndInfo). No attempt
// outlives the call, and known kernel acceptance wins over cancellation.
// Cancellation preserves the caller's latest write deadline, including one
// set during the call, and never touches the read deadline. Errors are
// *net.OpError with Op "write"; a context interruption matches ctx.Err(),
// context.Canceled or context.DeadlineExceeded, and never
// os.ErrDeadlineExceeded. A wait the write deadline ended matches the latter
// and not a context error, even if ctx is done by the time the call returns;
// when both end the wait, the error names the one that came first. The
// context's interrupt can run shortly after ctx is done; a write deadline
// crossed in that gap comes first.
//
// SendMsgContext allocates nothing an ordinary send would not, except that
// waiting for buffer space with a context that can be done registers a
// context.AfterFunc, which allocates, and waiting for the lock calls
// ctx.Done, which allocates a context.WithCancel context's channel on its
// first call (context/context.go: cancelCtx.Done).
func (c *Conn) SendMsgContext(ctx context.Context, b []byte, opts SendOptions) (int, error) {
	if ctx == nil {
		return 0, c.writeError(invalidArg("SendMsgContext needs a non-nil context"))
	}
	if err := ctx.Err(); err != nil {
		return 0, c.writeError(err)
	}
	return c.sendMsg(ctx, b, &opts)
}

// sendMsg is SendMsg and SendMsgContext past the context checks; ctx is
// noContext for SendMsg and Write.
func (c *Conn) sendMsg(ctx context.Context, b []byte, opts *SendOptions) (int, error) {
	if !c.opened() {
		return 0, c.writeError(net.ErrClosed)
	}
	var name [sizeSockaddrIn6]byte
	namelen, err := c.checkSend(b, opts, &name)
	if err != nil {
		return 0, c.writeError(err)
	}
	if err := c.term.latched(); err != nil {
		return 0, c.writeError(err)
	}
	n, err := c.send.send(ctx, &c.sock, b, opts, name[:namelen], 0)
	if err != nil {
		return n, c.writeError(err)
	}
	return n, nil
}

// Write sends b as one message with the socket's default send parameters:
// SendMsg with no options, under the same send lock, so that Write and
// SendMsg are atomic with respect to each other. Unlike a net.Conn over a
// byte stream, an empty b is refused with an error matching
// syscall.EINVAL, since an SCTP message has at least one byte.
func (c *Conn) Write(b []byte) (int, error) {
	return c.SendMsg(b, SendOptions{})
}

// writeError wraps a send's error once, with Op "write", the connection's
// network, and its address snapshots as Source and Addr.
func (c *Conn) writeError(err error) error {
	return opError("write", c.network(), c.LocalAddr(), c.RemoteAddr(), err)
}

// checkSend validates a send without taking any lock, and encodes
// opts.Path, when it is set and the connection has an association, into
// name, returning the encoded length (0 without Path). Every refusal
// matches syscall.EINVAL, except an oversized message (syscall.EMSGSIZE).
func (c *Conn) checkSend(b []byte, opts *SendOptions, name *[sizeSockaddrIn6]byte) (int, error) {
	if err := checkSendSize(len(b)); err != nil {
		return 0, err
	}

	if err := validateSendOptions(opts); err != nil {
		return 0, err
	}
	if !opts.Path.IsValid() {
		return 0, nil
	}
	if c.kind == kindPeeled {
		return 0, invalidArg("SendOptions.Path is set on a connection peeled off an Endpoint, whose sends Linux never directs (net/sctp/socket.c: sctp_sendmsg_get_daddr ignores msg_name there)")
	}
	n, err := encodePathAddr(name[:], c.sock.family, opts.Path, c.peerPort, c.pathScope.Load())
	if err != nil {
		return 0, invalidArg("SendOptions.Path: %s", strings.TrimPrefix(err.Error(), "sctp: "))
	}
	if c.assoc == 0 {
		// The association ended before Accept and the socket is CLOSED
		// (net/sctp/socket.c: sctp_sock_migrate). A destination there
		// would not name a path of it: sctp_sendmsg would find no
		// association for the address and set up a new one
		// (sctp_sendmsg_new_asoc refuses that only on a socket that is
		// ESTABLISHED or CLOSING). Without one, the send fails as any
		// send on the socket does.
		return 0, nil
	}
	return n, nil
}

// Linux sendmsg limits one call to MAX_RW_COUNT, INT_MAX rounded down
// to a page boundary. Compute it once so validation is only a comparison.
var maxSendSize = math.MaxInt32 &^ (os.Getpagesize() - 1)

// checkSendSize checks a message length without accessing its bytes.
func checkSendSize(n int) error {
	if n <= 0 {
		return invalidArg("a send needs a message of at least one byte")
	}
	// Linux sendmsg truncates the iovec to MAX_RW_COUNT. Refuse it here:
	// retrying the tail would create another SCTP message
	// (RFC 6458 §3.1.4).
	if n > maxSendSize {
		return syscall.EMSGSIZE
	}
	return nil
}

// send is one send under the send lock: it points msg at b, the control
// records, naming association assoc on an Endpoint, and the destination,
// makes the attempt through raw.Write, and clears every reference to the
// caller's memory before it releases the lock. ctx is nil (noContext) for
// an ordinary send.
func (s *sendState) send(ctx context.Context, sock *socket, b []byte, opts *SendOptions, name []byte, assoc AssocID) (int, error) {
	if ctx == nil {
		s.mu.Lock()
	} else {
		if err := s.mu.LockContext(ctx); err != nil {
			return 0, err
		}
		// LockContext returns nil only with ownership; cancellation can still
		// race that return. Keep the send's check before encoding or attempting.
		if err := ctx.Err(); err != nil {
			s.mu.Unlock()
			return 0, err
		}
	}
	defer s.mu.Unlock()
	if s.barrier != nil {
		return 0, ErrSendBarrierActive
	}
	return s.sendLocked(ctx, sock, b, opts, name, assoc)
}

// sendLocked runs an admitted send. The caller holds mu through cleanup.
func (s *sendState) sendLocked(ctx context.Context, sock *socket, b []byte, opts *SendOptions, name []byte, assoc AssocID) (int, error) {
	// With neither override Linux applies its own defaults, including
	// any residual lifetime. Only a fully explicit send can bypass a refresh.
	if s.defaultsInvalid && (opts.Info == nil || opts.PR == nil) {
		if err := sock.control(s.loadDefaults); err != nil {
			return 0, os.NewSyscallError("getsockopt", err)
		}
	}
	if ctx != nil {
		// Context sends reset deadline precedence before registering
		// an interrupt. An ordinary Conn send resets it only on
		// EAGAIN, when it first marks itself parked for a possible
		// shutdown wake.
		s.deadlineMu.Lock()
		s.callerCrossed = false
		s.deadlineMu.Unlock()
		s.ctx = ctx
	}
	s.iov.Base = &b[0]
	s.iov.SetLen(len(b))
	if n := s.encode(opts, assoc); n > 0 {
		s.msg.Control = &s.cbuf[0]
		s.msg.SetControllen(n)
	} else {
		s.msg.Control = nil
		s.msg.SetControllen(0)
	}
	if len(name) > 0 {
		copy(s.name[:], name)
		s.msg.Name = &s.name[0]
		s.msg.Namelen = uint32(len(name))
	} else {
		s.msg.Name = nil
		s.msg.Namelen = 0
	}
	s.flags = sendFlags
	if opts.More {
		// MSG_MORE sets asoc->force_delay, which lets the
		// kernel hold this message to bundle it with the next
		// (net/sctp/socket.c: sctp_sendmsg_to_asoc).
		s.flags |= syscall.MSG_MORE
	}
	s.wait = !opts.NoWait

	err := sock.raw.Write(s.fn)
	if hook := testHookSendWriteReturn; hook != nil {
		hook()
	}
	if s.slow || s.stop != nil {
		if s.stop != nil && !s.stop() {
			<-s.interruptDone
		}
		s.deadlineMu.Lock()
		if s.interrupted || s.shutdownWake {
			// internal/poll/fd_unix.go: FD.RawWrite checks prepareWrite
			// before the first attempt and never calls it again after a
			// failed waitWrite. A deadline error therefore queued nothing.
			// callerFirst includes passed deadlines replaced before
			// interrupt ran, even if raw.Write had already returned.
			if errors.Is(err, os.ErrDeadlineExceeded) && !s.callerFirst {
				if s.shutdownWake {
					err = syscall.ESHUTDOWN
				} else {
					err = ctx.Err()
				}
			}
			_ = s.writeDeadline(s.callerDeadline)
			s.interrupted, s.shutdownWake = false, false
		}
		s.parked = false
		s.deadlineMu.Unlock()
	}
	s.slow = false
	n, serr := s.n, s.err
	s.ctx, s.stop = nil, nil
	s.iov.Base = nil
	s.n, s.err = 0, nil

	if err == nil {
		err = serr
	}
	if err != nil {
		return 0, err
	}
	if n != len(b) {
		return n, io.ErrShortWrite
	}
	return n, nil
}

// encode writes the control records a send carries into cbuf and returns
// their length, 0 for none.
//
// A Conn send with neither Info nor PR carries no SNDINFO or PRINFO, and
// Linux applies the association's defaults itself. Linux applies them only
// to a message without SNDINFO, though, and the default flags and PR
// policy only when there is no PRINFO either (net/sctp/socket.c:
// sctp_sendmsg_update_sinfo), so when one of the two is set the other is
// sent explicitly from the cached default: SNDINFO from Info or defSnd,
// and PRINFO from PR, or from defPR when its policy is not PRNone. An
// Endpoint send always carries SNDINFO, naming assoc, and so always sends
// its defaults that way. AUTHINFO is added when AuthKey is set, and is
// the only record of a Conn send that sets nothing else.
func (s *sendState) encode(opts *SendOptions, assoc AssocID) int {
	var (
		snd *SndInfo
		pr  *PrInfo
	)
	if s.explicit || opts.Info != nil || opts.PR != nil {
		snd = opts.Info
		if snd == nil {
			snd = &s.defSnd
		}
		pr = opts.PR
		if pr == nil && s.defPR.Policy != PRNone {
			pr = &s.defPR
		}
	}
	// A one-to-one or peeled socket ignores snd_assoc_id, which a Conn
	// leaves 0 (RFC 6458 §5.3.4).
	return appendSendCmsgs(s.cbuf[:0], snd, assoc, pr, opts.AuthKey)
}

// attempt is the raw.Write callback: one send (sendOnce). It returns
// false, so that the poller waits for buffer space, only on EAGAIN for a
// send that waits; it retries EINTR in place.
func (s *sendState) attempt(fd uintptr) bool {
	for {
		n, err := s.sendOnce(int(fd))
		switch err {
		case syscall.EINTR:
			continue
		case syscall.EAGAIN:
			if s.term != nil {
				if s.wait {
					s.deadlineMu.Lock()
					if !s.slow {
						if s.ctx == nil {
							s.callerCrossed = false
						}
						s.slow = true
					}
					// Mark before querying so shutdown
					// either observes the mark or has
					// already moved the association
					// (startShutdown; RFC 9260 §9.2).
					s.parked = true
					ended := assocShuttingDown(int(fd))
					s.deadlineMu.Unlock()
					if ended {
						s.n, s.err = 0, syscall.ESHUTDOWN
						return true
					}
				} else if assocShuttingDown(int(fd)) {
					s.n, s.err = 0, syscall.ESHUTDOWN
					return true
				}
			}
			if !s.wait {
				s.n, s.err = n, err
				return true
			}
			if s.stop == nil && s.ctx != nil && s.ctx.Done() != nil {
				s.stop = context.AfterFunc(s.ctx, s.interruptFn)
			}
			return false
		}
		s.n, s.err = n, err
		return true
	}
}

// interrupt leaves the write deadline in the past until raw.Write has
// returned and the send has joined this callback. Close errors are ignored,
// as in dial_linux.go: awaitEstablished; the descriptor may already be gone.
func (s *sendState) interrupt() {
	s.deadlineMu.Lock()
	// Replacements record crossed caller deadlines. For the value still
	// in force, its set time is at or before this check, so value <= now
	// is the exact crossing test; the set time is never needed. The same
	// rule applies at replacement in setDeadline. context/context.go:
	// AfterFunc runs interrupt shortly after ctx is done, so a caller
	// deadline crossed in that gap counts as first.
	if !s.shutdownWake {
		s.callerFirst = s.callerCrossed || (!s.callerDeadline.IsZero() && !s.callerDeadline.After(time.Now()))
		s.interrupted = true
		_ = s.writeDeadline(aLongTimeAgo)
	}
	s.deadlineMu.Unlock()
	if hook := testHookSendInterrupt; hook != nil {
		hook()
	}
	s.interruptDone <- struct{}{}
}

// wakeShutdown runs after the SHUTDOWN primitive moved the association. Linux
// does not make a shutdown socket writable, so a parked send needs a deadline
// wake. Keep it in force until raw.Write returns, as interrupt does.
func (s *sendState) wakeShutdown() {
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	if s.parked && !s.interrupted && !s.shutdownWake {
		s.callerFirst = s.callerCrossed || (!s.callerDeadline.IsZero() && !s.callerDeadline.After(time.Now()))
		s.shutdownWake = true
		_ = s.writeDeadline(aLongTimeAgo)
	}
}

// setDeadline tracks the caller's write value while an interrupt owns the
// descriptor's deadline. The read part of SetDeadline always applies at
// once. Nothing here takes mu or the descriptor's write lock.
func (s *sendState) setDeadline(file *os.File, t time.Time, mode byte) error {
	// interrupt only moves the write deadline, so a read-only change
	// needs no coordination with it (sendState.interrupt).
	if mode == 'r' {
		return file.SetReadDeadline(t)
	}
	s.deadlineMu.Lock()
	defer s.deadlineMu.Unlock()
	if !s.callerDeadline.IsZero() && !s.callerDeadline.After(time.Now()) {
		s.callerCrossed = true
	}
	s.callerDeadline = t
	if s.interrupted || s.shutdownWake {
		if mode == 'b' {
			return file.SetReadDeadline(t)
		}
		return nil
	}
	if mode == 'b' {
		return file.SetDeadline(t)
	}
	return s.writeDeadline(t)
}

// sendOnce makes one sendmsg, while the latch mutex is held, so that an
// association error the kernel hands this call is latched before any
// other call can look (termState). A latched error ends the send without a
// system call. An Endpoint's send, which has no latch, is the sendmsg
// alone.
//
// A send with a destination (SendOptions.Path) that Linux refuses with
// EADDRNOTAVAIL is made once more without it when the association turns
// out to be gone. Linux finds the association of such a send by address,
// and once the association is gone it answers EADDRNOTAVAIL, as for an
// address that is not a peer's (net/sctp/socket.c: sctp_sendmsg_new_asoc
// on an ESTABLISHED or CLOSING one-to-one socket), and leaves the error it
// set on the socket for the association's end pending; sctp_error hands
// that error over only in place of EPIPE. Without a destination the send
// finds no association (sctp_id2assoc) and gets exactly that, and nothing
// can be queued for an association that does not exist. So the send
// reports what any send does after the end, and the latch sees it.
func (s *sendState) sendOnce(fd int) (int, error) {
	t := s.term
	if t == nil {
		return s.sendmsg(fd)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.err; err != nil {
		return 0, err
	}
	// A restart can be observed while raw.Write is parked. Check again
	// under the same latch on every retry before admitting the syscall.
	if b := s.barrier; b != nil {
		if err := b.conn.associationErrorLocked(b.restart); err != nil {
			return 0, err
		}
	}
	n, err := s.sendmsg(fd)
	if err == syscall.EADDRNOTAVAIL && s.msg.Name != nil && assocEnded(fd) {
		s.msg.Name, s.msg.Namelen = nil, 0
		n, err = s.sendmsg(fd)
	}
	if err != nil {
		err = t.sendErrorLocked(err)
	}
	return n, err
}

// sendmsg makes the one system call of an attempt.
func (s *sendState) sendmsg(fd int) (int, error) {
	if hook := testHookSendmsg; hook != nil {
		return hook(fd, &s.msg, s.flags)
	}
	return rawSendmsg(fd, &s.msg, s.flags)
}

// assocShuttingDown reads association state without consuming an error or
// allocating (SCTP_STATUS, RFC 6458 §8.2.1 and Verified Errata 6115).
// Linux checks non-blocking send-buffer exhaustion before association state;
// EAGAIN alone therefore cannot distinguish shutdown from buffer pressure.
func assocShuttingDown(fd int) bool {
	var b [sizeStatus]byte
	l := uint32(len(b))
	if err := rawGetsockopt(fd, ipprotoSCTP, optStatus, unsafe.Pointer(&b[0]), &l); err != nil {
		return false
	}
	state := AssocState(int32(binary.NativeEndian.Uint32(b[statusStateOff:])))
	return state >= StateShutdownPending
}

// assocEnded reports whether the socket's association is gone: SCTP_STATUS
// (RFC 6458 §8.2.1) fails with EINVAL once Linux has freed it
// (net/sctp/socket.c: sctp_getsockopt_sctp_status, sctp_id2assoc), or
// reports it CLOSED (socket.status). It takes nothing from the socket, and
// allocates nothing.
func assocEnded(fd int) bool {
	var b [sizeStatus]byte
	l := uint32(len(b))
	if err := rawGetsockopt(fd, ipprotoSCTP, optStatus, unsafe.Pointer(&b[0]), &l); err != nil {
		return err == syscall.EINVAL
	}
	return AssocState(int32(binary.NativeEndian.Uint32(b[statusStateOff:]))) == StateClosed
}

// DefaultSndInfo reads the socket's default send parameters
// (SCTP_DEFAULT_SNDINFO, RFC 6458 §8.1.31) from the kernel: what Write, and
// SendMsg with a nil SendOptions.Info, send with. Flags holds at most
// SendUnordered; the default PR-SCTP policy, which Linux keeps in the same
// word, is DefaultPrInfo's. Errors are *net.OpError with Op "get".
func (c *Conn) DefaultSndInfo() (*SndInfo, error) {
	if !c.opened() {
		return nil, c.optionError("get", net.ErrClosed)
	}
	c.optMu.Lock()
	defer c.optMu.Unlock()
	var snd SndInfo
	if err := c.sock.control(func(fd int) error {
		var err error
		snd, err = getDefaultSndInfo(fd)
		return err
	}); err != nil {
		return nil, c.optionError("get", err)
	}
	return &snd, nil
}

// SetDefaultSndInfo sets the socket's default send parameters
// (SCTP_DEFAULT_SNDINFO, RFC 6458 §8.1.31) for the association. Flags may
// hold only SendUnordered: Linux refuses SendSACKImmediately in a default
// (net/sctp/socket.c: sctp_setsockopt_default_sndinfo), and the package
// refuses it, and a nil info, with an error matching syscall.EINVAL
// before any system call. Linux keeps the default PR-SCTP policy in the
// same word as the default flags and overwrites it here, so the package
// sets the default PrInfo again afterwards: the two defaults stay
// independent on success. If restoring PrInfo fails, SndInfo has already
// changed. The package refreshes both defaults under the option and send
// locks. A send using either default retries a failed refresh. If Linux
// retained a lifetime without a PR policy, these sends fail with
// syscall.EPROTO until SetDefaultPrInfo clears or replaces the lifetime.
// SetDefaultSndInfo takes the connection's send
// lock, so it waits for a send in progress and fails with
// ErrSendBarrierActive while a SendBarrier is held. Errors are *net.OpError with
// Op "set".
func (c *Conn) SetDefaultSndInfo(info *SndInfo) error {
	if !c.opened() {
		return c.optionError("set", net.ErrClosed)
	}
	if info == nil {
		return c.argError("set", invalidArg("SetDefaultSndInfo needs a non-nil *SndInfo"))
	}
	if err := validateDefaultSndInfo("SetDefaultSndInfo", info); err != nil {
		return c.argError("set", err)
	}
	v := *info
	c.send.mu.Lock()
	defer c.send.mu.Unlock()
	if c.send.barrier != nil {
		return c.argError("set", ErrSendBarrierActive)
	}
	c.optMu.Lock()
	defer c.optMu.Unlock()
	if err := c.sock.control(func(fd int) error {
		changed, err := setDefaultSndInfo(fd, v.Stream, uint16(v.Flags), networkOrderUint32(v.PPID), v.Context)
		if changed && err != nil {
			// Linux overwrote both defaults. Keep the original error
			// even when the readback also fails.
			c.send.defaultsInvalid = true
			if readErr := c.send.loadDefaults(fd); readErr != nil {
				return errors.Join(err, os.NewSyscallError("getsockopt", readErr))
			}
		}
		return err
	}); err != nil {
		return c.optionError("set", err)
	}
	c.send.defSnd = v
	return nil
}

// DefaultPrInfo reads the socket's default PR-SCTP policy
// (SCTP_DEFAULT_PRINFO, RFC 6458 §8.1.32; RFC 7496 §4) from the kernel:
// what Write, and SendMsg with a nil SendOptions.PR, send with. A residual
// lifetime without a policy returns syscall.EPROTO. Errors are *net.OpError
// with Op "get".
func (c *Conn) DefaultPrInfo() (*PrInfo, error) {
	if !c.opened() {
		return nil, c.optionError("get", net.ErrClosed)
	}
	c.optMu.Lock()
	defer c.optMu.Unlock()
	var pr PrInfo
	if err := c.sock.control(func(fd int) error {
		var err error
		pr, err = getDefaultPrInfo(fd)
		return err
	}); err != nil {
		return nil, c.optionError("get", err)
	}
	return &pr, nil
}

// SetDefaultPrInfo sets the socket's default PR-SCTP policy
// (SCTP_DEFAULT_PRINFO, RFC 6458 §8.1.32) for the association. A nil pr,
// PRAll, an unknown policy, and a PRTTL lifetime that is negative, not a
// whole number of milliseconds or beyond the uint32 milliseconds the
// kernel keeps are refused with an error matching syscall.EINVAL before
// any system call. It takes the connection's send lock, so it waits for a
// send in progress. Errors are *net.OpError with Op "set".
func (c *Conn) SetDefaultPrInfo(pr *PrInfo) error {
	if !c.opened() {
		return c.optionError("set", net.ErrClosed)
	}
	if pr == nil {
		return c.argError("set", invalidArg("SetDefaultPrInfo needs a non-nil *PrInfo"))
	}
	if err := validatePrInfo("SetDefaultPrInfo", pr); err != nil {
		return c.argError("set", err)
	}
	policy, value := resolvePrInfo(pr)
	c.send.mu.Lock()
	defer c.send.mu.Unlock()
	if c.send.barrier != nil {
		return c.argError("set", ErrSendBarrierActive)
	}
	c.optMu.Lock()
	defer c.optMu.Unlock()
	if err := c.sock.control(func(fd int) error {
		return setDefaultPrInfo(fd, policy, value)
	}); err != nil {
		return c.optionError("set", err)
	}
	c.send.defPR = prInfoFromKernel(policy, value)
	return nil
}

// optionError wraps a socket-option failure of c: a *net.OpError with Op
// op ("get" or "set") around an *os.SyscallError naming getsockopt or
// setsockopt, or net.ErrClosed on a released descriptor.
func (c *Conn) optionError(op string, err error) error {
	call := "getsockopt"
	if op == "set" {
		call = "setsockopt"
	}
	return optError(op, call, c.network(), nil, c.LocalAddr(), err)
}

// argError wraps an argument an option method refused before any system
// call.
func (c *Conn) argError(op string, err error) error {
	return opError(op, c.network(), nil, c.LocalAddr(), err)
}

// getDefaultSndInfo reads SCTP_DEFAULT_SNDINFO (RFC 6458 §8.1.31) with
// association id 0: on a connected one-to-one or peeled socket the kernel
// answers for the socket's association, otherwise for the endpoint
// (net/sctp/socket.c: sctp_getsockopt_default_sndinfo, sctp_id2assoc).
// The flags word also carries the default PR-SCTP policy, which is
// dropped here (splitDefaultFlags); the PPID is kept in network order by
// the kernel.
func getDefaultSndInfo(fd int) (SndInfo, error) {
	var b [sizeSndInfo]byte
	l := uint32(len(b))
	if err := rawGetsockopt(fd, ipprotoSCTP, optDefaultSndInfo, unsafe.Pointer(&b[0]), &l); err != nil {
		return SndInfo{}, err
	}
	flags, _ := splitDefaultFlags(binary.NativeEndian.Uint16(b[sndInfoFlagsOff:]))
	return SndInfo{
		Stream:  binary.NativeEndian.Uint16(b[sndInfoStreamOff:]),
		Flags:   flags,
		PPID:    binary.BigEndian.Uint32(b[sndInfoPPIDOff:]),
		Context: binary.NativeEndian.Uint32(b[sndInfoContextOff:]),
	}, nil
}

// getDefaultPrInfo reads SCTP_DEFAULT_PRINFO (RFC 6458 §8.1.32) with
// association id 0, which the kernel answers the same way as
// SCTP_DEFAULT_SNDINFO (net/sctp/socket.c: sctp_getsockopt_default_prinfo).
func getDefaultPrInfo(fd int) (PrInfo, error) {
	var b [sizeDefaultPRInfo]byte
	l := uint32(len(b))
	if err := rawGetsockopt(fd, ipprotoSCTP, optDefaultPRInfo, unsafe.Pointer(&b[0]), &l); err != nil {
		return PrInfo{}, err
	}
	policy := binary.NativeEndian.Uint16(b[defaultPRInfoPolicyOff:]) & prPolicyMask
	value := binary.NativeEndian.Uint32(b[defaultPRInfoValueOff:])
	// SNDINFO can clear the policy while leaving default_timetolive
	// intact. With PR-SCTP negotiated Linux treats that value as a TTL
	// in milliseconds (net/sctp/socket.c: sctp_sendmsg_update_sinfo,
	// net/sctp/chunk.c: sctp_datamsg_from_user).
	if PRPolicy(policy) == PRNone && value != 0 {
		return PrInfo{}, syscall.EPROTO
	}
	return prInfoFromKernel(policy, value), nil
}

// prInfoFromKernel is resolvePrInfo's inverse: the PrInfo a kernel policy
// and value describe (RFC 7496 §4.2's table: PRTTL's value is the lifetime
// in milliseconds, PRRtx's and PRPrio's are Value).
func prInfoFromKernel(policy uint16, value uint32) PrInfo {
	switch p := PRPolicy(policy & prPolicyMask); p {
	case PRNone:
		return PrInfo{}
	case PRTTL:
		return PrInfo{Policy: p, TTL: time.Duration(value) * time.Millisecond}
	default: // PRRtx, PRPrio
		return PrInfo{Policy: p, Value: value}
	}
}

// setDefaultSndInfo sets SCTP_DEFAULT_SNDINFO (RFC 6458 §8.1.31) with
// association id 0, for the association on a connected socket and for the
// endpoint otherwise, and keeps the default PR-SCTP policy: Linux holds
// that policy in the same default_flags word, which
// sctp_setsockopt_default_sndinfo overwrites whole (net/sctp/socket.c;
// SCTP_PR_SET_POLICY in sctp_setsockopt_default_prinfo), so the PR default
// is read first and set again afterwards when its policy is not PRNone.
// ppid is already in network order. Conn.SetDefaultSndInfo and the
// Config.DefaultSndInfo step both use it. changed reports a successful
// SNDINFO write even if the PRINFO write (RFC 6458 §8.1.32) fails.
func setDefaultSndInfo(fd int, stream, flags uint16, ppid, context uint32) (changed bool, err error) {
	pr, err := getDefaultPrInfo(fd)
	if err != nil {
		return false, err
	}
	var b [sizeSndInfo]byte
	binary.NativeEndian.PutUint16(b[sndInfoStreamOff:], stream)
	binary.NativeEndian.PutUint16(b[sndInfoFlagsOff:], flags)
	binary.NativeEndian.PutUint32(b[sndInfoPPIDOff:], ppid)
	binary.NativeEndian.PutUint32(b[sndInfoContextOff:], context)
	if err := rawSetsockopt(fd, ipprotoSCTP, optDefaultSndInfo, unsafe.Pointer(&b[0]), uintptr(len(b))); err != nil {
		return false, err
	}
	if pr.Policy == PRNone {
		return true, nil
	}
	if hook := testHookRestorePrInfo; hook != nil {
		return true, hook()
	}
	policy, value := resolvePrInfo(&pr)
	return true, setDefaultPrInfo(fd, policy, value)
}

// setDefaultPrInfo sets SCTP_DEFAULT_PRINFO (RFC 6458 §8.1.32) with
// association id 0; policy and value are already in the kernel's form
// (resolvePrInfo). The error is the bare errno.
func setDefaultPrInfo(fd int, policy uint16, value uint32) error {
	var b [sizeDefaultPRInfo]byte
	binary.NativeEndian.PutUint32(b[defaultPRInfoValueOff:], value)
	binary.NativeEndian.PutUint16(b[defaultPRInfoPolicyOff:], policy)
	return rawSetsockopt(fd, ipprotoSCTP, optDefaultPRInfo, unsafe.Pointer(&b[0]), uintptr(len(b)))
}
