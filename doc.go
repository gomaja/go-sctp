// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Package sctp provides SCTP sockets on Linux: a Go binding for the kernel's
// implementation of the Stream Control Transmission Protocol (RFC 9260)
// and of its sockets API (RFC 6458).
//
// The package does not implement SCTP. The kernel owns the protocol: the
// association state machine, chunks, retransmission, congestion control,
// path management and checksums. The package owns the Go API around it:
// descriptors and the runtime poller, message framing, ancillary data,
// socket options, notifications, addresses and errors.
//
// # Sockets
//
// A one-to-one socket carries one association (RFC 6458 §4). [Dial] sets
// one up and returns a [*Conn]. [Listen] returns a [*Listener], whose
// Accept and AcceptSCTP return a [*Conn] for each association a peer sets
// up. *Conn implements [net.Conn] and *Listener implements [net.Listener],
// with one difference from TCP: SCTP carries messages, not a byte stream,
// and each Write is one message.
//
// A one-to-many socket carries many associations (RFC 6458 §3).
// [ListenEndpoint] and [OpenEndpoint] return an [*Endpoint], whose methods
// take the association they act on as an [AssocID]. Associations start with
// [Endpoint.Connect] or at a peer's request, and the Endpoint reports each
// one's setup outcome and established end with an [AssocChange]
// notification. [Endpoint.CloseAssoc] during setup cancels quietly,
// without a notification; the caller removes its routing entry itself.
// [Endpoint.PeelOff] moves one association onto a *Conn of its own (RFC
// 6458 §9.2), once it is up: during setup it fails with an error matching
// syscall.EINPROGRESS, so wait for AssocCommUp. Linux moves the association
// before it allocates the new descriptor, and loses the association when no
// descriptor can be allocated; PeelOff checks the process's limit first, but
// neither a descriptor another goroutine takes meanwhile nor the system-wide
// limit can be ruled out.
//
// [Config] exposes the usual settings needed before an association exists:
// the streams and extensions offered in the INIT, socket buffers, socket
// defaults and notification subscriptions. Other pre-association options
// can be set through [Config.Control]; see [Conn.SetRemoteUDPEncapsPort]
// for initial UDP encapsulation. Its methods [Config.Dial],
// [Config.Listen], [Config.ListenEndpoint], [Config.OpenEndpoint],
// [Config.FileConn] and [Config.FileListener] are the constructors. The
// package-level functions of the same names use a zero Config. A Config
// is checked before any socket is created. Optional settings are pointers,
// and nil leaves the kernel's default:
//
//	cfg := &sctp.Config{
//		InitMsg:       sctp.InitMsg{OutStreams: 16, MaxInStreams: 16},
//		NoDelay:       new(true),
//		Notifications: []sctp.EventType{sctp.EventAssocChange},
//	}
//	conn, err := cfg.Dial(ctx, "sctp", nil, raddr)
//
// Linux keeps some durations of an association in kernel ticks: it stores
// them with msecs_to_jiffies, which rounds up, and reports them with
// jiffies_to_msecs (net/sctp/socket.c). Reading one back gives the value set
// rounded up to the tick, exact at HZ=1000 and a multiple of 10 ms at
// HZ=100; the documentation of each such value says so. Very large
// durations (2^31 milliseconds and above) can saturate during conversion,
// so readback need not equal the requested value rounded up to a tick.
//
// [FileConn] and [FileListener] adopt a descriptor inherited from another
// process.
//
// An [*Addr] is one port and one or more IP addresses ([netip.Addr]), for a
// multi-homed endpoint, and [ResolveAddr] parses "host1/host2:port". One
// path of an association is named by the peer's IP address alone. IPv4
// addresses are always reported in plain form, never IPv4-mapped, whatever
// the socket's family.
//
// [ResolveAddrContext] bounds name resolution with a context. Pass that
// same context to [Dial] or [Config.Dial] to bound association setup too.
// The socket constructors, including [Listen], [Config.Listen] and the
// endpoint constructors, take already-resolved addresses and never resolve
// names.
//
// # Reading
//
// [Conn.RecvMsg] reads through recvmsg(2); with a handler it may consume
// notification records and read again. It returns in a [MsgInfo] what
// the kernel reports about the bytes: whether they end a message (EOR),
// whether they are a notification, and the message's [RcvInfo], its stream,
// payload protocol identifier (PPID) and TSN among them. A message longer
// than the buffer arrives over several reads. [Conn.ReadMsg] reassembles
// one whole message, up to a size limit, and [Conn.Read] returns message
// bytes without framing, as a net.Conn does. A read of data into a reused
// heap buffer makes no allocation; a fresh local array escapes and costs one.
// ReadMsg refuses negotiated I-DATA with ErrUnsupported:
// use RecvMsg, demultiplex by stream (and association id on an Endpoint),
// and accumulate until EOR, keeping the first piece's PPID. Callers doing
// their own reassembly must subscribe to EventPartialDelivery so an
// abandoned message's prefix can be discarded (RFC 6458 §6.1.7).
//
// A deadline that passes while ReadMsg waits for the rest of a message
// aborts the association. Use Read or RecvMsg for deadline-driven reading
// across partial messages. After a partial data read, ReadMsg returns
// syscall.EINVAL until the caller finishes that message with RecvMsg.
// A complete partial-delivery abort notification
// instead marks an exact boundary: ReadMsg returns ErrMessageInterrupted
// and leaves the following message readable.
//
// Notifications (RFC 6458 §6) share the receive queue with data. The caller
// chooses the kinds it receives with [Config.Notifications] and
// [Conn.Subscribe]. With a [NotificationHandler] in the Config, reads hand
// each notification to the handler, reassembled and parsed into one of the
// types that implement [Notification], and go on reading. Without one,
// RecvMsg returns a notification's bytes with MsgInfo.Notification set, for
// [ParseNotification], and Read and ReadMsg skip it. The package itself
// keeps [EventAssocChange] and [EventPartialDelivery] subscribed in the
// kernel on every socket (see
// "The end of an association" below), and delivers those records to a Conn's
// caller only when the caller subscribed to them; an Endpoint always
// delivers [EventAssocChange], and delivers [EventPartialDelivery] only when
// subscribed.
//
// [Conn.TryRecvMsg] shares RecvMsg's receive state. Use one reader across
// both calls. ErrReceiveBusy means another operation owns the reader.
// EAGAIN means the next piece is unavailable now. Keep the first RcvInfo
// and wait through EOR, even across EAGAIN. Keep raw notifications separate
// from DATA and discard an abandoned partial delivery. Check HasRcv and
// ErrControlTruncated before relying on metadata. HasNxt cannot establish
// that a queue is empty. A configured handler can block either call.
//
// # Writing
//
// [Conn.SendMsg] sends one message with the per-message parameters of
// [SendOptions]: the stream, flags, PPID and context in a [SndInfo], a
// PR-SCTP policy in a [PrInfo], an AUTH key, the peer address to send to
// (Path), and two ways of sending (More and NoWait). A nil Info or PR means
// the socket's default, set with [Config.DefaultSndInfo] and
// [Config.DefaultPrInfo] or the Conn's setters, in every combination and on
// an Endpoint too: where Linux would not apply a default itself, the package
// sends it. [Conn.Write] is SendMsg with no options.
//
// A send waits for send-buffer space in the runtime poller, until the write
// deadline passes or the socket is closed; [Conn.SendMsgContext] and
// [Endpoint.SendMsgContext] let a context end the lock and buffer waits too.
// A successful send queues the whole message, a failed one none of it except
// an unexpected short count reported with io.ErrShortWrite; its tail is never
// retried (RFC 6458 §3.1.4; Linux does not implement explicit EOR). With
// NoWait a send makes one attempt instead. More tells the kernel that more
// messages follow, so that it may bundle them (MSG_MORE). The per-association
// hold has no time limit. A failed send does not release it; only a later
// successful send without More or a shutdown does. Successful uncontended
// sends using a reused heap buffer make no allocation with an unzoned
// Path or a numeric index after the first interface lookup. A fresh local array escapes through the iovec and costs one
// allocation. Waiting can allocate the send lock's lazy queue or pooled
// waiters on first use, higher peak contention or pool refill, and
// SendMsgContext's cancellation state while waiting. Even decimal zones
// can name interfaces. Loading the interface table can allocate on first
// use, on a name miss or when a cached name expires after a minute.
// SendMsg keeps nothing of its arguments.
//
// # Coordinating sends and key changes
//
// [Conn.BeginSendBarrier] reserves ordinary sends, raw writes, send
// defaults and AUTH mutations. Defer [SendBarrier.Release] immediately.
// Use [SendBarrier.WaitSenderDry] before a protected send and keep the
// reservation through the transition. A canceled wait leaves ownership
// intact. Finish any More sequence before waiting. Reads, Shutdown, Close
// and Abort remain independent. Other descriptors and raw Control callbacks
// must respect the same ownership.
//
// On Linux a drain checks send memory and the live association. Only
// reliable DATA on an unchanged association supports an acknowledgment
// inference. A restart can purge DATA before its notification is read,
// even with the same association ID. Keep receiving. A change in
// [Conn.RestartGeneration] invalidates pending fragments, barriers,
// [Conn.AuthState] results and key rotation assumptions. Establish a new
// association and handshake after restart.
//
// For RFC 6083 §§4.5, 4.7–4.9, check both directions with
// [AuthState.RequireChunks]. Start with the empty key zero, stage the next
// shared secret and send ChangeCipherSpec after draining. Activate the new
// key and verify its number before sending Finished. Retain the old key
// until the peer has switched and its Finished has been verified. Linux
// rejects inbound use of a deactivated key. Track retiring identifiers
// until AuthFreeKey and deletion. The caller implements DTLS and owns
// the original secret. The package clears its syscall copy.
//
// # Concurrency
//
// Every method may be called from several goroutines at once, as net.Conn
// requires. The sends on one socket, including raw writes through
// SyscallConn, share a ctxsync.Mutex. A woken waiter that loses to a new
// caller retains queue priority; starvation mode hands ownership to the
// longest-waiting queued sender. This is a queue policy, not a bound on
// acquisition latency. A send waiting for buffer space holds the send lock,
// so a NoWait send issued meanwhile waits behind it. The reads are
// serialized by a receive lock, which is
// released before a NotificationHandler runs, so that a handler may call
// back into the connection; ReadMsg holds it from the first piece of a
// message to the last. A deadline, Close and Abort release the calls
// waiting on the socket. SendMsgContext's context releases its send-lock
// and buffer waits, including the lock wait with NoWait.
// Readiness and deadlines on an Endpoint are the
// endpoint's, whichever association a call is for.
//
// # Errors
//
// On Linux, the errors of the constructors and of the methods of Conn,
// Listener and Endpoint are *net.OpError values whose Op names the call:
// "dial" for Dial and Endpoint.Connect, "listen" for Listen,
// ListenEndpoint and OpenEndpoint, "accept", "file" for FileConn and
// FileListener, "read", "write", "close" for Close, CloseWithTimeout,
// Abort, Shutdown and the Endpoint's CloseAssoc and AbortAssoc, "get" and
// "set" for options, "bindx" for BindAdd and BindRemove, "peeloff",
// "syscallconn", and "raw-control", "raw-read" and "raw-write" for the
// methods of the value SyscallConn returns. On platforms without SCTP
// every constructor fails, so no Conn, Listener or Endpoint can be
// obtained there; the method stubs return ErrUnsupported unwrapped.
// Those constructors validate Config only: other arguments, such as a bad
// network or nil context, can reach ErrUnsupported instead of the argument
// error Linux would return.
// ResolveAddr, ResolveAddrContext, ParseNotification, InstallAuthKey and
// ActivateAuthKey return their causes as they are. Test a cause with errors.Is:
//
//   - io.EOF is returned unwrapped, so that err == io.EOF works: the
//     association ended gracefully, and every message visible to the
//     package has been read. A record consumed through SyscallConn is
//     never seen by the package.
//   - An argument the package refuses, a Config field, a SendOptions field
//     or a method argument, normally matches syscall.EINVAL, and the message
//     names it. InterleaveStreams instead matches [ErrUnsupported]: Linux
//     cannot retain that valid API level, and a message exceeding Linux's
//     MAX_RW_COUNT matches syscall.EMSGSIZE. Nothing reaches the kernel then.
//     EINVAL alone does not prove a refused argument: it can also report an
//     unrecognized socket address family in a kernel reply.
//   - A passed I/O deadline set with SetDeadline, SetReadDeadline or
//     SetWriteDeadline matches os.ErrDeadlineExceeded, and a closed socket
//     net.ErrClosed.
//   - A call to [Dial], [Config.Dial], [ResolveAddrContext],
//     [Conn.SendMsgContext] or [Endpoint.SendMsgContext] that its
//     context interrupts returns an error matching ctx.Err(), so test it
//     with context.Canceled or context.DeadlineExceeded, not with
//     os.ErrDeadlineExceeded.
//   - An option call wraps an *os.SyscallError that names getsockopt or
//     setsockopt and holds the kernel's errno, so that
//     errors.Is(err, syscall.ENOPROTOOPT) detects an option the running
//     kernel does not have.
//   - A NoWait send that finds no space matches syscall.EAGAIN, and a
//     message larger than the send buffer syscall.EMSGSIZE.
//   - [ErrUnsupported] usually reports a platform without SCTP: any GOOS
//     but Linux, and Linux whose SCTP module is absent, where it also
//     matches the kernel's errno. Conn.AssocQueues and Endpoint.AssocQueues
//     also report it, naming sctp_diag, when that diagnostic module is
//     absent or not loadable. See its documentation for other exceptions on
//     a working stack. Test it specifically: errors.ErrUnsupported also
//     matches ENOSYS, ENOTSUP and EOPNOTSUPP returned by a working stack.
//
// The Timeout method of net.Error reports true for a passed deadline, and
// also for syscall.EAGAIN and syscall.ETIMEDOUT, as syscall.Errno's own
// Timeout does: a NoWait refusal, and an association whose retransmissions
// ran out, look like timeouts to it. Test for an I/O deadline with
// errors.Is(err, os.ErrDeadlineExceeded) instead.
//
// # The end of an association
//
// After a graceful end, started by either side, reads return the messages
// still queued and then io.EOF, on every kind of Conn. A record consumed
// through SyscallConn is never seen by the package. New Conn sends fail
// with syscall.ESHUTDOWN during shutdown, and syscall.EPIPE once it is gone.
// Local Shutdown wakes a Conn send parked for buffer space. A peer's
// SHUTDOWN does not wake that wait on Linux; the send returns when SACKs
// free space, the association ends, or a deadline, context interruption or
// local close releases it. Endpoint sends have no association-state query
// or shutdown wake; their readiness belongs to the whole socket.
//
// After an association fails, reads first return what the peer sent before
// the failure, and then every read and every send returns the error Linux
// reported for it: syscall.ECONNRESET after the peer's ABORT,
// syscall.ETIMEDOUT when retransmissions ran out, and syscall.ECONNABORTED
// when this side aborted it. Linux reports that error to one call only,
// after which a non-blocking socket never becomes readable again; the
// package's own EventAssocChange subscription wakes a waiting reader, and
// the package keeps the error for every later call. Where Linux's error is
// out of the package's reach, taken through SyscallConn or left on the
// listening socket by an association that failed before Accept, reads
// return an error matching syscall.ENOTCONN instead. With ReceiveNxtInfo,
// Linux also clears the pending socket error when it peeks an empty queue:
// reads after the last record may report ENOTCONN instead of the failure's
// errno, while AssocCommLost and its cause still arrive
// (https://github.com/sctp/lksctp-tools/issues/75). An Endpoint has neither
// an end of stream nor a lasting error: each association's end is its
// AssocChange notification.
//
// [Conn.Close] shuts the association down gracefully, waits for the
// SHUTDOWN handshake for up to [Config.CloseTimeout], 3 s by default, and
// aborts the association if the peer has not completed it by then.
// Conn.Close and Endpoint.Close are graceful even with unread data, which
// is silently discarded unless concurrent readers consume it before release.
// The peer sees a clean end if shutdown completes in time, or an ABORT
// when the grace period expires. Use Abort to signal loss immediately.
// [Conn.Abort] sends an ABORT at once, and makes a Close that is still
// waiting send it too.
//
// # Receive window and buffers
//
// The receive window belongs to the kernel. Linux sets an association's
// window from the socket's receive buffer when the association is created,
// and announces it in the INIT or INIT ACK, so the buffer is sized with
// [Config.ReadBuffer], before the association exists. A later
// [Conn.SetReadBuffer] only moves the point at which a full buffer closes
// the window; it never makes the window larger. Linux caps a buffer size at
// net.core.rmem_max or net.core.wmem_max and doubles it for its own
// bookkeeping, and ReadBuffer and WriteBuffer report the doubled size.
//
// [Config.PartialDeliveryPoint] is applied after ReadBuffer. Inspect
// [Conn.MessageLimits] for effective settings. RFC 6083 §4.1 requires
// support for user messages up to 18,445 bytes, relying on SCTP
// fragmentation when the path requires it. A receive can still return
// pieces below the configured threshold under memory pressure.
//
// The package does not pace a sender. A producer that bursts faster than
// its peer reads fills the peer's window, and SCTP then lets the sender
// send no new DATA beyond zero-window probes (RFC 9260 §6.1); a receiver
// whose buffer is full drops new DATA, and the sender's loss recovery
// retransmits it (RFC 9260 §6.2). Size the receiver's buffer for the bursts
// the application produces, or pace the producer.
//
// # Platforms
//
// Sockets work on Linux, on every architecture Go supports and on Android;
// on linux/386 the socket calls go through socketcall(2). The package never
// checks a kernel version. Each facility needs the upstream release that
// introduced it, or a vendor kernel that carries it: 5.0 for any socket,
// since every socket carries the package's own EventAssocChange
// subscription, set with SCTP_EVENT, and up to 6.4 for the FC and WFQ stream
// schedulers. On a kernel without a facility, the calls that need it return
// the kernel's own error. The package's README.md lists the release for
// every facility.
//
// On every other platform but plan9 the package compiles, ResolveAddr,
// ResolveAddrContext and ParseNotification work, and the constructors
// return a *net.OpError that wraps ErrUnsupported.
//
// # Standards
//
// The package follows RFC 9260, with its Verified Errata 7147, 7148, 7387,
// 7852 and 8402, and RFC 6458, with its Verified Errata 6111, 6112, 6115,
// 6980, 7547 and 7548; and the extensions Linux implements: RFC 3758
// (partial reliability), RFC 4895 (authenticated chunks), RFC 5061 (dynamic
// address reconfiguration), RFC 6525 (stream reconfiguration), RFC 6951
// (UDP encapsulation, updated by RFC 8899), RFC 7496 (additional PR-SCTP
// policies), RFC 7829 (the Potentially Failed path state), RFC 8260 (message
// interleaving and stream schedulers) and RFC 8899 (packetization layer
// path MTU discovery). The documentation of each call names the section it
// implements, and where Linux departs from the RFC. STANDARDS.md records the
// status of every document and its errata, and how they were checked.
package sctp
