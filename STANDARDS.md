<!-- Copyright 2026 gomaja. All rights reserved. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- This file includes modifications by gomaja. -->

# SCTP standards and conformance baseline

This document records which standards the package follows, their status,
their errata and how each erratum is treated, where Linux departs from them,
and how all of this was checked. It is a record of one check, not a
substitute for checking again: RFCs are obsoleted and errata filed long after
code is written. The procedure at the end says how, and when.

## Verification record

Rechecked **2026-12-24** (15:24 to 15:58 UTC) for `ReadMsg` deadlines,
send-barrier key changes and local address lists. The four records described
under 2026-09-26 below were fetched for every RFC this document names, 47 in
all, and for RFC 5737, whose documentation addresses the tests use. The RFC
Editor and the Datatracker agree on every status and every obsoleting or
updating relationship, and nothing in the baseline has changed:

- RFC 9260: Verified 7147, 7148, 7387, 7852 and 8402; Held for Document
  Update 8772; Rejected 7988, 8387 and 8774.
- RFC 6458: Verified 6111, 6112, 6115, 6980, 7547 and 7548; Held for
  Document Update 4921, 6113, 6114 and 6116; Rejected 6081, 6131, 6132 and
  6133. None amends §3.1.4's reads through `MSG_EOR` or §9.1's rule for
  wildcard addresses.
- RFC 4895: Held for Document Update 995. RFC 6525: none.

Outside the baseline, RFC 6083 keeps its update by RFC 8996, Held Erratum
5744 and Rejected Erratum 6323, and one erratum is new:
[9186](https://errata.rfc-editor.org/eid9186/) (technical, Reported
2026-09-25) would multiply the window increment of RFC 9438 §§4.4 and 4.5 by
the segments an ACK acknowledges. A Reported erratum is not followed, and
Linux SCTP does not implement CUBIC.

The [RFC Editor queue](https://queue.rfc-editor.org/api/v1/queue/index.json)
(snapshot 2026-12-24T15:47:38Z) now lists
`draft-ietf-ccwg-ratelimited-increase` at revision -11, as the Datatracker
does, which ends the revision discrepancy recorded on 2026-10-28. The draft
is still in progress, with no RFC number and no `updates` relationship. The
[IANA registry](https://www.iana.org/assignments/sctp-parameters/sctp-parameters.xml),
last updated 2026-11-10, has changed only the entries of four 3GPP payload
protocol identifiers (24, 25, 27 and 29). The other drafts are recorded below.

Rechecked **2026-11-12** for association status and send-backlog reporting:
the RFC Editor `rfcNNNN.json` records, Datatracker document records and
human pages, and incoming relationships filtered server-side with
`relationship__slug__in=obs,updates` were fetched for RFC 9260, 6458 and
4666. Both authorities agree: none is obsoleted or updated; RFC 9260 and
4666 remain Proposed Standard, and RFC 6458 remains Informational. The
full errata records at the endpoints below were also fetched:

- RFC 9260: Verified 7147, 7148, 7387, 7852 and 8402; Held for Document
  Update 8772; Rejected 7988, 8387 and 8774.
- RFC 6458: Verified 6111, 6112, 6115, 6980, 7547 and 7548; Held for
  Document Update 4921, 6113, 6114 and 6116; Rejected 6081, 6131, 6132 and
  6133. Only [Verified Erratum 6115](https://errata.rfc-editor.org/eid6115/)
  amends §8.2.1, removing `SCTP_BOUND` from `sstat_state`; it changes no
  counter. Held and Rejected errata retain their recorded treatment.
- RFC 4666: Held for Document Update 2065 and 4475; Rejected 2518. None
  is applied here: M3UA is caller context, outside the package's SCTP API.

The [TSVWG documents](https://datatracker.ietf.org/wg/tsvwg/documents/),
[Datatracker draft record](https://datatracker.ietf.org/api/v1/doc/document/draft-dreibholz-tsvwg-sctpsocket-sqinfo/?format=json)
and [send-queue information draft -33](https://datatracker.ietf.org/doc/draft-dreibholz-tsvwg-sctpsocket-sqinfo/33/)
were checked. The draft remains an individual proposal, dated 2026-09-16
and expiring 2027-03-20. Its §3 proposes `SCTP_SQINFO`; it is not normative
and Linux does not implement it. `SendBacklog` and `AssocQueues` expose
Linux's existing memory accounting and socket diagnostics instead.

Rechecked **2026-11-04** for the PR-SCTP, reset and option documentation:
the RFC Editor `rfcNNNN.json` records and the Datatracker incoming
relationships, filtered server-side with `relationship__slug__in=obs,updates`,
agree for RFC 9260, 6458, 8260, 3758, 7496, 6951, 8899, 6525 and 5061.
None is obsoleted; the only incoming relationship is RFC 6951 updated by
RFC 8899. RFC 7829 was checked the same way and has neither relationship.
The Datatracker document records and full RFC Editor errata records were
also fetched: the errata counts and dispositions below are unchanged.
Held and Rejected errata retain their recorded treatment. The active
TSVWG documents and DTLS chunk revision -06 were checked; the draft remains
non-normative, as described below.

Rechecked **2026-10-28** for `Config.SetupRTOInitial`: the RFC Editor JSON,
Datatracker document and server-filtered incoming `obs,updates`
relationships, and full errata records at the endpoints below were fetched
for RFC 9260 and RFC 6458. Both authorities agree: RFC 9260 remains
Proposed Standard, RFC 6458 remains Informational, and neither is obsoleted
or updated. The errata are unchanged:

- RFC 9260: Verified 7147, 7148, 7387, 7852 and 8402; Held for Document
  Update 8772; Rejected 7988, 8387 and 8774.
- RFC 6458: Verified 6111, 6112, 6115, 6980, 7547 and 7548; Held for
  Document Update 4921, 6113, 6114 and 6116; Rejected 6081, 6131, 6132 and
  6133. None amends §8.1.1 or §8.1.3.

[RFC 9260 Verified Erratum 8402](https://errata.rfc-editor.org/eid8402/),
verified 2026-05-26, corrects §5.1.6 to distinguish INIT's T1-init from
COOKIE ECHO's T1-cookie. `Config.SetupRTOInitial` follows that correction;
the Held and Rejected errata retain the treatment recorded below.

The [TSVWG documents](https://datatracker.ietf.org/wg/tsvwg/documents/) and
[RFC Editor queue](https://queue.rfc-editor.org/api/v1/queue/index.json)
were checked again. The active SCTP socket multipath and send-queue
information proposals remain individual drafts, revision -33. The queue's
2026-10-28T03:39:08Z snapshot still lists
`draft-ietf-ccwg-ratelimited-increase` revision -10 as `in_progress`, while
its [Datatracker record](https://datatracker.ietf.org/api/v1/doc/document/draft-ietf-ccwg-ratelimited-increase/?format=json)
has revision -11 and no RFC number. That draft proposes an update to RFC
9260's congestion-window growth, but its filtered relationships and RFC
9260's incoming relationships still have no `updates` edge. The revision
difference remains a source discrepancy, not a published amendment or a
change to the RTO baseline.

Checked on **2026-09-26** (16:09 to 16:35 UTC). For every RFC named in this
document, 46 in all, the four records below were fetched and compared:

- the RFC Editor record,
  `https://www.rfc-editor.org/rfc/rfcNNNN.json`: `status`, `obsoletes`,
  `obsoleted_by`, `updates` and `updated_by`;
- the IETF Datatracker's incoming relationships,
  `https://datatracker.ietf.org/api/v1/doc/relateddocument/?target__name=rfcNNNN&relationship__slug__in=obs,updates&format=json`,
  filtered on the server to obsoleting and updating documents (an
  unfiltered query returns every citation and stops at its page limit, so
  for a much-cited RFC the relationships can fall off the page and read as
  none);
- the Datatracker document record,
  `https://datatracker.ietf.org/api/v1/doc/document/rfcNNNN/?format=json`,
  for the maturity level (`std_level`);
- the errata list,
  `https://errata.rfc-editor.org/search/?rfc_number=NNNN&presentation=records`,
  one record per erratum with its status and type. (The older
  `https://www.rfc-editor.org/errata/rfcNNNN`, which the RFC Editor JSON
  gives as `errata_url`, answers with an empty redirect, which a client
  that does not follow redirects reads as no errata.)

The RFC Editor and the Datatracker agreed on every status and every
obsoleting or updating relationship, for all 46 RFCs. The baseline's
statuses and errata are unchanged since the previous check recorded here
(2026-08-01, and 2026-08-26 for RFC 9260 and 6458). Outside the baseline,
RFC 9907 has a new erratum, 9134, still Reported, which does not concern
SCTP. One earlier finding no longer holds: the Datatracker's relationship
API used to omit RFC 9907's update of RFC 8126, and now reports it, in
agreement with the RFC Editor.

The Internet-Drafts below were checked the same day in the Datatracker
(`https://datatracker.ietf.org/api/v1/doc/document/<draft>/?format=json`,
and the relationship API with `source__name=<draft>`), on the
[TSVWG documents page](https://datatracker.ietf.org/wg/tsvwg/documents/),
and in the [RFC Editor queue](https://queue.rfc-editor.org/api/v1/queue/index.json),
whose snapshot of 2026-09-26T11:39:07Z held 147 documents. The queue's
SCTP-related congestion-control draft is recorded below after the
2026-09-27 refresh.
The [IANA SCTP Parameters registry](https://www.iana.org/assignments/sctp-parameters/sctp-parameters.xml)
was read the same day. The DTLS chunk draft and the registry entries that
cite it are recorded below after a 2026-11-04 refresh, which followed the
draft's revision -06. RFC 6458 was checked again on 2026-10-16, for its
notification header (below).

## Conformance boundary

The package is a Go binding to the SCTP implementation in the Linux kernel.
The kernel owns the protocol and the bytes on the wire:

- association setup, restart, shutdown and verification tags;
- chunk parsing and generation;
- retransmission, congestion control, path management and PMTU discovery;
- delayed acknowledgement and SACK generation; and
- CRC32c computation and validation.

The package owns the socket API: option and ancillary-data encoding,
structure layouts, notification parsing, addresses, error reporting and the
Go API. It can therefore claim that it drives a kernel facility faithfully,
and the wire harness (`testdata/wire`) proves from packet captures what a
given kernel does; it cannot claim to implement an RFC 9260 algorithm, or
make a kernel that departs from one conform. A conformance statement names
all three layers: the RFC requirement with its errata, the kernel and its
configuration, and the package call that requests or observes the
behaviour.

## Baseline

| Document | Role and status | Relationships | Errata |
|---|---|---|---|
| [RFC 9260](https://www.rfc-editor.org/rfc/rfc9260.html) | SCTP, the base protocol. Proposed Standard | Obsoletes RFC 4460, 4960, 6096, 7053 and 8540. Neither obsoleted nor updated | 5 Verified, 1 Held, 3 Rejected (below) |
| [RFC 6458](https://www.rfc-editor.org/rfc/rfc6458.html) | The sockets API. Informational | Neither obsoleted nor updated. Later RFCs add socket API sections without formally updating it | 6 Verified, 4 Held, 4 Rejected (below) |
| [RFC 3758](https://www.rfc-editor.org/rfc/rfc3758.html) | Partial reliability (PR-SCTP). Proposed Standard | None | None |
| [RFC 4895](https://www.rfc-editor.org/rfc/rfc4895.html) | Authenticated chunks (AUTH). Proposed Standard | None | 1 Held (below) |
| [RFC 5061](https://www.rfc-editor.org/rfc/rfc5061.html) | Dynamic address reconfiguration (ASCONF). Proposed Standard | None | None |
| [RFC 6525](https://www.rfc-editor.org/rfc/rfc6525.html) | Stream reconfiguration. Proposed Standard | None | None |
| [RFC 6951](https://www.rfc-editor.org/rfc/rfc6951.html) | UDP encapsulation. Proposed Standard | Updated by RFC 8899 | None |
| [RFC 7496](https://www.rfc-editor.org/rfc/rfc7496.html) | Additional PR-SCTP policies. Proposed Standard | None | None |
| [RFC 7829](https://www.rfc-editor.org/rfc/rfc7829.html) | The Potentially Failed path state. Proposed Standard | None | None |
| [RFC 8260](https://www.rfc-editor.org/rfc/rfc8260.html) | Message interleaving (I-DATA) and stream schedulers. Proposed Standard | None | None |
| [RFC 8899](https://www.rfc-editor.org/rfc/rfc8899.html) | Datagram packetization layer PMTU discovery. Proposed Standard | Updates RFC 4821, 4960, 6951, 8085 and 8261; RFC 9260 §7.3 applies it to the current base. Neither obsoleted nor updated | None |

"None" in the last two columns means the RFC Editor and the Datatracker
both report no obsoleting or updating document, and the errata search
reports "No matching errata found".

## Errata and how each is treated

A Verified erratum is part of the document: technical ones change what is
followed, editorial ones how it reads. A Held for Document Update erratum
is not a correction; it is listed, and followed only where this says so. A
Rejected erratum is never followed. A Reported erratum would be reported to
the maintainer before any action; there is none in the baseline.

### RFC 9260

- **Verified 7148** (technical, §3.3.3): an INIT ACK whose a_rwnd is below
  1500 is handled by state; in COOKIE-WAIT the endpoint destroys the TCB and
  should send an ABORT. Kernel behaviour. `Config.ReadBuffer`'s
  documentation cites it for why Linux never announces a window below 1500
  bytes.
- **Verified 7387** (technical, §5.2.4.1): the restart diagram uses
  T1-cookie for COOKIE ECHO. Kernel behaviour.
- **[Verified 8402](https://errata.rfc-editor.org/eid8402/)** (technical,
  §5.1.6, verified 2026-05-26): INIT is retransmitted on T1-init and COOKIE
  ECHO on T1-cookie. Kernel behaviour; `Config.SetupRTOInitial` documents
  both timers.
- **Verified 7147** (editorial, §3.2) and **7852** (editorial, §8.5: the
  verification tag is checked before any chunk is processed). Kernel
  behaviour.
- **Held 8772** (editorial, §3.3.4): an explicit SACK chunk length
  description. Touches nothing in the package; not followed.
- **Rejected 7988, 8387, 8774**: not followed.

### RFC 6458

The notification framing baseline was rechecked on **2026-10-16** against
the RFC Editor record and errata list, the Datatracker document and incoming
relationships, and TSVWG's active documents, using the endpoints above.
Both authorities still report Informational with no obsoleting or updating
document; the six Verified, four Held and four Rejected errata are unchanged.
None amends §6.1's common header. The active SCTP socket multipath and
send-queue information proposals,
`draft-dreibholz-tsvwg-sctpsocket-multipath-33` and
`draft-dreibholz-tsvwg-sctpsocket-sqinfo-33`, are individual drafts that cite
RFC 6458 normatively: extensions, not a replacement for that header.

The common notification header (§6.1) is checked for every record, including
one the reader consumes without delivering it: the record must include all
eight header bytes and its total size must equal `sn_length`, and the
package refuses one longer than `NotificationReassemblyLimit`. A framing
error fails the read that reaches `MSG_EOR`, whether or not the record was
retained, and leaves the following message queued. This is defensive
validation of kernel output; a conforming kernel does not emit malformed
notification framing. The receive tests exercise both delivery policies
and split records through the same accumulator.

- **Verified 6111** (technical, §§5.3.2, 5.3.4, 8.1.13, 8.1.31): adds
  `SCTP_EOR` for explicit end-of-record marking. Linux defines neither
  `SCTP_EOR` nor `SCTP_EXPLICIT_EOR`, so every send is one whole message;
  `SndInfo`'s documentation says so.
- **Verified 6115** (technical, §8.2.1): removes `SCTP_BOUND` from the
  association states. `AssocState` follows Linux's enumeration, which has no
  such state and otherwise differs from the RFC's too.
- **Verified 6112** (editorial, §3.2): `SCTP_CANT_START_ASSOC` is
  `SCTP_CANT_STR_ASSOC`, the name Linux uses; the package calls it
  `AssocCantStart`.
- **Verified 6980** (editorial, §8): `SCTP_MAX_SEG` is `SCTP_MAXSEG`
  (`MaxSeg`, `SetMaxSeg`).
- **Verified 7547 and 7548** correct `info_type` to `infotype` in
  `sctp_sendv` (RFC 6458 §9.12) and `sctp_recvv` (§9.13), respectively.
  [Erratum 7548](https://errata.rfc-editor.org/eid7548/) was published
  under §9.1 (`sctp_bindx`), but its correction applies to §9.13.
  `SendOptions` and `MsgInfo` follow the two functions' structures and
  do not depend on the parameter name.
- **Held 4921** (technical, §9.1): IPv4 addresses on IPv6 sockets in
  IPv4-mapped form. Followed by choice: the package passes IPv4 addresses
  IPv4-mapped on an `AF_INET6` socket, which Linux accepts in either form,
  and reports every IPv4 address in plain form.
- **Held 6114** (editorial, §9.5): writes the association id 0 of
  `sctp_getladdrs` as `SCTP_FUTURE_ASSOC`. It describes what Linux does, and
  `Endpoint.LocalAddrs` cites it for refusing that id.
- **Held 6116** (technical, §6.1.2): adds `SCTP_ADDR_CONFIRMED`. Linux
  reports it, and `AddrChangeState`'s documentation cites the erratum for
  `AddrConfirmed`.
- **Held 6113** (editorial, §6.1.1): `sac_info` would also carry the ABORT
  for `SCTP_CANT_STR_ASSOC`. Linux does not do that, and
  `AssocChange.Info`'s documentation says so.
- **Rejected 6081, 6131, 6132, 6133**: alternative proposals around explicit
  end-of-record marking; not followed.

### Other documents

- **RFC 4895 Held 995** (editorial, §11): removes an unused MD5 reference.
  Touches nothing; not followed.
- RFC 3758, 5061, 6525, 6951, 7496, 7829, 8260 and 8899 have no errata.

## Obsolete documents, for history only

These may be cited only as history; the current text is RFC 9260's.

| Document | Status |
|---|---|
| RFC 2960 | Obsoleted by RFC 4960; it had been updated by RFC 3309 (CRC32c). Rejected Erratum 3317 |
| RFC 3309 | Obsoleted by RFC 4960 |
| RFC 4960 | Obsoleted by RFC 9260; it had been updated by RFC 6096, 6335, 7053 and 8899 |
| RFC 4460, RFC 8540 | Informational errata and issues documents, obsoleted by RFC 9260 |
| RFC 6096, RFC 7053 | Obsoleted by RFC 9260, which incorporates the chunk flags registry and the I bit |
| RFC 8312 | CUBIC, obsoleted by RFC 9438 |

Code, tests and documentation cite RFC 9260 for current behaviour: the I
bit is RFC 9260 §§3.3.1, 6.1, 6.2 and 11.1.5, not RFC 7053, and the CRC32c
requirements are RFC 9260 §§3.1 and 6.8 and Appendix A, not RFC 3309. The
Linux sources still cite RFC 2960 and 4960 in comments; those describe the
kernel's history, not current requirements. RFC 8899 remains in force
through RFC 9260 §7.3.

## Related documents outside the baseline

Checked like the baseline, and relevant to it, but not implemented by the
package:

| Document | Status and relationships | Why it is outside the baseline |
|---|---|---|
| [RFC 9653](https://www.rfc-editor.org/rfc/rfc9653.html) | Zero checksum. Proposed Standard; none; no errata | Its socket option, `SCTP_ACCEPT_ZERO_CHECKSUM` (§7.1), is not in the Linux UAPI, and the package does not invent a number for it |
| [RFC 7765](https://www.rfc-editor.org/rfc/rfc7765.html) | RTO restart. Experimental; none; no errata | Its `SCTP_RTO_RESTART` option (§7.2) has no Linux number |
| [RFC 4820](https://www.rfc-editor.org/rfc/rfc4820.html) | The PAD chunk. Proposed Standard; none; Rejected Erratum 897 | Used by the kernel's PLPMTUD (RFC 8899); no socket API |
| [RFC 9438](https://www.rfc-editor.org/rfc/rfc9438.html) | CUBIC. Proposed Standard; obsoletes RFC 8312; Rejected Erratum 7806, Reported Erratum 9186 | It does not update RFC 9260, and Linux SCTP has no way to select a congestion controller (below) |
| [RFC 6083](https://www.rfc-editor.org/rfc/rfc6083.html) | DTLS over SCTP. Proposed Standard; updated by RFC 8996; Held Erratum 5744, Rejected Erratum 6323 | A protocol above SCTP; an active draft would obsolete it (below) |
| [RFC 8261](https://www.rfc-editor.org/rfc/rfc8261.html) | SCTP over DTLS. Proposed Standard; updated by RFC 8899 and 8996; no errata | An encapsulation used by user-space SCTP, as in WebRTC, not kernel SCTP over IP |
| [RFC 3436](https://www.rfc-editor.org/rfc/rfc3436.html) | TLS over SCTP. Proposed Standard; updated by RFC 8996; no errata | A protocol above SCTP |
| [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html) | Deprecating TLS 1.0 and 1.1. Best Current Practice; Verified Errata 7103 and 7796 (editorial), Held Erratum 7769 | Updates the TLS and DTLS profiles above |
| RFC 3257, 3286 | SCTP applicability statement and introduction. Informational; none; no errata | Deployment guidance |
| RFC 3554, 3873 | IPsec with SCTP, and the SCTP MIB. Proposed Standard; none; no errata | Owned by the IPsec stack and by SNMP |
| RFC 5043 | DDP over SCTP. Proposed Standard; updated by RFC 6581 and 7146; no errata | An application protocol; the package carries its adaptation code and PPIDs as opaque values |
| RFC 5062 | Security attacks on SCTP. Informational; none; no errata | Kernel and deployment context |
| RFC 3708, 5827 | Experimental; none; no errata | Sender-side algorithms the kernel owns |
| RFC 4138 | F-RTO. Experimental; updated by RFC 5682; no errata | RFC 5682 §1 leaves its SCTP procedure Experimental |
| RFC 5682 | Proposed Standard; none; no errata | See RFC 4138 |
| RFC 6056, 6335, 7605 | Transport port guidance. Best Current Practice; none. RFC 6056: Verified 2750, 7873 (editorial), Rejected 3739. RFC 6335: Verified 3814, Held 4999. RFC 7605: Verified 4437, Held 5592 | Port selection and registry policy, which the package does not implement |
| RFC 8126 | IANA considerations. Best Current Practice; updated by RFC 9907; Held Erratum 5772, Rejected Erratum 6522 | The IANA registry rules; RFC 9907 changes them for YANG modules only (its Verified Errata 8872 and 8880 are editorial; Erratum 9134 is Reported) |

## Where Linux differs from the documents

The package follows Linux where the two differ, and says so rather than
claiming the RFC's behaviour:

- **Explicit end of record.** Linux implements neither Verified Erratum
  6111's `SCTP_EOR` nor `SCTP_EXPLICIT_EOR`.
- **Notifications stopped.** RFC 6458 §6.1.10's
  `SCTP_NOTIFICATIONS_STOPPED_EVENT` is not in Linux's `enum sctp_sn_type`,
  which goes from `SCTP_SENDER_DRY_EVENT` straight to
  `SCTP_STREAM_RESET_EVENT`. No `EventType` is guessed for it; a type the
  package does not know arrives as `UnknownNotification`.
- **Association states.** Linux's `enum sctp_sstat_state`, which
  `AssocState` follows, differs from RFC 6458 §8.2.1's list, including the
  correction of Verified Erratum 6115.
- **Partial delivery.** Linux's `struct sctp_pdapi_event` orders its fields
  differently from RFC 6458 §6.1.7, and fills in the stream and sequence
  number only under I-DATA; `PartialDelivery` follows the kernel.
- **Default PR-SCTP policy.** Linux's `struct sctp_default_prinfo` is
  association id, value, policy; RFC 6458 §8.1.32 lists policy, value,
  association id. The package encodes Linux's layout.
- **Path parameters.** Linux's `struct sctp_paddrparams` adds
  `spp_sackdelay` and the `SPP_SACKDELAY_*` flags to RFC 6458 §8.1.12's
  structure; `PathParams.DelayedSACK` and `SACKDelay` expose them as the
  Linux extension they are.
- **Fragment interleave.** RFC 6458 §8.1.20 defines three levels. Linux
  keeps the option as a boolean (`sctp_setsockopt_fragment_interleave`
  stores `!!val`), so level 2 would read back as level 1. The package
  refuses `InterleaveStreams`, in `Config.FragmentInterleave` and in
  `SetFragmentInterleave`, with an error matching `ErrUnsupported`, before
  any system call. RFC 8260's I-DATA (`Config.MessageInterleaving`) is a
  separate facility: when negotiated it can interleave pieces from different
  streams even at level 1. `ReadMsg` refuses such an association; use
  `RecvMsg` and reassemble by stream and EOR. An `Endpoint`
  defaults to level 1 (`InterleaveAssocs`), as §8.1.20 recommends for
  one-to-many sockets.
- **Path thresholds.** RFC 7829 §7.2 specifies one three-threshold
  structure. Linux keeps a legacy two-threshold option and exposes the
  complete one as `SCTP_PEER_ADDR_THLDS_V2`, which `PathThresholds` uses.
- **UDP encapsulation.** RFC 6951 §6.1 says a wildcard address changes only
  future paths; Linux also changes every current one, and
  `SetRemoteUDPEncapsPort`'s documentation says so. The port is in host byte
  order in the API and network byte order in the option, as §6.1 specifies.
- **PLPMTUD.** `SCTP_PLPMTUD_PROBE_INTERVAL` is a Linux option for RFC
  8899's procedure, which defines no socket interface.
- **Stream change.** RFC 6525 §6.1.3 describes the stream counts as the new
  totals; Linux reports the streams added, and `StreamChange` says so.
- **Fair-capacity scheduler.** RFC 8260 names it `SCTP_SS_FC` in §3.5 and
  `SCTP_SS_FB` in §4.3.2, with no erratum. Linux uses `SCTP_SS_FC`, and the
  package follows it (`SchedFC`).
- **ECN.** Linux has `SCTP_ECN_SUPPORTED`, but RFC 9260 §1.7 records that
  the ECN appendix was removed, and no current RFC specifies SCTP ECN.
  `Config.ExperimentalECN` is named for what it is.
- **Delayed SACK.** RFC 9260 §6.2 recommends a SACK for at least every
  second packet and within 200 ms, and forbids a configured delay above
  500 ms. `Config.DelayedSACK`, `SetDelayedSACK` and `SetPathParams` refuse
  more than 500 ms; a setting above 200 ms, or a frequency above 2, is a
  documented departure from the recommendation, and the kernel's timing is
  its own.
- **Zero checksum and RTO restart.** RFC 9653's and RFC 7765's socket
  options have no Linux number, and the package offers neither.
- **Congestion control.** Linux SCTP has a fixed Reno-style controller and no
  socket option or sysctl to select another; its CUBIC is TCP's only. RFC
  9438 says CUBIC can be used by SCTP, but does not update RFC 9260, whose
  §7.2.2 still bounds cwnd growth per RTT.
- **Timers in ticks.** RFC 6458 §8.2.2 gives `spinfo_srtt` in
  milliseconds; Linux reports it, and `sas_maxrto`, in kernel ticks, so the
  package names them `PathInfo.SRTTTicks` and `AssocStats.MaxRTOTicks`.

## Package conventions over the ABI

These are the package's choices, not RFC text:

- **Local address lists.** RFC 6458 §9.1 forbids wildcard addresses in
  combination with others, and Linux refuses such a list with EINVAL alone.
  The package refuses it before any system call, naming the two addresses,
  as it does a repeated address.
- **PPID byte order.** RFC 6458 §§5.3.4-5.3.6 label the PPID fields
  network byte order and say the stack does not convert them. Every PPID in
  the API is in host byte order, and the package converts at the kernel
  boundary, on sends, receives, defaults and notifications alike.
- **Endpoint invariants.** RFC 6458 §3.1.3 recommends enabling
  `SCTP_ASSOC_CHANGE` on one-to-many sockets. An `Endpoint` always enables
  it, and `SCTP_RECVRCVINFO`, which `RecvMsg` needs to name each message's
  association; neither can be switched off through the API.
- **The association's end on every Conn.** Every one-to-one and peeled-off
  socket keeps `SCTP_ASSOC_CHANGE` subscribed for the package's own use,
  delivering the records only to a caller who subscribed to them, so that
  the end of an association reaches its readers (the package documentation,
  "The end of an association").
- **Settings before the INIT.** RFC 6458 §8.3.2 says an `SCTP_AUTH_CHUNK`
  change affects future associations only, and RFC 4895 §6.1 carries the
  list in the INIT; the same holds for the extensions negotiated there. Such
  settings are `Config` fields only, never setters on an established
  connection.

## Send barriers, receive ownership and SCTP-AUTH

[RFC 6083](https://www.rfc-editor.org/rfc/rfc6083.html) describes DTLS
above SCTP. [RFC 8996 §1.1](https://www.rfc-editor.org/info/rfc8996)
rules out DTLS 1.0. The socket primitives leave the handshake, exporter
and record processing to the caller. The proposed DTLS chunk uses a
different mapping and does not change this API.

- **Drain before changing epochs or closing.** RFC 6083 §§4.7 and 4.9
  require acknowledgments beyond revocation. RFC 6458 §6.1.9 sender-dry
  records can predate the latest write. Linux can queue one immediately on
  subscription (net/sctp/socket.c, sctp_setsockopt_event). The barrier
  reserves sends, checks SCTP_STATUS (§8.2.1, Verified Erratum 6115)
  and brackets a zero SO_MEMINFO send charge with live association checks.
  Gap acknowledgment alone can leave DATA retained in net/sctp/outqueue.c.
  The observation requires reliable DATA, an unchanged association and
  exclusive use of the socket. Partial reliability can abandon messages.
- **Restart.** RFC 9260 §5.2.4.1 (Verified Erratum 7387) and RFC 6458
  §6.1.1 cover restart and its indication. Linux can purge the outqueue
  before reporting it (net/sctp/sm_statefuns.c, sctp_sf_do_dupcook_a).
  An unchanged association ID and zero charge cannot rule out an unread
  restart. No kernel operation combines the check and the next send. Nor
  does Linux refuse a key change after a restart, which keeps the
  association's ID and shared keys (net/sctp/associola.c,
  sctp_assoc_update), so the barrier writes one under the mutex the receive
  path counts restarts under, once it has found none counted.
- **Receive.** RFC 6458 §§3.1.4, 5.3.5 and 6.1.7 govern EOR, RCVINFO and
  partial-delivery abort. Keep one caller-driven reader. EAGAIN can occur
  inside a message. The partial-delivery threshold (§8.1.21) and the
  fragmentation point (§8.2.1) are distinct from the user message size.
  RFC 6083 §4.1 requires support for at least 18,445 bytes per record.
- **AUTH.** Check both chunk lists (RFC 4895 §§6.1–6.3 and RFC 6458
  §§8.2.3–8.2.4). RFC 6083 §4.5 requires DATA and, with partial reliability,
  FORWARD-TSN. Those checks do not cover interleaved chunk types. On an
  accepted socket the endpoint HMAC list (§8.1.17) can differ from the
  original offer or be inaccessible. Inspect packets for actual selection.
- **Rotation.** RFC 6083 §4.8 reserves key zero for establishment, advances
  65535 to 1 and requires switching before Finished. Held erratum 5744
  does not relax that ordering. Rejected erratum 6323 leaves sizing
  unchanged. Linux excludes deactivated keys from
  [sctp_auth_get_shkey](https://codebrowser.dev/linux/linux/net/sctp/auth.c.html).
  Wait for the peer to switch before deactivation and match AuthFreeKey
  before deletion (RFC 6458 §§6.1.8, 8.1.18, 8.3.3–8.3.5).

## IANA registry

The [SCTP Parameters registry](https://www.iana.org/assignments/sctp-parameters/sctp-parameters.xhtml),
last updated 2026-11-10 when read on 2026-12-24, agrees with the values the
package uses.

- `ErrorCause` names the causes of IANA's "SCTP Error Cause Codes" registry
  by its names, except two: `CauseNone` (0), which IANA does not list and
  which the package uses for an association failure without a cause, and
  `CauseRestartNewEncapPort` (14), in a range IANA lists as unassigned, which
  Linux sends (`sctp_sf_new_encap_port`) after an expired Internet-Draft.
- IANA registered four temporary error causes, 100 to 103, on 2026-08-13,
  expiring on 2027-08-13, for `draft-ietf-tsvwg-sctp-dtls-chunk-04`. The
  package does not name them; they print as `ErrorCause(100)` and so on.
- The temporary chunk type 65 and parameter type 32774 (0x8006), registered
  on 2026-02-20 and expiring on 2027-02-20, still cite
  `draft-ietf-tsvwg-sctp-dtls-chunk-01`, while the working group's current
  revision is -07. Neither is used by the package.
- Parameter type 32773 (0x8005), Padding, has no reference in the registry;
  RFC 4820 §4 defines it.

## Work in progress at the IETF

Internet-Drafts are not normative, and the package implements none. They
are recorded because they may change the baseline:

| Draft | State at last check | What it would do |
|---|---|---|
| [`draft-ietf-tsvwg-sctp-dtls-chunk`](https://datatracker.ietf.org/doc/draft-ietf-tsvwg-sctp-dtls-chunk/) | Active working group document, revision -07, expiring 2027-05-22, in working group state "Waiting for WG Chair Go-Ahead" on 2026-12-24 (the 2026-11-04 record below covers -06) | A DTLS chunk protecting SCTP payloads. Its header says it obsoletes RFC 6083 and updates RFC 5061 if approved |
| [`draft-ietf-tsvwg-dtls-chunk-key-management`](https://datatracker.ietf.org/doc/draft-ietf-tsvwg-dtls-chunk-key-management/) | Expired working group document, revision -01, expired 2026-09-03 | Key management for the DTLS chunk |
| [`draft-ietf-tsvwg-dtls-over-sctp-bis`](https://datatracker.ietf.org/doc/draft-ietf-tsvwg-dtls-over-sctp-bis/) | Expired working group document, revision -08, expired 2024-11-04 | A revision of RFC 6083 |
| [`draft-ietf-tsvwg-rfc4895-bis`](https://datatracker.ietf.org/doc/draft-ietf-tsvwg-rfc4895-bis/) | Expired working group document, revision -05, expired 2025-10-23 | A revision of RFC 4895 |
| [`draft-ietf-ccwg-ratelimited-increase`](https://datatracker.ietf.org/doc/draft-ietf-ccwg-ratelimited-increase/) | Active CCWG document, revision -11, intended Proposed Standard; IESG state RFC Ed Queue and RFC Editor queue disposition in progress on 2026-12-24 | Its header says it will update RFC 9260 §§7.2.1–7.2.2, changing congestion-window growth when the sender is rate-limited, if approved. Linux owns that algorithm; the package has no API change |

None of the four TSVWG drafts has an obsoleting or updating relationship in the
Datatracker. The TSVWG page also lists five active individual drafts about
SCTP, with no working group standing: `draft-dreibholz-tsvwg-sctp-nextgen-ideas`,
`draft-dreibholz-tsvwg-sctpsocket-multipath`,
`draft-dreibholz-tsvwg-sctpsocket-sqinfo`,
`draft-porfiri-tsvwg-sctp-dtls-handshake` and
`draft-tuexen-tsvwg-sctp-multipath`. Two other active individual drafts are
[`draft-hohendorf-secure-sctp-42`](https://datatracker.ietf.org/doc/draft-hohendorf-secure-sctp/42/)
(Secure SCTP, expires 2027-03-20) and
[`draft-dreibholz-rserpool-applic-mobility-40`](https://datatracker.ietf.org/doc/draft-dreibholz-rserpool-applic-mobility/40/)
(SCTP endpoint mobility with Reliable Server Pooling, expires 2027-03-20).
Neither is implemented by Linux; neither is a package requirement.

The 2026-09-27 check used the
[Datatracker draft record](https://datatracker.ietf.org/api/v1/doc/document/draft-ietf-ccwg-ratelimited-increase/?format=json),
[draft relationships](https://datatracker.ietf.org/api/v1/doc/relateddocument/?source__name=draft-ietf-ccwg-ratelimited-increase&format=json),
[incoming RFC 9260 relationships](https://datatracker.ietf.org/api/v1/doc/relateddocument/?target__name=rfc9260&relationship__slug__in=obs,updates&format=json),
[RFC Editor RFC 9260 record](https://www.rfc-editor.org/rfc/rfc9260.json),
[RFC 9260 errata](https://errata.rfc-editor.org/search/?rfc_number=9260&presentation=records)
and the [RFC Editor queue](https://queue.rfc-editor.org/api/v1/queue/index.json)
(snapshot 2026-09-27T03:39:20Z). The draft header names RFC 9260 as an
update, but the Datatracker relationship API has no `updates` edge and the
published RFC's Editor record still has `updated_by: []`: the draft is not
normative yet. The queue lists revision -10 while the Datatracker has -11;
its publication disposition is `in_progress`, while the Datatracker's
human page says "Awaiting Editor Assignment". These are source differences,
not evidence of a published RFC.

The 2026-11-04 refresh of `draft-ietf-tsvwg-sctp-dtls-chunk` used the
[Datatracker draft record](https://datatracker.ietf.org/api/v1/doc/document/draft-ietf-tsvwg-sctp-dtls-chunk/?format=json),
[draft relationships](https://datatracker.ietf.org/api/v1/doc/relateddocument/?source__name=draft-ietf-tsvwg-sctp-dtls-chunk&relationship__slug__in=obs,updates&format=json),
the [revision -06 text](https://www.ietf.org/archive/id/draft-ietf-tsvwg-sctp-dtls-chunk-06.txt),
the RFC Editor records and server-filtered Datatracker relationships of
RFC 6083 and RFC 5061, and the
[IANA registry](https://www.iana.org/assignments/sctp-parameters/sctp-parameters.xml).
The draft record gives revision -06, dated 2026-11-02 and expiring
2027-05-06. Revision -06 keeps the header's `Obsoletes: 6083` and
`Updates: RFC5061`, both "if approved". The Datatracker records no
obsoleting or updating relationship from the draft. In both sources RFC
6083 is updated only by RFC 8996, RFC 5061 by nothing, and neither is
obsoleted. The draft has no RFC number and does not change the published
baseline. The registry entries still cite the draft.

## Checking again

Check again before changing or reviewing anything a standard governs, and
at every significant revision of the package:

1. For every RFC in this document, fetch
   `https://www.rfc-editor.org/rfc/rfcNNNN.json` and read `status`,
   `obsoleted_by` and `updated_by`.
2. Query the Datatracker's relationships, filtered on the server:
   `https://datatracker.ietf.org/api/v1/doc/relateddocument/?target__name=rfcNNNN&relationship__slug__in=obs,updates&format=json`.
   Use `target__name=`, not `target=`. If an unfiltered query is ever
   needed, compare `meta.total_count` with the rows returned.
3. Compare the two. A disagreement is a finding to record here, not to
   settle by picking one.
4. Read the errata at
   `https://errata.rfc-editor.org/search/?rfc_number=NNNN&presentation=records`,
   and classify each as Verified, Held for Document Update, Rejected or
   Reported. A new Verified erratum is a correction to apply; a new Held,
   Rejected or Reported one is recorded with how it is treated.
5. Check the [TSVWG documents](https://datatracker.ietf.org/wg/tsvwg/documents/)
   and the [RFC Editor queue](https://queue.rfc-editor.org/api/v1/queue/index.json)
   for work that would obsolete or update the baseline, and search the
   [RFC index](https://www.rfc-editor.org/rfc-index.xml) for new SCTP
   documents rather than relying on this list being complete.
6. Read the IANA registry for new or expiring assignments.
7. Update this record, with the date, only after the two authorities agree
   or the disagreement is written down. If a baseline document has been
   obsoleted or updated, the code, tests and documentation that cite it are
   reviewed before anything else changes.
