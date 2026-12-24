// Copyright 2026 gomaja. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

package sctp

import (
	"net/netip"
	"testing"
)

func BenchmarkParseRecvCmsgs(b *testing.B) {
	oob := buildRecvCmsg(nil, cmsgNxtInfo, nxtInfoPayload(2, false, false, 42, 512, 3))
	oob = buildRecvCmsg(oob, cmsgRcvInfo, rcvInfoPayload(1, 2, true, 42, 10, 9, 0, 3))
	b.ReportAllocs()
	for b.Loop() {
		var info MsgInfo
		if err := parseRecvCmsgs(oob, msgEOR, &info); err != nil || !info.HasRcv || !info.HasNxt {
			b.Fatalf("receive metadata = %+v, %v", info, err)
		}
	}
}

func BenchmarkAddressConversion(b *testing.B) {
	a := &Addr{IPs: []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}, Port: 9999}
	raw, err := encodeAddrs(afInet6, a.IPs, a.Port)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("String", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = a.String()
		}
	})
	b.Run("Decode", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			if _, _, err := decodeAddrs(raw, 2); err != nil {
				b.Fatal(err)
			}
		}
	})
}
