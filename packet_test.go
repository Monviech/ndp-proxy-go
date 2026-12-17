// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"net"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestRouterLifetime(t *testing.T) {
	upstream := &Port{HW: net.HardwareAddr{2, 0, 0, 0, 0, 1}, LLA: net.ParseIP("fe80::1")}
	downstream := &Port{HW: net.HardwareAddr{2, 0, 0, 0, 0, 2}, LLA: net.ParseIP("fe80::2")}
	// Build both the input and the expected frame independently of Sanitize.
	// Byte comparison includes the checksum, prefix lifetimes and SLLA option.
	frame := func(t *testing.T, src, router *Port, dst string, flags uint8, lifetime uint16) []byte {
		t.Helper()
		mac := net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}
		if !net.ParseIP(dst).IsMulticast() {
			mac = net.HardwareAddr{2, 0, 0, 0, 0, 3}
		}
		eth := &layers.Ethernet{SrcMAC: src.HW, DstMAC: mac, EthernetType: layers.EthernetTypeIPv6}
		ip := &layers.IPv6{Version: 6, HopLimit: 255, NextHeader: layers.IPProtocolICMPv6, SrcIP: router.LLA, DstIP: net.ParseIP(dst)}
		icmp := &layers.ICMPv6{TypeCode: layers.CreateICMPv6TypeCode(layers.ICMPv6TypeRouterAdvertisement, 0)}
		if err := icmp.SetNetworkLayerForChecksum(ip); err != nil {
			t.Fatal(err)
		}
		prefix := []byte{64, 0xc0, 0, 0, 14, 16, 0, 0, 7, 8, 0, 0, 0, 0}
		ra := &layers.ICMPv6RouterAdvertisement{HopLimit: 64, Flags: flags, RouterLifetime: lifetime, Options: layers.ICMPv6Options{
			{Type: layers.ICMPv6OptPrefixInfo, Data: append(prefix, net.ParseIP("2001:db8::")...)},
		}}
		if router == downstream {
			ra.Options = append(ra.Options, layers.ICMPv6Option{Type: layers.ICMPv6OptSourceAddress, Data: router.HW})
		}
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, icmp, ra); err != nil {
			t.Fatal(err)
		}
		return buf.Bytes()
	}
	for _, tc := range []struct {
		name            string
		in, floor, want uint16
		noRewrite       bool
	}{
		{"disabled", 60, 0, 60, false},
		{"withdrawal", 0, 300, 0, false},
		{"short", 60, 300, 300, false},
		{"equal", 300, 300, 300, false},
		{"long", 600, 300, 600, false},
		{"max floor", 1, 65535, 65535, false},
		{"no LLA rewrite", 60, 300, 300, true},
	} {
		for _, dst := range []string{"ff02::1", "fe80::3"} {
			t.Run(tc.name+"/"+dst, func(t *testing.T) {
				raw := frame(t, upstream, upstream, dst, 0xc8, tc.in)
				pkt := ParseNDPacket(gopacket.NewPacket(raw, layers.LayerTypeEthernet, gopacket.Default))
				if pkt == nil {
					t.Fatal("RA rejected")
				}
				got := pkt.Sanitize(downstream, &Config{RAMinLifetime: tc.floor, NoRewrite: tc.noRewrite})
				router := downstream
				if tc.noRewrite {
					router = upstream
				}
				want := frame(t, downstream, router, dst, 0xc8|RAProxyFlag, tc.want)
				if !bytes.Equal(got, want) {
					t.Fatalf("got %x, want %x", got, want)
				}
			})
		}
	}
}
