package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestCalcInfoIPv4(t *testing.T) {
	info, err := CalcInfo("10.0.0.0/22")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.CIDR != "10.0.0.0/22" || info.Version != 4 {
		t.Fatalf("unexpected header: %+v", info)
	}
	if info.Network != "10.0.0.0" || info.Broadcast != "10.0.3.255" {
		t.Fatalf("unexpected bounds: net=%s bcast=%s", info.Network, info.Broadcast)
	}
	if info.Netmask != "255.255.252.0" || info.Wildcard != "0.0.3.255" {
		t.Fatalf("unexpected masks: netmask=%s wildcard=%s", info.Netmask, info.Wildcard)
	}
	if info.FirstHost != "10.0.0.1" || info.LastHost != "10.0.3.254" {
		t.Fatalf("unexpected hosts: %s - %s", info.FirstHost, info.LastHost)
	}
	if info.Total != "1024" || info.Usable != "1022" {
		t.Fatalf("unexpected counts: total=%s usable=%s", info.Total, info.Usable)
	}
	wantTags := []string{"class-A", "private", "RFC1918"}
	if !reflect.DeepEqual(info.Tags, wantTags) {
		t.Fatalf("tags = %v, want %v", info.Tags, wantTags)
	}
}

func TestCalcInfoEdgePrefixes(t *testing.T) {
	tests := []struct {
		cidr      string
		first     string
		last      string
		total     string
		usable    string
		broadcast string
		hasTag    string
	}{
		{"192.0.2.10/31", "192.0.2.10", "192.0.2.11", "2", "2", "192.0.2.11", "documentation"},
		{"127.0.0.1/32", "127.0.0.1", "127.0.0.1", "1", "1", "127.0.0.1", "loopback"},
		{"8.8.8.8", "8.8.8.8", "8.8.8.8", "1", "1", "8.8.8.8", "public"},
		{"0.0.0.0/0", "0.0.0.1", "255.255.255.254", "4294967296", "4294967294", "255.255.255.255", "default-route"},
		{"2001:db8::/64", "2001:db8::", "2001:db8::ffff:ffff:ffff:ffff", "18446744073709551616", "18446744073709551616", "", "documentation"},
		{"::1/128", "::1", "::1", "1", "1", "", "loopback"},
		{"fd12:3456:789a::/48", "fd12:3456:789a::", "fd12:3456:789a:ffff:ffff:ffff:ffff:ffff", "1208925819614629174706176", "1208925819614629174706176", "", "ULA"},
	}

	for _, tc := range tests {
		info, err := CalcInfo(tc.cidr)
		if err != nil {
			t.Fatalf("CalcInfo(%q) error: %v", tc.cidr, err)
		}
		if info.FirstHost != tc.first || info.LastHost != tc.last {
			t.Errorf("%s: range = %s..%s, want %s..%s", tc.cidr, info.FirstHost, info.LastHost, tc.first, tc.last)
		}
		if info.Total != tc.total || info.Usable != tc.usable {
			t.Errorf("%s: total/usable = %s/%s, want %s/%s", tc.cidr, info.Total, info.Usable, tc.total, tc.usable)
		}
		if info.Broadcast != tc.broadcast {
			t.Errorf("%s: broadcast = %q, want %q", tc.cidr, info.Broadcast, tc.broadcast)
		}
		found := false
		for _, tag := range info.Tags {
			if tag == tc.hasTag {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s: tags %v missing %q", tc.cidr, info.Tags, tc.hasTag)
		}
	}
}

func TestSplit(t *testing.T) {
	p := netip.MustParsePrefix("10.0.0.0/22")
	got, err := Split(p, 24, 0)
	if err != nil {
		t.Fatalf("Split by prefix error: %v", err)
	}
	want := []string{"10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"}
	if !reflect.DeepEqual(prefixesToStrings(got), want) {
		t.Fatalf("got %v, want %v", prefixesToStrings(got), want)
	}

	gotCount, err := Split(p, -1, 4)
	if err != nil {
		t.Fatalf("Split by count error: %v", err)
	}
	if !reflect.DeepEqual(prefixesToStrings(gotCount), want) {
		t.Fatalf("count split got %v, want %v", prefixesToStrings(gotCount), want)
	}

	// IPv6 split
	v6 := netip.MustParsePrefix("2001:db8::/48")
	gotV6, err := Split(v6, 50, 0)
	if err != nil {
		t.Fatalf("IPv6 split error: %v", err)
	}
	wantV6 := []string{"2001:db8::/50", "2001:db8:0:4000::/50", "2001:db8:0:8000::/50", "2001:db8:0:c000::/50"}
	if !reflect.DeepEqual(prefixesToStrings(gotV6), wantV6) {
		t.Fatalf("IPv6 split got %v, want %v", prefixesToStrings(gotV6), wantV6)
	}

	// Invalid inputs
	if _, err := Split(p, -1, 3); err == nil {
		t.Error("expected error for non-power-of-2 count")
	}
	if _, err := Split(p, 20, 0); err == nil {
		t.Error("expected error for prefix smaller than parent")
	}
	if _, err := Split(v6, 80, 0); err == nil {
		t.Error("expected error for excessive subnet count")
	}
}

func TestMerge(t *testing.T) {
	in := []netip.Prefix{
		netip.MustParsePrefix("10.0.3.0/24"),
		netip.MustParsePrefix("10.0.1.0/24"),
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("10.0.2.0/24"),
		netip.MustParsePrefix("10.0.2.128/25"), // contained duplicate
		netip.MustParsePrefix("2001:db8:1::/48"),
		netip.MustParsePrefix("2001:db8::/48"),
	}
	got := prefixesToStrings(Merge(in))
	want := []string{"10.0.0.0/22", "2001:db8::/47"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Merge got %v, want %v", got, want)
	}

	// Partial collapse (3 /24s -> /23 + /24)
	partial := []netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/24"),
		netip.MustParsePrefix("192.168.1.0/24"),
		netip.MustParsePrefix("192.168.2.0/24"),
	}
	gotPartial := prefixesToStrings(Merge(partial))
	wantPartial := []string{"192.168.0.0/23", "192.168.2.0/24"}
	if !reflect.DeepEqual(gotPartial, wantPartial) {
		t.Fatalf("partial Merge got %v, want %v", gotPartial, wantPartial)
	}
}

func TestContains(t *testing.T) {
	parent := netip.MustParsePrefix("10.0.0.0/16")
	cases := []struct {
		target string
		want   bool
	}{
		{"10.0.5.12", true},
		{"10.0.5.0/24", true},
		{"10.0.0.0/16", true},
		{"10.0.0.0/8", false},
		{"10.1.0.1", false},
		{"2001:db8::1", false},
		{"2001:db8::/32", false},
	}
	for _, tc := range cases {
		got, err := Contains(parent, tc.target)
		if err != nil {
			t.Fatalf("Contains(%q) error: %v", tc.target, err)
		}
		if got != tc.want {
			t.Errorf("Contains(%s, %s) = %v, want %v", parent, tc.target, got, tc.want)
		}
	}
}

func TestCLIShorthandAndJSON(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := run([]string{"10.0.0.0/22", "--json"}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("exit code = %d, stderr = %s", code, errBuf.String())
	}
	var info Info
	if err := json.Unmarshal(out.Bytes(), &info); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, out.String())
	}
	if info.CIDR != "10.0.0.0/22" || info.Usable != "1022" {
		t.Fatalf("unexpected JSON info: %+v", info)
	}
}

func TestCLIContainsExitCodes(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"contains", "10.0.0.0/16", "10.0.5.12"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0, got %d", code)
	}
	out.Reset()
	if code := run([]string{"contains", "10.0.0.0/16", "192.168.1.1"}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
	out.Reset()
	if code := run([]string{"contains", "10.0.0.0/16", "not-an-ip"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2, got %d", code)
	}
}

func TestCLIOverlapExitCodesAndJSON(t *testing.T) {
	var out, errBuf bytes.Buffer
	// Disjoint -> exit 0
	code := run([]string{"overlap", "10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24"}, nil, &out, &errBuf)
	if code != 0 || !strings.Contains(out.String(), "no overlaps") {
		t.Fatalf("disjoint: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Overlapping -> exit 1 + JSON
	out.Reset()
	errBuf.Reset()
	code = run([]string{"overlap", "--json", "10.0.0.0/22", "10.0.3.0/24", "192.168.0.0/24"}, nil, &out, &errBuf)
	if code != 1 {
		t.Fatalf("overlap: expected exit 1, got %d (err=%s)", code, errBuf.String())
	}
	var res struct {
		HasOverlaps bool          `json:"has_overlaps"`
		Overlaps    []OverlapPair `json:"overlaps"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("invalid overlap JSON: %v", err)
	}
	if !res.HasOverlaps || len(res.Overlaps) != 1 || res.Overlaps[0].A != "10.0.0.0/22" || res.Overlaps[0].B != "10.0.3.0/24" {
		t.Fatalf("unexpected overlap payload: %+v", res)
	}

	// Stdin input for merge
	out.Reset()
	errBuf.Reset()
	code = run([]string{"merge"}, strings.NewReader("10.0.0.0/24\n10.0.1.0/24\n"), &out, &errBuf)
	if code != 0 || strings.TrimSpace(out.String()) != "10.0.0.0/23" {
		t.Fatalf("stdin merge: code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
}

func TestCLIVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "cidrkit") {
		t.Fatalf("--version failed: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := run([]string{"--help"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "Usage:") {
		t.Fatalf("--help failed: code=%d out=%q", code, out.String())
	}
}
