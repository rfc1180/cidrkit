package main

import (
	"fmt"
	"math/big"
	"math/bits"
	"net/netip"
	"sort"
	"strings"
)

const maxSplitCount = 65536

type Info struct {
	Input     string   `json:"input"`
	CIDR      string   `json:"cidr"`
	Version   int      `json:"version"`
	Network   string   `json:"network"`
	Broadcast string   `json:"broadcast,omitempty"`
	Netmask   string   `json:"netmask"`
	Wildcard  string   `json:"wildcard"`
	FirstHost string   `json:"first_host"`
	LastHost  string   `json:"last_host"`
	Total     string   `json:"total"`
	Usable    string   `json:"usable"`
	Prefix    int      `json:"prefix"`
	Tags      []string `json:"tags"`
}

type OverlapPair struct {
	A string `json:"a"`
	B string `json:"b"`
}

func ParsePrefix(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "/") {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("invalid CIDR or IP %q", s)
		}
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", s, err)
	}
	return p, nil
}

func CalcInfo(raw string) (Info, error) {
	p, err := ParsePrefix(raw)
	if err != nil {
		return Info{}, err
	}
	m := p.Masked()
	isV6, bitLen := m.Addr().Is6(), m.Addr().BitLen()
	start, end := prefixBounds(m)
	total := new(big.Int).Lsh(big.NewInt(1), uint(bitLen-m.Bits()))
	netmask, wildcard := maskAddrs(bitLen, m.Bits(), isV6)

	info := Info{
		Input: strings.TrimSpace(raw), CIDR: m.String(), Version: 4,
		Network: m.Addr().String(), Netmask: netmask.String(), Wildcard: wildcard.String(),
		Total: total.String(), Prefix: m.Bits(), Tags: classify(m),
	}
	if isV6 {
		info.Version, info.Usable = 6, total.String()
		info.FirstHost, info.LastHost = bigToAddr(start, true).String(), bigToAddr(end, true).String()
		return info, nil
	}
	info.Broadcast = bigToAddr(end, false).String()
	switch m.Bits() {
	case 32:
		info.FirstHost, info.LastHost, info.Usable = m.Addr().String(), m.Addr().String(), "1"
	case 31:
		info.FirstHost, info.LastHost, info.Usable = bigToAddr(start, false).String(), bigToAddr(end, false).String(), "2"
	default:
		info.FirstHost = bigToAddr(new(big.Int).Add(start, big.NewInt(1)), false).String()
		info.LastHost = bigToAddr(new(big.Int).Sub(end, big.NewInt(1)), false).String()
		info.Usable = new(big.Int).Sub(total, big.NewInt(2)).String()
	}
	return info, nil
}

func Split(p netip.Prefix, newPrefix, count int) ([]netip.Prefix, error) {
	m := p.Masked()
	isV6, bitLen := m.Addr().Is6(), m.Addr().BitLen()
	if newPrefix >= 0 && count > 0 {
		return nil, fmt.Errorf("specify either --prefix or --count, not both")
	}
	if count > 0 {
		if bits.OnesCount(uint(count)) != 1 {
			return nil, fmt.Errorf("--count must be a power of 2, got %d", count)
		}
		newPrefix = m.Bits() + bits.TrailingZeros(uint(count))
	}
	if newPrefix < m.Bits() || newPrefix > bitLen {
		return nil, fmt.Errorf("target prefix /%d out of range for %s (valid: /%d..%d)", newPrefix, m, m.Bits(), bitLen)
	}
	delta := newPrefix - m.Bits()
	if delta > 16 || (1<<delta) > maxSplitCount {
		return nil, fmt.Errorf("split produces too many subnets (max %d)", maxSplitCount)
	}
	n := 1 << delta
	step := new(big.Int).Lsh(big.NewInt(1), uint(bitLen-newPrefix))
	cur := addrToBig(m.Addr())
	out := make([]netip.Prefix, n)
	for i := 0; i < n; i++ {
		out[i] = netip.PrefixFrom(bigToAddr(cur, isV6), newPrefix)
		cur = new(big.Int).Add(cur, step)
	}
	return out, nil
}

func Merge(prefixes []netip.Prefix) []netip.Prefix {
	var v4, v6 []netip.Prefix
	for _, p := range prefixes {
		if m := p.Masked(); m.Addr().Is6() {
			v6 = append(v6, m)
		} else {
			v4 = append(v4, m)
		}
	}
	return append(mergeFamily(v4, false), mergeFamily(v6, true)...)
}

type ipRange struct{ start, end *big.Int }

func mergeFamily(prefixes []netip.Prefix, isV6 bool) []netip.Prefix {
	if len(prefixes) == 0 {
		return nil
	}
	ranges := make([]ipRange, len(prefixes))
	for i, p := range prefixes {
		ranges[i].start, ranges[i].end = prefixBounds(p)
	}
	sort.Slice(ranges, func(i, j int) bool {
		if c := ranges[i].start.Cmp(ranges[j].start); c != 0 {
			return c < 0
		}
		return ranges[i].end.Cmp(ranges[j].end) > 0
	})
	one := big.NewInt(1)
	merged := []ipRange{ranges[0]}
	for _, r := range ranges[1:] {
		if last := &merged[len(merged)-1]; r.start.Cmp(new(big.Int).Add(last.end, one)) <= 0 {
			if r.end.Cmp(last.end) > 0 {
				last.end = r.end
			}
		} else {
			merged = append(merged, r)
		}
	}
	bitLen := 32
	if isV6 {
		bitLen = 128
	}
	var out []netip.Prefix
	for _, r := range merged {
		for cur := new(big.Int).Set(r.start); cur.Cmp(r.end) <= 0; {
			hostBits := trailingZeroBits(cur, bitLen)
			rem := new(big.Int).Add(new(big.Int).Sub(r.end, cur), one)
			if maxFit := rem.BitLen() - 1; maxFit < hostBits {
				hostBits = maxFit
			}
			out = append(out, netip.PrefixFrom(bigToAddr(cur, isV6), bitLen-hostBits))
			cur.Add(cur, new(big.Int).Lsh(one, uint(hostBits)))
		}
	}
	return out
}

func Contains(parent netip.Prefix, target string) (bool, error) {
	m := parent.Masked()
	target = strings.TrimSpace(target)
	if strings.Contains(target, "/") {
		child, err := netip.ParsePrefix(target)
		if err != nil {
			return false, fmt.Errorf("invalid target CIDR %q: %w", target, err)
		}
		cm := child.Masked()
		return m.Addr().Is6() == cm.Addr().Is6() && cm.Bits() >= m.Bits() && m.Contains(cm.Addr()), nil
	}
	addr, err := netip.ParseAddr(target)
	if err != nil {
		return false, fmt.Errorf("invalid target IP %q: %w", target, err)
	}
	return m.Contains(addr), nil
}

func FindOverlaps(prefixes []netip.Prefix) []OverlapPair {
	var pairs []OverlapPair
	for i := 0; i < len(prefixes); i++ {
		for j := i + 1; j < len(prefixes); j++ {
			if prefixes[i].Overlaps(prefixes[j]) {
				pairs = append(pairs, OverlapPair{A: prefixes[i].Masked().String(), B: prefixes[j].Masked().String()})
			}
		}
	}
	return pairs
}

func addrToBig(a netip.Addr) *big.Int { return new(big.Int).SetBytes(a.AsSlice()) }

func bigToAddr(v *big.Int, isV6 bool) netip.Addr {
	if isV6 {
		var b [16]byte
		v.FillBytes(b[:])
		return netip.AddrFrom16(b)
	}
	var b [4]byte
	v.FillBytes(b[:])
	return netip.AddrFrom4(b)
}

func prefixBounds(p netip.Prefix) (*big.Int, *big.Int) {
	m := p.Masked()
	start := addrToBig(m.Addr())
	size := new(big.Int).Lsh(big.NewInt(1), uint(m.Addr().BitLen()-m.Bits()))
	return start, new(big.Int).Sub(new(big.Int).Add(start, size), big.NewInt(1))
}

func maskAddrs(bitLen, prefix int, isV6 bool) (netip.Addr, netip.Addr) {
	one := big.NewInt(1)
	allOnes := new(big.Int).Sub(new(big.Int).Lsh(one, uint(bitLen)), one)
	hostMask := new(big.Int).Sub(new(big.Int).Lsh(one, uint(bitLen-prefix)), one)
	return bigToAddr(new(big.Int).Xor(allOnes, hostMask), isV6), bigToAddr(hostMask, isV6)
}

func trailingZeroBits(v *big.Int, bitLen int) int {
	if v.Sign() == 0 {
		return bitLen
	}
	for i := 0; i < bitLen; i++ {
		if v.Bit(i) == 1 {
			return i
		}
	}
	return bitLen
}

var taggedRanges = []struct {
	cidr netip.Prefix
	tags []string
}{
	{netip.MustParsePrefix("10.0.0.0/8"), []string{"private", "RFC1918"}},
	{netip.MustParsePrefix("172.16.0.0/12"), []string{"private", "RFC1918"}},
	{netip.MustParsePrefix("192.168.0.0/16"), []string{"private", "RFC1918"}},
	{netip.MustParsePrefix("100.64.0.0/10"), []string{"CGNAT"}},
	{netip.MustParsePrefix("127.0.0.0/8"), []string{"loopback"}},
	{netip.MustParsePrefix("169.254.0.0/16"), []string{"link-local"}},
	{netip.MustParsePrefix("224.0.0.0/4"), []string{"multicast"}},
	{netip.MustParsePrefix("192.0.2.0/24"), []string{"documentation"}},
	{netip.MustParsePrefix("198.51.100.0/24"), []string{"documentation"}},
	{netip.MustParsePrefix("203.0.113.0/24"), []string{"documentation"}},
	{netip.MustParsePrefix("fc00::/7"), []string{"private", "ULA"}},
	{netip.MustParsePrefix("::1/128"), []string{"loopback"}},
	{netip.MustParsePrefix("fe80::/10"), []string{"link-local"}},
	{netip.MustParsePrefix("ff00::/8"), []string{"multicast"}},
	{netip.MustParsePrefix("2001:db8::/32"), []string{"documentation"}},
}

func classify(p netip.Prefix) []string {
	var tags []string
	addr := p.Addr()
	if addr.Is4() {
		classes := []string{"class-A", "class-B", "class-C", "class-D", "class-E"}
		tags = append(tags, classes[min(bits.LeadingZeros8(^addr.As4()[0]), 4)])
	}
	if p.Bits() == 0 {
		return append(tags, "default-route")
	}
	if addr.IsUnspecified() && p.Bits() == addr.BitLen() {
		return append(tags, "unspecified")
	}
	for _, r := range taggedRanges {
		if r.cidr.Addr().Is6() == addr.Is6() && p.Bits() >= r.cidr.Bits() && r.cidr.Contains(addr) {
			return append(tags, r.tags...)
		}
	}
	return append(tags, "public")
}
