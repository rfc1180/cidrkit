package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

var version = "dev"

const usageText = `cidrkit - fast IPv4/IPv6 CIDR calculator, splitter, merger, and overlap checker

Usage:
  cidrkit <cidr> [--json]
  cidrkit info <cidr> [--json]
  cidrkit split <cidr> (--prefix N | --count N) [--json]
  cidrkit merge <cidr>... [--json]
  cidrkit contains <cidr> <ip|cidr> [--json]
  cidrkit overlap <cidr> <cidr>... [--json]

Options:
  --json         Machine-readable JSON output
  -p, --prefix   Target prefix length for split
  -c, --count    Equal subnet count for split (power of 2)
  -v, --version  Show version
  -h, --help     Show help

Exit codes: 0 ok/contained/disjoint | 1 not contained/overlaps | 2 error
`

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr)) }

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	asJSON := false
	filtered := make([]string, 0, len(args))
	for _, a := range args {
		switch a {
		case "--json":
			asJSON = true
		case "-h", "--help", "help":
			fmt.Fprint(stdout, usageText)
			return 0
		case "-v", "--version":
			fmt.Fprintf(stdout, "cidrkit %s\n", version)
			return 0
		default:
			filtered = append(filtered, a)
		}
	}
	if len(filtered) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch cmd, rest := filtered[0], filtered[1:]; cmd {
	case "info":
		return cmdInfo(rest, asJSON, stdout, stderr)
	case "split":
		return cmdSplit(rest, asJSON, stdout, stderr)
	case "merge":
		return cmdMerge(rest, stdin, asJSON, stdout, stderr)
	case "contains":
		return cmdContains(rest, asJSON, stdout, stderr)
	case "overlap":
		return cmdOverlap(rest, stdin, asJSON, stdout, stderr)
	default:
		if strings.HasPrefix(cmd, "-") {
			return fail(stderr, "unknown flag %q", cmd)
		}
		return cmdInfo(filtered, asJSON, stdout, stderr)
	}
}

func cmdInfo(args []string, asJSON bool, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		return fail(stderr, "usage: cidrkit info <cidr> [--json]")
	}
	info, err := CalcInfo(args[0])
	if err != nil {
		return fail(stderr, "%v", err)
	}
	if asJSON {
		return writeJSON(stdout, stderr, info)
	}
	fmt.Fprintf(stdout, "CIDR:       %s (IPv%d)\nNetwork:    %s\n", info.CIDR, info.Version, info.Network)
	if info.Broadcast != "" {
		fmt.Fprintf(stdout, "Broadcast:  %s\n", info.Broadcast)
	}
	fmt.Fprintf(stdout, "Netmask:    %s\nWildcard:   %s\nHost range: %s - %s\nAddresses:  %s total (%s usable)\nTags:       %s\n",
		info.Netmask, info.Wildcard, info.FirstHost, info.LastHost, info.Total, info.Usable, strings.Join(info.Tags, ", "))
	return 0
}

func cmdSplit(args []string, asJSON bool, stdout, stderr io.Writer) int {
	newPrefix, count, pos, err := parseSplitArgs(args)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	if len(pos) != 1 || (newPrefix < 0 && count <= 0) {
		return fail(stderr, "usage: cidrkit split <cidr> (--prefix N | --count N) [--json]")
	}
	p, err := ParsePrefix(pos[0])
	if err != nil {
		return fail(stderr, "%v", err)
	}
	subnets, err := Split(p, newPrefix, count)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	strs := prefixesToStrings(subnets)
	if asJSON {
		return writeJSON(stdout, stderr, map[string]any{"cidr": p.Masked().String(), "count": len(strs), "subnets": strs})
	}
	for _, s := range strs {
		fmt.Fprintln(stdout, s)
	}
	return 0
}

func parseSplitArgs(args []string) (int, int, []string, error) {
	newPrefix, count := -1, 0
	var pos []string
	for i := 0; i < len(args); i++ {
		k, v, hasEq := strings.Cut(args[i], "=")
		switch k {
		case "-p", "--prefix", "-c", "--count":
			if !hasEq {
				if i+1 >= len(args) {
					return 0, 0, nil, fmt.Errorf("%s requires a value", k)
				}
				i++
				v = args[i]
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return 0, 0, nil, fmt.Errorf("invalid %s %q", k, v)
			}
			if k == "-p" || k == "--prefix" {
				newPrefix = n
			} else {
				count = n
			}
		default:
			if strings.HasPrefix(args[i], "-") {
				return 0, 0, nil, fmt.Errorf("unknown flag %q", args[i])
			}
			pos = append(pos, args[i])
		}
	}
	return newPrefix, count, pos, nil
}

func cmdMerge(args []string, stdin io.Reader, asJSON bool, stdout, stderr io.Writer) int {
	prefixes, err := parseAll(readInputs(args, stdin))
	if err != nil || len(prefixes) == 0 {
		if err != nil {
			return fail(stderr, "%v", err)
		}
		return fail(stderr, "usage: cidrkit merge <cidr>... [--json]")
	}
	merged := prefixesToStrings(Merge(prefixes))
	if asJSON {
		return writeJSON(stdout, stderr, map[string]any{"input_count": len(prefixes), "count": len(merged), "cidrs": merged})
	}
	for _, s := range merged {
		fmt.Fprintln(stdout, s)
	}
	return 0
}

func cmdContains(args []string, asJSON bool, stdout, stderr io.Writer) int {
	if len(args) != 2 {
		return fail(stderr, "usage: cidrkit contains <cidr> <ip|cidr> [--json]")
	}
	p, err := ParsePrefix(args[0])
	if err != nil {
		return fail(stderr, "%v", err)
	}
	ok, err := Contains(p, args[1])
	if err != nil {
		return fail(stderr, "%v", err)
	}
	if asJSON {
		if code := writeJSON(stdout, stderr, map[string]any{"cidr": p.Masked().String(), "target": args[1], "contained": ok}); code != 0 {
			return code
		}
	} else {
		fmt.Fprintln(stdout, ok)
	}
	if ok {
		return 0
	}
	return 1
}

func cmdOverlap(args []string, stdin io.Reader, asJSON bool, stdout, stderr io.Writer) int {
	prefixes, err := parseAll(readInputs(args, stdin))
	if err != nil || len(prefixes) < 2 {
		if err != nil {
			return fail(stderr, "%v", err)
		}
		return fail(stderr, "usage: cidrkit overlap <cidr> <cidr>... [--json]")
	}
	pairs := FindOverlaps(prefixes)
	if pairs == nil {
		pairs = []OverlapPair{}
	}
	if asJSON {
		if code := writeJSON(stdout, stderr, map[string]any{"has_overlaps": len(pairs) > 0, "overlaps": pairs}); code != 0 {
			return code
		}
	} else if len(pairs) == 0 {
		fmt.Fprintln(stdout, "no overlaps")
	} else {
		for _, pair := range pairs {
			fmt.Fprintf(stdout, "overlap: %s <-> %s\n", pair.A, pair.B)
		}
	}
	if len(pairs) > 0 {
		return 1
	}
	return 0
}

func parseAll(raw []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, len(raw))
	for i, s := range raw {
		p, err := ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out[i] = p
	}
	return out, nil
}

func readInputs(args []string, stdin io.Reader) []string {
	if len(args) > 0 || stdin == nil {
		return args
	}
	if f, ok := stdin.(*os.File); ok {
		if fi, err := f.Stat(); err == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
			return nil
		}
	}
	var out []string
	for sc := bufio.NewScanner(stdin); sc.Scan(); {
		out = append(out, strings.Fields(sc.Text())...)
	}
	return out
}

func prefixesToStrings(ps []netip.Prefix) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return out
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fail(stderr, "%v", err)
	}
	return 0
}

func fail(stderr io.Writer, format string, args ...any) int {
	fmt.Fprintf(stderr, "error: "+format+"\n", args...)
	return 2
}
