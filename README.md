# cidrkit

[![CI](https://github.com/rfc1180/cidrkit/actions/workflows/ci.yml/badge.svg)](https://github.com/rfc1180/cidrkit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Fast, zero-dependency Go CLI for IPv4 & IPv6 CIDR subnet math, splitting, route summarization, containment checks, and VPC/firewall overlap detection.

```text
$ cidrkit 10.0.0.0/22
CIDR:       10.0.0.0/22 (IPv4)
Network:    10.0.0.0
Broadcast:  10.0.3.255
Netmask:    255.255.252.0
Wildcard:   0.0.3.255
Host range: 10.0.0.1 - 10.0.3.254
Addresses:  1024 total (1022 usable)
Tags:       class-A, private, RFC1918

$ cidrkit split 10.0.0.0/22 --prefix 24
10.0.0.0/24
10.0.1.0/24
10.0.2.0/24
10.0.3.0/24

$ cidrkit merge 10.0.0.0/24 10.0.1.0/24 10.0.2.0/24 10.0.3.0/24
10.0.0.0/22

$ cidrkit overlap 10.0.0.0/22 10.0.3.0/24 192.168.0.0/24
overlap: 10.0.0.0/22 <-> 10.0.3.0/24
```

## Install

### Homebrew

```sh
brew install rfc1180/tap/cidrkit
```

### Go

```sh
go install github.com/rfc1180/cidrkit@latest
```

### Prebuilt binaries

Download macOS/Linux binaries (`darwin/arm64`, `darwin/amd64`, `linux/amd64`, `linux/arm64`) from [GitHub Releases](https://github.com/rfc1180/cidrkit/releases).

## Subcommands

- **`cidrkit <cidr>` / `cidrkit info <cidr>`** — Show network, broadcast (IPv4), netmask, wildcard mask, usable host range (including RFC 3021 `/31`, `/32`, `/128`), address counts, and classification tags (`RFC1918`, `ULA`, `CGNAT`, `loopback`, `link-local`, `multicast`, `documentation`, `public`).
- **`cidrkit split <cidr> (--prefix N | --count N)`** — Split a CIDR block into equal child subnets (`--count` must be a power of 2).
- **`cidrkit merge <cidr>...`** — Collapse overlapping and adjacent IPv4/IPv6 CIDRs into minimal supernets. Reads from `stdin` when no arguments are given.
- **`cidrkit contains <cidr> <ip|cidr>`** — Check whether an IP or child CIDR falls inside a parent block. Exits `0` if contained, `1` if not.
- **`cidrkit overlap <cidr> <cidr>...`** — Detect overlapping pairs across VPC, subnet, or firewall lists. Reads from `stdin` when no arguments are given. Exits `0` if disjoint, `1` if any overlap exists.

All subcommands accept `--json` for machine-readable output. Invalid arguments or parse errors exit with status `2`.

### CI / Terraform example

```sh
cidrkit overlap 10.0.0.0/22 10.0.4.0/22 10.0.8.0/22
# exits 0 (no overlaps) — fail CI automatically if a PR introduces a conflicting CIDR
```

## Related

- [dnsdiff](https://github.com/rfc1180/dnsdiff) — Zero-dependency DNS propagation & resolver diff CLI
- [httpprobe](https://github.com/rfc1180/httpprobe) — Zero-dependency HTTP timing, TLS & redirect probe CLI

## License

MIT © 2026 [rfc1180](https://github.com/rfc1180)
