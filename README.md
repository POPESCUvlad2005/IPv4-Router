# IPv4 Router

This project implements a software router in C. It performs longest-prefix-match routing, handles ARP resolution, forwards IPv4 packets between interfaces, and generates ICMP replies and error messages when needed.

## Features

- Longest prefix match using a trie-based routing table lookup
- ARP request/reply handling with a small local cache
- IPv4 packet forwarding with TTL and checksum validation
- ICMP echo reply support for packets addressed to the router
- ICMP error generation for unreachable destinations and TTL expiry

## Project Structure

- `router.c` - main forwarding logic
- `lib/` - helper data structures and utility code
- `include/` - packet and protocol definitions
- `rtable0.txt`, `rtable1.txt` - example routing tables
- `checker/` - local validation scripts and tests

## Build

```bash
make
```

This produces the `router` executable.

## Run

The Makefile includes ready-to-use targets for the provided routing tables:

```bash
make run_router0
make run_router1
```

You can also run the binary directly if you want to pass arguments manually:

```bash
./router <routing_table> <interface_0> <interface_1> ...
```

## Test

To validate the implementation with the provided checker:

```bash
./checker/checker.sh
```

## Clean

```bash
make clean
```

