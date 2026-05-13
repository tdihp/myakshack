#!/usr/bin/python
# -*- coding: utf-8 -*-

"""
whyrst -- trace why RST packets are being sent to/from a specific address.

Attaches a kprobe to a kernel transmit function (auto-detected from
dev_queue_xmit / __dev_queue_xmit, or user-specified) and filters for TCP RST
packets matching a given address and port. By default matches both source and
destination directions. Periodically prints aggregated kernel stack trace
counters.

DEPENDENCIES

* Python 3.6+
* BCC (BPF Compiler Collection) -- python3-bcc / python3-bpfcc package
* bpftool -- for BTF introspection (usually in bpftool or linux-tools package)
* Kernel with BTF support (CONFIG_DEBUG_INFO_BTF=y), typically Linux 5.2+
* Root privileges (for BPF attachment)

On AlmaLinux 8 / RHEL 8:
    dnf install -y bcc-tools python3-bcc bpftool kernel-devel

EXAMPLES

* Capture RST packets to/from 10.0.0.1:443, print stacks on Ctrl-C:
    python3 whyrst.py 10.0.0.1 443

* Capture for 30 seconds:
    python3 whyrst.py 10.0.0.1 443 30

* Print aggregated stacks every 10 seconds (and at exit):
    python3 whyrst.py 10.0.0.1 443 30 10

* Only match RSTs where 10.0.0.1:443 is the destination:
    python3 whyrst.py 10.0.0.1 443 -d dst

* Only match RSTs where 10.0.0.1:443 is the source:
    python3 whyrst.py 10.0.0.1 443 -d src

* Use ip_output instead of the auto-detected function:
    python3 whyrst.py 10.0.0.1 443 --func ip_output

* Also print per-event trace with 5-tuple, netns, and stack:
    python3 whyrst.py 10.0.0.1 443 30 10 --trace

* Print the generated BPF program and exit:
    python3 whyrst.py 10.0.0.1 443 --bpf

CHANGELOG

20250513.3  Replace __builtin_memcmp with word-by-word bpf_probe_read comparison
            for IPv6 addresses. BCC <= 0.29 compiles memcmp to sub-function calls
            (call -1) whose bytecode rewriting breaks jump offsets, causing
            "jump out of range" verifier errors on load.
20250513.2  Auto-detect traceable kprobe function (dev_queue_xmit/__dev_queue_xmit).
            Add -d/--direction to match source, destination, or both directions.
            Fix transport_header not set for nf_send_reset packets.
20250513.1  Initial release.

Copyright (c) 2025, Ping He.
License: MIT

This script was developed with the assistance of a large language model (LLM).
"""

__author__ = "Ping He <tdihp@hotmail.com>"
__license__ = "MIT"
__version__ = "20250513.3"

import argparse
import ctypes
import json
import logging
import os
import sched
import subprocess
import time
from datetime import datetime
from ipaddress import IPv4Address, IPv6Address, ip_address

from bcc import BPF

logger = logging.getLogger()

# --------------------------------------------------------------------------
# BTF helpers
# --------------------------------------------------------------------------

def get_btf():
    """Load kernel BTF as a dict keyed by type id."""
    proc = subprocess.run(
        ["bpftool", "btf", "dump", "file", "/sys/kernel/btf/vmlinux", "-j"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return dict((d['id'], d) for d in json.loads(proc.stdout.decode())['types'])


DEFAULT_FUNC_CANDIDATES = ['dev_queue_xmit', '__dev_queue_xmit']

_AVAILABLE_FILTER_FUNCTIONS_PATHS = [
    '/sys/kernel/tracing/available_filter_functions',
    '/sys/kernel/debug/tracing/available_filter_functions',
]


def _get_available_filter_functions_path():
    for p in _AVAILABLE_FILTER_FUNCTIONS_PATHS:
        if os.path.exists(p):
            return p
    return None


def is_traceable(func_name):
    """Check if a kernel function is traceable (appears in available_filter_functions)."""
    path = _get_available_filter_functions_path()
    if path is None:
        logger.warning("Cannot find available_filter_functions, "
                       "skipping traceability check")
        return True  # optimistic fallback
    try:
        with open(path, 'r') as f:
            for line in f:
                # Lines may have format: "func_name [module]" or just "func_name"
                name = line.split()[0] if line.strip() else ''
                if name == func_name:
                    return True
    except OSError as e:
        logger.warning("Failed to read %s: %s", path, e)
        return True  # optimistic fallback
    return False


def select_trace_func(explicit_func):
    """Select the kernel function to trace.

    If explicit_func is given, validate and return it.
    Otherwise, pick the first traceable candidate from DEFAULT_FUNC_CANDIDATES.
    """
    if explicit_func is not None:
        if not is_traceable(explicit_func):
            logger.warning("Function '%s' may not be traceable (not found in "
                           "available_filter_functions), trying anyway",
                           explicit_func)
        return explicit_func

    for candidate in DEFAULT_FUNC_CANDIDATES:
        if is_traceable(candidate):
            logger.info("Auto-selected traceable function: %s", candidate)
            return candidate

    raise RuntimeError(
        "None of the default functions %s are traceable on this kernel. "
        "Use --func to specify a traceable function. "
        "Check available functions with: "
        "cat /sys/kernel/tracing/available_filter_functions | grep queue_xmit"
        % DEFAULT_FUNC_CANDIDATES)


KNOWN_SKB_POSITIONS = {
    'dev_queue_xmit': 1,
    '__dev_queue_xmit': 1,
    'ip_output': 3,
    'ip_finish_output2': 3,
    'ip_finish_output': 3,
    'ip6_output': 3,
    'ip6_finish_output2': 3,
}


def find_skb_arg_position(btf, func_name):
    """Find the 1-based position of 'struct sk_buff *' arg in a kernel function.

    Returns the position (1-based) or raises ValueError if not found.
    """
    if btf is None:
        # No BTF available, use hardcoded defaults
        if func_name in KNOWN_SKB_POSITIONS:
            return KNOWN_SKB_POSITIONS[func_name]
        raise ValueError(
            f"No BTF available and function '{func_name}' has no known "
            f"sk_buff position. Use a known function or install kernel BTF.")

    # Find FUNC entry
    func_entry = None
    for d in btf.values():
        if d['kind'] == 'FUNC' and d['name'] == func_name:
            func_entry = d
            break

    if func_entry is None:
        raise ValueError(f"Function '{func_name}' not found in kernel BTF")

    proto = btf[func_entry['type_id']]
    assert proto['kind'] == 'FUNC_PROTO', f"Expected FUNC_PROTO, got {proto['kind']}"

    for i, param in enumerate(proto['params']):
        type_id = param['type_id']
        t = btf.get(type_id)
        if t is None:
            continue
        # Follow PTR -> (CONST ->) STRUCT
        if t['kind'] != 'PTR':
            continue
        inner_id = t.get('type_id')
        if inner_id is None:
            continue
        inner = btf.get(inner_id)
        if inner is None:
            continue
        if inner['kind'] == 'CONST':
            inner_id = inner.get('type_id')
            if inner_id is None:
                continue
            inner = btf.get(inner_id)
            if inner is None:
                continue
        if inner['kind'] == 'STRUCT' and inner.get('name') == 'sk_buff':
            return i + 1  # 1-based

    raise ValueError(
        f"Function '{func_name}' has no 'struct sk_buff *' parameter")


# --------------------------------------------------------------------------
# BPF program
# --------------------------------------------------------------------------

bpf_text = r'''
#include <uapi/linux/ptrace.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/netdevice.h>
#include <net/net_namespace.h>

#ifndef DEST_PORT
#error "must define DEST_PORT"
#endif
#ifndef SKB_ARG
#error "must define SKB_ARG"
#endif

// DIR_DST=0, DIR_SRC=1
#define DIR_DST 0
#define DIR_SRC 1

struct key_t {
    u32 netns;
    int stack_id;
    u8 dir;
};

BPF_STACK_TRACE(stacks, 16384);
BPF_HASH(stack_counts, struct key_t, u64, 16384);

#ifdef TRACE_MODE
struct event_t {
    u64 ts;
    u32 netns;
    int stack_id;
    unsigned char saddr[16];
    unsigned char daddr[16];
    u16 sport;
    u16 dport;
    u8 af;
    u8 dir;
};
BPF_PERF_OUTPUT(events);
#endif

static inline u32 get_netns(struct sk_buff *skb) {
    struct net_device *dev;
    bpf_probe_read(&dev, sizeof(dev), &skb->dev);
    if (!dev)
        return 0;
    possible_net_t nd_net;
    bpf_probe_read(&nd_net, sizeof(nd_net), &dev->nd_net);
    struct net *net_p;
#ifdef CONFIG_NET_NS
    net_p = nd_net.net;
#else
    net_p = &init_net;
#endif
    if (!net_p)
        return 0;
    struct ns_common ns;
    bpf_probe_read(&ns, sizeof(ns), &net_p->ns);
    return ns.inum;
}

// Word-by-word IPv6 address comparison.
// Avoids __builtin_memcmp which compiles to BPF sub-function calls (call -1)
// that BCC <= 0.29 can mishandle during bytecode rewriting, breaking jump offsets
// ("jump out of range" verifier error).
static inline int ipv6_addr_equal(const void *a, const void *b) {
    u32 a0, a1, a2, a3, b0, b1, b2, b3;
    bpf_probe_read(&a0, 4, a);
    bpf_probe_read(&a1, 4, a + 4);
    bpf_probe_read(&a2, 4, a + 8);
    bpf_probe_read(&a3, 4, a + 12);
    bpf_probe_read(&b0, 4, b);
    bpf_probe_read(&b1, 4, b + 4);
    bpf_probe_read(&b2, 4, b + 8);
    bpf_probe_read(&b3, 4, b + 12);
    return (a0 == b0) && (a1 == b1) && (a2 == b2) && (a3 == b3);
}

static inline int is_tcp_rst(unsigned char *head, u16 transport_header) {
    struct tcphdr tcph;
    bpf_probe_read(&tcph, sizeof(tcph), head + transport_header);
    return tcph.rst ? 1 : 0;
}

// Returns matched direction (DIR_DST or DIR_SRC), or -1 if no match.
static inline int match_port(unsigned char *head, u16 transport_header) {
    struct tcphdr tcph;
    bpf_probe_read(&tcph, sizeof(tcph), head + transport_header);
#ifdef MATCH_DIR_DST
    if (tcph.dest == htons(DEST_PORT))
        return DIR_DST;
#elif defined(MATCH_DIR_SRC)
    if (tcph.source == htons(DEST_PORT))
        return DIR_SRC;
#else
    // MATCH_DIR_BOTH: check dst first
    if (tcph.dest == htons(DEST_PORT))
        return DIR_DST;
    if (tcph.source == htons(DEST_PORT))
        return DIR_SRC;
#endif
    return -1;
}

int trace_xmit(struct pt_regs *ctx) {
    struct sk_buff *skb = (struct sk_buff *)SKB_ARG;

    __be16 protocol = 0;
    bpf_probe_read(&protocol, sizeof(protocol), &skb->protocol);

    unsigned char *head;
    u16 network_header;
    u16 transport_header;
    bpf_probe_read(&head, sizeof(head), &skb->head);
    bpf_probe_read(&network_header, sizeof(network_header), &skb->network_header);
    bpf_probe_read(&transport_header, sizeof(transport_header), &skb->transport_header);

    u8 af = 0;
    u8 dir = 255;

#ifdef MATCH_IPV4
    if (protocol == htons(ETH_P_IP)) {
        struct iphdr iph;
        bpf_probe_read(&iph, sizeof(iph), head + network_header);
        if (iph.protocol != IPPROTO_TCP)
            return 0;
        // Fix transport_header for packets where it wasn't set (e.g. nf_send_reset)
        if (transport_header <= network_header)
            transport_header = network_header + (iph.ihl << 2);
#ifdef MATCH_DIR_DST
        if (iph.daddr != htonl(DEST_IPV4))
            return 0;
#elif defined(MATCH_DIR_SRC)
        if (iph.saddr != htonl(DEST_IPV4))
            return 0;
#else
        // MATCH_DIR_BOTH: accept if either src or dst IP matches
        if (iph.daddr != htonl(DEST_IPV4) && iph.saddr != htonl(DEST_IPV4))
            return 0;
#endif
        if (!is_tcp_rst(head, transport_header))
            return 0;
        int port_dir = match_port(head, transport_header);
        if (port_dir < 0)
            return 0;
        dir = (u8)port_dir;
        af = 4;
        goto matched;
    }
#endif

#ifdef MATCH_IPV6
    if (protocol == htons(ETH_P_IPV6)) {
        struct ipv6hdr ip6h;
        bpf_probe_read(&ip6h, sizeof(ip6h), head + network_header);
        if (ip6h.nexthdr != IPPROTO_TCP)
            return 0;
        // Fix transport_header for packets where it wasn't set
        if (transport_header <= network_header)
            transport_header = network_header + 40;
        unsigned char expected[16] = DEST_IPV6_BYTES;
#ifdef MATCH_DIR_DST
        if (!ipv6_addr_equal(&ip6h.daddr, expected))
            return 0;
#elif defined(MATCH_DIR_SRC)
        if (!ipv6_addr_equal(&ip6h.saddr, expected))
            return 0;
#else
        // MATCH_DIR_BOTH: accept if either src or dst IPv6 matches
        if (!ipv6_addr_equal(&ip6h.daddr, expected) &&
            !ipv6_addr_equal(&ip6h.saddr, expected))
            return 0;
#endif
        if (!is_tcp_rst(head, transport_header))
            return 0;
        int port_dir = match_port(head, transport_header);
        if (port_dir < 0)
            return 0;
        dir = (u8)port_dir;
        af = 6;
        goto matched;
    }
#endif

    return 0;

matched:;
    struct key_t key = {};
    key.netns = get_netns(skb);
    key.stack_id = stacks.get_stackid(ctx, 0);
    key.dir = dir;
    u64 zero = 0;
    u64 *val = stack_counts.lookup_or_try_init(&key, &zero);
    if (val) {
        (*val)++;
    }

#ifdef TRACE_MODE
    {
        struct event_t event = {};
        event.ts = bpf_ktime_get_ns();
        event.af = af;
        event.dir = dir;
        event.netns = key.netns;
        event.stack_id = key.stack_id;
        struct tcphdr tcph;
        bpf_probe_read(&tcph, sizeof(tcph), head + transport_header);
        event.sport = ntohs(tcph.source);
        event.dport = ntohs(tcph.dest);
        if (af == 4) {
            struct iphdr iph;
            bpf_probe_read(&iph, sizeof(iph), head + network_header);
            bpf_probe_read(event.saddr, 4, &iph.saddr);
            bpf_probe_read(event.daddr, 4, &iph.daddr);
        } else {
            struct ipv6hdr ip6h;
            bpf_probe_read(&ip6h, sizeof(ip6h), head + network_header);
            bpf_probe_read(event.saddr, 16, &ip6h.saddr);
            bpf_probe_read(event.daddr, 16, &ip6h.daddr);
        }
        events.perf_submit(ctx, &event, sizeof(event));
    }
#endif

    return 0;
}
'''

# --------------------------------------------------------------------------
# Trace event (ctypes)
# --------------------------------------------------------------------------

class Event(ctypes.Structure):
    _fields_ = [
        ('ts', ctypes.c_uint64),
        ('netns', ctypes.c_uint32),
        ('stack_id', ctypes.c_int32),
        ('saddr', ctypes.c_uint8 * 16),
        ('daddr', ctypes.c_uint8 * 16),
        ('sport', ctypes.c_uint16),
        ('dport', ctypes.c_uint16),
        ('af', ctypes.c_uint8),
        ('dir', ctypes.c_uint8),
    ]

# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument('dest_addr', type=ip_address,
                        help='address to filter (IPv4 or IPv6)')
    parser.add_argument('dest_port', type=int,
                        help='TCP port to filter')
    parser.add_argument('timeout', type=int, nargs='?', default=None,
                        help='seconds to capture before exiting')
    parser.add_argument('period', type=int, nargs='?', default=None,
                        help='print aggregated stack counts every PERIOD '
                        'seconds instead of only at exit')
    parser.add_argument('--no-ipv6', dest='ipv6', action='store_false',
                        help='when IPv4 address is given, do not also match '
                        'IPv4-mapped IPv6 (::ffff:<addr>) packets')
    parser.add_argument('--trace', action='store_true',
                        help='print per-event trace with 5-tuple, netns, '
                        'and kernel stack (in addition to stats)')
    parser.add_argument('--func', default=None,
                        help='kernel function to probe (default: auto-detect '
                        'from dev_queue_xmit, __dev_queue_xmit)')
    parser.add_argument('-d', '--direction', default='both',
                        choices=['src', 'dst', 'both'],
                        help='match address/port as source, destination, or '
                        'both (default: both)')
    parser.add_argument('--bpf', action='store_true',
                        help='print BPF program text and exit')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='show debug logs')
    args = parser.parse_args()

    if args.verbose:
        logger.setLevel(logging.DEBUG)

    # Auto-detect or validate trace function
    func = select_trace_func(args.func)

    # Determine which protocols to match
    addr = args.dest_addr
    if isinstance(addr, IPv4Address):
        ipv4_addr = addr
        # Also match ::ffff:<ipv4> in IPv6 unless --no-ipv6
        ipv6_addr = IPv6Address('::ffff:' + str(addr)) if args.ipv6 else None
    else:
        ipv4_addr = None
        ipv6_addr = addr

    logger.info("Matching: %s%s",
                "IPv4=%s" % ipv4_addr if ipv4_addr else "",
                "%sIPv6=%s" % (", " if ipv4_addr else "", ipv6_addr)
                if ipv6_addr else "")

    # Detect skb arg position via BTF (with fallback for known functions)
    btf = None
    btf_path = '/sys/kernel/btf/vmlinux'
    if os.path.exists(btf_path):
        logger.info("Loading kernel BTF...")
        try:
            btf = get_btf()
        except Exception as e:
            logger.warning("Failed to load BTF: %s", e)
    else:
        logger.info("No kernel BTF at %s, using hardcoded defaults", btf_path)

    skb_pos = find_skb_arg_position(btf, func)
    logger.info("Function '%s': sk_buff is arg %d", func, skb_pos)

    if skb_pos > 5:
        parser.error(
            f"sk_buff argument position {skb_pos} exceeds PT_REGS_PARM5 "
            f"limit for function '{func}'")

    # Map arg position to PT_REGS_PARMx
    skb_arg_expr = f'PT_REGS_PARM{skb_pos}(ctx)'

    # Build BPF defines
    bpfargs = {
        'DEST_PORT': str(args.dest_port),
        'SKB_ARG': skb_arg_expr,
    }

    if ipv4_addr:
        bpfargs['MATCH_IPV4'] = '1'
        bpfargs['DEST_IPV4'] = str(int(ipv4_addr))

    if ipv6_addr:
        bpfargs['MATCH_IPV6'] = '1'
        # Format as C byte array initializer: {0x00,...,0xff}
        raw = ipv6_addr.packed
        byte_str = ', '.join('0x%02x' % b for b in raw)
        bpfargs['DEST_IPV6_BYTES'] = '{%s}' % byte_str

    trace_mode = args.trace
    if trace_mode:
        bpfargs['TRACE_MODE'] = '1'

    # Direction matching
    direction = args.direction
    if direction == 'dst':
        bpfargs['MATCH_DIR_DST'] = '1'
    elif direction == 'src':
        bpfargs['MATCH_DIR_SRC'] = '1'
    else:
        bpfargs['MATCH_DIR_BOTH'] = '1'

    bpf_text_rendered = '\n'.join(
        f"#define {k} {v}" for k, v in bpfargs.items()) + '\n' + bpf_text

    if args.bpf:
        print(bpf_text_rendered)
        return 0

    b = BPF(text=bpf_text_rendered)
    b.attach_kprobe(event=func, fn_name='trace_xmit')

    running = [True]

    def print_stats(label=""):
        dir_labels = {0: 'dst', 1: 'src'}
        stack_counts = b["stack_counts"]
        stacks_map = b["stacks"]
        items = list(stack_counts.items())
        ts = datetime.now().strftime('%H:%M:%S')
        if not items:
            print("\n[%s]%s No RST packets captured." % (ts, label))
            return
        # Group by (netns, dir): {(netns, dir): [(stack_id, count), ...]}
        by_group = {}
        for k, v in items:
            count = v.value
            if count <= 0:
                continue
            netns = k.netns
            stack_id = k.stack_id
            d = k.dir
            by_group.setdefault((netns, d), []).append((stack_id, count))
        if not by_group:
            print("\n[%s]%s No RST packets captured." % (ts, label))
            stack_counts.clear()
            return
        total_stacks = sum(len(v) for v in by_group.values())
        netnses = set(g[0] for g in by_group)
        print("\n[%s]%s Aggregated RST stack counts "
              "(%d unique stacks, %d netns):" % (
                  ts, label, total_stacks, len(netnses)))
        print("-" * 60)
        for (netns, d) in sorted(by_group):
            entries = sorted(by_group[(netns, d)],
                             key=lambda x: x[1], reverse=True)
            dir_label = dir_labels.get(d, '?')
            print("  netns=%d dir=%s" % (netns, dir_label))
            for stack_id, count in entries:
                print("    Count: %d" % count)
                if stack_id >= 0:
                    for addr in stacks_map.walk(stack_id):
                        sym = b.ksym(addr).decode('ascii', errors='replace')
                        print("      %s" % sym)
                else:
                    print("      [stack unavailable, id=%d]" % stack_id)
                print()
        stack_counts.clear()

    # Trace callback for per-event output
    boot_time = time.time() - time.monotonic()

    def trace_callback(cpu, data, size):
        event = ctypes.cast(data, ctypes.POINTER(Event)).contents
        event_time = boot_time + event.ts / 1e9
        ts = datetime.fromtimestamp(event_time).strftime('%H:%M:%S.%f')
        dir_label = 'dst' if event.dir == 0 else 'src'
        if event.af == 4:
            saddr = str(IPv4Address(bytes(event.saddr[:4])))
            daddr = str(IPv4Address(bytes(event.daddr[:4])))
        else:
            saddr = str(IPv6Address(bytes(event.saddr)))
            daddr = str(IPv6Address(bytes(event.daddr)))
        print("%s [%s] %s:%d -> %s:%d netns=%d" % (
            ts, dir_label, saddr, event.sport, daddr, event.dport,
            event.netns))
        stacks_map = b["stacks"]
        if event.stack_id >= 0:
            for addr in stacks_map.walk(event.stack_id):
                sym = b.ksym(addr).decode('ascii', errors='replace')
                print("    %s" % sym)
        else:
            print("    [stack unavailable, id=%d]" % event.stack_id)
        print()

    if trace_mode:
        b["events"].open_perf_buffer(trace_callback)

    # Custom delayfunc that polls perf buffer while waiting.
    # The scheduler's run() loop handles re-calling if we return early.
    def poll_sleep(duration):
        if duration < 0.001:
            time.sleep(duration)
        else:
            b.perf_buffer_poll(timeout=int(duration * 1000))

    delayfunc = poll_sleep if trace_mode else time.sleep
    scheduler = sched.scheduler(time.time, delayfunc)

    def schedule_stats():
        if running[0]:
            print_stats()
            scheduler.enter(args.period, 1, schedule_stats)

    def stop():
        running[0] = False
        logger.debug('reaching timeout')

    if args.period:
        scheduler.enter(args.period, 1, schedule_stats)
    if args.timeout:
        scheduler.enter(args.timeout, 0, stop)
    # If nothing scheduled, add a long-running no-op so scheduler.run() blocks
    if scheduler.empty():
        scheduler.enter(86400, 2, lambda: None)

    logger.info("Collecting... Ctrl-C to stop%s",
                " (timeout %ds)" % args.timeout if args.timeout else "")
    try:
        scheduler.run()
    except KeyboardInterrupt:
        pass
    finally:
        print_stats(label=" [final]")

    logger.info("Done.")
    return 0


if __name__ == '__main__':
    logging.basicConfig(level=logging.INFO)
    try:
        main()
    finally:
        logger.info('ending execution')
