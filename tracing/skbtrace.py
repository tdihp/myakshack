#!/usr/bin/env python3
"""skbtrace -- standalone BCC SKB ledger with explicit, BTF-derived kprobes.

Dependencies: root in host PID/net namespaces, BCC/python3-bpfcc, matching
headers, bpftool with JSON support, and libbpf.so.1. IPv4 and IPv6, UDP/TCP.

Examples:

  # Our investigation: pod DNS queries up to host forwarding (routed Azure CNI).
  # This node uses iptables-nft (nf_tables); check iptables --version on each node.
  # All source namespaces; run until Ctrl-C. --timeout 6 expires GROUPS, not the RUN.
  sudo python3 skbtrace.py --kfilter ip_send_skb \
    --ktrack nf_hook_slow --ktrack nf_conntrack_in --ktrack nf_nat_inet_fn \
    --ktrack nft_do_chain_ipv4 --ktrack nft_do_chain_inet --ktrack nft_nat_do_chain \
    --ktrack __dev_queue_xmit --ktrack veth_xmit \
    --kreport ip_forward --dst-ip 10.0.0.10 --dst-port 53 --l4-proto udp \
    --timeout 6 --max-stages 32

  # On an iptables-legacy node, use its table-engine checkpoint instead.
  sudo python3 skbtrace.py --kfilter ip_send_skb --kreport ip_forward \
    --ktrack nf_hook_slow --ktrack ipt_do_table --max-stages 32

  # Run for 60 seconds with no packet filters; trailing 60 ends the RUN.
  sudo python3 skbtrace.py --kfilter ip_send_skb --kreport ip_forward 60

  # Observe TCP delivery in this shell's network namespace, until Ctrl-C.
  sudo python3 skbtrace.py --kfilter ip_rcv --kreport ip_local_deliver \
    --source-netns "$(stat -Lc %i /proc/self/ns/net)" --l4-proto tcp

  # Choose clone/free hooks explicitly and print JSON Lines.
  sudo python3 skbtrace.py --kfilter ip_send_skb --kreport ip_forward \
    --track-clone --kclone __skb_clone:parent=skb,child=n \
    --kfree skb_release_head_state --kfree kfree_skbmem --json

  # Keep groups that do NOT reach forwarding; a port alone matches TCP/UDP.
  sudo python3 skbtrace.py --kfilter ip_send_skb --komit ip_forward \
    --dst-port 53 --timeout 6

  # Override capacity, history, output buffering and timeout-scan interval.
  sudo python3 skbtrace.py --kfilter ip_send_skb --kreport ip_forward \
    --max-records 32768 --max-stages 32 --perf-pages 256 \
    --timeout 6 --sweep-interval 0.1 --json 120

  # Inspect generated C only, with clone and free hooks disabled; no attachment.
  python3 skbtrace.py --kfilter ip_send_skb \
    --no-track-clone --kfree none --ebpf

  # Show the option reference (-h is equivalent).
  python3 skbtrace.py --help

The optional positional duration is positive whole seconds. Omit it to run
until interrupted; there is no automatic capture deadline by default.
The first profile ends at ip_forward entry, before FORWARD/POSTROUTING in
that receiving namespace.
These entry probes record traversal, tuples and hook/family, not rule verdicts.

Optional --ktrack hooks nf_hook_slow, neigh_resolve_output, __neigh_event_send
and kfree_skb_reason add typed auxiliary data. All reason calls are recorded,
including reference releases: size stage/output budgets for the selected rules.

Every recorded event uses the same L2/L3/L4 sampler. Every entry prints the
stored tuples unconditionally, including bytes left zero by stage initialization.
No per-layer status fields are stored. Read failures have aggregate counters.
Auxiliary fields are printed directly from the zeroed per-function union.
Auxiliary read failures increment read_failed; no capture-status fields are stored.
TODO: make layer/protocol assumptions explicit/configurable. For now interpret
TCP/UDP over IPv4/IPv6 over Ethernet; other stacks are not recognized or validated.
Admission uses only L3/L4 fields. No payload capture; use separate PCAPs for that.
All packet filters are optional and combined with AND. With none, --kfilter
hooks admit any observed SKB. --dst-port alone matches either TCP or UDP.

Repeatable roles:
  --kfilter FUNC  admit matching SKBs, or collect an already tracked SKB
  --ktrack FUNC   collect only already tracked SKBs; never re-filter
  --kclone FUNC  stem an alias from a tracked parent (default: __skb_clone)
  --komit FUNC   discard the whole trace group, without reporting
  --kfree FUNC   collect and detach this alias; retain ledger for report/timeout
  --kreport FUNC collect, report immediately and retire the whole group

--kfree defaults to skb_release_head_state and kfree_skbmem. Explicit values
replace a role's defaults; --kfree none disables those defaults. Clone tracking
defaults on; --no-track-clone disables stemming, not independent --ktrack rules.
All rules are unconditional apart from role eligibility/admission filtering.
TODO: independent C-like Boolean predicates for EVERY occurrence of every role.
Conditions are deliberately not implemented as hidden function-specific tests.

BTF resolves types, parameter names and positions, not clone intent. Ambiguous
SKB arguments require FUNC:skb=NAME. Clone roles require two direct SKB pointers;
known parent/child names are recognized, or use FUNC:parent=NAME,child=NAME.
No sk_buff ** dereferencing or batch-list traversal. A list-head hook only
matches that directly passed head. Unrecognized auxiliary parameters are listed
in READY/SUMMARY; recognized nf_hook_state*, neighbour* and skb_drop_reason
arguments use a small typed union. Multiple auxiliary families are rejected.

Optional source-netns restriction:
  kubectl get pod -n NAMESPACE POD -o wide
  kubectl exec -n NAMESPACE POD -- stat -Lc %i /proc/self/ns/net
If stat is unavailable, on that node in its host PID namespace:
  CRI=unix:///run/containerd/containerd.sock
  sudo crictl --runtime-endpoint "$CRI" pods --namespace NAMESPACE --name POD
Choose the exact READY sandbox, then:
  sudo crictl --runtime-endpoint "$CRI" inspectp SANDBOX_ID |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["info"]["pid"])'
  sudo stat -Lc %i /proc/SANDBOX_PID/ns/net
Pass --source-netns INODE. Inodes are node-local; rediscover after recreation.

ASCII is default; --json emits JSONL. READY/errors/SUMMARY go to stderr.
Ctrl-C cancels output immediately (exit 130), skipping queued samples and
reporting discarded samples and unfinished groups. SIGTERM and duration
expiry instead drain output and report unfinished groups through maintenance.
--ebpf dumps C without root/BCC (needs bpftool and readable BTF/tracefs).
Output is an observation ledger, not a delivery verdict. Kernel reports and
Python timeout requests share an atomic terminal transition. Maintenance uses
an unattached socket-filter BPF program via libbpf test-run: it captures no
traffic, opens no packet socket, and attaches no extra tracing hook.
Reported loss counters are not comprehensive missed-kprobe accounting.
Trace IDs are integer generation cookies local to this collector process.
They separate reused SKB addresses and group clone aliases; no UUID is generated.

CHANGELOG

20261117.1 Initial release.

Copyright (c) 2026, Ping He.
License: MIT

AI assistance was used in developing and reviewing this tool.
"""

__author__ = "Ping He"
__license__ = "MIT"
__version__ = "20261117.1"

import argparse
import ctypes as ct
from datetime import datetime
import ipaddress
from itertools import islice
import json
import math
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import time

ROLES = {"kfilter": 1, "ktrack": 2, "kclone": 3,
         "komit": 4, "kfree": 5, "kreport": 6}
ROLE_NAMES = {number: name[1:] for name, number in ROLES.items()}
FLUSH_REASONS = {1: "report", 2: "timeout", 3: "shutdown"}
COUNTERS = ["admitted", "reports", "timeouts", "shutdowns", "omitted", "detached",
            "clones", "record_full", "alias_failed", "alias_overflow",
            "stage_overflow", "busy", "submit_failed", "read_failed", "stale_alias"]
ERROR_COUNTERS = ("record_full", "alias_failed", "alias_overflow",
                  "stage_overflow", "busy", "submit_failed", "read_failed", "stale_alias")
SYMBOL = re.compile(r"[A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_0-9]+)*\Z")


def command(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"{' '.join(map(str, argv))}: {result.stderr.strip()}")
    return result.stdout


class BTF:
    """Keep base/module ID spaces separate; module types can reference base IDs."""

    def __init__(self, types, base=None):
        self.types = {entry["id"]: entry for entry in types}
        self.base = base

    def get(self, identifier):
        if identifier in self.types:
            return self.types[identifier]
        if self.base is not None:
            return self.base.get(identifier)
        if identifier == 0:
            return {"kind": "VOID", "name": "void"}
        raise ValueError(f"unresolved BTF type ID {identifier}")

    def resolve(self, identifier):
        seen = set()
        while True:
            if identifier in seen:
                raise ValueError("cyclic BTF qualifiers")
            seen.add(identifier)
            entry = self.get(identifier)
            if entry["kind"] not in ("TYPEDEF", "CONST", "VOLATILE", "RESTRICT",
                                     "TYPE_TAG", "DECL_TAG"):
                return entry
            identifier = entry["type_id"]

    def describe(self, identifier):
        entry = self.resolve(identifier)
        if entry["kind"] == "PTR":
            return self.describe(entry["type_id"]) + "*"
        return entry.get("name", "") or entry["kind"]

    def function(self, name):
        functions = [t for t in self.types.values()
                     if t["kind"] == "FUNC" and t["name"] == name]
        if len(functions) != 1:
            raise ValueError(f"{name}: expected one BTF function, found {len(functions)}")
        proto = self.resolve(functions[0]["type_id"])
        if proto["kind"] != "FUNC_PROTO":
            raise ValueError(f"{name}: missing FUNC_PROTO")
        return [{"name": p["name"], "position": i + 1,
                 "type": self.describe(p["type_id"])}
                for i, p in enumerate(proto.get("params", []))]


def read_btf(names):
    root = Path("/sys/kernel/btf")
    base = BTF(json.loads(command(
        ["bpftool", "-j", "btf", "dump", "file", str(root / "vmlinux"), "format", "raw"]))["types"])
    available = Path("/sys/kernel/tracing/available_filter_functions").read_text()
    modules = {}
    for line in available.splitlines():
        fields = line.split()
        if fields and fields[0] in names:
            modules.setdefault(fields[0], set()).add(
                fields[1].strip("[]") if len(fields) > 1 else "vmlinux")
    catalogs = {"vmlinux": base}
    result = {}
    for name in names:
        owners = modules.get(name, set())
        if len(owners) != 1:
            raise ValueError(f"{name}: missing or ambiguous traceable function: {sorted(owners)}")
        owner = next(iter(owners))
        if owner not in catalogs:
            data = json.loads(command(["bpftool", "-j", "-B", str(root / "vmlinux"),
                                       "btf", "dump", "file", str(root / owner),
                                       "format", "raw"]))
            catalogs[owner] = BTF(data["types"], base)
        result[name] = {"module": owner, "parameters": catalogs[owner].function(name)}
    return result


def rule_spec(value):
    name, separator, selectors = value.partition(":")
    if not SYMBOL.fullmatch(name):
        raise ValueError(f"invalid function name: {name!r}")
    chosen = {}
    if separator:
        for pair in selectors.split(","):
            key, equals, target = pair.partition("=")
            if key not in ("skb", "parent", "child") or not equals or \
                    not re.fullmatch(r"[A-Za-z_]\w*", target) or key in chosen:
                raise ValueError("only :skb=NAME or :parent=NAME,child=NAME selectors are supported; "
                                 "Boolean conditions remain deferred")
            chosen[key] = target
    return name, chosen


def requested_rules(args):
    specs = []
    seen = {}
    for role in ROLES:
        values = getattr(args, role)
        if role == "kclone":
            values = (values if values is not None else ["__skb_clone"]) if args.track_clone else []
        elif role == "kfree":
            values = values if values is not None else ["skb_release_head_state", "kfree_skbmem"]
            if values == ["none"]:
                values = []
        for value in values or []:
            name, selectors = rule_spec(value)
            item = {"function": name, "role": role, "selectors": selectors}
            if name in seen:
                if seen[name] != item:
                    raise ValueError(f"{name}: conflicting rules; conditional multi-action rules "
                                     "are deferred with the predicate language")
                continue
            seen[name] = item
            specs.append(item)
    return specs


def bind_rules(specs, signatures):
    bound = []
    for number, spec in enumerate(specs, 1):
        item = dict(spec, id=number, **signatures[spec["function"]])
        parameters = item["parameters"]
        skbs = [p for p in parameters if p["type"] == "sk_buff*"]
        selectors = item["selectors"]
        if not skbs:
            raise ValueError(f"{item['function']}: no direct sk_buff* parameter; "
                             "SKB-less functions and sk_buff** need another tracing program")
        if item["role"] == "kclone":
            if selectors and set(selectors) != {"parent", "child"}:
                raise ValueError("clone selectors must specify parent and child")
            names = {p["name"]: p for p in skbs}
            if not selectors:
                pairs = [("skb", "n"), ("parent", "child"), ("old", "new"), ("skb", "nskb")]
                matches = [(a, b) for a, b in pairs if a in names and b in names]
                if len(matches) != 1:
                    raise ValueError(f"{item['function']}: ambiguous clone roles; "
                                     "specify :parent=NAME,child=NAME")
                selectors = dict(zip(("parent", "child"), matches[0]))
            if any(name not in names for name in selectors.values()) or \
                    selectors["parent"] == selectors["child"]:
                raise ValueError(f"{item['function']}: clone roles must be distinct direct SKBs")
            item["skb"] = names[selectors["parent"]]
            item["child"] = names[selectors["child"]]
            item["aux"] = "clone"
        else:
            if selectors and set(selectors) != {"skb"}:
                raise ValueError("non-clone rules only accept :skb=NAME")
            candidates = ([p for p in skbs if p["name"] == selectors["skb"]] if selectors
                          else skbs if len(skbs) == 1
                          else [p for p in skbs if p["name"] == "skb"])
            if len(candidates) != 1:
                raise ValueError(f"{item['function']}: ambiguous SKB; specify :skb=NAME")
            item["skb"] = candidates[0]
            adapters = {"nf_hook_state*": "netfilter", "neighbour*": "neighbor",
                        "skb_drop_reason": "reason"}
            extras = [dict(p, adapter=adapters[p["type"]]) for p in parameters
                      if p["type"] in adapters]
            if len(extras) > 1:
                raise ValueError(f"{item['function']}: multiple auxiliary payloads do not fit "
                                 "the small union; add an explicit extractor")
            item["aux"] = extras[0]["adapter"] if extras else "none"
            if extras:
                item["extra"] = extras[0]
        used = [item["skb"]] + ([item["child"]] if "child" in item else []) + \
               ([item["extra"]] if "extra" in item else [])
        if any(p["position"] > 5 for p in used):
            raise ValueError(f"{item['function']}: extraction currently supports register arguments 1-5")
        used_positions = {p["position"] for p in used}
        item["unrecorded_parameters"] = [p for p in parameters if p["position"] not in used_positions]
        bound.append(item)
    return bound


bpf_text = r"""
#include <uapi/linux/ptrace.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/if_ether.h>
#include <linux/netfilter.h>
#include <net/net_namespace.h>
#include <net/neighbour.h>
#include <net/sock.h>
#include <bcc/proto.h>

#define MAX_ALIASES 8
enum { ADMITTED, REPORTS, TIMEOUTS, SHUTDOWNS, OMITTED, DETACHED, CLONES,
       RECORD_FULL, ALIAS_FAILED, ALIAS_OVERFLOW, STAGE_OVERFLOW, BUSY,
       SUBMIT_FAILED, READ_FAILED, STALE_ALIAS, COUNTER_COUNT };
enum { FILTER=1, TRACK, CLONE, OMIT, FREE, REPORT };
struct l2_data { u8 src[6], dst[6]; u16 protocol, vlan_proto, vlan_tci; };
struct l3_data {
    u8 src[16], dst[16];
    u32 flow;
    u16 length, id, frag, checksum;
    u8 version, protocol, ttl, tos;
};
union l4_data {
    struct { u16 src, dst, length, checksum; } udp;
    struct { u16 src, dst; u32 seq, ack; u16 flags, window, checksum, urgent; } tcp;
};
union auxiliary {
    struct { u8 hook, pf; } nf;
    struct { u32 queued_bytes; u8 state; } neigh;
    u32 reason;
    u64 child;
};
struct stage {
    u64 ns, skb;
    u32 netns, ifindex;
    u16 probe, action;
    struct l2_data l2;
    struct l3_data l3;
    union l4_data l4;
    union auxiliary aux;
};
struct record {
    /* busy: 0 live, 1 recording, 2 terminal transition already claimed. */
    /* A freed SKB address can be reused while its old group awaits timeout. */
    u64 cookie, first_ns, busy;
    u32 done, count, truncated, flush;
    u64 aliases[MAX_ALIASES];
    struct stage stages[MAX_STAGES];
};
struct request { u64 cookie; u32 force, pad; };
BPF_HASH(records, u64, struct record, MAX_RECORDS);
BPF_HASH(aliases, u64, u64, MAX_RECORDS * MAX_ALIASES);
BPF_ARRAY(blank_record, struct record, 1);
BPF_PERCPU_ARRAY(scratch, struct stage, 1);
BPF_ARRAY(sequence, u64, 1);
BPF_ARRAY(control, u32, 1);
BPF_PERCPU_ARRAY(counters, u64, COUNTER_COUNT);
BPF_PERF_OUTPUT(events);

static __always_inline void count(u32 n)
{ u64 *v=counters.lookup(&n); if (v) (*v)++; }

static __always_inline u32 netns_of(struct sk_buff *skb)
{
    struct net_device *dev=NULL; struct net *net=NULL;
    struct sock *sk=NULL; u32 inum=0;
    bpf_probe_read_kernel(&dev,sizeof(dev),&skb->dev);
    if (dev) bpf_probe_read_kernel(&net,sizeof(net),&dev->nd_net.net);
    else {
        bpf_probe_read_kernel(&sk,sizeof(sk),&skb->sk);
        if (sk) bpf_probe_read_kernel(&net,sizeof(net),&sk->__sk_common.skc_net.net);
    }
    if (net) bpf_probe_read_kernel(&inum,sizeof(inum),&net->ns.inum);
    return inum;
}

/* Return IP/transport admission bits only; no per-layer flags enter the stage. */
static __always_inline u32 capture_skb(struct sk_buff *skb, struct stage *s)
{
    __builtin_memset(s,0,sizeof(*s));
    s->ns=bpf_ktime_get_ns(); s->skb=(u64)skb; s->netns=netns_of(skb);
    struct net_device *dev=NULL; unsigned char *head=NULL;
    u16 mac=0, network=0; u32 tail=0;
    if (bpf_probe_read_kernel(&dev,sizeof(dev),&skb->dev) ||
        bpf_probe_read_kernel(&head,sizeof(head),&skb->head) ||
        bpf_probe_read_kernel(&mac,2,&skb->mac_header) ||
        bpf_probe_read_kernel(&network,2,&skb->network_header) ||
        bpf_probe_read_kernel(&tail,4,&skb->tail)) {
        count(READ_FAILED); return 0;
    }
    if (dev) bpf_probe_read_kernel(&s->ifindex,4,&dev->ifindex);
    if (!head) return 0;
    if (mac!=0xffff && (u32)mac+14<=tail && (u32)mac+14<=network) {
        struct ethhdr eth={};
        if (bpf_probe_read_kernel(&eth,sizeof(eth),head+mac)) {
            count(READ_FAILED);
        } else {
            __builtin_memcpy(s->l2.src,eth.h_source,6);
            __builtin_memcpy(s->l2.dst,eth.h_dest,6);
            s->l2.protocol=eth.h_proto;
            bpf_probe_read_kernel(&s->l2.vlan_proto,2,&skb->vlan_proto);
            bpf_probe_read_kernel(&s->l2.vlan_tci,2,&skb->vlan_tci);
        }
    }
    if (network==0xffff) return 0;
    if ((u32)network+1>tail) return 0;
    u8 version=0;
    if (bpf_probe_read_kernel(&version,1,head+network)) {
        count(READ_FAILED); return 0;
    }
    u32 transport=0, end=tail, copied=0; u8 protocol=0;
    if ((version>>4)==4) {
        struct iphdr ip={};
        if ((u32)network+sizeof(ip)>tail) return 0;
        if (bpf_probe_read_kernel(&ip,sizeof(ip),head+network)) {
            count(READ_FAILED); return 0;
        }
        __builtin_memcpy(s->l3.src,&ip.saddr,4);
        __builtin_memcpy(s->l3.dst,&ip.daddr,4);
        s->l3.version=4; s->l3.length=ip.tot_len; s->l3.id=ip.id;
        s->l3.frag=ip.frag_off; s->l3.checksum=ip.check;
        s->l3.ttl=ip.ttl; s->l3.tos=ip.tos;
        protocol=ip.protocol; s->l3.protocol=protocol;
        if (ip.ihl<5) return 0;
        copied=1;
        if (bpf_ntohs(ip.frag_off)&0x1fff) return copied;
        transport=network+ip.ihl*4;
        /* Output-entry hooks can precede initialization of the IP length. */
        if (ip.tot_len && network+bpf_ntohs(ip.tot_len)<end)
            end=network+bpf_ntohs(ip.tot_len);
    } else if ((version>>4)==6) {
        struct ipv6hdr ip={};
        if ((u32)network+sizeof(ip)>tail) return 0;
        if (bpf_probe_read_kernel(&ip,sizeof(ip),head+network)) {
            count(READ_FAILED); return 0;
        }
        __builtin_memcpy(s->l3.src,&ip.saddr,16);
        __builtin_memcpy(s->l3.dst,&ip.daddr,16);
        s->l3.version=6; s->l3.length=ip.payload_len; s->l3.ttl=ip.hop_limit;
        s->l3.flow=bpf_ntohl(*(u32 *)&ip)&0x0fffffff;
        s->l3.tos=s->l3.flow>>20; copied=1;
        protocol=ip.nexthdr; transport=network+40;
        if (ip.payload_len && network+40+bpf_ntohs(ip.payload_len)<end)
            end=network+40+bpf_ntohs(ip.payload_len);
#pragma unroll
        for (int i=0; i<8; i++) {
            if (protocol==0 || protocol==43 || protocol==60 || protocol==51 || protocol==44) {
                u8 ext[4]={};
                if (transport+4>end) return copied;
                if (bpf_probe_read_kernel(ext,4,head+transport)) {
                    count(READ_FAILED); return copied;
                }
                u32 n=protocol==44 ? 8 : protocol==51 ? ((u32)ext[1]+2)*4 :
                                                            ((u32)ext[1]+1)*8;
                if (protocol==44) {
                    __builtin_memcpy(&s->l3.frag,ext+2,2);
                    if (bpf_ntohs(s->l3.frag)&0xfff8) {
                        s->l3.protocol=ext[0]; return copied;
                    }
                }
                protocol=ext[0]; transport+=n;
            }
        }
        s->l3.protocol=protocol;
    } else return 0;
    if (protocol==17) {
        struct udphdr udp={};
        if (transport+8>end) return copied;
        if (bpf_probe_read_kernel(&udp,8,head+transport)) {
            count(READ_FAILED); return copied;
        }
        __builtin_memcpy(&s->l4.udp,&udp,8);
        u32 length=bpf_ntohs(udp.len);
        if (length<8) return copied;
    } else if (protocol==6) {
        struct tcphdr tcp={};
        if (transport+20>end) return copied;
        if (bpf_probe_read_kernel(&tcp,20,head+transport)) {
            count(READ_FAILED); return copied;
        }
        __builtin_memcpy(&s->l4.tcp,&tcp,20);
        if (tcp.doff<5) return copied;
    } else return copied;
    return copied|2;
}

static __always_inline int matches(struct stage *s,u32 copied)
{
#ifdef SOURCE_NETNS
    if (s->netns!=SOURCE_NETNS) return 0;
#endif
#ifdef DEST_VERSION
    if (!(copied&1) || s->l3.version!=DEST_VERSION) return 0;
    u8 expected[16]=DEST_BYTES;
#pragma unroll
    for (int i=0; i<16; i++) if (s->l3.dst[i]!=expected[i]) return 0;
#endif
#ifdef DEST_PROTO
    if (!(copied&1) || s->l3.protocol!=DEST_PROTO) return 0;
#endif
#ifdef DEST_PORT
    if (!(copied&2) || s->l4.udp.dst!=bpf_htons(DEST_PORT)) return 0;
#endif
    return 1;
}

static __always_inline int lock_record(struct record *r,u16 action)
{
    u64 previous=__sync_val_compare_and_swap(&r->busy,0,1);
    if (previous) {
        if (previous==1 || action==FILTER) count(BUSY);
        return 0;
    }
    if (r->done) { __sync_lock_test_and_set(&r->busy,0); return 0; }
    return 1;
}
static __always_inline void erase_alias(u64 pointer,u64 cookie)
{
    u64 *v=aliases.lookup(&pointer);
    if (v && *v==cookie) aliases.delete(&pointer);
}
static __always_inline void finish(void *ctx,struct record *r,u32 flush)
{
    __sync_lock_test_and_set(&r->busy,2);
    r->done=1; r->flush=flush; u64 cookie=r->cookie;
    if (flush) {
        if (events.perf_submit(ctx,r,sizeof(*r))) count(SUBMIT_FAILED);
        count(flush==1 ? REPORTS : flush==2 ? TIMEOUTS : SHUTDOWNS);
    } else count(OMITTED);
#pragma unroll
    for (int i=0; i<MAX_ALIASES; i++) {
        u64 pointer=r->aliases[i];
        if (pointer) erase_alias(pointer,cookie);
    }
    records.delete(&cookie);
}
static __always_inline void append(struct record *r,struct stage *s)
{
    u64 n=r->count;
    if (n>=MAX_STAGES) { r->truncated++; count(STAGE_OVERFLOW); return; }
    /* Restate the checked bound after compiler spills without wrapping indices. */
    asm volatile("if %0 < %1 goto +1\n%0 = 0" : "+r"(n) : "i"(MAX_STAGES));
    __builtin_memcpy(&r->stages[n],s,sizeof(*s)); r->count=n+1;
}
static __always_inline int handle(struct pt_regs *ctx,struct sk_buff *skb,
                                  u16 probe,u16 action,u64 extra,u16 auxiliary)
{
    u32 zero=0; u32 *enabled=control.lookup(&zero);
    if (!enabled || !*enabled) return 0;
    u64 pointer=(u64)skb;
    u64 *existing=aliases.lookup(&pointer);
    u64 cookie=existing ? *existing : 0;
    struct record *r=cookie ? records.lookup(&cookie) : NULL;
    if (existing && !r) {
        u64 *live=aliases.lookup(&pointer);
        if (live && *live==cookie) count(STALE_ALIAS);
        return 0;
    }
    struct stage *s=NULL;
    int newly_admitted=0;
    if (!r) {
        if (action!=FILTER) return 0;
        s=scratch.lookup(&zero); if (!s) return 0;
        u32 copied=capture_skb(skb,s);
        if (!matches(s,copied)) return 0;
        u64 *seq=sequence.lookup(&zero);
        struct record *blank=blank_record.lookup(&zero);
        if (!seq || !blank) return 0;
        cookie=__sync_fetch_and_add(seq,1)+1;
        if (records.insert(&cookie,blank)) { count(RECORD_FULL); return 0; }
        r=records.lookup(&cookie); if (!r) return 0;
        r->cookie=cookie; r->first_ns=s->ns; r->aliases[0]=pointer;
        if (aliases.insert(&pointer,&cookie)) {
            records.delete(&cookie); count(ALIAS_FAILED); return 0;
        }
        count(ADMITTED);
        newly_admitted=1;
    }
    if (!newly_admitted && !lock_record(r,action)) return 0;
    if (action==OMIT) { finish(ctx,r,0); return 0; }
    if (!s) {
        s=scratch.lookup(&zero);
        if (!s) { __sync_lock_test_and_set(&r->busy,0); return 0; }
        capture_skb(skb,s);
    }
    s->probe=probe; s->action=action;
    if (auxiliary==1) {
        struct nf_hook_state *state=(void *)extra;
        if (bpf_probe_read_kernel(&s->aux.nf.hook,1,&state->hook)) count(READ_FAILED);
        if (bpf_probe_read_kernel(&s->aux.nf.pf,1,&state->pf)) count(READ_FAILED);
    } else if (auxiliary==2) {
        struct neighbour *neigh=(void *)extra;
        if (bpf_probe_read_kernel(&s->aux.neigh.state,1,&neigh->nud_state)) count(READ_FAILED);
        if (bpf_probe_read_kernel(&s->aux.neigh.queued_bytes,4,&neigh->arp_queue_len_bytes))
            count(READ_FAILED);
    } else if (auxiliary==3) {
        s->aux.reason=extra;
    } else if (auxiliary==4) {
        int linked=0; u64 *old=aliases.lookup(&extra);
        if (old && *old==cookie) linked=1;
        if (!linked && old) count(ALIAS_FAILED);
        else if (!linked) {
#pragma unroll
            for (int i=0; i<MAX_ALIASES; i++) {
                if (!linked && !r->aliases[i]) {
                    if (aliases.insert(&extra,&cookie)) { count(ALIAS_FAILED); linked=-1; }
                    else { r->aliases[i]=extra; linked=1; count(CLONES); }
                }
            }
            if (!linked) count(ALIAS_OVERFLOW);
        }
        s->aux.child=extra;
    }
    append(r,s);
    if (action==FREE) {
        erase_alias(pointer,cookie);
#pragma unroll
        for (int i=0; i<MAX_ALIASES; i++)
            if (r->aliases[i]==pointer) r->aliases[i]=0;
        count(DETACHED);
    }
    if (action==REPORT) finish(ctx,r,1);
    else __sync_lock_test_and_set(&r->busy,0);
    return 0;
}

int maintenance(struct __sk_buff *ctx)
{
    struct request req={};
    if (bpf_skb_load_bytes(ctx,0,&req,sizeof(req))) return -1;
    struct record *r=records.lookup(&req.cookie);
    if (!r || !r->first_ns) return 0;
    if (!req.force && bpf_ktime_get_ns()-r->first_ns<TIMEOUT_NS) return 0;
    /* A losing maintenance request is retried, not a lost observation. */
    if (__sync_val_compare_and_swap(&r->busy,0,2)) return 0;
    finish(ctx,r,req.force ? 3 : 2);
    return 1;
}
"""


def build_program(args, bindings):
    defines = {"MAX_RECORDS": args.max_records, "MAX_STAGES": args.max_stages,
               "TIMEOUT_NS": f"{int(args.timeout * 1e9)}ULL"}
    if args.dst_ip is not None:
        address = args.dst_ip.packed.ljust(16, b"\0")
        defines.update(DEST_VERSION=args.dst_ip.version,
                       DEST_BYTES="{" + ",".join(map(str, address)) + "}")
    for name, value in (("SOURCE_NETNS", args.source_netns),
                        ("DEST_PROTO", args.l4_proto), ("DEST_PORT", args.dst_port)):
        if value is not None:
            defines[name] = value
    wrappers = []
    for item in bindings:
        def argument(parameter):
            return f"PT_REGS_PARM{parameter['position']}(ctx)"
        extra = argument(item["child"]) if "child" in item else \
            argument(item["extra"]) if "extra" in item else "0"
        aux = {"none": 0, "netfilter": 1, "neighbor": 2, "reason": 3, "clone": 4}[item["aux"]]
        wrappers.append(
            f"int probe_{item['id']}(struct pt_regs *ctx) {{ return handle(ctx,"
            f"(struct sk_buff *){argument(item['skb'])},{item['id']},"
            f"{ROLES[item['role']]},(u64){extra},{aux}); }}")
    return "\n".join(f"#define {key} {value}" for key, value in defines.items()) + \
        "\n" + bpf_text + "\n" + "\n".join(wrappers) + "\n"


def positive(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be finite and positive")
    return number


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    role_help = {
        "kfilter": "Admit matching SKBs and observe existing groups (repeatable, required)",
        "ktrack": "Observe only existing groups; do not admit or re-filter (repeatable)",
        "kclone": "Link child to tracked parent; replaces default __skb_clone (repeatable)",
        "komit": "Discard the whole tracked group without output (repeatable)",
        "kfree": "Observe and detach one alias; defaults: skb_release_head_state, "
                 "kfree_skbmem; use none to disable (repeatable)",
        "kreport": "Observe, emit and retire the whole tracked group (repeatable)",
    }
    for name, help_text in role_help.items():
        parser.add_argument("--" + name, action="append", required=name == "kfilter",
                            metavar="FUNCTION", help=help_text)
    toggle = parser.add_mutually_exclusive_group()
    toggle.add_argument("--track-clone", dest="track_clone", action="store_true", default=True,
                        help="Enable clone alias tracking (default)")
    toggle.add_argument("--no-track-clone", dest="track_clone", action="store_false",
                        help="Disable clone alias tracking; independent --ktrack rules still run")
    parser.add_argument("--dst-ip", type=ipaddress.ip_address,
                        help="Optional destination IPv4/IPv6 address; omitted means any")
    parser.add_argument("--dst-port", type=int,
                        help="Optional destination port, 1..65535; TCP/UDP if protocol omitted")
    parser.add_argument("--l4-proto",
                        help="Optional IP protocol: tcp, udp or 0..255; omitted means any")
    parser.add_argument("--source-netns", type=int,
                        help="Restrict new admissions to this network-namespace inode")
    parser.add_argument("duration", type=int, nargs="?",
                        help="Capture duration in positive whole seconds; omit to run until Ctrl-C")
    parser.add_argument("--timeout", type=positive, default=2,
                        help="Report unfinished groups this many seconds after admission "
                             "(default: %(default)s)")
    parser.add_argument("--sweep-interval", type=positive, default=0.25,
                        help="Seconds between timeout scans (default: %(default)s)")
    parser.add_argument("--max-records", type=int, default=16384,
                        help="Maximum concurrent trace groups, 1..65536 (default: %(default)s)")
    parser.add_argument("--max-stages", type=int, default=12,
                        help="Maximum observations stored per group, 1..128 (default: %(default)s)")
    parser.add_argument("--perf-pages", type=int, default=128,
                        help="Perf buffer pages per CPU, a power of two (default: %(default)s)")
    parser.add_argument("--json", action="store_true",
                        help="Print JSON Lines instead of readable ledgers; diagnostics use stderr")
    parser.add_argument("--ebpf", action="store_true",
                        help="Print generated BPF C and exit without attaching; needs bpftool/BTF")
    args = parser.parse_args(argv)
    try:
        if args.duration is not None and args.duration <= 0:
            raise ValueError("duration must be positive whole seconds; omit to run until Ctrl-C")
        if args.l4_proto is not None:
            args.l4_proto = {"tcp": 6, "udp": 17}.get(args.l4_proto.lower(), args.l4_proto)
            args.l4_proto = int(args.l4_proto)
            if not 0 <= args.l4_proto <= 255:
                raise ValueError("protocol must be tcp, udp or 0..255")
        if args.dst_port is not None and (not 1 <= args.dst_port <= 65535 or
                                         args.l4_proto not in (None, 6, 17)):
            raise ValueError("destination port requires 1..65535 and, if specified, TCP/UDP")
        if args.source_netns is not None and not 1 <= args.source_netns <= 0xffffffff:
            raise ValueError("source netns must be 1..4294967295")
        if not 1 <= args.max_records <= 65536 or not 1 <= args.max_stages <= 128:
            raise ValueError("max-records must be 1..65536; max-stages 1..128")
        if args.perf_pages < 1 or args.perf_pages & (args.perf_pages - 1):
            raise ValueError("perf-pages must be a positive power of two")
        requested_rules(args)
    except ValueError as exc:
        parser.error(str(exc))
    return args


def read_event(leaf, data, size):
    expected = ct.sizeof(leaf)
    if not expected <= size <= expected + 7:
        raise RuntimeError(f"perf record size {size}; expected {expected} plus alignment padding")
    return leaf.from_buffer_copy(ct.string_at(data, expected))


def decode_record(record, bindings):
    probes = {item["id"]: item for item in bindings}
    if record.flush not in FLUSH_REASONS:
        raise ValueError(f"unknown flush reason {record.flush}")
    if record.count > len(record.stages):
        raise ValueError("record exceeds stage capacity")
    entries = []
    for stage in record.stages[:record.count]:
        if stage.probe not in probes or stage.action not in ROLE_NAMES:
            raise ValueError("unknown probe/action in record")
        rule = probes[stage.probe]
        entry = {"probe": rule["function"], "action": ROLE_NAMES[stage.action],
                 "skb": hex(stage.skb), "monotonic_ns": stage.ns,
                 "us": round((stage.ns - record.first_ns) / 1000, 3),
                 "netns": stage.netns, "ifindex": stage.ifindex}
        entry["l2"] = {"src": bytes(stage.l2.src).hex(":"),
                       "dst": bytes(stage.l2.dst).hex(":"),
                       "ethertype": socket.ntohs(stage.l2.protocol),
                       "vlan_proto": socket.ntohs(stage.l2.vlan_proto),
                       "vlan_tci": stage.l2.vlan_tci}
        ip = stage.l3
        family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
        n = 16 if ip.version == 6 else 4
        entry["l3"] = {"version": ip.version,
                       "src": socket.inet_ntop(family, bytes(ip.src)[:n]),
                       "dst": socket.inet_ntop(family, bytes(ip.dst)[:n]),
                       "protocol": ip.protocol, "length": socket.ntohs(ip.length),
                       "ttl": ip.ttl, "tos": ip.tos, "frag": socket.ntohs(ip.frag)}
        if ip.version == 6:
            entry["l3"]["flow_label"] = ip.flow & 0xfffff
        else:
            entry["l3"].update(id=socket.ntohs(ip.id), checksum=socket.ntohs(ip.checksum))
        l4 = stage.l4.udp if ip.protocol == 17 else stage.l4.tcp
        entry["l4"] = {name: socket.ntohs(getattr(l4, name))
                       for name in ("src", "dst", "checksum")}
        if ip.protocol == 17:
            entry["l4"]["length"] = socket.ntohs(l4.length)
        else:
            entry["l4"].update(seq=socket.ntohl(l4.seq), ack=socket.ntohl(l4.ack),
                               flags=socket.ntohs(l4.flags) & 0x1ff,
                               header_length=(socket.ntohs(l4.flags) >> 12) * 4,
                               window=socket.ntohs(l4.window),
                               urgent=socket.ntohs(l4.urgent))
        if rule["aux"] != "none":
            if rule["aux"] == "netfilter":
                entry["parameters"] = {"hook": stage.aux.nf.hook, "pf": stage.aux.nf.pf}
            elif rule["aux"] == "neighbor":
                entry["parameters"] = {"nud_state": stage.aux.neigh.state,
                                       "queued_bytes": stage.aux.neigh.queued_bytes}
            elif rule["aux"] == "reason":
                entry["parameters"] = {"reason": stage.aux.reason}
            else:
                entry["parameters"] = {"parent_skb": hex(stage.skb),
                                       "child_skb": hex(stage.aux.child)}
        entries.append(entry)
    return {"trace_id": record.cookie, "first_monotonic_ns": record.first_ns,
            "flush_reason": FLUSH_REASONS[record.flush],
            "truncated": record.truncated, "entries": entries}


def format_record(record, clock_offset_ns):
    stamp = datetime.fromtimestamp((record["first_monotonic_ns"] + clock_offset_ns) / 1e9)
    row = "  {:>12} {:<25} {:<7} {:<18} {:>10} {:>7}  {}"
    lines = [f"{stamp:%H:%M:%S.%f} trace={record['trace_id']} "
             f"flush={record['flush_reason']} entries={len(record['entries'])} "
             f"truncated={record['truncated']}",
             row.format("DELTA_US", "KPROBE", "ACTION", "SKB", "NETNS", "IFINDEX", "SNAPSHOT")]
    for entry in record["entries"]:
        details = []
        for group in ("l2", "l3", "l4", "parameters"):
            if group in entry:
                details.append(group + "[" + " ".join(
                    f"{key}={value}" for key, value in entry[group].items()) + "]")
        lines.append(row.format(f"+{entry['us']:.3f}", entry["probe"], entry["action"],
                                entry["skb"], entry["netns"], entry["ifindex"], " ".join(details)))
    return "\n".join(lines) + "\n\n"


class TestRunOptions(ct.Structure):
    _fields_ = [("sz", ct.c_size_t), ("data_in", ct.c_void_p), ("data_out", ct.c_void_p),
                ("data_size_in", ct.c_uint32), ("data_size_out", ct.c_uint32),
                ("ctx_in", ct.c_void_p), ("ctx_out", ct.c_void_p),
                ("ctx_size_in", ct.c_uint32), ("ctx_size_out", ct.c_uint32),
                ("retval", ct.c_uint32), ("repeat", ct.c_int), ("duration", ct.c_uint32),
                ("flags", ct.c_uint32), ("cpu", ct.c_uint32), ("batch_size", ct.c_uint32)]


class Maintenance:
    def __init__(self, fd):
        self.fd = fd
        self.lib = ct.CDLL("libbpf.so.1", use_errno=True)
        self.run = self.lib.bpf_prog_test_run_opts
        self.run.argtypes = [ct.c_int, ct.POINTER(TestRunOptions)]
        self.run.restype = ct.c_int

    def __call__(self, cookie, force=False):
        # Test-run removes Ethernet framing before invoking a socket filter.
        wire = bytes(14) + struct.pack("=QII", cookie, int(force), 0)
        payload = ct.create_string_buffer(wire)
        options = TestRunOptions(sz=ct.sizeof(TestRunOptions), data_in=ct.addressof(payload),
                                 data_size_in=len(wire), repeat=1)
        result = self.run(self.fd, ct.byref(options))
        if result:
            raise OSError(ct.get_errno(), "BPF maintenance test-run failed")
        if options.retval not in (0, 1):
            raise RuntimeError(f"BPF maintenance rejected its control input: {options.retval}")
        return options.retval


def print_summary(status, as_json):
    text = json.dumps(status, separators=(",", ":")) if as_json else \
        f"{status['state']}: written={status['records_written']} " \
        f"flushes={status['flush_counts']} errors={status.get('collection_errors', {})}" \
        f" error={status.get('error', '')}"
    if not as_json and status["state"] == "interrupted":
        text += f" discarded_samples={status['records_discarded_on_interrupt']}" \
                f" unfinished_groups={status.get('unfinished_records_on_interrupt', 'unknown')}"
    print("SUMMARY " + text, file=sys.stderr, flush=True)


def write_stdout(text):
    # BufferedIO can retry partial writes inside C before Python handles SIGINT.
    pending = memoryview(text.encode())
    fd = sys.stdout.fileno()
    while pending:
        written = os.write(fd, pending)
        if not written:
            raise OSError("stdout write made no progress")
        pending = pending[written:]


def main(argv=None):
    args = parse_args(argv)
    status = {"state": "starting", "pid": os.getpid(),
              "kernel": os.uname().release, "records_written": 0, "perf_lost": 0,
              "flush_counts": {}, "callback_errors": [], "output_bytes": 0,
              "records_discarded_on_interrupt": 0}
    bpf = None
    control = None
    attached = []
    stopped = False
    cancelled = False

    def cancel():
        nonlocal stopped, cancelled
        if cancelled:
            return
        stopped = cancelled = True
        if control is not None:
            control[ct.c_int(0)] = ct.c_uint(0)

    def stop(signum, _frame):
        nonlocal stopped
        stopped = True
        if signum == signal.SIGINT:
            cancel()
            raise KeyboardInterrupt

    previous = {}
    try:
        specs = requested_rules(args)
        bindings = bind_rules(specs, read_btf({item["function"] for item in specs}))
        program = build_program(args, bindings)
        if args.ebpf:
            print(program)
            return 0
        if os.geteuid() != 0 or os.stat("/proc/self/ns/net").st_ino != \
                os.stat("/proc/1/ns/net").st_ino:
            raise RuntimeError("run as root in the host PID/network namespaces")
        previous = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)}
        from bcc import BPF
        bpf = BPF(text=program)
        control = bpf["control"]
        blank = bpf["blank_record"].Leaf()
        blank.busy = 1
        bpf["blank_record"][ct.c_int(0)] = blank
        maintain = Maintenance(bpf.load_func("maintenance", BPF.SOCKET_FILTER).fd)
        records = bpf["records"]
        offset = time.time_ns() - time.monotonic_ns()

        def receive(_cpu, data, size):
            if cancelled:
                status["records_discarded_on_interrupt"] += 1
                return
            try:
                record = read_event(records.Leaf, data, size)
                decoded = decode_record(record, bindings)
                text = json.dumps(decoded, separators=(",", ":")) + "\n" if args.json else \
                    format_record(decoded, offset)
                write_stdout(text)
                status["records_written"] += 1
                status["output_bytes"] += len(text)
                reason = decoded["flush_reason"]
                status["flush_counts"][reason] = status["flush_counts"].get(reason, 0) + 1
            except KeyboardInterrupt:
                cancel()
                status["records_discarded_on_interrupt"] += 1
            except Exception as exc:
                if len(status["callback_errors"]) < 5:
                    status["callback_errors"].append(str(exc))

        def lost(_cpu, number):
            status["perf_lost"] += number

        def sweep(force=False):
            # Userspace only nominates cookies; the BPF program owns every transition.
            for key in list(islice(iter(records), args.max_records)):
                maintain(key.value, force)

        bpf["events"].open_perf_buffer(receive, page_cnt=args.perf_pages, lost_cb=lost)
        for item in bindings:
            bpf.attach_kprobe(event=item["function"], fn_name=f"probe_{item['id']}")
            attached.append(item["function"])
        status.update(bindings=bindings, source_netns=args.source_netns,
                      filter={"dst_ip": str(args.dst_ip) if args.dst_ip is not None else None,
                              "dst_port": args.dst_port,
                              "l4_proto": args.l4_proto}, track_clone=args.track_clone,
                      stage_bytes=ct.sizeof(records.Leaf().stages[0]),
                      record_bytes=ct.sizeof(records.Leaf),
                      limits={"max_records": args.max_records, "max_stages": args.max_stages,
                              "perf_pages_per_cpu": args.perf_pages,
                              "duration_seconds": args.duration,
                              "timeout_seconds": args.timeout,
                              "sweep_interval_seconds": args.sweep_interval},
                      maintenance="unattached BPF socket-filter test-run; no packet socket")
        control[ct.c_int(0)] = ct.c_uint(1)
        print("READY " + json.dumps(status, separators=(",", ":")), file=sys.stderr, flush=True)
        started = time.monotonic()
        next_sweep = started + args.sweep_interval
        try:
            while not stopped and (args.duration is None or
                                   time.monotonic() - started < args.duration):
                bpf.perf_buffer_poll(timeout=50)
                if stopped:
                    break
                if status["callback_errors"]:
                    raise RuntimeError("record callback failed")
                if time.monotonic() >= next_sweep:
                    sweep()
                    sys.stdout.flush()
                    next_sweep = time.monotonic() + args.sweep_interval
        except KeyboardInterrupt:
            cancel()
        control[ct.c_int(0)] = ct.c_uint(0)
        for name in reversed(attached):
            bpf.detach_kprobe(event=name)
        attached.clear()
        if cancelled:
            bpf.perf_buffer_poll(timeout=0)
        else:
            for _ in range(3):
                bpf.perf_buffer_poll(timeout=10)
            sweep(force=True)
            for _ in range(3):
                bpf.perf_buffer_poll(timeout=10)
            sys.stdout.flush()
        status["counters"] = {
            name: sum(int(value) for value in bpf["counters"][ct.c_int(i)])
            for i, name in enumerate(COUNTERS)}
        status["remaining"] = {name: len(bpf[name]) for name in ("records", "aliases")}
        errors = {name: status["counters"][name] for name in ERROR_COUNTERS
                  if status["counters"][name]}
        expected = sum(status["counters"][name] for name in ("reports", "timeouts", "shutdowns"))
        status["missing_records"] = expected - status["records_written"]
        unexplained = status["missing_records"] - status["records_discarded_on_interrupt"]
        if unexplained and not status["counters"]["submit_failed"] and not status["perf_lost"]:
            errors["record_accounting"] = unexplained
        if status["counters"]["admitted"] != expected + status["counters"]["omitted"] + \
                status["remaining"]["records"]:
            errors["lifecycle_accounting"] = 1
        status["collection_errors"] = errors
        status["state"] = "incomplete" if errors or status["perf_lost"] or \
            status["callback_errors"] or any(status["remaining"].values()) else "complete"
        if cancelled:
            status.update(state="interrupted",
                          unfinished_records_on_interrupt=status["remaining"]["records"])
    except KeyboardInterrupt:
        cancel()
        status["state"] = "interrupted"
    except Exception as exc:
        status.update(state="failed", error=str(exc))
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
    finally:
        control = None
        if bpf is not None:
            bpf.cleanup()
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    print_summary(status, args.json)
    return {"complete": 0, "incomplete": 2, "failed": 1, "interrupted": 130}[status["state"]]


if __name__ == "__main__":
    sys.exit(main())
