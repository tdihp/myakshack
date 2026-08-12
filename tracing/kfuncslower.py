#!/usr/bin/python3
# -*- coding: utf-8 -*-

"""
Script for identifying the root cause of slow kernel function calls.

It:

* Traces a non-recursive kernel function with kprobe/kretprobe
* Accounts on-CPU, sleeping, wakeup-to-scheduled, and preempted time
* Aggregates sleep-stack to waker-stack pairs in the kernel
* Collects voluntary/involuntary switch counts
* Supports optional perf sampling

EXAMPLES

* Capture all __x64_sys_fdatasync calls for 10 seconds and show calls slower
  than 10ms
$ python3 kfuncslower.py -m 10000 __x64_sys_fdatasync 10

* Capture a given process indefinitely with the default 1ms threshold
$ python3 kfuncslower.py -p 12345 __x64_sys_fdatasync

* Retain up to 32 sleep-to-waker stack pairs per call
$ python3 kfuncslower.py --max-offcpu-slots 32 -p 12345 __x64_sys_fdatasync

* Retain pair details only for sleeps of at least 1ms
$ python3 kfuncslower.py --max-offcpu-slots 16 --min-sleep 1000 \\
    -p 12345 __x64_sys_fdatasync

* Sample active calls at 99Hz and retain at most four samples
$ python3 kfuncslower.py -f 99 --max-samples 4 -p 12345 __x64_sys_fdatasync

CHANGELOG

2026-08-12 Added generic kernel-function latency and scheduler accounting

Copyright (c) 2026, Ping He.
License: MIT
"""

import argparse
import ctypes as ct
from datetime import datetime
import math
import re
import sys
import threading
import time

try:
    from bcc import BPF, PerfType, PerfSWConfig
except ImportError:
    BPF = None
    PerfType = None
    PerfSWConfig = None


SLEEP_STACK_TAIL_SYMBOLS = frozenset({
    '__schedule',
    '__traceiter_sched_switch',
    'schedule',
})

WAKER_STACK_TAIL_SYMBOLS = frozenset({
    '__ttwu_queue_wakelist',
    '__wake_up',
    '__wake_up_common',
    '__wake_up_common_lock',
    '__wake_up_locked',
    '__wake_up_locked_key',
    'default_wake_function',
    'sched_ttwu_pending',
    '__traceiter_sched_wakeup',
    '__traceiter_sched_wakeup_new',
    'try_to_wake_up',
    'ttwu_do_activate',
    'ttwu_do_wakeup',
    'ttwu_queue',
    'ttwu_queue_wakelist',
    'autoremove_wake_function',
    'wake_bit_function',
    'wake_page_function',
    'wake_up_process',
    'wake_up_state',
    'woken_wake_function',
})

HEADLINE_FORMAT = (
    '{timestamp:<15} {comm:<20.20} {task:>15} {latency:>8} {switches:>3} '
    '{oncpu:>8} {sleep:>8} {wake_run:>8} {preempt:>7} {nvcsw:>3} '
    '{nivcsw:>3} {residual:>8}'
)


bpf_text = r'''
#include <uapi/linux/ptrace.h>
#include <uapi/linux/bpf_perf_event.h>
#include <linux/sched.h>

%(EXTRA_MACROS)s

#ifdef TGID
    #define FILTER_TGID_PID if ((tgid_pid >> 32) != TGID) return 0
#else
    #define FILTER_TGID_PID
#endif /* TGID */

#define PHASE_ONCPU 0
#define PHASE_SLEEP 1
#define PHASE_WAKE_RUN 2
#define PHASE_PREEMPT 3
#define SLOT_NONE -1
#define SLOT_OVERFLOW -2

#ifdef ENABLE_STACKS
BPF_STACK_TRACE(stack_traces, STACK_STORAGE_SIZE);
#endif /* ENABLE_STACKS */

#ifdef ENABLE_SAMPLING
struct sample_t {
    int user_stack_id;
    int kernel_stack_id;
};
#endif /* ENABLE_SAMPLING */

struct offcpu_pair_t {
    u64 sleep_total_ns;
    u64 sleep_max_ns;
    u64 wake_run_total_ns;
    u64 wake_run_max_ns;
    u64 prev_state;
    u32 count;
    u32 waker_pid;
    int sleep_stack_id;
    int waker_stack_id;
    char waker_name[TASK_COMM_LEN];
};

struct state_t {
    u64 start_ns;
    u64 stop_ns;
    u64 oncpu_start_ns;
    u64 offcpu_start_ns;
    u64 wakeup_ns;
    u64 oncpu_ns;
    u64 sleep_ns;
    u64 wake_run_ns;
    u64 preempt_ns;
    u64 overflow_sleep_ns;
    u64 overflow_sleep_max_ns;
    u64 overflow_wake_run_ns;
    u64 overflow_wake_run_max_ns;
    u64 nvcsw;
    u64 nivcsw;
    u64 sleep_prev_state;
    u32 tgid;
    u32 pid;
    u32 switch_count;
    u32 pair_count;
    u32 overflow_count;
    u32 hits;
    u32 nested;
    u32 phase;
    int pending_slot;
    int sleep_stack_id;
    char comm[TASK_COMM_LEN];
#ifdef ENABLE_SAMPLING
    struct sample_t samples[MAXSAMPLES];
#endif /* ENABLE_SAMPLING */
#ifdef ENABLE_OFFCPU_DETAIL
    struct offcpu_pair_t pairs[MAXOFFCPUSLOTS];
#endif /* ENABLE_OFFCPU_DETAIL */
};

BPF_HASH(statetable, u32, struct state_t);
BPF_PERCPU_ARRAY(zero_state, struct state_t, 1);
BPF_PERF_OUTPUT(events);

#ifdef ENABLE_OFFCPU_DETAIL
static inline void update_pair_wake_run(struct state_t *state, int slot,
                                        u64 duration_ns)
{
    if (slot == SLOT_OVERFLOW) {
        state->overflow_wake_run_ns += duration_ns;
        if (duration_ns > state->overflow_wake_run_max_ns) {
            state->overflow_wake_run_max_ns = duration_ns;
        }
        return;
    }

#pragma unroll
    for (int i = 0; i < MAXOFFCPUSLOTS; i++) {
        if (slot == i) {
            struct offcpu_pair_t *pair = &state->pairs[i];
            pair->wake_run_total_ns += duration_ns;
            if (duration_ns > pair->wake_run_max_ns) {
                pair->wake_run_max_ns = duration_ns;
            }
        }
    }
}

static inline int update_sleep_pair(void *ctx, struct state_t *state,
                                    u64 duration_ns)
{
    if (duration_ns < MINSLEEP) {
        return SLOT_NONE;
    }

    int waker_stack_id = stack_traces.get_stackid(ctx, 0);
    int found = SLOT_NONE;

#pragma unroll
    for (int i = 0; i < MAXOFFCPUSLOTS; i++) {
        if (i < state->pair_count) {
            struct offcpu_pair_t *pair = &state->pairs[i];
            if (pair->sleep_stack_id == state->sleep_stack_id &&
                pair->waker_stack_id == waker_stack_id &&
                pair->prev_state == state->sleep_prev_state) {
                found = i;
            }
        }
    }

    if (found == SLOT_NONE) {
        if (state->pair_count >= MAXOFFCPUSLOTS) {
            state->overflow_count += 1;
            state->overflow_sleep_ns += duration_ns;
            if (duration_ns > state->overflow_sleep_max_ns) {
                state->overflow_sleep_max_ns = duration_ns;
            }
            return SLOT_OVERFLOW;
        }
        found = state->pair_count;
        state->pair_count += 1;
    }

#pragma unroll
    for (int i = 0; i < MAXOFFCPUSLOTS; i++) {
        if (found == i) {
            struct offcpu_pair_t *pair = &state->pairs[i];
            if (pair->count == 0) {
                pair->sleep_stack_id = state->sleep_stack_id;
                pair->waker_stack_id = waker_stack_id;
                pair->prev_state = state->sleep_prev_state;
                pair->waker_pid = bpf_get_current_pid_tgid();
                bpf_get_current_comm(&pair->waker_name,
                                     sizeof(pair->waker_name));
            }
            pair->count += 1;
            pair->sleep_total_ns += duration_ns;
            if (duration_ns > pair->sleep_max_ns) {
                pair->sleep_max_ns = duration_ns;
            }
        }
    }

    return found;
}
#endif /* ENABLE_OFFCPU_DETAIL */

#ifdef ENABLE_SAMPLING
int do_perf_event(struct bpf_perf_event_data *ctx)
{
    u64 tgid_pid = bpf_get_current_pid_tgid();
    FILTER_TGID_PID;
    u32 pid = tgid_pid;
    struct state_t *state = statetable.lookup(&pid);
    if (!state) {
        return 0;
    }
    if (state->hits < MAXSAMPLES) {
        struct sample_t *sample = &state->samples[state->hits];
        sample->user_stack_id =
            stack_traces.get_stackid(&ctx->regs, BPF_F_USER_STACK);
        sample->kernel_stack_id = stack_traces.get_stackid(&ctx->regs, 0);
    }
    state->hits += 1;
    return 0;
}
#endif /* ENABLE_SAMPLING */

TRACEPOINT_PROBE(sched, sched_wakeup)
{
    u32 pid = args->pid;
    struct state_t *state = statetable.lookup(&pid);
    if (!state || state->phase != PHASE_SLEEP) {
        return 0;
    }

    u64 now = bpf_ktime_get_ns();
    u64 duration_ns = now - state->offcpu_start_ns;
    state->sleep_ns += duration_ns;
    state->wakeup_ns = now;
#ifdef ENABLE_OFFCPU_DETAIL
    state->pending_slot = update_sleep_pair(args, state, duration_ns);
#endif /* ENABLE_OFFCPU_DETAIL */
    state->phase = PHASE_WAKE_RUN;
    return 0;
}

TRACEPOINT_PROBE(sched, sched_switch)
{
    u64 now = bpf_ktime_get_ns();
    u32 prev_pid = args->prev_pid;
    u32 next_pid = args->next_pid;

    struct state_t *state = statetable.lookup(&prev_pid);
    if (state && state->phase == PHASE_ONCPU) {
        state->oncpu_ns += now - state->oncpu_start_ns;
        state->offcpu_start_ns = now;
        state->switch_count += 1;
        state->pending_slot = SLOT_NONE;

        /*
         * sched_switch encodes preemption as TASK_REPORT_MAX. Masking the
         * report-only bit yields TASK_RUNNING on both Linux 5.15 and 6.8.
         */
        if ((args->prev_state & (TASK_REPORT_MAX - 1)) == TASK_RUNNING) {
            state->phase = PHASE_PREEMPT;
        } else {
            state->phase = PHASE_SLEEP;
            state->sleep_prev_state = args->prev_state;
#ifdef ENABLE_OFFCPU_DETAIL
            state->sleep_stack_id = stack_traces.get_stackid(args, 0);
#endif /* ENABLE_OFFCPU_DETAIL */
        }
    }

    state = statetable.lookup(&next_pid);
    if (!state) {
        return 0;
    }

    if (state->phase == PHASE_WAKE_RUN) {
        u64 duration_ns = now - state->wakeup_ns;
        state->wake_run_ns += duration_ns;
#ifdef ENABLE_OFFCPU_DETAIL
        update_pair_wake_run(state, state->pending_slot, duration_ns);
#endif /* ENABLE_OFFCPU_DETAIL */
    } else if (state->phase == PHASE_PREEMPT) {
        state->preempt_ns += now - state->offcpu_start_ns;
    } else if (state->phase == PHASE_SLEEP) {
        /*
         * Account a missed wakeup tracepoint as sleep so headline accounting
         * remains complete. No waker pair is invented for this fallback.
         */
        state->sleep_ns += now - state->offcpu_start_ns;
    }

    state->phase = PHASE_ONCPU;
    state->oncpu_start_ns = now;
    state->pending_slot = SLOT_NONE;
    return 0;
}

int trace_entry(struct pt_regs *ctx)
{
    u64 tgid_pid = bpf_get_current_pid_tgid();
    FILTER_TGID_PID;
    u32 pid = tgid_pid;
    struct state_t *existing = statetable.lookup(&pid);
    if (existing) {
        existing->nested += 1;
        return 0;
    }

    u32 zero_key = 0;
    struct state_t *zero = zero_state.lookup(&zero_key);
    if (!zero) {
        return 0;
    }
    statetable.update(&pid, zero);

    struct state_t *state = statetable.lookup(&pid);
    if (!state) {
        return 0;
    }
    state->start_ns = bpf_ktime_get_ns();
    state->oncpu_start_ns = state->start_ns;
    state->tgid = tgid_pid >> 32;
    state->pid = pid;
    state->phase = PHASE_ONCPU;
    state->pending_slot = SLOT_NONE;
    bpf_get_current_comm(&state->comm, sizeof(state->comm));

    struct task_struct *task = (void *)bpf_get_current_task();
    state->nvcsw = task->nvcsw;
    state->nivcsw = task->nivcsw;
    return 0;
}

int trace_return(struct pt_regs *ctx)
{
    u64 tgid_pid = bpf_get_current_pid_tgid();
    FILTER_TGID_PID;
    u32 pid = tgid_pid;
    struct state_t *state = statetable.lookup(&pid);
    if (!state) {
        return 0;
    }
    if (state->nested > 0) {
        state->nested -= 1;
        return 0;
    }

    u64 now = bpf_ktime_get_ns();
    state->stop_ns = now;
    if (state->phase == PHASE_ONCPU) {
        state->oncpu_ns += now - state->oncpu_start_ns;
    }

    if ((state->stop_ns - state->start_ns) >= MINLAT) {
        struct task_struct *task = (void *)bpf_get_current_task();
        state->nvcsw = task->nvcsw - state->nvcsw;
        state->nivcsw = task->nivcsw - state->nivcsw;
        events.perf_submit(ctx, state, sizeof(*state));
    }

    statetable.delete(&pid);
    return 0;
}
'''


class sample_t(ct.Structure):
    _fields_ = [
        ('user_stack_id', ct.c_int),
        ('kernel_stack_id', ct.c_int),
    ]


class offcpu_pair_t(ct.Structure):
    _fields_ = [
        ('sleep_total_ns', ct.c_uint64),
        ('sleep_max_ns', ct.c_uint64),
        ('wake_run_total_ns', ct.c_uint64),
        ('wake_run_max_ns', ct.c_uint64),
        ('prev_state', ct.c_uint64),
        ('count', ct.c_uint32),
        ('waker_pid', ct.c_uint32),
        ('sleep_stack_id', ct.c_int),
        ('waker_stack_id', ct.c_int),
        ('waker_name', ct.c_char * 16),
    ]


def build_state_t(defs):
    fields = [
        ('start_ns', ct.c_uint64),
        ('stop_ns', ct.c_uint64),
        ('oncpu_start_ns', ct.c_uint64),
        ('offcpu_start_ns', ct.c_uint64),
        ('wakeup_ns', ct.c_uint64),
        ('oncpu_ns', ct.c_uint64),
        ('sleep_ns', ct.c_uint64),
        ('wake_run_ns', ct.c_uint64),
        ('preempt_ns', ct.c_uint64),
        ('overflow_sleep_ns', ct.c_uint64),
        ('overflow_sleep_max_ns', ct.c_uint64),
        ('overflow_wake_run_ns', ct.c_uint64),
        ('overflow_wake_run_max_ns', ct.c_uint64),
        ('nvcsw', ct.c_uint64),
        ('nivcsw', ct.c_uint64),
        ('sleep_prev_state', ct.c_uint64),
        ('tgid', ct.c_uint32),
        ('pid', ct.c_uint32),
        ('switch_count', ct.c_uint32),
        ('pair_count', ct.c_uint32),
        ('overflow_count', ct.c_uint32),
        ('hits', ct.c_uint32),
        ('nested', ct.c_uint32),
        ('phase', ct.c_uint32),
        ('pending_slot', ct.c_int),
        ('sleep_stack_id', ct.c_int),
        ('comm', ct.c_char * 16),
    ]
    if 'ENABLE_SAMPLING' in defs:
        fields.append(('samples', sample_t * defs['MAXSAMPLES']))
    if 'ENABLE_OFFCPU_DETAIL' in defs:
        fields.append(
            ('pairs', offcpu_pair_t * defs['MAXOFFCPUSLOTS'])
        )

    class state_t(ct.Structure):
        _fields_ = fields

    return state_t


def build_arg_parser():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        '-p', '--pid', type=int,
        help='trace only this process TGID; all processes are traced by default')
    parser.add_argument(
        '-f', '--frequency', type=int,
        help='enable CPU-clock stack sampling at this frequency')
    parser.add_argument(
        '--max-samples', type=int, default=2,
        help='maximum retained samples per call; default 2')
    parser.add_argument(
        '--min-sleep', type=int, default=0,
        help='minimum individual sleep for enabled pair detail in '
             'microseconds; headline totals always include all sleeps; '
             'default 0')
    parser.add_argument(
        '--max-offcpu-slots', type=int, default=0,
        help='enable sleep-to-waker pair details and retain at most this many '
             'distinct pairs per call; default 0 (disabled)')
    parser.add_argument(
        '-m', '--min-lat', type=int, default=1000,
        help='minimum end-to-end latency in microseconds; default 1000')
    parser.add_argument(
        '--max-events', type=int,
        help='stop after printing this many qualifying calls')
    parser.add_argument(
        '--stack-storage-size', type=int, default=16384,
        help='stack trace map size; default 16384')
    parser.add_argument(
        '--full-stack-tails', action='store_true',
        help='retain generic scheduler and wakeup tail frames in pair stacks')
    parser.add_argument(
        '--maxactive', type=int, default=4096,
        help='maximum active kretprobe instances; default 4096')
    parser.add_argument(
        '--bpf', action='store_true',
        help='print the rendered BPF program before loading it')
    parser.add_argument('func', help='non-recursive kernel function to trace')
    parser.add_argument(
        'duration', type=int, nargs='?',
        help='capture duration in seconds; trace until interrupted if omitted')
    return parser


def validate_args(parser, args):
    if args.pid is not None and args.pid <= 0:
        parser.error('--pid must be greater than zero')
    if args.frequency is not None and args.frequency <= 0:
        parser.error('--frequency must be greater than zero')
    if args.max_samples <= 0:
        parser.error('--max-samples must be greater than zero')
    if args.min_sleep < 0:
        parser.error('--min-sleep cannot be negative')
    if not 0 <= args.max_offcpu_slots <= 32:
        parser.error('--max-offcpu-slots must be between 0 and 32')
    if args.min_lat < 0:
        parser.error('--min-lat cannot be negative')
    if args.max_events is not None and args.max_events <= 0:
        parser.error('--max-events must be greater than zero')
    if args.stack_storage_size <= 0:
        parser.error('--stack-storage-size must be greater than zero')
    if args.maxactive <= 0:
        parser.error('--maxactive must be greater than zero')
    if args.duration is not None and args.duration <= 0:
        parser.error('duration must be greater than zero')


def build_extra_defs(args):
    defs = {
        'MINLAT': args.min_lat * 1000,
        'MINSLEEP': args.min_sleep * 1000,
        'STACK_STORAGE_SIZE': args.stack_storage_size,
        'MAXSAMPLES': args.max_samples,
        'MAXOFFCPUSLOTS': args.max_offcpu_slots,
    }
    if args.pid:
        defs['TGID'] = args.pid
    if args.frequency:
        defs['ENABLE_SAMPLING'] = ''
    if args.max_offcpu_slots:
        defs['ENABLE_OFFCPU_DETAIL'] = ''
    if args.frequency or args.max_offcpu_slots:
        defs['ENABLE_STACKS'] = ''
    return defs


def render_bpf(defs):
    macros = '\n'.join(
        '#define %s %s' % pair for pair in defs.items()
    )
    return bpf_text % {'EXTRA_MACROS': macros}


def accounting(event):
    latency_ns = event.stop_ns - event.start_ns
    accounted_ns = (
        event.oncpu_ns + event.sleep_ns +
        event.wake_run_ns + event.preempt_ns
    )
    return latency_ns, accounted_ns, latency_ns - accounted_ns


def pair_sort_key(pair):
    return (
        -pair.sleep_total_ns,
        -pair.sleep_max_ns,
        pair.sleep_stack_id,
        pair.waker_stack_id,
    )


def stack_frame_symbol(frame):
    return frame.rsplit(':', 1)[0].split('+', 1)[0]


def trim_stack_tail(frames, tail_symbols):
    frames = list(frames)
    while frames and stack_frame_symbol(frames[-1]) in tail_symbols:
        frames.pop()
    return frames


def event_values(event):
    latency_ns, _, residual_ns = accounting(event)
    return {
        'timestamp_ns': event.stop_ns,
        'tgid': event.tgid,
        'pid': event.pid,
        'comm': event.comm.decode('utf-8', 'replace').rstrip('\0'),
        'latency_ms': latency_ns / 1e6,
        'switch_count': event.switch_count,
        'oncpu_ms': event.oncpu_ns / 1e6,
        'sleep_ms': event.sleep_ns / 1e6,
        'wake_run_ms': event.wake_run_ns / 1e6,
        'preempt_ms': event.preempt_ns / 1e6,
        'nvcsw': event.nvcsw,
        'nivcsw': event.nivcsw,
        'residual_ms': residual_ns / 1e6,
        'pair_count': event.pair_count,
        'overflow_count': event.overflow_count,
        'hits': event.hits,
    }


def format_headline_header(show_pairs=False, show_hits=False):
    line = HEADLINE_FORMAT.format(
        timestamp='TIMESTAMP',
        comm='COMM',
        task='TGID/TID',
        latency='LAT(ms)',
        switches='SW',
        oncpu='ONCPU',
        sleep='SLEEP',
        wake_run='WAKE-RUN',
        preempt='PREEMPT',
        nvcsw='VSW',
        nivcsw='ISW',
        residual='RESID',
    )
    if show_pairs:
        line += ' {:>4} {:>3}'.format('PAIR', 'OVF')
    if show_hits:
        line += ' {:>3}'.format('HIT')
    return line


def format_headline(timestamp, values, show_pairs=False, show_hits=False):
    line = HEADLINE_FORMAT.format(
        timestamp=timestamp,
        comm=values['comm'],
        task='{}/{}'.format(values['tgid'], values['pid']),
        latency='{:.3f}'.format(values['latency_ms']),
        switches=values['switch_count'],
        oncpu='{:.3f}'.format(values['oncpu_ms']),
        sleep='{:.3f}'.format(values['sleep_ms']),
        wake_run='{:.3f}'.format(values['wake_run_ms']),
        preempt='{:.3f}'.format(values['preempt_ms']),
        nvcsw=values['nvcsw'],
        nivcsw=values['nivcsw'],
        residual='{:.3f}'.format(values['residual_ms']),
    )
    if show_pairs:
        line += ' {:>4d} {:>3d}'.format(
            values['pair_count'],
            values['overflow_count'],
        )
    if show_hits:
        line += ' {:>3d}'.format(values['hits'])
    return line


def guard_callback(callback, running):
    def wrapped(*args, **kwargs):
        if not running[0]:
            return
        return callback(*args, **kwargs)
    return wrapped


def main(argv=None):
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    validate_args(parser, args)
    if BPF is None:
        parser.error('the Python bcc module is required to run this script')

    pattern = ('^%s$' % re.escape(args.func)).encode()
    matches = BPF.get_kprobe_functions(pattern)
    if not matches:
        parser.error(
            'kernel function %r is not probeable; check /proc/kallsyms or '
            'try the architecture syscall wrapper or filesystem implementation'
            % args.func)

    extra_defs = build_extra_defs(args)
    source = render_bpf(extra_defs)
    if args.bpf:
        print(source)

    state_type = build_state_t(extra_defs)
    b = BPF(text=source)
    first_ts = BPF.monotonic_time()
    first_ts_real = time.time()

    b.attach_kprobe(
        event=args.func, fn_name='trace_entry')
    b.attach_kretprobe(
        event=args.func, fn_name='trace_return', maxactive=args.maxactive)

    if args.frequency:
        b.attach_perf_event(
            ev_type=PerfType.SOFTWARE,
            ev_config=PerfSWConfig.CPU_CLOCK,
            fn_name='do_perf_event',
            sample_freq=args.frequency)

    def clocktime(ts_ns):
        return 1e-9 * (ts_ns - first_ts) + first_ts_real

    def stack2str(stackid, resolve, tail_symbols=frozenset()):
        if stackid < 0:
            return '[stack unavailable: %d]' % stackid
        stack_traces = b.get_table('stack_traces')
        frames = reversed(
            list(stack_traces.walk(stackid, resolve=resolve))
        )
        if not args.full_stack_tails:
            frames = trim_stack_tail(frames, tail_symbols)
        return '>'.join(frames)

    def format_ustack(tgid, stackid):
        def resolve(addr):
            return (
                b.sym(addr, tgid).decode('utf-8', 'replace') +
                ':' + hex(addr)
            )
        return stack2str(stackid, resolve)

    def format_kstack(stackid, tail_symbols=frozenset()):
        def resolve(addr):
            return b.ksym(addr).decode('utf-8', 'replace') + ':' + hex(addr)
        return stack2str(stackid, resolve, tail_symbols)

    print(format_headline_header(
        show_pairs=bool(args.max_offcpu_slots),
        show_hits=bool(args.frequency),
    ))

    running = [True]
    captured_events = [0]

    def callback(cpu, data, size):
        event = ct.cast(data, ct.POINTER(state_type)).contents
        values = event_values(event)
        timestamp = datetime.fromtimestamp(
            clocktime(values['timestamp_ns'])
        ).strftime('%H:%M:%S.%f')
        print(format_headline(
            timestamp,
            values,
            show_pairs=bool(args.max_offcpu_slots),
            show_hits=bool(args.frequency),
        ))

        if args.frequency:
            sample_digits = int(math.log10(args.max_samples)) + 1
            for i in range(min(args.max_samples, event.hits)):
                sample = event.samples[i]
                print(
                    ('SAMPLE{:0%dd}: {}|{}' % sample_digits).format(
                        i,
                        format_ustack(event.tgid, sample.user_stack_id),
                        format_kstack(sample.kernel_stack_id),
                    )
                )

        if args.max_offcpu_slots:
            pairs = sorted(
                event.pairs[:min(event.pair_count, args.max_offcpu_slots)],
                key=pair_sort_key,
            )
            pair_digits = int(math.log10(args.max_offcpu_slots)) + 1
            for i, pair in enumerate(pairs):
                waker_name = (
                    pair.waker_name.decode('utf-8', 'replace').rstrip('\0')
                )
                print(
                    ('PAIR{:0%dd}: count={:d} sleep={:.3f}/{:.3f}ms '
                     'wake-run={:.3f}/{:.3f}ms state=0x{:x} '
                     '{} >> waker={}-{} {}' % pair_digits).format(
                        i,
                        pair.count,
                        pair.sleep_total_ns / 1e6,
                        pair.sleep_max_ns / 1e6,
                        pair.wake_run_total_ns / 1e6,
                        pair.wake_run_max_ns / 1e6,
                        pair.prev_state,
                        format_kstack(
                            pair.sleep_stack_id,
                            SLEEP_STACK_TAIL_SYMBOLS,
                        ),
                        pair.waker_pid,
                        waker_name,
                        format_kstack(
                            pair.waker_stack_id,
                            WAKER_STACK_TAIL_SYMBOLS,
                        ),
                    )
                )

            if event.overflow_count:
                print(
                    'OVERFLOW: count={} sleep={:.3f}/{:.3f}ms '
                    'wake-run={:.3f}/{:.3f}ms'.format(
                        event.overflow_count,
                        event.overflow_sleep_ns / 1e6,
                        event.overflow_sleep_max_ns / 1e6,
                        event.overflow_wake_run_ns / 1e6,
                        event.overflow_wake_run_max_ns / 1e6,
                    )
                )

        captured_events[0] += 1
        if args.max_events and captured_events[0] >= args.max_events:
            running[0] = False

    def lost_callback(cpu, lost):
        print('lost %d events on CPU %d' % (lost, cpu), file=sys.stderr)

    b['events'].open_perf_buffer(
        guard_callback(callback, running),
        page_cnt=64,
        lost_cb=lost_callback,
    )

    def on_duration():
        running[0] = False

    if args.duration:
        timer = threading.Timer(args.duration, on_duration)
        timer.daemon = True
        timer.start()

    while running[0]:
        try:
            b.perf_buffer_poll(timeout=100)
        except KeyboardInterrupt:
            break


if __name__ == '__main__':
    main()
