#!/usr/bin/python3

from contextlib import redirect_stderr
import io
import unittest
from types import SimpleNamespace

import kfuncslower


class KfuncslowerTest(unittest.TestCase):
    def test_defaults(self):
        args = kfuncslower.build_arg_parser().parse_args(['do_fsync'])

        self.assertEqual(args.func, 'do_fsync')
        self.assertEqual(args.min_lat, 1000)
        self.assertEqual(args.min_sleep, 0)
        self.assertEqual(args.max_offcpu_slots, 0)
        self.assertEqual(args.max_samples, 2)
        self.assertIsNone(args.max_events)
        self.assertFalse(args.full_stack_tails)
        self.assertIsNone(args.duration)

    def test_requested_options(self):
        args = kfuncslower.build_arg_parser().parse_args([
            '--max-offcpu-slots', '32',
            '--min-sleep', '1000',
            '-f', '99',
            '--max-samples', '4',
            '-p', '1234',
            '-m', '10000',
            '--max-events', '1',
            'do_fsync',
            '10',
        ])

        self.assertEqual(args.max_offcpu_slots, 32)
        self.assertEqual(args.min_sleep, 1000)
        self.assertEqual(args.frequency, 99)
        self.assertEqual(args.max_samples, 4)
        self.assertEqual(args.pid, 1234)
        self.assertEqual(args.min_lat, 10000)
        self.assertEqual(args.max_events, 1)
        self.assertEqual(args.duration, 10)

    def test_extra_definitions(self):
        args = kfuncslower.build_arg_parser().parse_args([
            '-p', '1234',
            '-f', '99',
            '--max-samples', '4',
            '--max-offcpu-slots', '32',
            '--min-sleep', '1000',
            'do_fsync',
        ])
        defs = kfuncslower.build_extra_defs(args)

        self.assertEqual(defs['TGID'], 1234)
        self.assertEqual(defs['MINSLEEP'], 1000000)
        self.assertEqual(defs['MAXOFFCPUSLOTS'], 32)
        self.assertEqual(defs['MAXSAMPLES'], 4)
        self.assertIn('ENABLE_SAMPLING', defs)
        self.assertIn('ENABLE_OFFCPU_DETAIL', defs)
        self.assertIn('ENABLE_STACKS', defs)

    def test_rendered_bpf_has_requested_bounds(self):
        args = kfuncslower.build_arg_parser().parse_args([
            '--max-offcpu-slots', '32',
            '--min-sleep', '1000',
            'do_fsync',
        ])
        source = kfuncslower.render_bpf(kfuncslower.build_extra_defs(args))

        self.assertIn('#define MAXOFFCPUSLOTS 32', source)
        self.assertIn('#define MINSLEEP 1000000', source)
        self.assertIn('args->prev_state & (TASK_REPORT_MAX - 1)', source)
        self.assertIn('events.perf_submit(ctx, state, sizeof(*state));', source)

    def test_accounting_residual(self):
        event = SimpleNamespace(
            start_ns=100,
            stop_ns=10100,
            oncpu_ns=1000,
            sleep_ns=4000,
            wake_run_ns=3000,
            preempt_ns=1500,
        )

        latency, accounted, residual = kfuncslower.accounting(event)

        self.assertEqual(latency, 10000)
        self.assertEqual(accounted, 9500)
        self.assertEqual(residual, 500)

    def test_event_values_include_comm(self):
        event = SimpleNamespace(
            start_ns=100,
            stop_ns=200,
            oncpu_ns=100,
            sleep_ns=0,
            wake_run_ns=0,
            preempt_ns=0,
            tgid=42,
            pid=43,
            comm=b'etcd\0' + b'\0' * 11,
            switch_count=0,
            nvcsw=0,
            nivcsw=0,
            pair_count=0,
            overflow_count=0,
            hits=0,
        )

        self.assertEqual(kfuncslower.event_values(event)['comm'], 'etcd')

    def test_headline_header_matches_event_columns(self):
        values = {
            'comm': 'etcd',
            'tgid': 17315,
            'pid': 17580,
            'latency_ms': 108.692,
            'switch_count': 3,
            'oncpu_ms': 0.041,
            'sleep_ms': 108.629,
            'wake_run_ms': 0.023,
            'preempt_ms': 0.0,
            'nvcsw': 3,
            'nivcsw': 0,
            'residual_ms': 0.0,
            'pair_count': 3,
            'overflow_count': 0,
            'hits': 4,
        }
        header = kfuncslower.format_headline_header(
            show_pairs=True,
            show_hits=True,
        )
        line = kfuncslower.format_headline(
            '08:45:00.219195',
            values,
            show_pairs=True,
            show_hits=True,
        )

        self.assertEqual(
            header,
            'TIMESTAMP       COMM                        TGID/TID  LAT(ms)  '
            'SW    ONCPU    SLEEP WAKE-RUN PREEMPT VSW ISW    RESID '
            'PAIR OVF HIT',
        )
        self.assertEqual(
            line,
            '08:45:00.219195 etcd                     17315/17580  '
            '108.692   3    0.041  108.629    0.023   0.000   3   0    '
            '0.000    3   0   4',
        )
        self.assertEqual(len(header), len(line))

    def test_callback_guard_stops_batched_events(self):
        running = [True]
        received = []

        def callback(value):
            received.append(value)
            running[0] = False

        wrapped = kfuncslower.guard_callback(callback, running)
        wrapped(1)
        wrapped(2)

        self.assertEqual(received, [1])

    def test_pair_sorting_prefers_total_then_max(self):
        pairs = [
            SimpleNamespace(
                sleep_total_ns=10, sleep_max_ns=9,
                sleep_stack_id=1, waker_stack_id=1),
            SimpleNamespace(
                sleep_total_ns=20, sleep_max_ns=5,
                sleep_stack_id=2, waker_stack_id=2),
            SimpleNamespace(
                sleep_total_ns=20, sleep_max_ns=8,
                sleep_stack_id=3, waker_stack_id=3),
        ]

        pairs.sort(key=kfuncslower.pair_sort_key)

        self.assertEqual(
            [pair.sleep_stack_id for pair in pairs],
            [3, 2, 1],
        )

    def test_sleep_stack_tail_trimming(self):
        frames = [
            'entry_SYSCALL_64_after_hwframe:0x1',
            'xfs_file_fsync:0x2',
            'xlog_wait_on_iclog:0x3',
            'schedule:0x4',
            '__schedule+0x10:0x5',
            '__traceiter_sched_switch:0x6',
        ]

        self.assertEqual(
            kfuncslower.trim_stack_tail(
                frames,
                kfuncslower.SLEEP_STACK_TAIL_SYMBOLS,
            ),
            frames[:3],
        )

    def test_waker_stack_tail_trimming(self):
        frames = [
            'worker_thread:0x1',
            'xlog_state_clean_iclog:0x2',
            '__wake_up:0x3',
            '__wake_up_common:0x4',
            'wake_page_function:0x5',
            'wake_up_state:0x6',
            'try_to_wake_up:0x7',
            'ttwu_do_activate:0x8',
            '__traceiter_sched_wakeup:0x9',
        ]

        self.assertEqual(
            kfuncslower.trim_stack_tail(
                frames,
                kfuncslower.WAKER_STACK_TAIL_SYMBOLS,
            ),
            frames[:2],
        )

    def test_stack_tail_trimming_stops_at_unknown_frame(self):
        frames = [
            'folio_wake_bit:0x1',
            'custom_wake_hook:0x2',
            'try_to_wake_up:0x3',
            'ttwu_do_activate:0x4',
        ]

        self.assertEqual(
            kfuncslower.trim_stack_tail(
                frames,
                kfuncslower.WAKER_STACK_TAIL_SYMBOLS,
            ),
            frames[:2],
        )

    def test_dynamic_state_layout(self):
        args = kfuncslower.build_arg_parser().parse_args([
            '-f', '99',
            '--max-samples', '4',
            '--max-offcpu-slots', '32',
            'do_fsync',
        ])
        state_type = kfuncslower.build_state_t(
            kfuncslower.build_extra_defs(args)
        )
        fields = dict(state_type._fields_)

        self.assertEqual(fields['samples']._length_, 4)
        self.assertEqual(fields['pairs']._length_, 32)

    def test_default_state_omits_pair_array(self):
        args = kfuncslower.build_arg_parser().parse_args([
            '__x64_sys_fdatasync',
        ])
        defs = kfuncslower.build_extra_defs(args)
        state_type = kfuncslower.build_state_t(defs)

        self.assertNotIn('ENABLE_OFFCPU_DETAIL', defs)
        self.assertNotIn('ENABLE_STACKS', defs)
        self.assertNotIn('pairs', dict(state_type._fields_))

    def test_invalid_slot_count(self):
        parser = kfuncslower.build_arg_parser()
        args = parser.parse_args(['--max-offcpu-slots', '-1', 'do_fsync'])

        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                kfuncslower.validate_args(parser, args)

    def test_invalid_max_events(self):
        parser = kfuncslower.build_arg_parser()
        args = parser.parse_args(['--max-events', '0', 'do_fsync'])

        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                kfuncslower.validate_args(parser, args)


if __name__ == '__main__':
    unittest.main()
