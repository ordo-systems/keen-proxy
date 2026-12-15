"""Behavioral coverage for the continuous memory stress gate."""
import json
from pathlib import Path
import subprocess
import tempfile
import threading
from unittest.mock import patch
import unittest

import scenario
import stress

LIMIT = 384 * 1024 * 1024
PROFILE = "[Interface]\nMTU = 1400\nS2 = 8\n[Peer]\n"


def live_state(now, verified=1024, seq=1):
    return {
        "streams": 32,
        "live": 32,
        "verified": [verified] * 32,
        "last": [now] * 32,
        "published_at": now,
        "seq": seq,
        "errors": [],
    }

def counted(now, base, total):
    state = live_state(now, verified=base)
    state["verified"] = [base + 1] * stress.STREAMS
    state["verified"][0] = base + total - (stress.STREAMS - 1)
    return state


def heavy_stats(wg1=32, wg2=0, extra=None):
    rows = [{"tag": "wg1", "active": wg1}, {"tag": "wg2", "active": wg2}]
    if extra:
        rows.append(extra)
    return {"outbounds": rows}


class Proc:
    def __init__(self, pid=7, code=None, steps=None):
        self.pid = pid
        self.returncode = code
        self.killed = 0
        self.steps = list(steps or [])

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        if self.steps:
            step = self.steps.pop(0)
            if step == "timeout":
                raise subprocess.TimeoutExpired("stress", timeout)
            self.returncode = step
            return step
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    def kill(self):
        self.killed += 1
        self.returncode = -9


class GoProc(Proc):
    """Go process fake: on signal, writes `header` to its log and exits 2."""

    def __init__(self, pid, log, on_signal=None, header=b"SIGQUIT: quit\nPC=0x0 m=0 sigcode=0\n", code=None):
        super().__init__(pid=pid, code=code)
        self.log, self.on_signal, self.header, self.signals = log, on_signal, header, []

    def send_signal(self, number):
        self.signals.append(number)
        with open(self.log, "ab") as stream:
            stream.write(self.header)
        if self.on_signal is not None:
            self.on_signal()
        self.returncode = 2


class Echo:
    def __init__(self, limit=3, corrupt=False):
        self.limit = limit
        self.corrupt = corrupt
        self.outbound = b""
        self.sent = 0
        self.closed = False

    def getsockname(self):
        return "192.0.2.1", 12345

    def send(self, data):
        if self.limit == 0:
            raise BlockingIOError()
        take = data[:self.limit]
        self.outbound += take
        self.sent += len(take)
        return len(take)

    def recv(self, _size):
        if not self.outbound:
            raise BlockingIOError()
        chunk = self.outbound
        self.outbound = b""
        if self.corrupt and chunk:
            chunk = bytes([chunk[0] ^ 0xFF]) + chunk[1:]
            self.corrupt = False
        return chunk

    def close(self):
        self.closed = True


class Sock:
    def __init__(self):
        self.blocking = True
        self.nodelay = None
        self.closed = False

    def setblocking(self, value):
        self.blocking = value

    def setsockopt(self, _level, _opt, value):
        self.nodelay = value

    def close(self):
        self.closed = True


def clock():
    state = {"ms": 0}
    intervals = []

    def monotonic():
        return state["ms"] / 1000.0

    def sleep(interval):
        intervals.append(interval)
        state["ms"] += int(round(interval * 1000))

    return monotonic, sleep, intervals


class StressTests(unittest.TestCase):
    def test_partial_echo_is_verified_without_a_full_payload(self):
        state = {"index": 0, "pending": b"", "verified": 0, "last": 0.0, "live": True}
        sock = Echo(limit=3)
        self.assertEqual(stress.write_ready(state, sock), 3)
        self.assertEqual(state["pending"], stress.PAGES[0][3:])
        self.assertEqual(stress.read_ready(state, sock, 9, lambda: 9), 3)
        self.assertEqual(state["verified"], 3)
        self.assertEqual(state["last"], 9)
        stress.write_ready(state, sock)
        stress.read_ready(state, sock, 10, lambda: 10)
        self.assertEqual(state["verified"], 6)
        self.assertEqual(sock.sent, 6)
        self.assertEqual(state["pending"], stress.PAGES[0][6:])

    def test_corrupted_echo_fails_and_keeps_the_unsent_tail(self):
        state = {"index": 1, "pending": b"", "verified": 0, "last": 0.0, "live": True}
        sock = Echo(limit=5, corrupt=True)
        stress.write_ready(state, sock)
        with self.assertRaisesRegex(stress.StressError, "payload mismatch"):
            stress.read_ready(state, sock, 4, lambda: 4)
        self.assertEqual(state["pending"], stress.PAGES[1][5:])
        self.assertEqual(state["verified"], 0)
        self.assertEqual(state["last"], 0.0)

    def test_blocked_send_does_not_drop_or_refresh_progress(self):
        state = {"index": 0, "pending": b"abc", "verified": 8, "last": 2.0, "live": True,
                 "sent": 11, "last_sent_at": 3.0}
        sock = Echo(limit=0)
        self.assertEqual(stress.write_ready(state, sock, lambda: 99), 0)
        self.assertEqual(stress.read_ready(state, sock, 99, lambda: 99), 0)
        self.assertEqual(state["pending"], b"abc")
        self.assertEqual(state["last"], 2.0)
        self.assertEqual(state["sent"], 11)
        self.assertEqual(state["last_sent_at"], 3.0)


    def test_payload_mismatch_is_rejected_on_aligned_and_wrapped_spans(self):
        page = stress.build_page(3, 8)
        wrapped = page[6:] + page[:2]
        self.assertEqual(stress.verify_span(page, 6, wrapped), 4)
        bad = wrapped[:3] + bytes([wrapped[3] ^ 1])
        with self.assertRaisesRegex(stress.StressError, "payload mismatch"):
            stress.verify_span(page, 6, bad)
        aligned = bytearray(stress.PAGES[0][:80])
        aligned[40] ^= 0xFF
        with self.assertRaisesRegex(stress.StressError, "payload mismatch"):
            stress.verify_span(stress.PAGES[0], 0, bytes(aligned))
        with self.assertRaisesRegex(stress.StressError, "empty echo"):
            stress.verify_span(page, 0, b"")
        with self.assertRaises(stress.StressError):
            stress.verify_span(page, -1, b"ab")

    def test_closed_echo_is_not_reported_as_a_payload_mismatch(self):
        sock = Echo()
        sock.recv = lambda _size: b""
        state = {"index": 0, "verified": 0}
        with self.assertRaisesRegex(stress.StressError, "echo closed"):
            stress.read_ready(state, sock, 1, lambda: 1)

    def test_ready_sockets_transfer_independently(self):
        socks, lookup = [], {}
        for index in (0, 1):
            sock = Echo(limit=4)
            lookup[sock] = {"index": index, "pending": b"", "verified": 0, "last": 0.0, "live": True}
            socks.append(sock)
        stress.pump_all(socks, lookup, 3, lambda r, w, e, timeout: (list(r), list(w), []), lambda: 3)
        self.assertEqual([lookup[sock]["verified"] for sock in socks], [4, 4])
        self.assertEqual(lookup[socks[0]]["pending"], stress.PAGES[0][4:])
        self.assertEqual(lookup[socks[1]]["pending"], stress.PAGES[1][4:])

    def test_socket_exception_stops_before_another_write(self):
        sock = Echo()
        state = {"index": 0, "pending": b"", "verified": 0, "last": 0.0, "live": True}
        with self.assertRaisesRegex(stress.StressError, "socket exception"):
            stress.pump_all([sock], {sock: state}, 1, lambda r, w, e, timeout: ([], [], [sock]), lambda: 1)
        self.assertEqual(sock.sent, 0)
        with self.assertRaises(stress.StressError):
            stress.pump_all([], {}, 1, lambda r, w, e, timeout: ([], [], []), lambda: 1)

    def test_historical_readiness_and_stale_publication_are_not_progress(self):
        now = 20.0
        historical = live_state(now, verified=100000)
        historical["last"] = [now - 5] * 32
        self.assertFalse(stress.ready_snapshot(historical, now))
        with self.assertRaisesRegex(stress.StressError, "not progressing"):
            stress.assert_progress(historical, now)
        stale = live_state(now)
        stale["published_at"] = now - 2.001
        self.assertFalse(stress.ready_snapshot(stale, now))
        with self.assertRaisesRegex(stress.StressError, "stale traffic publication"):
            stress.assert_progress(stale, now)
        fresh = live_state(now - 2.0)
        fresh["published_at"] = now - 2.0
        self.assertTrue(stress.assert_progress(fresh, now))
        future = live_state(now)
        future["published_at"] = now + 1.001
        with self.assertRaisesRegex(stress.StressError, "stale traffic publication"):
            stress.assert_progress(future, now)

    def test_fresh_publication_can_repeat_but_cannot_regress_or_freeze(self):
        now = 10.0
        state = live_state(now, seq=4)
        self.assertEqual(stress.load_observation(state, now, None), 4)
        self.assertEqual(stress.load_observation(state, now + 0.2, 4), 4)
        with self.assertRaisesRegex(stress.StressError, "sequence"):
            stress.load_observation(state, now, 5)
        with self.assertRaisesRegex(stress.StressError, "stale"):
            stress.load_observation(state, now + 2.001, 4)
        state["errors"] = ["payload mismatch"]
        with self.assertRaises(stress.FatalStress):
            stress.load_observation(state, now, None)
        self.assertTrue(stress.stream_progressing(1, now, now))
        self.assertFalse(stress.stream_progressing(0, now, now))
        self.assertFalse(stress.stream_progressing(True, now, now))
        self.assertFalse(stress.stream_progressing(5, now + 1, now))

    def test_publication_sequence_accepts_zero_and_rejects_invalid_counters(self):
        state = live_state(10.0, seq=0)
        self.assertEqual(stress.load_observation(state, 10.0, None), 0)
        for seq in (-1, True, 1.5, "1", None):
            with self.subTest(seq=seq), self.assertRaises(stress.StressError):
                stress.load_observation(dict(state, seq=seq), 10.0, None)

    def test_every_stream_must_advance_during_the_load_window(self):
        before = live_state(1, verified=10)
        flat = live_state(2, verified=11)
        flat["verified"][3] = 10
        with self.assertRaisesRegex(stress.StressError, "stream 3"):
            stress.require_advanced(before, flat)
        after = live_state(2, verified=11)
        self.assertEqual(stress.require_advanced(before, after), 32)
        short = live_state(2)
        short["verified"] = [2] * 31
        with self.assertRaises(stress.StressError):
            stress.require_advanced(before, short)

    def test_throughput_floor_is_decimal_megabits_over_the_actual_window(self):
        self.assertEqual(stress.require_throughput(187500000, 30), 50000000)
        with self.assertRaisesRegex(stress.StressError, "50 Mbps"):
            stress.require_throughput(187499999, 30)
        with self.assertRaisesRegex(stress.StressError, "50 Mbps"):
            stress.require_throughput(32, 30)
        self.assertEqual(stress.verified_bps(0, 30), 0)
        with self.assertRaisesRegex(stress.StressError, "50 Mbps"):
            stress.require_throughput(0, 30)
        for args in ((-1, 30), (100, 0), (True, 30), (100, True)):
            with self.subTest(args=args), self.assertRaises(stress.StressError):
                stress.verified_bps(*args)

    def test_phase_clock_skew_cannot_pass_49_9_megabits(self):
        phase = {"seconds": 30.0, "cpu_percent_of_quota": 12.5}
        before = live_state(0.0, verified=0)
        after = counted(30.09, 0, 187_686_375)
        result = {"phases": {"loaded": dict(phase)}}
        with self.assertRaisesRegex(stress.StressError, "50 Mbps"):
            stress.require_load_rate(result, before, after)
        self.assertEqual(result["phases"]["loaded"], phase)
        self.assertEqual(result["traffic"]["elapsed_seconds"], 30.09)
        self.assertEqual(result["traffic"]["verified_bytes"], 187_686_375)
        self.assertEqual(result["traffic"]["verified_bps"], 49_900_000)
        self.assertLess(result["traffic"]["verified_bps"], stress.MIN_BPS)

    def test_sufficient_load_over_a_shorter_counter_interval_passes(self):
        phase = {"seconds": 30.0, "cpu_percent_of_quota": 12.5}
        before = live_state(0.0, verified=10)
        after = counted(29.9, 10, 186_875_000)
        result = {"phases": {"loaded": dict(phase)}}
        traffic = stress.require_load_rate(result, before, after)
        self.assertEqual(result["phases"]["loaded"], phase)
        self.assertEqual(traffic["elapsed_seconds"], 29.9)
        self.assertEqual(traffic["verified_bytes"], 186_875_000)
        self.assertEqual(traffic["verified_bps"], 50_000_000)

    def test_rate_uses_elapsed_time_not_the_monotonic_clock_origin(self):
        before = live_state(4096.0, verified=10)
        after = counted(4126.0, 10, 187_500_000)
        result = {"phases": {"loaded": {"seconds": 30.0}}}
        traffic = stress.require_load_rate(result, before, after)
        self.assertEqual(traffic["elapsed_seconds"], 30.0)
        self.assertEqual(traffic["verified_bps"], 50_000_000)

    def test_counter_interval_rejects_invalid_and_nonincreasing_timestamps(self):
        before = live_state(10.0, verified=0)
        advanced = counted(40.0, 0, 32)
        result = {"phases": {"loaded": {"seconds": 30}}, "traffic": {"kept": True}}
        for stamp in (None, True, False, "40", float("nan"), float("inf"), float("-inf"), 10.0, 10, 9.0):
            bad = counted(40.0, 0, 32)
            bad["published_at"] = stamp
            with self.subTest(stamp=stamp), self.assertRaisesRegex(stress.StressError, "invalid throughput window"):
                stress.require_load_rate(result, before, bad)
        missing = counted(40.0, 0, 32)
        del missing["published_at"]
        with self.assertRaisesRegex(stress.StressError, "invalid throughput window"):
            stress.require_load_rate(result, before, missing)
        early = live_state(10.0, verified=0)
        early["published_at"] = float("nan")
        with self.assertRaisesRegex(stress.StressError, "invalid throughput window"):
            stress.require_load_rate(result, early, advanced)
        for broken in (None, [], "snapshot"):
            with self.subTest(broken=broken):
                with self.assertRaisesRegex(stress.StressError, "invalid throughput window"):
                    stress.require_load_rate(result, broken, advanced)
                with self.assertRaisesRegex(stress.StressError, "invalid throughput window"):
                    stress.require_load_rate(result, before, broken)
        flat = live_state(40.0, verified=1)
        flat["verified"][4] = 0
        with self.assertRaisesRegex(stress.StressError, "stream 4"):
            stress.require_load_rate(result, before, flat)
        self.assertEqual(result["traffic"], {"kept": True})
        self.assertEqual(result["phases"]["loaded"]["seconds"], 30)

    def test_rss_ceiling_uses_the_kernel_high_water_mark(self):
        under = {"rss_bytes": LIMIT - 1, "hwm_bytes": LIMIT - 1}
        self.assertFalse(stress.exceeds_rss(under))
        self.assertTrue(stress.exceeds_rss({"rss_bytes": LIMIT, "hwm_bytes": LIMIT}))
        self.assertTrue(stress.exceeds_rss({"rss_bytes": 1024, "hwm_bytes": LIMIT}))
        self.assertTrue(stress.exceeds_rss({"rss_bytes": LIMIT, "hwm_bytes": 1024}))
        with self.assertRaises(stress.StressError):
            stress.exceeds_rss({"rss_bytes": 1024})
        with self.assertRaises(stress.StressError):
            stress.exceeds_rss({"rss_bytes": True, "hwm_bytes": 1})

    def test_ceiling_records_the_breach_and_stops_sampling(self):
        calls, samples = [], []
        clock_state = {"now": 0}

        def observe():
            calls.append("observe")

        def read_sample():
            calls.append("read")
            if calls.count("read") == 2:
                return {"rss_bytes": 10, "anon_bytes": 10, "hwm_bytes": LIMIT}
            return {"rss_bytes": 10, "anon_bytes": 10, "hwm_bytes": 20}

        def monotonic():
            return clock_state["now"]

        def sleep(interval):
            clock_state["now"] += interval

        with self.assertRaises(stress.Ceiling):
            stress.measure_into(samples, 30, read_sample, observe, sleep, monotonic)
        self.assertEqual(calls.count("read"), 2)
        self.assertEqual(calls.count("observe"), 2)
        self.assertEqual(samples[-1]["hwm_bytes"], LIMIT)

    def test_phase_finishes_at_the_deadline_with_a_terminal_sample(self):
        monotonic, sleep, _intervals = clock()
        samples = []

        def advance(duration):
            self.assertGreater(duration, 0, "measurement must finish instead of spinning at its deadline")
            sleep(duration)

        elapsed = stress.measure_into(samples, 0.4, sample, lambda: None, advance, monotonic)
        self.assertEqual(elapsed, 0.4)
        self.assertEqual([row["time"] for row in samples], [0, 0.2, 0.4])

    def test_terminal_sample_detects_a_spike_in_the_last_sleep(self):
        monotonic, sleep, _intervals = clock()
        samples, observations = [], []

        def memory():
            row = sample()
            if monotonic() >= 0.4:
                row["hwm_bytes"] = LIMIT
            return row

        with self.assertRaises(stress.Ceiling):
            stress.measure_into(samples, 0.4, memory, lambda: observations.append(monotonic()), sleep, monotonic)
        self.assertEqual(observations, [0, 0.2, 0.4])
        self.assertEqual(samples[-1]["time"], 0.4)
        self.assertEqual(samples[-1]["hwm_bytes"], LIMIT)

    def test_terminal_observation_detects_sessions_and_daemon_exit(self):
        for violation in ("sessions", "exit"):
            with self.subTest(violation=violation):
                monotonic, sleep, _intervals = clock()
                daemon, client = Proc(), Proc(code=0)

                def observe():
                    terminal = monotonic() >= 0.4
                    if terminal and violation == "exit":
                        daemon.returncode = 1
                    stress.drain_observation(daemon, daemon.pid, client, int(terminal and violation == "sessions"), 0)

                with self.assertRaises((stress.StressError, stress.FatalStress)):
                    stress.measure_into([], 0.4, sample, observe, sleep, monotonic)

    def test_procfs_hwm_and_cpu_are_fail_closed(self):
        text = "VmRSS:\t2048 kB\nRssAnon:\t1024 kB\nVmHWM:\t4096 kB\n"
        row = stress.read_memory(text)
        self.assertEqual(row["rss_bytes"], 2048 * 1024)
        self.assertEqual(row["hwm_bytes"], 4096 * 1024)
        with self.assertRaises(stress.StressError):
            stress.read_memory("VmRSS:\t2048 kB\nRssAnon:\t1024 kB\n")
        with self.assertRaises(stress.StressError):
            stress.parse_hwm("VmHWM: 1 MB\n")
        with self.assertRaises(stress.StressError):
            stress.read_memory("VmRSS:\t2048 kB\nRssAnon:\t1024 kB\nVmHWM:\t512 kB\n")
        stat = "42 (ke en) R " + " ".join(["0"] * 10) + " 15 25\n"
        self.assertEqual(stress.parse_cpu_ticks(stat), 40)
        for bad in ("42 ke en R 1\n", "42 (ke en) R 1 2\n", "42 (ke en) R " + " ".join(["x"] * 13)):
            with self.subTest(bad=bad), self.assertRaises(stress.StressError):
                stress.parse_cpu_ticks(bad)

    def test_phase_summary_keeps_hwm_above_sampled_rss(self):
        samples = [
            {"rss_bytes": 100, "anon_bytes": 50, "hwm_bytes": 500},
            {"rss_bytes": 120, "anon_bytes": 60, "hwm_bytes": 900},
            {"rss_bytes": 80, "anon_bytes": 40, "hwm_bytes": 900},
        ]
        summary = stress.summarize(samples, 30, 100, 100)
        self.assertEqual(summary["peak_rss_bytes"], 120)
        self.assertEqual(summary["hwm_bytes"], 900)
        self.assertEqual(summary["cpu_seconds"], 1)
        with self.assertRaises(stress.StressError):
            stress.summarize([], 30, 0, 100)

    def test_session_gates_reject_partial_drain_and_a_loaded_idle_tunnel(self):
        self.assertTrue(stress.counts_idle(0, 0))
        self.assertFalse(stress.counts_idle(1, 0))
        self.assertFalse(stress.counts_idle(0, 1))
        with self.assertRaises(stress.FatalStress):
            stress.counts_idle(True, 0)
        with self.assertRaisesRegex(stress.StressError, "TCP sessions remain"):
            stress.require_idle_counts(0, 1)
        self.assertTrue(stress.require_heavy_tunnel(heavy_stats()))
        with self.assertRaisesRegex(stress.StressError, "32 sessions"):
            stress.require_heavy_tunnel(heavy_stats(wg1=31))
        with self.assertRaisesRegex(stress.StressError, "idle"):
            stress.require_heavy_tunnel(heavy_stats(wg2=1))
        with self.assertRaisesRegex(stress.StressError, "idle"):
            stress.require_heavy_tunnel(heavy_stats(extra={"tag": "direct", "active": 1}))
        with self.assertRaises(stress.StressError):
            stress.active_rows({"outbounds": [{"tag": "wg1", "active": True}]})
        with self.assertRaises(stress.StressError):
            stress.server_tcp({"tcp_connections": -1})
        self.assertEqual(stress.server_tcp({"tcp_connections": 0}), 0)
        self.assertEqual(stress.daemon_active(heavy_stats()), 32)

    def test_exited_process_is_reported_by_its_owner(self):
        with self.assertRaisesRegex(stress.FatalStress, "^stress client exited$"):
            stress.require_live(Proc(pid=7, code=1), 7, "stress client")
        with self.assertRaisesRegex(stress.FatalStress, "^measured daemon exited$"):
            stress.require_live(Proc(pid=7, code=1), 7)

    def test_socket_failure_names_the_stream_and_port(self):
        sock = Echo()
        sock.recv = lambda _size: (_ for _ in ()).throw(ConnectionResetError(104, "Connection reset by peer"))
        lookup, _ordered = stress.bind_states([sock])
        with self.assertRaisesRegex(stress.StressError, r"^stream 0 \(port 12345\): .*reset by peer"):
            stress.pump_all([sock], lookup, 1.0, lambda r, w, e, timeout: (list(r), [], []), lambda: 1)

    def test_longest_pause_between_verified_echoes_is_published(self):
        sock = Echo(limit=4)
        lookup, ordered = stress.bind_states([sock])
        monotonic, sleep, _intervals = clock()
        sleep(100.0)

        def verify_after(wait):
            def ready(readable, writable, _exceptional, _timeout):
                sleep(wait)
                return readable, writable, []
            stress.pump_all([sock], lookup, monotonic(), ready, monotonic)

        verify_after(0.0)
        verify_after(1.75)
        published = stress.publication(ordered, [], 104.0, 1)
        self.assertEqual(published["last"], [100.0])
        self.assertEqual(published["last_verified_at"], [101.75])
        self.assertEqual(published["max_gap"], [1.75])
        idle = stress.bind_states([Echo()])[1]
        self.assertEqual(stress.publication(idle, [], 4.0, 1)["max_gap"], [0.0])

    def test_recovery_watch_distinguishes_a_pause_from_a_stuck_stream(self):
        before = live_state(10.0)
        resumed = [live_state(10.2, seq=2), live_state(10.4, verified=2048, seq=3)]
        resumed[0]["verified"][3] = 1024
        resumed[1]["verified"][3] = 1024
        resumed.append(live_state(10.6, verified=4096, seq=4))
        monotonic, sleep, _intervals = clock()
        report = stress.watch_recovery(lambda: resumed.pop(0), 3, before, 5, monotonic, sleep)
        self.assertTrue(report["recovered"])
        self.assertEqual(report["stalled_delta"], 3072)
        self.assertAlmostEqual(report["watched_seconds"], 0.4)

        stuck = live_state(10.0, verified=8192)
        stuck["verified"][3] = 1024
        counter = {"seq": 1}

        def fresh():
            counter["seq"] += 1
            return dict(stuck, seq=counter["seq"])
        monotonic, sleep, _intervals = clock()
        report = stress.watch_recovery(fresh, 3, before, 3, monotonic, sleep)
        self.assertFalse(report["recovered"])
        self.assertNotIn("error", report)
        self.assertEqual(report["stalled_delta"], 0)
        self.assertEqual(report["others_delta"], (8192 - 1024) * 31)
        self.assertAlmostEqual(report["watched_seconds"], 3.0)

        monotonic, sleep, _intervals = clock()
        report = stress.watch_recovery(lambda: stuck, 3, before, 10, monotonic, sleep)
        self.assertEqual(report["error"], "traffic publication stopped advancing")
        self.assertFalse(report["recovered"])
        self.assertLess(report["watched_seconds"], 10)

        failed = dict(stuck, errors=["stream 3 (port 1): reset"])
        report = stress.watch_recovery(lambda: failed, 3, before, 5, *clock()[:2])
        self.assertEqual(report["errors"], ["stream 3 (port 1): reset"])
        self.assertEqual(report["watched_seconds"], 0)

    def test_goroutine_dump_signals_only_live_owned_go_processes(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "keenproxy.log").write_bytes(b"SIGQUIT: quit\n")  # an earlier dump does not count
            daemon = GoProc(1, directory / "keenproxy.log")
            server = GoProc(2, directory / "sbserver.log", code=0)
            client = GoProc(3, directory / "stress.log")
            fixture = type("F", (), {"directory": directory,
                                     "processes": [("keenproxy", daemon), ("sbserver", server), ("stress", client)]})()
            sent = []
            report = stress.dump_goroutines(fixture, sent=sent)
            self.assertEqual((daemon.signals, server.signals, client.signals), ([stress.signal.SIGQUIT], [], []))
            self.assertEqual(report["keenproxy"], "dumped to keenproxy.log, status 2")
            self.assertEqual(report["sbserver"], "not running")
            self.assertEqual(len(sent), 1)

            silent = GoProc(4, directory / "keenproxy.log", header=b"")
            fixture.processes = [("keenproxy", silent)]
            report = stress.dump_goroutines(fixture, labels=("keenproxy",), sent=sent)
            self.assertEqual(report["keenproxy"], "exited without a SIGQUIT dump, status 2")
            self.assertEqual(len(sent), 1)

    def test_same_pid_and_reaped_child_are_required(self):
        live = Proc(pid=7)
        self.assertTrue(stress.require_live(live, 7))
        with self.assertRaises(stress.FatalStress):
            stress.require_live(live, 8)
        with self.assertRaises(stress.FatalStress):
            stress.require_live(None, 7)
        with self.assertRaises(stress.FatalStress):
            stress.require_live(Proc(pid=7, code=1), 7)
        with self.assertRaisesRegex(stress.StressError, "still alive"):
            stress.require_reaped(live)
        self.assertTrue(stress.require_reaped(Proc(pid=9, code=0)))
        daemon = Proc(pid=7)
        self.assertTrue(stress.drain_observation(daemon, 7, Proc(code=0), 0, 0))
        with self.assertRaisesRegex(stress.StressError, "still alive"):
            stress.drain_observation(daemon, 7, live, 0, 0)
        with self.assertRaisesRegex(stress.StressError, "TCP sessions remain"):
            stress.drain_observation(daemon, 7, Proc(code=0), 1, 0)
        with self.assertRaises(stress.FatalStress):
            stress.zero_ready(Proc(pid=7, code=1), 7, 0, 0)
        self.assertFalse(stress.zero_ready(daemon, 7, 0, 2))

    def test_environ_limit_is_only_on_the_measured_daemon(self):
        daemon_blob = b"GOMEMLIMIT=320MiB\0GOGC=100\0GOMAXPROCS=2\0"
        server_blob = b"GOGC=100\0GOMEMLIMIT=off\0GOMAXPROCS=2\0"
        self.assertTrue(stress.require_daemon_environ(stress.parse_environ(daemon_blob)))
        self.assertTrue(stress.require_server_environ(stress.parse_environ(server_blob)))
        with self.assertRaisesRegex(stress.StressError, "320MiB"):
            stress.require_daemon_environ({"GOMEMLIMIT": "off", "GOGC": "100", "GOMAXPROCS": "2"})
        with self.assertRaisesRegex(stress.StressError, "GOGC"):
            stress.require_daemon_environ({"GOMEMLIMIT": "320MiB", "GOGC": "100", "GOMAXPROCS": "3"})
        with self.assertRaisesRegex(stress.StressError, "off"):
            stress.require_server_environ({"GOMEMLIMIT": "320MiB"})
        with self.assertRaises(stress.StressError):
            stress.require_server_environ({})
        with self.assertRaises(stress.StressError):
            stress.parse_environ(b"NOEQUALS\0")
        with self.assertRaises(stress.StressError):
            stress.parse_environ("GOMEMLIMIT=320MiB")
        files = {
            "/proc/7/environ": daemon_blob,
            "/proc/8/environ": server_blob,
        }
        binaries = {"/proc/7/exe": "/binaries/candidate", "/proc/8/exe": "/binaries/sbserver"}
        real_readlink = stress.os.readlink

        def read_executable(path, *args, **kwargs):
            if str(path) in binaries:
                return binaries[str(path)]
            return real_readlink(path, *args, **kwargs)

        with patch.object(stress.Path, "read_bytes", lambda path: files[str(path)]), patch.object(stress.os, "readlink", read_executable):
            identity = stress.capture_identity(Proc(7), Proc(8), "/binaries/candidate", "/binaries/sbserver")
            self.assertEqual(identity["pid"], 7)
            self.assertEqual(identity["environ"]["keenproxy"]["GOMEMLIMIT"], "320MiB")
            self.assertEqual(identity["environ"]["sbserver"]["GOMEMLIMIT"], "off")
            files["/proc/8/environ"] = daemon_blob
            with self.assertRaisesRegex(stress.StressError, "off"):
                stress.capture_identity(Proc(7), Proc(8), "/binaries/candidate", "/binaries/sbserver")
            files["/proc/8/environ"] = server_blob
            binaries["/proc/7/exe"] = "/usr/bin/env"
            with self.assertRaisesRegex(stress.StressError, "executable"):
                stress.capture_identity(Proc(7), Proc(8), "/binaries/candidate", "/binaries/sbserver")

    def test_launch_prefix_and_transport_stay_on_the_awg_pair(self):
        self.assertEqual(
            stress.prefix_daemon("keenproxy", ("/bin/keenproxy", "-config", "c")),
            ("/usr/bin/env", "GOMEMLIMIT=320MiB", "/bin/keenproxy", "-config", "c"))
        self.assertEqual(stress.prefix_daemon("sbserver", ("/bin/sbserver",)), ("/bin/sbserver",))
        config = {"connections": [
            {"type": "amneziawg", "amneziawg": PROFILE},
            {"type": "wireguard", "wireguard": {"mtu": 1400}},
        ]}
        server = {"endpoints": [{"s1": 8, "s2": 8, "mtu": 1400}, {"mtu": 1400}]}
        stress.apply_transport(config, server)
        self.assertEqual(server["endpoints"][0]["s4"], 12)
        self.assertEqual(server["endpoints"][0]["mtu"], 1280)
        self.assertEqual(server["endpoints"][1]["mtu"], 1280)
        self.assertNotIn("s4", server["endpoints"][1])
        self.assertEqual(config["connections"][0]["amneziawg"].count("S4 = 12\n"), 1)
        self.assertEqual(config["connections"][0]["amneziawg"].count("MTU = 1280\n"), 1)
        self.assertNotIn("MTU = 1400\n", config["connections"][0]["amneziawg"])
        self.assertEqual(config["connections"][1]["wireguard"]["mtu"], 1280)
        with self.assertRaises(stress.StressError):
            stress.apply_transport({"connections": config["connections"][:1]}, server)
        drifted = {"endpoints": [{"s1": 0, "s2": 8}, {"mtu": 1400}]}
        with self.assertRaisesRegex(stress.StressError, "drifted"):
            stress.apply_transport(config, drifted)
        with self.assertRaises(stress.StressError):
            stress.rewrite_profile(PROFILE.replace("MTU = 1400\n", ""))
        with self.assertRaises(stress.StressError):
            stress.rewrite_profile(PROFILE + "S4 = 1\n")

    def test_ready_waits_for_progress_and_rejects_a_dead_client(self):
        now = 5.0
        daemon, client = Proc(pid=4), Proc(pid=5)
        self.assertFalse(stress.service_ready(client, daemon, 4, None, now, None))
        historical = live_state(now)
        historical["last"] = [now - 5] * 32
        self.assertFalse(stress.service_ready(client, daemon, 4, historical, now, None))
        self.assertTrue(stress.service_ready(client, daemon, 4, live_state(now), now, heavy_stats()))
        with self.assertRaises(stress.FatalStress):
            stress.service_ready(Proc(pid=5, code=1), daemon, 4, live_state(now), now, heavy_stats())
        failed = live_state(now)
        failed["errors"] = ["payload mismatch"]
        with self.assertRaises(stress.FatalStress):
            stress.service_ready(client, daemon, 4, failed, now, heavy_stats())
        with self.assertRaises(stress.StressError):
            stress.service_ready(client, daemon, 4, live_state(now), now, heavy_stats(wg2=1))

    def test_client_loop_verifies_partial_writes_and_fails_closed(self):
        published = []
        stop = threading.Event()
        pumps = {"n": 0}
        sock = Echo(limit=3)
        lookup, ordered = stress.bind_states([sock])

        def select_fn(readable, writable, _exceptional, _timeout):
            pumps["n"] += 1
            if pumps["n"] == 3:
                stop.set()
            return list(readable), list(writable), []

        code = stress.run_client(
            [sock], lookup, ordered, stop, Absent(), published.append,
            ticking(), select_fn, 10)
        self.assertEqual(code, 0)
        self.assertGreater(ordered[0]["verified"], 0)
        self.assertGreater(published[-1]["seq"], published[0]["seq"])
        self.assertEqual(published[-1]["local_ports"], [12345])
        self.assertFalse(published[-1]["errors"])

        bad = Echo(limit=3, corrupt=True)
        lookup, ordered = stress.bind_states([bad])
        published = []
        with patch.object(stress.time, "time", side_effect=lambda: 52.0 if bad.closed else 51.0):
            code = stress.run_client(
                [bad], lookup, ordered, threading.Event(), Absent(), published.append,
                lambda: 1.0, lambda r, w, e, timeout: (list(r), list(w), []), 10)
        self.assertEqual(code, 1)
        self.assertIn("payload mismatch", published[-1]["errors"][0])
        self.assertEqual(published[-1]["client_close_unix_seconds"], 51.0)

    def test_stop_beats_the_deadline_and_a_hung_client_fails(self):
        stop = threading.Event()
        stop.set()
        sock = Echo()
        lookup, ordered = stress.bind_states([sock])
        code = stress.run_client(
            [sock], lookup, ordered, stop, Absent(), lambda _state: None,
            lambda: 100.0, lambda r, w, e, timeout: ([], [], []), 0)
        self.assertEqual(code, 0)
        hung = threading.Event()
        code = stress.run_client(
            [sock], lookup, ordered, hung, Absent(), lambda _state: None,
            lambda: 5.0, lambda r, w, e, timeout: ([], [], []), 1)
        self.assertEqual(code, 1)
        sock.close = lambda: (_ for _ in ()).throw(OSError("close failed"))
        stopped = threading.Event()
        stopped.set()
        self.assertEqual(stress.run_client(
            [sock], lookup, ordered, stopped, Absent(), lambda _state: None,
            lambda: 1.0, lambda r, w, e, timeout: ([], [], []), 10), 1)

    def test_open_streams_configures_sockets_and_closes_them_on_failure(self):
        created = []
        cutoffs = []

        def connect(_address, _timeout):
            if created:
                raise OSError("refused")
            sock = Sock()
            created.append(sock)
            return sock

        with patch.object(stress.time, "time", side_effect=lambda: 52.0 if created[0].closed else 51.0):
            with self.assertRaises(OSError):
                stress.open_streams("127.0.0.1", 9, 2, 1, connect=connect, record_close=cutoffs.append)
        self.assertEqual(cutoffs, [51.0])
        self.assertTrue(created[0].closed)
        created.clear()

        def connect_ok(_address, _timeout):
            sock = Sock()
            created.append(sock)
            return sock

        sockets = stress.open_streams("127.0.0.1", 9, 2, 1, connect=connect_ok)
        self.assertEqual([sock.blocking for sock in sockets], [False, False])
        self.assertEqual([sock.nodelay for sock in sockets], [1, 1])
        self.assertFalse(any(sock.closed for sock in sockets))
        broken = Sock()
        broken.setblocking = lambda _value: (_ for _ in ()).throw(OSError("configure failed"))
        with self.assertRaisesRegex(OSError, "configure failed"):
            stress.open_streams("127.0.0.1", 9, 1, 1, connect=lambda *_args: broken)
        self.assertTrue(broken.closed)

    def test_bounded_stop_kills_a_stuck_client_and_detaches_a_clean_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            stop = Path(tmp) / "stop"
            stuck = Proc(steps=["timeout", "timeout"])
            with self.assertRaises(subprocess.TimeoutExpired):
                stress.stop_owned(stuck, stop, wait_seconds=10, kill_seconds=5)
            self.assertEqual(stuck.killed, 1)
            self.assertTrue(stop.is_file())
            late = Proc(steps=["timeout", 0])
            with self.assertRaisesRegex(stress.StressError, "timed out"):
                stress.stop_owned(late, stop)
            self.assertEqual(late.killed, 1)
            failed = Proc(steps=[1])
            with self.assertRaisesRegex(stress.StressError, "failed"):
                stress.stop_owned(failed, stop)
            clean = Proc()
            fixture = type("F", (), {"processes": [("stress", clean), ("keenproxy", Proc(pid=3))]})()
            state = {"client": (clean, Path(tmp) / "state", stop)}
            stress.release_client(fixture, state)
            self.assertEqual([label for label, _proc in fixture.processes], ["keenproxy"])
            self.assertIsNone(state["client"])
            self.assertEqual(state["stopped"].poll(), 0)

    def test_stop_failure_retains_ownership_until_cleanup_reaps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            process = Proc()
            fixture = type("F", (), {"processes": [("stress", process)]})()
            state = {"client": (process, root / "state", root / "missing" / "stop")}
            # Simulate a kill syscall failure: the client must remain owned.
            with patch.object(stress.time, "time", side_effect=[100.0, 105.0]):
                with patch.object(process, "kill", side_effect=OSError("kill denied")):
                    with self.assertRaisesRegex(OSError, "kill denied"):
                        stress.release_client(fixture, state)
                self.assertIs(state["client"][0], process)
                self.assertEqual(fixture.processes, [("stress", process)])
                with self.assertRaises(FileNotFoundError):
                    stress.release_client(fixture, state)
            self.assertEqual(state["client_stop_unix_seconds"], 100.0)
            self.assertIsNone(state["client"])
            self.assertEqual(process.poll(), -9)
            self.assertEqual(fixture.processes, [])

    def test_failure_preserves_artifacts_and_diagnostics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "stress.json"
            directory = root / "ipc"
            directory.mkdir()
            (directory / "keenproxy.log").write_text("log")
            cleanup = scenario.Cleanup()
            stress.install_preserve(cleanup, directory, output, {})
            calls = []
            fixture = type("F", (), {
                "stats_samples": [{"saved": True}],
                "processes": [],
                "failure_snapshot": lambda self: calls.append("diag"),
            })()
            with self.assertRaisesRegex(stress.StressError, "stall"):
                stress.guarded(directory, output, cleanup, fixture, {}, lambda _result: (_ for _ in ()).throw(stress.StressError("stall")))
            report = json.loads(output.read_text())
            self.assertFalse(report["success"])
            self.assertIn("stall", report["error"])
            artifacts = output.with_suffix(".artifacts")
            self.assertTrue((artifacts / "failure.log").is_file())
            self.assertTrue((artifacts / "keenproxy.log").is_file())
            self.assertTrue((artifacts / "stats.json").is_file())
            self.assertFalse(directory.exists())
            self.assertEqual(calls, ["diag"])

    def test_stall_preserves_live_tcp_evidence_before_stopping_the_client(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            output = directory / "result.json"
            process = Proc()
            stop = directory / "stop"
            run_state = {"client": (process, directory / "state.json", stop)}
            sockets = [Echo(limit=4) for _ in range(32)]
            for index, sock in enumerate(sockets):
                sock.getsockname = lambda index=index: ("192.0.2.1", 40000 + index)
            lookup, ordered = stress.bind_states(sockets)
            stress.pump_all(sockets, lookup, 7.9, lambda r, w, *_: (r, w, []), lambda: 7.9)
            # Keep sending, but withhold one stream's echoes while all others
            # advance. The ordinary load gate must still reject the run.
            stress.pump_all(sockets, lookup, 10.0,
                            lambda r, w, *_: (r[:23] + r[24:], w, []), lambda: 10.0)
            state = stress.publication(ordered, [], 10.0, 2)
            closed = {"at": 8.0, "peer_port": 50023,
                      "reason": "eof", "operation": "recv", "stream_index": 23}
            other = {"at": 9.0, "peer_port": 50001,
                     "reason": "timeout", "operation": "sendall", "stream_index": 1}
            scenario.save_json(directory / "server-active.json", {
                "tcp_connections": 30, "closures": [closed, other],
                "timeouts": [other], "timeout_count": 1,
            })
            calls = []

            daemon, server = GoProc(45, directory / "keenproxy.log"), GoProc(46, directory / "sbserver.log")
            udp_row = "  1: 00000000:1EDE 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 1 2 0 17"
            link_row = "5: memwg1: <POINTOPOINT,UP> mtu 1400\n    RX:  bytes packets errors dropped\n    9000 90 0 23"
            address_row = "5: memwg1: <POINTOPOINT,UP> mtu 1400\n    inet 198.51.100.1/24 scope global memwg1"
            route_row = "198.51.100.0/24 dev memwg1 proto kernel scope link src 198.51.100.1"
            socket_row = 'udp UNCONN 0 0 198.51.100.1:7902 0.0.0.0:* users:(("sbserver",pid=46,fd=8))'

            def execute(_fixture, namespace, *args, timeout):
                calls.append((namespace, process.poll(), stop.exists(), args, timeout))
                if args[0] == "cat":
                    if daemon.poll() is not None:
                        raise AssertionError("UDP table read after SIGQUIT")
                    return udp_row
                if args[0] == "ip":
                    # sbserver owns the non-persistent TUN interfaces.
                    if server.poll() is not None:
                        raise AssertionError("memwg1 read after sbserver exited")
                    return {"link": link_row, "address": address_row, "route": route_row}[next(arg for arg in args[1:] if not arg.startswith("-"))]
                if args == ("ss", "-tunap"):
                    if server.poll() is not None or daemon.poll() is not None:
                        raise AssertionError("socket owners read after SIGQUIT")
                    if namespace == "router":
                        raise subprocess.TimeoutExpired(args, timeout)
                    return socket_row
                if namespace == "router":
                    raise subprocess.TimeoutExpired(args, timeout)
                return f"{namespace}: socket state"

            fixture = type("F", (), {
                "directory": directory, "client": "client", "router": "router", "wan": "wan",
                "processes": [("stress", process), ("keenproxy", daemon), ("sbserver", server)], "execute": execute,
                "api": lambda self, path: {"outbounds": [{"tag": "wg1", "active": 32}]},
                "failure_snapshot": lambda self: None,
            })()
            def body(result):
                stress.measure_into(result["samples"].setdefault("loaded", []), 0.1, sample,
                                    lambda: stress.load_observation(state, 10.0, None),
                                    lambda _: None, ticking())

            with self.assertRaisesRegex(stress.StressError, "stream 23 is not progressing"):
                stress.guarded(directory, output, scenario.Cleanup(), fixture, run_state, body)
            capture = json.loads((directory / "live-stall.json").read_text())
            self.assertEqual(capture["stream_index"], 23)
            self.assertEqual(capture["observed_at"], 10.0)
            self.assertEqual(capture["publication"], state)
            self.assertEqual(state["verified"][23], 4)
            self.assertEqual(state["verified"][1], 8)
            self.assertEqual(state["last_verified_at"][23], 7.9)
            self.assertEqual(state["last_sent_at"][23], 10.0)
            self.assertEqual(state["sent"][23], 8)
            self.assertEqual(capture["echo"]["closures"], [
                {**closed, "client_port": 40023}, {**other, "client_port": 40001},
            ])
            self.assertEqual(capture["echo"]["timeouts"], [{**other, "client_port": 40001}])
            self.assertEqual(capture["tcp"]["client"]["output"], "client: socket state")
            self.assertIn("timed out", capture["tcp"]["router"]["error"])
            self.assertEqual(capture["tcp"]["wan"]["output"], "wan: socket state")
            ss = [(name, None, False, ("ss", "-tinmp"), 0.5) for name in ("client", "router", "wan")]
            udp = [(name, None, False, ("cat", "/proc/net/" + table), 0.5)
                   for name in ("router", "wan") for table in ("udp", "udp6")]
            topology = [(name, None, False, args, 0.5) for _kind, args in stress.LIVE_TOPOLOGY_SNAPSHOTS for name in ("router", "wan")]
            self.assertEqual(calls, ss * 2 + udp + topology)
            self.assertEqual(daemon.signals + server.signals, [stress.signal.SIGQUIT] * 2)
            self.assertTrue(capture["links"]["wan"]["output"].endswith(" 23"))
            self.assertIn("inet 198.51.100.1/24", capture["addresses"]["wan"]["output"])
            self.assertEqual(capture["routes"]["wan"]["output"], route_row)
            self.assertIn("timed out", capture["socket_owners"]["router"]["error"])
            self.assertEqual(capture["socket_owners"]["wan"]["output"], socket_row)
            self.assertTrue(capture["client_before_signal"]["running"])
            self.assertIn("diagnostic_shutdown_at", capture)
            self.assertNotIn("interrupted", capture["recovery"])
            self.assertTrue(capture["udp"]["wan/udp"]["output"].endswith(" 17"))
            self.assertEqual(capture["udp"]["router/udp6"]["output"], udp_row)
            self.assertEqual(json.loads(output.read_text())["error"], "stream 23 is not progressing")
            self.assertEqual(capture["tcp_after_watch"]["wan"]["output"], "wan: socket state")
            self.assertIn("unreadable traffic publication", capture["recovery"]["error"])
            self.assertFalse(capture["recovery"]["recovered"])
            self.assertEqual(capture["api_stats"]["outbounds"][0]["active"], 32)
            self.assertEqual(capture["goroutines"], {"keenproxy": "dumped to keenproxy.log, status 2",
                                                     "sbserver": "dumped to sbserver.log, status 2"})
            self.assertNotIn("stop_after_diagnostic_shutdown", json.loads(output.read_text()))
            self.assertEqual(process.poll(), 0)
            self.assertTrue(stop.exists())

    def test_exited_client_keeps_its_error_and_the_daemon_stats(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            before = live_state(10.0)
            final = live_state(10.3, seq=2)
            final["live"] = 0
            final["errors"] = ["stream 3 (port 40003): [Errno 104] Connection reset by peer"]
            state_path = directory / "stress.json"
            scenario.save_json(state_path, final)

            def unhealthy(_self):
                raise scenario.ScenarioError("stress exited with status 1")

            fixture = type("F", (), {
                "directory": directory, "client": "client", "router": "router", "wan": "wan",
                "processes": [], "execute": lambda self, namespace, *args, timeout: "",
                "stats": unhealthy,
                "api": lambda self, path: {"outbounds": [{"tag": "wg1", "active": 31}]},
            })()
            stall = stress.StreamStalled(3, before, 10.0)
            run_state = {"client": (Proc(code=1), state_path, directory / "stop")}
            stress.capture_live_stall(fixture, stall, run_state)
            capture = json.loads((directory / "live-stall.json").read_text())
            self.assertEqual(capture["recovery"]["errors"], final["errors"])
            self.assertFalse(capture["recovery"]["recovered"])
            self.assertEqual(capture["api_stats"]["outbounds"][0]["active"], 31)
            self.assertNotIn("api_stats_error", capture)

    def test_echo_timeouts_are_kept_as_observations_without_a_cause(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            before = live_state(10.0)
            final = live_state(10.3, seq=2)
            final["live"] = 0
            final["errors"] = ["stream 3 (port 40003): [Errno 104] Connection reset by peer"]
            state_path = directory / "stress.json"
            scenario.save_json(state_path, final)
            closed = stress.time.monotonic() - 1
            scenario.save_json(directory / "server-active.json", {
                "tcp_connections": 31, "timeout_count": 2,
                "timeouts": [{"at": closed, "peer_port": 50000},
                             {"at": stress.time.monotonic() + 100, "peer_port": 50001}],
            })
            fixture = type("F", (), {
                "directory": directory, "client": "client", "router": "router", "wan": "wan",
                "processes": [], "execute": lambda self, namespace, *args, timeout: "",
                "api": lambda self, path: {},
            })()
            stall = stress.StreamStalled(3, before, 10.0)
            stress.capture_live_stall(fixture, stall, {"client": (Proc(code=1), state_path, directory / "stop")})
            capture = json.loads((directory / "live-stall.json").read_text())
            recovery = capture["recovery"]
            # The client error was published before the unrelated timeout and
            # read after it: keep both without claiming a cause.
            self.assertEqual(recovery["ended_by"], "client_error")
            self.assertNotIn("interrupted", recovery)
            self.assertEqual(recovery["echo_timeouts_observed"], 1)
            self.assertEqual(recovery["errors_published_at"], 10.3)
            self.assertEqual(recovery["errors"], final["errors"])
            self.assertEqual(capture["echo"]["timeouts"], [{"at": closed, "peer_port": 50000}])
            self.assertEqual(capture["echo"]["timeouts_omitted"], 0)
            self.assertFalse(capture["client_before_signal"]["running"])
            self.assertEqual(capture["client_before_signal"]["returncode"], 1)

            # Another connection timed out, but the stalled stream resumed:
            # keep the event without claiming that it cut the watch short.
            resumed = live_state(10.3, verified=2048, seq=2)
            scenario.save_json(state_path, resumed)
            stress.capture_live_stall(fixture, stall, {"client": (Proc(), state_path, directory / "stop")})
            capture = json.loads((directory / "live-stall.json").read_text())
            recovery = capture["recovery"]
            self.assertTrue(recovery["recovered"])
            self.assertEqual(recovery["ended_by"], "recovered")
            self.assertNotIn("interrupted", recovery)
            self.assertEqual(recovery["echo_timeouts_observed"], 1)
            self.assertEqual(capture["echo"]["timeouts"], [{"at": closed, "peer_port": 50000}])

    def test_stop_error_reports_dump_and_publication_times_without_attribution(self):
        def run(go, publish=None, client=None, stop_error="stress client failed: 1"):
            """`go` builds the Go fakes for a directory; `publish` writes the client state."""
            with tempfile.TemporaryDirectory() as tmp:
                directory = Path(tmp)
                output = directory / "result.json"
                state_path = directory / "state.json"
                client = client or Proc(steps=[1])
                if publish is not None:
                    publish(state_path)
                fixture = type("F", (), {
                    "directory": directory, "client": "client", "router": "router", "wan": "wan",
                    "processes": [("stress", client)] + go(directory, state_path), "stats_samples": [],
                    "execute": lambda self, namespace, *args, timeout: "",
                    "api": lambda self, path: {}, "failure_snapshot": lambda self: None,
                })()
                run_state = {"client": (client, state_path, directory / "stop")}

                def stall(_result):
                    raise stress.StreamStalled(3, live_state(10.0), 10.0)

                with self.assertRaisesRegex(stress.StressError, "stream 3 is not progressing"):
                    stress.guarded(directory, output, scenario.Cleanup(), fixture, run_state, stall)
                report = json.loads(output.read_text())
                self.assertEqual(report["error"], "stream 3 is not progressing")
                self.assertEqual(report["stop_error"], stop_error)
                return report, json.loads((directory / "live-stall.json").read_text())

        def final(state_path, errors):
            state = dict(live_state(10.0), live=0, errors=errors, published_at=stress.time.monotonic())
            if errors:
                state["client_close_unix_seconds"] = 100.0
            scenario.save_json(state_path, state)

        reset = ["stream 3 (port 40003): reset"]
        healthy = lambda path: final(path, [])

        def dump_resets_client(directory, state_path):
            return [("keenproxy", GoProc(45, directory / "keenproxy.log", lambda: final(state_path, reset)))]

        # Even a reset published after the confirmed dump is not attributed:
        # the client catches errors before it stamps the final publication.
        report, capture = run(dump_resets_client, healthy)
        self.assertNotIn("stop_after_diagnostic_shutdown", report)
        self.assertEqual(report["diagnostic_signal_at"], capture["diagnostic_signal_at"])
        self.assertGreater(report["client_last_publication"]["published_at"], report["diagnostic_signal_at"])
        self.assertEqual(report["client_last_publication"]["live"], 0)
        self.assertEqual(report["client_close_unix_seconds"], 100.0)

        # A reset published before the dump: the times show the order, and
        # there is still no attribution.
        report, capture = run(lambda d, _s: [("keenproxy", GoProc(45, d / "keenproxy.log"))],
                              lambda path: final(path, reset))
        self.assertNotIn("stop_after_diagnostic_shutdown", report)
        self.assertLess(report["client_last_publication"]["published_at"], report["diagnostic_signal_at"])

        # Exit 2 from a panic, with no SIGQUIT header, is not a dump.
        def panicked(directory, _state_path):
            return [(label, GoProc(pid, directory / (label + ".log"), header=b"panic: boom\n"))
                    for label, pid in (("keenproxy", 45), ("sbserver", 46))]
        report, capture = run(panicked, healthy)
        self.assertNotIn("diagnostic_signal_at", report)
        self.assertNotIn("diagnostic_signal_at", capture)
        self.assertEqual(capture["goroutines"], {"keenproxy": "exited without a SIGQUIT dump, status 2",
                                                 "sbserver": "exited without a SIGQUIT dump, status 2"})

        # An unreadable client publication has no publication time.
        report, capture = run(lambda d, _s: [("keenproxy", GoProc(45, d / "keenproxy.log"))])
        self.assertIn("error", report["client_last_publication"])
        self.assertIn("publication_error", capture["client_before_signal"])

        # A client killed after the stop timeout leaves a heartbeat. It is
        # reported with its live count, never as a terminal publication.
        def heartbeat(path):
            scenario.save_json(path, dict(live_state(10.0), published_at=stress.time.monotonic()))
        report, capture = run(lambda d, _s: [("keenproxy", GoProc(45, d / "keenproxy.log"))], heartbeat,
                              client=Proc(steps=["timeout", -9]), stop_error="stress client stop timed out")
        self.assertIn("diagnostic_signal_at", report)
        self.assertEqual(report["client_last_publication"]["live"], 32)
        self.assertNotIn("client_final_published_at", report)

        # No live Go process: no signal at all.
        report, capture = run(lambda d, _s: [("keenproxy", GoProc(45, d / "keenproxy.log", code=2))], healthy)
        self.assertNotIn("diagnostic_signal_at", report)
        self.assertNotIn("diagnostic_signal_at", capture)

    def test_client_snapshot_samples_liveness_once(self):
        class Exiting(Proc):
            def __init__(self):
                super().__init__()
                self.polls = [None, 1]

            def poll(self):
                return self.polls.pop(0) if self.polls else 1

        with tempfile.TemporaryDirectory() as tmp:
            snapshot = stress.client_snapshot({"client": (Exiting(), Path(tmp) / "state.json", Path(tmp) / "stop")})
        self.assertEqual((snapshot["running"], snapshot["returncode"]), (True, None))

    def test_echo_cutoff_is_inclusive_and_distinct_from_truncation(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            at_cutoff = {"at": 100.0, "peer_port": 50000, "stream_index": 1}
            after_cutoff = {"at": 101.0, "peer_port": 50001, "stream_index": 0}
            invalid = [{"at": 99.0, "stream_index": index} for index in (-1, 2, True, "1", None)]
            scenario.save_json(directory / "server-active.json", {
                "tcp_connections": 30, "timeout_count": 3,
                "timeouts": [at_cutoff, after_cutoff],
                "closures": [*invalid, at_cutoff, after_cutoff],
            })
            fixture = type("F", (), {"directory": directory})()
            recovery = {"ended_by": "deadline", "ended_at": 100.0}
            echo = stress.echo_observations(fixture, recovery, {"local_ports": [40000, 40001]},
                                            monotonic=lambda: 102.0)
            matched = {**at_cutoff, "client_port": 40001}
            self.assertEqual(echo["timeouts"], [matched])
            self.assertEqual(echo["closures"], [*invalid, matched])
            self.assertEqual(echo["timeout_count"], 3)
            self.assertEqual(echo["timeouts_omitted"], 1)
            self.assertEqual(recovery["echo_timeouts_observed"], 1)
            self.assertEqual(recovery["ended_by"], "deadline")

    def test_rss_ceiling_takes_precedence_over_live_stall_diagnostics(self):
        state = live_state(10.0)
        state["last"][23] = 7.9
        rows = []
        spike = dict(sample(), hwm_bytes=LIMIT)
        def observe():
            stress.load_observation(state, 10.0, None)

        with self.assertRaises(stress.Ceiling):
            stress.measure_into(rows, 0.1, lambda: spike, observe, lambda _: None, ticking())
        self.assertEqual([row["hwm_bytes"] for row in rows], [LIMIT])

    def test_unavailable_rss_keeps_the_stall_without_live_socket_probes(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            output = directory / "result.json"
            state = live_state(10.0)
            state["last"][23] = 7.9
            fixture = type("F", (), {
                "directory": directory, "stats_samples": [], "failure_snapshot": lambda self: None,
            })()

            def unavailable():
                raise FileNotFoundError("daemon status disappeared")

            def body(_result):
                stress.measure_into([], 0.1, unavailable,
                                    lambda: stress.load_observation(state, 10.0, None),
                                    lambda _: None, ticking())

            with self.assertRaisesRegex(stress.StressError, "stream 23 is not progressing"):
                stress.guarded(directory, output, scenario.Cleanup(), fixture, {}, body)
            self.assertEqual(json.loads(output.read_text())["stall_sample_error"], "daemon status disappeared")
            capture = json.loads((directory / "live-stall.json").read_text())
            self.assertEqual(capture["publication"], state)
            self.assertEqual(capture["tcp"], {})

    def test_failed_stop_skips_diagnostics_and_keeps_the_original_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "stress.json"
            directory = root / "ipc"
            directory.mkdir()
            cleanup = scenario.Cleanup()
            stress.install_preserve(cleanup, directory, output, {})
            calls = []
            stuck = Proc(steps=["timeout"])
            cleanup.add(lambda: Proc.kill(stuck))
            fixture = type("F", (), {
                "stats_samples": [],
                "processes": [("stress", stuck)],
                "failure_snapshot": lambda self: calls.append("diag"),
            })()
            run_state = {"client": (stuck, root / "state.json", root / "stop")}

            def stall(_result):
                raise stress.StressError("stall")

            with patch.object(stuck, "kill", side_effect=OSError("kill denied")):
                with self.assertRaisesRegex(stress.StressError, "stall"):
                    stress.guarded(directory, output, cleanup, fixture, run_state, stall)
            report = json.loads(output.read_text())
            self.assertEqual(calls, [])
            self.assertEqual(stuck.killed, 1)
            self.assertIn("stall", report["error"])
            self.assertIn("kill denied", report["stop_error"])
            self.assertNotIn("stop_after_diagnostic_shutdown", report)
            self.assertFalse(report["success"])

    def test_copy_failure_retains_the_ipc_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "stress.json"
            directory = root / "ipc"
            directory.mkdir()
            (directory / "failure-source.log").write_text("evidence")
            cleanup = scenario.Cleanup()
            stress.install_preserve(cleanup, directory, output, {})
            fixture = type("F", (), {
                "stats_samples": [],
                "processes": [],
                "failure_snapshot": lambda self: None,
            })()
            original = stress.shutil.copytree

            def fail_copy(_source, _dest):
                raise OSError("artifact destination unavailable")

            stress.shutil.copytree = fail_copy
            try:
                with self.assertRaisesRegex(stress.StressError, "stall"):
                    def stall(_result):
                        raise stress.StressError("stall")

                    stress.guarded(directory, output, cleanup, fixture, {}, stall)
            finally:
                stress.shutil.copytree = original
            report = json.loads(output.read_text())
            self.assertFalse(report["success"])
            self.assertEqual(report["retained_artifacts"], str(directory))
            self.assertIn("artifact destination unavailable", report["cleanup_error"])
            self.assertTrue((directory / "failure.log").is_file())
            self.assertTrue(directory.exists())

    def test_cleanup_failure_after_success_is_still_a_failed_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            output = root / "stress.json"
            directory = root / "ipc"
            directory.mkdir()
            cleanup = scenario.Cleanup()
            stress.install_preserve(cleanup, directory, output, {})

            def fail():
                raise RuntimeError("owned resource remains")

            cleanup.add(fail)
            fixture = type("F", (), {"stats_samples": [], "processes": [], "failure_snapshot": lambda self: None})()
            with self.assertRaisesRegex(stress.StressError, "owned resource remains"):
                stress.guarded(directory, output, cleanup, fixture, {}, lambda result: result.update({"phases": {"idle": {}}}))
            report = json.loads(output.read_text())
            self.assertFalse(report["success"])
            self.assertIn("owned resource remains", report["cleanup_error"])
            self.assertFalse((output.with_suffix(".artifacts") / "failure.log").exists())
            self.assertFalse(directory.exists())
            self.assertNotIn("retained_artifacts", report)

    def test_unreadable_publication_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            path.write_text("{")
            with self.assertRaises(stress.FatalStress):
                stress.read_state(path)
            path.write_text("[]\n")
            with self.assertRaises(stress.FatalStress):
                stress.read_state(path)
            path.write_text('{"verified": []}\n')
            self.assertEqual(stress.read_state(path)["verified"], [])
            missing = Path(tmp) / "missing.json"
        with self.assertRaises(stress.FatalStress):
            stress.read_state(missing)

    def test_persistence_failures_cannot_skip_stop_or_cleanup(self):
        for broken in ("failure.log", "stats.json.tmp", "stress.json.tmp"):
            with self.subTest(broken=broken), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                directory = root / "ipc"
                directory.mkdir()
                output = root / "stress.json"
                process = Proc()
                cleanup = scenario.Cleanup()
                calls = []
                cleanup.add(lambda: calls.append("cleanup"))
                fixture = type("F", (), {
                    "stats_samples": [],
                    "processes": [("stress", process)],
                    "failure_snapshot": lambda self: calls.append(("diag", process.poll())),
                })()
                state = {"client": (process, root / "state", root / "stop")}
                write_text = Path.write_text

                def write(path, *args, **kwargs):
                    if path.name == broken:
                        self.assertIsNotNone(process.poll())
                        raise OSError("disk unavailable")
                    return write_text(path, *args, **kwargs)

                def fail(_result):
                    raise stress.StressError("original failure")

                with patch.object(Path, "write_text", write):
                    with self.assertRaisesRegex(stress.StressError, "original failure"):
                        stress.guarded(directory, output, cleanup, fixture, state, fail)
                self.assertIsNone(state["client"])
                self.assertEqual(calls, [("diag", 0), "cleanup"])
                if broken != "stress.json.tmp":
                    report = json.loads(output.read_text())
                    self.assertEqual(report["error"], "original failure")
                    key = "failure_log_error" if broken == "failure.log" else "stats_error"
                    self.assertIn("disk unavailable", report[key])

    def test_stats_and_result_failure_after_success_still_cleanup_and_fail(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            calls = []
            cleanup = scenario.Cleanup()
            cleanup.add(lambda: calls.append("cleanup"))
            fixture = type("F", (), {"stats_samples": []})()
            with patch.object(stress.scenario, "save_json", side_effect=OSError("disk full")):
                with self.assertRaisesRegex(stress.StressError, "disk full") as caught:
                    stress.guarded(root, root / "result", cleanup, fixture, {}, lambda _result: None)
            self.assertEqual(calls, ["cleanup"])
            self.assertIsInstance(caught.exception.__cause__, OSError)



def sample():
    return {"rss_bytes": 100, "anon_bytes": 40, "hwm_bytes": 200}


def ticking():
    state = {"now": 0.0}

    def monotonic():
        state["now"] += 0.05
        return state["now"]

    return monotonic


class Absent:
    def exists(self):
        return False


if __name__ == "__main__":
    unittest.main()
