import importlib.util
import tempfile
import unittest
from pathlib import Path

_SCRIPT_PATH = Path(__file__).resolve().parent / "streamtrident-capture-watchdog.py"
_SPEC = importlib.util.spec_from_file_location("st_watchdog", _SCRIPT_PATH)
assert _SPEC and _SPEC.loader
wd = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(wd)


SAMPLE_STATS = """------------------------------------------------------------------------------------
Date: 12/11/2026 -- 14:29:54 (uptime: 1d, 02h 03m 04s)
------------------------------------------------------------------------------------
Counter                                                      | TM Name                   | Value
------------------------------------------------------------------------------------
capture.kernel_packets                                       | Total                     | 1100000
capture.kernel_drops                                         | Total                     | 1100
decoder.tcp                                                  | Total                     | 900000
decoder.invalid                                              | Total                     | 55
decoder.event.afpacket.trunc_pkt                             | Total                     | 12
tcp.sessions                                                 | Total                     | 40000
tcp.pkt_on_wrong_thread                                      | Total                     | 18000
tcp.reassembly_gap                                           | Total                     | 120
tcp.reassembly_memuse                                        | Total                     | 120000000
flow.active                                                  | Total                     | 43500
flow.tcp                                                     | Total                     | 402000
flow.udp                                                     | Total                     | 100500
flow.emerg_mode_entered                                      | Total                     | 1
flow.memuse                                                  | Total                     | 50000000
flow.mgr.full_hash_pass                                      | Total                     | 223
flow.recycler.recycled                                       | Total                     | 579883
memcap.pressure                                              | Total                     | 35
memcap.pressure_max                                          | Total                     | 40
"""


class WatchdogV2ContractTests(unittest.TestCase):
    def test_parse_latest_stats_extracts_counters_and_uptime(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "stats.log"
            p.write_text(SAMPLE_STATS, encoding="utf-8")
            res, sz, uptime = wd.parse_latest_stats(str(p))
            self.assertGreater(sz, 0)
            self.assertEqual(uptime, 86400 + 2 * 3600 + 3 * 60 + 4)
            self.assertEqual(res["capture.kernel_packets"], 1100000)
            self.assertEqual(res["capture.kernel_drops"], 1100)
            self.assertEqual(res["flow.active"], 43500)
            self.assertEqual(res["memcap.pressure"], 35)
            self.assertEqual(res["tcp.reassembly_memuse"], 120000000)

    def test_combined_drop_rate_and_delta_reset(self) -> None:
        # denom = base_pkts + nic_drops + kdrops = 100000 + 100 + 900 = 101000
        self.assertAlmostEqual(wd.compute_combined_drop_rate(100000, 100, 100000, 900), 1000 / 101000, places=5)
        self.assertEqual(wd.compute_combined_drop_rate(0, 0, 0, 0), 0.0)
        self.assertIsNone(wd.compute_combined_drop_rate(None, None, None, None))
        self.assertEqual(wd._delta_nonneg(20, 100), 20)

    def test_read_filter_meta_and_host_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            flt = root / "filter.json"
            flt.write_text('{"version": 5, "protocols": ["tls"], "updatedAt": "2026-12-11T00:00:00Z"}', encoding="utf-8")
            meta = wd.read_filter_meta(str(flt))
            self.assertEqual(meta["version"], 5)
            self.assertEqual(len(meta["policyHash"]), 12)
            self.assertEqual(meta["updatedAt"], "2026-12-11T00:00:00Z")

            p_mem = root / "meminfo"
            p_mem.write_text("MemTotal: 8000000 kB\nMemAvailable: 6000000 kB\n", encoding="utf-8")
            self.assertAlmostEqual(wd.read_proc_meminfo(str(p_mem))["used_pct"], 25.0, places=1)


if __name__ == "__main__":
    unittest.main()
