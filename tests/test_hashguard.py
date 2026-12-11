"""Comprehensive unit and integration test suite for hashguard."""

from __future__ import annotations

from contextlib import closing
import json
import os
import secrets
import shutil
import sqlite3
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
from pathlib import Path

from hashguard.cli import main as cli_main
from hashguard.core.charts import generate_forensic_charts
from hashguard.core.forensics import (
    analyze_static_timestomping,
    capture_file_record,
    detect_magic_type,
)
from hashguard.core.hashing import DEFAULT_CHUNK_SIZE, localize_modified_chunks, stream_file_forensics
from hashguard.core.models import FindingType, ForensicTimestamps, Severity
from hashguard.core.monitor import watch_directory
from hashguard.core.reporter import build_macb_timeline, export_timeline_csv, write_report
from hashguard.core.rules import RuleEngine, parse_yara_rules
from hashguard.core.scanner import create_baseline, run_integrity_scan
from hashguard.core.storage import ForensicStore
from hashguard.web.server import create_server


class TestHashingAndLocalization(unittest.TestCase):
    def test_single_pass_hash_entropy_and_chunk_localization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "large.bin"
            chunk_a = b"A" * 4096
            chunk_b = b"B" * 4096
            chunk_c = b"C" * 4096
            p.write_bytes(chunk_a + chunk_b + chunk_c)

            res1 = stream_file_forensics(p, chunk_size=4096)
            self.assertEqual(res1.size, 12288)
            self.assertEqual(len(res1.chunk_hashes), 3)
            self.assertLess(res1.entropy, 2.0)

            # Tamper only the middle chunk
            p.write_bytes(chunk_a + (b"X" * 4096) + chunk_c)
            res2 = stream_file_forensics(p, chunk_size=4096)
            self.assertNotEqual(res1.sha256, res2.sha256)

            diffs = localize_modified_chunks(res1.chunk_hashes, res2.chunk_hashes, 4096)
            self.assertEqual(len(diffs), 1)
            self.assertEqual(diffs[0]["chunk_index"], 1)
            self.assertEqual(diffs[0]["offset_start"], 4096)
            self.assertEqual(diffs[0]["offset_end"], 8191)
            self.assertEqual(diffs[0]["change"], "MODIFIED")


class TestForensicsAnalyzers(unittest.TestCase):
    def test_magic_masquerade_detection(self) -> None:
        pe_header = b"MZ\x90\x00\x03\x00\x00\x00"
        label, mismatch = detect_magic_type(pe_header, Path("notes.txt"))
        self.assertEqual(label, "PE/DOS Executable")
        self.assertTrue(mismatch)

        label_ok, mismatch_ok = detect_magic_type(pe_header, Path("app.exe"))
        self.assertEqual(label_ok, "PE/DOS Executable")
        self.assertFalse(mismatch_ok)

    def test_static_timestomping_heuristics(self) -> None:
        # Retrograde mtime before birthtime + subsecond zeroing
        ts = ForensicTimestamps(
            mtime_ns=1_700_000_000_000_000_000,  # exact .000000000
            atime_ns=1_700_000_100_123_456_789,
            ctime_ns=1_700_000_100_123_456_789,
            birthtime_ns=1_700_000_100_123_456_789,
        )
        indicators = analyze_static_timestomping(ts, now_ns=1_700_000_200_000_000_000)
        self.assertTrue(any("RETROGRADE_MTIME_BEFORE_BIRTHTIME" in i for i in indicators))
        self.assertTrue(any("SUBSECOND_NANOSECOND_ZEROING_ON_MTIME" in i for i in indicators))


class TestTamperDetectionAndCustody(unittest.TestCase):
    def test_full_tamper_detection_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "scope"
            target.mkdir()
            db_path = root / "forensics.db"
            store = ForensicStore(db_path=db_path, custody_key=b"test-custody-key-32-bytes-long!!")

            f_mod = target / "config.ini"
            f_mod.write_text("mode=safe\n", encoding="utf-8")

            f_enc = target / "notes.txt"
            f_enc.write_text("plain text data\n" * 40, encoding="utf-8")

            f_mov = target / "old_name.log"
            f_mov.write_text("immutable log line\n", encoding="utf-8")

            f_del = target / "deleted.txt"
            f_del.write_text("will be removed\n", encoding="utf-8")

            meta = create_baseline(store, target, name="unit-test-baseline")
            self.assertEqual(meta["file_count"], 4)

            # Clean scan first
            clean_scan = run_integrity_scan(store, target, baseline_id=meta["baseline_id"])
            self.assertEqual(clean_scan.status, "INTEGRITY_VERIFIED")
            self.assertEqual(clean_scan.verified_clean, 4)
            self.assertEqual(len(clean_scan.findings), 0)

            # Apply tamper actions
            f_mod.write_text("mode=pwned\n", encoding="utf-8")
            os.utime(f_mod, (1580000000, 1580000000))  # timestomp backward

            f_enc.write_bytes(secrets.token_bytes(2048))  # high entropy spike
            shutil.move(str(f_mov), str(target / "new_name.log"))  # rename
            f_del.unlink()  # delete
            (target / "fake_image.png").write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)  # masquerade

            tamper_scan = run_integrity_scan(store, target, baseline_id=meta["baseline_id"])
            self.assertEqual(tamper_scan.status, "TAMPER_DETECTED")
            ftypes = {f.finding_type for f in tamper_scan.findings}
            self.assertIn(FindingType.CONTENT_MODIFIED, ftypes)
            self.assertIn(FindingType.TIMESTOMP_DETECTED, ftypes)
            self.assertIn(FindingType.ENTROPY_ANOMALY, ftypes)
            self.assertIn(FindingType.FILE_RENAMED, ftypes)
            self.assertIn(FindingType.FILE_DELETED, ftypes)
            self.assertIn(FindingType.FILE_CREATED, ftypes)
            self.assertIn(FindingType.MASQUERADE_DETECTED, ftypes)
            self.assertIn(FindingType.RULE_MATCH, ftypes)

            # Verify reports and timeline
            _, html_path = write_report(store, "html", root / "rep.html", scan_id=tamper_scan.scan_id)
            self.assertTrue(html_path and html_path.exists())
            self.assertIn("TAMPER_DETECTED", html_path.read_text(encoding="utf-8"))

            loaded = store.get_baseline(meta["baseline_id"])
            self.assertIsNotNone(loaded)
            tl = build_macb_timeline(loaded[1])
            self.assertGreaterEqual(len(tl), 4)
            self.assertIn("timestamp,macb,rel_path", export_timeline_csv(tl))

    def test_evidence_db_tampering_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "data"
            target.mkdir()
            (target / "a.txt").write_text("hello", encoding="utf-8")

            db_path = root / "custody.db"
            store = ForensicStore(db_path=db_path, custody_key=b"secret")
            meta = create_baseline(store, target, name="seal-test")

            chain_ok, count, _ = store.verify_audit_chain()
            self.assertTrue(chain_ok)
            self.assertGreaterEqual(count, 1)

            # Directly tamper with stored baseline_files row in SQLite
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute("UPDATE baseline_files SET sha256 = '0000' WHERE rel_path = 'a.txt'")
                conn.execute(
                    "UPDATE baseline_files SET record_json = replace(record_json, '\"size\": 5', '\"size\": 999')"
                )
                conn.execute("UPDATE audit_ledger SET event_type = 'FORGED_EVENT' WHERE seq = 1")
                conn.commit()

            scan = run_integrity_scan(store, target, baseline_id=meta["baseline_id"])
            self.assertFalse(scan.baseline_hmac_valid)
            self.assertFalse(scan.chain_valid)
            self.assertEqual(scan.status, "COMPROMISED_EVIDENCE")


class TestWatchCLIAndWebServer(unittest.TestCase):
    def test_continuous_watch_and_alert_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "watched"
            target.mkdir()
            f = target / "doc.txt"
            f.write_text("v1", encoding="utf-8")

            store = ForensicStore(db_path=root / "w.db")
            meta = create_baseline(store, target)
            alert_log = root / "alerts.jsonl"

            def _mutate_on_cycle(cycle: int, _summary) -> None:
                if cycle == 1:
                    f.write_text("v2-tampered", encoding="utf-8")

            summaries = watch_directory(
                store=store,
                target_path=target,
                baseline_id=meta["baseline_id"],
                interval_sec=0.1,
                max_cycles=2,
                alert_log_path=alert_log,
                on_cycle=_mutate_on_cycle,
            )
            self.assertEqual(len(summaries), 2)
            self.assertEqual(len(summaries[0].findings), 0)
            self.assertGreaterEqual(len(summaries[1].findings), 1)
            self.assertTrue(alert_log.exists())
            lines = alert_log.read_text(encoding="utf-8").strip().splitlines()
            self.assertGreaterEqual(len(lines), 1)

    def test_cli_demo_and_web_api(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rep = root / "demo.html"
            rc = cli_main(["demo", "--report-out", str(rep)])
            self.assertEqual(rc, 0)
            self.assertTrue(rep.exists())

            # Test web server API endpoints
            target = root / "web_target"
            target.mkdir()
            sample = target / "sample.txt"
            sample.write_text("forensic payload", encoding="utf-8")

            store = ForensicStore(db_path=root / "web.db")
            server = create_server(store, host="127.0.0.1", port=0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                # 1. GET /
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn(b"hashguard", resp.read())

                # 2. POST /api/baselines
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/baselines",
                    data=json.dumps({"path": str(target), "name": "api-bl"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req) as resp:
                    self.assertEqual(resp.status, 201)
                    bl = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(bl["file_count"], 1)

                # 3. POST /api/scan
                req_scan = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/scan",
                    data=json.dumps({"baseline_id": bl["baseline_id"]}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req_scan) as resp:
                    scan_data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(scan_data["status"], "INTEGRITY_VERIFIED")

                # 4. GET /api/inspect
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/api/inspect?path={urllib.parse.quote(str(sample))}"
                ) as resp:
                    insp = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(insp["size"], len("forensic payload"))
                    self.assertEqual(insp["rule_matches"], [])

                # 5. GET /api/rules and POST /api/hunt
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/rules") as resp:
                    rules_data = json.loads(resp.read().decode("utf-8"))
                    self.assertGreaterEqual(len(rules_data["rules"]), 5)

                ioc_file = target / "evil.ps1"
                ioc_file.write_text("vssadmin delete shadows /all /quiet\n", encoding="utf-8")
                req_hunt = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/hunt",
                    data=json.dumps({"path": str(target)}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req_hunt) as resp:
                    hunt_data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(len(hunt_data["matches"]), 1)
                    self.assertEqual(hunt_data["matches"][0]["rule_name"], "ShadowCopy_Inhibition")
            finally:
                server.shutdown()
                server.server_close()


class TestYaraRuleEngine(unittest.TestCase):
    def test_custom_yar_parsing_and_conditions(self) -> None:
        yar_src = r'''
        /* Custom forensic signature */
        rule Custom_Dropper_IOC : dropper custom {
            meta:
                author = "analyst"
                severity = "CRITICAL"
                description = "Detects custom hex + wide string + regex indicator"
            strings:
                $mz = { 4D 5A 90 ?? 03 }
                $cmd = "Invoke-Mimikatz" nocase ascii wide
                $url = /https?:\/\/evil\.example\.org\/[a-z0-9]+/i
            condition:
                $mz at 0 and ($cmd or $url) and filesize < 1MB
        }
        '''
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            yar_file = root / "custom.yar"
            yar_file.write_text(yar_src, encoding="utf-8")

            engine = RuleEngine.with_builtin([yar_file])
            payload = b"MZ\x90\x00\x03\x00" + "Invoke-Mimikatz".encode("utf-16-le") + b" padding"
            hits = engine.scan_bytes(payload)
            names = {h.rule_name for h in hits}
            self.assertIn("Custom_Dropper_IOC", names)

            custom_hit = next(h for h in hits if h.rule_name == "Custom_Dropper_IOC")
            self.assertEqual(custom_hit.severity, Severity.CRITICAL)
            self.assertEqual(custom_hit.tags, ["dropper", "custom"])

            # Verify CLI rules hunt and custom --rules integration in scan
            target = root / "vol"
            target.mkdir()
            (target / "clean.txt").write_text("ok", encoding="utf-8")
            store = ForensicStore(db_path=root / "rules.db")
            meta = create_baseline(store, target, name="rules-bl")
            (target / "payload.bin").write_bytes(payload)

            scan = run_integrity_scan(store, target, rule_engine=engine)
            rule_findings = [f for f in scan.findings if f.finding_type == FindingType.RULE_MATCH]
            self.assertTrue(any(f.details["rule_name"] == "Custom_Dropper_IOC" for f in rule_findings))

            rc_list = cli_main(["rules", "list", "--rules", str(yar_file)])
            self.assertEqual(rc_list, 0)
            rc_hunt = cli_main(["rules", "hunt", str(target), "--rules", str(yar_file)])
            self.assertEqual(rc_hunt, 2)

            charts_dir = root / "charts"
            chart_paths = generate_forensic_charts(store, out_dir=charts_dir, baseline_id=meta["baseline_id"], scan_id=scan.scan_id)
            self.assertEqual(len(chart_paths), 3)
            for cp in chart_paths:
                self.assertTrue(cp.exists())
                self.assertGreater(cp.stat().st_size, 1000)


if __name__ == "__main__":
    unittest.main()
