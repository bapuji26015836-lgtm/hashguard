"""Zero-dependency HTTP server and REST API for the hashguard forensic web console."""

from __future__ import annotations

import json
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from hashguard import __app_name__, __domain__, __title__, __version__
from hashguard.core.forensics import capture_file_record, ns_to_iso
from hashguard.core.reporter import build_macb_timeline, write_report
from hashguard.core.rules import RuleEngine
from hashguard.core.scanner import create_baseline, run_integrity_scan, walk_target_files
from hashguard.core.storage import ForensicStore

STATIC_DIR = Path(__file__).parent / "static"


class ForensicHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer bound to a ForensicStore instance."""

    def __init__(self, server_address: tuple[str, int], store: ForensicStore) -> None:
        self.store = store
        super().__init__(server_address, ForensicRequestHandler)


class ForensicRequestHandler(BaseHTTPRequestHandler):
    """HTTP handler serving the forensic UI and JSON/report APIs."""

    server: ForensicHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress noisy default stderr logging; keep console clean
        return

    def _send_json(self, payload: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, text: str, content_type: str, filename: str | None = None) -> None:
        body = text.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/" or path == "/index.html":
            index_file = STATIC_DIR / "index.html"
            self._send_text(index_file.read_text(encoding="utf-8"), "text/html; charset=utf-8")
            return

        if path == "/api/overview":
            store = self.server.store
            chain_ok, chain_count, chain_err = store.verify_audit_chain()
            baselines = store.list_baselines()
            for b in baselines:
                loaded = store.get_baseline(b["baseline_id"])
                b["hmac_valid"] = store.verify_baseline_hmac(loaded[0], loaded[1]) if loaded else False

            scans = store.list_scans(limit=15)
            latest_scan = scans[0] if scans else None
            ledger = store.get_audit_ledger(limit=50)
            self._send_json(
                {
                    "app": __app_name__,
                    "title": __title__,
                    "domain": __domain__,
                    "version": __version__,
                    "db_path": str(store.db_path),
                    "custody": {
                        "chain_valid": chain_ok,
                        "chain_entries": chain_count,
                        "chain_error": chain_err,
                    },
                    "baselines": baselines,
                    "latest_scan": latest_scan,
                    "recent_scans": scans,
                    "audit_ledger": ledger,
                }
            )
            return

        if path == "/api/timeline":
            baseline_id = qs.get("baseline", [None])[0]
            loaded = self.server.store.get_baseline(baseline_id)
            if not loaded:
                self._send_json({"events": []})
                return
            meta, records = loaded
            events = build_macb_timeline(records)
            self._send_json({"baseline": meta, "events": events[:500]})
            return

        if path == "/api/rules":
            engine = RuleEngine.with_builtin()
            self._send_json(
                {
                    "rules": [
                        {
                            "name": r.name,
                            "severity": r.severity.value,
                            "tags": r.tags,
                            "strings": len(r.strings),
                            "meta": r.meta,
                            "source": r.source,
                        }
                        for r in engine.rules
                    ]
                }
            )
            return

        if path == "/api/inspect":
            target = qs.get("path", [""])[0]
            if not target:
                self._send_json({"error": "Missing path parameter"}, status=HTTPStatus.BAD_REQUEST)
                return
            fpath = Path(target).expanduser().resolve()
            if not fpath.is_file():
                self._send_json({"error": f"Regular file not found: {fpath}"}, status=HTTPStatus.NOT_FOUND)
                return
            rec = capture_file_record(fpath, fpath.parent)
            engine = RuleEngine.with_builtin()
            data = rec.to_dict()
            data["rule_matches"] = [m.to_dict() for m in engine.scan_file(fpath)]
            data["timestamps_iso"] = {
                "mtime": ns_to_iso(rec.timestamps.mtime_ns),
                "atime": ns_to_iso(rec.timestamps.atime_ns),
                "ctime": ns_to_iso(rec.timestamps.ctime_ns),
                "birthtime": ns_to_iso(rec.timestamps.birthtime_ns),
            }
            self._send_json(data)
            return

        if path == "/api/report":
            fmt = qs.get("format", ["html"])[0].lower()
            scan_id = qs.get("scan_id", [None])[0]
            try:
                content, _ = write_report(self.server.store, fmt=fmt, scan_id=scan_id)
                mime = {
                    "html": "text/html; charset=utf-8",
                    "json": "application/json; charset=utf-8",
                    "csv": "text/csv; charset=utf-8",
                }.get(fmt, "text/plain; charset=utf-8")
                self._send_text(content, mime, filename=f"hashguard-report.{fmt}")
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return

        if parsed.path == "/api/hunt":
            target = body.get("path")
            if not target:
                self._send_json({"error": "Field 'path' is required"}, status=HTTPStatus.BAD_REQUEST)
                return
            try:
                tpath = Path(target).expanduser().resolve()
                if not tpath.exists():
                    raise FileNotFoundError(f"Path not found: {tpath}")
                extra = body.get("rules") or None
                engine = RuleEngine.with_builtin([extra] if isinstance(extra, str) else extra)
                files, _ = walk_target_files(tpath)
                hits: list[dict[str, Any]] = []
                for fp in files:
                    try:
                        for m in engine.scan_file(fp):
                            hits.append({"file": str(fp), **m.to_dict()})
                    except OSError:
                        continue
                self._send_json({"target": str(tpath), "files_scanned": len(files), "matches": hits})
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return

        self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        try:
            body = self._read_json_body()
        except Exception as exc:
            self._send_json({"error": f"Invalid JSON body: {exc}"}, status=HTTPStatus.BAD_REQUEST)
            return

        if parsed.path == "/api/baselines":
            target = body.get("path")
            if not target:
                self._send_json({"error": "Field 'path' is required"}, status=HTTPStatus.BAD_REQUEST)
                return
            try:
                meta = create_baseline(
                    store=self.server.store,
                    target_path=target,
                    name=body.get("name") or None,
                )
                self._send_json(meta, status=HTTPStatus.CREATED)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return

        if parsed.path == "/api/scan":
            try:
                summary = run_integrity_scan(
                    store=self.server.store,
                    target_path=body.get("path") or None,
                    baseline_id=body.get("baseline_id") or None,
                    persist=True,
                )
                self._send_json(summary.to_dict())
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return

        if parsed.path == "/api/hunt":
            target = body.get("path")
            if not target:
                self._send_json({"error": "Field 'path' is required"}, status=HTTPStatus.BAD_REQUEST)
                return
            try:
                tpath = Path(target).expanduser().resolve()
                if not tpath.exists():
                    raise FileNotFoundError(f"Path not found: {tpath}")
                extra = body.get("rules") or None
                engine = RuleEngine.with_builtin([extra] if isinstance(extra, str) else extra)
                files, _ = walk_target_files(tpath)
                hits: list[dict[str, Any]] = []
                for fp in files:
                    try:
                        for m in engine.scan_file(fp):
                            hits.append({"file": str(fp), **m.to_dict()})
                    except OSError:
                        continue
                self._send_json({"target": str(tpath), "files_scanned": len(files), "matches": hits})
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
            return

        self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)


def create_server(store: ForensicStore, host: str = "127.0.0.1", port: int = 8420) -> ForensicHTTPServer:
    """Create and return a configured ForensicHTTPServer (useful for testing)."""
    return ForensicHTTPServer((host, port), store)


def run_server(store: ForensicStore, host: str = "127.0.0.1", port: int = 8420) -> None:
    """Start the interactive forensic web console and block until interrupted."""
    server = create_server(store, host=host, port=port)
    print(f"hashguard Forensic Console listening on http://{host}:{port}")
    print(f"Forensic DB: {store.db_path}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down forensic console...")
    finally:
        server.server_close()
