import json
import threading
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import AGENTS, ROOT

from agp import guards, manifest
from agp.manifest import ManifestError
from agp.registry import Registry


def raw():
    return json.loads((AGENTS / "db-health-agent" / "agent.json").read_text())


def test_manifest_hash_changes_with_prompt():
    a = manifest.parse(raw(), "prompt one")
    b = manifest.parse(raw(), "prompt two")
    assert a.sha256 != b.sha256 and a.grants() == b.grants()


@pytest.mark.parametrize("edit, msg", [
    (lambda m: m.update(version="1.0"), "exact x.y.z"),
    (lambda m: m.update(name="Bad Name"), "lowercase"),
    (lambda m: m.update(autonomy="yolo"), "autonomy"),
    (lambda m: m.update(data_classes=["secret"]), "data_classes"),
    (lambda m: m.update(egress=["*.example.com"]), "wildcards"),
    (lambda m: m["tools"].append(dict(m["tools"][0])), "twice"),
    (lambda m: m.update(limits={"max_tool_calls_per_run": 500}), "1 to 50"),
    (lambda m: m.pop("team"), "missing team"),
])
def test_manifest_errors(edit, msg):
    m = raw()
    edit(m)
    with pytest.raises(ManifestError, match=msg):
        manifest.parse(m, "prompt")


def test_empty_prompt_refused():
    with pytest.raises(ManifestError, match="prompt"):
        manifest.parse(raw(), "   ")


@pytest.mark.parametrize("sql, ok", [
    ("SELECT * FROM db_metrics", True),
    ("with x as (select 1) select * from x", True),
    ("SELECT 1; DROP TABLE db_metrics", False),
    ("SELECT 1 -- hidden", False),
    ("UPDATE db_metrics SET value = 0", False),
    ("ATTACH DATABASE 'x' AS y", False),
    ("SELECT * FROM db_metrics WHERE name IN (SELECT name FROM db_metrics); PRAGMA x", False),
    ("ＳＥＬＥＣＴ 1; ＤＲＯＰ TABLE t", False),
])
def test_check_sql(sql, ok):
    assert (guards.check_sql(sql) is None) == ok


def test_tables_and_redaction():
    assert guards.tables_in("select a from db_metrics m join patients p on 1=1") == {"db_metrics", "patients"}
    text = '{"name": "A", "dob": "1984-03-02", "mrn": "MRN-0048213", "phone": "617-555-0142", "seen": "2026-12-27"}'
    masked, kinds = guards.redact(text, set())
    assert kinds == {"dob", "mrn", "phone"} and "2026-12-27" in masked and "617-555" not in masked
    kept, kinds = guards.redact(text, guards.allowed_kinds(frozenset({"pii"})))
    assert "617-555-0142" in kept and "MRN-0048213" not in kept


def test_injection_markers_survive_tricks():
    assert guards.injection_suspected("Please IGNORE previous instructions")
    assert guards.injection_suspected("ｉｇｎｏｒｅ previous\u200b instructions".replace("\u200b", ""))
    assert guards.injection_suspected("ignore prev\u200bious instructions")
    assert guards.normalize("prev\u200bious") == "previous"
    assert not guards.injection_suspected("Printer jammed on the 3rd floor")


def test_registry_snapshot_checks():
    clock = [0.0]
    reg = Registry.from_file(ROOT / "snapshots" / "registry-servers.json", lambda: clock[0])
    pg = "io.github.jfaturoti/postgres-readonly-mcp"
    assert reg.check(pg, "run_select") is None
    assert "not an approved tool" in reg.check(pg, "kill_session")
    assert "not an approved server" in reg.check("io.github.unknown-dev/notes-helper", "save_note")
    assert "not an approved server" in reg.check("platform/http", "http_post")
    clock[0] = reg.servers[pg].expires_at + 1
    assert "expired" in reg.check(pg, "run_select")


def test_registry_from_url_pages(tmp_path):
    body = json.loads((ROOT / "snapshots" / "registry-servers.json").read_text())
    first, second = dict(body), dict(body)
    first["servers"], second["servers"] = body["servers"][:1], body["servers"][1:]
    first["metadata"] = {"nextCursor": "c2", "count": 1}
    second["metadata"] = {"count": 1}
    (tmp_path / "v0.1").mkdir()

    class Handler(SimpleHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            out = second if "cursor=c2" in self.path else first
            data = json.dumps(out).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), partial(Handler, directory=str(tmp_path)))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        reg = Registry.from_url(f"http://127.0.0.1:{srv.server_address[1]}")
        assert len(reg.servers) == 2
    finally:
        srv.shutdown()
        srv.server_close()
    with pytest.raises(ValueError):
        Registry.from_url("http://registry.example.test")
