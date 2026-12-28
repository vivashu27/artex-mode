#!/usr/bin/env python3
"""recon-toolkit behaviour: where traffic may go, and what the coverage ledger says is owed."""
import argparse
import atexit
import contextlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
RECON = ROOT / "recon-toolkit" / "recon"
sys.path.insert(0, str(RECON))

import recon  # noqa: E402
from reconlib import cdp, checks, coverage, db, ingest, jsmine, reclassify, runner, scope, stages  # noqa: E402


class Program:
    """A throwaway program on disk: scope text in, ledger out."""

    def __init__(self, scope_text, **cfg):
        self.dir = Path(tempfile.mkdtemp(prefix="recon-test-")) / "t"
        self.dir.mkdir()
        atexit.register(shutil.rmtree, self.dir.parent, True)
        (self.dir / "config.json").write_text(json.dumps(cfg))
        self.conn = db.connect(self.dir / "recon.db")
        self.conn.execute("INSERT INTO runs(id,started_at,status) VALUES('r1',?,'finished')", (db.now(),))
        self.cfg = {"browse_delay_s": 0, "js_wayback": False, **cfg}
        self.set_scope(scope_text)

    def set_scope(self, text):
        f = self.dir / "scope.txt"
        f.write_text(text)
        scope.sync_scope_to_db(self.conn, scope.parse_scope_file(f))
        self.scope = scope.load_scope(self.conn)
        reclassify.reclassify(self.conn, self.scope, self.cfg)
        self.ctx = stages.Ctx("t", self.dir, self.conn, "r1", self.dir / "runs" / "r1", self.scope, self.cfg)

    def owed(self):
        return coverage.owed(self.conn, self.cfg)

    def cli(self, *args):
        return subprocess.run([sys.executable, str(RECON / "recon.py"), *args], capture_output=True, text=True,
                              env={**os.environ, "RECON_HOME": str(self.dir.parent)})


@contextlib.contextmanager
def fake_tools(**scripts):
    """Only these shell scripts (plus the system's own tools) are installed."""
    with tempfile.TemporaryDirectory(prefix="recon-bin-") as d:
        for name, body in scripts.items():
            (Path(d) / name).write_text("#!/bin/sh\n" + body + "\n")
            (Path(d) / name).chmod(0o755)
        with mock.patch.object(runner, "EXTRA_PATHS", []), mock.patch.dict(os.environ, {"PATH": f"{d}:/usr/bin:/bin"}):
            yield


class ScopeRuleTest(unittest.TestCase):
    def classify(self, text, url):
        return Program(text).scope.classify_url(url)[0]

    def test_url_rule_does_not_match_a_lookalike_host(self):
        self.assertEqual(self.classify("https://app.example.com/", "https://app.example.com.evil.net/x"), "unknown")

    def test_url_rule_still_covers_paths_below_it(self):
        self.assertEqual(self.classify("https://app.example.com/", "https://app.example.com/a/b"), "in")
        self.assertEqual(self.classify("https://app.example.com/pub/", "https://app.example.com/pub"), "in")

    def test_excluded_host_beats_an_included_url(self):
        text = "[in]\nhttps://app.example.com/pub\n[out]\napp.example.com\n"
        self.assertEqual(self.classify(text, "https://app.example.com/pub/x"), "out")

    def test_excluded_path_does_not_exclude_an_included_sibling_path(self):
        text = "[in]\nhttps://app.example.com/pub\n[out]\nhttps://app.example.com/admin\n"
        self.assertEqual(self.classify(text, "https://app.example.com/pub/x"), "in")
        self.assertEqual(self.classify(text, "https://app.example.com/admin/x"), "out")


class Site:
    """Loopback web server that records which paths were requested."""

    def __init__(self, ip, pages):
        hits = self.hits = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                status, headers, body = pages.get(self.path, (404, {}, ""))
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body.encode())

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer((ip, 0), H)
        self.url = f"http://{ip}:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.srv.shutdown()
        self.srv.server_close()


HTML = {"Content-Type": "text/html"}


class OutboundTest(unittest.TestCase):
    """Nothing a stage follows, fetches or crawls may reach a host scope excludes."""

    def browse(self, program, pages):
        visited = []

        class FakeTab:
            def capture(self, url, **kw):
                visited.append(url)
                links = "".join(f'<a href="{u}">x</a>' for u in pages.get(url, []))
                return {"ok": True, "dom": f"<html><title>t</title>{links}</html>", "title": "t", "final_url": url, "requests": [], "cookies": []}

        class FakeChrome:
            cmd = ["chrome"]

            def __init__(self, *a, **kw):
                pass

            def open_tab(self):
                return FakeTab()

            def alive(self):
                return True

            def close(self):
                pass
        ingest.register_url(program.ctx, "https://www.foo.test/", "t", "seeds", live=True)
        with mock.patch.object(cdp, "Chrome", FakeChrome), mock.patch.object(stages.browserm, "find_chrome", lambda cfg: "chrome"):
            stages.stage_browse(program.ctx)
        return visited

    def test_crawl_never_visits_an_excluded_host(self):
        p = Program("*.foo.test\n!admin.foo.test\n", browse="all")
        visited = self.browse(p, {"https://www.foo.test/": ["https://admin.foo.test/", "https://shop.foo.test/"]})
        self.assertEqual(visited, ["https://www.foo.test/", "https://shop.foo.test/"])

    def test_crawl_follows_link_scope_only_to_its_depth(self):
        pages = {"https://www.foo.test/": ["https://one.foo.test/"], "https://one.foo.test/": ["https://two.foo.test/", "https://one.foo.test/a"]}
        self.assertEqual(self.browse(Program("www.foo.test\n", browse="all"), pages),
                         ["https://www.foo.test/", "https://one.foo.test/", "https://one.foo.test/a"])

    def test_crawl_stays_on_scoped_hosts_when_link_scope_is_off(self):
        pages = {"https://www.foo.test/": ["https://one.foo.test/", "https://www.foo.test/a"]}
        self.assertEqual(self.browse(Program("www.foo.test\n", browse="all", link_scope=False), pages),
                         ["https://www.foo.test/", "https://www.foo.test/a"])

    def test_script_fetch_does_not_follow_a_redirect_out_of_scope(self):
        with Site("127.0.0.2", {"/x.js": (200, {}, "evil")}) as outside:
            with Site("127.0.0.1", {"/a.js": (302, {"Location": outside.url + "/x.js"}, ""),
                                    "/b.js": (302, {"Location": "/c.js"}, ""), "/c.js": (200, {}, "ok()")}) as inside:
                p = Program("127.0.0.1\n")
                self.assertEqual(jsmine._fetch_script(p.ctx, inside.url + "/a.js", p.dir / "b", "a"), (None, None))
                self.assertEqual(jsmine._fetch_script(p.ctx, inside.url + "/b.js", p.dir / "b", "b"), (b"ok()", 200))
            self.assertEqual(outside.hits, [])

    def test_source_map_on_an_excluded_host_is_not_fetched(self):
        with Site("127.0.0.1", {}) as site:
            p = Program("*.foo.test\n!127.0.0.1\n!maps.foo.test\n")
            bodies = p.ctx.raw_dir / "browse" / "bodies"
            bodies.mkdir(parents=True)
            for i, target in enumerate((site.url + "/a.map", "https://maps.foo.test/a.map")):
                (bodies / f"{i}.js").write_text(f"x\n//# sourceMappingURL={target}")
                p.conn.execute("INSERT INTO requests(run_id,url,method,body_path,observed_at) VALUES('r1','https://www.foo.test/a.js','GET',?,?)",
                               (f"b/{i}.js", db.now()))
            checks.check_source_maps(p.ctx)
            self.assertEqual(site.hits, [])
            self.assertEqual(p.conn.execute("SELECT COUNT(*) FROM tool_runs WHERE tool='curl'").fetchone()[0], 0)

    @unittest.skipUnless(runner.which("katana"), "katana not installed")
    def test_katana_reports_but_does_not_request_excluded_targets(self):
        with Site("127.0.0.2", {}) as outside:
            home = f'<a href="{outside.url}/linked">x</a><a href="/hop">y</a><a href="/admin/a">z</a><a href="/ok">k</a>'
            with Site("127.0.0.1", {"/": (200, HTML, home), "/ok": (200, HTML, "ok"),
                                    "/hop": (302, {"Location": outside.url + "/redirected"}, "")}) as inside:
                p = Program(f"[in]\n{inside.url}/\n[out]\n127.0.0.2\n{inside.url}/admin\n")
                ingest.register_url(p.ctx, inside.url + "/", "t", "probe", live=True)
                with mock.patch.object(stages, "which", lambda t: None):
                    stages.stage_urls(p.ctx)
            self.assertEqual(outside.hits, [])
            self.assertIn("/ok", inside.hits)
            self.assertNotIn("/admin/a", inside.hits)
            self.assertIsNotNone(db.get_asset(p.conn, "url", outside.url + "/linked"))


class LedgerTest(unittest.TestCase):
    def test_removing_an_exclusion_queues_the_host_again(self):
        p = Program("*.foo.test\n10.0.0.0/30\n!legacy.foo.test\n!10.0.0.1\n")
        ingest.register_domain(p.ctx, "legacy.foo.test", "t", "seeds")
        ingest.register_ip(p.ctx, "10.0.0.1", "t", "seeds")
        self.assertEqual(p.owed(), {})
        p.set_scope("*.foo.test\n10.0.0.0/30\n")
        self.assertEqual(p.owed(), {("domain", "resolve"): 1, ("domain", "probe"): 1, ("domain", "urls"): 1,
                                    ("ip", "ports"): 1, ("ip", "probe"): 1})

    def test_excluding_a_host_clears_what_it_owed(self):
        p = Program("*.foo.test\n")
        ingest.register_domain(p.ctx, "legacy.foo.test", "t", "seeds")
        p.set_scope("*.foo.test\n!legacy.foo.test\n")
        self.assertEqual(p.owed(), {})

    def test_steps_switched_off_in_config_are_not_owed(self):
        p = Program("10.0.0.1\n", ports_enabled=False, probe_ips=False)
        ingest.register_ip(p.ctx, "10.0.0.1", "t", "seeds")
        self.assertEqual(p.owed(), {})
        self.assertEqual(coverage.gaps(p.conn, p.cfg)["counts"]["owed"]["ports"], 0)

    def test_verify_is_complete_only_when_nothing_is_owed(self):
        p = Program("10.0.0.1\n", ports_enabled=False)
        aid = ingest.register_ip(p.ctx, "10.0.0.1", "t", "seeds")
        p.conn.commit()
        r = p.cli("verify", "t")
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("NOT COMPLETE - 1 item(s) owed", r.stdout)
        self.assertEqual(json.loads(p.cli("gaps", "t", "--json").stdout)["counts"]["owed"]["probe"], 1)
        self.assertEqual(p.cli("report", "t").returncode, 0)
        db.set_coverage(p.conn, aid, "probe", "negative")
        p.conn.commit()
        r = p.cli("verify", "t")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_url_harvest_that_timed_out_still_owes_the_hosts_it_did_not_reach(self):
        p = Program("*.foo.test\n", gau_timeout=1)
        for h in ("a.foo.test", "b.foo.test"):
            ingest.register_domain(p.ctx, h, "t", "seeds")
        with fake_tools(gau="echo https://a.foo.test/x; exec sleep 30"):
            stages.stage_urls(p.ctx)
        rows = {r[0]: r[1] for r in p.conn.execute("SELECT a.canonical, c.status FROM coverage c JOIN assets a ON a.id=c.asset_id "
                                                   "WHERE a.type='domain' AND c.step='urls'")}
        self.assertEqual((rows["a.foo.test"], rows["b.foo.test"]), ("done", "pending"))

    def test_script_whose_mining_failed_stays_owed(self):
        p = Program("*.foo.test\n")
        uid = ingest.register_url(p.ctx, "https://www.foo.test/a.js", "t", "browse")
        (p.dir / "a.js").write_text("x()")
        p.conn.execute("INSERT INTO requests(run_id,url,url_asset_id,method,body_path,observed_at) VALUES('r1','u',?,'GET','a.js',?)", (uid, db.now()))
        with fake_tools(jsluice="exit 1"):
            jsmine.stage_js(p.ctx)
        self.assertEqual(p.owed()[("url", "js")], 1)

    def test_feedback_rounds_continue_for_logged_in_pages(self):
        p = Program("https://www.foo.test/\n")
        p.conn.commit()
        calls = []

        def browse(ctx):
            calls.append(1)
            uid = db.asset_id("url", "https://www.foo.test/")
            db.set_coverage(ctx.conn, uid, "browse@user", "pending" if len(calls) == 1 else "done")
        args = argparse.Namespace(program="t", stages="browse", notes=None, rounds=None, until_complete=False, session="user")
        with mock.patch.object(recon, "HOME", p.dir.parent), mock.patch.object(recon, "tool_version", lambda t: None), \
                mock.patch.dict(stages.STAGE_FUNCS, browse=browse), \
                contextlib.redirect_stdout(io.StringIO()):
            recon.cmd_run(args)
        self.assertEqual(len(calls), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
