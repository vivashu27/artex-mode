#!/usr/bin/env python3
"""End-to-end tests for the upgraded artex-mode engine and pipeline."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SCRIPTS = ROOT / "artex-mode" / "scripts"
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SCRIPTS))

import bench_pipeline  # noqa: E402
import poc_runner  # noqa: E402
import whitebox_map  # noqa: E402

FIXTURE = HERE / "fixtures" / "whitebox_app"
GRAPH = SCRIPTS / "artex_graph.py"
INIT = SCRIPTS / "init_workspace.sh"
BUILDER = ROOT / "artex-mode" / "templates" / "html-report-builder.py"


def run_g(ws, *args, env=None):
    full = os.environ.copy()
    if env:
        full.update(env)
    return subprocess.run([sys.executable, str(GRAPH), "--workspace", str(ws)] + list(args),
                          capture_output=True, text=True, env=full)


class PipelineBenchTest(unittest.TestCase):
    def test_new_pipeline_beats_previous_gate(self):
        res = bench_pipeline.evaluate(verbose=False)
        self.assertEqual(res["new"]["accepted_fp"], 0, res["rows"])
        self.assertEqual(res["new"]["accepted_tp"], res["ground_truth"]["true_positive"])
        self.assertEqual(res["new"]["precision"], 1.0)
        self.assertGreater(res["new"]["precision"], res["old"]["precision"])
        self.assertGreaterEqual(res["new"]["accepted_tp"], res["old"]["accepted_tp"])
        self.assertEqual(res["new"]["readable_poc"], res["ground_truth"]["true_positive"])
        self.assertGreater(res["old"]["accepted_fp"], 0)


class PocLintTest(unittest.TestCase):
    def _write(self, text, name="poc.py"):
        d = tempfile.mkdtemp(prefix="poc-lint-")
        p = Path(d) / name
        p.write_text(text)
        return p

    def test_valid_minimal_poc(self):
        p = self._write(
            "#!/usr/bin/env python3\n"
            "# POC: demo\n# FINDING: d1\n# TARGET: http://x\n"
            "# PREREQUISITES: none\n# EXPECTED: 200\n# STOP: once\n"
            "import os\n"
            "if os.environ.get('POC_MODE') == 'attack':\n"
            "    print('POC-CONFIRMED')\n"
            "else:\n"
            "    print('POC-CONTROL-CLEAN')\n")
        errors, warnings, header = poc_runner.lint_poc(str(p), "d1")
        self.assertEqual(errors, [])

    def test_missing_header_is_rejected(self):
        p = self._write("import os\nprint('POC-CONFIRMED')\nprint('POC-CONTROL-CLEAN')\n")
        errors, _, _ = poc_runner.lint_poc(str(p), "d1")
        self.assertTrue(any("header missing" in e for e in errors))

    def test_hardcoded_secret_is_rejected(self):
        p = self._write(
            "#!/usr/bin/env python3\n"
            "# POC: demo\n# FINDING: d1\n# TARGET: http://x\n"
            "# PREREQUISITES: none\n# EXPECTED: 200\n# STOP: once\n"
            "TOKEN = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop'\n"
            "import os\n"
            "print('POC-CONFIRMED' if os.environ.get('POC_MODE') == 'attack' else 'POC-CONTROL-CLEAN')\n")
        errors, _, _ = poc_runner.lint_poc(str(p), "d1")
        self.assertTrue(any("hardcoded" in e for e in errors))

    def test_mode_selection_required(self):
        p = self._write(
            "#!/usr/bin/env python3\n"
            "# POC: demo\n# FINDING: d1\n# TARGET: http://x\n"
            "# PREREQUISITES: none\n# EXPECTED: 200\n# STOP: once\n"
            "print('POC-CONFIRMED'); print('POC-CONTROL-CLEAN')\n")
        errors, _, _ = poc_runner.lint_poc(str(p), "d1")
        self.assertTrue(any("select attack/control mode" in e for e in errors))


class WhiteboxTest(unittest.TestCase):
    def test_map_finds_routes_sinks_deps(self):
        res = whitebox_map.scan_source(str(FIXTURE), label="fixture")
        self.assertGreaterEqual(res["totals"]["routes"], 5)
        self.assertGreaterEqual(res["totals"]["sinks"], 4)
        self.assertGreaterEqual(res["totals"]["secrets"], 1)
        self.assertGreaterEqual(res["totals"]["dependencies"], 2)
        kinds = {c["kind"] for c in res["candidates"]}
        self.assertIn("sql", kinds)
        self.assertIn("command", kinds)
        self.assertIn("file", kinds)
        paths = {r["path"] for r in res["routes"]}
        self.assertIn("/api/users/<int:user_id>", paths)
        self.assertIn("/api/admin/export", paths)

    def test_whitebox_workspace_scan_import_and_live_verify(self):
        with tempfile.TemporaryDirectory(prefix="artex-wb-") as td:
            ws = Path(td) / "ws"
            r = subprocess.run(["bash", str(INIT), "--source", str(FIXTURE), "--mode", "whitebox",
                                "127.0.0.1", "2", "127.0.0.1", str(ws)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            g = lambda *a: run_g(ws, *a)
            out = g("whitebox", "scan", "--path", str(FIXTURE), "--label", "fixture")
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            self.assertIn("imported:", out.stdout)
            map_json = ws / "whitebox" / "fixture" / "source-map.json"
            self.assertTrue(map_json.is_file())
            data = json.loads(map_json.read_text())
            self.assertGreaterEqual(data["totals"]["routes"], 5)
            asset_list = g("asset-list").stdout
            self.assertIn("source", asset_list)
            self.assertIn("route", asset_list)
            status = g("status").stdout
            self.assertIn("mode     : whitebox | sources 1", status)

            # static-analysis finding cannot be verified even with a code location
            a_static = g("asset-add", "--type", "endpoint", "--value", "http://127.0.0.1:9/api/users/{id}")
            aid_static = a_static.stdout.split()[0]
            ev = ws / "evidence" / "raw" / "static.txt"
            ev.write_text("HTTP 200\n")
            args = ["add", "--type", "finding", "--title", "Static SQLi lead",
                    "--asset", aid_static, "--severity", "high", "--class", "CWE-89",
                    "--impact", "read any row", "--measured", "1 of 1",
                    "--proof-basis", "static-analysis", "--counterevidence", "none",
                    "--cvss-vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    "--poc-prereq", "local fixture app", "--poc-step", "open the page -> rows",
                    "--code-loc", "app.py:15", "--evidence", "evidence/raw/static.txt",
                    "--actor", "w1"]
            add = g(*args)
            self.assertEqual(add.returncode, 0, add.stdout + add.stderr)
            fid = add.stdout.strip().split()[0]
            review = g("review", "--id", fid)
            self.assertIn("proof-basis static-analysis", review.stdout)

            # live PoC from the fixture source endpoint, verified with code location
            with bench_pipeline.Lab() as lab:
                base = lab.base
                secret = ws / "bb" / "secrets" / "token_alpha.txt"
                secret.write_text("token-alpha")
                os.chmod(secret, 0o600)
                # fresh live endpoint asset for the fixture route
                a = g("asset-add", "--type", "endpoint", "--value", base + "/api/users/{id}")
                aid = a.stdout.split()[0]
                ev2 = ws / "evidence" / "raw" / "wb_bola.txt"
                st, body = bench_pipeline.http_get(base + "/api/users/2",
                                                   {"Authorization": "Bearer token-alpha"})
                ev2.write_text("HTTP %s\n%s\n" % (st, body))
                args2 = ["add", "--type", "finding", "--title", "Whitebox BOLA on /api/users/{id}",
                         "--asset", aid, "--severity", "high", "--class", "CWE-639",
                         "--impact", "cross-tenant read from source-guided route",
                         "--measured", "1 of 1 swapped id returned a foreign tenant row",
                         "--proof-basis", "executed-live", "--counterevidence", "control id 1",
                         "--cvss-vector", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
                         "--poc-prereq", "local fixture lab",
                         "--poc-step", "request /api/users/2 with alpha token -> bob row",
                         "--code-loc", "app.py:15",
                         "--evidence", str(ev2.relative_to(ws)), "--actor", "w1"]
                add2 = g(*args2)
                self.assertEqual(add2.returncode, 0, add2.stdout + add2.stderr)
                fid2 = add2.stdout.strip().split()[0]
                pdir = ws / "pocs" / fid2
                pdir.mkdir(parents=True, exist_ok=True)
                script = pdir / "poc.py"
                script.write_text(bench_pipeline.poc_bola(fid2, base))
                pr = g("poc-run", "--id", fid2, "--script", str(script.relative_to(ws)),
                       "--env", "LAB_URL=" + base,
                       "--secret-env", "ARTEX_TOKEN_A=bb/secrets/token_alpha.txt")
                self.assertEqual(pr.returncode, 0, pr.stdout + pr.stderr)
                replay = ws / "evidence" / "parsed" / "verify.txt"
                replay.parent.mkdir(parents=True, exist_ok=True)
                replay.write_text("fresh replay\n")
                vr = g("verify", "--id", fid2, "--evidence", str(replay.relative_to(ws)),
                       "--repro", "curl " + base + "/api/users/2", "--actor", "verifier")
                self.assertEqual(vr.returncode, 0, vr.stdout + vr.stderr)
                # render default includes only verified; draft mode includes static lead
                out_verified = g("render")
                self.assertEqual(out_verified.returncode, 0, out_verified.stderr)
                self.assertIn(fid2, out_verified.stdout)
                self.assertNotIn(fid, out_verified.stdout)
                out_all = g("render", "--include-unverified")
                self.assertIn(fid, out_all.stdout)
                self.assertIn("Code locations", out_verified.stdout)
                self.assertIn("Executable POC", out_verified.stdout)


class VerifiedWorkspace(unittest.TestCase):
    """Starts from one finding (d1, written by w1) that has just been verified."""

    def setUp(self):
        td = tempfile.TemporaryDirectory(prefix="artex-gate-")
        self.addCleanup(td.cleanup)
        self.ws = Path(td.name) / "ws"
        subprocess.run(["bash", str(INIT), "acme.test", "2", "acme.test", str(self.ws)], check=True, capture_output=True)
        self.ok("asset-add", "--type", "root_domain", "--value", "acme.test")
        self.ok("asset-add", "--type", "root_domain", "--value", "other.test")
        self.finding("BOLA on /v1/users", "--code-loc", "app.py:3")
        self.poc("d1")
        self.ok("poc-run", "--id", "d1", "--script", "pocs/d1/poc.py")
        self.verify("d1")

    def g(self, *args):
        return run_g(self.ws, *args)

    def ok(self, *args):
        r = self.g(*args)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r

    def file(self, name, text="x\n"):
        p = self.ws / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return name

    def finding(self, title, *extra, asset="a1", severity="high"):
        self.ok("add", "--type", "finding", "--title", title, "--asset", asset, "--severity", severity, "--class", "CWE-639",
                "--impact", "reads another tenant", "--measured", "2 of 2", "--proof-basis", "executed-live",
                "--cvss-vector", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N", "--poc-prereq", "PREREQ-MARKER",
                "--poc-step", "STEP-MARKER -> 200", "--evidence", self.file("evidence/raw/worker.txt"), "--actor", "w1", *extra)

    def poc(self, fid, attack="POC-CONFIRMED"):
        self.file(f"pocs/{fid}/poc.py", f"# POC: demo\n# FINDING: {fid}\n# TARGET: https://acme.test\n# PREREQUISITES: none\n"
                  "# EXPECTED: 200\n# STOP: once\n# markers: POC-CONFIRMED POC-CONTROL-CLEAN\nimport os\n"
                  f"print('{attack}' if os.environ.get('POC_MODE') == 'attack' else 'POC-CONTROL-CLEAN')\n")

    def verify(self, fid, name="evidence/parsed/replay.txt"):
        return self.ok("verify", "--id", fid, "--evidence", self.file(name), "--repro", "curl x", "--actor", "verifier")

    def reported(self):
        return [f["id"] for f in json.loads(self.ok("render", "--json").stdout)]


class VerifiedStaysTrueTest(VerifiedWorkspace):
    def test_a_later_failing_poc_reopens_the_finding(self):
        self.assertEqual(self.reported(), ["d1"])
        self.poc("d1", attack="nothing happened")
        self.assertEqual(self.g("poc-run", "--id", "d1", "--script", "pocs/d1/poc.py").returncode, 2)
        self.assertIn("1 open | 0 verified", self.g("status").stdout)
        self.assertEqual(self.reported(), [])

    def test_the_author_cannot_rewrite_a_verified_claim(self):
        self.ok("amend", "--id", "d1", "--impact", "full takeover", "--actor", "w1")
        self.assertEqual(self.reported(), [])
        self.verify("d1", "evidence/parsed/replay2.txt")
        self.assertEqual(self.reported(), ["d1"])

    def test_an_independent_downgrade_keeps_the_verification(self):
        self.ok("amend", "--id", "d1", "--severity", "medium", "--impact", "less", "--actor", "coordinator")
        self.assertEqual(self.reported(), ["d1"])

    def test_severity_above_its_vector_cannot_ship(self):
        r = self.ok("amend", "--id", "d1", "--severity", "critical", "--actor", "coordinator")
        self.assertIn("above its CVSS vector", r.stdout)
        self.assertEqual(self.reported(), [])

    def test_a_script_edited_after_verification_is_held_back(self):
        self.file("pocs/d1/poc.py", "changed\n")
        r = self.ok("render", "--json")
        self.assertEqual(json.loads(r.stdout), [])
        self.assertIn("d1", r.stderr)
        self.assertIn("poc script changed", r.stderr)

    def test_the_workers_own_file_is_not_a_fresh_replay(self):
        self.finding("Second bug on /v1/orders")
        self.poc("d2")
        self.ok("poc-run", "--id", "d2", "--script", "pocs/d2/poc.py")
        r = self.g("verify", "--id", "d2", "--evidence", "evidence/raw/../raw/worker.txt", "--repro", "curl x", "--actor", "verifier")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("fresh", r.stderr)

    def test_poc_is_not_executed_against_an_out_of_scope_asset(self):
        self.finding("Bug elsewhere on /x", asset="a2")
        self.poc("d2")
        r = self.g("poc-run", "--id", "d2", "--script", "pocs/d2/poc.py")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("scope", r.stderr)
        self.assertEqual(list((self.ws / "evidence" / "poc").glob("d2_*")), [])

    def test_a_retracted_finding_is_no_longer_verified(self):
        self.ok("reject", "--id", "d1", "--reason", "wrong", "--force")
        self.assertEqual(self.reported(), [])
        self.assertFalse(json.loads((self.ws / "graph" / "state.json").read_text())["nodes"]["d1"]["verified"])


class ReportReaderTest(VerifiedWorkspace):
    def build(self):
        return subprocess.run([sys.executable, str(BUILDER), str(self.ws)], capture_output=True, text=True)

    def test_html_report_carries_the_verified_finding_in_full_and_nothing_else(self):
        self.finding("Unproven OPEN-LEAD on /v1/a")
        self.finding("Wrong REJECTED-LEAD on /v1/b")
        self.ok("reject", "--id", "d3", "--reason", "no")
        self.ok("render", "--json", "--out", "reports/findings.json")
        r = self.build()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        page = (self.ws / "reports" / "report.html").read_text()
        for expected in ("STEP-MARKER", "PREREQ-MARKER", "app.py:3", "pocs/d1/poc.py", "acme.test", "1 verified findings"):
            self.assertIn(expected, page)
        self.assertNotIn("LEAD", page)

    def test_html_report_refuses_findings_older_than_the_graph(self):
        self.assertNotEqual(self.build().returncode, 0)
        self.ok("render", "--json", "--out", "reports/findings.json")
        self.ok("reject", "--id", "d1", "--reason", "wrong", "--force")
        r = self.build()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("render --json", r.stdout + r.stderr)

    def test_show_lists_what_a_node_produced(self):
        self.ok("goal", "add", "--title", "G")
        self.ok("intent-add", "--title", "I", "--goal", "g1")
        self.assertIn("children: i1", self.ok("show", "--id", "g1").stdout)


class ReconToolkitTest(unittest.TestCase):
    def test_recon_smoke(self):
        toolkit = ROOT / "recon-toolkit"
        with tempfile.TemporaryDirectory(prefix="recon-smoke-") as td:
            env = os.environ.copy()
            env["RECON_HOME"] = str(Path(td) / "programs")
            binp = toolkit / "recon" / "recon"
            r = subprocess.run(["bash", str(binp), "init", "demo"], capture_output=True, text=True, env=env)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            r2 = subprocess.run(["bash", str(binp), "scope", "demo", "--check", "127.0.0.1"],
                                capture_output=True, text=True, env=env)
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
