"""Coverage ledger queries: what has been done, what is owed, what needs a human decision."""
import json

from .db import now

STEPS = ["resolve", "ports", "probe", "browse", "urls", "js", "screenshot", "test"]
RETRYABLE = ("pending", "failed", "skipped")


def _applies(cfg, type_, step):
    """False when config.json switches the step off for this asset type, so nothing can ever settle it."""
    if step == "ports":
        return cfg.get("ports_enabled", True)
    if step == "screenshot":
        return cfg.get("screenshots", False)
    if (type_, step) == ("ip", "probe"):
        return cfg.get("probe_ips", True)
    return step != "test"       # testing is the hunter's step, not the pipeline's


def owed(conn, cfg, statuses=RETRYABLE):
    """{(asset type, step): count} still owed on in-scope assets. verify, gaps and the feedback rounds all read this rule."""
    rows = conn.execute("SELECT a.type, c.step, COUNT(*) FROM coverage c JOIN assets a ON a.id=c.asset_id "
                        f"WHERE c.status IN ({','.join('?' * len(statuses))}) AND a.scope_status IN ('in','derived') GROUP BY a.type, c.step", statuses)
    return {(t, step): n for t, step, n in rows if _applies(cfg, t, step)}


def follow_scope(conn):
    """Bring the ledger in line with every asset's current scope_status: out and unknown assets owe nothing, assets
    that came (back) into scope owe their steps again."""
    ts = now()
    conn.execute("UPDATE coverage SET status='excluded', detail='scope_unknown', updated_at=? WHERE status IN ('pending','failed','skipped') "
                 "AND asset_id IN (SELECT id FROM assets WHERE scope_status='unknown')", (ts,))
    conn.execute("UPDATE coverage SET status='excluded', detail='out_of_scope', updated_at=? WHERE status IN ('pending','failed','skipped') "
                 "AND asset_id IN (SELECT id FROM assets WHERE scope_status='out')", (ts,))
    # ingest records which rule excluded an asset: 'out_of_scope:<pattern>'
    conn.execute("UPDATE coverage SET status='pending', detail='re-queued: scope now in/derived', updated_at=? WHERE status='excluded' "
                 "AND (detail='scope_unknown' OR detail LIKE 'out_of_scope%') AND asset_id IN (SELECT id FROM assets WHERE scope_status IN ('in','derived'))", (ts,))
    # unresolved hosts owe nothing downstream
    conn.execute("UPDATE coverage SET status='negative', detail='unresolved', updated_at=? WHERE step IN ('probe','urls') AND status='pending' "
                 "AND asset_id IN (SELECT asset_id FROM coverage WHERE step='resolve' AND status='negative')", (ts,))


def summary(conn):
    out = {"assets": {}, "coverage": {}, "scope_unknown": 0, "runs": 0}
    for r in conn.execute("SELECT type, scope_status, COUNT(*) n FROM assets GROUP BY type, scope_status ORDER BY type, scope_status"):
        out["assets"].setdefault(r["type"], {})[r["scope_status"]] = r["n"]
    for r in conn.execute("SELECT step, status, COUNT(*) n FROM coverage GROUP BY step, status ORDER BY step, status"):
        out["coverage"].setdefault(r["step"], {})[r["status"]] = r["n"]
    out["scope_unknown"] = conn.execute("SELECT COUNT(*) FROM assets WHERE scope_status='unknown'").fetchone()[0]
    out["runs"] = conn.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
    out["live_urls"] = conn.execute("SELECT COUNT(*) FROM assets WHERE type='url' AND scope_status IN ('in','derived') AND attrs LIKE '%\"live\": true%'").fetchone()[0]
    out["relations"] = conn.execute("SELECT COUNT(*) FROM relations").fetchone()[0]
    out["observations"] = conn.execute("SELECT COUNT(*) FROM observations").fetchone()[0]
    return out


def _rows(conn, q, params=()):
    return [dict(r) for r in conn.execute(q, params).fetchall()]


def session_steps(conn):
    """Coverage steps of logged-in browse roles present in the ledger: browse@user, browse@admin, ..."""
    return [r[0] for r in conn.execute("SELECT DISTINCT step FROM coverage WHERE step LIKE 'browse@%' ORDER BY step")]


def gaps(conn, cfg, limit=500):
    """Everything that stands between 'discovered' and 'fully covered'. Each bucket is actionable."""
    g = {}
    g["owed"] = {}
    for step in [st for st in STEPS if st != "test"] + session_steps(conn):
        g["owed"][step] = [r for r in _rows(conn,
            "SELECT a.type, a.canonical, a.scope_status, c.status, c.detail FROM coverage c JOIN assets a ON a.id=c.asset_id "
            "WHERE c.step=? AND c.status IN ('pending','failed','skipped') AND a.scope_status IN ('in','derived') "
            "ORDER BY c.status, a.canonical", (step,)) if _applies(cfg, r["type"], step)][:limit]
    g["scope_unknown"] = _rows(conn,
        "SELECT type, canonical, apex, first_seen_run, "
        "(SELECT GROUP_CONCAT(DISTINCT tool) FROM observations o WHERE o.asset_id=a.id) AS found_by "
        "FROM assets a WHERE scope_status='unknown' ORDER BY type, canonical LIMIT ?", (limit,))
    g["invalid_scope_lines"] = _rows(conn, "SELECT pattern, note FROM scope_rules WHERE kind='invalid'")
    g["tool_problems"] = _rows(conn,
        "SELECT run_id, stage, tool, status, reason, cmd FROM tool_runs WHERE status IN ('skipped','failed','timeout') "
        "ORDER BY started_at DESC LIMIT 100")
    g["tools_missing"] = sorted({r["reason"].split(":", 1)[1] for r in g["tool_problems"] if (r["reason"] or "").startswith("tool_missing:")})
    g["wildcard_roots"] = _rows(conn, "SELECT canonical, attrs FROM assets WHERE type='domain' AND attrs LIKE '%wildcard_ips%'")
    g["unresolved_in_scope"] = _rows(conn,
        "SELECT a.canonical, c.detail FROM coverage c JOIN assets a ON a.id=c.asset_id WHERE c.step='resolve' AND c.status='negative' "
        "AND a.scope_status='in' ORDER BY a.canonical LIMIT ?", (limit,))
    g["resolved_not_live"] = _rows(conn,
        "SELECT a.canonical, c.detail FROM coverage c JOIN assets a ON a.id=c.asset_id WHERE c.step='probe' AND c.status='negative' "
        "AND a.type='domain' AND a.scope_status='in' ORDER BY a.canonical LIMIT ?", (limit,))
    g["cname_candidates"] = _rows(conn,
        "SELECT s.canonical AS host, d.canonical AS cname, d.scope_status AS cname_scope, "
        "(SELECT status FROM coverage WHERE asset_id=d.id AND step='resolve') AS cname_resolves "
        "FROM relations r JOIN assets s ON s.id=r.src_id JOIN assets d ON d.id=r.dst_id "
        "WHERE r.rel='cname_to' AND s.scope_status='in' ORDER BY s.canonical LIMIT ?", (limit,))
    g["sessions"] = _rows(conn,
        "SELECT reason, run_id FROM tool_runs WHERE stage='browse' AND status='skipped' AND (reason LIKE 'session_missing:%' OR reason LIKE 'session_expired:%') "
        "AND run_id=(SELECT id FROM runs WHERE status IN ('finished','failed','aborted') ORDER BY started_at DESC LIMIT 1)")
    g["blocked_by_waf"] = _rows(conn,
        "SELECT canonical, json_extract(attrs,'$.block_reason') AS reason, json_extract(attrs,'$.webserver') AS server FROM assets "
        "WHERE type='url' AND scope_status IN ('in','derived') AND attrs LIKE '%\"blocked\": true%' ORDER BY canonical LIMIT ?", (limit,))
    g["counts"] = {k: (len(v) if isinstance(v, list) else {s: len(x) for s, x in v.items()}) for k, v in g.items()}
    return g


def coverage_table(conn, scope=("in", "derived"), type_=None, limit=200):
    q = "SELECT * FROM v_asset_coverage WHERE scope_status IN (%s)" % ",".join("?" * len(scope))
    params = list(scope)
    if type_:
        q += " AND type=?"
        params.append(type_)
    q += " ORDER BY type, canonical LIMIT ?"
    params.append(limit)
    return _rows(conn, q, params)
