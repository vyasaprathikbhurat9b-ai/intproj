"""
TrustScan dashboard - run this on your own machine.  (No JavaScript: Flask + HTML + CSS only.)

    pip install flask
    python app.py          then open http://127.0.0.1:5000

Every step is a normal page or form. The browser never sees the session token;
it stays on this server.
"""
import csv
import io
import ipaddress
import json
import math
import os
import re
import urllib.error
import urllib.request
from collections import Counter
from urllib.parse import urlencode

from flask import Flask, Response, abort, redirect, render_template, request, url_for

import db
from baseline import is_outdated

AGENT_PORT = int(os.environ.get("TRUSTSCAN_AGENT_PORT", 5050))
PER_PAGE = 100
HUE = {"Dev tools": "p", "System": "b", "Office": "co", "Browsers": "t", "Security": "g", "Other": "gr"}

app = Flask(__name__)
app.jinja_env.globals["hue"] = lambda c: HUE.get(c, "gr")
db.init_db()

PAIRS = {}      # request id -> device ip (set only for requests the agent accepted)
SESSIONS = {}   # request id -> {"ip", "token"} after the code was verified
DONE = {}       # request id -> scan id
LOGGED = set()  # request ids whose final outcome is already in the audit log
SCANNING = set()  # request ids with a scan in progress


# ------------------------------------------------------------ agent calls
def agent(ip, method, path, body=None, token=None, timeout=5):
    """Call the agent. Returns (status_code, json). status 0 means unreachable."""
    req = urllib.request.Request(
        f"http://{ip}:{AGENT_PORT}{path}",
        data=json.dumps(body).encode() if body is not None else None,
        method=method,
    )
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read() or b"{}")
        except ValueError:
            return exc.code, {}
    except (urllib.error.URLError, OSError, ValueError):
        return 0, {}


def valid_ip(value):
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def make_donut(cats, total):
    """Segments for the SVG donut chart, calculated here so no script is needed."""
    if not total:
        return []
    circ = 2 * math.pi * 62
    out, used = [], 0.0
    for name, n in cats:
        length = circ * n / total
        out.append({"name": name, "count": n, "hue": HUE.get(name, "gr"),
                    "dash": round(max(length - 1.5, 0.5), 2), "gap": round(circ, 2), "offset": round(-used, 2)})
        used += length
    return out


# ------------------------------------------------------- step 1: device
@app.get("/")
def index():
    return render_template("index.html", page="scan", ip=request.args.get("ip", "").strip())


@app.post("/check")
def check():
    ip = request.form.get("ip", "").strip()
    if not valid_ip(ip):
        return render_template("index.html", page="scan", ip=ip, error="That is not a valid IPv4 address.")
    status, data = agent(ip, "GET", "/ping", timeout=3)
    if status != 200 or data.get("agent") != "TrustScan":
        return render_template("index.html", page="scan", ip=ip,
                               error="No agent detected. Check that it is running and the port is open.")
    return render_template("index.html", page="scan", ip=ip, found=data)


@app.post("/pair")
def pair():
    ip = request.form.get("ip", "").strip()
    if not valid_ip(ip):
        return render_template("index.html", page="scan", ip=ip, error="That is not a valid IPv4 address.")
    status, data = agent(ip, "POST", "/pair/request", body={})
    if status != 200:
        return render_template("index.html", page="scan", ip=ip,
                               error=data.get("error", "Could not reach the agent."))
    PAIRS[data["request_id"]] = ip
    return redirect(url_for("authorize", rid=data["request_id"]))


# ------------------------------------------------- step 2: authorization
@app.get("/authorize/<rid>")
def authorize(rid):
    if rid in SESSIONS:
        return redirect(url_for("scanning", rid=rid))
    if rid in DONE:
        return redirect(url_for("results", sid=DONE[rid]))
    ip = PAIRS.get(rid)
    if not ip:
        return redirect("/")
    status, data = agent(ip, "GET", f"/pair/status?request_id={rid}")
    if status != 200:
        return render_template("authorize.html", page="scan", rid=rid, ip=ip, state="error")
    state = data["state"]
    outcome = {"denied": "Denied", "expired": "Expired", "locked": "Locked"}.get(state)
    if outcome and rid not in LOGGED:
        LOGGED.add(rid)
        db.log_audit(ip, {"Denied": "Owner denied request", "Expired": "Code not entered",
                          "Locked": "3 wrong codes"}[outcome], outcome)
    return render_template("authorize.html", page="scan", rid=rid, ip=ip, state=state,
                           seconds=data["seconds_left"], attempts=data["attempts_left"],
                           err=request.args.get("e", ""))


@app.post("/verify/<rid>")
def verify(rid):
    ip = PAIRS.get(rid)
    if not ip:
        return redirect("/")
    code = request.form.get("code", "").strip()
    if not re.fullmatch(r"\d{6}", code):
        return redirect(url_for("authorize", rid=rid, e="format"))
    status, data = agent(ip, "POST", "/pair/verify", body={"request_id": rid, "code": code})
    if status != 200:
        return redirect(url_for("authorize", rid=rid))
    if data.get("ok"):
        SESSIONS[rid] = {"ip": ip, "token": data["token"]}   # token stays on the server
        return redirect(url_for("scanning", rid=rid))
    if data.get("state") == "locked" and rid not in LOGGED:
        LOGGED.add(rid)
        db.log_audit(ip, "3 wrong codes", "Locked")
    return redirect(url_for("authorize", rid=rid, e="wrong"))


# ------------------------------------------------------- step 3: scan
@app.get("/scanning/<rid>")
def scanning(rid):
    if rid in DONE:
        return redirect(url_for("results", sid=DONE[rid]))
    if rid not in SESSIONS:
        return redirect("/")
    return render_template("scanning.html", page="scan", rid=rid, ip=SESSIONS[rid]["ip"])


@app.get("/scan/<rid>")
def scan(rid):
    if rid in DONE:
        return redirect(url_for("results", sid=DONE[rid]))
    if rid in SCANNING:      # the scan is still running; keep showing the progress page
        return render_template("scanning.html", page="scan", rid=rid, ip=PAIRS.get(rid, ""))
    session = SESSIONS.pop(rid, None)
    if not session:
        return redirect("/")
    SCANNING.add(rid)
    try:
        status, data = agent(session["ip"], "GET", "/software", token=session["token"], timeout=90)
        if status != 200:
            return render_template("index.html", page="scan", ip=session["ip"],
                                   error=data.get("error", "The scan failed. Start a new request."))
        items = data.get("items", [])
        for item in items:
            item["outdated"] = is_outdated(item["name"], item["version"])
        sid = db.save_scan(session["ip"], data.get("system", {}), items)
        DONE[rid] = sid
        LOGGED.add(rid)
        db.log_audit(session["ip"], "Pairing and scan", "Approved", f"{sid:04d}")
    finally:
        SCANNING.discard(rid)
    return redirect(url_for("results", sid=sid))


# ------------------------------------------------------ step 4: results
@app.get("/results/<int:sid>")
def results(sid):
    scan_row, items = db.get_scan(sid)
    if not scan_row:
        abort(404)
    args = request.args
    cat = args.get("cat", "")
    q_raw = args.get("q", "").strip()
    only_out = args.get("outdated") == "1"
    sort = args.get("sort", "name")
    sort = sort if sort in ("name", "version", "publisher", "category", "outdated") else "name"
    desc = args.get("dir") == "desc"
    try:
        page = max(1, int(args.get("page", 1)))
    except ValueError:
        page = 1

    counts = Counter(i["category"] for i in items)
    cats = sorted(counts.items(), key=lambda kv: -kv[1])
    needle = q_raw.lower()
    rows = [i for i in items
            if (not cat or i["category"] == cat)
            and (not only_out or i["outdated"])
            and (not needle or needle in f'{i["name"]} {i["publisher"]} {i["version"]}'.lower())]
    rows.sort(key=lambda i: i[sort] if sort == "outdated" else str(i[sort]).lower(), reverse=desc)

    total_rows = len(rows)
    pages = max(1, math.ceil(total_rows / PER_PAGE))
    page = min(page, pages)
    start = (page - 1) * PER_PAGE
    shown = rows[start:start + PER_PAGE]

    def u(**changes):
        """Current page address with some filters changed (None removes one)."""
        params = dict(args.items())
        params.update(changes)
        params = {k: v for k, v in params.items() if v not in (None, "")}
        return "?" + urlencode(params) if params else "?"

    return render_template(
        "results.html", page="history", scan=scan_row, items=items, rows=shown, u=u,
        cats=cats, donut=make_donut(cats, len(items)), counts=counts,
        cat=cat, q=q_raw, only_out=only_out, sort=sort, desc=desc,
        page_no=page, pages=pages, total_rows=total_rows,
        first=start + 1 if total_rows else 0, last=start + len(shown))


@app.get("/report/<int:sid>")
def report(sid):
    scan_row, items = db.get_scan(sid)
    if not scan_row:
        abort(404)
    counts = Counter(i["category"] for i in items)
    cats = sorted(counts.items(), key=lambda kv: -kv[1])
    return render_template("report.html", scan=scan_row, items=items, cats=cats,
                           outdated=[i for i in items if i["outdated"]])


@app.get("/export/<int:sid>.csv")
def export_csv(sid):
    scan_row, items = db.get_scan(sid)
    if not scan_row:
        abort(404)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Name", "Version", "Publisher", "Category", "Outdated"])
    for i in items:
        w.writerow([i["name"], i["version"], i["publisher"], i["category"], "yes" if i["outdated"] else "no"])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=trustscan_{sid:04d}.csv"})


# ------------------------------------------------------ history + audit
@app.get("/history")
def history():
    return render_template("history.html", page="history", scans=db.list_scans())


@app.get("/audit")
def audit():
    rows = db.list_audit()
    result = request.args.get("result", "All")
    shown = rows if result == "All" else [r for r in rows if r["result"] == result]
    count = lambda name: sum(1 for r in rows if r["result"] == name)
    return render_template("audit.html", page="audit", rows=shown, total=len(rows), result=result,
                           approved=count("Approved"), denied_locked=count("Denied") + count("Locked"),
                           expired=count("Expired"))


if __name__ == "__main__":
    print("TrustScan dashboard: http://127.0.0.1:5000")
    app.run(host="127.0.0.1", port=5000, debug=True)