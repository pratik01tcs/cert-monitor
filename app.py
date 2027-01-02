from flask import Flask, jsonify, request
import datetime
from cert_checker import check_cert, get_status , check_validity
import json
import time
import urllib.request
import urllib.error
import os
import smtplib
from email.message import EmailMessage

app = Flask(__name__)
from google.cloud import firestore
db = firestore.Client()

def save_history(result):
    try:
        doc = dict(result)
        doc["checked_at"] = firestore.SERVER_TIMESTAMP
        db.collection("cert_history").add(doc)
    except Exception as e:
        print(f"HISTORY SAVE FAILED: {e}")

@app.route("/")
def home():
    return {"status": "OK", "service": "pratik-sre-health-check", "time": str(datetime.datetime.now())}

@app.route("/health")
def health():
    return {"status": "healthy"}

def check_http(host):
    start = time.monotonic()
    try:
        req = urllib.request.Request(f"https://{host}", method="GET", headers={"User-Agent": "sre-monitor/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            code = resp.status
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception:
        return None, round((time.monotonic() - start) * 1000), False
    latency = round((time.monotonic() - start) * 1000)
    return code, latency, code < 400

@app.route("/certs")
def certs():
    #hosts = ["google.com", "github.com", "expired.badssl.com"]
    with open("hosts.json") as f:
        config = json.load(f)
    results = []
    for item in config:
        host = item["host"]
        try:
            expiry, days, subject, issuer = check_cert(host)
            results.append({
                "host": host,
                "days_left": days,
                "status": get_status(days, item.get("warning_days", 30)),
                "expiry": str(expiry.date())
            })
        except Exception as e:
            results.append({"host": host, "status": "ERROR", "error": str(e)})
    return jsonify(results)


@app.route("/check-and-alert", methods=["GET", "POST"])
def check_and_alert():
    #hosts = ["google.com", "github.com", "expired.badssl.com"]
    with open("hosts.json") as f:
        config = json.load(f)
    results = []
    alerts = []

    for item in config:
        host = item["host"]
        try:
            expiry, days, subject, issuer = check_cert(host)
            valid, validity_error = check_validity(host)
            status = get_status(days, item.get("warning_days", 30))
            http_status, latency_ms, up = check_http(host)
            if not up:
                status = "CRITICAL"
            if valid is False:
                status = "CRITICAL"
            result = {"host": host, "days_left": days, "status": status, "expiry": str(expiry.date()), "valid": valid,
                      "validity_error": validity_error,"subject": subject, "issuer": issuer,"http_status": http_status,
                      "latency_ms": latency_ms, "up": up}
        except Exception as e:
            status = "ERROR"
            result = {"host": host, "status": "ERROR", "error": str(e),
                      "http_status": None, "latency_ms": None, "up": False}

        results.append(result)
        save_history(result)
        if status in ["WARNING", "CRITICAL", "ERROR"]:
            alerts.append(result)
            print(f"ALERT: {result}")
        else:
            print(f"OK: {result}")
    slo_1d = {s["host"]: s for s in get_slo_stats(1)}
    for s in get_slo_stats(7):
        s1 = slo_1d.get(s["host"])
        if s["burn_alert"] and s1 and s1["burn_alert"]:
            burn_alert = {"host": s["host"], "status": "BURN_ALERT", "burn_rate_1d": s1["burn_rate"],
                          "burn_rate_7d": s["burn_rate"], "error_rate_pct_7d": s["error_rate_pct"]}
            alerts.append(burn_alert)
            print(f"BURN ALERT: {burn_alert}")
        if alerts:
            try:
                send_email_alert(alerts)
            except Exception as e:
                print(f"EMAIL FAILED: {e}")
    return jsonify({
        "checked": len(results),
        "alert_count": len(alerts),
        "alerts": alerts,
        "results": results
    })

@app.route("/history")
def history():
    docs = db.collection("cert_history").order_by("checked_at",
                                                  direction=firestore.Query.DESCENDING).limit(20).stream()
    items = []
    for doc in docs:
        d = doc.to_dict()
        if d.get("checked_at"):
            d["checked_at"] = d["checked_at"].isoformat()
        items.append(d)
    return jsonify({"count": len(items), "history": items})

def send_email_alert(alerts):
    user = os.environ.get("SMTP_USER")
    password = os.environ.get("SMTP_PASS")
    to_addr = os.environ.get("ALERT_TO", user)
    if not user or not password:
        print("EMAIL SKIPPED: SMTP env vars not set")
        return False
    msg = EmailMessage()
    msg["Subject"] = f"[SRE ALERT] {len(alerts)} alert(s): " + ", ".join(a["host"] for a in alerts)
    msg["From"] = user
    msg["To"] = to_addr
    msg.set_content("\n\n".join(str(a) for a in alerts))
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=10) as server:
        server.login(user, password)
        server.send_message(msg)
    print(f"EMAIL SENT to {to_addr}")
    return True

def get_uptime_stats(days=7):
    docs = db.collection("cert_history").order_by("checked_at",
                                                  direction=firestore.Query.DESCENDING).limit(1000).stream()
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
    stats = {}
    for doc in docs:
        d = doc.to_dict()
        if d.get("checked_at") and d["checked_at"] < cutoff:
            continue
        if d.get("up") is None:
            continue
        host = d.get("host", "unknown")
        s = stats.setdefault(host, {"host": host, "total": 0, "up_count": 0, "latency_sum": 0, "latency_count": 0,
                                    "latencies": []})
        s["total"] += 1
        if d["up"]:
            s["up_count"] += 1
        if d.get("latency_ms") is not None:
            s["latency_sum"] += d["latency_ms"]
            s["latencies"].append(d["latency_ms"])
            s["latency_count"] += 1
    result = []
    for s in stats.values():
        lat = sorted(s["latencies"])
        def pct(p):
            if not lat:
                return None
            idx = min(len(lat) - 1, int(len(lat) * p / 100))
            return round(lat[idx])
        result.append({
            "host": s["host"],
            "checks": s["total"],
            "up_count": s["up_count"],
            "uptime_pct": round(s["up_count"] * 100 / s["total"], 2) if s["total"] else None,
            "avg_latency_ms": round(s["latency_sum"] / s["latency_count"]) if s["latency_count"] else None,
            "p50_latency_ms": pct(50),
            "p95_latency_ms": pct(95)
        })
    return sorted(result, key=lambda x: x["host"])

@app.route("/uptime")
def uptime():
    days = int(request.args.get("days", 7))
    return jsonify({"window_days": days, "uptime": get_uptime_stats(days)})

def get_slo_stats(days=7):
    target = 99.0
    result = []
    with open("hosts.json") as f:
        configured = [item["host"] for item in json.load(f)]
    for s in get_uptime_stats(days):
        if s["host"] not in configured:
            continue
        allowed_down = s["checks"] * (100 - target) / 100
        error_rate = (s["checks"] - s["up_count"]) * 100 / s["checks"] if s["checks"] else 0
        burn_rate = round(error_rate / (100 - target), 2)
        result.append({
            "host": s["host"],
            "sli_uptime_pct": s["uptime_pct"],
            "slo_target_pct": target,
            "slo_met": s["uptime_pct"] >= target,
            "checks": s["checks"],
            "down_checks": s["checks"] - s["up_count"],
            "allowed_down": round(allowed_down, 2),
            "budget_remaining": round(allowed_down - (s["checks"] - s["up_count"]), 2),
            "error_rate_pct": round(error_rate, 2),
            "burn_rate": burn_rate,
            "burn_alert": burn_rate > 2 and s["checks"] >= 20,
            "p95_latency_ms": s["p95_latency_ms"],
            "latency_slo_target_ms": 500,
            "latency_slo_met": s["p95_latency_ms"] is not None and s["p95_latency_ms"] < 500
        })
    return result

@app.route("/slo")
def slo():
    days = int(request.args.get("days", 7))
    return jsonify({"window_days": days, "slo": get_slo_stats(days)})

@app.route("/dashboard")
def dashboard():
    docs = db.collection("cert_history").order_by("checked_at",
                                                  direction=firestore.Query.DESCENDING).limit(20).stream()
    rows = ""
    for doc in docs:
        d = doc.to_dict()
        color = "green" if d.get("status") == "OK" else "red"
        up = d.get("up")
        up_text = "UP" if up else ("DOWN" if up is False else "-")
        up_color = "green" if up else "red"
        rows += (f"<tr><td>{str(d.get('checked_at'))[:19]}</td><td>{d.get('host')}</td><td "
                 f"style='color:{color}'><b>{d.get('status')}</b></td><td "
                 f"style='color:{up_color}'><b>{up_text}</b></td><td>{d.get('http_status') or '-'}</td><td>{str(d.get('latency_ms')) + ' ms' if d.get('latency_ms') is not None else '-'}</td><td>{d.get('days_left')}</td><td>{d.get('expiry')}</td><td>{d.get('issuer')}</td></tr>")
    with open("hosts.json") as f:
        configured = [item["host"] for item in json.load(f)]
    summary = ""
    for s in get_uptime_stats():
        if s["host"] not in configured:
            continue
        color = "green" if s["uptime_pct"] >= 99 else ("orange" if s["uptime_pct"] >= 95 else "red")
        summary += (f"<p style='font-size:18px'><b>{s['host']}</b>: <span style='color:{color}'><b>{s['uptime_pct']}% "
                    f"uptime</b></span> ({s['up_count']}/{s['checks']} checks, avg {s['avg_latency_ms']} ms, "
                    f"p50 {s['p50_latency_ms']} ms, p95 {s['p95_latency_ms']} ms)</p>")
    slo_html = "<h3>SLO (target 99%, last 7 days)</h3>"
    for s in get_slo_stats():
        color = "green" if s["slo_met"] else "red"
        status = "MET" if s["slo_met"] else "BREACHED"
        lat_color = "green" if s["latency_slo_met"] else "red"
        lat_status = "MET" if s["latency_slo_met"] else "BREACHED"
        slo_html += (f"<p style='font-size:16px'><b>{s['host']}</b>: availability "
                     f"<span style='color:{color}'><b>{status}</b></span> budget {s['budget_remaining']} "
                     f"checks | latency p95 {s['p95_latency_ms']} "
                     f"ms <span style='color:{lat_color}'><b>{lat_status}</b></span> "
                     f"(target <{s['latency_slo_target_ms']} ms) | burn rate {s['burn_rate']}x</p>")
    chart_docs = (db.collection("cert_history").order_by("checked_at", direction=firestore.Query.DESCENDING).
                  limit(
        96).stream())
    series = {h: [] for h in configured}
    times = {h: [] for h in configured}
    for doc in chart_docs:
        d = doc.to_dict()
        if d.get("host") in series and d.get("latency_ms") is not None:
            series[d["host"]].append(d["latency_ms"])
            times[d["host"]].append(str(d.get("checked_at"))[5:16])
    for h in series:
        series[h].reverse()
        times[h].reverse()
    labels = times[configured[0]] if configured else []
    chart_data = json.dumps({"labels": labels, "series": series})
    return f"""<h1>Certificate & Uptime Monitor</h1>
    {summary}
    {slo_html}
        <canvas id="latencyChart" width="900" height="300"></canvas>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <script>
    const data = {chart_data};
    const colors = {{"github.com": "blue", "google.com": "red", "cloudflare.com": "orange", "microsoft.com": "green"}};
    new Chart(document.getElementById("latencyChart"), {{
      type: "line",
      data: {{
        labels: data.labels,
        datasets: Object.keys(data.series).map(h => ({{
          label: h + " latency ms",
          data: data.series[h],
          borderColor: colors[h] || "gray",
          fill: false,
          tension: 0.2
        }}))
      }}
    }});
    </script>
    <table border=1 cellpadding=6>"""

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)