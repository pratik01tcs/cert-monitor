from flask import Flask, jsonify
import datetime
from cert_checker import check_cert, get_status , check_validity
import json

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
                "status": get_status(days, item["warning_days"]),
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
            status = get_status(days,item["warning_days"])
            if valid is False:
                status = "CRITICAL"
            result = {"host": host, "days_left": days, "status": status, "expiry": str(expiry.date()), "valid": valid,
                      "validity_error": validity_error,"subject": subject, "issuer": issuer}
        except Exception as e:
            status = "ERROR"
            result = {"host": host, "status": "ERROR", "error": str(e)}

        results.append(result)
        save_history(result)
        if status in ["WARNING", "CRITICAL", "ERROR"]:
            alerts.append(result)
            print(f"ALERT: {result}")
        else:
            print(f"OK: {result}")

    return jsonify({
        "checked": len(results),
        "alert_count": len(alerts),
        "alerts": alerts,
        "results": results
    })

@app.route("/history")
def history():
    docs = db.collection("cert_history").order_by("checked_at", direction=firestore.Query.DESCENDING).limit(20).stream()
    items = []
    for doc in docs:
        d = doc.to_dict()
        if d.get("checked_at"):
            d["checked_at"] = d["checked_at"].isoformat()
        items.append(d)
    return jsonify({"count": len(items), "history": items})

@app.route("/dashboard")
def dashboard():
    docs = db.collection("cert_history").order_by("checked_at", direction=firestore.Query.DESCENDING).limit(20).stream()
    rows = ""
    for doc in docs:
        d = doc.to_dict()
        color = "green" if d.get("status") == "OK" else "red"
        rows += f"<tr><td>{str(d.get('checked_at'))[:19]}</td><td>{d.get('host')}</td><td style='color:{color}'><b>{d.get('status')}</b></td><td>{d.get('days_left')}</td><td>{d.get('expiry')}</td><td>{d.get('issuer')}</td></tr>"
    return f"""<h1>Certificate Monitor</h1>
    <table border=1 cellpadding=6>
    <tr><th>Checked At (UTC)</th><th>Host</th><th>Status</th><th>Days Left</th><th>Expiry</th><th>Issuer</th></tr>
    {rows}</table>"""

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)