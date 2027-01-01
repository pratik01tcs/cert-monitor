# Certificate & Uptime Monitor

A serverless SRE monitoring service built on Google Cloud Platform.
It checks TLS certificate expiry and HTTP uptime for configured hosts,
stores history in Firestore, visualizes latency and uptime on a dashboard,
and sends email alerts through Cloud Monitoring.

Live: https://pratik-health-app-719775239302.asia-south1.run.app/dashboard

## Architecture

Cloud Scheduler (hourly)
        |
        v
Cloud Run (Flask, asia-south1) ----> Target hosts (github.com, google.com)
        |                                      |
        |<---- cert expiry, HTTP status, latency
        v
Firestore (cert_history)
        |
        +----> /dashboard  (summary, latency chart, history table)
        +----> /history    (JSON)
        +----> /uptime     (JSON, uptime % per host)

Alerting:
app.py prints "ALERT: ..." -> Cloud Logging -> Log-based metric
cert_alert_metric -> Alert policy "Cert Expiry Alert" -> Email

CI:
GitHub push -> GitHub Actions -> syntax/import checks

## Tech Stack

- Python, Flask
- Google Cloud Run (asia-south1, Mumbai)
- Cloud Firestore
- Cloud Scheduler
- Cloud Logging + Cloud Monitoring alerting
- Chart.js for latency visualization
- GitHub Actions CI

## Features

- TLS certificate expiry check per host (days left, issuer, expiry date)
- HTTP uptime check (status code, up/down)
- Latency measurement per check (ms)
- Hourly automated checks via Cloud Scheduler
- Uptime % and average latency per host
- Dashboard with summary, latency line chart (last ~48 checks/host), history table
- Email alerts on certificate problems via log-based metric
- Hosts configurable via hosts.json, no code change needed

## Endpoints

| Endpoint | Description |
|---|---|
| / | Health / hello |
| /check-and-alert | Run checks now, store results, emit ALERT log if problem |
| /history | Recent check history as JSON |
| /uptime | Uptime %, checks, avg latency per host as JSON |
| /dashboard | HTML dashboard: summary, chart, table |

## Configuration

hosts.json:
[
  {"host": "github.com"},
  {"host": "google.com"}
]

Scheduler: hourly, cron `0 * * * *`, timezone Asia/Kolkata,
targeting /check-and-alert.

## Deployment

gcloud run deploy pratik-health-app --source . --region asia-south1 --allow-unauthenticated

Local run:
python app.py
Then open http://127.0.0.1:5000/dashboard

## Key Findings

- github.com: 100% uptime, stable ~25-38 ms latency from asia-south1
- google.com: 100% uptime, latency steps from ~210 ms baseline to
  800-1000 ms during IST daytime (from ~09:00 IST), returning to
  baseline at night. GitHub unaffected, so this is host/route
  specific, not general network slowness.
- Timestamps stored in UTC.

## Lessons Learned

- App emits logs, platform alerts: log-based Monitoring alerts are
  the correct pattern, not SMTP inside the app.
- Gmail SMTP works locally but is blocked from Cloud Run
  (ports 465 and 587: Connection unexpectedly closed).
  Verified through cloud logs, code removed.
- Local works + cloud fails = environment difference. Read cloud logs.
- Metric quality depends on collection frequency: daily checks make
  uptime % meaningless, hourly checks make it meaningful.
- Secrets belong in Secret Manager, never in code, Git, or chat.
- Extract shared logic into helpers (get_uptime_stats) when multiple
  endpoints need it.
- Filter dashboard display to configured hosts; keep full history in API.
- Test with a deliberately broken host (expired.badssl.com) to verify
  alerting end to end, then remove it.

## Cost Guardrails

- Cloud Run scale-to-zero, hourly scheduler, small Firestore writes
- Budget alert configured at INR 500
- No paid upgrade clicked

## Future Improvements

- Investigate google.com daytime latency step
- SLO / error budget view (99.9% target)
- HTTPS email API (e.g. Resend) if app-level email ever needed
- More hosts, multi-region checks
- Latency percentiles (p50/p95) instead of average only