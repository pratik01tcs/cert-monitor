# SRE Project Summary: Certificate & Uptime Monitor

## What was built
A Flask monitoring service on Google Cloud Run (asia-south1) that checks
TLS certificate expiry/validity and HTTP uptime for configured hosts,
stores every check in Firestore, serves a dashboard, and alerts on
WARNING / CRITICAL / ERROR. Runs automatically via Cloud Scheduler.

Live: https://pratik-health-app-719775239302.asia-south1.run.app/dashboard
Repo: https://github.com/pratik01tcs/cert-monitor

## Architecture
Cloud Scheduler -> Cloud Run (Flask, app.py) -> check_cert + check_http
                                          -> Firestore (cert_history)
                                          -> alerts (WARNING/CRITICAL/ERROR)
GitHub -> GitHub Actions CI (.github/workflows/ci.yml) on every push

## Endpoints
| Route | Purpose |
|---|---|
| / | Root |
| /health | Health check |
| /certs | Certificate info |
| /check-and-alert | Run all checks, save history, return JSON + alerts |
| /history | Last checks from Firestore as JSON |
| /dashboard | HTML table: status, up, HTTP, latency, days left, expiry, issuer |

## Checks per host
- Certificate: expiry date, days_left, subject, issuer, validity
- Status: OK / WARNING (within warning_days) / CRITICAL (invalid or down) / ERROR
- Uptime (Day 2): http_status, latency_ms, up (true if HTTP < 400, 5s timeout)

## Day 1
- Firestore history: every result saved to cert_history with checked_at
- IAM fix: Cloud Run service account needed Firestore access; code was
  correct, permissions were not. Lesson: check IAM before debugging code.
- /history and /dashboard endpoints
- README, GitHub repo, GitHub Actions CI (green)

## Day 2: Uptime
- check_http() using stdlib urllib (no new dependency), time.monotonic()
  for latency so clock changes cannot skew measurement
- HTTPError still captures status code: server responding with 404/500
  is different from server unreachable (up=false, http_status=null)
- Dashboard: Up / HTTP / Latency columns; old history rows without
  uptime fields display "-" instead of breaking
- Deployed to Cloud Run, verified cloud-triggered check, committed
  29ff6c6, CI green in 21s

## Bugs hit and lessons
- /ALERT returned 404: ALERT is a log prefix, not an endpoint.
  Trigger checks via /check-and-alert.
- Dashboard showed headers but no rows: {rows} was missing from the
  returned HTML. Data was fine in /history, so bug was in rendering.
  Lesson: verify data layer (/history) before blaming the UI.
- Local vs cloud latency differs (github.com 125ms local, 26ms Cloud Run):
  measure from where users/services actually run.

## Verified results
- google.com: OK, UP, HTTP 200, 56 days left, Google Trust Services
- github.com: OK, UP, HTTP 200, 87 days left, Let's Encrypt
- alert_count: 0, CI passing on main

## Next possible steps
- Uptime % / SLO calculation from history
- Latency trend chart on dashboard
- Alert channel (email/Slack) instead of log-only alerts
- More hosts via config