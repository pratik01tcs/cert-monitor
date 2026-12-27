# Certificate Monitor (SRE Project)

Monitors TLS certificate expiry for configured hosts, stores check history, and sends alerts before expiry.

## Architecture
- Cloud Scheduler -> daily trigger
- Cloud Run (Flask, asia-south1) -> checks certs, sends email alerts
- Firestore -> cert_history collection (one doc per host per check)
- Cloud Logging / Monitoring -> logs and alert policy

## Endpoints
- `/certs` current cert status (JSON)
- `/check-and-alert` run checks, save history, send alerts if needed
- `/history` last 20 checks (JSON)
- `/dashboard` history table (HTML)

## Live
https://pratik-health-app-719775239302.asia-south1.run.app/dashboard