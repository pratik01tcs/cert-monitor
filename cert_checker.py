import ssl
import socket
from datetime import datetime, timezone
from cryptography.x509.oid import NameOID
from cryptography import x509
from cryptography.hazmat.backends import default_backend
import time
import json

def get_name_attr(name, oid):
    attrs = name.get_attributes_for_oid(oid)
    return attrs[0].value if attrs else ""

def check_cert(hostname, retries=3):
    last_error = None
    for attempt in range(retries):
        try:
            context = ssl._create_unverified_context()
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    der_cert = ssock.getpeercert(binary_form=True)
            cert = x509.load_der_x509_certificate(der_cert, default_backend())
            expiry_date = cert.not_valid_after_utc
            days_left = (expiry_date - datetime.now(timezone.utc)).days
            subject = get_name_attr(cert.subject, NameOID.COMMON_NAME)
            issuer = get_name_attr(cert.issuer, NameOID.ORGANIZATION_NAME)
            return expiry_date, days_left, subject, issuer
        except Exception as e:
            last_error = e
            time.sleep(1)
    raise last_error

def check_validity(hostname):
    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                pass
        return True, ""
    except ssl.SSLCertVerificationError as e:
        return False, str(e)
    except Exception as e:
        return None, str(e)

def get_status(days_left,warning_days=30):
    if days_left < 15:
        return "CRITICAL"
    elif days_left <= warning_days:
        return "WARNING"
    else:
        return "OK"


if __name__ == "__main__":
    #hosts = ["google.com", "github.com", "expired.badssl.com", "self-signed.badssl.com"]
    with open("hosts.json") as f:
        config = json.load(f)
    for item in config:
        host = item["host"]
        try:
            expiry, days, subject, issuer = check_cert(host)
            status = get_status(days,item["warning_days"])
            print(f"{host:30} | Days: {days:4} | {status:8} | Expiry: {expiry.date()}")
            valid , error = check_validity(host)
            print(f"valid: {valid}")
            print(f"subject: {subject} | issuer: {issuer}")
        except Exception as e:
            print(f"{host:30} | ERROR | {e}")