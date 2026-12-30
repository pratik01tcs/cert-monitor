import ssl, socket
from cryptography import x509
from cryptography.x509.oid import NameOID

ctx = ssl._create_unverified_context()
with socket.create_connection(("google.com", 443), timeout=5) as sock:
    with ctx.wrap_socket(sock, server_hostname="google.com") as ssock:
        der = ssock.getpeercert(binary_form=True)
        cert = x509.load_der_x509_certificate(der)
        print(cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value)
        print(cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)[0].value)
        print(cert.not_valid_after_utc)