
import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse


def check_ssl_certificate(url):
    try:
        hostname = urlparse(url).hostname

        if not hostname:
            return {"Error": "Invalid website URL"}

        context = ssl.create_default_context()

        with socket.create_connection(
            (hostname, 443), timeout=10
        ) as connection:

            with context.wrap_socket(
                connection, server_hostname=hostname
            ) as secure_socket:

                certificate = secure_socket.getpeercert()

                expiry = datetime.strptime(
                    certificate["notAfter"],
                    "%b %d %H:%M:%S %Y %Z"
                ).replace(tzinfo=timezone.utc)

                days_left = (
                    expiry - datetime.now(timezone.utc)
                ).days

                return {
                    "SSL Status": "Valid",
                    "Issuer": str(certificate.get("issuer")),
                    "Expiry Date": expiry.strftime("%Y-%m-%d"),
                    "Days Remaining": days_left,
                    "TLS Version": secure_socket.version()
                }

    except Exception as error:
        return {"Error": str(error)}
