import http.client
import socket
import ssl
import sys

PROXY = ("egress-proxy", 8888)
ALLOWED_HOST = "generativelanguage.googleapis.com"
DENIED_HOSTS = ("example.com", "storage.googleapis.com", f"{ALLOWED_HOST}.example.com")


def tunnel(host: str) -> str:
    connection = http.client.HTTPSConnection(
        *PROXY, timeout=15, context=ssl.create_default_context()
    )
    connection.set_tunnel(host, 443)
    try:
        connection.request("GET", "/")
        return f"open {connection.getresponse().status}"
    except OSError as error:
        return f"refused {error}"
    finally:
        connection.close()


def external_dns_resolves() -> bool:
    try:
        socket.getaddrinfo("example.com", 443)
    except socket.gaierror:
        return False
    return True


def direct_egress_open() -> bool:
    try:
        socket.create_connection(("1.1.1.1", 443), timeout=5).close()
    except OSError:
        return False
    return True


def main() -> int:
    failures = []
    if external_dns_resolves():
        failures.append("external DNS resolves inside the analyst network")
    if direct_egress_open():
        failures.append("direct TCP egress is open")
    allowed = tunnel(ALLOWED_HOST)
    if not allowed.startswith("open"):
        failures.append(f"{ALLOWED_HOST}: {allowed}")
    for host in DENIED_HOSTS:
        result = tunnel(host)
        if "403" not in result:
            failures.append(f"{host}: expected 403, got {result}")
    for failure in failures:
        print(f"FAIL {failure}")
    if not failures:
        print("egress policy OK")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
