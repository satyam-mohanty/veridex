import ipaddress
import socket
import time
from urllib.parse import urljoin, urlsplit

import urllib3


def validate_url(value):
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username or parsed.password:
            raise ValueError()
        if parsed.port not in {None, 80, 443}:
            raise ValueError()
        return parsed
    except ValueError:
        raise ValueError("Use an HTTP or HTTPS URL without credentials and with a standard port.") from None


def follow_redirects(value):
    chain = [value]
    deadline = time.monotonic() + 10
    for _ in range(5):
        parsed = validate_url(chain[-1])
        host = parsed.hostname.encode("idna").decode("ascii")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        addresses = {entry[4][0] for entry in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
        if not addresses or any(not ipaddress.ip_address(address).is_global or ipaddress.ip_address(address).is_multicast for address in addresses):
            raise ValueError("Redirect destination is not a public address.")
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        address = sorted(addresses)[0]
        options = {"host": address, "port": port, "maxsize": 1, "retries": False, "timeout": urllib3.Timeout(total=min(remaining, 3))}
        if parsed.scheme == "https":
            options.update(server_hostname=host, assert_hostname=host, cert_reqs="CERT_REQUIRED")
            pool = urllib3.HTTPSConnectionPool(**options)
        else:
            pool = urllib3.HTTPConnectionPool(**options)
        authority = f"[{host}]" if ":" in host else host
        if parsed.port:
            authority += f":{parsed.port}"
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
        try:
            response = pool.urlopen("HEAD", target, headers={"Host": authority, "User-Agent": "Veridex/1.1"}, redirect=False, preload_content=False)
            try:
                location = response.headers.get("Location")
                if response.status not in {301, 302, 303, 307, 308} or not location:
                    return chain
                next_url = urljoin(chain[-1], location)
                validate_url(next_url)
                if next_url in chain:
                    raise ValueError("Redirect loop detected.")
                chain.append(next_url)
            finally:
                response.close()
        finally:
            pool.close()
    raise ValueError("Too many redirects.")
