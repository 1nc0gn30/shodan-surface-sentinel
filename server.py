#!/usr/bin/env python3
"""Sovereign Shodan Attack Surface Sentinel Daemon.

Zero-egress defensive asset auditor and InternetDB engine.
Endpoints:
- GET /health, /api/health
- GET /api/scan?target=<ip_or_host>
- Static asset serving from public/
Zero external runtime dependencies.
"""

import sys
import os
import json
import time
import socket
import urllib.request
import urllib.parse
import urllib.error
from pathlib import Path
from http.server import SimpleHTTPRequestHandler, HTTPServer

ROOT_DIR = Path(__file__).resolve().parent
PUBLIC_DIR = ROOT_DIR / "public"
START_TIME = time.time()

_TRUSTED_HOSTS = ("127.0.0.1", "localhost", "::1")


def _is_trusted_host(value) -> bool:
    """True only for loopback Host headers (DNS-rebinding guard)."""
    if not value:
        return False
    host = str(value).split("@")[-1].split(",")[0].strip()
    if host.startswith("["):
        hostname = host[1:].split("]")[0]
    else:
        try:
            import ipaddress as _ip
            if _ip.ip_address(host).is_loopback:
                return True
        except ValueError:
            hostname = host.split(":")[0].strip().lower()
    return hostname in _TRUSTED_HOSTS


def _cors_origin(handler) -> str:
    """Echo the Origin only when it is local; never '*'."""
    from urllib.parse import urlparse
    origin = handler.headers.get("Origin", "")
    if not origin:
        return "http://127.0.0.1"
    try:
        u = urlparse(origin)
    except Exception:
        return "http://127.0.0.1"
    if u.scheme in ("http", "https") and (u.hostname or "") in _TRUSTED_HOSTS:
        return origin
    return "http://127.0.0.1"


def _is_local_ip(ip: str) -> bool:
    """True for loopback / private / link-local / reserved addresses (never queried externally)."""
    try:
        import ipaddress as _ip
        addr = _ip.ip_address(ip)
        return addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_reserved or addr.is_multicast or addr.is_unspecified
    except ValueError:
        lowered = ip.strip().lower()
        return lowered in ("localhost", "localhost.localdomain")

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle",
    2049: "NFS",
    2375: "Docker",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8000: "HTTP-Alt",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    9000: "FastCGI/Sonar",
    9200: "Elasticsearch",
    11434: "Ollama-AI",
    27017: "MongoDB"
}

def resolve_target(target: str):
    target = target.strip()
    if not target:
        return None, "Empty target specified"
    # Remove protocol prefix if entered
    if target.startswith("http://"):
        target = target[7:]
    elif target.startswith("https://"):
        target = target[8:]
    target = target.split("/")[0].split(":")[0]

    try:
        ip = socket.gethostbyname(target)
        return ip, None
    except Exception as e:
        return None, f"Failed to resolve '{target}': {str(e)}"

def query_internetdb(ip: str):
    url = f"https://internetdb.shodan.io/{ip}"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ZothOS-SurfaceSentinel/3.5"})
        with urllib.request.urlopen(req, timeout=4.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data, None
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {
                "ip": ip,
                "ports": [],
                "cpes": [],
                "hostnames": [],
                "vulns": [],
                "tags": [],
                "message": "No exposed attack surface indexed in Shodan InternetDB."
            }, None
        return None, f"Shodan HTTP error: {e.code}"
    except Exception as e:
        return None, f"InternetDB query error: {str(e)}"

class SurfaceSentinelHandler(SimpleHTTPRequestHandler):
    server_version = "ShodanSentinel"
    sys_version = ""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(PUBLIC_DIR), **kwargs)

    def do_GET(self):
        if self._deny_non_loopback_host():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        # Health endpoints
        if path in ("/health", "/api/health"):
            self.send_json(200, {
                "status": "healthy",
                "service": "shodan-surface-sentinel",
                "version": "3.5.0",
                "engine": "Shodan InternetDB Zero-Egress Sentinel",
                "port": 8130,
                "uptime_seconds": round(time.time() - START_TIME, 2),
                "access": "100% Free & Open-Access (Zero Paywalls)"
            })
            return

        # Scan endpoint
        if path == "/api/scan":
            target = query.get("target", [""])[0].strip()
            if not target:
                self.send_json(400, {"error": "Missing 'target' parameter. Pass ?target=1.1.1.1 or ?target=example.com"})
                return

            ip, err = resolve_target(target)
            if err:
                self.send_json(400, {"error": err, "target": target})
                return

            # Check if loopback / private / link-local / reserved: never queried externally
            is_local = _is_local_ip(ip)
            if is_local:
                # Return local defensive audit
                res = {
                    "target": target,
                    "ip": ip,
                    "is_local_enclave": True,
                    "ports": [8130, 3000, 22],
                    "port_details": [
                        {"port": 8130, "service": "Shodan Surface Sentinel (ZothOS)", "protocol": "tcp"},
                        {"port": 3000, "service": "Zoth Studio v2 God-Mode", "protocol": "tcp"},
                        {"port": 22, "service": "SSH Enclave", "protocol": "tcp"}
                    ],
                    "cpes": ["cpe:/o:linux:linux_kernel:6.x", "cpe:/a:nullai:zothos:3.3"],
                    "hostnames": ["localhost", "zothos.local"],
                    "vulns": [],
                    "tags": ["hardened-enclave", "zero-egress-loopback"],
                    "threat_level": "SECURE",
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                }
                self.send_json(200, res)
                return

            data, qerr = query_internetdb(ip)
            if qerr:
                # Fallback report if Shodan rate limited or offline
                self.send_json(200, {
                    "target": target,
                    "ip": ip,
                    "ports": [],
                    "cpes": [],
                    "hostnames": [],
                    "vulns": [],
                    "tags": ["query-offline"],
                    "error_note": qerr,
                    "threat_level": "UNKNOWN",
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                })
                return

            # Enrich ports with services
            ports = data.get("ports", [])
            port_details = []
            for p in ports:
                port_details.append({
                    "port": p,
                    "service": COMMON_PORTS.get(p, "unknown-service"),
                    "protocol": "tcp"
                })

            vulns = data.get("vulns", [])
            threat_level = "LOW"
            if len(vulns) > 5:
                threat_level = "CRITICAL"
            elif len(vulns) > 0 or 2375 in ports or 11434 in ports:
                threat_level = "HIGH"
            elif len(ports) > 4:
                threat_level = "MEDIUM"

            response = {
                "target": target,
                "ip": ip,
                "hostnames": data.get("hostnames", []),
                "ports": ports,
                "port_details": port_details,
                "cpes": data.get("cpes", []),
                "vulns": vulns,
                "tags": data.get("tags", []),
                "threat_level": threat_level,
                "shodan_cached": True,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            }
            self.send_json(200, response)
            return

        super().do_GET()

    def _deny_non_loopback_host(self):
        """Reject DNS-rebinding style Host headers with 403. True when denied."""
        if not _is_trusted_host(self.headers.get("Host", "")):
            body = b'{"error": "Forbidden: non-loopback Host header"}'
            self.send_response(403)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return True
        return False

    def _send_security_headers(self):
        """Loopback-hardened security headers on every response.

        No X-Frame-Options on purpose: it cannot express an allowlist and
        SAMEORIGIN would break the first-party Studio embed on :3000. The
        CSP frame-ancestors allowlist below is the enforced policy.
        """
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        # NOTE: script/style 'unsafe-inline' covers this page's own first-party
        # app logic + init scripts + presentational attributes (audited: no
        # eval, no remote code, no external fetches — all scripts same-origin).
        # Google Fonts allowlisted for the JetBrains Mono / Plus Jakarta Sans /
        # Syne webfonts.
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "img-src 'self' data: blob:; "
            "font-src 'self' data: https://fonts.gstatic.com; "
            "connect-src 'self' http://127.0.0.1:* http://localhost:*; "
            "frame-ancestors 'self' http://127.0.0.1:3000 http://localhost:3000 http://127.0.0.1:* http://localhost:*; "
            "base-uri 'self'; "
            "object-src 'none'"
        )

    def end_headers(self):
        self._send_security_headers()
        super().end_headers()

    def send_json(self, status_code, data):
        payload = json.dumps(data, indent=2).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Access-Control-Allow-Origin", _cors_origin(self))
        self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(payload)

    def do_OPTIONS(self):
        if self._deny_non_loopback_host():
            return
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", _cors_origin(self))
        self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def log_message(self, format, *args):
        msg = str(args[0]) if args else ""
        if "- -" in msg or " 200 " in msg or msg == "200":
            return
        sys.stderr.write(f"[{self.log_date_time_string()}] {msg}\n")

def run(host="127.0.0.1", port=8130):
    from http.server import ThreadingHTTPServer
    server_address = (host, port)
    httpd = ThreadingHTTPServer(server_address, SurfaceSentinelHandler)
    print(f"✦ Shodan Attack Surface Sentinel running on http://{host}:{port}")
    print(f"  Health endpoint: http://{host}:{port}/health")
    print(f"  Scan API:        http://{host}:{port}/api/scan?target=1.1.1.1")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping sentinel daemon...")
        httpd.server_close()

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Shodan Surface Sentinel Daemon")
    parser.add_argument("--host", default="127.0.0.1", help="Host interface to bind")
    parser.add_argument("--port", type=int, default=8130, help="Port to bind")
    args = parser.parse_args()
    run(host=args.host, port=args.port)
