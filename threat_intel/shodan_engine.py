import os
from functools import lru_cache
import requests


def _load_env_file_if_present():
    """Loads KEY=VALUE lines from a local .env file if present without overriding existing env vars."""
    env_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".env"))
    if not os.path.exists(env_path):
        return
    try:
        with open(env_path, "r", encoding="utf-8") as f:
            for line in f:
                raw = line.strip()
                if not raw or raw.startswith("#") or "=" not in raw:
                    continue
                key, val = raw.split("=", 1)
                key = key.strip()
                val = val.strip().strip('"').strip("'")
                if key and key not in os.environ:
                    os.environ[key] = val
    except Exception:
        pass


_load_env_file_if_present()


def get_shodan_api_key() -> str:
    return os.getenv("SHODAN_API_KEY", "").strip()


def is_private_or_local_ip(ip: str) -> bool:
    if not ip:
        return True
    cleaned = ip.strip()
    return cleaned in ("127.0.0.1", "0.0.0.0", "::1", "localhost", "-") or cleaned.startswith(
        ("192.168.", "10.", "172.16.", "172.17.", "172.18.", "172.19.",
         "172.20.", "172.21.", "172.22.", "172.23.", "172.24.", "172.25.",
         "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.", "fe80:", "fc00:", "fd00:")
    )


@lru_cache(maxsize=1000)
def enrich_ip_with_shodan(ip: str) -> dict:
    """
    Returns structured Shodan threat intelligence for a given IP address.
    Uses environment variable SHODAN_API_KEY (or .env) safely.
    """
    ip = (ip or "").strip()
    if is_private_or_local_ip(ip):
        return {
            "ip": ip,
            "zone": "INTERNAL_TRUSTED",
            "summary": "Internal / Trusted Network",
            "risk_level": "LOW",
            "ports": [],
            "vulns": [],
            "org": "Local / Private Subnet",
            "shodan_configured": bool(get_shodan_api_key()),
        }

    api_key = get_shodan_api_key()
    if not api_key or api_key == "YOUR_SHODAN_API_KEY_HERE":
        return {
            "ip": ip,
            "zone": "EXTERNAL_UNVERIFIED",
            "summary": "External IP (Set SHODAN_API_KEY for live Shodan lookup)",
            "risk_level": "MEDIUM",
            "ports": [],
            "vulns": [],
            "org": "Unknown (No API Key)",
            "shodan_configured": False,
        }

    try:
        url = f"https://api.shodan.io/shodan/host/{ip}"
        resp = requests.get(url, params={"key": api_key}, timeout=4)
        if resp.status_code == 200:
            data = resp.json()
            ports = data.get("ports", []) or []
            vulns_raw = data.get("vulns", []) or []
            vulns = list(vulns_raw.keys()) if isinstance(vulns_raw, dict) else list(vulns_raw)
            org = data.get("org") or "Unknown ISP"
            country = data.get("country_name") or "Unknown"

            if vulns:
                risk_level = "CRITICAL"
            elif len(ports) >= 5:
                risk_level = "HIGH"
            elif ports:
                risk_level = "MEDIUM"
            else:
                risk_level = "LOW"

            summary = f"{org} ({country}) | Ports: {len(ports)} | Vulns: {len(vulns)} [{risk_level}]"
            return {
                "ip": ip,
                "zone": "EXTERNAL_SHODAN",
                "summary": summary,
                "risk_level": risk_level,
                "ports": ports,
                "vulns": vulns,
                "org": org,
                "country": country,
                "shodan_configured": True,
            }
        elif resp.status_code == 404:
            return {
                "ip": ip,
                "zone": "EXTERNAL_SHODAN",
                "summary": "Clean / No Shodan Host Footprint",
                "risk_level": "LOW",
                "ports": [],
                "vulns": [],
                "org": "N/A",
                "shodan_configured": True,
            }
        elif resp.status_code == 401:
            return {
                "ip": ip,
                "zone": "EXTERNAL_ERROR",
                "summary": "Shodan Auth Error (Invalid API Key)",
                "risk_level": "MEDIUM",
                "ports": [],
                "vulns": [],
                "org": "N/A",
                "shodan_configured": True,
            }
        else:
            return {
                "ip": ip,
                "zone": "EXTERNAL_ERROR",
                "summary": f"Shodan API Status: {resp.status_code}",
                "risk_level": "MEDIUM",
                "ports": [],
                "vulns": [],
                "org": "N/A",
                "shodan_configured": True,
            }
    except requests.Timeout:
        return {
            "ip": ip,
            "zone": "EXTERNAL_TIMEOUT",
            "summary": "Shodan Lookup Timeout",
            "risk_level": "MEDIUM",
            "ports": [],
            "vulns": [],
            "org": "N/A",
            "shodan_configured": True,
        }
    except Exception as exc:
        return {
            "ip": ip,
            "zone": "EXTERNAL_ERROR",
            "summary": f"Shodan Lookup Error: {exc}",
            "risk_level": "MEDIUM",
            "ports": [],
            "vulns": [],
            "org": "N/A",
            "shodan_configured": True,
        }