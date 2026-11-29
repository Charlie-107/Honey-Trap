#!/usr/bin/env python3
"""Local network inventory dashboard backed by nmap host discovery."""

from __future__ import annotations

import argparse
import base64
import errno
import hmac
import ipaddress
import json
import mimetypes
import os
import re
import subprocess
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse


ROOT = Path(__file__).resolve().parent
STATIC_ROOT = ROOT / "static"
MAX_SCAN_HOSTS = 4096
MAX_SERVICE_HOSTS = 128
MAX_FULL_SCAN_HOSTS = 256
SERVICE_PORT_COUNT = 50
SCAN_DEPTHS = ("standard", "full", "iot")
IOT_PORTS = (
    "1883,8883,554,8554,1900,5353,5683,5000,8009,8443,6668,9999,8080,8081,9100,2323,32768,49152,80,443,23,22"
)
IOT_SERVICE_NAMES = {"rtsp", "mqtt", "secure-mqtt", "coap", "ssdp", "upnp", "homekit", "ipp"}
FULL_SCAN_TIMEOUT = 7200
MANUAL_DEVICES_FILE = ROOT / "data" / "manual-devices.json"
LIVE_CONFIG_FILE = ROOT / "data" / "live-monitor.json"
LIVE_INTERVAL_MINIMUM = 30
LIVE_INTERVAL_DEFAULT = 60
MAC_PATTERN = re.compile(r"([0-9A-F]{2}:){5}[0-9A-F]{2}")

STATE_LOCK = threading.Lock()
STATE = {
    "devices": [],
    "activity": [],
    "scanning": False,
    "phase": None,
    "network": None,
    "startedAt": None,
    "lastScanAt": None,
    "durationSeconds": None,
    "depth": None,
    "live": {"enabled": False, "network": None, "depth": "standard", "intervalSeconds": LIVE_INTERVAL_DEFAULT},
    "error": None,
}

LIVE_STOP = threading.Event()
LIVE_LOCK = threading.Lock()
LIVE_STATE = {"generation": 0, "thread": None}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def record_activity(kind: str, title: str, detail: str) -> None:
    event = {
        "id": f"{time.time_ns()}",
        "kind": kind,
        "title": title,
        "detail": detail,
        "timestamp": utc_now(),
    }
    with STATE_LOCK:
        STATE["activity"] = [event, *STATE["activity"]][:100]


def load_manual_devices() -> list[dict]:
    try:
        entries = json.loads(MANUAL_DEVICES_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, dict) and entry.get("ip")]


def save_manual_devices(devices: list[dict]) -> None:
    MANUAL_DEVICES_FILE.parent.mkdir(parents=True, exist_ok=True)
    MANUAL_DEVICES_FILE.write_text(json.dumps(devices, indent=2) + "\n", encoding="utf-8")


def merge_manual_devices(scanned: list[dict]) -> list[dict]:
    """Keep hand-added devices in the inventory, letting live scan data win."""
    manual = load_manual_devices()
    if not manual:
        return scanned
    scanned_ips = {device["ip"] for device in scanned}
    merged = [*scanned, *(device for device in manual if device["ip"] not in scanned_ips)]
    merged.sort(key=lambda item: ipaddress.ip_address(item["ip"]))
    return merged


def validate_manual_device(payload: dict) -> dict:
    ip = str(payload.get("ip", "")).strip()
    try:
        address = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise ValueError("Enter a valid IP address, for example 192.168.1.42.") from exc
    if address.version != 4:
        raise ValueError("Only IPv4 addresses are supported in this version.")

    name = str(payload.get("name", "")).strip()[:80]
    mac = str(payload.get("mac", "")).strip().upper()
    if mac and not MAC_PATTERN.fullmatch(mac):
        raise ValueError("MAC address must look like AA:BB:CC:DD:EE:FF.")
    vendor = str(payload.get("vendor", "")).strip()[:80] or "Manually added"
    device_type, type_label = classify_device(name, vendor)
    requested_type = str(payload.get("type", "")).strip().lower()
    if requested_type in {"iot", "network", "computer", "mobile", "printer", "unknown"}:
        device_type = requested_type
        type_label = {
            "iot": "IoT",
            "network": "Network",
            "computer": "Computer",
            "mobile": "Mobile",
            "printer": "Printer",
            "unknown": "Unknown",
        }[device_type]

    return {
        "id": f"manual-{ip}",
        "name": name or f"Manual device - {ip.rsplit('.', 1)[-1]}",
        "hostname": name or None,
        "ip": ip,
        "mac": mac or None,
        "vendor": vendor,
        "type": device_type,
        "typeLabel": type_label,
        "group": "IoT" if device_type == "iot" else "Other",
        "status": "manual",
        "latencyMs": None,
        "lastSeen": utc_now(),
        "services": [],
        "manual": True,
    }


def add_manual_device(payload: dict) -> dict:
    device = validate_manual_device(payload)
    manual = load_manual_devices()
    if any(entry.get("ip") == device["ip"] for entry in manual):
        raise ValueError(f"{device['ip']} is already in the inventory.")
    manual.append(device)
    save_manual_devices(manual)
    with STATE_LOCK:
        STATE["devices"] = merge_manual_devices(STATE["devices"])
    record_activity("manual", "Device added manually", f"{device['name']} ({device['ip']}) was added by hand.")
    return device


def remove_manual_device(device_id: str) -> None:
    manual = load_manual_devices()
    remaining = [entry for entry in manual if entry.get("id") != device_id]
    if len(remaining) == len(manual):
        raise ValueError("No manually added device matches that identifier.")
    removed = next(entry for entry in manual if entry.get("id") == device_id)
    save_manual_devices(remaining)
    with STATE_LOCK:
        STATE["devices"] = [device for device in STATE["devices"] if device.get("id") != device_id]
    record_activity("manual", "Manual device removed", f"{removed.get('name')} ({removed.get('ip')}) was removed.")


def run_json_command(command: list[str]) -> list[dict]:
    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return json.loads(result.stdout)


def connected_networks() -> list[dict]:
    """Return directly connected, non-loopback IPv4 networks."""
    networks: dict[str, dict] = {}
    try:
        interfaces = run_json_command(["ip", "-j", "-4", "address", "show", "up"])
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []

    for interface in interfaces:
        if_name = interface.get("ifname", "")
        if if_name == "lo":
            continue
        for address in interface.get("addr_info", []):
            local = address.get("local")
            prefix = address.get("prefixlen")
            if not local or prefix is None:
                continue
            try:
                ip = ipaddress.ip_address(local)
                network = ipaddress.ip_network(f"{local}/{prefix}", strict=False)
            except ValueError:
                continue
            if ip.is_loopback or ip.is_link_local or network.num_addresses <= 1:
                continue
            cidr = str(network)
            networks[cidr] = {
                "cidr": cidr,
                "interface": if_name,
                "address": local,
                "hostCount": max(network.num_addresses - 2, 1),
                "scannable": network.num_addresses <= MAX_SCAN_HOSTS,
            }
    return sorted(networks.values(), key=lambda item: (item["interface"], item["cidr"]))


def validate_network(value: str) -> ipaddress.IPv4Network:
    try:
        requested = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError("Enter a valid IPv4 network, for example 192.168.1.0/24.") from exc

    if requested.version != 4:
        raise ValueError("Only IPv4 networks are supported in this version.")
    if requested.num_addresses > MAX_SCAN_HOSTS:
        raise ValueError(f"Network is too large. The limit is {MAX_SCAN_HOSTS} addresses per scan.")

    local_networks = [ipaddress.ip_network(item["cidr"]) for item in connected_networks()]
    if not any(requested.subnet_of(local) for local in local_networks):
        raise ValueError("The target must be inside a directly connected local network.")
    return requested


def neighbor_table() -> dict[str, str]:
    try:
        entries = run_json_command(["ip", "-j", "neighbor", "show"])
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return {}
    return {
        entry["dst"]: entry["lladdr"].upper()
        for entry in entries
        if entry.get("dst") and entry.get("lladdr")
    }


def classify_device(name: str, vendor: str) -> tuple[str, str]:
    haystack = f"{name} {vendor}".lower()
    rules = [
        ("printer", "Printer", ("printer", "laserjet", "officejet", "epson", "brother", "xerox")),
        ("network", "Network", ("router", "gateway", "switch", "access point", "ubiquiti", "mikrotik", "cisco", "netgear", "tp-link")),
        ("mobile", "Mobile", ("iphone", "ipad", "android", "pixel", "oneplus", "mobile")),
        ("computer", "Computer", ("macbook", "imac", "desktop", "laptop", "windows", "thinkpad", "dell", "lenovo")),
        ("iot", "IoT", ("camera", "doorbell", "thermostat", "sensor", "bulb", "light", "plug", "speaker", "alexa", "echo", "nest", "tuya", "sonoff", "espressif", "raspberry", "shelly", "roku", "chromecast", "smart tv", "television")),
    ]
    for device_type, label, keywords in rules:
        if any(keyword in haystack for keyword in keywords):
            return device_type, label
    return "unknown", "Unknown"


def parse_nmap(xml_output: str) -> list[dict]:
    root = ET.fromstring(xml_output)
    neighbors = neighbor_table()
    devices = []
    seen_ips = set()

    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue

        addresses = {node.get("addrtype"): node for node in host.findall("address")}
        ipv4_node = addresses.get("ipv4")
        if ipv4_node is None or not ipv4_node.get("addr"):
            continue
        ip = ipv4_node.get("addr", "")
        seen_ips.add(ip)
        mac_node = addresses.get("mac")
        mac = mac_node.get("addr", "").upper() if mac_node is not None else neighbors.get(ip, "")
        vendor = mac_node.get("vendor", "") if mac_node is not None else ""
        hostname_node = host.find("hostnames/hostname")
        hostname = hostname_node.get("name", "") if hostname_node is not None else ""
        device_type, type_label = classify_device(hostname, vendor)
        times = host.find("times")
        latency = None
        if times is not None and times.get("srtt"):
            latency = round(int(times.get("srtt", "0")) / 1000, 1)

        fallback_name = f"{vendor or 'Unknown device'} - {ip.rsplit('.', 1)[-1]}"
        devices.append(
            {
                "id": mac or ip,
                "name": hostname or fallback_name,
                "hostname": hostname or None,
                "ip": ip,
                "mac": mac or None,
                "vendor": vendor or "Unknown vendor",
                "type": device_type,
                "typeLabel": type_label,
                "group": "IoT" if device_type == "iot" else "Other",
                "status": "online",
                "latencyMs": latency,
                "lastSeen": utc_now(),
                "services": [],
            }
        )

    devices.sort(key=lambda item: ipaddress.ip_address(item["ip"]))
    return devices


def enrich_services(xml_output: str, devices: list[dict]) -> list[dict]:
    root = ET.fromstring(xml_output)
    devices_by_ip = {device["ip"]: device for device in devices}

    for host in root.findall("host"):
        ipv4_node = next(
            (node for node in host.findall("address") if node.get("addrtype") == "ipv4"),
            None,
        )
        if ipv4_node is None:
            continue
        device = devices_by_ip.get(ipv4_node.get("addr", ""))
        if device is None:
            continue

        services = []
        for port_node in host.findall("ports/port"):
            state_node = port_node.find("state")
            if state_node is None or state_node.get("state") != "open":
                continue
            service_node = port_node.find("service")
            attributes = service_node.attrib if service_node is not None else {}
            product = attributes.get("product", "")
            version = attributes.get("version", "")
            extra = attributes.get("extrainfo", "")
            description = " ".join(part for part in (product, version, extra) if part)
            services.append(
                {
                    "port": int(port_node.get("portid", "0")),
                    "protocol": port_node.get("protocol", "tcp"),
                    "name": attributes.get("name", "unknown"),
                    "product": product or None,
                    "version": version or None,
                    "detail": description or None,
                    "secure": attributes.get("tunnel") == "ssl",
                }
            )

        services.sort(key=lambda service: service["port"])
        device["services"] = services
        if device["type"] == "unknown" and any(
            service["name"] in IOT_SERVICE_NAMES for service in services
        ):
            device["type"] = "iot"
            device["typeLabel"] = "IoT service"
            device["group"] = "IoT"

    return devices


def scan_services(devices: list[dict], depth: str = "standard") -> list[dict]:
    full = depth == "full"
    iot = depth == "iot"
    host_cap = MAX_FULL_SCAN_HOSTS if (full or iot) else MAX_SERVICE_HOSTS
    targets = [device["ip"] for device in devices[:host_cap]]
    if not targets:
        return devices
    if full:
        port_args = ["-p-"]
    elif iot:
        port_args = ["-p", IOT_PORTS]
    else:
        port_args = ["--top-ports", str(SERVICE_PORT_COUNT)]
    pacing_args = (
        ["-T4", "--min-rate", "1500", "--host-timeout", "900s", "--max-retries", "1"]
        if full
        else ["--host-timeout", "45s", "--max-retries", "1"]
    )
    result = subprocess.run(
        [
            "nmap",
            "-sT",
            "-sV",
            "--version-light",
            *port_args,
            *pacing_args,
            "-oX",
            "-",
            *targets,
        ],
        capture_output=True,
        text=True,
        timeout=FULL_SCAN_TIMEOUT if full else 600,
        check=False,
    )
    if result.returncode != 0:
        message = result.stderr.strip() or "nmap could not identify services."
        raise RuntimeError(message)
    return enrich_services(result.stdout, devices)


def perform_scan(network: ipaddress.IPv4Network, depth: str = "standard") -> None:
    full = depth == "full"
    started = time.monotonic()
    try:
        with STATE_LOCK:
            STATE["phase"] = "Discovering online devices"
        result = subprocess.run(
            ["nmap", "-sn", "-oX", "-", "--reason", str(network)],
            capture_output=True,
            text=True,
            timeout=600,
            check=False,
        )
        if result.returncode != 0:
            message = result.stderr.strip() or "nmap could not complete the scan."
            raise RuntimeError(message)
        devices = parse_nmap(result.stdout)
        record_activity(
            "discovery",
            "Host discovery complete",
            f"Found {len(devices)} online device(s) on {network}.",
        )
        with STATE_LOCK:
            STATE["devices"] = merge_manual_devices(devices)

        if devices:
            with STATE_LOCK:
                STATE["phase"] = "Identifying network services" if not full else "Full port scan in progress"
            record_activity(
                "services",
                "Service identification started",
                (
                    f"Full scan: checking all 65535 TCP ports on up to {MAX_FULL_SCAN_HOSTS} devices."
                    if full
                    else (
                        f"IoT scan: checking smart-device ports on up to {MAX_FULL_SCAN_HOSTS} devices."
                        if depth == "iot"
                        else f"Checking the {SERVICE_PORT_COUNT} most common TCP ports on up to {MAX_SERVICE_HOSTS} devices."
                    )
                ),
            )
            try:
                devices = scan_services(devices, depth)
                service_count = sum(len(device["services"]) for device in devices)
                record_activity(
                    "services",
                    "Service identification complete",
                    f"Identified {service_count} open network service(s).",
                )
            except (OSError, subprocess.SubprocessError, ET.ParseError, RuntimeError) as exc:
                record_activity("warning", "Service identification incomplete", str(exc))

        devices = merge_manual_devices(devices)
        duration = round(time.monotonic() - started, 1)
        finished_at = utc_now()
        with STATE_LOCK:
            STATE["devices"] = devices
            STATE["lastScanAt"] = finished_at
            STATE["durationSeconds"] = duration
            STATE["depth"] = depth
            STATE["error"] = None
            STATE["phase"] = "Complete"
        record_activity(
            "complete",
            "Inventory scan complete",
            f"Updated {len(devices)} device(s) in {duration} seconds.",
        )
    except (OSError, subprocess.SubprocessError, ET.ParseError, RuntimeError) as exc:
        with STATE_LOCK:
            STATE["error"] = str(exc)
            STATE["phase"] = "Failed"
        record_activity("error", "Inventory scan failed", str(exc))
    finally:
        with STATE_LOCK:
            STATE["scanning"] = False


def load_live_config() -> dict:
    try:
        config = json.loads(LIVE_CONFIG_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return config if isinstance(config, dict) else {}


def save_live_config(config: dict) -> None:
    LIVE_CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    LIVE_CONFIG_FILE.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")


def live_worker(network: ipaddress.IPv4Network, depth: str, interval: int, generation: int) -> None:
    """Re-scan the network on a loop so the inventory stays current without a browser."""
    while not LIVE_STOP.is_set():
        with LIVE_LOCK:
            if LIVE_STATE["generation"] != generation:
                return
        with STATE_LOCK:
            busy = STATE["scanning"]
            if not busy:
                STATE["scanning"] = True
        if not busy:
            perform_scan(network, depth)
        for _ in range(max(interval, 1)):
            if LIVE_STOP.wait(1):
                return
            with LIVE_LOCK:
                if LIVE_STATE["generation"] != generation:
                    return


def start_live_monitor(network_value: str, depth: str = "standard", interval: int = LIVE_INTERVAL_DEFAULT) -> dict:
    if depth not in SCAN_DEPTHS:
        raise ValueError("Scan depth must be standard, full or iot.")
    if interval < LIVE_INTERVAL_MINIMUM:
        raise ValueError(f"Live monitoring needs an interval of at least {LIVE_INTERVAL_MINIMUM} seconds.")
    network = validate_network(network_value)
    save_live_config({"enabled": True, "network": str(network), "depth": depth, "intervalSeconds": interval})
    with LIVE_LOCK:
        LIVE_STATE["generation"] += 1
        generation = LIVE_STATE["generation"]
    LIVE_STOP.set()
    with STATE_LOCK:
        STATE["live"] = {"enabled": True, "network": str(network), "depth": depth, "intervalSeconds": interval}
    LIVE_STOP.clear()
    thread = threading.Thread(
        target=live_worker,
        args=(network, depth, interval, generation),
        daemon=True,
    )
    with LIVE_LOCK:
        LIVE_STATE["thread"] = thread
    thread.start()
    record_activity(
        "live",
        "Live monitoring started",
        f"Rescanning {network} every {interval} seconds.",
    )
    return state_snapshot()


def stop_live_monitor() -> dict:
    LIVE_STOP.set()
    with LIVE_LOCK:
        LIVE_STATE["generation"] += 1
        LIVE_STATE["thread"] = None
    config = load_live_config()
    save_live_config({**config, "enabled": False})
    with STATE_LOCK:
        STATE["live"] = {**STATE["live"], "enabled": False}
    record_activity("live", "Live monitoring stopped", "Automatic rescans are off.")
    return state_snapshot()


def start_scan(network_value: str, depth: str = "standard") -> dict:
    if depth not in SCAN_DEPTHS:
        raise ValueError("Scan depth must be standard, full or iot.")
    network = validate_network(network_value)
    with STATE_LOCK:
        if STATE["scanning"]:
            raise RuntimeError("A scan is already running.")
        STATE["scanning"] = True
        STATE["depth"] = depth
        STATE["network"] = str(network)
        STATE["startedAt"] = utc_now()
        STATE["error"] = None
        STATE["phase"] = "Starting"
    record_activity("scan", "Inventory scan started", f"Scanning authorized local network {network}.")
    thread = threading.Thread(target=perform_scan, args=(network, depth), daemon=True)
    thread.start()
    return {"message": "Scan started.", "network": str(network), "depth": depth}


def state_snapshot() -> dict:
    with STATE_LOCK:
        return dict(STATE)


class InventoryHandler(BaseHTTPRequestHandler):
    server_version = "NetworkInventory/1.0"

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"[{self.log_date_time_string()}] {fmt % args}")

    def send_json(self, payload: object, status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def require_authorization(self) -> bool:
        username = os.environ.get("NETSCOPE_USERNAME")
        password = os.environ.get("NETSCOPE_PASSWORD")
        if not username or not password:
            return True
        header = self.headers.get("Authorization", "")
        try:
            scheme, encoded = header.split(" ", 1)
            supplied = base64.b64decode(encoded, validate=True).decode("utf-8")
            supplied_username, supplied_password = supplied.split(":", 1)
        except (ValueError, UnicodeDecodeError):
            supplied_username = supplied_password = ""
            scheme = ""
        authorized = (
            scheme.lower() == "basic"
            and hmac.compare_digest(supplied_username, username)
            and hmac.compare_digest(supplied_password, password)
        )
        if authorized:
            return True
        body = b"Authentication required."
        self.send_response(HTTPStatus.UNAUTHORIZED)
        self.send_header("WWW-Authenticate", 'Basic realm="NetScope", charset="UTF-8"')
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)
        return False

    def do_GET(self) -> None:
        if not self.require_authorization():
            return
        path = urlparse(self.path).path
        if path == "/api/interfaces":
            self.send_json({"networks": connected_networks(), "maxScanHosts": MAX_SCAN_HOSTS})
            return
        if path == "/api/status":
            self.send_json(state_snapshot())
            return
        if path == "/api/devices":
            snapshot = state_snapshot()
            self.send_json({"devices": snapshot["devices"], "lastScanAt": snapshot["lastScanAt"]})
            return
        if path == "/api/activity":
            snapshot = state_snapshot()
            self.send_json({"activity": snapshot["activity"]})
            return
        self.serve_static(path)

    def do_POST(self) -> None:
        if not self.require_authorization():
            return
        path = urlparse(self.path).path
        if path not in {"/api/scan", "/api/devices", "/api/live"}:
            self.send_json({"error": "Not found."}, HTTPStatus.NOT_FOUND)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 4096:
                raise ValueError("Invalid request body.")
            payload = json.loads(self.rfile.read(length))
            if path == "/api/devices":
                self.send_json(add_manual_device(payload), HTTPStatus.CREATED)
                return
            if path == "/api/live":
                if not payload.get("enabled"):
                    self.send_json(stop_live_monitor())
                    return
                network = str(payload.get("network", "")).strip()
                depth = str(payload.get("depth", "standard")).strip().lower()
                interval = int(payload.get("intervalSeconds", LIVE_INTERVAL_DEFAULT))
                self.send_json(
                    start_live_monitor(network, depth, interval), HTTPStatus.ACCEPTED
                )
                return
            network = str(payload.get("network", "")).strip()
            depth = str(payload.get("depth", "standard")).strip().lower()
            response = start_scan(network, depth)
            self.send_json(response, HTTPStatus.ACCEPTED)
        except json.JSONDecodeError:
            self.send_json({"error": "Request body must be valid JSON."}, HTTPStatus.BAD_REQUEST)
        except ValueError as exc:
            self.send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except RuntimeError as exc:
            self.send_json({"error": str(exc)}, HTTPStatus.CONFLICT)

    def do_DELETE(self) -> None:
        if not self.require_authorization():
            return
        path = urlparse(self.path).path
        prefix = "/api/devices/"
        if not path.startswith(prefix):
            self.send_json({"error": "Not found."}, HTTPStatus.NOT_FOUND)
            return
        device_id = unquote(path[len(prefix):]).strip()
        try:
            remove_manual_device(device_id)
            self.send_json({"removed": device_id})
        except ValueError as exc:
            self.send_json({"error": str(exc)}, HTTPStatus.NOT_FOUND)

    def serve_static(self, request_path: str) -> None:
        page_routes = {
            "/": "index.html",
            "/inventory": "index.html",
            "/inventory/": "index.html",
            "/assessments": "assessments.html",
            "/assessments/": "assessments.html",
            "/activity": "activity.html",
            "/activity/": "activity.html",
        }
        relative = page_routes.get(request_path, request_path.lstrip("/"))
        candidate = (STATIC_ROOT / relative).resolve()
        try:
            candidate.relative_to(STATIC_ROOT.resolve())
        except ValueError:
            self.send_error(HTTPStatus.FORBIDDEN)
            return
        if not candidate.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        content = candidate.read_bytes()
        mime_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", f"{mime_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(content)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the local network inventory dashboard.")
    parser.add_argument("--host", default="127.0.0.1", help="Address to bind (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8080, help="Port to bind (default: 8080)")
    args = parser.parse_args()

    try:
        server = ThreadingHTTPServer((args.host, args.port), InventoryHandler)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            parser.error(
                f"port {args.port} is already in use; stop the existing server "
                f"or run ./run.sh --port {args.port + 1}"
            )
        raise
    with STATE_LOCK:
        STATE["devices"] = merge_manual_devices(STATE["devices"])
    saved_live = load_live_config()
    if saved_live.get("enabled") and saved_live.get("network"):
        try:
            start_live_monitor(
                str(saved_live["network"]),
                str(saved_live.get("depth", "standard")),
                int(saved_live.get("intervalSeconds", LIVE_INTERVAL_DEFAULT)),
            )
            print(
                f"Live monitoring resumed on {saved_live['network']}",
                flush=True,
            )
        except (ValueError, OSError) as exc:
            print(f"Live monitoring could not resume: {exc}", flush=True)
    url_host = "127.0.0.1" if args.host in {"0.0.0.0", ""} else args.host
    print(f"Network Inventory is running at http://{url_host}:{args.port}", flush=True)
    if args.host in {"127.0.0.1", "localhost"}:
        print(
            "This URL is reachable from this machine only. "
            "Use --host 0.0.0.0 to serve other devices on the network.",
            flush=True,
        )
    if os.environ.get("NETSCOPE_USERNAME") and os.environ.get("NETSCOPE_PASSWORD"):
        print(
            "Basic authentication is enabled. The browser will ask for the "
            "NETSCOPE_USERNAME and NETSCOPE_PASSWORD values before the page "
            "loads; until they are supplied the URL answers 401 and appears "
            "not to open.",
            flush=True,
        )
    print("Press Ctrl+C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
