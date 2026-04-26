#!/usr/bin/env python3
"""
Alexa Device Network Evaluator
Discovers Amazon Echo/Alexa devices on the local network via:
  - mDNS/Bonjour (_amzn-alexa._tcp.local and _amazonecho._tcp.local)
  - SSDP UPnP multicast
  - TCP port probes on common Alexa ports (4070, 8080, 8443)
"""
import socket
import time
import json
import threading
import ipaddress
from datetime import datetime, timezone

ALEXA_MDNS_SERVICES = ["_amzn-alexa._tcp.local.", "_amazonecho._tcp.local.", "_echo._tcp.local."]
ALEXA_TCP_PORTS = [4070, 8080, 8443, 55443]
SSDP_ADDR = "239.255.255.250"
SSDP_PORT = 1900
MDNS_ADDR = "224.0.0.251"
MDNS_PORT = 5353
SCAN_TIMEOUT = 3  # seconds per probe

results = {
    "scan_time": datetime.now(timezone.utc).isoformat(),
    "local_ip": None,
    "subnet": None,
    "alexa_devices": [],
    "ssdp_responses": [],
    "mdns_responses": [],
    "errors": []
}


def get_local_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception as e:
        results["errors"].append(f"local_ip: {e}")
        return None


def ssdp_discover():
    """Broadcast SSDP M-SEARCH for Amazon devices."""
    msearch = (
        "M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {SSDP_ADDR}:{SSDP_PORT}\r\n"
        "MAN: \"ssdp:discover\"\r\n"
        "MX: 3\r\n"
        "ST: urn:schemas-upnp-org:device:basic:1\r\n"
        "\r\n"
    )
    found = []
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(SCAN_TIMEOUT)
        sock.sendto(msearch.encode(), (SSDP_ADDR, SSDP_PORT))
        deadline = time.time() + SCAN_TIMEOUT
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
                resp = data.decode(errors="replace")
                if any(kw in resp.lower() for kw in ["amazon", "alexa", "echo", "amzn"]):
                    entry = {"ip": addr[0], "port": addr[1], "response": resp[:500]}
                    found.append(entry)
                    print(f"  [SSDP] Amazon device at {addr[0]}: {resp[:80].strip()}")
            except socket.timeout:
                break
        sock.close()
    except Exception as e:
        results["errors"].append(f"ssdp: {e}")
    return found


def mdns_query():
    """Send mDNS queries for known Alexa service types."""
    found = []

    def build_mdns_query(service):
        labels = service.split(".")
        query = b"\x00\x00"       # Transaction ID
        query += b"\x00\x00"      # Flags: standard query
        query += b"\x00\x01"      # Questions: 1
        query += b"\x00\x00" * 3  # Answer/Authority/Additional: 0
        for label in labels:
            if label:
                query += bytes([len(label)]) + label.encode()
        query += b"\x00"          # End of name
        query += b"\x00\x0c"      # Type: PTR
        query += b"\x00\x01"      # Class: IN
        return query

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.settimeout(SCAN_TIMEOUT)

        for service in ALEXA_MDNS_SERVICES:
            try:
                pkt = build_mdns_query(service)
                sock.sendto(pkt, (MDNS_ADDR, MDNS_PORT))
            except Exception as e:
                results["errors"].append(f"mdns_send({service}): {e}")

        deadline = time.time() + SCAN_TIMEOUT
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(4096)
                entry = {"ip": addr[0], "port": addr[1], "bytes": len(data)}
                if entry not in found:
                    found.append(entry)
                    print(f"  [mDNS] Response from {addr[0]}")
            except socket.timeout:
                break
        sock.close()
    except Exception as e:
        results["errors"].append(f"mdns: {e}")
    return found


def probe_port(ip, port, timeout=1.5):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except Exception:
        return False


def port_scan_subnet(subnet_str):
    """Scan /24 subnet for open Alexa ports (threaded, 50 hosts at a time)."""
    found = []
    lock = threading.Lock()

    try:
        net = ipaddress.ip_network(subnet_str, strict=False)
        hosts = list(net.hosts())[:254]
    except Exception as e:
        results["errors"].append(f"subnet_parse: {e}")
        return found

    def check_host(ip):
        ip_str = str(ip)
        open_ports = [p for p in ALEXA_TCP_PORTS if probe_port(ip_str, p, timeout=0.8)]
        if open_ports:
            with lock:
                entry = {"ip": ip_str, "open_ports": open_ports}
                found.append(entry)
                print(f"  [PORT] {ip_str} open ports: {open_ports}")

    batch, threads = 50, []
    for ip in hosts:
        t = threading.Thread(target=check_host, args=(ip,), daemon=True)
        t.start()
        threads.append(t)
        if len(threads) >= batch:
            for t in threads:
                t.join(timeout=2)
            threads = []
    for t in threads:
        t.join(timeout=2)
    return found


def main():
    print("=" * 60)
    print("  Alexa Device Network Evaluator")
    print(f"  Scan started: {results['scan_time']}")
    print("=" * 60)

    local_ip = get_local_ip()
    results["local_ip"] = local_ip
    subnet = None
    if local_ip:
        subnet = ".".join(local_ip.split(".")[:3]) + ".0/24"
        results["subnet"] = subnet
        print(f"\nLocal IP : {local_ip}")
        print(f"Subnet   : {subnet}\n")
    else:
        print("\nCould not determine local IP.\n")

    print("[1/3] SSDP multicast discovery ...")
    results["ssdp_responses"] = ssdp_discover()

    print("[2/3] mDNS service discovery ...")
    results["mdns_responses"] = mdns_query()

    port_hits = []
    if subnet:
        print(f"[3/3] TCP port scan on {subnet} for ports {ALEXA_TCP_PORTS} ...")
        port_hits = port_scan_subnet(subnet)

    alexa_ips = set()
    for r in results["ssdp_responses"]:
        alexa_ips.add(r["ip"])
    for r in results["mdns_responses"]:
        alexa_ips.add(r["ip"])
    for r in port_hits:
        alexa_ips.add(r["ip"])

    for ip in alexa_ips:
        device = {"ip": ip, "detection_methods": []}
        if any(r["ip"] == ip for r in results["ssdp_responses"]):
            device["detection_methods"].append("ssdp")
        if any(r["ip"] == ip for r in results["mdns_responses"]):
            device["detection_methods"].append("mdns")
        ph = next((r for r in port_hits if r["ip"] == ip), None)
        if ph:
            device["detection_methods"].append("port_scan")
            device["open_ports"] = ph["open_ports"]
        results["alexa_devices"].append(device)

    print("\n" + "=" * 60)
    print(f"  RESULTS: {len(results['alexa_devices'])} Alexa/Echo device(s) found")
    print("=" * 60)
    if results["alexa_devices"]:
        for dev in results["alexa_devices"]:
            print(f"  IP: {dev['ip']}  detected via: {', '.join(dev['detection_methods'])}")
            if "open_ports" in dev:
                print(f"    open ports: {dev['open_ports']}")
    else:
        print("  No Alexa devices detected on this network segment.")

    if results["errors"]:
        print(f"\n  Errors/warnings: {len(results['errors'])}")
        for e in results["errors"][:5]:
            print(f"    - {e}")

    out_path = "alexa_scan_results.json"
    with open(out_path, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\n  Full results saved to: {out_path}")
    return results


if __name__ == "__main__":
    main()
