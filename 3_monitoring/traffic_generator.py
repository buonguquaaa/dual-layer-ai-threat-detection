"""Network Traffic Simulator for System IDS Evaluation.

Generates realistic benign traffic and simulated attack traffic (Probe, DoS, R2L)
to demonstrate the Suricata + ML detection pipeline in action.
"""
from __future__ import annotations

import argparse
import socket
import ssl
import sys
import threading
import time
import urllib.request
from typing import List


def send_benign_http():
    """Simulate regular web browsing traffic."""
    urls = [
        "https://www.google.com",
        "https://www.cloudflare.com",
        "https://httpbin.org/get",
    ]
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (System Monitor Test)"})
            with urllib.request.urlopen(req, timeout=3) as resp:
                _ = resp.read(2048)
            time.sleep(0.5)
        except Exception:
            pass


def send_benign_dns():
    """Simulate standard DNS queries."""
    domains = ["google.com", "github.com", "microsoft.com", "wikipedia.org"]
    for d in domains:
        try:
            socket.gethostbyname(d)
            time.sleep(0.3)
        except Exception:
            pass


def send_port_scan(target_host: str = "127.0.0.1", ports: List[int] = None):
    """Simulate a TCP Port Scan (Probe) - rapid connection attempts to multiple ports."""
    if ports is None:
        ports = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 1433, 3306, 3389, 8080, 8443, 9000]

    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        try:
            s.connect((target_host, p))
            s.close()
        except Exception:
            pass
        time.sleep(0.05)


def send_syn_flood_sim(target_host: str = "127.0.0.1", target_port: int = 80, count: int = 40):
    """Simulate DoS connection burst (rapid half-open / reset connection attempts)."""
    for _ in range(count):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.1)
        try:
            s.connect((target_host, target_port))
        except Exception:
            pass
        finally:
            try:
                s.close()
            except Exception:
                pass
        time.sleep(0.02)


def send_brute_force_sim(target_host: str = "127.0.0.1", target_port: int = 22, attempts: int = 15):
    """Simulate R2L / Brute Force password guessing pattern."""
    for i in range(attempts):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.3)
        try:
            s.connect((target_host, target_port))
            s.sendall(b"SSH-2.0-OpenSSH_8.9\r\n")
            time.sleep(0.1)
            s.sendall(f"USER admin_{i}\r\n".encode())
            s.close()
        except Exception:
            pass
        time.sleep(0.1)


def run_scenario(scenario: str, target: str = "127.0.0.1"):
    print(f"[Traffic Generator] Running scenario: '{scenario}' against target {target}...")
    if scenario == "benign":
        print("  -> Emitting normal HTTP and DNS traffic...")
        send_benign_dns()
        send_benign_http()
    elif scenario == "probe":
        print("  -> Simulating multi-port scan (Nmap / Probe pattern)...")
        send_port_scan(target)
    elif scenario == "dos":
        print("  -> Simulating connection burst / DoS flood...")
        send_syn_flood_sim(target, count=50)
    elif scenario == "r2l":
        print("  -> Simulating brute-force / unauthorized access attempt...")
        send_brute_force_sim(target, attempts=20)
    elif scenario == "all":
        print("  -> Generating full mixed traffic sequence...")
        send_benign_dns()
        send_port_scan(target)
        send_benign_http()
        send_syn_flood_sim(target, count=40)
        send_brute_force_sim(target, attempts=15)
    print(f"[Traffic Generator] Scenario '{scenario}' complete.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simulate network traffic for IDS testing")
    parser.add_argument("scenario", choices=["benign", "probe", "dos", "r2l", "all"],
                        default="all", nargs="?", help="Traffic scenario to generate")
    parser.add_argument("--target", default="127.0.0.1", help="Target IP address")
    args = parser.parse_args()
    run_scenario(args.scenario, args.target)
