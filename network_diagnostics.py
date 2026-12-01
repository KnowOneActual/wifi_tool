"""
Network Diagnostics, Cloudflare Speedtest (with Bufferbloat), Split-Hop Ping,
Active Wi-Fi Link Telemetry, and Fast LAN ARP/OUI Discovery for Windows 11.
100% Standard Library Python — Zero external pip dependencies required.
"""

import subprocess
import urllib.request
import http.client
import ssl
import socket
import ipaddress
import time
import json
import csv
import os
import re
import sys
import statistics
import argparse
import threading
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed, wait

try:
    import winreg
except ImportError:
    winreg = None

# Built-in MAC OUI Vendor Lookup Table (Common Wi-Fi APs, Mesh, Gateways, Smart Home, Client NICs)
OUI_VENDORS = {
    "50:61:3f": "eero / Amazon (Wi-Fi 7)",
    "f8:bb:bf": "eero / Amazon",
    "64:c2:69": "ISP / Router Gateway",
    "4e:d7:4a": "Xfinity / Comcast Gateway (Virtual)",
    "4c:d5:46": "Comcast / Arris / Technicolor",
    "d4:e2:cb": "Comcast / Xfinity Gateway",
    "d6:e2:cb": "Comcast / Xfinity Gateway (Virtual)",
    "28:94:01": "Netgear (Orbi / Nighthawk)",
    "2e:94:01": "Netgear (Orbi Backhaul/Guest)",
    "36:94:01": "Netgear (Orbi IoT/Virtual)",
    "10:0c:6b": "Netgear",
    "8c:3b:ad": "Netgear",
    "c8:9e:43": "Netgear",
    "48:62:64": "Arlo Technologies (Camera Hub)",
    "00:24:d6": "Intel Corporate (Wireless NIC)",
    "10:65:30": "Intel Corporate (Ethernet NIC)",
    "78:9f:6a": "Access Networks / Ruckus AP",
    "40:b8:2d": "Access Networks / Ruckus AP",
    "14:3f:c3": "Araknis Networks (Router / Switch)",
    "90:a7:c1": "Pakedge / Control4 (Router / AP)",
    "00:0f:ff": "Control4",
    "8c:a9:6f": "Denon / Marantz (HEOS)",
    "74:ca:60": "Sonos",
    "38:42:0b": "Sonos",
    "80:4a:f2": "Sonos",
    "b8:e9:37": "Sonos",
    "80:5e:c0": "Yealink (VoIP Phone)",
    "a8:51:ab": "Apple",
    "30:fd:38": "Google Nest / Home",
    "94:ff:06": "Router / Mesh AP",
    "18:a5:ff": "T-Mobile / Arcadyan Gateway",
    "bc:af:6e": "T-Mobile / Sagemcom 5G Gateway",
    "be:af:6e": "T-Mobile / Sagemcom (Virtual)",
    "a0:2d:13": "AT&T / Pace / Arris Gateway",
    "6a:2d:13": "AT&T Gateway (Virtual)",
    "7a:2d:13": "AT&T Gateway (Virtual)",
    "a8:40:f8": "AT&T / Nokia / Humax Gateway",
    "28:70:4e": "Router / AP",
    "32:70:4e": "Router / AP (Virtual)",
    "c8:52:61": "Consumer AP / Router",
    "d6:52:61": "Consumer AP (Virtual)",
    "da:52:61": "Consumer AP (Virtual)",
    "ba:16:5f": "LG Electronics (Smart Appliance)",
    "78:8a:20": "Ubiquiti Inc. (UniFi)",
    "e0:63:da": "Ubiquiti Inc. (UniFi)",
    "f0:9f:c2": "Ubiquiti Inc. (UniFi)",
    "24:5a:4c": "Ubiquiti Inc. (UniFi)",
    "74:83:c2": "Ubiquiti Inc. (UniFi)",
    "60:22:32": "Ubiquiti Inc. (UniFi)",
    "d0:21:f9": "Ubiquiti Inc. (UniFi)",
    "ac:8b:a9": "Ubiquiti Inc. (UniFi)",
    "b4:fb:e4": "Ubiquiti Inc. (UniFi)",
    "70:a7:41": "Ubiquiti Inc. (UniFi)",
    "fc:ec:da": "Ubiquiti Inc. (UniFi)",
    "88:dc:96": "Senao / EnGenius",
    "00:18:0a": "Cisco Meraki",
    "88:15:44": "Cisco Meraki",
    "e0:55:3d": "Cisco Meraki",
    "34:56:fe": "Aruba / HPE",
    "ec:b5:fa": "Philips Hue",
    "00:0e:58": "Sonos",
    "5c:aa:fd": "Sonos",
    "78:28:ca": "Sonos",
    "34:7e:5c": "Sonos",
    "48:a6:b8": "Sonos",
    "f0:f6:c1": "Sonos",
    "b8:27:eb": "Raspberry Pi",
    "dc:a6:32": "Raspberry Pi",
    "d8:3a:dd": "Raspberry Pi",
    "50:14:79": "TP-Link / Deco",
    "b0:95:75": "TP-Link",
    "98:da:c4": "TP-Link",
    "04:d9:f5": "ASUSTek",
    "f0:2f:74": "ASUSTek",
}

_EXTERNAL_OUI_CACHE = None


def _load_external_oui_table() -> dict:
    """
    Optionally load an offline Wireshark `manuf` or `oui_manuf.txt` file if present
    next to the toolkit or in a local Wireshark install directory.
    """
    global _EXTERNAL_OUI_CACHE
    if _EXTERNAL_OUI_CACHE is not None:
        return _EXTERNAL_OUI_CACHE

    table = {}
    base_dir = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.path.join(base_dir, "manuf"),
        os.path.join(base_dir, "oui_manuf.txt"),
        r"C:\Program Files\Wireshark\manuf",
        r"C:\Program Files (x86)\Wireshark\manuf",
    ]
    for path in candidates:
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as f:
                    for raw in f:
                        line = raw.strip()
                        if not line or line.startswith("#"):
                            continue
                        parts = re.split(r"\s+", line, maxsplit=2)
                        if len(parts) >= 2 and re.match(r"^[0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}[:-][0-9a-fA-F]{2}$", parts[0]):
                            pref = parts[0].lower().replace("-", ":")
                            vendor = parts[2].split("#", 1)[0].strip() if len(parts) >= 3 else parts[1].strip()
                            if vendor and pref not in table:
                                table[pref] = vendor
                if table:
                    break
            except Exception:
                continue

    _EXTERNAL_OUI_CACHE = table
    return table


def lookup_oui(mac: str) -> str:
    """Return hardware vendor or LAA classification from MAC address."""
    if not mac:
        return "Unknown"
    clean = mac.strip().lower().replace("-", ":")
    prefix = clean[:8]
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]
    ext = _load_external_oui_table()
    if prefix in ext:
        return ext[prefix]
    # Check Locally Administered Address bit (second hex char in first octet: 2, 6, a, e)
    if len(clean) >= 2 and clean[1] in ("2", "6", "a", "e"):
        return "Virtual BSSID / Private MAC (LAA)"
    return "Standard OUI"


def _run_cmd_bounded(cmd: list, timeout: float = 4.0) -> tuple:
    """
    Execute a Windows CLI command with a hard wall-clock timeout so hung OS utilities
    (e.g., `netsh wlan show drivers` on Windows 11 24H2 or `ping` during ARP/driver resets)
    never stall the survey or speedtest. Returns `(returncode, stdout, stderr)`.
    """
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
        )
        return (proc.returncode, proc.stdout or "", proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "timeout")
        return (-1, out, err)
    except Exception as exc:
        return (-1, "", str(exc))


def get_active_wifi_interface() -> dict:
    """
    Parse `netsh wlan show interfaces` and `ipconfig` to extract active Wi-Fi connection
    details including True RSSI (dBm), PHY Tx/Rx Link Rate (Mbps), connected BSSID, Band, Channel,
    and Default Gateway IP.
    """
    info = {
        "interface_name": "Wi-Fi",
        "adapter_description": "",
        "state": "disconnected",
        "ssid": "",
        "bssid": "",
        "band": "",
        "channel": "",
        "radio_type": "",
        "auth": "",
        "cipher": "",
        "rx_rate_mbps": 0.0,
        "tx_rate_mbps": 0.0,
        "signal_pct": 0,
        "true_rssi_dbm": None,
        "ipv4": "",
        "subnet_mask": "",
        "gateway": "",
        "timestamp": datetime.now().isoformat()
    }

    rc, stdout, _ = _run_cmd_bounded(["netsh", "wlan", "show", "interfaces"], timeout=3.5)
    if rc == 0:
        for line in stdout.splitlines():
            l = line.strip()
            if not l or ":" not in l:
                continue
            key, val = [x.strip() for x in l.split(":", 1)]
            kl = key.lower()
            if kl == "name":
                info["interface_name"] = val
            elif kl == "description":
                info["adapter_description"] = val
            elif kl == "state":
                info["state"] = val.lower()
            elif kl == "ssid":
                info["ssid"] = val
            elif kl in ("ap bssid", "bssid"):
                info["bssid"] = val.lower()
            elif kl == "band":
                info["band"] = val
            elif kl == "channel":
                info["channel"] = val
            elif kl == "radio type":
                info["radio_type"] = val
            elif kl == "authentication":
                info["auth"] = val
            elif kl == "cipher":
                info["cipher"] = val
            elif "receive rate" in kl:
                try:
                    info["rx_rate_mbps"] = float(re.findall(r"[\d\.]+", val)[0])
                except Exception:
                    pass
            elif "transmit rate" in kl:
                try:
                    info["tx_rate_mbps"] = float(re.findall(r"[\d\.]+", val)[0])
                except Exception:
                    pass
            elif kl == "signal":
                m = re.search(r"(\d+)%", val)
                if m:
                    info["signal_pct"] = int(m.group(1))
            elif kl == "rssi":
                m = re.search(r"(-?\d+)", val)
                if m:
                    info["true_rssi_dbm"] = int(m.group(1))

    if info["true_rssi_dbm"] is None and info["signal_pct"] > 0:
        info["true_rssi_dbm"] = int((info["signal_pct"] / 2) - 100)

    # Extract IPv4, Subnet Mask, and Default Gateway from ipconfig for the active Wi-Fi interface
    ip_rc, ip_stdout, _ = _run_cmd_bounded(["ipconfig"], timeout=3.5)
    if ip_rc == 0:
        parsed_ip = _parse_ipconfig_wifi(ip_stdout, info.get("interface_name", "Wi-Fi"))
        info["ipv4"] = parsed_ip["ipv4"]
        info["subnet_mask"] = parsed_ip["subnet_mask"]
        info["gateway"] = parsed_ip["gateway"]

    return info


def _infer_driver_capabilities(driver_desc: str) -> tuple:
    """Infer supported 802.11 radio types, bands, and WPA3 support from adapter model name."""
    d = (driver_desc or "").lower()
    if any(k in d for k in ("wi-fi 7", "wifi 7", "802.11be", "be200", "be201", "be202", "qcn", "ncm865", "mt7925", "mt7927")):
        return (
            ["802.11b", "802.11g", "802.11n", "802.11a", "802.11ac", "802.11ax", "802.11be"],
            ["2.4 GHz", "5 GHz", "6 GHz"],
            True,
        )
    if any(k in d for k in ("wi-fi 6e", "wifi 6e", "6e", "ax210", "ax211", "ax411", "ax1675", "ax1690", "mt7922", "rz616", "rz608", "qca639")):
        return (
            ["802.11b", "802.11g", "802.11n", "802.11a", "802.11ac", "802.11ax"],
            ["2.4 GHz", "5 GHz", "6 GHz"],
            True,
        )
    if any(k in d for k in ("wi-fi 6", "wifi 6", "802.11ax", "ax200", "ax201", "ax101", "mt7921", "rtl8852", "ax")):
        return (
            ["802.11b", "802.11g", "802.11n", "802.11a", "802.11ac", "802.11ax"],
            ["2.4 GHz", "5 GHz"],
            True,
        )
    if any(k in d for k in ("802.11ac", "wireless-ac", "dual band", "ac ")):
        return (
            ["802.11b", "802.11g", "802.11n", "802.11a", "802.11ac"],
            ["2.4 GHz", "5 GHz"],
            False,
        )
    return (["802.11b", "802.11g", "802.11n"], ["2.4 GHz"], False)


def _read_wifi_driver_from_registry(preferred_desc: str = "") -> dict:
    """
    Fast (<20 ms), non-blocking fallback that reads Wi-Fi NIC driver metadata directly
    from the Windows Network Adapter Class Registry key when `netsh wlan show drivers` hangs.
    """
    if winreg is None:
        return {}
    key_path = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
    candidates = []
    pref_low = (preferred_desc or "").strip().lower()
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as root:
            idx = 0
            while idx < 256:
                try:
                    sub_name = winreg.EnumKey(root, idx)
                except OSError:
                    break
                idx += 1
                if not sub_name.isdigit():
                    continue
                try:
                    with winreg.OpenKey(root, sub_name) as sk:
                        def _q(val_name):
                            try:
                                return str(winreg.QueryValueEx(sk, val_name)[0]).strip()
                            except OSError:
                                return ""

                        desc = _q("DriverDesc")
                        if not desc:
                            continue
                        dl = desc.lower()
                        if "virtual" in dl or "wi-fi direct" in dl or "hosted" in dl:
                            continue
                        if not any(w in dl for w in ("wi-fi", "wifi", "wireless", "802.11", "wlan")):
                            continue
                        rec = {
                            "driver": desc,
                            "provider": _q("ProviderName") or _q("Provider"),
                            "version": _q("DriverVersion"),
                            "date": _q("DriverDate").replace("-", "/"),
                            "inf": _q("InfPath"),
                        }
                        if pref_low and dl == pref_low:
                            return rec
                        candidates.append(rec)
                except OSError:
                    continue
    except OSError:
        return {}
    return candidates[0] if candidates else {}


def collect_wlan_drivers_text(interface_name: str = "Wi-Fi", preferred_desc: str = "", netsh_timeout: float = 2.0) -> str:
    """
    Collect `wlan_drivers.txt` content safely. Attempts `netsh wlan show drivers` with a strict
    `netsh_timeout`; if Windows 11 hangs or truncates output before printing `Driver :`,
    automatically synthesizes compatible `wlan_drivers.txt` output from Windows Registry.
    """
    rc, out, _ = _run_cmd_bounded(["netsh", "wlan", "show", "drivers"], timeout=netsh_timeout)
    if rc == 0 and re.search(r"^\s*Driver\s*:", out, re.IGNORECASE | re.MULTILINE):
        return out

    reg = _read_wifi_driver_from_registry(preferred_desc=preferred_desc)
    driver_name = reg.get("driver") or preferred_desc
    if not driver_name:
        return out or f"\nInterface name: {interface_name}\n"

    radios, bands, has_wpa3 = _infer_driver_capabilities(driver_name)
    vendor = reg.get("provider") or "Unknown"
    lines = [
        "",
        f"Interface name: {interface_name}",
        "",
        f"    Driver                    : {driver_name}",
        f"    Vendor                    : {vendor}",
        f"    Provider                  : {vendor}",
        f"    Date                      : {reg.get('date') or 'Unknown'}",
        f"    Version                   : {reg.get('version') or 'Unknown'}",
        f"    INF file                  : {reg.get('inf') or 'Unknown'}",
        "    Type                      : Native Wi-Fi Driver (Registry Fallback)",
        f"    Radio types supported     : {' '.join(radios)}",
    ]
    if has_wpa3:
        lines.append("    Authentication and cipher supported in infrastructure mode:")
        lines.append("                                WPA2-Personal    CCMP")
        lines.append("                                WPA3-Personal    CCMP")
    lines.append(f"    Number of supported bands : {len(bands)}")
    for b in bands:
        lines.append(f"                                {b} [ 0 MHz - 0 MHz]")
    lines.append("")
    return "\n".join(lines)


def save_wlan_hardware_profile(job_folder: str) -> dict:
    """
    Save `wlan_interfaces.txt` and `wlan_drivers.txt` into `job_folder` without hanging
    when `netsh wlan show drivers` deadlocks on Windows 11.
    """
    os.makedirs(job_folder, exist_ok=True)
    _, iface_out, _ = _run_cmd_bounded(["netsh", "wlan", "show", "interfaces"], timeout=3.5)
    iface_path = os.path.join(job_folder, "wlan_interfaces.txt")
    with open(iface_path, "w", encoding="utf-8") as f:
        f.write(iface_out)

    iface_name = "Wi-Fi"
    adapter_desc = ""
    for line in iface_out.splitlines():
        if ":" in line:
            k, v = [x.strip() for x in line.split(":", 1)]
            if k.lower() == "name" and v:
                iface_name = v
            elif k.lower() == "description" and v:
                adapter_desc = v

    drv_out = collect_wlan_drivers_text(interface_name=iface_name, preferred_desc=adapter_desc, netsh_timeout=2.0)
    drv_path = os.path.join(job_folder, "wlan_drivers.txt")
    with open(drv_path, "w", encoding="utf-8") as f:
        f.write(drv_out)

    return {"interface_name": iface_name, "adapter_description": adapter_desc}


def _parse_ipconfig_wifi(ipconfig_output: str, interface_name: str = "Wi-Fi") -> dict:
    """
    Parse `ipconfig` output to extract IPv4, Subnet Mask, and Default Gateway specifically
    for the target Wi-Fi adapter without leaking values from virtual, VPN, or Ethernet adapters.
    """
    res = {"ipv4": "", "subnet_mask": "", "gateway": ""}
    if not ipconfig_output:
        return res

    target_name = (interface_name or "Wi-Fi").strip().lower()
    sections = []
    current_header = ""
    current_lines = []

    for raw_line in ipconfig_output.splitlines():
        # Adapter headers start at column 0 (not indented) and end with ':'
        if raw_line and not raw_line[0].isspace() and raw_line.strip().endswith(":"):
            if current_header:
                sections.append((current_header, current_lines))
            current_header = raw_line.strip()[:-1].strip().lower()
            current_lines = []
        elif current_header:
            current_lines.append(raw_line)
    if current_header:
        sections.append((current_header, current_lines))

    def extract_from_lines(lines: list) -> dict:
        out = {"ipv4": "", "subnet_mask": "", "gateway": ""}
        expect_gw_continuation = False
        for line in lines:
            s = line.strip()
            if not s:
                expect_gw_continuation = False
                continue
            if "media disconnected" in s.lower():
                return {"ipv4": "", "subnet_mask": "", "gateway": ""}

            if expect_gw_continuation and ":" not in s:
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", s):
                    out["gateway"] = s
                expect_gw_continuation = False
                continue
            expect_gw_continuation = False

            if "IPv4 Address" in line and ":" in line:
                ip_val = line.split(":", 1)[1].strip()
                ip_val = re.sub(r"\(.*\)", "", ip_val).strip()
                if not ip_val.startswith("169.254."):
                    out["ipv4"] = ip_val
            elif "Subnet Mask" in line and ":" in line:
                out["subnet_mask"] = line.split(":", 1)[1].strip()
            elif "Default Gateway" in line and ":" in line:
                gw_val = line.split(":", 1)[1].strip()
                if re.match(r"^\d+\.\d+\.\d+\.\d+$", gw_val):
                    out["gateway"] = gw_val
                else:
                    # IPv6 gateway may be on first line and IPv4 gateway on the next indented line
                    expect_gw_continuation = True
        return out

    # 1. Exact adapter name match (e.g. "wireless lan adapter wi-fi")
    for header, lines in sections:
        if header.endswith(f"adapter {target_name}") or header == target_name:
            cand = extract_from_lines(lines)
            if cand["ipv4"] or cand["gateway"]:
                return cand

    # 2. Fallback: any connected wireless/wi-fi adapter (excluding Wi-Fi Direct virtual adapters)
    for header, lines in sections:
        if ("wi-fi" in header or "wireless" in header) and "local area connection*" not in header:
            cand = extract_from_lines(lines)
            if cand["ipv4"] or cand["gateway"]:
                return cand

    # 3. Last resort: any adapter with a valid IPv4 + Default Gateway
    for header, lines in sections:
        cand = extract_from_lines(lines)
        if cand["ipv4"] and cand["gateway"]:
            return cand

    return res


def _parse_ping_sample(out: str):
    """Extract latency in ms from a single Windows `ping` output, handling `time<1ms` properly."""
    if not out:
        return None
    if re.search(r"time\s*<\s*1\s*ms", out, re.IGNORECASE):
        return 0.5
    m = re.search(r"time\s*=\s*(\d+(?:\.\d+)?)\s*ms", out, re.IGNORECASE)
    if m:
        return float(m.group(1))
    return None


def ping_target(host: str, count: int = 4, timeout_ms: int = 1000) -> dict:
    """Ping a host multiple times and compute min, avg, max, jitter (ms), and packet loss (%)."""
    result = {
        "host": host,
        "sent": count,
        "received": 0,
        "loss_pct": 100.0,
        "min_ms": None,
        "avg_ms": None,
        "max_ms": None,
        "jitter_ms": None,
        "samples_ms": []
    }
    if not host or count <= 0:
        return result

    hard_proc_timeout = max(1.6, (timeout_ms / 1000.0) + 1.1)
    samples = []
    for i in range(count):
        _, stdout, _ = _run_cmd_bounded(
            ["ping", "-n", "1", "-w", str(timeout_ms), host],
            timeout=hard_proc_timeout,
        )
        val = _parse_ping_sample(stdout)
        if val is not None:
            samples.append(val)
        if i + 1 < count:
            time.sleep(0.03)

    result["received"] = len(samples)
    result["loss_pct"] = round(((count - len(samples)) / count) * 100.0, 1)
    result["samples_ms"] = samples

    if samples:
        result["min_ms"] = round(min(samples), 1)
        result["avg_ms"] = round(sum(samples) / len(samples), 1)
        result["max_ms"] = round(max(samples), 1)
        if len(samples) > 1:
            diffs = [abs(samples[i] - samples[i - 1]) for i in range(1, len(samples))]
            result["jitter_ms"] = round(sum(diffs) / len(diffs), 1)
        else:
            result["jitter_ms"] = 0.0

    return result


def _resolve_addrs_with_timeout(domain: str, port: int = 443, timeout_sec: float = 2.5) -> list:
    """
    Resolve `(family, ip)` tuples for `domain` on a daemon thread so a dead/stalled DNS
    resolver on a client router never hangs `getaddrinfo` for 15-30+ seconds.
    """
    box = {"infos": [], "err": None}

    def _worker():
        try:
            raw = socket.getaddrinfo(domain, port, 0, socket.SOCK_STREAM)
            seen = set()
            ordered_v4 = []
            ordered_v6 = []
            for fam, _, _, _, sockaddr in raw:
                ip = sockaddr[0]
                if (fam, ip) in seen:
                    continue
                seen.add((fam, ip))
                if fam == socket.AF_INET:
                    ordered_v4.append((fam, ip))
                elif fam == socket.AF_INET6:
                    ordered_v6.append((fam, ip))
            # Prioritize IPv4 ahead of IPv6 to avoid broken residential IPv6 SLAAC blackholes
            box["infos"] = ordered_v4 + ordered_v6
        except Exception as e:
            box["err"] = e

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    t.join(timeout=max(0.2, timeout_sec))
    if t.is_alive():
        return []
    return box["infos"]


def measure_dns_resolution(domain: str = "speed.cloudflare.com", timeout_sec: float = 2.5) -> float:
    """Measure DNS lookup time in milliseconds with a strict wall-clock timeout."""
    t0 = time.perf_counter()
    addrs = _resolve_addrs_with_timeout(domain, 443, timeout_sec=timeout_sec)
    if addrs:
        return round((time.perf_counter() - t0) * 1000.0, 1)
    return -1.0


def _run_daemon_parallel(callables: list, hard_timeout_sec: float) -> list:
    """
    Run `callables` concurrently on daemon threads and return a list of `(ok, value)` tuples
    bounded strictly by `hard_timeout_sec` (never blocking forever like `ThreadPoolExecutor.__exit__`).
    """
    results = [(False, None)] * len(callables)
    threads = []

    def _wrap(idx, fn):
        try:
            results[idx] = (True, fn())
        except Exception as exc:
            results[idx] = (False, exc)

    for i, fn in enumerate(callables):
        t = threading.Thread(target=_wrap, args=(i, fn), daemon=True)
        threads.append(t)
        t.start()

    deadline = time.perf_counter() + max(0.2, hard_timeout_sec)
    for t in threads:
        rem = deadline - time.perf_counter()
        if rem <= 0:
            break
        t.join(timeout=rem)

    return results


def run_split_hop_diagnostics(gateway_ip: str = None, wan_ip: str = "1.1.1.1", count: int = 4) -> dict:
    """
    Simultaneously test the Local Gateway (Wi-Fi Hop) and Cloudflare 1.1.1.1 (WAN Hop)
    to isolate Wi-Fi RF issues from ISP/Modem issues.
    """
    if not gateway_ip:
        wifi_info = get_active_wifi_interface()
        gateway_ip = wifi_info.get("gateway", "")

    hard_cap = max(4.5, count * 1.8 + 1.5)
    tasks = [
        (lambda: ping_target(gateway_ip, count, 800)) if gateway_ip else (lambda: ping_target("", count)),
        lambda: ping_target(wan_ip, count, 1000),
        lambda: measure_dns_resolution("cloudflare.com", timeout_sec=2.5),
    ]
    outs = _run_daemon_parallel(tasks, hard_timeout_sec=hard_cap)
    gw_res = outs[0][1] if outs[0][0] and isinstance(outs[0][1], dict) else ping_target("", count)
    wan_res = outs[1][1] if outs[1][0] and isinstance(outs[1][1], dict) else ping_target(wan_ip, 0)
    wan_res["sent"] = count
    dns_ms = outs[2][1] if outs[2][0] and isinstance(outs[2][1], (int, float)) else -1.0

    # Automated root-cause diagnosis
    diagnosis = "Healthy Wi-Fi & WAN"
    gw_avg = gw_res.get("avg_ms")
    wan_avg = wan_res.get("avg_ms")
    if gw_res["loss_pct"] > 0 or (gw_avg is not None and gw_avg > 15):
        diagnosis = "Wi-Fi RF Hop Degradation (High Gateway Latency/Loss)"
    elif wan_res["loss_pct"] > 0 or (wan_avg is not None and wan_avg > 75):
        diagnosis = "ISP / WAN Circuit Degradation (Gateway Healthy, WAN Slow/Lossy)"

    return {
        "gateway": gw_res,
        "wan": wan_res,
        "dns_lookup_ms": dns_ms,
        "diagnosis": diagnosis,
        "timestamp": datetime.now().isoformat()
    }


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """
    HTTPSConnection that connects directly to a verified `(ip, port)` while preserving
    TLS SNI and certificate verification for `host` (`speed.cloudflare.com`).
    Eliminates repeated DNS lookups and broken IPv6 sequential connect stalls.
    """

    def __init__(
        self,
        host: str,
        ip: str,
        family: int = socket.AF_INET,
        port: int = 443,
        timeout: float = 3.5,
        context: ssl.SSLContext = None,
    ):
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._target_ip = ip
        self._target_family = family

    def connect(self):
        raw_sock = socket.socket(self._target_family, socket.SOCK_STREAM)
        raw_sock.settimeout(self.timeout)
        try:
            raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        try:
            if self._target_family == socket.AF_INET6:
                raw_sock.connect((self._target_ip, self.port, 0, 0))
            else:
                raw_sock.connect((self._target_ip, self.port))
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
            self.sock.settimeout(self.timeout)
        except Exception:
            try:
                raw_sock.close()
            except Exception:
                pass
            raise


def _close_conn_fast(conn):
    """Close an HTTPConnection without blocking on unread SSL data."""
    if conn is None:
        return
    try:
        if getattr(conn, "sock", None) is not None:
            conn.sock.settimeout(0.05)
    except Exception:
        pass
    try:
        conn.close()
    except Exception:
        pass


def _probe_cloudflare_edge(host: str, ctx: ssl.SSLContext, timeout_sec: float = 2.5) -> tuple:
    """
    Resolve `host` (with fallback to Cloudflare speedtest anycast IPv4s if DNS fails)
    and race candidate endpoints concurrently (Happy Eyeballs) so broken IPv6 routes
    never cause 10-60s stalls. Returns `(family, ip)` or raises `ConnectionError`.
    """
    candidates = list(_resolve_addrs_with_timeout(host, 443, timeout_sec=2.2))
    seen_ips = {ip for _, ip in candidates}
    for fb_ip in ("104.16.132.229", "104.16.133.229"):
        if fb_ip not in seen_ips:
            candidates.append((socket.AF_INET, fb_ip))
            seen_ips.add(fb_ip)

    winner = {"target": None, "err": None}
    win_lock = threading.Lock()
    done_evt = threading.Event()
    pending = {"count": min(len(candidates), 4)}

    def _try_candidate(fam, ip, delay_sec):
        if delay_sec > 0 and done_evt.wait(delay_sec):
            return
        conn = None
        try:
            conn = _PinnedHTTPSConnection(host, ip=ip, family=fam, timeout=timeout_sec, context=ctx)
            conn.connect()
            with win_lock:
                if winner["target"] is None:
                    winner["target"] = (fam, ip)
                    done_evt.set()
        except Exception as e:
            with win_lock:
                winner["err"] = e
        finally:
            _close_conn_fast(conn)
            with win_lock:
                pending["count"] -= 1
                if pending["count"] <= 0:
                    done_evt.set()

    for idx, (fam, ip) in enumerate(candidates[:4]):
        # Give IPv4 a slight 40ms head-start over IPv6 while still racing all candidates
        stagger = 0.04 * idx if fam == socket.AF_INET else 0.08 + 0.04 * idx
        threading.Thread(target=_try_candidate, args=(fam, ip, stagger), daemon=True).start()

    done_evt.wait(timeout=timeout_sec + 0.4)
    if winner["target"] is not None:
        return winner["target"]
    raise ConnectionError(f"Unable to reach {host}: {winner['err'] or 'connection timed out'}")


def run_cloudflare_speedtest(duration_target_sec: float = 6.0, progress_cb=None) -> dict:
    """
    Perform a stall-proof HTTP/HTTPS Speedtest + Bufferbloat check against Cloudflare's
    edge network (`speed.cloudflare.com`) using Python standard library.
    Key resilience guarantees:
      - Happy-Eyeballs edge IP pre-probe eliminates broken-IPv6 & dead-DNS stalls
      - Keep-Alive `HTTPSConnection` reuse avoids redundant TLS handshakes
      - Single-recv `read1()` + 16 KB chunked upload writes with per-slice socket deadlines
        prevent trickle-stream `BufferedReader.read()` / `sendall()` hangs
      - Daemon worker threads with hard wall-clock phase budgets guarantee deterministic completion
    """
    host = "speed.cloudflare.com"
    ctx = ssl.create_default_context()
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/131.0.0.0 Safari/537.36"
        ),
        "Referer": "https://speed.cloudflare.com/",
        "Origin": "https://speed.cloudflare.com",
        "Accept": "*/*",
        "Connection": "keep-alive",
    }

    def _notify(msg: str):
        if callable(progress_cb):
            try:
                progress_cb(msg)
            except Exception:
                pass

    result = {
        "timestamp": datetime.now().isoformat(),
        "public_ip": "Unknown",
        "colo": "Unknown",
        "http_protocol": "Unknown",
        "unloaded_ping_ms": None,
        "unloaded_jitter_ms": None,
        "download_mbps": 0.0,
        "loaded_dl_ping_ms": None,
        "upload_mbps": 0.0,
        "loaded_ul_ping_ms": None,
        "bufferbloat_delta_ms": 0.0,
        "bufferbloat_grade": "N/A",
        "status": "failed",
        "error": ""
    }

    try:
        # 0. Pre-probe fastest working Cloudflare edge IP (eliminates IPv6 blackholes & DNS hangs)
        _notify("Connecting to Cloudflare edge...")
        edge_family, edge_ip = _probe_cloudflare_edge(host, ctx, timeout_sec=2.5)

        def _new_conn(timeout_s: float = 3.0) -> _PinnedHTTPSConnection:
            return _PinnedHTTPSConnection(
                host, ip=edge_ip, family=edge_family, port=443, timeout=timeout_s, context=ctx
            )

        # 1. Fetch Cloudflare Edge Trace Info + Optional Unloaded HTTP RTT on Keep-Alive socket
        trace_conn = _new_conn(timeout_s=3.5)
        try:
            trace_conn.request("GET", "/cdn-cgi/trace", headers=headers)
            resp = trace_conn.getresponse()
            trace_text = resp.read(8192).decode("utf-8", errors="replace")
            for line in trace_text.splitlines():
                if line.startswith("ip="):
                    result["public_ip"] = line.split("=", 1)[1].strip()
                elif line.startswith("colo="):
                    result["colo"] = line.split("=", 1)[1].strip()
                elif line.startswith("http="):
                    result["http_protocol"] = line.split("=", 1)[1].strip()

            # 2. Measure Unloaded Latency (ICMP 1.1.1.1, with Keep-Alive HTTP RTT fallback if ICMP blocked)
            _notify(f"Measuring unloaded latency (Edge {result['colo']})...")
            unloaded_ping = ping_target("1.1.1.1", count=4, timeout_ms=650)
            if unloaded_ping["avg_ms"] is not None:
                result["unloaded_ping_ms"] = unloaded_ping["avg_ms"]
                result["unloaded_jitter_ms"] = unloaded_ping["jitter_ms"]
            else:
                http_rtts = []
                rtt_deadline = time.perf_counter() + 2.5
                for _ in range(4):
                    rem = rtt_deadline - time.perf_counter()
                    if rem <= 0.15:
                        break
                    if trace_conn.sock:
                        trace_conn.sock.settimeout(min(1.2, rem))
                    t0 = time.perf_counter()
                    trace_conn.request("GET", "/__down?bytes=0", headers=headers)
                    r0 = trace_conn.getresponse()
                    r0.read()
                    http_rtts.append((time.perf_counter() - t0) * 1000.0)
                if http_rtts:
                    result["unloaded_ping_ms"] = round(min(http_rtts), 1)
                    result["unloaded_jitter_ms"] = round(statistics.pstdev(http_rtts), 1) if len(http_rtts) > 1 else 0.0
        finally:
            _close_conn_fast(trace_conn)

        def _start_loaded_ping_daemon(samples_out: list, max_phase_sec: float):
            stop_evt = threading.Event()
            phase_end = time.perf_counter() + max_phase_sec

            def _ping_loop():
                while not stop_evt.is_set() and time.perf_counter() < phase_end:
                    p = ping_target("1.1.1.1", count=1, timeout_ms=600)
                    if p["avg_ms"] is not None:
                        samples_out.append(p["avg_ms"])
                    stop_evt.wait(0.15)

            th = threading.Thread(target=_ping_loop, daemon=True)
            th.start()
            return stop_evt, th

        # 3. Download Throughput Test + Simultaneous Loaded Ping (Bufferbloat)
        dl_budget = max(1.2, float(duration_target_sec) * 0.60)
        _notify("Testing download throughput & bufferbloat...")
        loaded_dl_samples = []
        dl_ping_stop, dl_ping_th = _start_loaded_ping_daemon(loaded_dl_samples, dl_budget + 3.0)

        def _run_download_pass(req_headers: dict, pass_budget: float) -> tuple:
            t_pass_start = time.perf_counter()
            pass_deadline = t_pass_start + pass_budget
            waf_blocked = {"flag": False}

            def _dl_worker() -> int:
                worker_bytes = 0
                conn = None
                try:
                    rem_init = pass_deadline - time.perf_counter()
                    if rem_init <= 0.15:
                        return 0
                    conn = _new_conn(timeout_s=min(2.5, rem_init))
                    conn.connect()
                    while time.perf_counter() < pass_deadline:
                        rem = pass_deadline - time.perf_counter()
                        if rem <= 0.1:
                            break
                        conn.sock.settimeout(max(0.25, min(2.0, rem)))
                        conn.request("GET", "/__down?bytes=8000000", headers=req_headers)
                        resp = conn.getresponse()
                        if resp.status in (403, 429):
                            waf_blocked["flag"] = True
                            break
                        if resp.status >= 400:
                            break
                        completed_body = False
                        while time.perf_counter() < pass_deadline:
                            rem_chunk = pass_deadline - time.perf_counter()
                            if rem_chunk <= 0.05:
                                break
                            conn.sock.settimeout(max(0.2, min(1.8, rem_chunk)))
                            buf = resp.read1(32768) if hasattr(resp, "read1") else resp.read(16384)
                            if not buf:
                                completed_body = True
                                break
                            worker_bytes += len(buf)
                        if not completed_body:
                            # Deadline reached mid-stream; close immediately without draining 8 MB
                            break
                except Exception:
                    pass
                finally:
                    _close_conn_fast(conn)
                return worker_bytes

            worker_outs = _run_daemon_parallel([_dl_worker, _dl_worker, _dl_worker], hard_timeout_sec=pass_budget + 2.2)
            total_b = sum(val for ok, val in worker_outs if ok and isinstance(val, int))
            elapsed = max(0.1, time.perf_counter() - t_pass_start)
            return total_b, elapsed, waf_blocked["flag"]

        active_headers = headers
        dl_bytes_total, t_dl_elapsed, was_waf_blocked = _run_download_pass(active_headers, dl_budget)
        if dl_bytes_total == 0 and was_waf_blocked:
            active_headers = {"User-Agent": "curl/8.7.1", "Accept": "*/*", "Connection": "keep-alive"}
            dl_bytes_total, t_dl_elapsed, _ = _run_download_pass(active_headers, dl_budget)

        dl_ping_stop.set()
        dl_ping_th.join(timeout=0.8)

        result["download_mbps"] = round((dl_bytes_total * 8) / (t_dl_elapsed * 1_000_000), 1)
        if loaded_dl_samples:
            result["loaded_dl_ping_ms"] = round(sum(loaded_dl_samples) / len(loaded_dl_samples), 1)

        # 4. Upload Throughput Test + Simultaneous Loaded Ping (Keep-Alive + 16 KB deadline-checked writes)
        ul_budget = max(1.0, float(duration_target_sec) * 0.45)
        _notify(f"Download {result['download_mbps']} Mbps — testing upload throughput...")
        loaded_ul_samples = []
        ul_ping_stop, ul_ping_th = _start_loaded_ping_daemon(loaded_ul_samples, ul_budget + 3.0)

        small_payload = memoryview(b"0" * 65_536)
        large_payload = memoryview(b"0" * 262_144)
        t_ul_start = time.perf_counter()
        ul_deadline = t_ul_start + ul_budget

        def _ul_worker() -> int:
            worker_bytes = 0
            conn = None
            cur_payload = small_payload
            try:
                rem_init = ul_deadline - time.perf_counter()
                if rem_init <= 0.15:
                    return 0
                conn = _new_conn(timeout_s=min(2.5, rem_init))
                conn.connect()
                while time.perf_counter() < ul_deadline:
                    rem = ul_deadline - time.perf_counter()
                    if rem <= 0.12:
                        break
                    t_req0 = time.perf_counter()
                    conn.sock.settimeout(max(0.25, min(2.0, rem)))
                    conn.putrequest("POST", "/__up")
                    for hk, hv in active_headers.items():
                        conn.putheader(hk, hv)
                    conn.putheader("Content-Type", "application/octet-stream")
                    conn.putheader("Content-Length", str(len(cur_payload)))
                    conn.endheaders()

                    sent_this_post = 0
                    aborted_mid_post = False
                    total_len = len(cur_payload)
                    while sent_this_post < total_len:
                        rem_send = ul_deadline - time.perf_counter()
                        if rem_send <= 0.05:
                            aborted_mid_post = True
                            break
                        conn.sock.settimeout(max(0.2, min(1.8, rem_send)))
                        end_idx = min(sent_this_post + 16_384, total_len)
                        conn.send(cur_payload[sent_this_post:end_idx])
                        sent_this_post = end_idx

                    if aborted_mid_post:
                        worker_bytes += sent_this_post
                        break

                    rem_resp = max(0.25, min(1.8, (ul_deadline - time.perf_counter()) + 0.6))
                    conn.sock.settimeout(rem_resp)
                    resp_ul = conn.getresponse()
                    resp_ul.read()
                    if resp_ul.status < 400:
                        worker_bytes += total_len
                    else:
                        break

                    # Scale up from 64 KB to 256 KB blocks on fast uplinks (> ~1.5 Mbps per stream)
                    if cur_payload is small_payload and (time.perf_counter() - t_req0) < 0.35:
                        cur_payload = large_payload
            except Exception:
                pass
            finally:
                _close_conn_fast(conn)
            return worker_bytes

        ul_outs = _run_daemon_parallel([_ul_worker, _ul_worker], hard_timeout_sec=ul_budget + 2.2)
        ul_bytes_total = sum(val for ok, val in ul_outs if ok and isinstance(val, int))
        t_ul_elapsed = max(0.1, time.perf_counter() - t_ul_start)

        ul_ping_stop.set()
        ul_ping_th.join(timeout=0.8)

        result["upload_mbps"] = round((ul_bytes_total * 8) / (t_ul_elapsed * 1_000_000), 1)
        if loaded_ul_samples:
            result["loaded_ul_ping_ms"] = round(sum(loaded_ul_samples) / len(loaded_ul_samples), 1)

        # 5. Calculate Bufferbloat Grade
        base_ping = result["unloaded_ping_ms"] or 20.0
        loaded_pings = [p for p in (result["loaded_dl_ping_ms"], result["loaded_ul_ping_ms"]) if p is not None]
        max_loaded = max(loaded_pings) if loaded_pings else base_ping
        delta = max(0.0, round(max_loaded - base_ping, 1))
        result["bufferbloat_delta_ms"] = delta

        if delta < 5:
            result["bufferbloat_grade"] = "A+ (Zero Bufferbloat)"
        elif delta < 30:
            result["bufferbloat_grade"] = "A (Minimal Bufferbloat)"
        elif delta < 60:
            result["bufferbloat_grade"] = "B (Moderate Bufferbloat)"
        elif delta < 150:
            result["bufferbloat_grade"] = "C (Elevated Bufferbloat)"
        else:
            result["bufferbloat_grade"] = "D/F (Severe Bufferbloat - Video Calls May Drop)"

        result["status"] = "success"
        _notify(f"Speedtest complete: {result['download_mbps']} / {result['upload_mbps']} Mbps")

    except Exception as e:
        result["error"] = str(e)
        _notify(f"Speedtest failed: {e}")

    return result


def _build_target_network(local_ipv4: str, subnet_mask: str = ""):
    """Return an IPv4Network for the active Wi-Fi interface (defaults to /24 if mask unavailable)."""
    if not local_ipv4 or not re.match(r"^\d+\.\d+\.\d+\.\d+$", local_ipv4):
        return None
    mask = subnet_mask.strip() if subnet_mask else "255.255.255.0"
    try:
        return ipaddress.IPv4Interface(f"{local_ipv4}/{mask}").network
    except Exception:
        try:
            return ipaddress.IPv4Interface(f"{local_ipv4}/24").network
        except Exception:
            return None


def _parse_arp_table(arp_output: str, local_ipv4: str = "", gateway_ip: str = "", subnet_mask: str = "") -> list:
    """
    Parse `arp -a` output into enriched LAN device dicts, filtering out multicast/broadcast/APIPA
    and scoping to the active Wi-Fi interface's actual subnet mask when multiple interfaces exist.
    """
    if not arp_output:
        return []

    target_net = _build_target_network(local_ipv4, subnet_mask)

    devices = []
    seen_ips = set()
    current_iface_ip = ""

    for line in arp_output.splitlines():
        s = line.strip()
        if s.lower().startswith("interface:"):
            m_if = re.search(r"(\d+\.\d+\.\d+\.\d+)", s)
            current_iface_ip = m_if.group(1) if m_if else ""
            continue

        # If we know the active Wi-Fi IPv4/subnet, skip ARP tables belonging to unrelated virtual/loopback adapters
        if local_ipv4 and current_iface_ip and current_iface_ip != local_ipv4:
            if target_net is not None:
                try:
                    if ipaddress.IPv4Address(current_iface_ip) not in target_net:
                        continue
                except Exception:
                    continue

        m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F-]{17})\s+(\w+)", s)
        if m:
            ip_addr, mac_raw, arp_type = m.group(1), m.group(2).lower().replace("-", ":"), m.group(3).lower()
            try:
                ip_obj = ipaddress.IPv4Address(ip_addr)
            except Exception:
                continue

            # Skip multicast/broadcast/reserved and APIPA (unless local host itself is APIPA)
            if ip_obj.is_multicast or ip_obj.is_loopback or mac_raw == "ff:ff:ff:ff:ff:ff":
                continue
            if target_net is not None:
                if ip_obj not in target_net or ip_obj == target_net.broadcast_address or ip_obj == target_net.network_address:
                    continue
            elif ip_addr.endswith(".255"):
                continue
            if ip_addr.startswith("169.254.") and not local_ipv4.startswith("169.254."):
                continue
            if ip_addr in seen_ips:
                continue
            seen_ips.add(ip_addr)

            role = "LAN Host"
            if ip_addr == gateway_ip:
                role = "Default Gateway / Router"
            elif ip_addr == local_ipv4:
                role = "Survey Laptop"

            devices.append({
                "ip": ip_addr,
                "mac": mac_raw,
                "hostname": "",
                "vendor": lookup_oui(mac_raw),
                "type": arp_type,
                "role": role
            })

    devices.sort(key=lambda d: [int(x) for x in d["ip"].split(".")])
    return devices


def _resolve_hostname_safe(ip_addr: str) -> str:
    """Best-effort reverse DNS lookup for a LAN IPv4 address."""
    try:
        host, _, _ = socket.gethostbyaddr(ip_addr)
        if host and host != ip_addr:
            return host.rstrip(".")
    except Exception:
        pass
    return ""


def run_lan_discovery(job_folder: str, max_sweep_hosts: int = 1024) -> list:
    """
    Perform a fast parallel ARP warmup + ping sweep of the local subnet (respecting the
    adapter's actual subnet mask up to `max_sweep_hosts`), then capture `ipconfig /all` and
    `arp -a`, resolve hostnames, and write an enriched `lan_devices.csv`.
    """
    os.makedirs(job_folder, exist_ok=True)
    wifi = get_active_wifi_interface()
    ipv4 = wifi.get("ipv4", "")
    subnet_mask = wifi.get("subnet_mask", "")
    gw = wifi.get("gateway", "")

    # Save ipconfig /all
    _, ip_all_out, _ = _run_cmd_bounded(["ipconfig", "/all"], timeout=5.0)
    with open(os.path.join(job_folder, "lan_ipconfig.txt"), "w", encoding="utf-8") as f:
        f.write(ip_all_out)

    # Fast parallel ARP cache warmup of local subnet if connected
    target_net = _build_target_network(ipv4, subnet_mask)
    if target_net is not None:
        sweep_net = target_net
        if target_net.num_addresses - 2 > max_sweep_hosts:
            sweep_net = ipaddress.IPv4Interface(f"{ipv4}/24").network
            print(f"[!] Large subnet detected ({target_net}); scoping active sweep to local /24 ({sweep_net}).")

        target_ips = [str(ip) for ip in sweep_net.hosts() if str(ip) != ipv4]
        print(f"[*] Running fast parallel LAN discovery sweep on {sweep_net} ({len(target_ips)} hosts)...")

        # 1. Instant Layer-2 ARP trigger via UDP datagrams (zero subprocess overhead, <50ms total)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_sock:
                udp_sock.setblocking(False)
                for ip in target_ips:
                    try:
                        udp_sock.sendto(b"\x00", (ip, 9))
                    except Exception:
                        pass
        except Exception:
            pass

        # 2. Fast parallel ICMP ping sweep (32 workers) to wake sleeping Wi-Fi clients
        def quick_ping(ip):
            try:
                subprocess.run(
                    ["ping", "-n", "1", "-w", "180", ip],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    timeout=1.5,
                )
            except Exception:
                pass

        ex = ThreadPoolExecutor(max_workers=32)
        try:
            futs = [ex.submit(quick_ping, ip) for ip in target_ips]
            wait(futs, timeout=max(4.0, (len(target_ips) / 32.0) * 0.6 + 2.5))
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

    # Capture arp -a
    _, arp_out, _ = _run_cmd_bounded(["arp", "-a"], timeout=4.0)
    with open(os.path.join(job_folder, "lan_arp_table.txt"), "w", encoding="utf-8") as f:
        f.write(arp_out)

    devices = _parse_arp_table(arp_out, local_ipv4=ipv4, gateway_ip=gw, subnet_mask=subnet_mask)

    # Best-effort parallel reverse DNS hostname resolution (hard-bounded so NetBIOS timeouts never stall)
    if devices:
        ex_dns = ThreadPoolExecutor(max_workers=16)
        try:
            host_futs = {ex_dns.submit(_resolve_hostname_safe, d["ip"]): d for d in devices}
            done_futs, _ = wait(host_futs.keys(), timeout=3.0)
            for fut in done_futs:
                try:
                    host_futs[fut]["hostname"] = fut.result()
                except Exception:
                    host_futs[fut]["hostname"] = ""
        finally:
            ex_dns.shutdown(wait=False, cancel_futures=True)

    csv_path = os.path.join(job_folder, "lan_devices.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["ip", "mac", "hostname", "vendor", "role", "type"])
        writer.writeheader()
        writer.writerows(devices)

    print(f"[+] Discovered {len(devices)} active LAN devices -> {csv_path}")
    return devices


def main():
    parser = argparse.ArgumentParser(description="Wi-Fi & WAN Network Diagnostics (Cloudflare Speedtest, Split-Hop Ping, LAN Sweep)")
    parser.add_argument("--speedtest", action="store_true", help="Run Cloudflare Speedtest + Bufferbloat check")
    parser.add_argument("--ping", action="store_true", help="Run Gateway vs. WAN split-hop ping & jitter test")
    parser.add_argument("--lan-sweep", type=str, metavar="JOB_FOLDER", help="Run fast /24 LAN ping sweep and save enriched ARP table")
    parser.add_argument("--save-hw-profile", type=str, metavar="JOB_FOLDER", help="Safely save wlan_interfaces.txt and wlan_drivers.txt with hang protection")
    parser.add_argument("--out-json", type=str, help="Save speedtest & ping diagnostics to JSON file")
    parser.add_argument("--waypoint", type=str, default="Baseline", help="Location label for the speedtest record")

    args = parser.parse_args()

    if args.save_hw_profile:
        save_wlan_hardware_profile(args.save_hw_profile)
        print("[+] Saved Wi-Fi adapter driver and interface profile.", flush=True)
        if not (args.speedtest or args.ping or args.lan_sweep or args.out_json):
            return

    combined = {
        "waypoint": args.waypoint,
        "timestamp": datetime.now().isoformat(),
        "wifi_interface": get_active_wifi_interface()
    }

    w = combined["wifi_interface"]
    print(f"[*] Active Wi-Fi Link: SSID='{w['ssid']}' | BSSID={w['bssid']} ({w['band']} Ch {w['channel']}) | "
          f"RSSI={w['true_rssi_dbm']} dBm ({w['signal_pct']}%) | Tx/Rx={w['tx_rate_mbps']}/{w['rx_rate_mbps']} Mbps", flush=True)

    if args.ping or args.speedtest:
        print("[*] Testing Split-Hop Latency (Local Gateway vs. Cloudflare 1.1.1.1)...", flush=True)
        hop = run_split_hop_diagnostics(w.get("gateway"))
        combined["split_hop_ping"] = hop
        gw = hop["gateway"]
        wan = hop["wan"]
        print(f"    -> Local Gateway ({gw['host'] or 'N/A'}): Avg={gw['avg_ms']} ms | Jitter={gw['jitter_ms']} ms | Loss={gw['loss_pct']}%", flush=True)
        print(f"    -> WAN (1.1.1.1)          : Avg={wan['avg_ms']} ms | Jitter={wan['jitter_ms']} ms | Loss={wan['loss_pct']}% | DNS={hop['dns_lookup_ms']} ms", flush=True)
        print(f"    -> Diagnosis              : {hop['diagnosis']}", flush=True)

    if args.speedtest:
        print("[*] Running Cloudflare Speedtest + Loaded Latency (Bufferbloat) check...", flush=True)
        st = run_cloudflare_speedtest(progress_cb=lambda msg: print(f"    ... {msg}", flush=True))
        combined["speedtest"] = st
        if st["status"] == "success":
            print(f"    -> Download : {st['download_mbps']} Mbps (Loaded Ping: {st['loaded_dl_ping_ms']} ms)", flush=True)
            print(f"    -> Upload   : {st['upload_mbps']} Mbps (Loaded Ping: {st['loaded_ul_ping_ms']} ms)", flush=True)
            print(f"    -> Unloaded : {st['unloaded_ping_ms']} ms (Jitter: {st['unloaded_jitter_ms']} ms) | Edge Colo: {st['colo']} | Public IP: {st['public_ip']}", flush=True)
            print(f"    -> Bufferbloat: +{st['bufferbloat_delta_ms']} ms ({st['bufferbloat_grade']})", flush=True)
        else:
            print(f"    [!] Speedtest could not reach Cloudflare: {st['error']}", flush=True)

    if args.lan_sweep:
        devices = run_lan_discovery(args.lan_sweep)
        combined["lan_devices_count"] = len(devices)

    if args.out_json:
        # If file exists and is a list of speedtests, append to it
        existing = []
        if os.path.exists(args.out_json):
            try:
                with open(args.out_json, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    existing = data if isinstance(data, list) else [data]
            except Exception:
                existing = []
        existing.append(combined)
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(existing, f, indent=2)
        print(f"[+] Saved diagnostics telemetry -> {args.out_json}", flush=True)


if __name__ == "__main__":
    main()
