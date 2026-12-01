"""
Field Technician Laptop Pre-Flight Check & Setup Assistant (`setup_check.py`)
Validates all Windows 10/11 OS, hardware, permission, and optional tool prerequisites
for the Wi-Fi Site Survey Toolkit:
  1. Python 3.8+ runtime & required standard-library modules
  2. Windows WLAN AutoConfig (`WlanSvc`) & physical Wi-Fi adapter capabilities (2.4/5/6 GHz, Wi-Fi 6/6E/7)
  3. Windows Location Services & Desktop App Location consent (required for BSSID visibility)
  4. Optional Wireshark / TShark + Npcap capture interface & offline OUI database check
  5. Toolkit unit-test smoke verification & optional Desktop shortcut creation

100% Python Standard Library — Zero external pip dependencies.
"""

import argparse
import contextlib
import ctypes
from ctypes import wintypes
import os
import shutil
import subprocess
import sys
import unittest

try:
    import winreg
except ImportError:
    winreg = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import capture_packets
import generate_job_summary
import network_diagnostics
import survey_scanner


def check_python_runtime() -> dict:
    """Verify Python version >= 3.8 and core standard-library modules."""
    ver = sys.version_info
    ok = (ver.major, ver.minor) >= (3, 8)
    missing_mods = []
    for mod in ("ctypes", "ssl", "http.server", "csv", "json", "sqlite3", "concurrent.futures"):
        try:
            __import__(mod)
        except Exception:
            missing_mods.append(mod)
    if missing_mods:
        ok = False
    return {
        "ok": ok,
        "version": f"{ver.major}.{ver.minor}.{ver.micro}",
        "executable": sys.executable,
        "missing_modules": missing_mods,
    }


def check_location_permission() -> dict:
    """
    Check Windows 10/11 Location Services consent in Registry AND perform a direct
    `wlanapi.dll` probe to detect `ERROR_ACCESS_DENIED (5)` on `WlanGetNetworkBssList`.
    """
    reg_denied = []
    if winreg is not None:
        checks = [
            (winreg.HKEY_LOCAL_MACHINE, "HKLM Location Master", r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location"),
            (winreg.HKEY_LOCAL_MACHINE, "HKLM Desktop Apps", r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\NonPackaged"),
            (winreg.HKEY_CURRENT_USER, "HKCU Location", r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location"),
            (winreg.HKEY_CURRENT_USER, "HKCU Desktop Apps", r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\NonPackaged"),
        ]
        for root, label, subkey in checks:
            try:
                with winreg.OpenKey(root, subkey) as k:
                    val = str(winreg.QueryValueEx(k, "Value")[0]).strip()
                    if val.lower() == "deny":
                        reg_denied.append(label)
            except OSError:
                continue

    # Ground-truth native API probe (<50ms, cached BSS list)
    api_status = "unknown"
    bss_count = 0
    access_denied = False
    iface_count = 0

    client_handle = wintypes.HANDLE()
    p_iface_list = ctypes.POINTER(survey_scanner.WLAN_INTERFACE_INFO_LIST)()
    wlanapi = None
    try:
        wlanapi = ctypes.windll.LoadLibrary("wlanapi.dll")
        survey_scanner._configure_wlanapi(wlanapi)
        neg_ver = wintypes.DWORD()
        rc_open = wlanapi.WlanOpenHandle(
            wintypes.DWORD(2), None, ctypes.byref(neg_ver), ctypes.byref(client_handle)
        )
        if rc_open == 5:
            access_denied = True
            api_status = "access_denied"
        elif rc_open != 0:
            api_status = f"wlan_open_error_{rc_open}"
        else:
            rc_enum = wlanapi.WlanEnumInterfaces(client_handle, None, ctypes.byref(p_iface_list))
            if rc_enum == 0 and p_iface_list:
                iface_count = int(p_iface_list.contents.dwNumberOfItems)
                if iface_count > 0:
                    iface_array = ctypes.cast(
                        ctypes.byref(p_iface_list.contents.InterfaceInfo),
                        ctypes.POINTER(survey_scanner.WLAN_INTERFACE_INFO * iface_count),
                    ).contents
                    guid = iface_array[0].InterfaceGuid
                    p_bss = ctypes.POINTER(survey_scanner.WLAN_BSS_LIST)()
                    try:
                        rc_bss = wlanapi.WlanGetNetworkBssList(
                            client_handle, ctypes.byref(guid), None, 3, False, None, ctypes.byref(p_bss)
                        )
                        if rc_bss == 5:
                            access_denied = True
                            api_status = "access_denied"
                        elif rc_bss == 0 and p_bss:
                            bss_count = int(p_bss.contents.dwNumberOfItems)
                            api_status = "ok"
                        else:
                            api_status = f"bss_code_{rc_bss}"
                    finally:
                        if p_bss:
                            wlanapi.WlanFreeMemory(p_bss)
                else:
                    api_status = "no_wifi_interface"
            else:
                api_status = f"enum_error_{rc_enum}"
    except Exception as exc:
        api_status = f"exception: {exc}"
    finally:
        if wlanapi is not None:
            if p_iface_list:
                try:
                    wlanapi.WlanFreeMemory(p_iface_list)
                except Exception:
                    pass
            if client_handle and client_handle.value:
                try:
                    wlanapi.WlanCloseHandle(client_handle, None)
                except Exception:
                    pass

    ok = (not access_denied) and (not reg_denied)
    return {
        "ok": ok,
        "access_denied": access_denied,
        "reg_denied": reg_denied,
        "api_status": api_status,
        "iface_count": iface_count,
        "visible_bss_count": bss_count,
    }


def check_wifi_adapter() -> dict:
    """Inspect active Wi-Fi interface and driver capabilities (Wi-Fi 5/6/6E/7, 6 GHz, WPA3)."""
    wifi = network_diagnostics.get_active_wifi_interface()
    drv_text = network_diagnostics.collect_wlan_drivers_text(
        interface_name=wifi.get("interface_name") or "Wi-Fi",
        preferred_desc=wifi.get("adapter_description") or "",
        netsh_timeout=2.0,
    )
    # Parse via generate_job_summary logic using a lightweight temp parse
    info = {
        "driver": wifi.get("adapter_description") or "",
        "state": wifi.get("state") or "disconnected",
        "ssid": wifi.get("ssid") or "",
        "supports_wifi6": False,
        "supports_wifi7": False,
        "supports_6ghz": False,
        "supports_wpa3": False,
        "bands": [],
        "warnings": [],
    }
    for raw in drv_text.splitlines():
        line = raw.strip()
        if line.lower().startswith("driver") and ":" in line and not info["driver"]:
            info["driver"] = line.split(":", 1)[1].strip()
        elif line.lower().startswith("radio types supported") and ":" in line:
            radios = {r.lower() for r in line.split(":", 1)[1].split()}
            info["supports_wifi6"] = "802.11ax" in radios or "802.11be" in radios
            info["supports_wifi7"] = "802.11be" in radios
        for b in ("2.4 GHz", "5 GHz", "6 GHz"):
            if b.lower() in line.lower() and b not in info["bands"]:
                info["bands"].append(b)
        if "wpa3" in line.lower():
            info["supports_wpa3"] = True
    info["supports_6ghz"] = "6 GHz" in info["bands"]

    if not info["driver"]:
        info["warnings"].append("No physical Wi-Fi adapter detected (check Device Manager or WlanSvc).")
    else:
        if not info["supports_wifi6"]:
            info["warnings"].append(
                f"Adapter '{info['driver']}' is Wi-Fi 5 (802.11ac) — 6 GHz networks will be invisible."
            )
        elif not info["supports_6ghz"]:
            info["warnings"].append(
                f"Adapter '{info['driver']}' is Wi-Fi 6 (2.4/5 GHz only) — 6 GHz Wi-Fi 6E/7 radios will not appear in scans."
            )

    return {
        "ok": bool(info["driver"]),
        **info,
    }


def check_tshark_and_oui() -> dict:
    """Check optional Wireshark/TShark packet capture tool, Npcap Wi-Fi interface, and OUI database."""
    tshark_bin = capture_packets.resolve_tshark_path()
    has_tshark = bool(tshark_bin and os.path.isfile(tshark_bin))
    npcap_wifi_ok = False
    wifi_iface = ""

    if has_tshark:
        rc, out, _ = network_diagnostics._run_cmd_bounded([tshark_bin, "-D"], timeout=4.0)
        if rc == 0 and out:
            for line in out.splitlines():
                low = line.lower()
                if ("wi-fi" in low or "wireless" in low or "wlan" in low) and "local area connection*" not in low:
                    npcap_wifi_ok = True
                    wifi_iface = line.strip()
                    break

    oui_ext = network_diagnostics._load_external_oui_table()
    return {
        "has_tshark": has_tshark,
        "tshark_path": tshark_bin if has_tshark else "",
        "npcap_wifi_ok": npcap_wifi_ok,
        "capture_interface": wifi_iface,
        "builtin_oui_count": len(network_diagnostics.OUI_VENDORS),
        "wireshark_manuf_count": len(oui_ext),
    }


def run_unit_test_smoke() -> dict:
    """Execute the built-in toolkit unit test suite silently to confirm integrity."""
    tests_dir = os.path.join(BASE_DIR, "tests")
    if not os.path.isdir(tests_dir):
        return {"ok": True, "ran": 0, "failures": 0}
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=tests_dir, pattern="test_*.py")
    stream = open(os.devnull, "w", encoding="utf-8")
    try:
        with contextlib.redirect_stdout(stream):
            runner = unittest.TextTestRunner(stream=stream, verbosity=0)
            res = runner.run(suite)
        failures = len(res.failures) + len(res.errors)
        return {"ok": res.wasSuccessful(), "ran": res.testsRun, "failures": failures}
    finally:
        stream.close()


def create_desktop_shortcuts() -> list:
    """Create Desktop `.lnk` shortcuts for the Web Field Console and CLI Site Survey."""
    ps_script = r"""
$WshShell = New-Object -ComObject WScript.Shell
$Desktop = [Environment]::GetFolderPath('Desktop')
$BaseDir = $env:WIFI_TOOL_DIR

$shortcuts = @(
    @{
        Name = 'Wi-Fi Survey Web Console.lnk'
        Target = Join-Path $BaseDir 'LAUNCH_WEB_UI.bat'
        Desc = 'Launch Wi-Fi Site Survey Local Browser Field Console'
        Icon = 'shell32.dll,13'
    },
    @{
        Name = 'Wi-Fi Site Survey (CLI).lnk'
        Target = Join-Path $BaseDir 'START_SITE_SURVEY.bat'
        Desc = 'Launch Guided CLI Wi-Fi Site Survey Workflow'
        Icon = 'shell32.dll,18'
    }
)

foreach ($s in $shortcuts) {
    if (Test-Path $s.Target) {
        $lnkPath = Join-Path $Desktop $s.Name
        $sc = $WshShell.CreateShortcut($lnkPath)
        $sc.TargetPath = $s.Target
        $sc.WorkingDirectory = $BaseDir
        $sc.Description = $s.Desc
        $sc.IconLocation = $s.Icon
        $sc.Save()
        Write-Output $lnkPath
    }
}
"""
    env = os.environ.copy()
    env["WIFI_TOOL_DIR"] = BASE_DIR
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=10,
            env=env,
        )
        if proc.returncode == 0:
            return [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    except Exception:
        pass
    return []


def _ask_yes_no(prompt: str, default_yes: bool = True) -> bool:
    suffix = "(Y/n): " if default_yes else "(y/N): "
    try:
        ans = input(f"{prompt} {suffix}").strip().lower()
    except EOFError:
        return False
    if not ans:
        return default_yes
    return ans.startswith("y")


def main() -> int:
    parser = argparse.ArgumentParser(description="Wi-Fi Site Survey Toolkit — Field Laptop Setup & Pre-Flight Check")
    parser.add_argument("--check-only", action="store_true", help="Run non-interactive pre-flight checks only")
    parser.add_argument("--skip-tests", action="store_true", help="Skip running the unit test smoke suite")
    parser.add_argument("--create-shortcuts", action="store_true", help="Create Desktop shortcuts non-interactively")
    args = parser.parse_args()

    interactive = not args.check_only
    critical_fail = False

    print("-------------------------------------------------------------------------------")
    print("  [1/5] Python Runtime & Standard Library Check")
    print("-------------------------------------------------------------------------------")
    py = check_python_runtime()
    if py["ok"]:
        print(f"  [OK] Python {py['version']} ({py['executable']})")
        print("  [OK] Zero external pip packages required (100% standard library).")
    else:
        critical_fail = True
        print(f"  [!!] Python issue detected: v{py['version']} | Missing stdlib: {py['missing_modules']}")

    print("\n-------------------------------------------------------------------------------")
    print("  [2/5] Wi-Fi Adapter & Driver Capability Check")
    print("-------------------------------------------------------------------------------")
    nic = check_wifi_adapter()
    if nic["ok"]:
        bands_str = ", ".join(nic["bands"]) if nic["bands"] else "2.4 / 5 GHz"
        gen = "Wi-Fi 7 (802.11be)" if nic["supports_wifi7"] else (
            "Wi-Fi 6E (6 GHz)" if nic["supports_6ghz"] else (
                "Wi-Fi 6 (802.11ax)" if nic["supports_wifi6"] else "Wi-Fi 5 (802.11ac) or older"
            )
        )
        print(f"  [OK] Adapter : {nic['driver']}")
        print(f"  [OK] Radio   : {gen} | Bands: {bands_str} | WPA3: {'Yes' if nic['supports_wpa3'] else 'No'}")
        print(f"  [OK] Link    : {nic['state'].upper()}" + (f" (SSID: '{nic['ssid']}')" if nic["ssid"] else ""))
        for w in nic["warnings"]:
            print(f"  [NOTE] {w}")
    else:
        critical_fail = True
        print("  [!!] No active Wi-Fi adapter detected! Verify Wi-Fi is enabled in Windows.")

    print("\n-------------------------------------------------------------------------------")
    print("  [3/5] Windows Location Permission Check (Required by Windows for RF Scans)")
    print("-------------------------------------------------------------------------------")
    loc = check_location_permission()
    if loc["ok"]:
        print(f"  [OK] Location permission granted for desktop apps ({loc['visible_bss_count']} BSSIDs visible in cache).")
    else:
        print("  [!!] BLOCKED: Windows Location Services or 'Let desktop apps access your location' is OFF!")
        if loc["reg_denied"]:
            print(f"       Blocked Registry policies: {', '.join(loc['reg_denied'])}")
        print("       Without Location enabled, Windows blocks Wi-Fi BSSID scanning on site.")
        if interactive and _ask_yes_no("  [?] Open Windows Location Privacy Settings now so you can enable both switches?", default_yes=True):
            subprocess.run(["cmd", "/c", "start", "", "ms-settings:privacy-location"], shell=False)
            input("      -> Turn ON 'Location services' AND 'Let desktop apps access your location', then press Enter to re-check...")
            loc = check_location_permission()
            if loc["ok"]:
                print(f"  [OK] Location access confirmed! ({loc['visible_bss_count']} BSSIDs visible).")
            else:
                critical_fail = True
                print("  [!!] Location access is still blocked. Enable both toggles before starting a site survey.")
        else:
            critical_fail = True

    print("\n-------------------------------------------------------------------------------")
    print("  [4/5] Optional Packet Capture (Wireshark / TShark + Npcap) & OUI Database")
    print("-------------------------------------------------------------------------------")
    ts = check_tshark_and_oui()
    if ts["has_tshark"]:
        print(f"  [OK] TShark found: {ts['tshark_path']}")
        if ts["npcap_wifi_ok"]:
            print(f"  [OK] Npcap Wi-Fi capture interface ready: {ts['capture_interface']}")
        else:
            print("  [NOTE] TShark is installed, but Npcap did not list a Wi-Fi capture interface.")
            print("         Re-run the Npcap/Wireshark installer if you need Step 3 .pcapng captures.")
    else:
        print("  [--] Wireshark / TShark not installed (OPTIONAL — only used for Step 3 .pcapng captures).")
        print("       Core RF surveys, heatmaps, walk-tests, LAN discovery, and speedtests work WITHOUT it.")
        if interactive and shutil.which("winget"):
            if _ask_yes_no("  [?] Install Wireshark + TShark now via winget (optional)?", default_yes=False):
                print("  [*] Installing Wireshark via winget...")
                subprocess.run(
                    [
                        "winget", "install", "-e", "--id", "WiresharkFoundation.Wireshark",
                        "--accept-package-agreements", "--accept-source-agreements",
                    ]
                )
                ts = check_tshark_and_oui()
                if ts["has_tshark"]:
                    print(f"  [OK] Wireshark / TShark installed: {ts['tshark_path']}")

    if ts["wireshark_manuf_count"] > 0:
        print(f"  [OK] MAC OUI Vendor Lookup: {ts['builtin_oui_count']} built-in + {ts['wireshark_manuf_count']:,} Wireshark OUI prefixes loaded.")
    else:
        print(f"  [OK] MAC OUI Vendor Lookup: {ts['builtin_oui_count']} built-in AV/Enterprise/ISP OUI prefixes ready.")

    print("\n-------------------------------------------------------------------------------")
    print("  [5/5] Toolkit Self-Test & Desktop Shortcuts")
    print("-------------------------------------------------------------------------------")
    if not args.skip_tests:
        print("  [*] Running built-in toolkit verification suite...", flush=True)
        smoke = run_unit_test_smoke()
        if smoke["ok"]:
            print(f"  [OK] Passed all {smoke['ran']} automated self-tests.")
        else:
            critical_fail = True
            print(f"  [!!] {smoke['failures']} of {smoke['ran']} self-tests failed! Run: python -m unittest discover -s tests -v")

    os.makedirs(os.path.join(BASE_DIR, "Jobs"), exist_ok=True)
    print(f"  [OK] Jobs output folder ready: {os.path.join(BASE_DIR, 'Jobs')}")

    if args.create_shortcuts or (interactive and _ask_yes_no("  [?] Create Desktop shortcuts for 'Wi-Fi Survey Web Console' & 'CLI Survey'?", default_yes=True)):
        created = create_desktop_shortcuts()
        for p in created:
            print(f"  [OK] Shortcut created: {p}")

    print("\n===============================================================================")
    if not critical_fail:
        print("  [READY] TECH LAPTOP IS 100% READY FOR FIELD DEPLOYMENT!")
        print("          Launch 'LAUNCH_WEB_UI.bat' (Web Console) or 'START_SITE_SURVEY.bat'.")
        print("===============================================================================")
        return 0
    else:
        print("  [ACTION NEEDED] Review the [!!] items above before heading to a job site.")
        print("===============================================================================")
        return 1


if __name__ == "__main__":
    sys.exit(main())
