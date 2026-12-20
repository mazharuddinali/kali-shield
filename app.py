
import os
import time
import datetime
import threading
import ipaddress
import requests

from collections import deque
from flask import Flask, render_template, jsonify, request
from scapy.all import sniff, IP, TCP, UDP

from usb_manager import (
    get_usb_devices,
    toggle_usb,
    set_global_lockdown
)

from firewall_manager import add_rule, remove_rule


app = Flask(__name__)

# ---------------- CONFIGURATION ----------------

LOG_FILE = "kali_shield.log"

packet_log = deque(maxlen=50)
geo_cache = {}

INTERFACE = os.environ.get("KALI_SHIELD_INTERFACE", "eth0")

PROTECTED_PORTS = {22, 5000}

# ------------------------------------------------
# ACTIVITY LOGGING
# ------------------------------------------------

def log_event(category, message):
    timestamp = datetime.datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    entry = f"[{timestamp}] [{category.upper()}] {message}"

    try:
        with open(LOG_FILE, "a", encoding="utf-8") as file:
            file.write(entry + "\n")

    except OSError as error:
        print(f"Logging error: {error}")

    return entry


# ------------------------------------------------
# IP GEOLOCATION
# ------------------------------------------------

def get_ip_location(ip):
    try:
        address = ipaddress.ip_address(ip)

        if not address.is_global:
            return "Local / Private Network"

        if ip in geo_cache:
            return geo_cache[ip]

        response = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,city,countryCode"},
            timeout=3
        )

        response.raise_for_status()
        data = response.json()

        if data.get("status") == "success":
            location = (
                f"{data.get('city', 'Unknown')}, "
                f"{data.get('countryCode', 'Unknown')}"
            )

            geo_cache[ip] = location
            return location

    except (ValueError, requests.RequestException):
        pass

    return "Unknown"


# ------------------------------------------------
# NETWORK TRAFFIC MONITORING
# ------------------------------------------------

def process_packet(packet):

    if IP not in packet:
        return

    ip_layer = packet[IP]

    protocol = "Other"
    destination_port = "-"

    if TCP in packet:
        protocol = "TCP"
        destination_port = packet[TCP].dport

    elif UDP in packet:
        protocol = "UDP"
        destination_port = packet[UDP].dport

    entry = {
        "time": time.strftime("%H:%M:%S"),
        "src": ip_layer.src,
        "dst": ip_layer.dst,
        "loc": get_ip_location(ip_layer.src),
        "proto": protocol,
        "port": destination_port
    }

    packet_log.append(entry)


def start_sniffing():

    try:
        print(f"[+] Starting packet monitoring on {INTERFACE}")

        sniff(
            iface=INTERFACE,
            prn=process_packet,
            store=False
        )

    except Exception as error:
        log_event(
            "ERROR",
            f"Traffic monitoring failed: {error}"
        )

        print(f"Traffic monitoring error: {error}")


# ------------------------------------------------
# DASHBOARD
# ------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


# ------------------------------------------------
# GLOBAL USB SECURITY POLICY
# ------------------------------------------------

@app.route("/api/global_policy", methods=["POST"])
def global_policy():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"message": "Invalid JSON request"}), 400

    status = data.get("status")

    if status not in ("secure", "open"):
        return jsonify({"message": "Invalid policy status"}), 400

    enable_lockdown = status == "secure"

    success = set_global_lockdown(enable_lockdown)

    if not success:
        log_event(
            "ERROR",
            f"Failed to update USB policy: {status}"
        )

        return jsonify({
            "message": "Error updating USB security policy"
        }), 500

    log_event(
        "USB POLICY",
        f"Global USB policy changed to {status}"
    )

    return jsonify({
        "message": "System Policy Updated",
        "status": status
    })


# ------------------------------------------------
# NETWORK TRAFFIC API
# ------------------------------------------------

@app.route("/api/traffic")
def get_traffic():
    return jsonify(list(packet_log))


# ------------------------------------------------
# ACTIVITY LOG API
# ------------------------------------------------

@app.route("/api/logs")
def get_logs():

    if not os.path.exists(LOG_FILE):
        return jsonify([])

    try:
        with open(LOG_FILE, "r", encoding="utf-8") as file:
            return jsonify(file.readlines()[-15:])

    except OSError:
        return jsonify({
            "message": "Unable to read activity logs"
        }), 500


# ------------------------------------------------
# FIREWALL MANAGEMENT
# ------------------------------------------------

@app.route("/api/firewall", methods=["POST"])
def firewall_control():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"message": "Invalid JSON request"}), 400

    port = data.get("port")
    action = data.get("action")

    if action not in ("block", "unblock"):
        return jsonify({"message": "Invalid firewall action"}), 400

    try:
        port = int(port)
    except (TypeError, ValueError):
        return jsonify({"message": "Invalid port number"}), 400

    if not 1 <= port <= 65535:
        return jsonify({"message": "Port must be between 1 and 65535"}), 400

    if port in PROTECTED_PORTS:
        return jsonify({
            "message": f"Port {port} is protected"
        }), 400

    try:

        if action == "block":
            message = add_rule(port, protocol="tcp")

        else:
            message = remove_rule(port, protocol="tcp")

        if message.startswith("Error:"):
            log_event("ERROR", message)
            return jsonify({"message": message}), 500

        log_event(
            "FIREWALL",
            f"{action.upper()} port {port}: {message}"
        )

        return jsonify({"message": message})

    except Exception as error:

        log_event(
            "ERROR",
            f"Firewall operation failed: {error}"
        )

        return jsonify({
            "message": "Firewall operation failed"
        }), 500


# ------------------------------------------------
# USB DEVICE MANAGEMENT
# ------------------------------------------------

@app.route("/api/usb")
def get_usb():

    devices = get_usb_devices()

    return jsonify(devices)


# ------------------------------------------------
# INDIVIDUAL USB CONTROL
# ------------------------------------------------

@app.route("/api/usb_control", methods=["POST"])
def usb_control():

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"message": "Invalid JSON request"}), 400

    device_id = data.get("id")
    action = data.get("action")

    if action not in ("block", "unblock"):
        return jsonify({"message": "Invalid USB action"}), 400

    success = toggle_usb(device_id, action)

    if not success:
        return jsonify({
            "message": "USB operation failed. Check device ID and permissions."
        }), 400

    log_event(
        "USB",
        f"{action.upper()}ED device {device_id}"
    )

    return jsonify({
        "message": "USB operation successful"
    })


# ------------------------------------------------
# APPLICATION STARTUP
# ------------------------------------------------

if __name__ == "__main__":

    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        print("ERROR: Kali Shield must be run with sudo on Linux.")
        raise SystemExit(1)

    print("-------------------------------------")
    print("       KALI SHIELD DEFENSE SYSTEM")
    print("-------------------------------------")

    print(f"[+] Network Interface: {INTERFACE}")
    print("[+] Initializing traffic monitoring...")

    monitoring_thread = threading.Thread(
        target=start_sniffing,
        daemon=True
    )

    monitoring_thread.start()

    print("[+] Starting Flask dashboard...")

    # 0.0.0.0 allows access from the Windows host
    # through the VMware network.
    app.run(
        host="0.0.0.0",
        port=5000,
        debug=False,
        threaded=True
    )
