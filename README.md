# Kali Shield

A Linux defensive-security prototype built with Python, Flask and Scapy. It combines a small web dashboard, network-traffic visibility, USB authorization controls, firewall-rule management and local event logging.

> **Status:** Student prototype / work in progress. It has not been independently security-audited. Do not expose it to an untrusted network or use it on a production machine.

## Current capabilities
- Live packet metadata capture with Scapy (source/destination IP, protocol and destination port).
- Dashboard endpoints for recent traffic and local event logs.
- USB device status inspection through Linux sysfs and per-device authorization controls.
- Optional udev policy intended to deny newly attached USB devices.
- Basic TCP INPUT-chain blocking through iptables.
- Timestamped event logging.

## Technology
Python 3, Flask, Scapy, Requests, Linux sysfs, udev and iptables.

## Repository layout
- app.py — Flask dashboard and API routes.
- templates/index.html — primary dashboard template.
- usb_manager.py — USB lockdown helper.
- firewall_manager.py — iptables helper.
- traffic_monitor.py — packet-monitoring helper.
- logger.py — local event logging helper.
- new/ — experimental alternate UI/backend; not the primary entry point.

## Setup
Use a disposable Kali Linux VM and take a snapshot first.

~~~bash
git clone https://github.com/mazharuddinali/kali-shield.git
cd kali-shield
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install flask scapy requests
ip -br link
~~~

Change INTERFACE in app.py to your actual interface if it is not eth0. Run with the privileges required for packet capture and system-level controls:

~~~bash
sudo .venv/bin/python app.py
~~~

Open http://127.0.0.1:5000 on the same test machine.

## Safety and known limitations
- The current Flask API has no authentication or CSRF protection and binds to all interfaces. Do not expose it to a LAN or the internet.
- Validate USB device identifiers before using them in system paths.
- Firewall and udev operations can disrupt connectivity or device access. Keep VM/console recovery access available.
- The prototype uses an external IP-geolocation service for public source IPs.
- This is not a production-ready firewall manager, IPS or endpoint-protection product.
- Next: add authentication, CSRF protection, strict input validation, configurable interfaces, automated tests and structured logging.
- Consolidate the experimental new/ implementation and remove generated files from version control.

## Screenshots
Screenshots are not fabricated. Add genuine captures from a running test VM under docs/screenshots/ after verifying the current interface.

## Author
Mazhar Uddin Ali — Computer Science student interested in cybersecurity, network security and Linux security.