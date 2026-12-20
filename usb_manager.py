
import os
import re
import subprocess

USB_PATH = "/sys/bus/usb/devices"
UDEV_RULE_PATH = "/etc/udev/rules.d/99-kali-shield.rules"


def _valid_device_id(device_id):
    """Accept only Linux USB device directory identifiers."""
    return (
        isinstance(device_id, str)
        and re.fullmatch(r"[0-9]+-[0-9]+(?:\.[0-9]+)*", device_id)
        is not None
    )


def get_usb_devices():
    """Return connected USB devices and their authorization status."""
    devices = []

    if not os.path.isdir(USB_PATH):
        return devices

    for device_id in os.listdir(USB_PATH):
        if not _valid_device_id(device_id):
            continue

        device_path = os.path.join(USB_PATH, device_id)
        product_path = os.path.join(device_path, "product")
        authorized_path = os.path.join(device_path, "authorized")

        if not os.path.isfile(product_path):
            continue

        try:
            with open(product_path, "r", encoding="utf-8") as file:
                name = file.read().strip()

            with open(authorized_path, "r", encoding="utf-8") as file:
                authorized = file.read().strip()

            devices.append({
                "id": device_id,
                "name": name,
                "status": "Active" if authorized == "1" else "Blocked"
            })

        except (OSError, UnicodeError):
            continue

    return devices


def toggle_usb(device_id, action):
    """Block or unblock an individual USB device."""
    if not _valid_device_id(device_id):
        return False

    if action not in ("block", "unblock"):
        return False

    authorized_path = os.path.join(
        USB_PATH, device_id, "authorized"
    )

    try:
        with open(authorized_path, "w", encoding="utf-8") as file:
            file.write("1" if action == "unblock" else "0")

        return True

    except OSError:
        return False


def set_global_lockdown(enable):
    """Enable or remove the global USB udev lockdown rule."""
    if not isinstance(enable, bool):
        return False

    try:
        if enable:
            rule = (
                'ACTION=="add", SUBSYSTEM=="usb", '
                'ATTR{authorized}="0"\n'
            )

            with open(UDEV_RULE_PATH, "w", encoding="utf-8") as file:
                file.write(rule)

        elif os.path.exists(UDEV_RULE_PATH):
            os.remove(UDEV_RULE_PATH)

        subprocess.run(
            ["udevadm", "control", "--reload-rules"],
            check=True,
            capture_output=True
        )

        return True

    except (OSError, subprocess.CalledProcessError):
        return False
