"""Windows-safe launcher for previewing the AIR-WiSec Flask dashboard.

Original app.py requires Linux-only tools (root/os.geteuid, airmon-ng, iw,
iwgetid, nmcli, systemctl, and /usr/bin/chromedriver). This wrapper runs the
web dashboard, SQLite keyword/router CRUD, status polling, and password
generator without modifying the repository files.
"""

from flask import jsonify
import app as air_app
import database as db
from router_manager import RouterManager


class _PasswordOnlyRouterManager:
    """Reuses RouterManager password generators without launching Chrome."""

    def __init__(self, router_ip, username, password, app_state):
        self.app_state = app_state

    generate_random_password = RouterManager.generate_random_password
    generate_new_password_from_keywords = RouterManager.generate_new_password_from_keywords


def _wrap_router_manager():
    original_rm = air_app.RouterManager

    def factory(router_ip, username, password, app_state):
        if router_ip is None:
            return _PasswordOnlyRouterManager(router_ip, username, password, app_state)
        return original_rm(router_ip, username, password, app_state)

    air_app.RouterManager = factory


def _windows_start_monitoring():
    air_app.app_state["logs"].append(
        "Windows preview mode: packet sniffing/monitor mode requires Linux "
        "with root privileges, airmon-ng, and a monitor-mode Wi-Fi NIC."
    )
    return jsonify(
        {
            "message": (
                "Monitoring unavailable on Windows (requires Linux, root, "
                "airmon-ng, and a monitor-mode Wi-Fi adapter)."
            )
        }
    ), 501


def main():
    db.init_db()
    _wrap_router_manager()
    air_app.app.view_functions["start_monitoring_route"] = _windows_start_monitoring
    air_app.app_state["logs"].extend(
        [
            "Running in Windows preview mode (original app.py unmodified).",
            "Available: dashboard UI, logs, keywords DB, router DB entries, and password generator.",
            "Disabled: monitor-mode sniffing (airmon-ng/iw/iwgetid), watchdog (nmcli), and Linux chromedriver automation.",
        ]
    )

    print("AIR-WiSec dashboard preview starting at http://127.0.0.1:8000")
    air_app.app.run(debug=False, host="127.0.0.1", port=8000, use_reloader=False)


if __name__ == "__main__":
    main()
