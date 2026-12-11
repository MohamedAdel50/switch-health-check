"""switch-health-check: poll Cisco and Aruba switches over SNMP v2c and report.

The package is deliberately small and depends on nothing outside the Python
standard library, because it has to run on a Windows laptop with a plain
python.org install.
"""

__version__ = "1.0.0"

from .collect import InventoryEntry, Port, SwitchResult, RunResult, load_inventory, poll_switch, run_checks
from .report import render_console, write_csv, write_html
from .simulator import SimulatedNetwork, default_lab

__all__ = [
    "InventoryEntry",
    "Port",
    "SwitchResult",
    "RunResult",
    "load_inventory",
    "poll_switch",
    "run_checks",
    "render_console",
    "write_csv",
    "write_html",
    "SimulatedNetwork",
    "default_lab",
    "__version__",
]
