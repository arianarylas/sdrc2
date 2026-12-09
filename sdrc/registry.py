"""What the language knows about: event sources, fields, actions, scopes and limits.

This is the single place to change when the team agrees on different
fields or limit values. The semantic analyzer and the code generator
both read from here.
"""
from __future__ import annotations

import ipaddress

# ---------- types ----------
# Quantity types carry a unit dimension; the others are plain value types.
COUNT, DURATION, BYTES, INT = "Count", "Duration", "Bytes", "Int"
IP, STRING, BOOL = "IP", "String", "Bool"

# unit -> (dimension type, factor to the base unit: seconds / bytes / events)
UNITS = {
    "count": (COUNT, 1),
    "s": (DURATION, 1), "min": (DURATION, 60), "h": (DURATION, 3600),
    "B": (BYTES, 1), "KB": (BYTES, 1024), "MB": (BYTES, 1024 * 1024),
}

# ---------- event sources and their fields ----------
FIELDS: dict[str, dict[str, str]] = {
    "auth": {"failed_logins": COUNT, "user": STRING, "src_ip": IP, "success": BOOL},
    "dns": {"query": STRING, "query_length": INT, "query_count": COUNT,
            "response_bytes": BYTES, "src_ip": IP},
    "netflow": {"bytes": BYTES, "dst_port": INT, "flows": COUNT, "distinct_ports": COUNT,
                "src_ip": IP, "dst_ip": IP},
    "endpoint": {"file_hash": STRING, "process_name": STRING, "host": STRING},
}

# ---------- actions ----------
# Each action: the scope it needs, and its arguments as name -> (kind, required).
# Arg kinds: "severity", "string", "duration", "ip_target", "user_target", "host_target"
DETECT, RESPOND = "detect", "respond"
ACTIONS = {
    "alert": {"scope": DETECT, "args": {"severity": ("severity", True)}},
    "log": {"scope": DETECT, "args": {"message": ("string", False)}},
    "block": {"scope": RESPOND, "args": {"target": ("ip_target", True),
                                         "duration": ("duration", True)}},
    "quarantine": {"scope": RESPOND, "args": {"target": ("host_target", True)}},
    "disable_account": {"scope": RESPOND, "args": {"target": ("user_target", True)}},
}

# ---------- safety limits ----------
MIN_COUNT_THRESHOLD = 3              # count thresholds below this flood the alert queue
MIN_WINDOW_S = 10                    # WITHIN at least 10 s ...
MAX_WINDOW_S = 24 * 3600             # ... and at most 24 h
MAX_BLOCK_S = 24 * 3600              # a block lasts at most 24 h
MIN_BLOCK_PREFIX = 24                # never block a range wider than /24
# Never block these: internal management subnet and allowlisted hosts.
PROTECTED_NETWORKS = [ipaddress.ip_network("10.10.0.0/24"),
                      ipaddress.ip_network("192.168.10.1/32")]
