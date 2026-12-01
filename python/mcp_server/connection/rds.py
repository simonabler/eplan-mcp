"""Opt-in RDS listener selection; not an authentication boundary."""
import ctypes
import ipaddress
import os
import socket


RDS_HOST_ENV = "EPLAN_MCP_RDS_HOST"
DEFAULT_RDS_HOST = "127.0.0.1"


def rds_connect_host():
    """Configured local IPv4 address used to reach EPLAN's RDS listener."""
    raw = os.environ.get(RDS_HOST_ENV, DEFAULT_RDS_HOST).strip() or DEFAULT_RDS_HOST
    try:
        address = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise RuntimeError(
            f"{RDS_HOST_ENV} must be an IPv4 address assigned to this server"
        ) from exc
    if address.version != 4:
        raise RuntimeError(f"{RDS_HOST_ENV} must be an IPv4 address")

    # A bind to the address with an ephemeral port verifies that Windows
    # actually has this IPv4 address configured on a local interface.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind((str(address), 0))
    except OSError as exc:
        raise RuntimeError(
            f"{RDS_HOST_ENV} address {address} is not assigned to this server"
        ) from exc
    return str(address)


def rds_enabled():
    return os.environ.get("EPLAN_MCP_RDS", "").strip() == "1"


def process_session_id(pid):
    session = ctypes.c_uint32()
    if not ctypes.windll.kernel32.ProcessIdToSessionId(
        ctypes.c_uint32(pid), ctypes.byref(session)
    ):
        raise OSError("Cannot determine Windows process session")
    return session.value


def session_ports():
    """Unambiguous EPLAN listeners matching our configured local IPv4 in this session."""
    from process_control import process_ids, tcp_listeners

    connect_host = rds_connect_host()
    current = process_session_id(os.getpid())
    if current == 0:
        raise RuntimeError("RDS mode requires an interactive Windows session")
    pids = set(process_ids("EPLAN.exe"))
    listeners = {}
    for address, port, pid in tcp_listeners():
        # EPLAN may bind to one local NIC address rather than loopback. Accept
        # only that explicitly configured address, or a wildcard listener.
        if address not in (connect_host, "0.0.0.0"):
            continue
        listeners.setdefault(str(port), set()).add(pid)
    result = {}
    for port, owners in listeners.items():
        if len(owners) != 1:
            continue
        pid = next(iter(owners))
        if pid not in pids:
            continue
        try:
            if process_session_id(pid) == current:
                result[port] = pid
        except OSError:
            continue
    return result
