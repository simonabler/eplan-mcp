"""Opt-in RDS listener selection; not an authentication boundary."""
import ctypes
import os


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
    """Only unambiguous IPv4 loopback/wildcard EPLAN listeners in our session."""
    from process_control import process_ids, tcp_listeners

    current = process_session_id(os.getpid())
    if current == 0:
        raise RuntimeError("RDS mode requires an interactive Windows session")
    pids = set(process_ids("EPLAN.exe"))
    listeners = {}
    for address, port, pid in tcp_listeners():
        if address not in ("127.0.0.1", "0.0.0.0"):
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
