"""Peer access changes in the WireGuard interface and its saved configuration."""

import logging
import os
import re
import tempfile
from functools import wraps
from pathlib import Path
from threading import RLock

from .SplitTunnelRouting import run
from .Utilities import CheckAddress, CheckPeerKey


ACCESS_LOCK = RLock()
SECTION = re.compile(r"^[ \t]*\[([^\]\r\n]+)\][ \t]*(?:[#;][^\r\n]*)?\r?$", re.M)
LOGGER = logging.getLogger(__name__)


def peer_access_locked(function):
    @wraps(function)
    def locked(*args, **kwargs):
        with ACCESS_LOCK:
            return function(*args, **kwargs)
    return locked


def peer_options(block):
    options = {}
    for line in block.splitlines():
        key, sep, value = line.split("#", 1)[0].partition("=")
        if sep:
            name, value = key.strip().lower(), value.strip()
            if name == "allowedips" and options.get(name):
                value = f"{options[name]},{value}"
            options[name] = value
    return options


def peer_block(text, public_key):
    sections = list(SECTION.finditer(text))
    for index, header in enumerate(sections):
        if header[1].lower() != "peer":
            continue
        end = sections[index + 1].start() if index + 1 < len(sections) else len(text)
        block = text[header.start():end]
        if peer_options(block).get("publickey") == public_key:
            return header.start(), end, block
    return None


def default_block(row):
    allowed = (row["allowed_ip"] or "").replace(" ", "")
    if not CheckPeerKey(row["id"]) or (allowed and not CheckAddress(allowed)):
        raise ValueError("Invalid peer key or Allowed IPs.")
    lines = ["[Peer]", f"PublicKey = {row['id']}"]
    if allowed:
        lines.append(f"AllowedIPs = {allowed}")
    if row["preshared_key"]:
        if not CheckPeerKey(row["preshared_key"]):
            raise ValueError("Invalid preshared key.")
        lines.append(f"PresharedKey = {row['preshared_key']}")
    return "\n".join(lines) + "\n"


def append_block(text, block):
    separator = "\n" if text.endswith("\n") else "\n\n"
    return text + separator + block.rstrip() + "\n"


def write_config(path, text):
    status = path.stat()
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            os.fchmod(handle.fileno(), status.st_mode & 0o777)
            temporary_status = os.fstat(handle.fileno())
            if (temporary_status.st_uid, temporary_status.st_gid) != (status.st_uid, status.st_gid):
                os.fchown(handle.fileno(), status.st_uid, status.st_gid)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def apply_peer(configuration, public_key, block):
    command = [configuration.Protocol, "set", configuration.Name, "peer", public_key]
    if block is None:
        run(*command, "remove")
        return
    options = peer_options(block)
    allowed = options.get("allowedips", "").replace(" ", "")
    if not CheckPeerKey(public_key) or (allowed and not CheckAddress(allowed)):
        raise ValueError("Invalid peer key or Allowed IPs.")
    if allowed:
        command.extend(("allowed-ips", allowed))
    for key, argument in (("endpoint", "endpoint"), ("persistentkeepalive", "persistent-keepalive")):
        if options.get(key):
            command.extend((argument, options[key]))
    psk = options.get("presharedkey")
    if psk:
        if not CheckPeerKey(psk):
            raise ValueError("Invalid preshared key.")
        with tempfile.NamedTemporaryFile(mode="w") as key_file:
            key_file.write(psk + "\n")
            key_file.flush()
            run(*command, "preshared-key", key_file.name)
    else:
        run(*command)


@peer_access_locked
def change_peer_access(configuration, peers, allow, saved_blocks=None, on_change=None):
    """Move saved peer rows and reconcile live/config state without starting the interface."""
    saved_blocks = saved_blocks or {}
    path = Path(configuration.configPath).resolve()
    original = path.read_text()
    desired = original
    running = configuration.getStatus()
    from_table, to_table = configuration.peersTable, configuration.peersRestrictedTable
    if allow:
        from_table, to_table = to_table, from_table
    changed = {}
    undo = []
    written = False
    try:
        with configuration.engine.begin() as connection:
            for public_key in dict.fromkeys(peers):
                if not isinstance(public_key, str) or len(public_key) != 44 or not CheckPeerKey(public_key):
                    raise ValueError("Invalid peer key.")
                predicate = from_table.c.id == public_key
                row = connection.execute(from_table.select().where(predicate)).mappings().one_or_none()
                if row is None:
                    continue
                block = peer_block(desired, public_key)
                previous = block[2] if block else None
                if allow:
                    replacement = saved_blocks.get(public_key) or previous or default_block(row)
                    if block is None:
                        desired = append_block(desired, replacement)
                else:
                    replacement = None
                    if block is not None:
                        desired = desired[:block[0]] + desired[block[1]:]
                values = dict(row)
                values["status"] = "stopped"
                if allow:
                    for direction in ("receive", "sent", "data"):
                        values[f"cumu_{direction}"] = (row[f"cumu_{direction}"] or 0) + (row[f"total_{direction}"] or 0)
                        values[f"total_{direction}"] = 0
                existing = connection.scalar(to_table.select().with_only_columns(to_table.c.id).where(to_table.c.id == public_key))
                if existing:
                    connection.execute(to_table.update().where(to_table.c.id == public_key).values(**values))
                else:
                    connection.execute(to_table.insert().values(**values))
                connection.execute(from_table.delete().where(predicate))
                if running:
                    restore = previous or (default_block(row) if not allow else None)
                    apply_peer(configuration, public_key, replacement)
                    undo.append((public_key, restore))
                changed[public_key] = previous or (default_block(row) if not allow else None)
            if on_change and changed:
                on_change(connection, changed)
            if desired != original:
                write_config(path, desired)
                written = True
    except Exception:
        if written:
            try:
                write_config(path, original)
            except Exception:
                LOGGER.exception("Could not restore the WireGuard configuration file")
        for public_key, block in reversed(undo):
            try:
                apply_peer(configuration, public_key, block)
            except Exception:
                LOGGER.exception("Could not restore WireGuard peer access")
        raise
    if changed:
        configuration.getRestrictedPeers()
        configuration.getPeers()
    return changed
