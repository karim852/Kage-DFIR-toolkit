"""Dead-disk triage: E01, VMDK, VHD/VHDX, QCOW2 and raw images.

A disk image cannot be asked anything — no `netstat`, no `Get-LocalUser`. What
it does hold is everything Windows wrote down: the event logs, the registry
hives, the files. This module opens the image read-only, finds the Windows
volume, pulls out what the rest of the chain already knows how to analyse, and
reconstructs the system context from the registry instead of from live
commands.

The heavy lifting is done by dissect (Fox-IT), a pure-Python forensic
framework: it reads the container formats, the partition tables, NTFS and the
registry without mounting anything and without native dependencies.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import struct
import zlib
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath
from typing import Callable

SUPPORTED_SUFFIXES = {
    ".e01": "EnCase (EWF)", ".s01": "SMART (EWF)",
    ".vmdk": "VMware VMDK", ".vhd": "Hyper-V VHD", ".vhdx": "Hyper-V VHDX",
    ".qcow2": "QEMU QCOW2", ".vdi": "VirtualBox VDI",
    ".raw": "raw", ".dd": "raw", ".img": "raw", ".bin": "raw", ".001": "raw (split)",
}

# Executable content worth handing to THOR. Documents are left out on purpose:
# they would dominate the size budget for little YARA value.
EXECUTABLE_SUFFIXES = {
    ".exe", ".dll", ".scr", ".sys", ".com", ".cpl", ".msi", ".jar",
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".hta", ".lnk",
}

# Where droppers, staging scripts and user-launched payloads actually land.
HOT_LOCATIONS = (
    "Users/*/Downloads", "Users/*/Desktop", "Users/*/Documents",
    "Users/*/AppData/Local/Temp", "Users/*/AppData/Roaming",
    "Users/Public", "ProgramData", "Windows/Temp", "PerfLogs",
)

MAX_FILE_BYTES = 50 * 1024 * 1024
MAX_FILES = 5000
MAX_DEPTH = 6

Progress = Callable[[str, str], None]


class ImageError(Exception):
    """A problem with the image itself, worded for the analyst."""


def available() -> bool:
    try:
        import dissect.target  # noqa: F401
    except ImportError:
        return False
    return True


def describe_format(path: Path) -> str:
    suffix = path.suffix.lower()
    # Any segment opens the whole set, not only the first one.
    if re.fullmatch(r"\.s\d\d", suffix):
        suffix = ".s01"
    elif suffix not in SUPPORTED_SUFFIXES and _ewf_number(path):
        suffix = ".e01"          # .E02 … .E99, .EAA …
    elif re.fullmatch(r"\.\d{3}", suffix):
        suffix = ".001"
    return SUPPORTED_SUFFIXES.get(suffix, "unrecognised extension")


def _cause(exc: BaseException) -> str:
    """dissect wraps the useful message: "Failed to load target" says nothing,
    what it was raised from does."""
    while exc.__cause__ is not None or exc.__context__ is not None:
        exc = exc.__cause__ or exc.__context__
    text = str(exc) or type(exc).__name__
    if text.startswith("Failed to load EWF") or isinstance(exc, EOFError):
        return "not a valid image of this format, or a damaged one"
    return text


def _repair_ewf_reader() -> None:
    """What dissect (3.13) lacks for E01 and S01 files.

    Damage: every block carries a checksum, which was never compared, and a
    block that no longer decompressed hid whatever it held. Damaged blocks are
    now counted, and unreadable ones replaced by zeros as EnCase does, so the
    files around them are still recovered.

    Neighbours: on Windows, "PC.txt" next to "PC.E01" was taken for one more
    segment and the image did not open.

    And two details of SMART .s01 files, none of which opened:

    - the data sits inside the table section, whose end is taken 76 bytes too
      early: the next section's position gives the true one;
    - the "next" section that closes a segment points past the end of the file
      instead of at itself, and the reader followed it.
    """
    try:
        from dissect.evidence.ewf import ewf as reader

        original = reader.TableSection.__init__
        if getattr(original, "_kage", False):
            return

        def __init__(self, segment, section):
            original(self, segment, section)
            if section.next > section.offset:
                section.size = section.next - section.offset
            read, ewf, damaged = self.read_chunk, segment.ewf, {}
            sound = bytearray(self.num_entries)     # one byte a block: disks have millions
            ewf.kage_damaged = getattr(ewf, "kage_damaged", set())
            ewf.kage_touched = getattr(ewf, "kage_touched", set())

            def read_chunk(chunk: int) -> bytes:
                if sound[chunk]:
                    return read(chunk)
                if chunk not in damaged:
                    try:
                        data = read(chunk)
                    except zlib.error:
                        data = b"\0" * (segment.volume.sector_count * segment.volume.sector_size)
                        damaged[chunk] = data
                    else:
                        entry = self.entries[chunk]
                        bad = False
                        if not entry >> 31:      # stored plain: Adler-32 follows the data
                            segment.fh.seek(self.base_offset + (entry & 0x7FFFFFFF) + len(data))
                            stored = segment.fh.read(4)
                            bad = len(stored) == 4 and \
                                struct.unpack("<I", stored)[0] != zlib.adler32(data)
                        if not bad:
                            sound[chunk] = 1
                            return data
                        damaged[chunk] = data
                data = damaged[chunk]
                where = (id(segment.fh), section.offset, chunk)
                ewf.kage_damaged.add(where)
                ewf.kage_touched.add(where)
                return data

            self.read_chunk = read_chunk

        describe = reader.SectionDescriptor.__init__

        def descriptor(self, fh):
            describe(self, fh)
            if self.type == b"next":
                self.next = self.offset

        __init__._kage = True
        reader.TableSection.__init__ = __init__
        reader.SectionDescriptor.__init__ = descriptor

        from dissect.target.containers import ewf as container

        container.find_files = segment_files
    except (ImportError, AttributeError):   # another layout of the library
        pass


def segment_files(path: Path) -> list[Path]:
    """Every file of a split image, in order. One file otherwise."""
    path = Path(path)
    suffix = path.suffix.lower()
    if re.fullmatch(r"\.\d{3}", suffix):
        found = [p for p in path.parent.iterdir()
                 if p.stem == path.stem and re.fullmatch(r"\.\d{3}", p.suffix)]
        return sorted(found, key=lambda p: int(p.suffix[1:]))
    if _ewf_number(path):
        # E01…E99, then EAA…; the content decides, "PC.exe" has the shape too.
        found = [p for p in path.parent.iterdir()
                 if p.stem == path.stem and re.fullmatch(r"\.[e-z]([0-9]{2}|[a-z]{2})", p.suffix.lower())
                 and _ewf_number(p)]
        return sorted(found, key=_ewf_number) or [path]
    return [path]


def _ewf_number(path: Path) -> int:
    """Segment number written in an EWF file, 0 when it is not one."""
    try:
        with open(path, "rb") as handle:
            head = handle.read(13)
    except OSError:
        return 0
    if len(head) < 13 or head[:3] not in (b"EVF", b"LVF"):
        return 0
    return struct.unpack_from("<H", head, 9)[0]


# Reading a whole disk back takes about as long as acquiring it. Up to this
# size it is done every time; above, only the blocks Kage reads are checked.
FULL_CHECK_BYTES = 4 * 1024 ** 3


def _ewf_disk(target):
    for disk in _safe(lambda: list(target.disks), []):
        if hasattr(getattr(disk, "ewf", None), "kage_damaged"):
            return disk
    return None


def damaged_blocks(target) -> int:
    """Blocks of an E01 or S01 found damaged among those read so far."""
    disk = _ewf_disk(target)
    return len(disk.ewf.kage_damaged) if disk else 0


def acquisition_check(target, path: Path) -> dict:
    """Compare the disk with the MD5 written in the image when it was acquired."""
    disk = _ewf_disk(target)
    stored = _ewf_stored_md5(segment_files(path)[-1]) if disk else ""
    if not stored:
        return {}
    if disk.ewf.size > FULL_CHECK_BYTES:
        return {"md5": stored, "check": "not compared (large disk): use ewfverify or FTK Imager"}
    digest = hashlib.md5(usedforsecurity=False)
    stream = disk.ewf.open()
    while block := stream.read(4 * 1024 * 1024):
        digest.update(block)
    return {"md5": stored, "check": "match" if digest.hexdigest() == stored else "MISMATCH"}


def _ewf_stored_md5(path: Path) -> str:
    """MD5 kept in the "hash" section of the last segment, "" without one."""
    try:
        with open(path, "rb") as handle:
            offset = 13
            while True:
                handle.seek(offset)
                raw = handle.read(76)
                if len(raw) < 76:
                    return ""
                kind = raw[:16].rstrip(b"\0")
                if kind == b"hash":
                    return handle.read(16).hex()
                following = struct.unpack_from("<Q", raw, 16)[0]
                if following <= offset:
                    return ""
                offset = following
    except OSError:
        return ""


def _ewf_last_section(path: Path) -> str:
    """Type of the section that closes the file, "" when it is cut short."""
    size = path.stat().st_size
    with open(path, "rb") as handle:
        offset = 13
        while True:
            handle.seek(offset)
            raw = handle.read(76)
            if len(raw) < 76:
                return ""
            kind = raw[:16].rstrip(b"\0").decode("latin-1")
            following = struct.unpack_from("<Q", raw, 16)[0]
            if kind in ("done", "next"):
                return kind
            if following <= offset or following >= size:
                return ""
            offset = following


def find_gaps(path: Path) -> list[str]:
    """What is missing from an image, in words. Empty when it is whole.

    dissect opens an incomplete set without a word: with the last segment of
    an E01 gone, the chain ended in green with part of the events missing.
    """
    files = segment_files(path)
    problems: list[str] = []
    if _ewf_number(files[0]):
        numbers = [_ewf_number(p) for p in files]
        absent = sorted(set(range(1, max(numbers) + 1)) - set(numbers))
        if absent:
            problems.append(f"segment(s) {', '.join(map(str, absent))} missing "
                            f"out of at least {max(numbers)}")
        for item in files:
            closing = _ewf_last_section(item)
            if not closing:
                problems.append(f"{item.name} is cut short")
            elif closing == "next" and item is files[-1]:
                problems.append(f"the set continues after {item.name}, but no later "
                                "segment is in the folder")
    elif len(files) > 1 or re.fullmatch(r"\.\d{3}", Path(path).suffix):
        numbers = [int(p.suffix[1:]) for p in files]
        first = min(numbers[0], 1)
        absent = sorted(set(range(first, numbers[-1] + 1)) - set(numbers))
        if absent:
            problems.append(f"part(s) {', '.join(f'.{n:03d}' for n in absent)} missing")
    return problems


def disk_shortfall(target) -> str:
    """Partitions reaching past the end of the disk: the file was cut, or the
    last parts of a split image are absent."""
    for disk in _safe(lambda: list(target.disks), []):
        size = getattr(disk, "size", None)
        # A bare volume (no partition table) starts with its own boot sector.
        head = _safe(lambda d=disk: (d.seek(0), d.read(512))[1], b"")
        if not size or len(head) < 512 or head[510:512] != b"\x55\xaa" or head[3:7] == b"NTFS":
            continue
        for index in range(4):
            kind = head[0x1BE + 16 * index + 4]
            start, count = struct.unpack_from("<II", head, 0x1BE + 16 * index + 8)
            # 0xEE is GPT's protective entry, often larger than the disk.
            if kind and kind != 0xEE and (start + count) * 512 > size:
                return (f"a partition ends at {(start + count) * 512 // 1024 ** 2} MB but the "
                        f"image stops at {size // 1024 ** 2} MB")
    return ""


def open_image(path: Path):
    """Open the image read-only and make sure it holds a Windows system."""
    if not available():
        raise ImageError("Disk image support needs the dissect package: "
                         "pip install dissect.target")
    path = Path(path)
    if not path.exists():
        raise ImageError(f"Image not found: {path}")
    if path.is_dir():
        raise ImageError(f"{path} is a folder — point to the image file itself "
                         "(the .E01, .vmdk, .vhdx or raw file).")

    if path.stat().st_size == 0:
        raise ImageError(f"{path.name} is empty (0 bytes).")
    with open(path, "rb") as handle:
        magic = handle.read(8)
    if magic.startswith((b"EVF2", b"LEF2")):
        raise ImageError(
            f"{path.name} is in the EnCase 7 Ex01 format, which cannot be read here. "
            "Export it as E01 from EnCase or FTK Imager, then use that file.")

    if re.fullmatch(r"\.[es]\d\d", path.suffix.lower()) and magic[:3] not in (b"EVF", b"LVF"):
        raise ImageError(f"{path.name} is not a valid image of this format, or a damaged one.")

    from dissect.target import Target

    _repair_ewf_reader()
    first = segment_files(path)[0]

    # dissect reports every plugin it cannot load at WARNING; on an image
    # that is mostly noise about artefacts the disk simply does not have.
    logging.getLogger("dissect").setLevel(logging.ERROR)
    try:
        target = Target.open(str(first))
    except Exception as exc:  # noqa: BLE001 — dissect raises many types
        gaps = find_gaps(path)
        raise ImageError(f"Could not open {path.name}: "
                         + ("; ".join(gaps) + ". " if gaps else "") + _cause(exc)[:300]) from exc

    if (target.os or "").lower() != "windows":
        gaps = find_gaps(path) + [g for g in (disk_shortfall(target),) if g]
        if gaps:
            raise ImageError(f"{path.name} is INCOMPLETE: {'; '.join(gaps)}. No Windows "
                             "installation can be read from what is there.")
        raise ImageError(
            f"No Windows installation found in {path.name} "
            f"(detected: {target.os or 'nothing'}). Check that the image "
            "contains the system volume, not only a data partition."
        )
    return target


def _safe(callable_, default=None):
    try:
        value = callable_()
    except Exception:  # noqa: BLE001
        return default
    return default if value is None else value


def _iso(value) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).isoformat()
    return str(value)


def _unix_time(seconds: float) -> str:
    """Windows refuses fromtimestamp() before 1970, and a file without a date
    (0 in NTFS is the year 1601) ended the whole extraction there."""
    try:
        return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=seconds)).isoformat()
    except (OverflowError, ValueError):
        return ""


def _filetime(raw: bytes, offset: int) -> str:
    if len(raw) < offset + 8:
        return ""
    ticks = struct.unpack_from("<Q", raw, offset)[0]
    if ticks in (0, 0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
        return ""
    try:
        moment = datetime.fromtimestamp(ticks / 10_000_000 - 11644473600, timezone.utc)
    except (OverflowError, OSError, ValueError):
        return ""
    return moment.isoformat()


def _reg_value(target, key: str, name: str):
    return _safe(lambda: target.registry.value(key, name).value)


# =========================================================================
# Identity
# =========================================================================
CURRENT_VERSION = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"


def describe_host(target, image: Path) -> dict:
    """The same fields `systeminfo` gives on a live host, read from the hives."""
    build = _reg_value(target, CURRENT_VERSION, "CurrentBuild") or ""
    display = _reg_value(target, CURRENT_VERSION, "DisplayVersion") or ""
    product = _reg_value(target, CURRENT_VERSION, "ProductName") or ""
    major = _reg_value(target, CURRENT_VERSION, "CurrentMajorVersionNumber")
    minor = _reg_value(target, CURRENT_VERSION, "CurrentMinorVersionNumber")
    version = f"{major}.{minor}.{build}" if major is not None else str(build)

    domain = (_reg_value(target, r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
                         "Domain")
              or _reg_value(target, r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
                            "NV Domain") or "")
    timezone_name = _reg_value(target, r"HKLM\SYSTEM\CurrentControlSet\Control"
                                       r"\TimeZoneInformation", "TimeZoneKeyName") or ""

    return {
        "hostname": _safe(lambda: target.hostname, "") or "",
        "os_name": product,
        "os_version": f"{version}{' (' + display + ')' if display else ''}",
        "install_date": _iso(_safe(lambda: target.install_date)),
        "boot_time": "",
        "manufacturer": "",
        "model": f"Disk image · {describe_format(image)}",
        "domain": domain or "WORKGROUP",
        "logon_server": "",
        "timezone": timezone_name,
        "hotfix_count": "",
    }


# =========================================================================
# Accounts, read straight from the SAM hive
# =========================================================================
SAM_ACCOUNT = r"HKLM\SAM\SAM\Domains\Account"
ADMINISTRATORS_ALIAS = r"HKLM\SAM\SAM\Domains\Builtin\Aliases\00000220"


def _parse_sid(raw: bytes, offset: int) -> tuple[str, int]:
    revision, count = raw[offset], raw[offset + 1]
    authority = int.from_bytes(raw[offset + 2:offset + 8], "big")
    subs = struct.unpack_from(f"<{count}I", raw, offset + 8)
    return f"S-{revision}-{authority}" + "".join(f"-{s}" for s in subs), 8 + 4 * count


def machine_sid(target) -> str:
    """The machine SID closes the account domain's V value."""
    raw = _reg_value(target, SAM_ACCOUNT, "V")
    if not isinstance(raw, bytes) or len(raw) < 12:
        return ""
    parts = struct.unpack_from("<III", raw, len(raw) - 12)
    if not any(parts):
        return ""
    return "S-1-5-21-" + "-".join(str(p) for p in parts)


def _administrator_sids(target) -> list[str]:
    raw = _reg_value(target, ADMINISTRATORS_ALIAS, "C")
    if not isinstance(raw, bytes) or len(raw) < 0x34:
        return []
    offset = struct.unpack_from("<I", raw, 0x28)[0] + 0x34
    count = struct.unpack_from("<I", raw, 0x30)[0]
    members = []
    for _ in range(min(count, 512)):
        if offset + 8 > len(raw):
            break
        try:
            sid, length = _parse_sid(raw, offset)
        except (IndexError, struct.error):
            break
        members.append(sid)
        offset += length
    return members


# Domain groups commonly nested into the local Administrators group.
WELL_KNOWN_DOMAIN_RIDS = {
    512: "Domain Admins", 513: "Domain Users", 518: "Schema Admins",
    519: "Enterprise Admins", 520: "Group Policy Creator Owners",
}


def read_accounts(target) -> list[dict]:
    """Local accounts with the same shape as the live `parse_users`."""
    machine = machine_sid(target)
    admin_sids = _administrator_sids(target)
    admin_rids = {int(sid.rsplit("-", 1)[1]) for sid in admin_sids
                  if machine and sid.startswith(machine + "-")}

    names = _safe(lambda: target.registry.key(SAM_ACCOUNT + r"\Users\Names"))
    accounts: list[dict] = []
    for entry in (_safe(lambda: list(names.subkeys()), []) if names else []):
        values = _safe(lambda: list(entry.values()), [])
        if not values:
            continue
        rid = int(values[0].type)
        f_value = _reg_value(target, SAM_ACCOUNT + rf"\Users\{rid:08X}", "F") or b""
        flags_word = struct.unpack_from("<H", f_value, 0x38)[0] if len(f_value) >= 0x3A else 0
        disabled = bool(flags_word & 0x0001)
        last_logon = _filetime(f_value, 0x08)
        password_set = _filetime(f_value, 0x18)

        account = {
            "name": entry.name,
            "enabled": not disabled,
            "admin": rid in admin_rids,
            "last_logon": last_logon,
            "created": password_set,
            "sid": f"{machine}-{rid}" if machine else f"RID {rid}",
            "description": "",
            "flags": [],
        }
        if rid == 500:
            account["flags"].append("built-in administrator account")
        if account["admin"] and rid != 500:
            account["flags"].append("member of the Administrators group")
        if rid == 501 and not disabled:
            account["flags"].append("Guest account enabled")
        if not last_logon:
            account["flags"].append("never logged on")
        accounts.append(account)

    known = {a["sid"] for a in accounts}
    for sid in admin_sids:
        if sid in known or (machine and sid.startswith(machine + "-")):
            continue
        rid = int(sid.rsplit("-", 1)[1]) if sid.rsplit("-", 1)[-1].isdigit() else 0
        label = WELL_KNOWN_DOMAIN_RIDS.get(rid) if sid.startswith("S-1-5-21-") else None
        accounts.append({
            "name": label or sid, "enabled": None, "admin": True, "last_logon": "",
            "created": "", "sid": sid, "description": "",
            "flags": ["non-local administrator (domain)"],
        })

    accounts.sort(key=lambda a: (not a["admin"], a["name"].lower()))
    return accounts


# =========================================================================
# Persistence: what starts on its own
# =========================================================================
SUSPICIOUS_LOCATION = re.compile(
    r"\\(users\\public|programdata|windows\\temp|appdata\\local\\temp|"
    r"appdata\\roaming|perflogs|temp)\\|\\downloads\\",
    re.I,
)
SCRIPT_HOSTS = re.compile(
    r"(powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin)\.exe",
    re.I,
)
SYSTEM_PATH = re.compile(
    r"^(\"?)(%?systemroot%?|%windir%|c:\\windows|\\systemroot|system32|"
    r"c:\\program files)", re.I,
)


def _assess_command(command: str) -> list[str]:
    reasons = []
    if SUSPICIOUS_LOCATION.search(command):
        reasons.append("runs from a user-writable location")
    if SCRIPT_HOSTS.search(command):
        reasons.append("launches a script host or LOLBin")
    return reasons


def read_autoruns(target) -> list[dict]:
    """Run keys and auto-start services, flagged when they look planted."""
    entries: list[dict] = []

    for record in _safe(lambda: list(target.runkeys()), []):
        command = str(getattr(record, "command", "") or "")
        command = re.sub(r"^\(executable='(.*?)', args=\[(.*)\]\)$",
                         lambda m: m.group(1) + (" " + m.group(2).replace("'", "")
                                                 .replace(", ", " ") if m.group(2) else ""),
                         command)
        reasons = _assess_command(command)
        entries.append({
            "kind": "run key", "name": str(record.name), "command": command,
            "location": str(getattr(record, "key", "")),
            "user": str(getattr(record, "username", "") or ""),
            "flags": reasons, "risk": "high" if reasons else "normal",
        })

    for record in _safe(lambda: list(target.services()), []):
        start = str(getattr(record, "start", ""))
        image = str(getattr(record, "imagepath", "") or "")
        if "auto" not in start.lower() or not image:
            continue
        reasons = _assess_command(image)
        if not reasons and SYSTEM_PATH.search(image.strip()):
            continue
        if not reasons:
            reasons.append("auto-start service outside Windows and Program Files")
        entries.append({
            "kind": "service", "name": str(record.name), "command": image,
            "location": str(getattr(record, "displayname", "") or ""),
            "user": "", "flags": reasons, "risk": "high" if len(reasons) > 1
            or "user-writable" in reasons[0] else "medium",
        })

    order = {"high": 0, "medium": 1, "normal": 2}
    entries.sort(key=lambda e: (order[e["risk"]], e["kind"], e["name"].lower()))
    return entries


# =========================================================================
# Disk root
# =========================================================================
def root_listing(target) -> list[dict]:
    """Entries at the root of the system volume, with their NTFS birth time."""
    root = target.fs.path("sysvol/")
    listing = []
    for child in _safe(lambda: list(root.iterdir()), []):
        stat = _safe(lambda c=child: c.lstat())
        born = getattr(stat, "st_birthtime", None) or getattr(stat, "st_ctime", None)
        listing.append({
            "name": child.name,
            "is_dir": _safe(child.is_dir, False),
            "created": float(born) if born else None,
        })
    return listing


# =========================================================================
# Extraction
# =========================================================================
def _sha256_stream(handle) -> tuple[str, int]:
    digest, size = hashlib.sha256(), 0
    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
        digest.update(chunk)
        size += len(chunk)
    return digest.hexdigest(), size


def _copy(source, destination: Path) -> tuple[str, int]:
    destination.parent.mkdir(parents=True, exist_ok=True)
    digest, size = hashlib.sha256(), 0
    with source.open("rb") as reader, open(destination, "wb") as writer:
        for chunk in iter(lambda: reader.read(1024 * 1024), b""):
            writer.write(chunk)
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def _relative(path) -> str:
    text = str(path).replace("\\", "/")
    for prefix in ("sysvol/", "/sysvol/"):
        if text.lower().startswith(prefix):
            text = text[len(prefix):]
    return text.lstrip("/")


def _windows_path(relative: str) -> str:
    return "C:\\" + relative.replace("/", "\\")


def _walk(path, depth: int = 0):
    if depth > MAX_DEPTH:
        return
    for child in _safe(lambda: list(path.iterdir()), []):
        if _safe(child.is_symlink, False):
            continue
        if _safe(child.is_dir, False):
            yield from _walk(child, depth + 1)
        elif _safe(child.is_file, False):
            yield child


def _expand(target, pattern: str):
    parts = PurePosixPath(pattern).parts
    paths = [target.fs.path("sysvol")]
    for part in parts:
        nxt = []
        for base in paths:
            if part == "*":
                nxt.extend(c for c in _safe(lambda b=base: list(b.iterdir()), [])
                           if _safe(c.is_dir, False))
            else:
                match = next((c for c in _safe(lambda b=base: list(b.iterdir()), [])
                              if c.name.lower() == part.lower()), None)
                if match is not None:
                    nxt.append(match)
        paths = nxt
    return paths


class Interrupted(Exception):
    """The analyst pressed Stop during the extraction."""


def extract(target, destination: Path, files_budget_mb: int = 1024,
            extra_roots: list[str] | None = None,
            progress: Progress | None = None,
            stopped: Callable[[], bool] = lambda: False) -> dict:
    """Pull logs, hives and executable content out of the image.

    Returns a manifest: every extracted file with its path in the image, its
    size and its SHA-256, so the extraction itself can be verified later.
    """
    say = progress or (lambda message, level="info": None)
    destination.mkdir(parents=True, exist_ok=True)
    manifest: list[dict] = []
    counts = {"logs": 0, "hives": 0, "prefetch": 0, "mft": 0, "files": 0, "skipped": 0,
              "failed": 0, "incomplete": 0}

    ewf = getattr(_ewf_disk(target), "ewf", None)

    def take(source, relative_dest: str, category: str) -> bool:
        """Copy one file. One that cannot be copied is recorded and skipped: a
        bad sector, a name Windows refuses, or the antivirus blocking a sample
        used to end the whole extraction."""
        if stopped():
            raise Interrupted
        if ewf is not None:
            ewf.kage_touched.clear()
        try:
            digest, size = _copy(source, destination / relative_dest)
        except Exception as exc:  # noqa: BLE001 — dissect raises many types
            counts["failed"] += 1
            _safe(lambda: (destination / relative_dest).unlink(missing_ok=True))
            reason = f"{type(exc).__name__}: {exc}"[:200]
            manifest.append({"category": category,
                             "image_path": _windows_path(_relative(source)),
                             "extracted_to": "", "size": 0, "sha256": "",
                             "modified": "", "error": reason})
            say(f"Not extracted: {_windows_path(_relative(source))} — {reason}", "warn")
            return False
        stat = _safe(source.lstat)
        expected = getattr(stat, "st_size", None)
        partial = expected is not None and size < expected
        blocks = len(ewf.kage_touched) if ewf is not None else 0
        if partial or blocks:
            counts["incomplete"] += 1
        fault = (f"incomplete: {size} of {expected} bytes" if partial else
                 f"damaged: {blocks} block(s) of the image under this file" if blocks else "")
        manifest.append({
            **({"error": fault} if fault else {}),
            "category": category,
            "image_path": _windows_path(_relative(source)),
            "extracted_to": relative_dest.replace("\\", "/"),
            "size": size,
            "sha256": digest,
            "modified": _unix_time(stat.st_mtime) if stat else "",
        })
        return True

    # -- event logs: what Hayabusa needs
    logs = target.fs.path("sysvol/Windows/System32/winevt/Logs")
    for evtx in sorted(_safe(lambda: list(logs.iterdir()), []), key=lambda p: p.name.lower()):
        if evtx.name.lower().endswith(".evtx") and _safe(evtx.is_file, False):
            counts["logs"] += take(evtx, f"Logs/{evtx.name}", "event log")
    say(f"{counts['logs']} event log(s) extracted.", "ok" if counts["logs"] else "warn")

    # -- registry: system hives, then one NTUSER.DAT per profile
    config = target.fs.path("sysvol/Windows/System32/config")
    for hive in ("SYSTEM", "SOFTWARE", "SAM", "SECURITY", "DEFAULT"):
        source = config.joinpath(hive)
        if _safe(source.is_file, False):
            counts["hives"] += take(source, f"Registry/{hive}", "registry hive")
    amcache = target.fs.path("sysvol/Windows/AppCompat/Programs/Amcache.hve")
    if _safe(amcache.is_file, False):
        counts["hives"] += take(amcache, "Registry/Amcache.hve", "registry hive")
    for profile in _expand(target, "Users/*"):
        ntuser = profile.joinpath("NTUSER.DAT")
        if _safe(ntuser.is_file, False):
            counts["hives"] += take(ntuser, f"Registry/Users/{profile.name}/NTUSER.DAT",
                                    "registry hive")
    say(f"{counts['hives']} registry hive(s) extracted.", "ok")

    # -- the file table: every file there is, or was
    table = target.fs.path("sysvol/$MFT")
    if _safe(table.exists, False):
        counts["mft"] = int(take(table, "MFT/$MFT", "file table"))
        say(f"$MFT extracted ({manifest[-1]['size'] / 1024 ** 2:.1f} MB)." if counts["mft"]
            else "$MFT not extracted.", "ok" if counts["mft"] else "warn")

    # -- prefetch: small, and proof of execution
    prefetch = target.fs.path("sysvol/Windows/Prefetch")
    for item in _safe(lambda: list(prefetch.iterdir()), []):
        if item.name.lower().endswith(".pf") and _safe(item.is_file, False):
            counts["prefetch"] += take(item, f"Prefetch/{item.name}", "prefetch")

    # -- executable content from where payloads land, for the YARA scan
    budget = max(0, files_budget_mb) * 1024 * 1024
    spent = 0
    seen: set[str] = set()
    patterns = list(HOT_LOCATIONS) + [r for r in (extra_roots or [])]
    for pattern in patterns:
        for base in _expand(target, pattern):
            for item in _walk(base):
                key = str(item).lower()
                if key in seen or PurePosixPath(item.name).suffix.lower() not in EXECUTABLE_SUFFIXES:
                    continue
                seen.add(key)
                size = getattr(_safe(item.lstat), "st_size", 0) or 0
                if (size > MAX_FILE_BYTES or spent + size > budget
                        or counts["files"] >= MAX_FILES):
                    counts["skipped"] += 1
                    continue
                if take(item, f"Files/{_relative(item)}", "file"):
                    counts["files"] += 1
                    spent += size
    say(f"{counts['files']} executable file(s) extracted for the YARA scan "
        f"({spent // 1024} KB)"
        + (f", {counts['skipped']} skipped over the size budget." if counts["skipped"] else "."),
        "ok" if counts["files"] else "info")

    return {"counts": counts, "bytes": spent, "manifest": manifest}


def image_fingerprint(path: Path, full: bool = False) -> dict:
    """Identify the image container without necessarily hashing all of it.

    A full SHA-256 of a 500 GB image takes most of an hour, so by default only
    the size and the hash of the first segment's first 64 MB are recorded —
    enough to tell two images apart. EWF images carry their own acquisition
    hash; `ewfverify` is the right tool to check it.
    """
    path = Path(path)
    stat = path.stat()
    with open(path, "rb") as handle:
        if full:
            digest, read = _sha256_stream(handle)
        else:
            sample = handle.read(64 * 1024 * 1024)
            digest, read = hashlib.sha256(sample).hexdigest(), len(sample)
    segments = [p.name for p in segment_files(path)]
    return {
        "path": str(path),
        "format": describe_format(path),
        "size": stat.st_size,
        "segments": segments or [path.name],
        "sha256": digest,
        "sha256_scope": "full file" if full or read == stat.st_size
        else f"first {read // (1024 * 1024)} MB",
        # Named in the manifest and the report when the image is not whole.
        "missing": find_gaps(path),
    }


def write_manifest(result: dict, fingerprint: dict, host: dict, destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps({
        "image": fingerprint,
        "host": host,
        "counts": result["counts"],
        "files": result["manifest"],
    }, indent=2), encoding="utf-8")
    return destination
