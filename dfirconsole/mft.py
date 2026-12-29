"""The master file table: one record per file that is, or was, on the disk.

`$MFT` answers what event logs cannot: which files existed, when they were
really created, and what was deleted since. This module reads the raw file
(from a CyLR archive, a disk image, or any other tool), writes the whole table
to a CSV, and picks out what deserves a look.

Records are read as they come, never held in memory all at once: a table of
several million entries is ordinary on a file server.
"""

from __future__ import annotations

import csv
import re
import struct
from bisect import bisect_left
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterator

ROOT_RECORD = 5
IN_USE, DIRECTORY = 1, 2
STANDARD_INFORMATION, FILE_NAME, DATA = 0x10, 0x30, 0x80
ATTRIBUTES_END = 0xFFFFFFFF
RECORD_MASK = 0xFFFFFFFFFFFF
DOS_NAMESPACE = 2
SECOND = 10_000_000          # FILETIME counts 100 ns
UNIX_EPOCH = 11_644_473_600  # seconds between 1601 and 1970
MAX_FINDINGS = 2000
UNKNOWN_FOLDER = "(unknown folder)"

COLUMNS = ["Record", "Sequence", "State", "Type", "Path", "OtherPaths", "Size", "Links",
           "Created", "Modified", "RecordChanged", "Accessed",
           "NameCreated", "NameModified", "NameRecordChanged", "NameAccessed",
           "Streams", "DownloadedFrom"]

Progress = Callable[[str], None]


class MftError(Exception):
    """The file is not a usable $MFT: message shown to the analyst as-is."""


class Interrupted(Exception):
    """The analyst pressed Stop."""


# =========================================================================
# Reading
# =========================================================================
_seconds: dict[int, str] = {}


def filetime(value: int) -> str:
    """ISO text with the seven decimals NTFS stores: "…:00.0000000" is itself
    a sign that a tool wrote the date."""
    if value <= 0:
        return ""
    second, fraction = divmod(value, SECOND)
    text = _seconds.get(second)
    if text is None:
        try:
            text = (datetime(1601, 1, 1) + timedelta(seconds=second)).strftime("%Y-%m-%dT%H:%M:%S")
        except OverflowError:
            return ""
        if len(text) < 19:       # years before 1000 come out unpadded on Linux
            text = text.zfill(19)
        if len(_seconds) > 500_000:
            _seconds.clear()
        _seconds[second] = text
    return f"{text}.{fraction:07d}Z"


def _record_size(head: bytes) -> int:
    if head[:4] != b"FILE":
        raise MftError("This is not an $MFT: it does not start with a file record. "
                       "It must be the raw $MFT, not a CSV or an archive.")
    size = struct.unpack_from("<I", head, 28)[0]
    if size not in (1024, 2048, 4096):
        raise MftError(f"Unexpected record size in this $MFT: {size} bytes.")
    return size


def _records(path: Path, stopped: Callable[[], bool]) -> Iterator[tuple[int, bytearray]]:
    """(number, record) for every record that holds something."""
    with open(path, "rb") as handle:
        size = _record_size(handle.read(48).ljust(48, b"\0"))
        handle.seek(0)
        number = 0
        while block := handle.read(size * 4096):
            if stopped():
                raise Interrupted
            for start in range(0, len(block) - size + 1, size):
                if block[start:start + 4] == b"FILE":
                    record = bytearray(block[start:start + size])
                    if _fix_up(record):
                        yield number, record
                number += 1


def _fix_up(record: bytearray) -> bool:
    """Put back the last two bytes of each sector, which NTFS replaces by a
    counter to notice half-written records."""
    offset, count = struct.unpack_from("<HH", record, 4)
    if count < 2 or offset + 2 * count > len(record):
        return False
    for index in range(1, count):
        end = index * 512
        if end > len(record):
            break
        record[end - 2:end] = record[offset + 2 * index:offset + 2 * index + 2]
    return True


def _attributes(record: bytearray) -> Iterator[tuple[int, str, int, int, bytes | None, bool]]:
    """(type, name, size, first cluster, content when stored in the record,
    stored outside)."""
    offset = struct.unpack_from("<H", record, 20)[0]
    end = len(record)
    while offset + 24 <= end:
        kind, length = struct.unpack_from("<II", record, offset)
        if kind == ATTRIBUTES_END or length < 24 or offset + length > end:
            return
        outside, name_length, name_offset = struct.unpack_from("<BBH", record, offset + 8)
        name = ""
        if name_length:
            start = offset + name_offset
            name = record[start:start + 2 * name_length].decode("utf-16-le", "replace")
        if outside:
            if length >= 56:
                first = struct.unpack_from("<Q", record, offset + 16)[0]
                yield kind, name, struct.unpack_from("<Q", record, offset + 48)[0], first, None, True
        else:
            size, start = struct.unpack_from("<IH", record, offset + 16)
            content = bytes(record[offset + start:min(offset + start + size, offset + length)])
            yield kind, name, size, 0, content, False
        offset += length


class _Details:
    """What the attributes of one record say. A file with many attributes
    spreads over several records: `add` is then called for each."""

    __slots__ = ("times", "names", "size", "streams", "zone", "content")

    def __init__(self) -> None:
        self.times: tuple[int, int, int, int] | None = None
        self.names: list[tuple[int, int, str, tuple[int, int, int, int]]] = []
        self.size = 0
        self.content = b""      # small files live inside the table itself
        self.streams: list[tuple[str, int, bytes]] = []
        self.zone = ""

    def add(self, record: bytearray) -> None:
        for kind, name, size, first, content, _ in _attributes(record):
            if kind == STANDARD_INFORMATION and content and len(content) >= 32:
                created, modified, changed, accessed = struct.unpack_from("<4Q", content)
                self.times = (created, modified, changed, accessed)
            elif kind == FILE_NAME and content and len(content) >= 66:
                parent, created, modified, changed, accessed = struct.unpack_from("<5Q", content)
                length, namespace = content[64], content[65]
                self.names.append((parent, namespace,
                                   content[66:66 + 2 * length].decode("utf-16-le", "replace"),
                                   (created, modified, changed, accessed)))
            elif kind == DATA and not first:      # later pieces repeat no size
                if not name:
                    self.size, self.content = size, content or b""
                else:
                    self.streams.append((name, size, (content or b"")[:1024]))
                    if name.lower() == "zone.identifier":
                        self.zone = (content or b"").decode("utf-8", "replace")

    def best_name(self) -> tuple[int, int, str, tuple[int, int, int, int]] | None:
        long_names = [n for n in self.names if n[1] != DOS_NAMESPACE]
        return (long_names or self.names or [None])[0]


class _Folders:
    """Full paths, rebuilt from each folder's own parent."""

    def __init__(self, drive: str) -> None:
        self.drive = drive
        self.known: dict[int, tuple[int, bool, int, str]] = {}
        self._paths: dict[int, str] = {}

    def path(self, reference: int) -> str:
        chain: list[tuple[int, str]] = []
        base = None
        while base is None:
            base = self._paths.get(reference)
            if base is not None:
                break
            number, sequence = reference & RECORD_MASK, reference >> 48
            if number == ROOT_RECORD:
                base = self.drive
                break
            folder = self.known.get(number)
            # A record is numbered anew each time it is reused: another number
            # means the parent named here is gone. Deleting adds one by itself.
            if (folder is None or len(chain) > 255
                    or not (folder[0] == sequence
                            or (not folder[1] and folder[0] == (sequence + 1) & 0xFFFF))):
                base = f"{self.drive}\\{UNKNOWN_FOLDER}"
                break
            chain.append((reference, folder[3]))
            reference = folder[2]
        for own, name in reversed(chain):
            base = f"{base}\\{name}"
            self._paths[own] = base
        return base


def _clean(name: str) -> str:
    """Control characters would break the CSV line, and hide in a terminal."""
    return re.sub(r"[\x00-\x1f]", "\N{REPLACEMENT CHARACTER}", name)


# =========================================================================
# What deserves a look
# =========================================================================
PROGRAMS = {".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".msi", ".pif"}
SCRIPTS = {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
           ".hta", ".lnk", ".jar", ".py", ".reg"}
RUNNABLE = PROGRAMS | SCRIPTS
CARRIERS = {".iso", ".img", ".vhd", ".vhdx", ".zip", ".rar", ".7z", ".cab", ".one", ".docm",
            ".xlsm", ".xlsb", ".pptm", ".xll", ".chm"}
DOCUMENTS = {"doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "txt", "csv", "jpg", "jpeg",
             "png", "zip", "rtf", "sql", "mdb", "pst", "dwg", "vmdk", "vhdx", "bak"}

ODD_FOLDER = re.compile(
    r"^.:\\(?:[^\\]+$"                                    # at the root of the drive
    r"|Windows\\(?:Temp|Tasks|Fonts|Debug|Tracing)\\"
    r"|Users\\Public\\|PerfLogs\\|Temp\\"
    r"|ProgramData\\[^\\]+$"
    r"|\$Recycle\.Bin\\"
    r"|Users\\[^\\]+\\(?:[^\\]+$|AppData\\(?:Local\\Temp\\|Local\\[^\\]+$|Roaming\\[^\\]+$)"
    r"|(?:Music|Pictures|Videos|Contacts|Links|Favorites)\\)"
    r")", re.I)
# Present at the root of a healthy drive.
ROOT_FILES = re.compile(r"^.:\\(?:autoexec\.bat|config\.sys|io\.sys|msdos\.sys|ntdetect\.com|bootmgr"
                        r"|pagefile\.sys|hiberfil\.sys|swapfile\.sys)$", re.I)
# Installers unpack whole trees there: only what sits directly in it counts.
UNPACKED = re.compile(r"\\Temp\\[^\\]+\\", re.I)
LIBRARIES = {".dll", ".ocx", ".js", ".py", ".jar", ".reg", ".sys"}
# Windows' own store of components: dates there come from the packages.
SERVICING = re.compile(
    r"^.:\\(?:Windows\\(?:WinSxS|servicing|assembly|SoftwareDistribution|Installer|Microsoft\.NET"
    r"|System32\\(?:DriverStore|CatRoot|spool\\drivers)|SystemApps|InfusedApps|CbsTemp)\\"
    r"|Program Files\\WindowsApps\\|\$WINDOWS\.~BT\\|\$WinREAgent\\|Windows\.old\\"
    r"|\$GetCurrent\\|\$Extend\\|System Volume Information\\)", re.I)
SYSTEM_FOLDER = re.compile(r"^.:\\Windows\\(?:System32|SysWOW64|[^\\]+$)", re.I)

ATTACK_TOOLS = re.compile(
    r"^(?:mimikatz|mimilib|mimidrv|kiwi_|rubeus|seatbelt|bloodhound|azurehound"
    # By full name: SharpCompress, SharpZipLib or SharpVectors are honest libraries.
    r"|sharp(?:hound|dpapi|up|view|chrome|chromium|roast|wmi|exec|katz|secdump|shares|gpoabuse|ersist"
    r"|spray|edrchecker|sploit|rdp|sccm|token|sniper|laps|blackout|mapexec|allowedtoact)(?=[._-]|\d|$)"
    r"|lazagne|nanodump|safetykatz|winpeas|kerbrute|certify|whisker|crackmapexec|netexec|nxc"
    r"|secretsdump|gsecdump|pwdump|fgdump|wce(?:32|64)?\.|juicypotato|godpotato|sweetpotato"
    r"|roguepotato|badpotato|efspotato|printspoofer|powerview|powerup|powersploit|chisel"
    r"|invoke-(?:mimikatz|kerberoast|bloodhound|powershelltcp|sharp|rubeus|smbexec|wmiexec|psexec|thehash"
    r"|dcsync|inveigh|ninjacopy|reflectivepe|shellcode|dllinjection|tokenmanip|portscan|phant0m|sessiongopher"
    r"|obfuscation|allchecks|privesc|winenum|credentialinjection|userhunter|sharefinder|spray|domainpassword)"
    r"|ligolo|beacon[._]|meterpreter|inveigh|adexplorersnapshot|dumpert|pypykatz|snaffler)", re.I)
DUAL_USE_TOOLS = re.compile(
    r"^(?:psexec|psexesvc|paexec|procdump|nc(?:32|64)?\.exe|ncat\.exe|netcat|ngrok|plink\.exe"
    r"|adfind|rclone|advanced_ip_scanner|advanced_port_scanner|netscan\.exe|processhacker|pchunter"
    r"|megasync|frpc?\.exe|cloudflared)", re.I)

SAFE_STREAMS = re.compile(
    r"^(?:zone\.identifier|smartscreen|wofcompresseddata|encryptable|favicon|afp_.*|com\.apple\..*"
    r"|com\.dropbox\..*|ms-properties|oecustomproperty|win32app.*|\$.*|\x05.*|\u2663.*"
    r"|{[0-9a-f-]{36}}|cachedtiles|bdata|streamedfilestate|sm|agentactivationruntime.*"
    r"|ms-spolserver.*|raw|updated_.*)$", re.I)

WEB_SCRIPT = {".aspx", ".ashx", ".asmx", ".asp", ".php", ".jsp", ".jspx", ".cshtml", ".cer", ".asa",
              ".soap"}
WEB_ROOT = re.compile(
    r"\\(?:inetpub|wwwroot|htdocs|webapps|www|Web Server Extensions\\\d+\\TEMPLATE"
    r"|FrontEnd\\HttpProxy|ClientAccess)\\", re.I)
WEB_DROP = re.compile(r"\\(?:aspnet_client|owa\\auth|ecp\\auth|layouts|uploads?|images?|img|files?"
                      r"|temp|css|js|fonts?)\\[^\\]+$", re.I)

DISGUISED = re.compile(r"\.(?:pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|csv|zip|html?)\s*"
                       r"\.(?:exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|hta|lnk|ps1)$", re.I)
REVERSED_TEXT = re.compile("[\u202a-\u202e\u2066-\u2069]")
# Applications and libraries come with thousands of readme and data files. What
# ransomware locks is what people work on.
SHIPPED = re.compile(r"^.:\\(?:Windows|Program Files(?: \(x86\))?|ProgramData)\\|\\node_modules\\"
                     r"|\\AppData\\|\\site-packages\\", re.I)
PLAIN_README = re.compile(r"^readme\.(?:txt|html?|rtf)$", re.I)
RANSOM_NOTE = re.compile(r"(?:readme|read_me|restore|recover|decrypt|how[_ -]?to|ransom|unlock|help_)"
                         r".*\.(?:txt|html?|hta|rtf)$", re.I)

RISK_ORDER = {"high": 0, "medium": 1, "low": 2}
REASONS = {
    "timestamp": "Faked date",
    "tool": "Known tool",
    "credentials": "Credential store copy",
    "stream": "Hidden stream",
    "webshell": "Web page added alone",
    "disguise": "Disguised name",
    "folder": "Program in an odd folder",
    "download": "Downloaded",
    "ransom": "Ransomware trace",
}


def _extension(name: str) -> str:
    dot = name.rfind(".")
    return name[dot:].lower().rstrip() if dot > 0 else ""


def _zone(text: str) -> tuple[int | None, str]:
    """Zone number and origin from a Zone.Identifier stream."""
    values = dict(line.split("=", 1) for line in text.replace("\r", "").split("\n") if "=" in line)
    try:
        number = int(values.get("ZoneId", "").strip())
    except ValueError:
        number = None
    return number, (values.get("HostUrl") or values.get("ReferrerUrl") or "").strip()[:500]


def _credential_copy(path: str, name: str) -> str:
    lowered = name.lower()
    if lowered == "ntds.dit" and not re.search(
            r"\\Windows\\(?:NTDS|System32|SystemResources|WinSxS)\\", path, re.I):
        return "copy of the domain password database"
    if re.match(r"lsass.*\.(?:dmp|dump|mdmp|zip|bin)$", lowered):
        return "memory dump of LSASS"
    if (re.match(r"(?:sam|security|system)(?:\.(?:save|sav|hiv|hive|bak|dump|dmp|old))$", lowered)
            and not re.search(r"\\System32\\config\\|\\WinSxS\\", path, re.I)):
        return "copy of a registry hive that holds password hashes"
    return ""


# What Kage itself puts on a remote host while it collects.
OWN_FILES = re.compile(r"\\Windows\\Temp\\Kage-[^\\]+\\", re.I)


def assess(path: str, name: str, *, folder: bool, deleted: bool,
           times: tuple[int, int, int, int] | None, named: tuple[int, int, int, int],
           streams: list[tuple[str, int, bytes]], zone: str) -> list[tuple[str, str, str]]:
    """(reason, risk, sentence) for everything unusual about one entry."""
    found: list[tuple[str, str, str]] = []
    if OWN_FILES.search(path):
        return found
    extension = _extension(name)
    runnable = not folder and extension in RUNNABLE
    servicing = bool(SERVICING.match(path))
    odd = bool(ODD_FOLDER.match(path))

    if not folder and not servicing:
        if ATTACK_TOOLS.match(name) and extension in RUNNABLE | {".zip", ".7z", ".rar", ".txt", ".json"}:
            found.append(("tool", "high", "the name of an attack tool"))
        elif DUAL_USE_TOOLS.match(name) and (runnable or extension in (".zip", ".key")):
            found.append(("tool", "medium", "an administration tool that intruders also use"))
        secret = _credential_copy(path, name)
        if secret:
            found.append(("credentials", "high", secret))
        if DISGUISED.search(name):
            found.append(("disguise", "high", "a program that looks like a document (double extension)"))
        elif REVERSED_TEXT.search(name):
            found.append(("disguise", "high", "invisible characters that reverse part of the name"))

    # $STANDARD_INFORMATION can be set by any program, $FILE_NAME only by
    # Windows. A creation date earlier than the one Windows recorded, and
    # without a fraction of a second, was written by a tool.
    if runnable and times and not servicing and named[0] and times[0]:
        gap = named[0] - times[0]
        round_dates = not times[0] % SECOND and not times[1] % SECOND
        if gap > 86400 * SECOND and round_dates and (odd or SYSTEM_FOLDER.match(path)):
            found.append(("timestamp", "high" if odd else "medium",
                          f"shows {filetime(times[0])[:10]} as its creation date, but Windows "
                          f"recorded {filetime(named[0])[:16].replace('T', ' ')}"))

    for stream, size, content in streams:
        if SAFE_STREAMS.match(stream) or not size or servicing:
            continue
        program = content[:2] == b"MZ" or _extension(stream) in RUNNABLE
        # Many applications keep a few bytes of notes in a stream.
        found.append(("stream", "high" if program else "medium" if size >= 1024 else "low",
                      f"{'a program' if program else 'data'} hidden in the stream "
                      f"\"{_clean(stream)}\" ({size:,} bytes)"))

    if (odd and runnable and extension != ".lnk" and not servicing and not ROOT_FILES.match(path)
            and not (extension in LIBRARIES and UNPACKED.search(path))):
        found.append(("folder", "medium", "a program or script where none is expected"))

    number, origin = _zone(zone) if zone else (None, "")
    if number is not None and number >= 3 and (runnable or extension in CARRIERS):
        found.append(("download", "low", "came from the Internet" + (f": {origin}" if origin else "")))

    if deleted and found and any(reason != "download" for reason, _, _ in found):
        reason, risk, sentence = found[0]
        found[0] = (reason, risk, f"{sentence}, deleted since")
    return found


# =========================================================================
# What an investigation asks for first
# =========================================================================
MAX_ARTEFACTS = 400
BIG_ARCHIVE = 50 * 1024 * 1024
ARCHIVES = {".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".cab"}
READABLE = {".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".hta", ".wsf", ".txt", ".ini",
            ".inf", ".reg", ".rdp", ".url", ".py", ".sh", ".conf", ".cfg", ".log", ".aspx", ".asp",
            ".php", ".jsp", ".ashx", ".sql", ".csv"}

# (id, title, what it proves, names of the three free columns)
ARTEFACTS = [
    ("executed", "Programs run", "One prefetch file per program that ran. The date is the last run; "
     "open a line to see the first one still recorded.", "Program"),
    ("opened", "Documents opened", "Shortcuts Windows makes when a user opens a file or a folder.", "Document"),
    ("recycled", "Recycle Bin", "Original place, size and deletion time of each deleted item.", "Original path"),
    ("recovered", "Text of small files", "Scripts and notes under about 700 bytes are stored in the $MFT "
     "itself, so their text can still be read, even after deletion.", "Text"),
    ("downloads", "Downloads", "Files Windows marked as coming from the Internet, with their address.", "Address"),
    ("persistence", "Scheduled tasks and startup", "What starts on its own, with its creation date.", "Kind"),
    ("remote_access", "Remote access tools", "Remote control software, and Remote Desktop used from this "
     "machine.", "Tool"),
    ("archives", "Large archives", "Archives of 50 MB or more, often made before data leaves.", "Size"),
    ("users", "Users and PowerShell history", "A profile folder is created at the first logon.", "Kind"),
    ("logs", "Event logs and wiping", "Deleted event logs, and names left by wiping tools.", "Kind"),
]
RECENT = re.compile(r"\\Users\\([^\\]+)\\(?:AppData\\Roaming\\Microsoft\\(?:Windows|Office)\\Recent\\)"
                    r"([^\\]+)\.lnk$|\\Documents and Settings\\([^\\]+)\\Recent\\([^\\]+)\.lnk$", re.I)
TASK = re.compile(r"\\Windows\\System32\\Tasks\\(.+)$|\\Windows\\Tasks\\([^\\]+\.job)$", re.I)
STARTUP = re.compile(r"\\(?:Start Menu\\Programs\\Startup)\\([^\\]+)$", re.I)
REMOTE_TOOLS = re.compile(
    r"\\(?:Program Files(?: \(x86\))?|ProgramData|AppData\\(?:Roaming|Local))\\(AnyDesk|TeamViewer"
    r"|ScreenConnect Client[^\\]*|RustDesk|Splashtop|Atera Networks|ATERA|LogMeIn[^\\]*|UltraViewer"
    r"|SimpleHelp|Supremo[^\\]*|RealVNC|TightVNC|uvnc bvba|UltraVNC|Radmin[^\\]*|NetSupport[^\\]*"
    r"|MeshAgent|Mesh Agent|Tailscale|ZeroTier|Ammyy|DWAgent|GoTo[^\\]*|Level|Action1|Remote Utilities[^\\]*)$",
    re.I)
REMOTE_PROGRAM = re.compile(r"^(?:anydesk|teamviewer(?:_setup)?|rustdesk|ultraviewer|supremo|ammyy|aa_v3"
                            r"|screenconnect\.clientsetup|dwagent|meshagent(?:32|64)?)[^\\]*\.exe$", re.I)
RDP_CACHE = re.compile(r"\\Terminal Server Client\\Cache\\[^\\]+\.(?:bmc|bin)$|\\Default\.rdp$", re.I)
PROFILE = re.compile(r"^.:\\(?:Users|Documents and Settings)\\([^\\]+)$", re.I)
BUILT_IN_PROFILES = {"default", "default user", "public", "all users", "defaultapppool", "localservice",
                     "networkservice"}
IIS_LOG = re.compile(r"\\(?:W3SVC|FTPSVC|SMTPSVC)\d+\\[^\\]+\.log$|\\HTTPERR\\[^\\]+\.log$", re.I)
# SDelete renames a file 26 times, from AAAA.AAA to ZZZZ.ZZZ, before removing it.
WIPED = re.compile(r"^([A-Z])\1{3,}(?:\.\1+)?$|^SDEL(?:MFT|TEMP)", re.I)


def _recycled(content: bytes) -> tuple[str, int, int] | None:
    """(original path, size, deletion time) from a $I file."""
    if len(content) < 28:
        return None
    version, size, when = struct.unpack_from("<3Q", content)
    if version == 2:
        length = struct.unpack_from("<I", content, 24)[0]
        raw = content[28:28 + 2 * min(length, 32768)]
    elif version == 1:
        raw = content[24:]
    else:
        return None
    return raw.decode("utf-16-le", "replace").split("\0")[0], size, when


def readable(content: bytes) -> str:
    """Text of a small file, or nothing when it is not text."""
    if not content.strip(b"\0 \r\n\t"):
        return ""
    if content[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = content.decode("utf-16", "replace")
    elif content[1:2] == b"\0" and content[3:4] == b"\0":
        text = content.decode("utf-16-le", "replace")
    else:
        try:
            text = content.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = content.decode("cp1252", "replace")
    odd = sum(1 for c in text if ord(c) < 32 and c not in "\r\n\t")
    return "" if odd * 20 > len(text) else text.strip("\0")


def _worth_reading(path: str, extension: str, deleted: bool) -> bool:
    if extension not in READABLE or SERVICING.match(path) or re.search(
            r"\\(?:Cookies|INetCookies|Cache|INetCache|node_modules|\.git)\\", path, re.I):
        return False
    if re.match(r"^.:\\(?:Windows|Program Files(?: \(x86\))?)\\", path, re.I):
        # Programs bring thousands of small text files; Temp is not theirs.
        return "\\windows\\temp\\" in path.lower()
    if deleted:
        return True
    # Present files can be opened anyway: only the ones in people's folders,
    # odd places and web sites are worth a line.
    if re.search(r"\\AppData\\Local\\(?!Temp\\)|\\\.[^\\]+\\", path, re.I):
        return False
    return (extension in SCRIPTS | WEB_SCRIPT | {".txt", ".rdp"}
            and bool(re.match(r"^.:\\Users\\", path, re.I) or ODD_FOLDER.match(path) or WEB_ROOT.search(path)))


def artefacts_of(path: str, name: str, *, folder: bool, deleted: bool, details: "_Details",
                 origin: str, zone: int | None) -> list[tuple[str, str, dict]]:
    """(group, value, extra columns) for everything this entry tells."""
    found: list[tuple[str, str, dict]] = []
    lowered, extension = path.lower(), _extension(name)
    if folder:
        tool = REMOTE_TOOLS.search(path)
        if tool:
            found.append(("remote_access", tool.group(1), {}))
        profile = PROFILE.match(path)
        if profile and profile.group(1).lower() not in BUILT_IN_PROFILES:
            found.append(("users", "user profile", {}))
        return found
    if extension == ".pf" and "\\prefetch\\" in lowered:
        found.append(("executed", re.sub(r"-[0-9A-F]{8}\.pf$", "", name, flags=re.I), {}))
    elif extension == ".lnk":
        recent = RECENT.search(path)
        if recent:
            found.append(("opened", recent.group(2) or recent.group(4),
                          {"user": recent.group(1) or recent.group(3)}))
    if name[:2].upper() == "$I" and "\\$recycle.bin\\" in lowered:
        item = _recycled(details.content)
        if item:
            found.append(("recycled", _clean(item[0]), {"size": item[1], "when": filetime(item[2])}))
    elif details.content and _worth_reading(path, extension, deleted):
        text = readable(details.content)
        if text:
            found.append(("recovered", text[:1024], {}))
    if zone is not None and zone >= 3 and origin:
        found.append(("downloads", origin, {}))
    task = TASK.search(path)
    if task:
        # Windows ships its own under Microsoft\; one added there later still
        # stands out by its date.
        found.append(("persistence", "scheduled task", {}))
    elif STARTUP.search(path) and name.lower() != "desktop.ini":
        found.append(("persistence", "startup folder", {}))
    if REMOTE_PROGRAM.match(name) and not re.search(r"\\Program Files", path, re.I):
        found.append(("remote_access", name, {}))
    elif RDP_CACHE.search(path):
        found.append(("remote_access", "Remote Desktop used from here", {}))
    if (extension in ARCHIVES and details.size >= BIG_ARCHIVE and not SERVICING.match(path)
            and "\\windows\\" not in lowered):
        found.append(("archives", f"{details.size / 1024 ** 2:,.0f} MB", {}))
    if name.lower() == "consolehost_history.txt":
        found.append(("users", f"PowerShell history, {details.size:,} bytes", {}))
    if extension == ".evtx" and deleted:
        found.append(("logs", "deleted event log", {}))
    elif deleted and IIS_LOG.search(path):
        found.append(("logs", "deleted IIS log", {}))
    elif WIPED.match(name) and deleted:
        found.append(("logs", "wiping tool trace", {}))
    return found


# =========================================================================
# The whole table
# =========================================================================
def analyse(path: Path, destination: Path, drive: str = "C:", progress: Progress | None = None,
            stopped: Callable[[], bool] = lambda: False) -> dict:
    """Write every entry to `destination` (CSV) and return the summary."""
    say = progress or (lambda message: None)
    path = Path(path)
    folders = _Folders(drive)
    extensions: dict[int, list[tuple[int, bytearray]]] = {}

    say("First pass: rebuilding the folder tree…")
    for number, record in _records(path, stopped):
        base = struct.unpack_from("<Q", record, 32)[0]
        if base:
            extensions.setdefault(base & RECORD_MASK, []).append((base >> 48, record))
            continue
        flags = struct.unpack_from("<H", record, 22)[0]
        if flags & DIRECTORY:
            details = _Details()
            details.add(record)
            name = details.best_name()
            if name:
                sequence = struct.unpack_from("<H", record, 16)[0]
                folders.known[number] = (sequence, bool(flags & IN_USE), name[0], _clean(name[2]))
    totals = Counter()
    redated: list[tuple[dict, list, tuple[int, int]]] = []
    same_date: Counter = Counter()
    same_arrival: Counter = Counter()
    findings: list[dict] = []
    web_pages: list[dict] = []
    web_days: Counter = Counter()
    notes: dict[str, set[str]] = {}
    renamed: Counter = Counter()
    example: dict[str, str] = {}

    groups: dict[str, list[dict]] = {group[0]: [] for group in ARTEFACTS}
    group_totals: Counter = Counter()
    days: Counter = Counter()
    formatted = ""

    say("Second pass: reading every entry…")
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_name(destination.name + ".part")
    try:
        with open(partial, "w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(COLUMNS)
            for number, record in _records(path, stopped):
                sequence, links = struct.unpack_from("<HH", record, 16)
                flags, base = struct.unpack_from("<H", record, 22)[0], struct.unpack_from("<Q", record, 32)[0]
                if base:
                    continue
                details = _Details()
                details.add(record)
                for owner, extra in extensions.get(number, ()):
                    if owner == sequence or not flags & IN_USE:
                        details.add(extra)
                main = details.best_name()
                if main is None:
                    continue
                folder, deleted = bool(flags & DIRECTORY), not flags & IN_USE
                paths = []
                for parent, namespace, name, _ in details.names:
                    if namespace != DOS_NAMESPACE or name == main[2]:
                        full = (folders.drive + "\\" if number == ROOT_RECORD
                                else f"{folders.path(parent)}\\{_clean(name)}")
                        if full not in paths:
                            paths.append(full)
                # A system file is one record with two names; the one in the
                # component store tells the analyst nothing.
                paths.sort(key=lambda p: "\\winsxs\\" in p.lower())
                full = paths[0]
                named = next((n for n in details.names if n[2] == main[2]), main)[3]
                number_of_zone, origin = _zone(details.zone) if details.zone else (None, "")
                times = details.times or (0, 0, 0, 0)
                writer.writerow([
                    number, sequence, "deleted" if deleted else "present",
                    "folder" if folder else "file", full, " | ".join(paths[1:]), details.size, links,
                    *map(filetime, times), *map(filetime, named),
                    " | ".join(f":{_clean(n)} ({s})" for n, s, _ in details.streams),
                    _clean(origin or (f"zone {number_of_zone}" if number_of_zone is not None else "")),
                ])

                totals["records"] += 1
                totals["folders" if folder else "files"] += 1
                totals["deleted"] += deleted
                totals["orphans"] += UNKNOWN_FOLDER in full
                if not totals["records"] % 200_000:
                    say(f"{totals['records']:,} entries read…")

                name = full.rsplit("\\", 1)[-1]
                if number == 0:            # $MFT itself: born with the volume
                    formatted = filetime(times[0])
                if not folder:
                    days[filetime(named[0])[:10]] += 1
                for group, value, extra in artefacts_of(
                        full, name, folder=folder, deleted=deleted, details=details,
                        origin=_clean(origin), zone=number_of_zone):
                    group_totals[group] += 1
                    rows = groups[group]
                    rows.append({"value": value, "path": full, "deleted": deleted, "record": number,
                                 "size": details.size, "created": filetime(named[0]),
                                 "modified": filetime(times[1]), "user": _owner(full), **extra})
                    if len(rows) >= MAX_ARTEFACTS * 4:
                        rows.sort(key=_newest, reverse=True)
                        del rows[MAX_ARTEFACTS:]
                entry = None
                found = assess(full, name, folder=folder, deleted=deleted, times=details.times,
                               named=named, streams=details.streams, zone=details.zone)
                web = (not folder and _extension(name) in WEB_SCRIPT and WEB_ROOT.search(full)
                       and not SERVICING.match(full))
                if found or web:
                    entry = {
                        "path": full, "name": name, "record": number, "deleted": deleted,
                        "folder": folder, "size": details.size,
                        "created": filetime(times[0]), "modified": filetime(times[1]),
                        "changed": filetime(times[2]), "name_created": filetime(named[0]),
                        "name_modified": filetime(named[1]),
                        "streams": [f"{_clean(n)} ({s} bytes)" for n, s, _ in details.streams],
                        "origin": _clean(origin), "other_paths": paths[1:],
                        "content": readable(details.content)[:1024] if not folder else "",
                    }
                if any(reason == "timestamp" for reason, _, _ in found):
                    key = (times[0] // SECOND, named[0] // (600 * SECOND))
                    same_date[key[0]] += 1
                    same_arrival[key[1]] += 1
                    redated.append((entry, found, key))
                elif found:
                    _keep(findings, entry, found)
                if web:
                    web_days[entry["name_created"][:10]] += 1
                    web_pages.append(entry)
                if not folder and not SHIPPED.search(full):
                    if RANSOM_NOTE.search(name) and not PLAIN_README.match(name):
                        notes.setdefault(name.lower(), set()).add(full.rsplit("\\", 1)[0])
                        example.setdefault(name.lower(), full)
                    parts = name.lower().rsplit(".", 2)
                    if len(parts) == 3 and parts[1] in DOCUMENTS and 2 < len(parts[2]) < 16 \
                            and f".{parts[2]}" not in RUNNABLE | CARRIERS and parts[2] not in DOCUMENTS:
                        renamed[parts[2]] += 1
                        example.setdefault("." + parts[2], full)
        partial.replace(destination)
    finally:
        partial.unlink(missing_ok=True)
    if not totals["records"]:
        raise MftError("No usable record in this $MFT: the file is probably damaged or cut short.")

    # Setup programs also give files the date of the package, but to many files
    # at once. An intruder changes one or two.
    for entry, found, (date, arrival) in redated:
        if same_date[date] > 3 or same_arrival[arrival] > 5:
            found = [f for f in found if f[0] != "timestamp"]
        if found:
            _keep(findings, entry, found)
    # An application is installed or updated many pages at a time. One page
    # that arrived on its own is how a web shell looks.
    for entry in web_pages:
        if web_days[entry["name_created"][:10]] <= 3:
            dropped = bool(WEB_DROP.search(entry["path"]))
            _keep(findings, entry, [("webshell", "high" if dropped else "medium",
                                     "a server page created on a day when almost no other was"
                                     + (", in a folder meant for static content" if dropped else "")
                                     + (", deleted since" if entry["deleted"] else ""))])
    for name, places in notes.items():
        if len(places) >= 20:
            _keep(findings, _group(example[name]), [
                ("ransom", "high", f"the same note was left in {len(places):,} folders")])
    for extension, count in renamed.items():
        if count >= 100:
            _keep(findings, _group(example["." + extension]), [
                ("ransom", "high", f"{count:,} documents were renamed with .{extension}")])

    findings.sort(key=lambda f: (f["origin"] or "", f["path"]))
    findings.sort(key=lambda f: f["name_created"], reverse=True)
    findings.sort(key=lambda f: RISK_ORDER[f["risk"]])
    counts = Counter(reason for f in findings for reason in f["reasons"])
    risks = Counter(f["risk"] for f in findings)
    say(f"{totals['records']:,} entries, {totals['deleted']:,} of them deleted.")
    return {
        "records": totals["records"], "files": totals["files"], "folders": totals["folders"],
        "deleted": totals["deleted"], "orphans": totals["orphans"], "csv": destination.name,
        "findings": findings[:MAX_FINDINGS], "total_findings": len(findings),
        "counts": dict(counts), "risks": dict(risks), "labels": REASONS,
        "formatted": formatted,
        "days": sorted((day, count) for day, count in days.items() if day)[-90:],
        "artefacts": [{"id": group, "title": title, "about": about, "column": column,
                       "total": group_totals[group],
                       "rows": sorted(groups[group], key=_newest, reverse=True)[:MAX_ARTEFACTS]}
                      for group, title, about, column in ARTEFACTS],
    }


def _newest(row: dict) -> str:
    return row.get("when") or max(row["created"], row["modified"])


def _owner(path: str) -> str:
    match = re.match(r"^.:\\(?:Users|Documents and Settings)\\([^\\]+)\\", path, re.I)
    if match:
        return match.group(1)
    match = re.search(r"\\\$Recycle\.Bin\\(S-1-[0-9-]+)\\", path, re.I)
    return match.group(1) if match else ""


def _group(path: str) -> dict:
    """A finding about many files, shown through one of them."""
    return {"path": path, "name": path.rsplit("\\", 1)[-1], "record": None, "deleted": False,
            "folder": False, "size": None, "created": "", "modified": "", "changed": "",
            "name_created": "", "name_modified": "", "streams": [], "origin": "", "other_paths": [], "content": ""}


def _keep(findings: list[dict], entry: dict, found: list[tuple[str, str, str]]) -> None:
    risk = min((r for _, r, _ in found), key=RISK_ORDER.get)
    reasons = [reason for reason, _, _ in found]
    # Two independent signs on one file are worth more than each alone.
    if risk == "medium" and len({r for r in reasons if r != "download"}) > 1:
        risk = "high"
    if "risk" in entry:                    # already kept for another reason
        entry["reasons"] += reasons
        entry["why"] += [text for _, _, text in found]
        entry["risk"] = min(entry["risk"], risk, key=RISK_ORDER.get)
        return
    entry.update(risk=risk, reasons=reasons, why=[text for _, _, text in found], near="")
    findings.append(entry)


# =========================================================================
# With the rest of the case
# =========================================================================
def relate_to_alerts(result: dict, alerts: list[dict], minutes: int = 10) -> int:
    """Name the closest serious alert for each file created around it."""
    moments = []
    for alert in alerts:
        if alert.get("level") in ("critical", "high"):
            when = _moment(alert.get("timestamp"))
            if when is not None:
                moments.append((when, alert.get("rule") or "alert"))
    moments.sort()
    stamps = [when for when, _ in moments]
    related = 0
    for finding in result["findings"]:
        finding["near"] = ""
        when = _moment(finding["name_created"])
        if when is None or not stamps:
            continue
        place = bisect_left(stamps, when)
        closest = min((i for i in (place - 1, place) if 0 <= i < len(stamps)),
                      key=lambda i: abs(stamps[i] - when))
        gap = stamps[closest] - when
        if abs(gap) <= minutes * 60:
            distance = f"{abs(gap) / 60:.0f} min" if abs(gap) >= 60 else f"{abs(gap):.0f} s"
            finding["near"] = f"{moments[closest][1]} ({distance} {'later' if gap >= 0 else 'earlier'})"
            related += 1
    return related


def _moment(text: str | None) -> float | None:
    if not text:
        return None
    text = re.sub(r"(\.\d{6})\d+", r"\1", str(text)).replace("Z", "+00:00")
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        return None
    return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()


def search(table: Path, words: str = "", state: str = "", since: str = "", until: str = "",
           limit: int = 500) -> dict:
    """Entries of the CSV that hold every word, newest first.

    Dates are compared with the creation date Windows recorded ($FILE_NAME),
    the one a tool cannot rewrite.
    """
    wanted = [w.lower() for w in words.split()]
    rows: list[list[str]] = []
    total = 0
    with open(table, encoding="utf-8-sig", newline="") as handle:
        header = next(csv.reader([handle.readline()]))
        place, created = header.index("State"), header.index("NameCreated")
        for line in handle:
            if wanted:
                lowered = line.lower()
                if not all(word in lowered for word in wanted):
                    continue
            if state and f",{state}," not in line:
                continue
            row = next(csv.reader([line]))
            if state and row[place] != state:
                continue
            if (since and row[created] < since) or (until and row[created][:len(until)] > until):
                continue
            total += 1
            rows.append(row)
            if len(rows) >= limit * 20:      # keep the newest, not the first
                rows.sort(key=lambda r: r[created], reverse=True)
                del rows[limit:]
    rows.sort(key=lambda r: r[created], reverse=True)
    return {"total": total, "rows": [dict(zip(header, row)) for row in rows[:limit]]}


def read_live(destination: Path, volume: str = r"\\.\C:",
              stopped: Callable[[], bool] = lambda: False) -> Path:
    """Copy the $MFT of a running Windows straight from the disk.

    Windows never lets a program open it as a file; reading the volume itself
    does, with administrator rights and without changing anything.
    """
    from dissect.ntfs import NTFS
    from dissect.util.stream import AlignedStream

    class Volume(AlignedStream):
        """A raw volume only accepts whole sectors."""

        def __init__(self, handle) -> None:
            super().__init__(None, align=64 * 1024)
            self.handle = handle

        def _read(self, offset: int, length: int) -> bytes:
            self.handle.seek(offset)
            return self.handle.read(length)

    destination.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(volume, "rb", buffering=0) as handle:
            table = NTFS(Volume(handle)).mft.fh
            table.seek(0)          # opening the volume already read from it
            with open(destination, "wb") as writer:
                while chunk := table.read(4 * 1024 * 1024):
                    if stopped():
                        raise Interrupted
                    writer.write(chunk)
    except (Interrupted, MftError):
        destination.unlink(missing_ok=True)
        raise
    except Exception as exc:  # noqa: BLE001 — dissect raises many types
        destination.unlink(missing_ok=True)
        raise MftError(f"Could not read the $MFT of {volume} ({type(exc).__name__}: {exc}). It needs "
                       "administrator rights and an NTFS volume.") from exc
    return destination


def find(folder: Path) -> list[Path]:
    """Every raw $MFT below a folder: CyLR, KAPE and Kage name it "$MFT"."""
    if not folder.is_dir():
        return []
    return sorted(p for p in folder.rglob("*") if p.name.upper() in ("$MFT", "$MFT.BIN", "MFT.BIN")
                  and p.is_file() and p.stat().st_size >= 1024)


def drive_of(path: Path) -> str:
    """The drive letter an archive keeps as a folder: evidence/case/C/$MFT."""
    parent = path.parent.name.rstrip(":")
    return f"{parent.upper()}:" if len(parent) == 1 and parent.isalpha() else "C:"
