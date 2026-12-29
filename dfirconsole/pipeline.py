"""Triage execution engine.

Each step is a coroutine that receives the case context and writes to the event
bus. Steps are deliberately independent: an already collected timeline can be
re-analysed without running the collector again.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import os
import re
import shlex
import shutil
import sys
import threading
import time
import uuid
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Awaitable, Callable

import httpx

from . import ai as ai_module
from . import casefile
from . import image as image_module
from . import mft as mft_module
from . import remote as remote_module
from . import sysinfo as sysinfo_module
from . import timeline as timeline_module
from .bus import EventBus
from .config import (HAYABUSA_BIN, IS_WINDOWS, LIVE_LOGS, TOOL_SOURCES,
                     Settings, is_admin)
from .enrich import Enricher

PENDING, RUNNING, DONE, FAILED, SKIPPED = "pending", "running", "done", "failed", "skipped"


def _zip_folder(folder: Path, destination: Path) -> None:
    """One archive of a tool folder, to push it in a single transfer. THOR's
    own previous logs stay behind."""
    with zipfile.ZipFile(destination, "w", zipfile.ZIP_DEFLATED) as archive:
        for item in sorted(folder.rglob("*")):
            name = item.name.lower()
            # THOR's reports are named <HOST>_thor_<date>.txt/.html.
            if not item.is_file() or name.endswith(".log") or "_thor_" in name:
                continue
            archive.write(item, item.relative_to(folder).as_posix())


def human_size(size: int) -> str:
    """A small test collection is not "0 MB"."""
    for unit, scale in (("GB", 1024 ** 3), ("MB", 1024 ** 2), ("KB", 1024)):
        if size >= scale:
            return f"{size / scale:.1f} {unit}" if size < 10 * scale else f"{size // scale} {unit}"
    return f"{size} B"

# Windows tools crash with NTSTATUS codes returned as unsigned integers.
# Untranslated, the analyst reads "code 3221225477" and learns nothing.
NTSTATUS = {
    0xC0000005: "access violation (the program crashed)",
    0xC0000017: "out of memory",
    0xC000001D: "illegal instruction",
    0xC0000135: "missing DLL",
    0xC0000142: "DLL initialisation failure",
    0xC00000FD: "stack overflow",
    0xC000013A: "interrupted from the keyboard (Ctrl+C)",
    0xC0000409: "stack corruption detected",
}


def explain_exit(code: int) -> str:
    """Readable message for an exit code, crashes included."""
    if code == 0:
        return "success"
    unsigned = code & 0xFFFFFFFF
    if unsigned in NTSTATUS:
        return f"0x{unsigned:08X} — {NTSTATUS[unsigned]}"
    if unsigned >= 0xC0000000:
        return f"0x{unsigned:08X} — abnormal process termination"
    return f"exit code {code}"


def split_args(text: str) -> list[str]:
    """Extra arguments as typed: "C:\\Program Files" in quotes stays one
    argument, and backslashes are left alone."""
    try:
        parts = shlex.split(text, posix=False)
    except ValueError:      # an unclosed quote
        parts = text.split()
    return [p[1:-1] if len(p) > 1 and p[0] == p[-1] and p[0] in "\"'" else p for p in parts]


def _console_encoding() -> str:
    """The code page native Windows tools write in: 850 on a French system."""
    if not IS_WINDOWS:
        return ""
    try:
        import ctypes

        kernel = ctypes.windll.kernel32
        return f"cp{kernel.GetConsoleOutputCP() or kernel.GetOEMCP()}"
    except Exception:  # noqa: BLE001
        return ""


def decode_output(raw: bytes, oem: str | None = None) -> str:
    """Text of a console tool: UTF-8, then the console's own code page.

    Reading cp850 as cp1252 turned "Nom de l'hôte" into something no parser
    recognised, and "Invité" into another account name.
    """
    for encoding in ("utf-8", _console_encoding() if oem is None else oem, "cp1252"):
        if not encoding:
            continue
        try:
            return raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


async def output_lines(stream: asyncio.StreamReader, longest: int = 1024 * 1024):
    """Lines of any length. StreamReader.readline() gives up at 64 KB with an
    exception, which failed the step and left the tool running behind."""
    buffer = bytearray()
    while chunk := await stream.read(65536):
        buffer += chunk
        *complete, rest = buffer.split(b"\n")
        for line in complete:
            yield bytes(line)
        buffer = bytearray(rest)
        if len(buffer) > longest:
            yield bytes(buffer)
            buffer.clear()
    if buffer:
        yield bytes(buffer)


def tool_version(name: str) -> tuple[int, ...]:
    """(4, 6, 1) from "hayabusa-4.6.1-win-x64.exe" or a "v4.6.1" tag."""
    match = re.search(r"(?<![\d.])v?(\d+(?:\.\d+)+)", name)
    return tuple(int(n) for n in match.group(1).split(".")) if match else ()


class Stopped(Exception):
    """Raised inside a worker thread once the analyst pressed Stop."""


class StepFailure(Exception):
    """Business error of a step: message shown to the analyst as-is."""


@dataclass
class StepState:
    id: str
    label: str
    hint: str
    command: str = ""
    admin: bool = False
    optional: bool = False
    default_on: bool = True
    status: str = PENDING
    started: float | None = None
    ended: float | None = None
    message: str = ""
    seal: str = ""
    seal_basis: str = ""
    artifacts: list[str] = field(default_factory=list)

    def public(self) -> dict:
        return {
            "id": self.id,
            "label": self.label,
            "hint": self.hint,
            "command": self.command,
            "admin": self.admin,
            "optional": self.optional,
            "default_on": self.default_on,
            "status": self.status,
            "duration": round((self.ended - self.started), 1)
            if self.started and self.ended
            else None,
            "message": self.message,
            "seal": self.seal,
            "seal_basis": self.seal_basis,
            "artifacts": self.artifacts,
        }


def sha256_file(path: Path, chunk: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while block := handle.read(chunk):
            digest.update(block)
    return digest.hexdigest()


class Case:
    """Full state of an analysis case."""

    def __init__(self, settings: Settings, bus: EventBus) -> None:
        self.settings = settings
        self.bus = bus
        self.steps: dict[str, StepState] = {}
        self.order: list[str] = []
        self.report: dict | None = None
        self.system: dict | None = None
        self.thor: dict | None = None
        self.ai: dict | None = None
        # What the $MFT says, and the CSV that holds every entry of it.
        self.mft: dict | None = None
        self.mft_table: Path | None = None
        # Folder the last collection was unpacked into.
        self.collected: Path | None = None
        # Set when the case was opened from a file: its evidence is elsewhere.
        self.imported: dict | None = None
        self.uid = uuid.uuid4().hex
        self.logs_dir: Path | None = None
        self.image: dict | None = None
        self._image_target = None
        # Remote triage: what was collected from which host, and how.
        self.remote: dict | None = None
        # Evidence source the logs in hand were collected from, so a run whose
        # source changed since cannot analyse the wrong machine's logs.
        self.logs_origin: str | None = None
        # The same, in full: which host, image or folder, not only which kind.
        self.evidence: dict | None = None
        # Every machine named in the timeline (the report only lists ten).
        self._log_hosts: set[str] = set()
        self.running = False
        self.started_at: float | None = None
        self.finished_at: float | None = None
        self._task: asyncio.Task | None = None
        self._define_steps()

    # -- definition -------------------------------------------------------
    def _define_steps(self) -> None:
        specs = [
            ("workspace", "Prepare the workspace", "Folder tree (tools, evidence, output)", "", False, False),
            ("defender", "Exclude the folder from Defender", "Add-MpPreference -ExclusionPath", "powershell Add-MpPreference -ExclusionPath <workspace>", True, True),
            ("tools", "Locate the tooling", "CyLR, Hayabusa and THOR, each in its own folder", "", False, False),
            ("collect", "Collect the artefacts", "CyLR: logs, registry, prefetch, $MFT…", "", True, False),
            ("system", "Capture the system context", "Accounts, open ports, odd folders, log coverage", "", True, True),
            ("rules", "Update the Sigma rules", "hayabusa update-rules", "hayabusa update-rules", False, False),
            ("timeline", "Build the timeline", "Sigma correlation over the collected EVTX", "hayabusa <csv|dfir>-timeline -d <logs> -o hayabusa-output.csv", False, False),
            ("analyse", "Analyse the timeline", "Statistics, alerts, indicator extraction", "", False, False),
            ("mft", "Read the file table ($MFT)", "Deleted files, faked dates, programs run, downloads, web shells", "", False, True),
            ("yara", "YARA scan (THOR Lite)", "Scope of your choosing — collected artefacts by default", "", True, True),
            ("enrich", "Enrich the indicators", "VirusTotal + AbuseIPDB", "", False, True),
            ("ai", "Write the summary", "Report written up by a language model", "", False, True),
        ]
        for step_id, label, hint, command, admin, optional in specs:
            self.steps[step_id] = StepState(
                id=step_id, label=label, hint=hint, command=command,
                admin=admin, optional=optional,
                # The YARA scan is long and assumes a licensed tool, so the
                # analyst has to ask for it explicitly.
                default_on=step_id != "yara",
            )
            self.order.append(step_id)
        self._default_hints = {spec[0]: spec[2] for spec in specs}

    def _refresh_step_hints(self) -> None:
        """Keep step descriptions true to the selected evidence source.

        A disk image needs neither CyLR nor administrator rights, and its
        system context comes from the registry, not from live commands —
        the chain on the left must say so instead of describing a live run.
        """
        source = (self.settings.logs_source or "collector").lower()
        collect, system, tools = self.steps["collect"], self.steps["system"], self.steps["tools"]
        if source == "remote":
            host = self.settings.remote_host or "no host set"
            collect.hint = f"Remote host: {host} — CyLR pushed over WinRM, run, fetched, removed"
            collect.admin = False
            system.hint = f"Same commands as a live capture, run on {host}"
            system.admin = False
            tools.hint = "CyLR and THOR (pushed to the remote host), Hayabusa (here)"
            self.steps["yara"].hint = f"THOR Lite pushed to {host}, run there, log fetched"
            self.steps["yara"].admin = False
            self.steps["defender"].hint = "On this workstation: protects the fetched evidence"
            return
        self.steps["yara"].hint = self._default_hints["yara"]
        self.steps["yara"].admin = True
        self.steps["defender"].hint = self._default_hints["defender"]
        if source == "image":
            name = Path(self.settings.image_path).name or "no image selected"
            collect.hint = f"Disk image: {name} — logs, hives, executables"
            collect.admin = False
            system.hint = "Host, accounts, autoruns, odd folders, read from the image"
            system.admin = False
            tools.hint = "Hayabusa (CyLR is not needed for a disk image)"
        elif source in ("live", "custom"):
            collect.hint = ("Event logs read in place (winevt\\Logs)" if source == "live"
                            else f"Event logs from {self.settings.logs_path or 'a chosen folder'}")
            collect.admin = source == "live"
            system.hint = "Accounts, open ports, odd folders, log coverage"
            system.admin = True
            tools.hint = "CyLR, Hayabusa and THOR, each in its own folder"
        else:
            collect.hint = "CyLR: logs, registry, prefetch, $MFT…"
            collect.admin = True
            system.hint = "Accounts, open ports, odd folders, log coverage"
            system.admin = True
            tools.hint = "CyLR, Hayabusa and THOR, each in its own folder"

    # -- state ------------------------------------------------------------
    def snapshot(self) -> dict:
        self._refresh_step_hints()
        return {
            # Last event this snapshot reflects: lets the interface discard a
            # snapshot that arrives after newer events (an HTTP reply racing
            # the WebSocket used to roll a finished run back to "running").
            "seq": self.bus.seq,
            "running": self.running,
            "steps": [self.steps[s].public() for s in self.order],
            "report": self.report,
            "system": self.system,
            "thor": self.thor,
            "ai": self.ai,
            "mft": self.mft,
            "imported": self.imported,
            "logs_dir": str(self.logs_dir) if self.logs_dir else None,
            "image": self.image,
            "remote": self.remote,
            "settings": self.settings.public(),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }

    def _push_step(self, step: StepState) -> None:
        self.bus.emit("step", step=step.public())

    def log(self, message: str, level: str = "info", step: str | None = None,
            ui: bool = True) -> None:
        self.bus.log(message, level=level, step=step, ui=ui)

    # -- running commands -------------------------------------------------
    async def run_command(
        self, args: list[str], cwd: Path, step_id: str, timeout: float = 0,
        heartbeat: float = 0, on_line: Callable[[str], None] | None = None,
    ) -> tuple[int, str]:
        """Run a command, stream its output, and return it for inspection.

        The exit code is not enough: PowerShell returns 0 even when
        Add-MpPreference fails. Steps must be able to re-read the output.
        """
        self.log("$ " + " ".join(args), level="cmd", step=step_id)
        try:
            process = await asyncio.create_subprocess_exec(
                *args,
                cwd=str(cwd),
                stdin=asyncio.subprocess.DEVNULL,   # no prompt can block us
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                env={**os.environ, "PYTHONUNBUFFERED": "1"},
            )
        except FileNotFoundError as exc:
            raise StepFailure(f"Executable not found: {exc.filename}") from exc
        except OSError as exc:
            if getattr(exc, "winerror", None) == 740:
                raise StepFailure(
                    "This tool requires elevation. Close the console and "
                    "restart it with right-click -> Run as administrator."
                ) from exc
            raise StepFailure(f"Could not launch: {exc}") from exc

        collected: list[str] = []

        # Past this threshold only a sample reaches the browser.
        # `hayabusa update-rules` emits thousands of lines; inserting them one
        # by one into the DOM freezes the tab.
        UI_BUDGET = 400
        SAMPLE = 25

        async def pump() -> None:
            assert process.stdout is not None
            count = 0
            warned = False
            async for line in output_lines(process.stdout):
                text = decode_output(line).rstrip()
                if not text:
                    continue
                collected.append(text)
                count += 1
                count_ref[0] = count
                last_output[0] = time.monotonic()
                if on_line is not None:
                    on_line(text)
                if count <= UI_BUDGET:
                    self.log(text, level="out", step=step_id)
                    continue
                if not warned:
                    warned = True
                    self.log(
                        f"Large output: past {UI_BUDGET} lines, only one in "
                        f"{SAMPLE} is displayed. The log file keeps everything.",
                        level="warn", step=step_id,
                    )
                # Everything goes to disk; the display only gets a sample.
                self.log(text, level="out", step=step_id, ui=count % SAMPLE == 0)
            if count > UI_BUDGET:
                self.log(f"{count} output lines in total.", level="info", step=step_id)

        async def tick() -> None:
            """Report progress without ever interrupting.

            A long scan is an analyst's decision, not an anomaly. We only
            provide what is needed to judge: elapsed time, lines produced, and
            time since the last one — that last figure is what separates
            "slow" from "stuck".
            """
            started = time.monotonic()
            while True:
                await asyncio.sleep(heartbeat)
                minutes = (time.monotonic() - started) / 60
                silence = (time.monotonic() - last_output[0]) / 60
                self.log(
                    f"… still running ({minutes:.0f} min, {count_ref[0]} lines, "
                    f"last output {silence:.0f} min ago)",
                    level="warn", step=step_id,
                )

        count_ref = [0]
        last_output = [time.monotonic()]
        tasks = [pump(), process.wait()]
        beat = asyncio.create_task(tick()) if heartbeat else None

        try:
            if timeout:
                await asyncio.wait_for(asyncio.gather(*tasks), timeout=timeout)
            else:
                await asyncio.gather(*tasks)   # no limit imposed
        except asyncio.TimeoutError:
            raise StepFailure(f"Timed out after {int(timeout)} s")
        finally:
            if beat:
                beat.cancel()
            # Whatever went wrong, no tool is left running behind the console.
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
        return process.returncode or 0, "\n".join(collected)

    async def probe(self, args: list[str], cwd: Path, timeout: float = 60) -> str:
        """Run a short command and return its output without displaying it.

        Used to query a tool's help output and adapt to its version.
        """
        try:
            process = await asyncio.create_subprocess_exec(
                *args, cwd=str(cwd), stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            )
        except OSError:
            return ""
        try:
            raw, _ = await asyncio.wait_for(process.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            return ""
        finally:
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
        return decode_output(raw)

    async def _worker(self, func, *args):
        """Run `func(*args, stopped)` in a thread that Stop really ends.

        Cancelling the task only abandons a thread: it kept writing files in
        the evidence folder after the console said "interrupted".
        """
        stop = threading.Event()
        job = asyncio.ensure_future(asyncio.to_thread(func, *args, stop.is_set))
        try:
            return await asyncio.shield(job)
        except asyncio.CancelledError:
            stop.set()
            with contextlib.suppress(Exception):
                await job
            raise

    def _set_aside(self, path: Path, step_id: str) -> None:
        """Rename an earlier result before writing a new one in its place.

        Every tool gets a clean spot, so a tool that fails can no longer hand
        over the previous run's file as if it were its own, and nothing already
        collected is destroyed.
        """
        if not path.exists():
            return
        stamp = datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y%m%d-%H%M%S")
        base = f"{path.stem}-{stamp}" if path.is_file() else f"{path.name}-{stamp}"
        suffix = path.suffix if path.is_file() else ""
        target, count = path.with_name(base + suffix), 1
        while target.exists():
            count += 1
            target = path.with_name(f"{base}-{count}{suffix}")
        try:
            path.rename(target)
        except OSError as exc:
            raise StepFailure(f"{path} is in use ({exc.strerror or exc}). Close the program "
                              "that has it open, then run the step again.") from exc
        self.log(f"Earlier {path.name} kept as {target.name}.", step=step_id)

    # -- which evidence ---------------------------------------------------
    def _evidence_now(self) -> dict:
        """The evidence the settings point at."""
        settings = self.settings
        source = (settings.logs_source or "collector").lower()
        return {
            "demo": settings.demo_mode, "source": source,
            "image_path": settings.image_path if source == "image" else "",
            "logs_path": settings.logs_path if source == "custom" else "",
            "remote_host": settings.remote_host.lower() if source == "remote" else "",
        }

    def _relate_system(self) -> None:
        """Is the captured system the machine the logs come from?

        With a folder of logs copied from elsewhere, the capture describes the
        analyst's own workstation. Its accounts and sockets are not evidence:
        they used to add indicators and points to someone else's case.
        """
        if not self.system:
            return
        self.system.pop("foreign", None)
        source = (self.evidence or self._evidence_now())["source"]
        host = ((self.system.get("host") or {}).get("hostname") or "").split(".")[0].lower()
        if (source == "custom" and self.system.get("source") == "live" and host
                and self._log_hosts and host not in self._log_hosts):
            self.system["foreign"] = (
                f"This describes {host.upper()}, the machine Kage runs on. The logs come from "
                f"{', '.join(sorted(self._log_hosts)[:3]).upper()}: nothing below counts in the "
                "score, the indicators or the summary.")
            self.log(self.system["foreign"], level="warn", step="system")

    def _case_system(self) -> dict | None:
        """The system context, when it is part of the evidence."""
        return None if (self.system or {}).get("foreign") else self.system

    # -- steps ------------------------------------------------------------
    async def step_workspace(self) -> str:
        settings = self.settings
        for directory in (settings.root, settings.tools_dir, settings.evidence_dir,
                          settings.output_dir, settings.thor_dir):
            try:
                directory.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise StepFailure(f"Cannot create {directory} ({exc.strerror or exc}). Choose a "
                                  "workspace folder you can write to in Settings.") from exc
            self.log(f"Folder ready: {directory}", step="workspace")
        from . import APP_FULL_NAME, __version__
        from .config import APP_DIR

        self.log(f"{APP_FULL_NAME} {__version__}", level="ok", step="workspace")
        # Which copy of the code is actually running. Two extracted folders on
        # the same machine is the classic way to spend an hour chasing a bug
        # that was fixed in the other one.
        self.log(f"Code loaded from {APP_DIR}", step="workspace")
        if self.bus.logfile:
            self.log(f"Session log: {self.bus.logfile}", step="workspace")
        free = shutil.disk_usage(settings.root).free / (1024 ** 3)
        self.log(f"Free space: {free:.1f} GB", step="workspace")
        if free < 5:
            self.log("Under 5 GB free — the collection is likely to fail.",
                     level="warn", step="workspace")
        source = (settings.logs_source or "collector").lower()
        if source == "remote":
            # The rights that matter are the remote account's, checked when
            # the session opens; this machine only stores and analyses.
            self.log(f"Target: {settings.remote_host or 'no host set'} over WinRM. This "
                     "workstation only stores the evidence and runs Hayabusa; collection, "
                     "system context and YARA run on the remote host.",
                     level="ok", step="workspace")
        elif source == "image":
            self.log("Target: the disk image. Nothing is read from this machine.",
                     level="ok", step="workspace")
        elif IS_WINDOWS and not is_admin():
            self.log(
                "Console NOT elevated: Defender, the collector and THOR will "
                "fail. Restart with right-click -> Run as administrator.",
                level="warn", step="workspace",
            )
        elif is_admin():
            self.log("Administrator rights confirmed.", level="ok", step="workspace")
        return f"{settings.root}"

    async def step_defender(self) -> str:
        if not IS_WINDOWS:
            raise StepFailure("This step is Windows-only.")
        if not is_admin():
            raise StepFailure(
                "Administrator rights required. Restart the console with "
                "right-click -> Run as administrator."
            )
        path = str(self.settings.root)
        if (self.settings.logs_source or "").lower() == "remote":
            self.log("On this workstation, not on the remote host: keeps Defender from "
                     "quarantining the evidence fetched into the workspace.", step="defender")
        _, output = await self.run_command(
            ["powershell", "-NoProfile", "-Command",
             f"Add-MpPreference -ExclusionPath {remote_module.ps_quote(path)} ; "
             f"(Get-MpPreference).ExclusionPath"],
            cwd=self.settings.root, step_id="defender", timeout=180,
        )
        # PowerShell returns 0 even when refused, so we re-read the output and
        # require the path to appear in the exclusion list.
        lowered = output.lower()
        if "autorisations suffisantes" in lowered or "must be an administrator" in lowered \
                or "denied" in lowered or "add-mppreference :" in lowered:
            raise StepFailure(
                "Exclusion refused by Defender (insufficient rights). Add it "
                "by hand in Windows Security, or restart as administrator."
            )
        if path.lower() not in lowered:
            raise StepFailure(
                f"{path} does not appear in the exclusion list after the operation."
            )
        return f"{path} excluded from Defender"

    # -- locating the tooling ----------------------------------------------
    # "hayabusa*win*" also matches the downloaded archive: an interrupted
    # download was then "already present" for good.
    NOT_A_PROGRAM = {".zip", ".part", ".gz", ".7z", ".sha256", ".pdb", ".txt", ".md", ".log",
                     ".lic", ".yml", ".csv"}

    def _locate(self, patterns: tuple[str, ...], home: Path | None = None) -> Path | None:
        """Find a binary, its own folder first.

        Each tool owns a folder under tools/, which is where we look before
        widening the search. Patterns are globs so the version number in the
        filename never matters.
        """
        from .config import PROJECT_DIR

        roots: list[Path] = []
        if home is not None:
            roots.append(home)
        roots += [self.settings.tools_dir, self.settings.root, PROJECT_DIR, Path.cwd()]

        # Never from evidence\\ or output\\: a disk image leaves the suspect's
        # own executables there, and a file named CyLR.exe among them would
        # have been launched, elevated, on the analyst's machine.
        off_limits = {(root / name).resolve() for root in roots for name in ("evidence", "output")}

        def usable(candidate: Path) -> bool:
            if candidate.suffix.lower() in self.NOT_A_PROGRAM or not candidate.is_file():
                return False
            # An antivirus empties a file it dislikes and leaves the name: that
            # tool was reported as present, then failed three steps later.
            if not candidate.stat().st_size:
                return False
            return not off_limits & set(candidate.resolve().parents)

        def newest(found) -> Path | None:
            """By version number: in alphabetical order 3.6.0 came before
            4.6.1, and 4.10 before 4.6."""
            return max((f for f in sorted(found, reverse=True) if usable(f)),
                       key=lambda f: tool_version(f.name), default=None)

        seen: set[Path] = set()
        for root in roots:
            if not root.exists() or root in seen:
                continue
            seen.add(root)
            for pattern in patterns:
                match = newest(root.glob(pattern))
                if match:
                    return match
        for root in seen:
            for pattern in patterns:
                match = newest(root.rglob(pattern))
                if match:
                    return match
        return None

    def find_cylr(self) -> Path | None:
        return self._locate(("CyLR.exe", "cylr.exe", "CyLR"), self.settings.cylr_dir)

    def find_thor(self) -> Path | None:
        return self._locate(("thor64-lite.exe", "thor-lite.exe", "thor64-lite",
                             "thor-lite"), self.settings.thor_dir)

    def find_hayabusa(self) -> Path | None:
        return self._locate((HAYABUSA_BIN, "hayabusa*.exe", "hayabusa*win*",
                             "hayabusa-*-lin-*", "hayabusa-*-mac-*"),
                            self.settings.hayabusa_dir)

    async def _resolve_release(self, client: httpx.AsyncClient, key: str) -> tuple[str, str]:
        """Ask GitHub for the current release asset, fall back to a pinned URL.

        Pinning a version means the download breaks the day upstream moves on;
        resolving it means the console keeps working unattended.
        """
        source = TOOL_SOURCES[key]
        try:
            response = await client.get(
                f"https://api.github.com/repos/{source['repo']}/releases/latest",
                headers={"Accept": "application/vnd.github+json"}, timeout=30,
            )
            if response.status_code == 200:
                data = response.json()
                pattern = re.compile(source["asset"])
                for asset in data.get("assets", []):
                    if pattern.search(asset.get("name", "")):
                        return asset["browser_download_url"], data.get("tag_name", "latest")
        except (httpx.HTTPError, ValueError):
            pass
        return source["fallback"], "pinned fallback"

    async def _fetch_tool(self, client: httpx.AsyncClient, key: str, target_dir: Path) -> Path | None:
        """Download and unpack one tool into its own folder."""
        target_dir.mkdir(parents=True, exist_ok=True)
        url, version = await self._resolve_release(client, key)
        self.log(f"{key}: {version} — {url}", step="tools")

        archive = target_dir / url.rsplit("/", 1)[-1]
        await self._download(client, url, archive, "tools")

        if archive.suffix.lower() == ".zip":
            if not zipfile.is_zipfile(archive):
                self.log(f"{archive.name} is not a usable archive.", level="error", step="tools")
                archive.unlink(missing_ok=True)
                return None
            with zipfile.ZipFile(archive) as zf:
                zf.extractall(target_dir)
            archive.unlink(missing_ok=True)

        # Some archives nest everything one level down; flatten so the binary
        # sits where the search expects it.
        finder = {"cylr": self.find_cylr, "hayabusa": self.find_hayabusa}[key]
        binary = finder()
        if binary and binary.parent != target_dir:
            try:
                moved = target_dir / binary.name
                if not moved.exists():
                    shutil.copy2(binary, moved)
                    binary = moved
            except OSError:
                pass
        # zipfile drops Unix permission bits: on Linux the extracted binary
        # cannot be launched until it is marked executable again.
        if binary and not IS_WINDOWS:
            try:
                binary.chmod(binary.stat().st_mode | 0o111)
            except OSError:
                pass
        return binary

    async def _newer_hayabusa(self, client: httpx.AsyncClient, current: Path) -> Path | None:
        """Fetch a later Hayabusa than the one in place, when there is one.

        The first version downloaded used to stay for ever. Nothing here may
        fail the step: the version in place still works.
        """
        try:
            url, version = await asyncio.wait_for(self._resolve_release(client, "hayabusa"), 10)
            if version == "pinned fallback" or tool_version(version) <= tool_version(current.name):
                return None
            self.log(f"Hayabusa {version} is out, this one is "
                     f"{'.'.join(map(str, tool_version(current.name))) or 'of unknown version'}.",
                     step="tools")
            binary = await self._fetch_tool(client, "hayabusa", self.settings.hayabusa_dir)
        except (httpx.HTTPError, StepFailure, OSError, asyncio.TimeoutError, zipfile.BadZipFile) as exc:
            self.log(f"Hayabusa not updated ({exc.__class__.__name__}): the version in place is used.",
                     level="warn", step="tools")
            return None
        return binary if binary is not None and binary != current else None

    async def step_tools(self) -> str:
        """Make sure each tool sits in its own folder, downloading what is missing."""
        settings = self.settings
        for directory in settings.tool_dirs:
            directory.mkdir(parents=True, exist_ok=True)

        if settings.demo_mode:
            self.log("Demonstration mode: no download.", level="warn", step="tools")
            present = [p.name for p in (self.find_cylr(), self.find_hayabusa()) if p]
            return f"{len(present)} tool(s) located" if present else "no tool required"

        found: list[str] = []
        fetched: list[str] = []

        wanted = [("hayabusa", self.find_hayabusa, settings.hayabusa_dir)]
        if (settings.logs_source or "collector").lower() in ("collector", "remote"):
            wanted.insert(0, ("cylr", self.find_cylr, settings.cylr_dir))
        else:
            self.log("CyLR not needed: the evidence source is not a live collection.",
                     step="tools")

        async with httpx.AsyncClient(timeout=900, follow_redirects=True) as client:
            for key, finder, target_dir in wanted:
                binary = finder()
                if binary is not None:
                    self.log(f"{key} already present: {binary}", level="ok", step="tools")
                    if key == "hayabusa":
                        newer = await self._newer_hayabusa(client, binary)
                        if newer is not None:
                            fetched.append(newer.name)
                            continue
                    found.append(binary.name)
                    continue
                self.log(f"{key} missing — fetching from GitHub.", level="warn", step="tools")
                try:
                    binary = await self._fetch_tool(client, key, target_dir)
                except httpx.HTTPError as exc:
                    self.log(f"No download: {type(exc).__name__}. Without Internet access, "
                             f"unzip the release into {target_dir}.", level="error", step="tools")
                    binary = None
                except StepFailure as exc:     # one tool missing upstream, still try the other
                    self.log(str(exc), level="error", step="tools")
                    binary = None
                if binary is None:
                    emptied = [p.name for p in target_dir.glob("*") if p.is_file()
                               and not p.stat().st_size]
                    self.log(f"{key} could not be installed."
                             + (f" {', '.join(emptied)} is empty: an antivirus probably blocked it. "
                                "Exclude the folder, then run this step again." if emptied else ""),
                             level="error", step="tools")
                    continue
                fetched.append(binary.name)

        thor = self.find_thor()
        if thor is None:
            self.log(
                "THOR Lite is not downloadable (Nextron requires registration). "
                f"Drop thor64-lite.exe and its .lic file into {settings.thor_dir}.",
                level="warn", step="tools",
            )
        else:
            self.log(f"thor already present: {thor}", level="ok", step="tools")
            found.append(thor.name)

        for path in (self.find_cylr(), self.find_hayabusa(), thor):
            if path:
                self.log(f"{path.name}  sha256={sha256_file(path)}", step="tools")

        missing = [f"{key} (expected in {folder})" for key, finder, folder in wanted
                   if finder() is None]
        if missing:
            raise StepFailure("Missing tool: " + ", ".join(missing) + ".")
        self.steps["tools"].artifacts = found + fetched
        return f"{len(found)} present, {len(fetched)} downloaded"

    async def _download(self, client: httpx.AsyncClient, url: str, target: Path, step_id: str) -> None:
        self.log(f"Downloading {url}", step=step_id)
        target.parent.mkdir(parents=True, exist_ok=True)
        downloaded = 0
        last_report = 0.0
        async with client.stream("GET", url) as response:
            if response.status_code >= 400:
                raise StepFailure(f"HTTP {response.status_code} on {url}")
            total = int(response.headers.get("content-length") or 0)
            partial = target.with_name(target.name + ".part")
            with partial.open("wb") as handle:
                async for chunk in response.aiter_bytes(262144):
                    handle.write(chunk)
                    downloaded += len(chunk)
                    now = time.monotonic()
                    if now - last_report > 1.0:
                        last_report = now
                        if total:
                            pct = downloaded * 100 // total
                            self.log(f"  {target.name}: {pct}% ({downloaded // 1048576} MB)",
                                     level="out", step=step_id)
                        else:
                            self.log(f"  {target.name}: {downloaded // 1048576} MB",
                                     level="out", step=step_id)
        partial.replace(target)
        self.log(f"Received {downloaded // 1024} KB into {target}", level="ok", step=step_id)

    async def step_collect(self) -> str:
        wanted, previous = self._evidence_now(), self.evidence
        # Until this collection succeeds, there is no evidence in hand.
        self.logs_dir = self.logs_origin = self.evidence = self.collected = None
        self.image = self.remote = None
        opened, self.imported = self.imported, None
        if opened or (previous is not None and previous != wanted):
            self.log("Other evidence than the previous run: its results are cleared.",
                     level="warn", step="collect")
            self.report = self.thor = self.ai = self.system = None
            self.mft = self.mft_table = None
            self._log_hosts = set()
            self.uid = uuid.uuid4().hex
        summary = await self._collect()
        self.logs_origin, self.evidence = wanted["source"], wanted
        return summary

    async def _collect(self) -> str:
        settings = self.settings
        if settings.demo_mode:
            return await self._demo_collect()

        source = (settings.logs_source or "collector").lower()
        if source in ("live", "custom"):
            return self._use_existing_logs(source)
        if source == "image":
            return await self._collect_from_image()
        if source == "remote":
            cylr = self.find_cylr()
            if cylr is None:
                raise StepFailure(
                    f"CyLR.exe not found. Run the \"Locate the tooling\" step to "
                    f"download it, or drop it into {settings.cylr_dir}: it is "
                    "pushed from here to the remote host.")
            return await self._collect_remote(cylr)

        if not is_admin():
            raise StepFailure(
                "Collection requires elevation to read the logs, the registry "
                "and the raw disk. Restart the console as administrator."
            )

        cylr = self.find_cylr()
        if cylr is None:
            raise StepFailure(
                f"CyLR.exe not found. Run the \"Locate the tooling\" step to "
                f"download it, or drop it into {settings.cylr_dir}."
            )
        return await self._collect_with_cylr(cylr)

    async def _collect_with_cylr(self, cylr: Path) -> str:
        """CyLR with no argument already collects its full default target set.

        We only impose the output folder, the archive name and its own log, so
        that everything lands inside the workspace.
        """
        settings = self.settings
        settings.evidence_dir.mkdir(parents=True, exist_ok=True)
        settings.output_dir.mkdir(parents=True, exist_ok=True)

        archive_name = f"{settings.case_slug}.zip"
        self._set_aside(settings.evidence_dir / archive_name, "collect")
        before = set(settings.evidence_dir.glob("*.zip"))
        args = [
            str(cylr),
            "-od", str(settings.evidence_dir),
            "-of", archive_name,
            "-l", str(settings.output_dir / "cylr.log"),
            *split_args(settings.cylr_args),
        ]
        self.log(f"Collector: CyLR ({cylr})", level="ok", step="collect")

        code, output = await self.run_command(args, cwd=cylr.parent, step_id="collect")

        archive = settings.evidence_dir / archive_name
        if not archive.exists():
            # CyLR falls back to the hostname if -of is refused. Only an archive
            # that was not there before is this run's.
            archive = next((p for p in sorted(settings.evidence_dir.glob("*.zip"))
                            if p.is_file() and p not in before), None)
        if archive is None or not archive.exists():
            hint = ""
            if "--force-native" not in settings.cylr_args:
                hint = (" If raw NTFS reading fails on this disk, add "
                        "--force-native to the CyLR arguments: it then falls "
                        "back to the Windows API.")
            raise StepFailure(f"CyLR produced no archive — {explain_exit(code)}.{hint}")

        # Off the event loop: several GB froze the page and the Stop button.
        produced = await self._worker(self._unpack_collection, archive)
        self.logs_dir = self._find_logs_dir(extra=produced, only=True)
        if self.logs_dir is None:
            raise StepFailure(
                f"Archive {archive.name} unpacked but it contains no event "
                "logs. Try --force-native in the CyLR arguments."
            )
        if code != 0:
            self.log(f"CyLR returned {explain_exit(code)} — collection may be "
                     "partial.", level="warn", step="collect")
        self.steps["collect"].artifacts = [archive.name]
        return f"{human_size(archive.stat().st_size)} collected by CyLR"

    # -- remote triage ----------------------------------------------------
    def _remote_transport(self):
        settings = self.settings
        try:
            return remote_module.open_transport(
                settings.remote_host.strip(), settings.remote_user.strip(),
                settings.remote_password, settings.remote_ssl)
        except remote_module.RemoteError as exc:
            raise StepFailure(str(exc)) from exc

    async def _remote_hello(self, transport) -> dict:
        """Who answered, and with which rights. A session without the
        administrator token reads nothing useful: say so before pushing CyLR."""
        code, text = await asyncio.to_thread(
            transport.run, ["powershell", "-NoProfile", "-Command", remote_module.HELLO], 60)
        try:
            hello = json.loads(text.strip().splitlines()[-1])
        except (json.JSONDecodeError, IndexError):
            raise StepFailure(f"{transport.host} answered but not as expected: {text[:200]}")
        if not hello.get("admin"):
            raise StepFailure(
                f"Connected to {hello.get('hostname')} but without administrator "
                "rights. Use an account in that host's Administrators group (for a "
                "local account, UAC remote restrictions also apply: "
                "LocalAccountTokenFilterPolicy).")
        return hello

    async def _collect_remote(self, cylr: Path) -> str:
        """Push CyLR, run it on the remote host, fetch and verify the archive,
        leave nothing behind, then continue exactly like a local collection."""
        settings = self.settings
        settings.evidence_dir.mkdir(parents=True, exist_ok=True)
        settings.output_dir.mkdir(parents=True, exist_ok=True)
        transport = self._remote_transport()
        safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in settings.case_name)[:60]
        workdir = f"C:\\Windows\\Temp\\Kage-{safe}"
        archive_name = f"{settings.case_slug}.zip"
        record: dict = {"host": settings.remote_host, "transport": "", "workdir": workdir,
                        "started": datetime.now(timezone.utc).isoformat(timespec="seconds")}
        ps = lambda script: ["powershell", "-NoProfile", "-Command", script]  # noqa: E731

        try:
            self.log(f"Connecting to {settings.remote_host or transport.host}…", step="collect")
            hello = await self._remote_hello(transport)
            record.update(hostname=hello.get("hostname"), os=hello.get("os"),
                          transport=transport.label,
                          account=settings.remote_user or "current Windows session")
            self.log(f"Connected to {hello.get('hostname')} ({hello.get('os')}) over "
                     f"{transport.label}, as administrator.", level="ok", step="collect")

            await asyncio.to_thread(transport.run, ps(
                f"New-Item -ItemType Directory -Force -Path {remote_module.ps_quote(workdir)} | Out-Null"), 60)
            remote_cylr = f"{workdir}\\CyLR.exe"
            self.log(f"Pushing {cylr.name} to {workdir}…", step="collect")
            await asyncio.to_thread(transport.put, cylr, remote_cylr)
            record["cylr_sha256"] = remote_module.sha256_file(cylr)

            args = [remote_cylr, "-od", workdir, "-of", archive_name,
                    "-l", f"{workdir}\\cylr.log",
                    *split_args(settings.cylr_args)]
            self.log("Collector: CyLR, running on the remote host (a few minutes, "
                     "the output arrives when it ends)…", level="ok", step="collect")
            code, output = await self._remote_long(transport, args, 0, "collect")
            for line in output.splitlines()[-40:]:
                if line.strip():
                    self.log(line.rstrip(), level="out", step="collect")

            remote_archive = f"{workdir}\\{archive_name}"
            _, digest = await asyncio.to_thread(transport.run, ps(
                f"(Get-FileHash -Algorithm SHA256 -LiteralPath "
                f"{remote_module.ps_quote(remote_archive)}).Hash"), 3600)
            remote_hash = (digest.strip().splitlines() or [""])[-1].strip().lower()
            if not re.fullmatch(r"[0-9a-f]{64}", remote_hash):
                raise StepFailure(f"CyLR produced no archive on {hello.get('hostname')} "
                                  f"— {explain_exit(code)}.")

            local = settings.evidence_dir / archive_name
            self._set_aside(local, "collect")
            started = time.monotonic()
            last = [0.0]

            def progress(done: int, total: int) -> None:
                now = time.monotonic()
                if now - last[0] >= 5 or done == total:
                    last[0] = now
                    rate = done / max(now - started, 0.001) / 1024 ** 2
                    self.log(f"Fetching {archive_name}: {human_size(done)} / "
                             f"{human_size(total)} ({rate:.1f} MB/s)", step="collect")

            await asyncio.to_thread(transport.get, remote_archive, local, progress)
            local_hash = await asyncio.to_thread(remote_module.sha256_file, local)
            if local_hash != remote_hash:
                raise StepFailure(f"Archive damaged in transit: SHA-256 {local_hash[:16]}… "
                                  f"here, {remote_hash[:16]}… on the host. Run the step again.")
            record.update(archive=archive_name, archive_sha256=local_hash,
                          size=local.stat().st_size, cylr_exit=code)
            self.log(f"Archive verified: SHA-256 {local_hash} matches the host's.",
                     level="ok", step="collect")
        except remote_module.RemoteError as exc:
            raise StepFailure(str(exc)) from exc
        finally:
            # Leave the target as it was found, even after a failure.
            try:
                record["cleaned"] = await self._clean_remote(transport, workdir, "collect")
            except Exception as exc:  # noqa: BLE001
                self.log(f"Could not remove {workdir} on the remote host: {exc}",
                         level="warn", step="collect")
                record["cleaned"] = False
            transport.close()

        record["ended"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        manifest = settings.output_dir / f"{settings.case_slug}-remote-manifest.json"
        manifest.write_text(json.dumps(record, indent=2), encoding="utf-8")
        self.remote = {**record, "manifest": manifest.name}

        produced = await self._worker(self._unpack_collection, local)
        self.logs_dir = self._find_logs_dir(extra=produced, only=True)
        if self.logs_dir is None:
            raise StepFailure(f"Archive {archive_name} unpacked but it contains no event "
                              "logs. Try --force-native in the CyLR arguments.")
        self.steps["collect"].artifacts = [archive_name, manifest.name]
        return (f"{human_size(record['size'])} collected by CyLR on "
                f"{record.get('hostname')}, verified")

    async def _remote_long(self, transport, argv: list[str], limit: float, step_id: str):
        """A long command on the target. Its output only comes back at the end,
        so say every few minutes that it is still going, as a local scan does.
        `limit` 0 means none: how long to wait is the analyst's decision."""
        started = time.monotonic()

        async def tick() -> None:
            while True:
                await asyncio.sleep(180)
                self.log(f"… still running on the remote host "
                         f"({(time.monotonic() - started) / 60:.0f} min)",
                         level="warn", step=step_id)

        beat = asyncio.create_task(tick())
        try:
            return await asyncio.to_thread(transport.run, argv, limit)
        finally:
            beat.cancel()

    async def _clean_remote(self, transport, workdir: str, step_id: str) -> bool:
        """Remove the working folder from the target, and check that it is gone."""
        _, answer = await asyncio.to_thread(
            transport.run, ["powershell", "-NoProfile", "-Command",
                            remote_module.cleanup_script(workdir)], 120)
        if remote_module.LEFT_MARK in answer:
            self.log(f"{workdir} is STILL on the remote host (a file in it is in use). "
                     "Remove it by hand.", level="error", step=step_id)
            return False
        if remote_module.GONE_MARK not in answer:
            self.log(f"Clean-up not confirmed by the remote host: check that {workdir} is gone.",
                     level="error", step=step_id)
            return False
        self.log(f"Removed {workdir} from the remote host.", step=step_id)
        return True

    async def _system_from_remote(self) -> str:
        transport = self._remote_transport()
        try:
            hello = await self._remote_hello(transport)

            async def run(argv: list[str], timeout: float) -> str:
                try:
                    _, text = await asyncio.to_thread(transport.run, argv, timeout)
                except remote_module.RemoteTimeout as exc:
                    # As on a live host: one slow command leaves its card
                    # empty, it does not cancel the rest of the capture.
                    self.log(str(exc), level="warn", step="system")
                    return ""
                return text

            async def root_entries() -> list[dict]:
                listing = remote_module.parse_listing(await run(
                    ["powershell", "-NoProfile", "-Command", remote_module.ROOT_LISTING], 120))
                return sysinfo_module.analyse_root_entries(listing, prefix="C:\\")

            self.log(f"Reading the system context of {hello.get('hostname')} over "
                     f"{transport.label}…", step="system")
            return await self._capture_system(run, root_entries, "C:\\", "remote")
        except remote_module.RemoteError as exc:
            raise StepFailure(str(exc)) from exc
        finally:
            transport.close()

    def _unpack_collection(self, archive: Path,
                           stopped: Callable[[], bool] = lambda: False) -> list[Path]:
        """Unpack the collection archive, flagging whatever looks wrong.

        An archive of a few dozen kilobytes means the collection failed;
        better to say so immediately than let Hayabusa work on nothing.
        """
        size_kb = archive.stat().st_size // 1024
        self.log(f"Archive produced: {archive.name} ({size_kb} KB)", step="collect")

        if not zipfile.is_zipfile(archive):
            self.log(
                f"{archive.name} is not a usable ZIP archive — empty or "
                "interrupted collection.",
                level="error", step="collect",
            )
            return []

        # A folder of its own: unpacked over an earlier collection, logs that
        # only the earlier host had stayed there and were analysed as well.
        target = self.settings.evidence_dir / archive.stem
        self._set_aside(target, "collect")
        target.mkdir(parents=True, exist_ok=True)
        try:
            with zipfile.ZipFile(archive) as zf:
                damaged = zf.testzip()
                if damaged:
                    self.log(f"Archive damaged from {damaged} onwards.",
                             level="warn", step="collect")
                members = zf.namelist()
                for member in members:
                    if stopped():
                        raise Stopped
                    zf.extract(member, target)
        except (zipfile.BadZipFile, OSError) as exc:
            self.log(f"Could not unpack: {exc}", level="error", step="collect")
            return []

        self.log(f"{len(members)} item(s) extracted into {target}",
                 level="ok", step="collect")
        self.collected = target
        return [target]

    def _open_image(self):
        """Open the configured image once and reuse it across steps."""
        path = Path(self.settings.image_path.strip().strip('"')) if self.settings.image_path else None
        if path is None or not str(path):
            raise StepFailure("Disk image selected as the evidence source, but no image "
                              "path is set. Fill in Settings → Disk image.")
        if self._image_target is not None and self.image and self.image.get("path") == str(path):
            return self._image_target, path
        try:
            target = image_module.open_image(path)
        except image_module.ImageError as exc:
            raise StepFailure(str(exc)) from exc
        self._image_target = target
        return target, path

    async def _collect_from_image(self) -> str:
        """Dead-disk triage: extract what the chain needs from a disk image.

        No CyLR, no elevation: the image is opened read-only and the event
        logs, registry hives, prefetch and executable content are copied into
        evidence\\<case>\\image, each with its SHA-256 in a manifest.
        """
        settings = self.settings
        loop = asyncio.get_running_loop()

        def progress(message: str, level: str = "info") -> None:
            loop.call_soon_threadsafe(self.log, message, level, "collect")

        self.log(f"Opening {settings.image_path} …", step="collect")
        target, path = await asyncio.to_thread(self._open_image)
        fingerprint = await asyncio.to_thread(image_module.image_fingerprint, path)
        shortfall = await asyncio.to_thread(image_module.disk_shortfall, target)
        if shortfall:
            fingerprint["missing"].append(shortfall)
        incomplete = "; ".join(fingerprint["missing"])
        if incomplete:
            self.log(f"THIS IMAGE IS INCOMPLETE: {incomplete}. What can be read is analysed, "
                     "but logs, accounts and files may be missing or cut.",
                     level="error", step="collect")
        host = await asyncio.to_thread(image_module.describe_host, target, path)
        self.log(f"{fingerprint['format']} · {fingerprint['size'] / 1024 ** 3:.2f} GB · "
                 f"Windows found: {host.get('os_name') or 'unknown edition'} "
                 f"on {host.get('hostname') or 'an unnamed host'}", level="ok", step="collect")

        # The image against the hash recorded when it was acquired.
        acquired = await asyncio.to_thread(image_module.acquisition_check, target, path)
        fingerprint["acquisition"] = acquired
        fingerprint["damage"] = []
        if acquired.get("check") == "match":
            self.log(f"Content matches the acquisition MD5 {acquired['md5']}.",
                     level="ok", step="collect")
        elif acquired.get("check") == "MISMATCH":
            fingerprint["damage"].append("content no longer matches its acquisition MD5")
        elif acquired:
            self.log(f"Acquisition MD5 {acquired['md5']} — {acquired['check']}.", step="collect")

        # Folders flagged at the disk root get their executables extracted
        # too: C:\\Tools is exactly where an intruder leaves things.
        listing = await asyncio.to_thread(image_module.root_listing, target)
        flagged = [e["name"] for e in sysinfo_module.analyse_root_entries(listing)
                   if e["kind"] == "folder"]

        destination = settings.evidence_dir / settings.case_slug / "image"
        if destination.exists():
            shutil.rmtree(destination, ignore_errors=True)
        result = await self._worker(
            image_module.extract, target, destination, settings.image_files_mb,
            flagged, progress,
        )
        blocks = await asyncio.to_thread(image_module.damaged_blocks, target)
        if blocks:
            fingerprint["damage"].append(f"{blocks} damaged block(s) read")
        damage = "; ".join(fingerprint["damage"])
        if damage:
            self.log(f"THIS IMAGE IS DAMAGED: {damage}. Unreadable blocks were read as zeros, "
                     "so events and files may be missing or altered. Work from another copy "
                     "if there is one.", level="error", step="collect")
        if not result["counts"]["logs"]:
            raise StepFailure(
                (f"The image is INCOMPLETE ({incomplete}). " if incomplete else "")
                + (f"The image is DAMAGED ({damage}). " if damage else "")
                + f"No event log found in {path.name} under "
                "Windows\\System32\\winevt\\Logs. The timeline cannot be built."
                + ("" if incomplete else " If this disk should have logs, the image file "
                   "may be damaged or cut short: compare its size and hash with the original."))

        manifest = image_module.write_manifest(
            result, fingerprint, host,
            settings.output_dir / f"{settings.case_slug}-image-manifest.json",
        )
        self.logs_dir = destination / "Logs"
        self.collected = destination
        self.image = {**fingerprint, "host": host, "counts": result["counts"],
                      "extracted_to": str(destination), "manifest": manifest.name}
        hashes = len([entry for entry in result["manifest"] if entry["sha256"]])
        self.log(f"Manifest with {hashes} SHA-256 hashes: {manifest}",
                 level="ok", step="collect")
        if result["counts"]["failed"]:
            self.log(f"{result['counts']['failed']} file(s) could not be extracted; the manifest "
                     "names each one and why.", level="warn", step="collect")
        if result["counts"]["incomplete"]:
            self.log(f"{result['counts']['incomplete']} file(s) came out short or damaged; "
                     "the manifest names them.", level="error", step="collect")
        self.steps["collect"].artifacts = [manifest.name]
        counts = result["counts"]
        return (("INCOMPLETE IMAGE — " if incomplete else "")
                + ("DAMAGED IMAGE — " if damage else "") + f"{counts['logs']} logs · {counts['hives']} hives · "
                f"{counts['files']} executables from {path.name}")

    def _use_existing_logs(self, source: str) -> str:
        """Bypass the collector and work on logs that are already reachable.

        Hayabusa opens EVTX read-only, so reading them in place on a live
        machine works, give or take a few locked files.
        """
        settings = self.settings
        if source == "custom":
            if not settings.logs_path:
                raise StepFailure(
                    "Custom log folder selected but no path configured in the "
                    "settings."
                )
            path = Path(settings.logs_path)
        else:
            path = Path(LIVE_LOGS)

        if not path.is_dir():
            raise StepFailure(f"Folder not found: {path}")

        # Hayabusa reads the folder and everything below it. Keeping only one
        # sub-folder left the others out: 66 logs analysed out of 599.
        evtx = [p for p in path.rglob("*") if p.suffix.lower() == ".evtx" and p.is_file()]
        if not evtx:
            raise StepFailure(f"No .evtx file in {path}")
        folders = {p.parent for p in evtx}
        if len(folders) == 1:      # the root of a CyLR or KAPE output
            path = folders.pop()
        else:
            self.log(f"Logs spread over {len(folders)} folders: all of them are analysed, as one "
                     "case.", level="warn", step="collect")

        total_mo = sum(f.stat().st_size for f in evtx) // (1024 * 1024)
        self.logs_dir = path
        self.log(f"Logs read in place: {path}", level="ok", step="collect")
        self.log(f"{len(evtx)} EVTX file(s), {total_mo} MB in total.", step="collect")
        if source == "live":
            self.log(
                "Reading a live machine: no frozen copy, no hash. Avoid this "
                "when the case needs evidentiary value.",
                level="warn", step="collect",
            )
        return f"{len(evtx)} EVTX from {path}"

    def _find_logs_dir(self, extra: list[Path] | None = None, only: bool = False) -> Path | None:
        """Find the log folder produced by the collector.

        After a collection, `only` restricts the search to what that archive
        unpacked: searching the whole workspace could pick an older collection,
        another host's logs, or this workstation's own. Without a collection in
        this session, only the evidence folder is searched, never the rest of
        the workspace.
        """
        roots = list(extra or []) if only else [*(extra or []), self.settings.evidence_dir]
        candidates: list[Path] = []
        for root in roots:
            if not root.exists():
                continue
            for name in ("Logs", "logs", "EventLogs", "Event Logs"):
                # C:\\Windows\\Logs is a "Logs" folder too, without one event log.
                candidates += [p for p in root.rglob(name)
                               if p.is_dir() and next(p.glob("*.evtx"), None)]
        if candidates:
            return max(candidates, key=lambda p: p.stat().st_mtime)

        # Fallback: the directory holding the most EVTX files.
        counts: dict[Path, int] = {}
        for root in roots:
            if not root.exists():
                continue
            for evtx in root.rglob("*.evtx"):
                counts[evtx.parent] = counts.get(evtx.parent, 0) + 1
        return max(counts, key=counts.get) if counts else None

    async def _demo_collect(self) -> str:
        from .demo import build_demo_evidence

        self.log("Demonstration mode: generating a synthetic artefact set.",
                 level="warn", step="collect")
        self.logs_dir = build_demo_evidence(self.settings, self.log)
        return str(self.logs_dir)

    async def step_system(self) -> str:
        """Capture the machine's state: accounts, sockets, disk root.

        Everything is read-only. None of this appears in an event log, and it
        is the first thing an analyst asks for.
        """
        summary = await self._capture()
        # Replayed after the analysis: score and indicators follow.
        self._relate_system()
        if self.report:
            self._merge_system_iocs()
            self._rescore()
        return summary

    async def _capture(self) -> str:
        settings = self.settings
        if settings.demo_mode:
            from .demo import demo_system

            self.log("Demonstration mode: synthetic system context.",
                     level="warn", step="system")
            self.system = demo_system()
            return self._system_summary()

        if (settings.logs_source or "").lower() == "image":
            return await self._system_from_image()

        if (settings.logs_source or "").lower() == "remote":
            return await self._system_from_remote()

        if not IS_WINDOWS:
            raise StepFailure("Live system capture needs Windows. To analyse a "
                              "host from Linux, use a disk image as the evidence source.")

        async def run(argv: list[str], timeout: float) -> str:
            return await self.probe(argv, cwd=settings.root, timeout=timeout)

        drive = Path(settings.root.anchor or "C:\\")
        return await self._capture_system(
            run, lambda: sysinfo_module.analyse_root(drive), str(drive), "live")

    async def _capture_system(self, run, root_entries, root_path: str, source: str) -> str:
        """The live capture, whatever runs the commands: this machine, or a
        remote host over WinRM. Same commands, same parsers, same findings."""
        context: dict = {"collected_at": time.time(), "source": source}

        # -- machine identity
        self.log("Reading the configuration…", step="system")
        raw = await run(["systeminfo"], 180)
        context["host"] = sysinfo_module.parse_systeminfo(raw)
        # systeminfo prints dates in the host's local time and locale
        # ("1/1/2025, 12:00:00 AM" or "01/01/2025, 00:00:00"); the console and
        # the report work in UTC. One CIM query gives exact instants, plus the
        # release name and time zone the disk-image path already shows.
        context["host"].update(sysinfo_module.parse_osinfo(await run(
            ["powershell", "-NoProfile", "-Command", sysinfo_module.OSINFO_SCRIPT], 120)))

        # -- local accounts and administrators
        self.log("Enumerating accounts…", step="system")
        users_json = await run(
            ["powershell", "-NoProfile", "-Command",
             "Get-LocalUser | Select-Object Name,Enabled,SID,LastLogon,"
             "PasswordLastSet,Description | ConvertTo-Json -Compress"], 120)
        admins_json = await run(
            ["powershell", "-NoProfile", "-Command",
             "Get-LocalGroupMember -Group (Get-LocalGroup -SID "
             "'S-1-5-32-544').Name | Select-Object Name | ConvertTo-Json -Compress"], 120)
        context["users"] = sysinfo_module.parse_users(users_json, admins_json)

        # -- sockets, matched to their owning process
        self.log("Reading connections and listening ports…", step="system")
        tasks = await run(["tasklist", "/fo", "csv", "/nh"], 120)
        netstat = await run(["netstat", "-ano"], 180)
        context["connections"] = sysinfo_module.parse_netstat(
            netstat, sysinfo_module.parse_tasklist(tasks)
        )
        context["network"] = sysinfo_module.network_summary(context["connections"])

        # -- root of the system drive
        self.log("Inspecting the disk root…", step="system")
        context["root_entries"] = await root_entries() if asyncio.iscoroutinefunction(
            root_entries) else root_entries()
        context["root_path"] = root_path

        # -- logging: what the machine was able to see
        self.log("Auditing the logging configuration…", step="system")
        noms = ",".join(f"'{c[0]}'" for c in sysinfo_module.IMPORTANT_CHANNELS)
        channels_json = await run(
            ["powershell", "-NoProfile", "-Command",
             f"Get-WinEvent -ListLog {noms} -ErrorAction SilentlyContinue | "
             "Select-Object LogName,IsEnabled,RecordCount,FileSize,"
             "MaximumSizeInBytes,LastWriteTime | ConvertTo-Json -Compress"], 180)
        auditpol = await run(["auditpol", "/get", "/category:*", "/r"], 120)
        context["coverage"] = sysinfo_module.audit_coverage(
            sysinfo_module.parse_channels(channels_json),
            sysinfo_module.evtx_inventory(self.logs_dir),
            sysinfo_module.parse_auditpol(auditpol),
        )

        context["findings"] = sysinfo_module.system_findings(context)
        self.system = context
        self.bus.emit("system", system=context)
        return self._system_summary()

    async def _system_from_image(self) -> str:
        """Rebuild the system context from the registry of a disk image.

        What a dead disk can tell: identity, accounts, what starts on its own,
        what sits at the disk root, which logs existed. What it cannot: open
        sockets and running processes — the network card says so instead of
        reporting a reassuring zero.
        """
        target, path = await asyncio.to_thread(self._open_image)
        self.log("Reading identity, accounts and autoruns from the image registry…",
                 step="system")
        host = await asyncio.to_thread(image_module.describe_host, target, path)
        users = await asyncio.to_thread(image_module.read_accounts, target)
        autoruns = await asyncio.to_thread(image_module.read_autoruns, target)
        listing = await asyncio.to_thread(image_module.root_listing, target)

        # Ages are measured against the last log write, not today: an image
        # acquired months ago would otherwise show nothing as recent.
        inventory = sysinfo_module.evtx_inventory(self.logs_dir)
        reference = None
        if self.logs_dir and self.logs_dir.exists():
            stamps = [p.stat().st_mtime for p in self.logs_dir.glob("*.evtx")]
            manifest = (self.image or {}).get("manifest")
            if manifest:
                try:
                    data = json.loads((self.settings.output_dir / manifest).read_text())
                    stamps = [datetime.fromisoformat(f["modified"]).timestamp()
                              for f in data.get("files", [])
                              if f.get("category") == "event log" and f.get("modified")] or stamps
                except (OSError, ValueError, KeyError):
                    pass
            reference = max(stamps) if stamps else None

        context: dict = {
            "collected_at": time.time(),
            "source": "image",
            "image": path.name,
            "host": host,
            "users": users,
            "connections": [],
            "network": {"available": False, "listening": 0, "established": 0, "flagged": 0,
                        "note": "Not recoverable from a disk image: sockets only exist "
                                "on a running system."},
            "root_entries": sysinfo_module.analyse_root_entries(listing, reference=reference),
            "root_path": "C:\\",
            "autoruns": autoruns,
            "coverage": sysinfo_module.audit_coverage({}, inventory, {}),
        }
        context["findings"] = sysinfo_module.system_findings(context)
        for entry in autoruns:
            if entry["risk"] in ("high", "medium"):
                context["findings"].append({
                    "level": entry["risk"],
                    "title": f"{entry['kind'].capitalize()} persistence: {entry['name']}",
                    "detail": f"{entry['command']} — {', '.join(entry['flags'])}",
                })
        order = {"high": 0, "medium": 1, "low": 2}
        context["findings"].sort(key=lambda f: order.get(f["level"], 3))
        self.system = context
        self.bus.emit("system", system=context)
        return self._system_summary()

    def _system_summary(self) -> str:
        context = self.system or {}
        users = context.get("users", [])
        network = context.get("network", {})
        roots = context.get("root_entries", [])
        admins = len([u for u in users if u.get("admin")])

        self.log(f"{len(users)} local account(s), {admins} of them administrators.",
                 level="ok", step="system")
        if network.get("available", True):
            self.log(f"{network.get('listening', 0)} listening port(s), "
                     f"{network.get('established', 0)} established connection(s), "
                     f"{network.get('flagged', 0)} flagged.", level="ok", step="system")
        else:
            self.log("Network state: not available from a disk image.", step="system")
        autoruns = context.get("autoruns") or []
        if autoruns:
            risky = [a for a in autoruns if a["risk"] != "normal"]
            self.log(f"{len(autoruns)} autorun(s) read from the registry, "
                     f"{len(risky)} flagged.", level="warn" if risky else "ok", step="system")
        if roots:
            self.log(f"{len(roots)} unusual entry(ies) at the disk root.",
                     level="warn", step="system")

        coverage = context.get("coverage") or {}
        if coverage:
            self.log(f"Logging coverage: {coverage['score']}/100 — "
                     f"{coverage['verdict']}",
                     level="ok" if coverage["score"] >= 75 else "warn", step="system")
            if coverage.get("gaps"):
                self.log("Blind spots: " + ", ".join(coverage["gaps"][:6]),
                         level="warn", step="system")
        for finding in (context.get("findings") or [])[:6]:
            self.log(f"⚑ {finding['title']} — {finding['detail']}",
                     level="warn" if finding["level"] != "high" else "error",
                     step="system")
        coverage_score = (context.get("coverage") or {}).get("score")
        suffix = f" · coverage {coverage_score}/100" if coverage_score is not None else ""
        if not network.get("available", True):
            return (f"{len(users)} accounts · {len(autoruns)} autoruns · "
                    f"{len(roots)} root anomalies{suffix}")
        return (f"{len(users)} accounts · {network.get('listening', 0)} ports · "
                f"{len(roots)} root anomalies{suffix}")

    async def step_rules(self) -> str:
        if self.settings.demo_mode:
            self.log("Demonstration mode: rule update simulated.", level="warn", step="rules")
            await asyncio.sleep(0.4)
            return "Rules simulated"
        hayabusa = self.find_hayabusa()
        if hayabusa is None:
            raise StepFailure(f"Hayabusa not found under {self.settings.tools_dir}. Run the \"Locate the tooling\" step.")
        code, _ = await self.run_command([str(hayabusa), "update-rules"],
                                         cwd=self.settings.tools_dir, step_id="rules", timeout=900)
        rules = self._find_rules_dir()
        if code != 0:
            # Hayabusa 4.6 reports a failed update where 4.0 said nothing. On a
            # workstation without Internet that stopped the chain, with a full
            # set of rules on the disk.
            if rules is None:
                raise StepFailure(f"update-rules failed — {explain_exit(code)}. No rule on this "
                                  "machine yet: this step needs Internet access once.")
            self.log(f"Rules not updated (no Internet access?): the ones in {rules} are used.",
                     level="warn", step="rules")
            return f"NOT updated, using the rules in {rules}"
        return f"Rules in {rules}" if rules else "Sigma rules up to date"

    def _find_rules_dir(self) -> Path | None:
        """Hayabusa looks for its rules in ./rules. Depending on where
        update-rules was run they may live elsewhere, so we find them instead
        of letting the timeline command fail."""
        from .config import PROJECT_DIR

        for candidate in (self.settings.tools_dir / "rules",
                          self.settings.root / "rules",
                          PROJECT_DIR / "rules",
                          Path.cwd() / "rules",
                          # Hayabusa's own archive ships a set of rules.
                          self.settings.hayabusa_dir / "rules"):
            if (candidate / "hayabusa").is_dir() or (candidate / "sigma").is_dir():
                return candidate
        return None

    async def _hayabusa_timeline_cmd(self, hayabusa: Path) -> tuple[str, str]:
        """Find the timeline subcommand and its help text.

        Hayabusa 3 called it csv-timeline; version 4 renamed it dfir-timeline.
        Rather than hard-coding a name, we read the help output.
        """
        help_text = await self.probe([str(hayabusa), "help"], cwd=hayabusa.parent)
        if not help_text:
            help_text = await self.probe([str(hayabusa), "--help"], cwd=hayabusa.parent)

        candidates = ("csv-timeline", "dfir-timeline", "json-timeline")

        for candidate in candidates:
            if re.search(rf"\b{candidate}\b", help_text):
                sub_help = await self.probe([str(hayabusa), candidate, "--help"],
                                            cwd=hayabusa.parent)
                return candidate, sub_help

        # The help output gave nothing (empty, unexpected format). Rather than
        # betting on a name, ask each candidate for its own help: the one that
        # answers without "unrecognized" exists.
        self.log("General help unreadable — probing subcommands directly.",
                 level="warn", step="timeline")
        for candidate in candidates:
            sub_help = await self.probe([str(hayabusa), candidate, "--help"],
                                        cwd=hayabusa.parent)
            if sub_help and "unrecognized" not in sub_help.lower():
                self.log(f"Subcommand selected after probing: {candidate}",
                         level="ok", step="timeline")
                return candidate, sub_help

        return "csv-timeline", ""

    @staticmethod
    def _spelling(flag: str, help_text: str) -> str | None:
        """The flag as this version writes it in its help, whatever the case."""
        if not help_text:
            return flag
        match = re.search(r"(?<![\w-])" + re.escape(flag) + r"(?![\w-])", help_text, re.I)
        return match.group(0) if match else None

    @staticmethod
    def _supported(flag: str, help_text: str) -> bool:
        """A flag missing from the help text would fail the whole command."""
        return not help_text or flag in help_text

    async def step_timeline(self) -> str:
        settings = self.settings
        if settings.demo_mode:
            from .demo import build_demo_timeline

            self.log("Demonstration mode: synthetic timeline.", level="warn", step="timeline")
            self._set_aside(settings.timeline_csv, "timeline")
            build_demo_timeline(settings.timeline_csv)
            return str(settings.timeline_csv)

        source = (settings.logs_source or "collector").lower()
        if self.steps["collect"].status == FAILED:
            raise StepFailure("The last collection failed: run it again first. Older logs in "
                              "the evidence folder are not used in its place.")
        if self.logs_dir and self.evidence and self.evidence != self._evidence_now():
            raise StepFailure(
                f"The logs in hand ({self.logs_dir}) were collected from another "
                f"{'folder, image or host' if self.logs_origin == source else 'source'} than the "
                "one now in Settings. Run the collection again first, so the timeline is built "
                "from the right machine.")
        if self.logs_dir and self.logs_origin and self.logs_origin != source:
            raise StepFailure(
                f"The logs in hand were collected from the {self.logs_origin} source "
                f"({self.logs_dir}), but the evidence source is now {source}. Run "
                "the collection again first, so the timeline is built from the right machine.")
        hayabusa = self.find_hayabusa()
        if hayabusa is None:
            raise StepFailure(f"Hayabusa not found under {settings.tools_dir}. Run the \"Locate the tooling\" step.")
        logs = self.logs_dir or self._find_logs_dir()
        if logs and not self.logs_dir:
            self.log(f"No collection in this session: using the most recent logs found in the "
                     f"evidence folder, {logs}. Check that they belong to this case.",
                     level="warn", step="timeline")
        if not logs:
            raise StepFailure("No log directory: run the collection first.")
        self.log(f"Logs analysed: {logs}", step="timeline")
        self.logs_dir = logs
        settings.output_dir.mkdir(parents=True, exist_ok=True)

        # Hayabusa never overwrites its output: it says so, exits 0, and the
        # previous case's timeline was then analysed as this one's.
        self._set_aside(settings.timeline_csv, "timeline")

        subcommand, sub_help = await self._hayabusa_timeline_cmd(hayabusa)
        self.log(f"Hayabusa subcommand: {subcommand}", step="timeline")

        args = [str(hayabusa), subcommand, "-d", str(logs),
                "-o", str(settings.timeline_csv)]
        # Hayabusa 3+ spells these in lower case (--rfc-3339, --utc). Matching
        # "--RFC-3339" and "--UTC" exactly meant both were silently dropped,
        # and the timeline came out in the analyst's local time.
        for flag in ("--no-wizard", "--rfc-3339", "--utc"):
            spelled = self._spelling(flag, sub_help)
            if spelled:
                args.append(spelled)
            else:
                self.log(f"Option {flag} absent from this version — skipped.",
                         step="timeline", ui=False)
        # Since 4.6 the rules that read file and registry auditing (events 4656
        # and 4663) are off unless asked for. By its long name only: -L meant
        # something else in older versions.
        spelled = self._spelling("--enable-sacl-rules", sub_help) if sub_help else None
        if spelled:
            args.append(spelled)
            self.log("Rules based on file and registry auditing: on.", step="timeline")
        # The verbose profile carries each rule's ATT&CK tactics (the kill
        # chain axis) and the log file every detection came from.
        if self._supported("--profile", sub_help):
            args += ["--profile", "verbose"]

        rules = self._find_rules_dir()
        if rules and self._supported("-r", sub_help):
            args += ["-r", str(rules)]
            self.log(f"Sigma rules: {rules}", step="timeline")
        elif not rules:
            self.log("No rule folder found — run update-rules first.",
                     level="warn", step="timeline")

        code, output = await self.run_command(args, cwd=settings.tools_dir,
                                              step_id="timeline")

        # Last resort: Hayabusa names the expected subcommand itself
        # ("tip: a similar subcommand exists: 'dfir-timeline'"). Take it and
        # replay once rather than failing over a rename.
        if "unrecognized subcommand" in output:
            tip = re.search(r"similar subcommand exists:\s*'([\w-]+)'", output)
            if tip and tip.group(1) != subcommand:
                corrected = tip.group(1)
                self.log(f"Hayabusa suggests '{corrected}' — retrying.",
                         level="warn", step="timeline")
                args[1] = corrected
                code, output = await self.run_command(args, cwd=settings.tools_dir,
                                                      step_id="timeline")

        if "unrecognized subcommand" in output or "unexpected argument" in output:
            raise StepFailure(
                "Hayabusa refused the command: "
                + (output.strip().splitlines()[0] if output.strip() else "empty output")
            )
        if not settings.timeline_csv.exists():
            said = next((line.strip() for line in reversed(output.splitlines())
                         if "error" in line.lower()), "")
            raise StepFailure(f"{args[1]} wrote no timeline — {explain_exit(code)}."
                              + (f" Hayabusa says: {timeline_module.plain(said)[:300]}" if said else ""))
        self.steps["timeline"].artifacts = [settings.timeline_csv.name]
        size = settings.timeline_csv.stat().st_size // 1024
        return f"hayabusa-output.csv ({size} KB)"

    async def step_analyse(self) -> str:
        path = self.settings.timeline_csv
        if not path.exists():
            raise StepFailure(f"Timeline missing: {path}")
        self.log(f"Reading {path}", step="analyse")
        report = await asyncio.to_thread(timeline_module.analyse_csv, path)
        if report.errors:
            for error in report.errors[:5]:
                self.log(error, level="warn", step="analyse")
        if not report.total and report.errors and path.stat().st_size > 3:
            raise StepFailure(report.errors[0])
        if not report.total:
            self.log("The timeline holds no event: empty logs, or none that a rule covers. A "
                     "score of 0 here means \"nothing was seen\", not \"nothing happened\".",
                     level="warn", step="analyse")
        self.report = report.to_dict()
        self._log_hosts = {name.split(".")[0].lower() for name in report.computers}
        if self.ai:      # written about the previous timeline
            self.ai = None
            self.bus.emit("ai", ai=None)
        levels = self.report["levels"]
        self.log(
            f"{self.report['total']} events — critical {levels['critical']}, "
            f"high {levels['high']}, medium {levels['medium']}",
            level="ok", step="analyse",
        )
        self.log(f"{len(self.report['iocs'])} indicator(s) extracted.", step="analyse")
        self.steps["analyse"].artifacts = [path.name]
        self._relate_system()
        self._relate_mft()
        self._merge_system_iocs()
        self._merge_yara_iocs()
        self._rescore()
        return f"score {self.report['risk_score']}/100 — {self.report['verdict']}"

    def _rescore(self) -> None:
        """Recompute the score with every source available at this point.

        The timeline alone can only report severity and kill-chain breadth.
        Reputation, YARA hits and live connections arrive from other steps, so
        the score is refreshed whenever one of them lands.
        """
        if not self.report:
            return

        iocs = self.report.get("iocs", [])
        external = {
            "malicious": len([i for i in iocs if i.get("threat") == "malicious"]),
            "suspicious": len([i for i in iocs if i.get("threat") == "suspicious"]),
            "yara_alerts": len((self.thor or {}).get("alerts", [])),
            # Only connections already judged suspicious corroborate anything:
            # a browser talking to Google used to add 4 points to every case.
            "live_connections": len(sysinfo_module.suspicious_peers(
                (self._case_system() or {}).get("connections", []))),
            "coverage": ((self._case_system() or {}).get("coverage") or {}).get("score"),
        }

        report = timeline_module.TimelineReport()
        report.levels = Counter(self.report.get("levels", {}))
        report.tactics = Counter(dict(self.report.get("tactics", [])))
        report.distinct_rules = self.report.get("distinct_rules")
        breakdown = report.score_breakdown(external)

        self.report["risk_score"] = breakdown["score"]
        self.report["score_breakdown"] = breakdown
        self.report["verdict"] = (
            timeline_module.TimelineReport.verdict_for(breakdown["score"], breakdown["confidence"])
            if self.report.get("total") or breakdown["score"]
            else timeline_module.TimelineReport.NOTHING_READ)
        self.bus.emit("score", risk_score=breakdown["score"], score_breakdown=breakdown,
                      verdict=self.report["verdict"])

    def _merge_yara_iocs(self) -> None:
        """Feed YARA hits into the indicator list.

        A hash flagged by a YARA rule is exactly what an analyst wants to look
        up on VirusTotal — leaving it stranded on its own page would mean
        retyping it by hand.
        """
        if not self.report or not self.thor:
            return
        existing = {(i["type"], i["value"].lower()) for i in self.report["iocs"]}
        added = 0
        for alert in self.thor.get("alerts", []):
            digest = (alert.get("sha256") or "").strip()
            if not digest or ("sha256", digest.lower()) in existing:
                continue
            existing.add(("sha256", digest.lower()))
            added += 1
            self.report["iocs"].insert(0, {
                "type": "sha256", "value": digest, "count": 1,
                "max_level": "critical",
                "rules": [alert.get("message") or alert.get("rule") or "YARA hit"],
                "enrichment": None, "source": "YARA scan",
                "file": alert.get("file", ""),
            })
        if added:
            self.log(f"{added} hash(es) from YARA detections added to indicators.",
                     level="ok", step="yara")
        self._rescore()

    def _merge_system_iocs(self) -> None:
        """Feed the remote peers of active connections into the indicators.

        An address being talked to at triage time is at least as interesting as
        one seen in a three-day-old log entry — and it appears nowhere in the
        timeline.
        """
        if not self.report or not self._case_system():
            return
        existing = {(i["type"], i["value"]) for i in self.report["iocs"]}
        added = 0
        for connection in self.system.get("connections", []):
            peer = connection.get("remote_ip", "")
            if connection.get("state") != "ESTABLISHED" or not sysinfo_module.is_public_ip(peer):
                continue
            if ("ip", peer) in existing:
                continue
            existing.add(("ip", peer))
            added += 1
            self.report["iocs"].append({
                "type": "ip", "value": peer, "count": 1,
                # Still worth a reputation check, but a connection nothing
                # flagged is not raised to "medium" any more.
                "max_level": {"high": "high", "medium": "medium"}.get(connection["risk"], "low"),
                "rules": [f"active connection — {connection.get('process') or 'PID ' + str(connection['pid'])}"],
                "enrichment": None, "source": "active connection",
            })
        if added:
            self.log(f"{added} address(es) from active connections added to the "
                     "indicators.", level="ok", step="analyse")

    # -- the file table ---------------------------------------------------
    @property
    def mft_csv(self) -> Path:
        return self.settings.output_dir / f"{self.settings.case_slug}-mft.csv"

    async def _locate_mft(self) -> tuple[Path, str]:
        """The $MFT of the evidence in hand, and where it comes from."""
        settings = self.settings
        if settings.mft_path.strip():
            path = Path(settings.mft_path.strip().strip('"'))
            if not path.is_file():
                raise StepFailure(f"$MFT file not found: {path}. Correct it in Settings, or empty "
                                  "the field to use the one in the evidence.")
            return path, "file chosen in Settings"
        source = (settings.logs_source or "collector").lower()
        if self.steps["collect"].status == FAILED:
            raise StepFailure("The last collection failed: run it again first.")
        if self.evidence and self.evidence != self._evidence_now():
            raise StepFailure("The evidence in hand comes from another source than the one now in "
                              "Settings. Run the collection again first.")
        if self.collected is not None:
            found = await asyncio.to_thread(mft_module.find, self.collected)
        elif source == "custom":
            found = await asyncio.to_thread(mft_module.find, Path(settings.logs_path)) \
                if settings.logs_path else []
        elif self.evidence is None:
            found = await asyncio.to_thread(mft_module.find, settings.evidence_dir)
            found.sort(key=lambda p: p.stat().st_mtime, reverse=True)
            if found:
                self.log(f"No collection in this session: using the most recent $MFT found, {found[0]}. "
                         "Check that it belongs to this case.", level="warn", step="mft")
        else:
            found = []
        if found:
            if len(found) > 1:
                self.log(f"{len(found)} file tables found, {found[0]} is read. For another drive, set "
                         "its path in Settings.", level="warn", step="mft")
            return found[0], "collected evidence"
        if source in ("collector", "live") and IS_WINDOWS:
            if not is_admin():
                raise StepFailure("No $MFT in the evidence, and reading it from the disk needs an "
                                  "elevated console.")
            self.log("No $MFT in the evidence: reading it from this machine's disk…", step="mft")
            target = settings.evidence_dir / settings.case_slug / "live" / "$MFT"
            path = await self._worker(mft_module.read_live, target, r"\\.\C:")
            return path, "this machine's disk"
        raise StepFailure("No $MFT in this evidence. A CyLR collection or a disk image brings it; for a "
                          "file extracted with another tool, set its path in Settings.")

    async def step_mft(self) -> str:
        settings = self.settings
        loop = asyncio.get_running_loop()

        def progress(message: str) -> None:
            loop.call_soon_threadsafe(self.log, message, "info", "mft")

        try:
            if settings.demo_mode:
                from .demo import build_demo_mft

                self.log("Demonstration mode: synthetic $MFT, read by the real parser.",
                         level="warn", step="mft")
                path, origin = build_demo_mft(settings.evidence_dir / "demo" / "$MFT"), "demonstration"
            else:
                path, origin = await self._locate_mft()
            self.log(f"Reading {path} ({human_size(path.stat().st_size)})…", step="mft")
            digest = await asyncio.to_thread(sha256_file, path)
            self.log(f"$MFT  sha256={digest}", step="mft")
            self._set_aside(self.mft_csv, "mft")
            settings.output_dir.mkdir(parents=True, exist_ok=True)
            result = await self._worker(mft_module.analyse, path, self.mft_csv,
                                        mft_module.drive_of(path), progress)
        except mft_module.MftError as exc:
            raise StepFailure(str(exc)) from exc
        self.mft = {**result, "source": str(path), "origin": origin, "sha256": digest,
                    "size": path.stat().st_size}
        self.mft_table = self.mft_csv
        self._relate_mft()
        self.steps["mft"].artifacts = [self.mft_csv.name]
        for finding in result["findings"][:8]:
            if finding["risk"] == "high":
                self.log(f"⚑ {finding['path']} — {'; '.join(finding['why'])}", level="error", step="mft")
        kept = [f"{g['total']} {g['title'].lower()}" for g in result["artefacts"] if g["total"]]
        if kept:
            self.log("Found: " + ", ".join(kept) + ".", level="ok", step="mft")
        risks = result["risks"]
        return (f"{result['records']:,} entries, {result['deleted']:,} deleted, "
                f"{risks.get('high', 0)} high and {risks.get('medium', 0)} medium findings")

    def _relate_mft(self) -> None:
        if self.mft:
            mft_module.relate_to_alerts(self.mft, (self.report or {}).get("findings", []))

    async def step_yara(self) -> str:
        """YARA scan with THOR Lite, over the scope the analyst chose.

        No time limit by default: sweeping a whole disk legitimately takes
        hours, and that is an analyst's decision, not an anomaly to interrupt.
        """
        settings = self.settings
        thor = self.find_thor()
        if thor is None:
            raise StepFailure(
                "THOR Lite not found. Nextron requires registration: drop "
                f"thor64-lite.exe and its licence file into {settings.thor_dir}."
            )
        if (settings.logs_source or "").lower() == "remote":
            return await self._yara_remote(thor)
        if not is_admin():
            raise StepFailure(
                "THOR Lite requires elevation. Restart the console as administrator."
            )

        target = self._scan_target()
        if not target.exists():
            raise StepFailure(f"Scan folder not found: {target}")

        self.log(f"Scanner: THOR Lite ({thor})", level="ok", step="yara")
        self.log(f"Scope: {target}", step="yara")
        if target.parent == target:  # volume root
            self.log("Sweeping a whole volume — expect several hours. This step "
                     "has no time limit.", level="warn", step="yara")

        extra = split_args(settings.thor_args)
        if not any(a in ("-p", "--path") for a in extra):
            extra += ["-p", str(target)]

        log_path = settings.output_dir / "thor-lite.log"
        self._set_aside(log_path, "yara")
        limit = settings.thor_timeout_min * 60 if settings.thor_timeout_min else 0
        if limit:
            self.log(f"Automatic abort after {settings.thor_timeout_min} min.",
                     step="yara")
        else:
            self.log("No time limit: the scan will run to completion.", step="yara")

        live: dict = {"alerts": [], "entries": [], "warnings": 0, "notices": 0,
                      "infos": 0, "scanned": None}
        self.thor = live
        seen = {"lines": 0, "parsed": 0}

        def on_line(text: str) -> None:
            """Surface each verdict as it comes out, without waiting for the end."""
            seen["lines"] += 1
            entry = timeline_module.parse_thor_line(text)
            if entry is None:
                return
            seen["parsed"] += 1
            live["entries"].append(entry)
            if entry["raw_level"] == "alert":
                live["alerts"].append(entry)
                self.log(
                    f"⚑ {entry['message'][:120]}"
                    + (f" — {entry['file']}" if entry["file"] else ""),
                    level="error", step="yara",
                )
            elif entry["raw_level"] == "warning":
                live["warnings"] += 1
            elif entry["raw_level"] == "notice":
                live["notices"] += 1
            else:
                live["infos"] += 1
            # Every verdict reaches the screen, "nothing to report" included:
            # the YARA page must fill up during the scan, not only when
            # something is found.
            self.bus.emit("yara", alert=entry, total=len(live["entries"]))

        code, _ = await self.run_command(
            [str(thor), *extra, "--logfile", str(log_path)],
            cwd=thor.parent, step_id="yara",
            timeout=limit, heartbeat=180, on_line=on_line,
        )

        # The log file is authoritative at the end of the scan: it also holds
        # whatever the stream reader may have missed.
        from_file = timeline_module.parse_thor_log(log_path)
        if len(from_file["entries"]) >= len(live["entries"]):
            self.thor = from_file

        if not log_path.exists() and not live["entries"]:
            # An expired licence ended here as "0 alert(s)", in green.
            self.thor = None
            raise StepFailure(f"THOR did not scan anything — {explain_exit(code)}. Its own "
                              "message is in the log above (often the licence).")

        # Separate "THOR found nothing" from "I could not read its output".
        self.log(
            f"{seen['lines']} output line(s), {seen['parsed']} parsed as "
            f"verdicts, {len(self.thor['alerts'])} alert(s) kept.",
            step="yara",
        )
        if seen["lines"] > 50 and seen["parsed"] == 0:
            self.log(
                "No line matched the expected format: the THOR log was produced "
                f"({log_path}) but its format is unrecognised. Attach it so the "
                "parser can be fixed.",
                level="warn", step="yara",
            )
        if not self.thor["alerts"]:
            self.log(
                f"No detection over {target}. Check that the scope really holds "
                "the expected files and that THOR loaded its signatures.",
                level="warn", step="yara",
            )
        if code not in (0, 1):
            self.log(f"THOR finished — {explain_exit(code)}.", level="warn", step="yara")
        self.steps["yara"].artifacts = [log_path.name]
        self._merge_yara_iocs()
        self.log(f"{len(self.thor['alerts'])} alert(s), "
                 f"{self.thor['warnings']} warning(s), "
                 f"{self.thor['notices']} notice(s) — "
                 f"{len(self.thor.get('entries', []))} verdict(s) in total.",
                 level="ok", step="yara")
        return f"{len(self.thor['alerts'])} alert(s) over {target.name or target}"

    # Folders a remote sweep covers when no scope is set: where tooling is
    # dropped, the same places the disk-image extraction looks at.
    REMOTE_YARA_SCOPE = ("C:\\Users", "C:\\ProgramData", "C:\\Windows\\Temp", "C:\\PerfLogs")

    async def _yara_remote(self, thor: Path) -> str:
        """THOR Lite on the remote host itself.

        Scanning here would only cover what CyLR brought back (logs, hives,
        $MFT), never the binaries on the suspect machine. So the THOR folder
        is pushed as one archive, unpacked in a temporary folder, run there,
        its log fetched, and the folder removed, as for the collection.
        """
        settings = self.settings
        if thor.suffix.lower() != ".exe":
            raise StepFailure(
                f"The remote host runs Windows, but {thor.name} is not the Windows "
                f"build. Put the Windows THOR Lite folder (thor64-lite.exe, licence, "
                f"signatures) in {settings.thor_dir}.")
        transport = self._remote_transport()
        safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in settings.case_name)[:60]
        workdir = f"C:\\Windows\\Temp\\Kage-{safe}-thor"
        remote_log = f"{workdir}\\thor-lite.log"
        log_path = settings.output_dir / "thor-lite.log"
        settings.output_dir.mkdir(parents=True, exist_ok=True)
        scope = [s.strip() for s in settings.yara_path.split(";") if s.strip()] \
            or list(self.REMOTE_YARA_SCOPE)
        ps = lambda script: ["powershell", "-NoProfile", "-Command", script]  # noqa: E731
        q = remote_module.ps_quote
        bundle = settings.output_dir / "thor-push.zip"
        self._set_aside(log_path, "yara")
        try:
            hello = await self._remote_hello(transport)
            self.log(f"Scanner: THOR Lite, run on {hello.get('hostname')} over "
                     f"{transport.label}.", level="ok", step="yara")
            self.log(f"Scope on the remote host: {'; '.join(scope)}", step="yara")

            self.log(f"Packing {thor.parent} to push it…", step="yara")
            await asyncio.to_thread(_zip_folder, thor.parent, bundle)
            await asyncio.to_thread(transport.run, ps(
                f"New-Item -ItemType Directory -Force -Path {q(workdir)} | Out-Null"), 60)
            self.log(f"Pushing THOR Lite ({human_size(bundle.stat().st_size)}) to {workdir}…",
                     step="yara")
            await asyncio.to_thread(transport.put, bundle, f"{workdir}\\thor.zip")
            bundle.unlink(missing_ok=True)
            await asyncio.to_thread(transport.run, ps(
                f"Expand-Archive -LiteralPath {q(workdir + chr(92) + 'thor.zip')} "
                f"-DestinationPath {q(workdir)} -Force"), 600)

            extra = split_args(settings.thor_args)
            if not any(a in ("-p", "--path") for a in extra):
                for folder in scope:
                    extra += ["-p", folder]
            limit = settings.thor_timeout_min * 60
            self.log("THOR is running on the remote host; its verdicts arrive when the "
                     "scan ends.", step="yara")
            code, output = await self._remote_long(
                transport, [f"{workdir}\\{thor.name}", *extra, "--logfile", remote_log],
                limit, "yara")
            for line in output.splitlines()[-20:]:
                if line.strip():
                    self.log(line.rstrip(), level="out", step="yara")
            try:
                await asyncio.to_thread(transport.get, remote_log, log_path)
            except remote_module.RemoteError as exc:
                if "not found" not in str(exc):
                    raise
                raise StepFailure(
                    f"THOR did not scan anything on {hello.get('hostname')} — {explain_exit(code)}. "
                    "Its own message is in the log above (often the licence).") from exc
        except remote_module.RemoteError as exc:
            raise StepFailure(str(exc)) from exc
        finally:
            try:
                bundle.unlink(missing_ok=True)
                await self._clean_remote(transport, workdir, "yara")
            except Exception as exc:  # noqa: BLE001
                self.log(f"Could not remove {workdir} on the remote host: {exc}",
                         level="warn", step="yara")
            transport.close()

        self.thor = timeline_module.parse_thor_log(log_path)
        for entry in self.thor["entries"]:
            if entry["raw_level"] == "alert":
                self.log(f"⚑ {entry['message'][:120]}"
                         + (f" — {entry['file']}" if entry["file"] else ""),
                         level="error", step="yara")
            self.bus.emit("yara", alert=entry, total=len(self.thor["entries"]))
        if code not in (0, 1):
            self.log(f"THOR finished — {explain_exit(code)}.", level="warn", step="yara")
        self.steps["yara"].artifacts = [log_path.name]
        self._merge_yara_iocs()
        self.log(f"{len(self.thor['alerts'])} alert(s), {self.thor['warnings']} warning(s), "
                 f"{self.thor['notices']} notice(s) — {len(self.thor['entries'])} verdict(s) "
                 f"in total.", level="ok", step="yara")
        return f"{len(self.thor['alerts'])} alert(s) on {hello.get('hostname')}"

    def _scan_target(self) -> Path:
        """Scan scope: the one requested, otherwise the collected artefacts."""
        if self.settings.yara_path.strip():
            return Path(self.settings.yara_path.strip())
        # From a disk image, scan what was extracted from it — not every
        # collection that ever landed in evidence\.
        source = (self.settings.logs_source or "collector").lower()
        if source == "image" and self.image and Path(self.image.get("extracted_to", "")).exists():
            return Path(self.image["extracted_to"])
        return self.settings.evidence_dir

    async def step_enrich(self) -> str:
        if not self.report:
            raise StepFailure("No report to enrich: run the timeline analysis first.")
        settings = self.settings
        if not settings.virustotal_key and not settings.abuseipdb_key:
            raise StepFailure("No VirusTotal or AbuseIPDB key configured.")

        enricher = Enricher(
            vt_key=settings.virustotal_key,
            abuse_key=settings.abuseipdb_key,
            cache_path=settings.output_dir / "enrichment-cache.json",
        )
        iocs = self.report["iocs"]

        def progress(index: int, total: int, ioc: dict) -> None:
            self.log(
                f"[{index}/{total}] {ioc['type']} {ioc['value']} → {ioc.get('threat')}",
                level="ok" if ioc.get("threat") in ("clean", "unknown") else "warn",
                step="enrich",
            )
            self.bus.emit("ioc", ioc=ioc)
            if ioc.get("threat") in ("malicious", "suspicious"):
                self._rescore()      # seen as it happens, not at the end of the run

        limit = settings.enrich_limit or len(iocs)
        self.log(f"{len(iocs)} indicator(s) to check"
                 + ("" if settings.enrich_limit else " (no cap)"), step="enrich")
        enriched = await enricher.enrich(iocs, limit=limit, on_progress=progress)
        flagged = [i for i in enriched if i.get("threat") in ("malicious", "suspicious")]
        self._rescore()
        for reason in enricher.stopped.values():
            self.log(f"{reason}: the remaining indicators were not sent to it.",
                     level="error", step="enrich")
        blank = len([i for i in enriched if i.get("threat") == "unchecked"])
        if enriched and blank == len(enriched):
            raise StepFailure("No indicator could be checked — "
                              + ("; ".join(enricher.stopped.values()) or "no service answered")
                              + ". They stay marked \"unchecked\", not \"clean\".")
        return (f"{len(enriched) - blank} checked, {len(flagged)} flagged"
                + (f", {blank} NOT checked" if blank else ""))

    async def step_ai(self) -> str:
        if not self.report:
            raise StepFailure("No report to summarise.")
        settings = self.settings
        from .ai import PROVIDERS

        spec = PROVIDERS.get((settings.ai_provider or "").lower())
        target = settings.ai_base_url.strip() or (spec or {}).get("base_url") or \
            "https://api.anthropic.com"
        if spec is not None and spec["dialect"] == "local":
            # Nothing leaves the machine: say so instead of naming an API.
            self.log("Provider: none — summary written locally, nothing is sent.",
                     step="ai")
        else:
            self.log(f"Provider: {(spec or {}).get('label', settings.ai_provider)} "
                     f"→ {target}", step="ai")
            self.log("Sending the summary to the model…", step="ai")
        self.ai = await ai_module.analyse(
            self.report,
            api_key=settings.anthropic_key,
            model=settings.ai_model,
            provider=settings.ai_provider,
            base_url=settings.ai_base_url,
            max_chars=settings.ai_max_chars,
            system=self._case_system(),
            thor=self.thor,
            context={
                "case": settings.case_name,
                "analyst": settings.analyst,
                "hosts": [c for c, _ in self.report.get("computers", [])],
                "coverage": (self._case_system() or {}).get("coverage"),
                "file_table": [
                    {"path": f["path"], "risk": f["risk"], "why": f["why"], "created": f["name_created"],
                     "deleted": f["deleted"]}
                    for f in (self.mft or {}).get("findings", []) if f["risk"] != "low"][:20],
            },
        )
        serious = [f for f in (self.mft or {}).get("findings", []) if f["risk"] == "high"]
        if serious and self.ai.get("generated_by", "").lower().startswith("local"):
            self.ai["key_findings"] = [*(self.ai.get("key_findings") or []), *(
                {"title": f["path"], "why": "$MFT: " + "; ".join(f["why"]), "severity": "high"}
                for f in serious[:5])]
        if self.ai.get("note"):
            self.log(self.ai["note"], level="warn", step="ai")
        self.bus.emit("ai", ai=self.ai)
        return self.ai.get("verdict", "Summary produced")

    # -- orchestration ----------------------------------------------------
    def _seal(self, step: StepState) -> tuple[str, str]:
        """Seal a completed step.

        When the step produced files, the seal is the SHA-256 of their contents
        — re-running the hash later proves the artefact was not altered. When
        it produced none, the seal only covers the execution record (step,
        start time, result), and says so.
        """
        digest = hashlib.sha256()
        hashed: list[str] = []
        for name in step.artifacts:
            for folder in (self.settings.output_dir, self.settings.evidence_dir,
                           self.settings.tools_dir):
                candidate = folder / name
                if candidate.is_file():
                    digest.update(sha256_file(candidate).encode())
                    hashed.append(name)
                    break

        if hashed:
            return digest.hexdigest()[:16], "content of " + ", ".join(hashed)

        digest.update(f"{step.id}|{step.started}|{step.message}".encode())
        return digest.hexdigest()[:16], "execution record (no file produced)"

    # Steps that read the machine or the raw evidence. On a case opened from a
    # file they would describe the analyst's own computer.
    NEEDS_EVIDENCE = frozenset({"system", "timeline", "mft", "yara"})

    @property
    def case_file(self) -> Path:
        return self.settings.output_dir / f"{self.settings.case_slug}{casefile.SUFFIX}"

    async def _auto_save(self) -> None:
        """Keep the results on disk: they only lived in memory, and closing the
        window lost them."""
        if (self.evidence or {}).get("demo", self.settings.demo_mode) or not (
                self.report or self.system or self.mft):
            return
        try:
            if self.case_file.exists() and casefile.uid_of(self.case_file) != self.uid:
                self._set_aside(self.case_file, "workspace")
            path = await asyncio.to_thread(casefile.save, self, self.case_file)
        except (OSError, ValueError, StepFailure) as exc:
            self.log(f"Case not saved: {exc}", level="warn")
            return
        self.log(f"Case saved in {path}. Open it on any computer with \"Open case\".", level="ok")

    def _handlers(self) -> dict[str, Callable[[], Awaitable[str]]]:
        return {
            "workspace": self.step_workspace,
            "defender": self.step_defender,
            "tools": self.step_tools,
            "collect": self.step_collect,
            "system": self.step_system,
            "rules": self.step_rules,
            "timeline": self.step_timeline,
            "analyse": self.step_analyse,
            "mft": self.step_mft,
            "yara": self.step_yara,
            "enrich": self.step_enrich,
            "ai": self.step_ai,
        }

    async def run(self, step_ids: list[str]) -> None:
        if self.running:
            raise RuntimeError("A run is already in progress.")
        handlers = self._handlers()
        unknown = [s for s in step_ids if s not in handlers]
        if unknown:
            raise ValueError(f"Unknown steps: {unknown}")

        self.running = True
        self.started_at = time.time()
        self.finished_at = None
        self.bus.emit("run", state="started", steps=step_ids)

        try:
            for step_id in step_ids:
                step = self.steps[step_id]
                step.status = RUNNING
                step.started = time.time()
                step.message = ""
                # Nothing left over from an earlier run: the old end time gave
                # a negative duration, and a failed replay kept the old seal.
                step.ended = None
                step.seal = step.seal_basis = ""
                step.artifacts = []
                self._push_step(step)
                self.log(f"▶ {step.label}", level="head", step=step_id)
                try:
                    if self.imported and step_id in self.NEEDS_EVIDENCE:
                        raise StepFailure(
                            f"This case was opened from a file: the evidence of "
                            f"{self.imported['host'] or 'the machine'} is not on this computer. The "
                            "enrichment and the summary can be run again here.")
                    message = await handlers[step_id]()
                    step.status = DONE
                    step.message = message
                    step.seal, step.seal_basis = await asyncio.to_thread(self._seal, step)
                    self.log(f"✔ {step.label} — {message}", level="ok", step=step_id)
                except StepFailure as exc:
                    step.status = SKIPPED if step.optional else FAILED
                    step.message = str(exc)
                    level = "warn" if step.optional else "error"
                    self.log(f"✖ {step.label} — {exc}", level=level, step=step_id)
                except asyncio.CancelledError:
                    step.status = FAILED
                    step.message = "Interrupted by the analyst."
                    step.ended = time.time()
                    self._push_step(step)
                    raise
                except Exception as exc:  # noqa: BLE001 — we want the raw message
                    step.status = FAILED
                    step.message = f"{exc.__class__.__name__}: {exc}"
                    self.log(f"✖ {step.label} — {step.message}", level="error", step=step_id)
                finally:
                    step.ended = time.time()
                    self._push_step(step)

                if step.status == FAILED and not step.optional:
                    self.log("Chain stopped: the next step depends on this one.",
                             level="error", step=step_id)
                    break
            await self._auto_save()
        finally:
            self.running = False
            self.finished_at = time.time()
            self.bus.emit("run", state="finished", snapshot=self.snapshot())

    def start(self, step_ids: list[str]) -> None:
        self._task = asyncio.create_task(self.run(step_ids))

    def cancel(self) -> bool:
        if self._task and not self._task.done():
            self._task.cancel()
            self.log("Stop requested.", level="warn")
            return True
        return False

    def reset(self) -> None:
        for step in self.steps.values():
            step.status = PENDING
            step.message = ""
            step.seal = step.seal_basis = ""
            step.started = step.ended = None
            step.artifacts = []
        self.report = self.thor = self.ai = self.system = None
        self.mft = self.mft_table = self.collected = self.imported = None
        self.uid = uuid.uuid4().hex
        self.logs_dir = None
        self.image = None
        self._image_target = None
        self.remote = None
        self.logs_origin = self.evidence = None
        self._log_hosts = set()
        self.started_at = self.finished_at = None
        self.bus.clear_history()


def python_bin() -> str:
    return sys.executable or "python"
