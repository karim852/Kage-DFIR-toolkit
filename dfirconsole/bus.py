"""Broadcasting pipeline events to connected clients.

A ring buffer keeps the most recent events so that a reopened tab finds a
populated console instead of a blank screen.
"""

from __future__ import annotations

import asyncio
import re
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

# Hayabusa and THOR colour their output; ANSI sequences pollute the browser
# just as much as the log file.
ANSI = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]|\[[0-9]{1,3}(?:;[0-9]{1,3}){0,4}m")


def strip_ansi(text: str) -> str:
    return ANSI.sub("", text)


class EventBus:
    def __init__(self, history: int = 2000) -> None:
        self._subscribers: set[asyncio.Queue] = set()
        self._history: deque[dict] = deque(maxlen=history)
        self._seq = 0
        self._logfile: Path | None = None
        self._header = ""
        self._loop: asyncio.AbstractEventLoop | None = None
        self._lock = threading.Lock()

    # -- on-disk log -------------------------------------------------------
    def attach_file(self, path: Path) -> None:
        """Everything crossing the bus is also written to disk.

        The interface only shows a sample when output is massive; the file
        keeps all of it. That file is what explains, after the fact, why a
        step stalled.
        """
        # Nothing touches the disk until there is something to say: opening
        # the console, or renaming the case, no longer leaves empty logs and
        # an output/ folder behind.
        self._logfile = path
        self._header = f"\n===== Session opened {datetime.now():%Y-%m-%d %H:%M:%S} ====="

    @property
    def logfile(self) -> Path | None:
        return self._logfile

    def _write(self, line: str) -> None:
        if self._logfile is None:
            return
        try:
            if self._header:
                self._logfile.parent.mkdir(parents=True, exist_ok=True)
                line, self._header = self._header + "\n" + line, ""
            with self._logfile.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            pass

    def subscribe(self) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=1000)
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            pass   # subscribed outside a loop (tests): delivered in place
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue) -> None:
        self._subscribers.discard(queue)

    @property
    def seq(self) -> int:
        """Number of the last event emitted; a snapshot taken now covers it."""
        return self._seq

    def backlog(self) -> list[dict]:
        return list(self._history)

    def emit(self, kind: str, **payload: Any) -> dict:
        with self._lock:
            self._seq += 1
            event = {"seq": self._seq, "kind": kind, "ts": time.time(), **payload}
            if kind in ("log", "step"):
                self._history.append(event)
        # Transfers and extractions report from worker threads. An asyncio
        # queue filled from there does not wake the loop: the progress lines
        # sat unseen until something else happened.
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if self._loop is not None and running is not self._loop and not self._loop.is_closed():
            self._loop.call_soon_threadsafe(self._deliver, event)
        else:
            self._deliver(event)
        return event

    def _deliver(self, event: dict) -> None:
        for queue in list(self._subscribers):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                # Slow client: never stall the collection for it, but never
                # leave its tab frozen either (it used to be dropped silently
                # and kept showing a run that had long finished). Throw away
                # what it has not read and ask it to start over from a fresh
                # snapshot.
                while not queue.empty():
                    queue.get_nowait()
                queue.put_nowait({"kind": "resync", "seq": self._seq})

    def log(self, message: str, level: str = "info", step: str | None = None,
            ui: bool = True) -> None:
        """`ui=False`: recorded on disk without being pushed to the browser."""
        message = strip_ansi(message)
        stamp = datetime.now().strftime("%H:%M:%S")
        self._write(f"{stamp} [{level:5}] {step or '-':10} {message}")
        if ui:
            # The file has the whole line; a megabyte of it helps nobody on screen.
            if len(message) > 4000:
                message = message[:4000] + " … (cut, whole line in the log file)"
            self.emit("log", message=message, level=level, step=step)

    def restore(self, events: list[dict]) -> None:
        """Put back the log of a case opened from a file, with its own times."""
        with self._lock:
            for event in events:
                self._seq += 1
                self._history.append({"seq": self._seq, "kind": "log", **event})

    def clear_history(self) -> None:
        self._history.clear()
