"""A whole case in one file, to open the same dashboard on another computer.

`<case>.kage` is an ordinary ZIP: the results shown on screen, the two result
tables (timeline and $MFT), the log, and the manifests. It holds no API key and
no password, and none of the raw evidence: that stays where it was collected.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

FORMAT = 1
SUFFIX = ".kage"
STATUSES = ("pending", "done", "failed", "skipped")
LEVELS = ("critical", "high", "medium", "low", "informational")
LOG_LEVELS = ("info", "ok", "warn", "error", "out", "cmd", "head")
# Far above any real case; a small file that unpacks to more is a trap.
MAX_RESULTS = 512 * 1024 ** 2
MAX_TABLE = 16 * 1024 ** 3
KEPT = ("report", "system", "thor", "ai", "mft", "image", "remote", "evidence")


class CaseFileError(Exception):
    """Not a usable case file: message shown to the analyst as-is."""


def _host(case) -> str:
    captured = ((case.system or {}).get("host") or {}).get("hostname")
    logged = ((case.report or {}).get("computers") or [[""]])[0][0]
    return captured or logged or ""


# =========================================================================
# Saving
# =========================================================================
def save(case, destination: Path) -> Path:
    """Write the case. The previous file is replaced only once this one is whole."""
    from . import __version__

    settings = case.settings
    tables = {"timeline.csv": settings.timeline_csv if case.report else None,
              "mft.csv": case.mft_table}
    for folder_file in sorted(settings.output_dir.glob(f"{settings.case_slug}-*-manifest.json")):
        tables[f"manifests/{folder_file.name}"] = folder_file

    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_name(destination.name + ".part")
    hashes: dict[str, str] = {}
    try:
        with zipfile.ZipFile(partial, "w", zipfile.ZIP_DEFLATED, compresslevel=4) as archive:
            archive.comment = case.uid.encode()
            for name, path in tables.items():
                if path is None or not path.is_file():
                    continue
                digest = hashlib.sha256()
                with open(path, "rb") as reader, archive.open(name, "w", force_zip64=True) as writer:
                    while chunk := reader.read(1024 * 1024):
                        digest.update(chunk)
                        writer.write(chunk)
                hashes[name] = digest.hexdigest()
            results = json.dumps({key: getattr(case, key) for key in KEPT}, ensure_ascii=False).encode()
            hashes["results.json"] = hashlib.sha256(results).hexdigest()
            archive.writestr("results.json", results)
            log = [{k: e.get(k) for k in ("ts", "level", "message", "step")}
                   for e in case.bus.backlog() if e["kind"] == "log"]
            archive.writestr("log.json", json.dumps(log, ensure_ascii=False))
            origin = case.imported or {}
            archive.writestr("case.json", json.dumps({
                "format": FORMAT, "version": __version__, "uid": case.uid,
                "case": settings.case_name, "analyst": settings.analyst,
                "host": _host(case) or origin.get("host", ""),
                "saved": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "logs_origin": case.logs_origin,
                "started_at": case.started_at, "finished_at": case.finished_at,
                "steps": [case.steps[s].public() for s in case.order],
                "sha256": hashes,
            }, ensure_ascii=False, indent=2))
        partial.replace(destination)
    finally:
        partial.unlink(missing_ok=True)
    return destination


def uid_of(path: Path) -> str:
    try:
        with zipfile.ZipFile(path) as archive:
            return archive.comment.decode("ascii", "replace")
    except (OSError, zipfile.BadZipFile):
        return ""


# =========================================================================
# Opening
# =========================================================================
def _number(value, whole: bool = True):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value:
        raise CaseFileError("This case file is damaged: a number is missing in its results.")
    return int(value) if whole else value


def _rows(value) -> list[dict]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        raise CaseFileError("This case file is damaged: a table of its results cannot be read.")
    return value


def _pairs(value) -> list[list]:
    if not all(isinstance(v, list) and len(v) == 2 for v in value or []):
        raise CaseFileError("This case file is damaged: a count of its results cannot be read.")
    return [[str(name), _number(count)] for name, count in value or []]


def _checked(results: dict) -> dict:
    """The file came from elsewhere: every figure the page and the report print
    must be a figure, every table a table."""
    for key in KEPT:
        if results.get(key) is not None and not isinstance(results[key], dict):
            raise CaseFileError("This case file is damaged: its results cannot be read.")
    report = results.get("report")
    if report:
        for key in ("total", "risk_score"):
            report[key] = _number(report.get(key, 0))
        report["levels"] = {level: _number((report.get("levels") or {}).get(level, 0))
                            for level in LEVELS}
        report["findings"], report["iocs"] = _rows(report.get("findings")), _rows(report.get("iocs"))
        for key in ("tactics", "activity", "computers"):
            report[key] = _pairs(report.get(key))
        report["categories"] = [{**c, "count": _number(c.get("count", 0))}
                                for c in _rows(report.get("categories"))]
        breakdown = report.get("score_breakdown")
        if breakdown:
            breakdown["score"] = _number(breakdown.get("score", 0))
            breakdown["components"] = [
                {**c, "value": _number(c.get("value", 0), False), "max": _number(c.get("max", 0), False)}
                for c in _rows(breakdown.get("components"))]
    system = results.get("system")
    if system:
        for key in ("users", "connections", "root_entries", "findings", "autoruns"):
            if key in system:
                system[key] = _rows(system[key])
        coverage = system.get("coverage")
        if coverage:
            coverage["score"] = _number(coverage.get("score", 0))
    thor = results.get("thor")
    if thor:
        thor["alerts"], thor["entries"] = _rows(thor.get("alerts")), _rows(thor.get("entries"))
        for key in ("warnings", "notices"):
            thor[key] = _number(thor.get(key, 0))
    table = results.get("mft")
    if table:
        for key in ("records", "files", "folders", "deleted", "orphans", "total_findings"):
            table[key] = _number(table.get(key, 0))
        table["findings"] = _rows(table.get("findings"))
        table["days"] = _pairs(table.get("days"))
        table["artefacts"] = [{**g, "total": _number(g.get("total", 0)), "rows": _rows(g.get("rows"))}
                              for g in _rows(table.get("artefacts"))]
    return results


def _member(archive: zipfile.ZipFile, name: str, limit: int) -> bytes:
    try:
        info = archive.getinfo(name)
    except KeyError:
        raise CaseFileError("This is not a Kage case file (.kage).") from None
    if info.file_size > limit:
        raise CaseFileError("This case file is far larger than a real one: not opened.")
    return archive.read(info)


def load(path: Path, case) -> dict:
    """Replace what the console shows by the content of a case file."""
    settings, aside = case.settings, []
    settings.output_dir.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(path) as archive:
            about = json.loads(_member(archive, "case.json", 16 * 1024 ** 2))
            if not isinstance(about, dict) or not isinstance(about.get("format"), int):
                raise CaseFileError("This is not a Kage case file (.kage).")
            if about["format"] > FORMAT:
                raise CaseFileError("This case was saved by a newer version of Kage "
                                    f"({str(about.get('version'))[:20]}). Update this one to open it.")
            raw = _member(archive, "results.json", MAX_RESULTS)
            expected = about.get("sha256") if isinstance(about.get("sha256"), dict) else {}
            if hashlib.sha256(raw).hexdigest() != expected.get("results.json"):
                raise CaseFileError("This case file is damaged: its results do not match their "
                                    "own SHA-256. Copy it again from the original.")
            results = _checked(json.loads(raw))
            log = json.loads(_member(archive, "log.json", 64 * 1024 ** 2))

            # Tables go to their usual names, so every step reads the right
            # one. Names come from here, never from the archive.
            names = set(archive.namelist())
            for name in ("timeline.csv", "mft.csv"):
                if name not in names:
                    continue
                if archive.getinfo(name).file_size > MAX_TABLE:
                    raise CaseFileError("This case file is far larger than a real one: not opened.")
                target = settings.output_dir / f".opening-{uuid.uuid4().hex}"
                aside.append((name, target))
                digest = hashlib.sha256()
                with archive.open(name) as reader, open(target, "wb") as writer:
                    while chunk := reader.read(1024 * 1024):
                        digest.update(chunk)
                        writer.write(chunk)
                if digest.hexdigest() != expected.get(name):
                    raise CaseFileError(f"This case file is damaged: {name} does not match its "
                                        "SHA-256. Copy it again from the original.")
        case_name = str(about.get("case") or "CASE")[:200]
        case.reset()
        settings.case_name = case_name
        settings.analyst = str(about.get("analyst") or "")[:200]
        for name, temporary in aside:
            final = settings.timeline_csv if name == "timeline.csv" else case.mft_csv
            if final.exists():
                stamp = datetime.fromtimestamp(final.stat().st_mtime).strftime("%Y%m%d-%H%M%S")
                final.replace(final.with_name(f"{final.stem}-{stamp}-{uuid.uuid4().hex[:4]}{final.suffix}"))
            shutil.move(temporary, final)
            if name == "mft.csv":
                case.mft_table = final
    except (zipfile.BadZipFile, ValueError, EOFError, NotImplementedError, RuntimeError) as exc:
        raise CaseFileError("This is not a Kage case file, or it is damaged.") from exc
    finally:
        for _, temporary in aside:
            temporary.unlink(missing_ok=True)

    for key in KEPT:
        setattr(case, key, results.get(key))
    case.uid = str(about.get("uid") or uuid.uuid4().hex)[:64]
    case.logs_origin = about.get("logs_origin") if isinstance(about.get("logs_origin"), str) else None
    case.started_at, case.finished_at = (
        about.get(k) if isinstance(about.get(k), (int, float)) else None
        for k in ("started_at", "finished_at"))
    case.imported = {"host": str(about.get("host") or "")[:200], "saved": str(about.get("saved") or "")[:40],
                     "version": str(about.get("version") or "")[:20]}
    for saved in about.get("steps") or []:
        step = case.steps.get(saved.get("id")) if isinstance(saved, dict) else None
        if step is None:
            continue
        step.status = saved.get("status") if saved.get("status") in STATUSES else "failed"
        step.message, step.seal, step.seal_basis = (
            str(saved.get(k) or "")[:2000] for k in ("message", "seal", "seal_basis"))
        if isinstance(saved.get("duration"), (int, float)):
            step.started, step.ended = 1.0, 1.0 + saved["duration"]
    case.bus.restore([
        {"ts": e["ts"] if isinstance(e.get("ts"), (int, float)) else time.time(),
         "level": e.get("level") if e.get("level") in LOG_LEVELS else "info",
         "message": str(e.get("message") or ""), "step": str(e.get("step") or "") or None}
        for e in log if isinstance(e, dict)] if isinstance(log, list) else [])
    return case.imported
