"""Remote triage over a real WinRM session — run by CI on a Windows runner.

    python tests/winrm_e2e.py <host> <user> <password> [--implicit]

The runner enables WinRM on itself and creates a local administrator; this
script then drives the real chain against it: the Locate step downloads the
real CyLR and Hayabusa, CyLR is pushed and run over WinRM, the archive comes
back through the chunked download, the system context is read with the real
Windows commands, and Hayabusa builds the timeline.

It checks that every piece of evidence comes from the archive fetched in this
run (never from the runner's own winevt\\Logs, though it is the same machine),
that the hashes match and that nothing is left on the target.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dfirconsole import remote  # noqa: E402
from dfirconsole.bus import EventBus  # noqa: E402
from dfirconsole.config import Settings  # noqa: E402
from dfirconsole.pipeline import Case  # noqa: E402

# The Windows runner's console is cp1252: the step heads use "▶".
for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

failures: list[str] = []


def check(condition: bool, message: str) -> None:
    print(("  ok    " if condition else "  FAIL  ") + message, flush=True)
    if not condition:
        failures.append(message)


def main() -> int:
    host, user, password = sys.argv[1], sys.argv[2], sys.argv[3]
    implicit = "--implicit" in sys.argv
    work = Path(os.environ.get("RUNNER_TEMP", ".")) / ("kage-winrm-implicit" if implicit else "kage-winrm")
    settings = Settings(workspace=str(work), demo_mode=False, case_name="WINRM-E2E",
                        logs_source="remote", remote_host=host,
                        remote_user="" if implicit else user,
                        remote_password="" if implicit else password,
                        ai_provider="none")
    bus = EventBus()
    lines: list[str] = []
    case = Case(settings, bus)
    original_log = case.log

    def log(message, *args, **kwargs):
        lines.append(str(message))
        print(f"    | {message}", flush=True)
        return original_log(message, *args, **kwargs)

    case.log = log

    print(f"Remote triage of {host} as {'the current session' if implicit else user}")
    started = time.monotonic()
    steps = ["workspace", "tools", "collect", "system"] if implicit else \
        ["workspace", "tools", "collect", "system", "timeline", "analyse", "mft"]
    asyncio.run(case.run(steps))
    elapsed = time.monotonic() - started

    statuses = {s: case.steps[s].status for s in steps}
    for step in steps:
        check(statuses[step] == "done", f"{step}: {statuses[step]} — {case.steps[step].message}")

    record = case.remote or {}
    archive = settings.evidence_dir / record.get("archive", "missing.zip")
    check(archive.exists(), f"archive fetched: {archive.name} "
                            f"({record.get('size', 0) / 1024 ** 2:.1f} MB)")
    if archive.exists():
        check(remote.sha256_file(archive) == record.get("archive_sha256"),
              "archive SHA-256 equals the host's")
    check(record.get("cleaned") is True, "temporary folder removed from the host")

    logs = Path(case.logs_dir or "")
    check(str(logs).startswith(str(settings.evidence_dir)),
          f"logs analysed come from the fetched archive: {logs}")
    check("winevt" not in str(logs).lower() or str(logs).startswith(str(settings.evidence_dir)),
          "the runner's own winevt\\Logs was not read")
    check(len(list(logs.glob("*.evtx"))) > 3, f"{len(list(logs.glob('*.evtx')))} EVTX in the archive")

    system = case.system or {}
    hostname = ((system.get("host") or {}).get("hostname") or "")
    check(hostname.upper() == os.environ.get("COMPUTERNAME", "").upper(),
          f"system context read on the host: {hostname}")
    check(len(system.get("users") or []) >= 2, f"{len(system.get('users') or [])} local accounts")
    check(any(u.get("sid", "").endswith("-500") for u in system.get("users") or []),
          "built-in Administrator recognised by its RID")
    check(len(system.get("connections") or []) > 0, f"{len(system.get('connections') or [])} sockets")
    check(str((system.get("host") or {}).get("install_date", "")).endswith("+00:00"),
          "install date read as a UTC instant")
    check(system.get("source") == "remote", "system context marked remote")
    if not implicit:
        report = case.report or {}
        check(report.get("total", 0) > 0, f"timeline built: {report.get('total')} events")

        # The $MFT CyLR brought back, against the one read here from the raw
        # volume: same machine, a few minutes apart.
        from dfirconsole import mft

        table = case.mft or {}
        check(table.get("records", 0) > 50_000, f"$MFT of the host: {table.get('records', 0):,} entries, "
                                                f"{table.get('deleted', 0):,} deleted")
        copied = mft.read_live(work / "live-mft")
        live = mft.analyse(copied, work / "live-mft.csv")
        check(abs(live["records"] - table.get("records", 0)) < live["records"] * 0.05,
              f"read from the live disk: {live['records']:,} entries")
        check(mft.search(work / "live-mft.csv", "System32 kernel32.dll", "present")["total"] >= 1,
              "kernel32.dll found by the search")
        for group in table.get("artefacts", []):
            print(f"    {group['total']:6} {group['title']}")
        print(f"    findings: {table.get('risks')} {table.get('counts')}")
        for finding in table.get("findings", [])[:25]:
            print(f"    {finding['risk']:6} {finding['path']} — {'; '.join(finding['why'])}")
        saved = work / "output" / "WINRM-E2E.kage"
        check(saved.exists(), f"case file written: {saved.stat().st_size / 1024 ** 2:.1f} MB" if saved.exists()
              else "case file written")

    rate = record.get("size", 0) / 1024 ** 2 / max(elapsed, 1)
    print(f"\n{elapsed:.0f} s for the run, archive {record.get('size', 0) / 1024 ** 2:.1f} MB "
          f"(about {rate:.1f} MB/s end to end)")
    Path(work / "winrm-e2e.json").write_text(json.dumps(
        {"statuses": statuses, "remote": record, "seconds": elapsed}, indent=2, default=str))
    print(f"\n{'All checks passed.' if not failures else f'{len(failures)} check(s) failed.'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
