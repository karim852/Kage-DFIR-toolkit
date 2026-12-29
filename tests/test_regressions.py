"""One test per bug found in the December 2026 full review of 2.0.1.

Each of these failed on 2.0.1. They are grouped by step of the chain, and they
drive the real code path (a stand-in executable, a simulated host, a fake HTTP
service), never demo mode: demo mode is what hid several of them.
"""

from __future__ import annotations

import asyncio
import csv
import json
import os
import sys
import threading
import time
import zipfile
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

from dfirconsole import ai, config, enrich, image, pipeline, remote, report, sysinfo, timeline  # noqa: E402
from dfirconsole.bus import EventBus  # noqa: E402
from dfirconsole.config import Settings  # noqa: E402
from dfirconsole.pipeline import Case  # noqa: E402

posix_only = pytest.mark.skipif(os.name == "nt", reason="uses a shell-script stand-in")


def make_case(tmp_path: Path, **overrides) -> Case:
    values = {"workspace": str(tmp_path / "ws"), "demo_mode": False, "case_name": "REG-001",
              "ai_provider": "none", "logs_source": "custom", **overrides}
    settings = Settings(**values)
    for folder in (settings.evidence_dir, settings.output_dir, *settings.tool_dirs):
        folder.mkdir(parents=True, exist_ok=True)
    return Case(settings, EventBus())


def script(path: Path, body: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    path.chmod(0o755)
    return path


def logs_folder(path: Path, *names: str) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    for name in names or ("Security.evtx",):
        (path / name).write_bytes(b"ElfFile\0" + b"\0" * 64)
    return path


# Behaves like Hayabusa 4.0.0: an existing output is refused WITH exit code 0.
FAKE_HAYABUSA = '''
import sys, pathlib
args = sys.argv[1:]
if "--help" in args or args[:1] == ["help"]:
    print("dfir-timeline\\n -C, --clobber\\n -w, --no-wizard\\n -r, --rules\\n --profile"); sys.exit(0)
out = pathlib.Path(args[args.index("-o") + 1]); logs = pathlib.Path(args[args.index("-d") + 1])
if out.exists() and "--clobber" not in args and "-C" not in args:
    print("[ERROR]  The file already exists. Please specify a different filename"); sys.exit(0)
if (logs / "broken").exists():
    print("[ERROR] nothing written"); sys.exit(0)
out.write_text("Timestamp,RuleTitle,Level,Computer,Channel,EventID,Details\\n"
               f"2026-01-01 00:00:00+00:00,Rule,high,{logs.name},Security,4624,x\\n")
'''


# =========================================================================
# Timeline
# =========================================================================
@posix_only
def test_second_case_is_not_analysed_from_the_first_timeline(tmp_path: Path) -> None:
    case = make_case(tmp_path)
    script(case.settings.hayabusa_dir / "hayabusa-4.0.0-lin-x64-gnu", FAKE_HAYABUSA)
    hosts = []
    for name in ("HOST-A", "HOST-B"):
        case.reset()
        case.settings.logs_path = str(logs_folder(tmp_path / name))
        asyncio.run(case.run(["collect", "timeline", "analyse"]))
        hosts.append(case.report["computers"][0][0])
    assert hosts == ["HOST-A", "HOST-B"]


@posix_only
def test_timeline_that_writes_nothing_is_a_failure(tmp_path: Path) -> None:
    case = make_case(tmp_path)
    script(case.settings.hayabusa_dir / "hayabusa-4.0.0-lin-x64-gnu", FAKE_HAYABUSA)
    case.settings.timeline_csv.write_text("Level,RuleTitle\nhigh,from last week\n")
    logs = logs_folder(tmp_path / "HOST")
    (logs / "broken").touch()
    case.settings.logs_path = str(logs)
    asyncio.run(case.run(["collect", "timeline", "analyse"]))
    assert case.steps["timeline"].status == "failed"
    assert case.report is None


@posix_only
def test_timeline_seal_covers_the_csv(tmp_path: Path) -> None:
    case = make_case(tmp_path, logs_path=str(logs_folder(tmp_path / "HOST")))
    script(case.settings.hayabusa_dir / "hayabusa-4.0.0-lin-x64-gnu", FAKE_HAYABUSA)
    asyncio.run(case.run(["collect", "timeline"]))
    assert "hayabusa-output.csv" in case.steps["timeline"].seal_basis


@posix_only
def test_changing_the_folder_or_host_requires_a_new_collection(tmp_path: Path) -> None:
    case = make_case(tmp_path, logs_path=str(logs_folder(tmp_path / "HOST-A")))
    script(case.settings.hayabusa_dir / "hayabusa-4.0.0-lin-x64-gnu", FAKE_HAYABUSA)
    asyncio.run(case.run(["collect"]))
    case.settings.logs_path = str(logs_folder(tmp_path / "HOST-B"))
    asyncio.run(case.run(["timeline"]))
    assert case.steps["timeline"].status == "failed"
    assert "collection again" in case.steps["timeline"].message


def test_activity_covers_the_whole_window(tmp_path: Path) -> None:
    path = tmp_path / "t.csv"
    with path.open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Timestamp", "RuleTitle", "Level", "Computer", "EventID", "Details"])
        writer.writerow(["2026-01-01 00:00:00+00:00", "Attack", "critical", "H", "1", ""])
        for hour in range(24 * 60):
            stamp = time.strftime("%Y-%m-%d %H:%M:%S+00:00", time.gmtime(1772323200 + hour * 3600))
            writer.writerow([stamp, "Later", "low", "H", "1", ""])
    result = timeline.analyse_csv(path).to_dict()
    assert len(result["activity"]) <= 200
    assert result["first_seen"].startswith(result["activity"][0][0])
    assert sum(n for _, n in result["activity"]) == result["total"]


def test_huge_field_does_not_stop_the_analysis(tmp_path: Path) -> None:
    path = tmp_path / "t.csv"
    with path.open("w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["Timestamp", "RuleTitle", "Level", "Details"])
        writer.writerow(["2026-01-01 00:00:00+00:00", "Script block", "high", "A" * 200_000])
        writer.writerow(["2026-01-01 00:00:00+00:00", "Next", "high", "x"])
    assert timeline.analyse_csv(path).to_dict()["total"] == 2


def test_an_empty_timeline_is_not_a_clean_verdict(tmp_path: Path) -> None:
    case = make_case(tmp_path)
    case.settings.timeline_csv.write_text("")
    asyncio.run(case.run(["analyse"]))
    assert "Nothing to assess" in case.report["verdict"]
    assert "sev-clean" not in report.render(case.settings, case).split("<body>")[1]


def test_a_file_that_is_not_a_timeline_is_refused(tmp_path: Path) -> None:
    case = make_case(tmp_path)
    case.settings.timeline_csv.write_text("a,b\n1,2\n")
    asyncio.run(case.run(["analyse"]))
    assert case.steps["analyse"].status == "failed"


def test_excluded_own_tooling_alerts_stay_visible() -> None:
    """Renaming a tool to hayabusa.exe must not make its alerts vanish without a trace."""
    result = timeline.TimelineReport()
    cols = {"level": "Level", "rule": "RuleTitle", "details": "Details", "timestamp": "Timestamp"}
    result.ingest({"Level": "critical", "RuleTitle": "LSASS dump", "Timestamp": "2026-01-01 00:00:00+00:00",
                   "Details": r"Image: C:\Temp\hayabusa.exe sekurlsa::logonpasswords"}, cols)
    data = result.to_dict()
    assert data["self_noise"] == 1
    assert data["self_noise_rules"] == [["LSASS dump", 1]] or data["self_noise_rules"] == [("LSASS dump", 1)]


# =========================================================================
# Collection
# =========================================================================
def _cylr_zip(path: Path, host: str, *names: str) -> None:
    with zipfile.ZipFile(path, "w") as archive:
        for name in names:
            archive.writestr(f"C/Windows/System32/winevt/Logs/{name}", host)


@posix_only
def test_failed_cylr_does_not_reuse_an_old_archive(tmp_path: Path, monkeypatch) -> None:
    case = make_case(tmp_path, logs_source="collector")
    monkeypatch.setattr(pipeline, "is_admin", lambda: True)
    script(case.settings.cylr_dir / "CyLR.exe", "import sys; sys.exit(3)")
    _cylr_zip(case.settings.evidence_dir / "REG-001.zip", "old", "Security.evtx")
    _cylr_zip(case.settings.evidence_dir / "OTHER-CASE.zip", "other", "Security.evtx")
    asyncio.run(case.run(["collect"]))
    assert case.steps["collect"].status == "failed"
    assert list(case.settings.evidence_dir.glob("REG-001*.zip")), "the old archive must be kept"


@posix_only
def test_new_collection_is_not_mixed_with_the_previous_one(tmp_path: Path, monkeypatch) -> None:
    case = make_case(tmp_path, logs_source="collector")
    monkeypatch.setattr(pipeline, "is_admin", lambda: True)
    body = '''
import sys, zipfile, pathlib
a = sys.argv; out = pathlib.Path(a[a.index("-od") + 1]) / a[a.index("-of") + 1]
with zipfile.ZipFile(out, "w") as z: z.writestr("C/Windows/System32/winevt/Logs/%s", "x")
'''
    script(case.settings.cylr_dir / "CyLR.exe", body % "OnlyOnHostA.evtx")
    asyncio.run(case.run(["collect"]))
    script(case.settings.cylr_dir / "CyLR.exe", body % "Security.evtx")
    asyncio.run(case.run(["collect"]))
    assert [p.name for p in case.logs_dir.glob("*.evtx")] == ["Security.evtx"]


def test_a_logs_folder_without_evtx_is_not_chosen(tmp_path: Path) -> None:
    case = make_case(tmp_path)
    good = logs_folder(tmp_path / "out" / "C" / "Windows" / "System32" / "winevt" / "Logs")
    time.sleep(0.02)
    decoy = tmp_path / "out" / "C" / "Windows" / "Logs"
    decoy.mkdir(parents=True)
    (decoy / "setup.log").write_text("x")
    os.utime(decoy, (time.time() + 60, time.time() + 60))
    assert case._find_logs_dir(extra=[tmp_path / "out"], only=True) == good


def test_nested_log_folder_is_accepted(tmp_path: Path) -> None:
    """A KAPE or CyLR output folder holds its .evtx several levels down."""
    deep = logs_folder(tmp_path / "kape" / "C" / "Windows" / "System32" / "winevt" / "Logs")
    case = make_case(tmp_path, logs_path=str(tmp_path / "kape"))
    asyncio.run(case.run(["collect"]))
    assert case.logs_dir == deep


def test_yara_scope_follows_the_current_source(tmp_path: Path) -> None:
    case = make_case(tmp_path, logs_source="collector")
    old = tmp_path / "old-image"
    old.mkdir()
    case.image = {"extracted_to": str(old)}
    assert case._scan_target() == case.settings.evidence_dir


@pytest.mark.parametrize("name", ["../../escape", "a/b", "..", "", 'x"y', "影 case"])
def test_case_name_never_leaves_the_workspace(tmp_path: Path, name: str) -> None:
    settings = Settings(workspace=str(tmp_path), case_name=name)
    slug = settings.case_slug
    assert slug and slug not in (".", "..")
    assert (settings.evidence_dir / slug).resolve().parent == settings.evidence_dir.resolve()


# =========================================================================
# Tooling
# =========================================================================
def test_a_binary_from_the_evidence_is_never_run_as_a_tool(tmp_path: Path, monkeypatch) -> None:
    """The image extraction copies the suspect's executables into evidence/."""
    monkeypatch.chdir(tmp_path)
    case = make_case(tmp_path)
    planted = case.settings.evidence_dir / "C1" / "image" / "Files" / "Users" / "x" / "Downloads"
    planted.mkdir(parents=True)
    for name in ("CyLR.exe", "thor64-lite.exe", "hayabusa-4.0.0-win-x64.exe", "hayabusa-4.0.0-lin-x64-gnu"):
        (planted / name).write_bytes(b"MZ evil")
    assert case.find_cylr() is None
    assert case.find_thor() is None
    assert case.find_hayabusa() is None


def test_a_leftover_archive_is_not_taken_for_hayabusa(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    case = make_case(tmp_path)
    for name in ("hayabusa-4.0.0-win-x64.zip", "hayabusa-4.0.0-lin-x64-gnu.zip"):
        (case.settings.hayabusa_dir / name).write_bytes(b"half a download")
    assert case.find_hayabusa() is None


# =========================================================================
# Running commands
# =========================================================================
@posix_only
def test_a_very_long_output_line_does_not_break_a_step(tmp_path: Path) -> None:
    case = make_case(tmp_path)
    tool = script(tmp_path / "tool", "print('x' * 300_000); print('after')")
    code, output = asyncio.run(case.run_command([str(tool)], tmp_path, "yara"))
    assert code == 0 and output.endswith("after")


def test_arguments_with_spaces_are_kept_together() -> None:
    assert pipeline.split_args(r'--nocsv -p "C:\Program Files\App"') == \
        ["--nocsv", "-p", r"C:\Program Files\App"]


def test_french_console_output_is_decoded() -> None:
    """cp850 is what native tools write on a French Windows."""
    text = "Nom de l'hôte:  PC-COMPTA — Système Invité".replace("—", "-")
    assert pipeline.decode_output(text.encode("cp850"), oem="cp850") == text
    assert pipeline.decode_output("été".encode("utf-8"), oem="cp850") == "été"


def test_a_replayed_step_starts_clean(tmp_path: Path) -> None:
    case = make_case(tmp_path, logs_path=str(logs_folder(tmp_path / "HOST")))
    asyncio.run(case.run(["collect"]))
    step = case.steps["collect"]
    assert step.seal
    seen = []
    case._push_step = lambda s: seen.append(s.public())
    case.settings.logs_path = str(tmp_path / "missing")
    asyncio.run(case.run(["collect"]))
    assert seen[0]["duration"] is None, "a running step has no duration yet"
    assert step.status == "failed" and step.seal == "", "a failed step carries no seal"


def test_log_lines_from_a_worker_thread_arrive_at_once() -> None:
    async def scenario() -> float:
        bus = EventBus()
        queue = bus.subscribe()
        threading.Timer(0.1, lambda: bus.log("from a thread")).start()
        start = time.monotonic()
        try:
            await asyncio.wait_for(queue.get(), 3)
        except asyncio.TimeoutError:
            pass
        return time.monotonic() - start
    assert asyncio.run(scenario()) < 1.5


# =========================================================================
# System context
# =========================================================================
GUID_LOGON = "{0CCE9215-69AE-11D9-BED3-505054503030}"
GUID_PROCESS = "{0CCE922B-69AE-11D9-BED3-505054503030}"


def test_audit_policy_is_read_in_any_language() -> None:
    audit = sysinfo.parse_auditpol(
        "Computername,Richtlinienziel,Unterkategorie,Unterkategorie-GUID,Aufnahmeeinstellung,Ausschluss\n"
        f"PC,System,Anmelden,{GUID_LOGON},Erfolg und Fehler,\n"
        f"PC,System,Prozesserstellung,{GUID_PROCESS},Keine Überwachung,\n")
    rows = {r["label"]: r["state"] for r in sysinfo.audit_coverage({}, {}, audit)["audit"]}
    assert rows["Logon"] == "Erfolg und Fehler"
    assert rows["Process creation"] == "disabled"
    assert rows["Credential validation"] == "unknown", "absent from the output is not 'disabled'"


def test_french_no_auditing_is_disabled() -> None:
    audit = sysinfo.parse_auditpol(f"M,C,S,G,I,E\nPC,System,Création du processus,{GUID_PROCESS},Pas d'audit,\n")
    rows = {r["label"]: r["state"] for r in sysinfo.audit_coverage({}, {}, audit)["audit"]}
    assert rows["Process creation"] == "disabled"


def test_analyst_workstation_does_not_pollute_a_log_folder_case(tmp_path: Path) -> None:
    """Logs of VICTIM read on ANALYST-PC: the analyst's sockets are not evidence."""
    case = make_case(tmp_path)
    case.system = {"source": "live", "host": {"hostname": "ANALYST-PC"}, "coverage": {"score": 90}, "connections": [
        {"state": "ESTABLISHED", "remote_ip": "45.155.205.233", "risk": "high", "process": "powershell.exe", "pid": 1}]}
    case.settings.timeline_csv.write_text(
        "Timestamp,RuleTitle,Level,Computer,EventID,Details\n"
        "2026-01-01 00:00:00+00:00,Rule,high,VICTIM.corp.local,4624,x\n")
    asyncio.run(case.run(["analyse"]))
    assert case.report["iocs"] == []
    parts = {c["name"]: c["value"] for c in case.report["score_breakdown"]["components"]}
    assert parts["Corroboration"] == 0


# =========================================================================
# YARA
# =========================================================================
@posix_only
def test_old_thor_log_is_not_reported_again(tmp_path: Path, monkeypatch) -> None:
    case = make_case(tmp_path)
    monkeypatch.setattr(pipeline, "is_admin", lambda: True)
    script(case.settings.thor_dir / "thor64-lite.exe", "import sys; sys.exit(2)")
    (case.settings.output_dir / "thor-lite.log").write_text(
        "Aug 05 12:14:22 OLDHOST THOR: Alert: MODULE: Filescan MESSAGE: Malware file found "
        r"FILE: C:\old\mimikatz.exe SCORE: 200" "\n")
    asyncio.run(case.run(["yara"]))
    assert (case.thor or {}).get("alerts", []) == []


def test_yara_hashes_survive_a_new_analysis(tmp_path: Path) -> None:
    case = make_case(tmp_path)
    case.settings.timeline_csv.write_text(
        "Timestamp,RuleTitle,Level,EventID,Details\n2026-01-01 00:00:00+00:00,Rule,high,1,x\n")
    case.thor = {"alerts": [{"sha256": "a" * 64, "message": "hit", "file": "x"}], "entries": []}
    asyncio.run(case.run(["analyse"]))
    assert "a" * 64 in [i["value"] for i in case.report["iocs"]]


# =========================================================================
# Enrichment
# =========================================================================
@pytest.mark.parametrize("data", [
    {"virustotal": {"error": "VirusTotal key rejected"}},
    {"virustotal": {"error": "VirusTotal quota reached"}, "abuseipdb": {"error": "unreachable"}},
    {"virustotal": {"found": False}, "abuseipdb": {"error": "AbuseIPDB key rejected"}},
])
def test_a_failed_lookup_is_never_called_clean(data: dict) -> None:
    assert enrich.threat_level({"enrichment": data}) in ("unchecked", "unknown")


REAL_CLIENT = httpx.AsyncClient


def _fake_http(monkeypatch, responder) -> list[str]:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return responder(request)

    monkeypatch.setattr(enrich.httpx, "AsyncClient",
                        lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(handler)))
    return calls


CLEAN = {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "harmless": 60}}}}
BAD = {"data": {"attributes": {"last_analysis_stats": {"malicious": 40}}}}


def test_errors_are_not_cached(tmp_path: Path, monkeypatch) -> None:
    cache = tmp_path / "cache.json"
    _fake_http(monkeypatch, lambda r: httpx.Response(429))
    ioc = {"type": "ip", "value": "45.155.205.233"}
    asyncio.run(enrich.Enricher(vt_key="k", cache_path=cache, vt_interval=0).enrich([dict(ioc)]))
    _fake_http(monkeypatch, lambda r: httpx.Response(200, json=BAD))
    result = asyncio.run(enrich.Enricher(vt_key="k", cache_path=cache, vt_interval=0).enrich([dict(ioc)]))
    assert result[0]["threat"] == "malicious"


def test_adding_a_key_later_completes_the_cache(tmp_path: Path, monkeypatch) -> None:
    cache = tmp_path / "cache.json"
    ioc = {"type": "ip", "value": "45.155.205.233"}
    _fake_http(monkeypatch, lambda r: httpx.Response(200, json=CLEAN))
    asyncio.run(enrich.Enricher(vt_key="k", cache_path=cache, vt_interval=0).enrich([dict(ioc)]))
    calls = _fake_http(monkeypatch, lambda r: httpx.Response(200, json={"data": {"abuseConfidenceScore": 100}}))
    result = asyncio.run(enrich.Enricher(vt_key="k", abuse_key="a", cache_path=cache, vt_interval=0).enrich([dict(ioc)]))
    assert result[0]["threat"] == "malicious"
    assert len(calls) == 1, "VirusTotal's answer was already known"


def test_a_rejected_key_is_not_tried_on_every_indicator(tmp_path: Path, monkeypatch) -> None:
    calls = _fake_http(monkeypatch, lambda r: httpx.Response(401))
    iocs = [{"type": "ip", "value": f"45.155.205.{n}"} for n in range(5)]
    asyncio.run(enrich.Enricher(vt_key="bad", cache_path=tmp_path / "c", vt_interval=0).enrich(iocs))
    assert len(calls) == 1


def test_stopping_the_enrichment_keeps_what_was_checked(tmp_path: Path, monkeypatch) -> None:
    cache = tmp_path / "cache.json"
    _fake_http(monkeypatch, lambda r: httpx.Response(200, json=CLEAN))
    iocs = [{"type": "ip", "value": f"45.155.205.{n}"} for n in range(5)]

    async def scenario() -> None:
        task = asyncio.create_task(enrich.Enricher(vt_key="k", cache_path=cache, vt_interval=0.2).enrich(iocs))
        await asyncio.sleep(0.5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(scenario())
    assert cache.exists() and json.loads(cache.read_text())


# =========================================================================
# Summary and report
# =========================================================================
ODD_REPLIES = [
    {"verdict": None, "key_findings": ["just a string", None], "iocs_to_block": {"value": "1.2.3.4"}},
    {"verdict": ["x"], "key_findings": "text", "iocs_to_block": "1.2.3.4", "attack_story": {"a": 1}},
    {"key_findings": [{"title": "ok"}, "mixed"], "iocs_to_block": [{"value": "x"}, "y"], "summary": {"a": 1}},
]


@pytest.mark.parametrize("reply", ODD_REPLIES)
def test_an_odd_model_reply_never_breaks_the_report(tmp_path: Path, monkeypatch, reply: dict) -> None:
    async def fake(*_a, **_k):
        return json.dumps(reply), ""
    monkeypatch.setattr(ai, "_call_openai", fake)
    case = make_case(tmp_path)
    case.report = timeline.TimelineReport().to_dict()
    case.ai = asyncio.run(ai.analyse(case.report, api_key="k", provider="groq"))
    for item in case.ai["key_findings"] + case.ai["iocs_to_block"]:
        assert isinstance(item, dict)
    assert isinstance(case.ai["verdict"], str) and case.ai["verdict"]
    assert "<html" in report.render(case.settings, case)


@pytest.mark.parametrize("failure", ["invalid-url", "html"])
def test_a_broken_ai_endpoint_falls_back_to_the_local_summary(monkeypatch, failure: str) -> None:
    if failure == "invalid-url":
        base = "http://[broken"
    else:
        base = "http://proxy.test/v1"
        monkeypatch.setattr(ai.httpx, "AsyncClient", lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(
            lambda r: httpx.Response(200, text="<html>captive portal</html>"))))
    result = asyncio.run(ai.analyse(timeline.TimelineReport().to_dict(), provider="custom", base_url=base, model="m"))
    assert result["generated_by"] == "local" and result["note"]


def test_the_model_is_told_the_logs_are_untrusted() -> None:
    assert "untrusted" in ai.SYSTEM_PROMPT.lower()


def test_report_says_when_a_table_is_cut(tmp_path: Path) -> None:
    case = make_case(tmp_path)
    case.report = timeline.TimelineReport().to_dict()
    case.report["iocs"] = [{"type": "ip", "value": f"1.1.1.{n}", "count": 1} for n in range(200)]
    case.thor = {"alerts": [{"message": f"hit {n}"} for n in range(60)]}
    html = report.render(case.settings, case)
    assert "80 further indicator(s)" in html
    assert "20 further detection(s)" in html


def test_report_keeps_the_source_the_evidence_came_from(tmp_path: Path) -> None:
    logs = logs_folder(tmp_path / "HOST")
    case = make_case(tmp_path, logs_path=str(logs))
    asyncio.run(case.run(["collect"]))
    case.report = timeline.TimelineReport().to_dict()
    case.settings.logs_source = "collector"
    assert "Live host" not in report.render(case.settings, case).split("</header>")[0]


@pytest.mark.parametrize("score", [25, 45, 70, 74])
def test_colour_and_wording_agree(score: int) -> None:
    band = {70: "critical", 45: "high", 25: "medium"}
    assert report._severity(score) == next(v for k, v in band.items() if score >= k)


# =========================================================================
# Settings
# =========================================================================
def test_files_saved_with_a_bom_are_read(tmp_path: Path, monkeypatch) -> None:
    """PowerShell 5 and older Notepad add a byte-order mark."""
    keys, conf = tmp_path / "apikeys.env", tmp_path / "config.json"
    keys.write_bytes(b"\xef\xbb\xbfVT_API_KEY=abc\n")
    conf.write_bytes(b"\xef\xbb\xbf" + b'{"case_name": "FROM-FILE"}')
    monkeypatch.setattr(config, "CONFIG_PATH", conf)
    assert config.read_keyfile(keys) == {"virustotal_key": "abc"}
    assert Settings.load().case_name == "FROM-FILE"


def test_environment_keys_are_not_written_to_disk(tmp_path: Path, monkeypatch) -> None:
    conf = tmp_path / "config.json"
    monkeypatch.setattr(config, "CONFIG_PATH", conf)
    monkeypatch.setenv("VT_API_KEY", "secret-from-env")
    Settings.load().save()
    assert "secret-from-env" not in conf.read_text()


# =========================================================================
# Local server
# =========================================================================
@pytest.fixture
def server(tmp_path: Path, monkeypatch):
    import dfirconsole.server as module

    monkeypatch.setattr(config, "CONFIG_PATH", tmp_path / "config.json")
    fresh = Settings(workspace=str(tmp_path / "ws"), demo_mode=True, case_name="SRV", ai_provider="none")
    bus = EventBus()
    monkeypatch.setattr(module, "settings", fresh)
    monkeypatch.setattr(module, "bus", bus)
    monkeypatch.setattr(module, "case", Case(fresh, bus))
    return module


def _client(module, **kw):
    from fastapi.testclient import TestClient
    return TestClient(module.app, base_url="http://127.0.0.1:8787", **kw)


def test_report_download_with_a_non_latin_case_name(server) -> None:
    server.case.report = timeline.TimelineReport().to_dict()
    for name in ("影-2026", 'a"b', "ligne\r\nX-Evil: 1"):
        server.settings.case_name = name
        with _client(server) as client:
            reply = client.get("/api/report.json")
        assert reply.status_code == 200 and "x-evil" not in reply.headers


def test_the_source_cannot_change_during_a_run(server) -> None:
    server.case.running = True
    with _client(server) as client:
        assert client.post("/api/settings", json={"logs_source": "image"}).status_code == 409
        assert client.post("/api/settings", json={"virustotal_key": "k"}).status_code == 200


def test_yara_hint_is_pushed_with_the_others(server) -> None:
    server.settings.demo_mode = False
    with _client(server) as client:
        client.post("/api/settings", json={"logs_source": "remote", "remote_host": "PC1"})
    pushed = {e["step"]["id"] for e in server.bus.backlog() if e["kind"] == "step"}
    assert {"yara", "defender"} <= pushed


# =========================================================================
# Disk image
# =========================================================================
def test_one_unreadable_file_does_not_stop_an_image(tmp_path: Path, monkeypatch) -> None:
    """Defender blocking one sample, or a bad sector, used to end the step."""
    pytest.importorskip("dissect.target")
    target = image.open_image(ROOT / "tests" / "fixtures" / "kage-fixture.E01")
    real, blocked = image._copy, []

    def copy(source, destination):
        if "/Files/" in destination.as_posix() and not blocked:
            blocked.append(source.name)
            raise PermissionError("blocked by the antivirus")
        return real(source, destination)
    monkeypatch.setattr(image, "_copy", copy)
    result = image.extract(target, tmp_path / "out")
    assert blocked and result["counts"]["logs"]
    assert result["counts"]["failed"] == 1
    assert any(entry.get("error") for entry in result["manifest"])


# =========================================================================
# Remote host
# =========================================================================
def test_certificate_errors_are_not_called_a_closed_port() -> None:
    transport = remote.WinRMTransport(host="pc1", ssl=True)
    error = Exception("HTTPSConnectionPool(host='pc1', port=5986): Max retries exceeded (Caused by "
                      "SSLError(SSLCertVerificationError(1, 'certificate verify failed')))")
    assert "certificate was not trusted" in str(transport._explain(error))


def test_remote_command_honours_its_time_limit() -> None:
    class Slow:
        def execute_ps(self, _script):
            time.sleep(3)
            return "", None, False
    transport = remote.WinRMTransport(host="pc1")
    transport._client = Slow()
    start = time.monotonic()
    with pytest.raises(remote.RemoteError, match="time limit"):
        transport.run(["CyLR.exe"], timeout=0.3)
    assert time.monotonic() - start < 2


def test_cleanup_is_not_claimed_when_files_stay(tmp_path: Path, monkeypatch) -> None:
    import simulated_host

    profile = simulated_host.build_profile(tmp_path / "host", logs_folder(tmp_path / "logs"))
    monkeypatch.setenv(remote.SIMULATION_ENV, str(profile))
    monkeypatch.setattr(remote.shutil, "rmtree", lambda *a, **k: None)
    case = make_case(tmp_path, logs_source="remote", remote_host="PC1")
    (case.settings.cylr_dir / "CyLR.exe").write_bytes(b"MZ")
    asyncio.run(case.run(["collect"]))
    assert case.remote["cleaned"] is False


class FakeWinRM(remote.WinRMTransport):
    """The real transport class, with the wire replaced by a local file."""

    drops = 0

    def _connect(self):
        self._client = self._client or object()
        self.connections = getattr(self, "connections", 0) + 1
        return self._client

    def run(self, argv, timeout=600):
        path = argv[-1].split("'")[1]
        return 0, str(Path(path).stat().st_size) if Path(path).is_file() else "-1"

    def _read_chunk(self, remote_path, offset, length):
        if self.drops:
            self.drops -= 1
            raise ConnectionError("Connection aborted")
        return Path(remote_path).read_bytes()[offset:offset + length]


def test_a_missing_remote_file_is_an_error(tmp_path: Path) -> None:
    """ "(Get-Item x).Length" is 0 when x does not exist: it came back empty."""
    with pytest.raises(remote.RemoteError, match="not found"):
        FakeWinRM(host="pc1").get(str(tmp_path / "absent"), tmp_path / "got")
    assert not (tmp_path / "got").exists()


def test_a_dropped_connection_resumes_the_transfer(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(remote, "CHUNK", 1000)
    monkeypatch.setattr(remote.time, "sleep", lambda _s: None)
    source = tmp_path / "archive.zip"
    source.write_bytes(os.urandom(4500))
    transport = FakeWinRM(host="pc1")
    transport.drops = 2
    transport.get(str(source), tmp_path / "got")
    assert (tmp_path / "got").read_bytes() == source.read_bytes()
    transport.drops = 99
    with pytest.raises(remote.RemoteError):
        transport.get(str(source), tmp_path / "got")
    assert not (tmp_path / "got").exists(), "half an archive is not left behind"


def test_cleanup_never_shares_the_connection_of_a_running_command() -> None:
    """Two threads on one encrypted WinRM session break each other."""
    seen = []

    class Client:
        def execute_ps(self, script):
            seen.append(self)
            time.sleep(1.0 if "slow" in script else 0)
            return "ok", None, False

    class Transport(remote.WinRMTransport):
        def _connect(self):
            self._client = self._client or Client()
            return self._client

    transport = Transport(host="pc1")
    ps = ["powershell", "-Command"]
    with pytest.raises(remote.RemoteTimeout):
        transport.run([*ps, "slow"], timeout=0.1)
    assert transport.run([*ps, "clean-up"], timeout=5) == (0, "ok")
    assert transport.run([*ps, "next"], timeout=5) == (0, "ok")
    assert seen[0] is not seen[1] and seen[1] is seen[2]


def _remote_case(tmp_path: Path, monkeypatch) -> Case:
    import simulated_host

    profile = simulated_host.build_profile(tmp_path / "host", logs_folder(tmp_path / "logs"))
    monkeypatch.setenv(remote.SIMULATION_ENV, str(profile))
    return make_case(tmp_path, logs_source="remote", remote_host="PC1")


def test_remote_thor_that_never_ran_is_not_zero_alerts(tmp_path: Path, monkeypatch) -> None:
    case = _remote_case(tmp_path, monkeypatch)
    (case.settings.thor_dir / "thor64-lite.exe").write_bytes(b"MZ")
    monkeypatch.setattr(remote.SimulatedTransport, "_thor", lambda self, argv: (1, "licence expired"))
    asyncio.run(case.run(["yara"]))
    assert case.steps["yara"].status == "skipped"
    assert "did not scan" in case.steps["yara"].message


@pytest.mark.parametrize("minutes, expected", [(0, 0), (30, 1800)])
def test_remote_scan_limit_is_the_analysts(tmp_path: Path, monkeypatch, minutes: int, expected: int) -> None:
    case = _remote_case(tmp_path, monkeypatch)
    case.settings.thor_timeout_min = minutes
    (case.settings.thor_dir / "thor64-lite.exe").write_bytes(b"MZ")
    limits, real = [], remote.SimulatedTransport.run

    def run(self, argv, timeout=600):
        if "thor64" in argv[0]:
            limits.append(timeout)
        return real(self, argv, timeout)
    monkeypatch.setattr(remote.SimulatedTransport, "run", run)
    asyncio.run(case.run(["yara"]))
    assert limits == [expected]


def test_one_slow_remote_command_does_not_lose_the_capture(tmp_path: Path, monkeypatch) -> None:
    case = _remote_case(tmp_path, monkeypatch)
    real = remote.SimulatedTransport.run

    def run(self, argv, timeout=600):
        if argv[0] == "systeminfo":
            raise remote.RemoteTimeout("PC1: time limit reached")
        return real(self, argv, timeout)
    monkeypatch.setattr(remote.SimulatedTransport, "run", run)
    asyncio.run(case.run(["system"]))
    assert case.steps["system"].status == "done"
    assert case.system["users"] and case.system["connections"]


def test_remote_password_from_the_key_file_is_kept(tmp_path: Path, monkeypatch) -> None:
    import types

    import dfirconsole.server as module

    monkeypatch.delenv("KAGE_REMOTE_PASSWORD", raising=False)
    monkeypatch.setattr(module, "settings", Settings(workspace=str(tmp_path), remote_password="from-file"))
    monkeypatch.setitem(sys.modules, "uvicorn", types.SimpleNamespace(run=lambda *a, **k: None))
    module.serve(types.SimpleNamespace(demo=False, image=None, remote="PC1", remote_user="", host="127.0.0.1",
                                       port=59871, browser=False))
    assert module.settings.remote_password == "from-file"


# =========================================================================
# Compatibility
# =========================================================================
def test_sources_compile_on_the_oldest_supported_python() -> None:
    """The README promises 3.10. Reusing the outer quotes inside an f-string
    only became legal in 3.12, and one such line stopped Kage from starting."""
    import io
    import tokenize

    if sys.version_info < (3, 12):
        pytest.skip("importing the package already proves it here")
    for path in (ROOT / "dfirconsole").glob("*.py"):
        stack: list[str] = []
        for token in tokenize.generate_tokens(io.StringIO(path.read_text(encoding="utf-8")).readline):
            if token.type == tokenize.FSTRING_START:
                quote = token.string.lstrip("rRfFbBuU")
                assert quote not in stack, f"{path.name}:{token.start[0]} reuses {quote}"
                stack.append(quote)
            elif token.type == tokenize.FSTRING_END:
                stack.pop()
            elif token.type == tokenize.STRING and stack:
                quote = token.string.lstrip("rRfFbBuU")[0]
                assert quote not in stack, f"{path.name}:{token.start[0]} reuses {quote}"


# =========================================================================
# Second review, on 2.1.0: each of these failed there
# =========================================================================
def _hayabusa(folder: Path, name: str, update: int = 0) -> Path:
    return script(folder / name, f'''
import sys, pathlib
args = sys.argv[1:]
(pathlib.Path(__file__).parent / "calls.txt").open("a").write(" ".join(args) + "\\n")
if args[:1] == ["update-rules"]:
    sys.exit({update})
if args == ["help"]:
    print("dfir-timeline")
elif "--help" in args:
    print("-w, --no-wizard  --rfc-3339  --utc  --profile <P>  -r, --rules  -L, --enable-sacl-rules")
else:
    pathlib.Path(args[args.index("-o") + 1]).write_text("Timestamp,RuleTitle,Level\\n")
''')


@posix_only
def test_auditing_rules_are_asked_for(tmp_path: Path) -> None:
    case = make_case(tmp_path, logs_path=str(logs_folder(tmp_path / "logs")))
    tool = _hayabusa(case.settings.hayabusa_dir, "hayabusa-4.6.1-lin-x64-gnu")
    asyncio.run(case.run(["collect", "timeline"]))
    command = (tool.parent / "calls.txt").read_text().splitlines()[-1]
    assert "--enable-sacl-rules" in command and "--no-wizard" in command


@posix_only
def test_no_internet_does_not_stop_the_chain_when_rules_are_there(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    case = make_case(tmp_path)
    _hayabusa(case.settings.hayabusa_dir, "hayabusa-4.6.1-lin-x64-gnu", update=1)
    asyncio.run(case.run(["rules"]))
    assert case.steps["rules"].status == "failed"          # no rule at all: nothing to work with
    (case.settings.hayabusa_dir / "rules" / "sigma").mkdir(parents=True)
    asyncio.run(case.run(["rules"]))
    assert case.steps["rules"].status == "done" and "NOT updated" in case.steps["rules"].message


def test_newest_tool_wins_and_an_emptied_one_is_not_present(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    case = make_case(tmp_path)
    folder = case.settings.hayabusa_dir
    suffix = "win-x64.exe" if os.name == "nt" else "lin-x64-gnu"
    (folder / f"hayabusa-4.6.1-{suffix}").write_bytes(b"")
    assert case.find_hayabusa() is None
    for version in ("3.6.0", "4.6.1", "4.10.0"):
        (folder / f"hayabusa-{version}-{suffix}").write_bytes(b"x")
    assert "4.10.0" in case.find_hayabusa().name


def test_hayabusa_is_updated_and_a_failed_update_keeps_the_old_one(tmp_path: Path, monkeypatch) -> None:
    import io

    monkeypatch.chdir(tmp_path)
    suffix = "win-x64" if os.name == "nt" else "lin-x64-gnu"
    program = f"hayabusa-4.6.1-{suffix}" + (".exe" if os.name == "nt" else "")
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, "w") as archive:
        archive.writestr(program, b"new")
    broken = [True]

    def answer(request):
        if "api.github" in request.url.host:
            return httpx.Response(200, json={"tag_name": "v4.6.1", "assets": [{
                "name": f"hayabusa-4.6.1-{suffix}.zip", "browser_download_url": "https://dl/h.zip"}]})
        return httpx.Response(200, content=b"blocked" if broken[0] else packed.getvalue())
    real = httpx.AsyncClient
    monkeypatch.setattr(pipeline.httpx, "AsyncClient",
                        lambda **k: real(transport=httpx.MockTransport(answer), **k))
    case = make_case(tmp_path)
    old = case.settings.hayabusa_dir / program.replace("4.6.1", "4.0.0")
    old.write_bytes(b"old")
    asyncio.run(case.run(["tools"]))
    assert case.steps["tools"].status == "done" and case.find_hayabusa() == old
    broken[0] = False
    asyncio.run(case.run(["tools"]))
    assert case.find_hayabusa().name == program


def test_every_sub_folder_of_logs_is_analysed(tmp_path: Path) -> None:
    root = tmp_path / "logs"
    logs_folder(root / "HOST-A", "Security.evtx", "System.evtx")
    logs_folder(root / "HOST-B" / "deep", "Security.evtx")
    case = make_case(tmp_path, logs_path=str(root))
    asyncio.run(case.run(["collect"]))
    assert case.logs_dir == root and case.steps["collect"].message.startswith("3 EVTX")


def test_stop_ends_the_extraction_of_an_image(tmp_path: Path, monkeypatch) -> None:
    written: list[float] = []

    def slow(target, destination, budget, roots, progress, stopped=lambda: False):
        for _ in range(100):
            if stopped():
                raise image.Interrupted
            time.sleep(0.05)
            written.append(time.time())
        return {"counts": {}, "manifest": []}
    for name, value in {"open_image": lambda p: object(), "disk_shortfall": lambda t: "",
                        "image_fingerprint": lambda p: {"missing": [], "format": "raw", "size": 1},
                        "describe_host": lambda t, p: {}, "acquisition_check": lambda t, p: {},
                        "root_listing": lambda t: [], "extract": slow}.items():
        monkeypatch.setattr(image, name, value)

    async def scenario() -> int:
        case = make_case(tmp_path, logs_source="image", image_path="disk.E01")
        case.start(["collect"])
        await asyncio.sleep(0.4)
        case.cancel()
        while case.running:
            await asyncio.sleep(0.01)
        count = len(written)
        await asyncio.sleep(0.4)
        return len(written) - count
    assert asyncio.run(scenario()) == 0


def test_a_wrong_value_in_the_configuration_does_not_stop_kage(tmp_path: Path, monkeypatch, capsys) -> None:
    path = tmp_path / "config.json"
    path.write_text(json.dumps({"case_name": None, "workspace": 12, "enrich_limit": "abc", "demo_mode": "no",
                                "logs_source": "nowhere", "analyst": "Sana", "thor_args": "--nocsv"}))
    monkeypatch.setattr(config, "CONFIG_PATH", path)
    loaded = Settings.load()
    assert (loaded.case_name, loaded.enrich_limit, loaded.logs_source) == ("CASE-001", 0, "collector")
    assert loaded.analyst == "Sana" and "case_name" in capsys.readouterr().err
    assert loaded.thor_args == "--intense --allfiles --nocsv"      # the old default follows the new one


def test_settings_refuse_control_characters_and_long_names_work(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    from dfirconsole import server

    with TestClient(server.app) as client:
        assert client.post("/api/settings", json={"workspace": "/tmp/a\u0000b"}).status_code == 400
        assert client.post("/api/settings", json={"workspace": str(tmp_path), "case_name": "A" * 5000}).status_code == 200
        client.post("/api/run", json={"steps": ["workspace"]})
        assert client.get("/api/console.log").status_code == 200
        client.post("/api/settings", json={"case_name": "CASE-001"})


@pytest.mark.parametrize("host, shown", [("0.0.0.0", "http://127.0.0.1:59872"), ("::1", "http://[::1]:59872")])
def test_the_printed_address_can_be_opened(tmp_path: Path, monkeypatch, capsys, host, shown) -> None:
    import types

    import dfirconsole.server as module

    monkeypatch.setattr(module, "settings", Settings(workspace=str(tmp_path)))
    monkeypatch.setitem(sys.modules, "uvicorn", types.SimpleNamespace(run=lambda *a, **k: None))
    try:
        module.serve(types.SimpleNamespace(demo=False, image=None, remote=None, host=host, port=59872, browser=False))
    except OSError:
        pytest.skip("no IPv6 on this machine")
    assert shown in capsys.readouterr().out


def test_the_score_travels_as_soon_as_an_address_is_known(tmp_path: Path) -> None:
    case = make_case(tmp_path)
    case.report = {"iocs": [], "levels": {"high": 3}, "tactics": [], "total": 3, "findings": []}
    queue = case.bus.subscribe()
    case._rescore()
    event = queue.get_nowait()
    assert event["kind"] == "score" and event["risk_score"] == case.report["risk_score"]


def test_a_file_without_a_date_does_not_stop_the_extraction() -> None:
    """Seen on Windows, where datetime.fromtimestamp() refuses dates before 1970."""
    assert image._unix_time(-11644473600) == "1601-01-01T00:00:00+00:00"
    assert image._unix_time(0).startswith("1970") and image._unix_time(1e18) == ""
