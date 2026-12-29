"""One file with the whole case, opened on another computer."""

from __future__ import annotations

import asyncio
import hashlib
import json
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dfirconsole import casefile, report  # noqa: E402
from dfirconsole.bus import EventBus  # noqa: E402
from dfirconsole.config import Settings  # noqa: E402
from dfirconsole.pipeline import Case  # noqa: E402

CHAIN = ["workspace", "collect", "system", "timeline", "analyse", "mft", "ai"]


def machine(folder: Path, name: str = "CASE-A", **settings) -> Case:
    return Case(Settings(workspace=str(folder), demo_mode=True, case_name=name, ai_provider="none",
                         **settings), EventBus())


@pytest.fixture
def saved(tmp_path: Path) -> tuple[Case, Path]:
    first = machine(tmp_path / "field", virustotal_key="SECRET-VT-KEY", remote_password="SECRET-PW")
    asyncio.run(first.run(CHAIN))
    return first, casefile.save(first, tmp_path / "usb" / "CASE-A.kage")


def rewrite(source: Path, target: Path, change) -> Path:
    """The same file with altered results, its hashes made right again."""
    with zipfile.ZipFile(source) as old, zipfile.ZipFile(target, "w") as new:
        members = {n: old.read(n) for n in old.namelist()}
        results, about = json.loads(members["results.json"]), json.loads(members["case.json"])
        change(results, about)
        members["results.json"] = json.dumps(results).encode()
        about["sha256"]["results.json"] = hashlib.sha256(members["results.json"]).hexdigest()
        members["case.json"] = json.dumps(about).encode()
        for name, content in members.items():
            new.writestr(name, content)
    return target


def test_the_other_computer_shows_the_same_case(saved, tmp_path: Path) -> None:
    first, path = saved
    office = machine(tmp_path / "office", "SOMETHING-ELSE")
    origin = casefile.load(path, office)
    before, after = first.snapshot(), office.snapshot()
    for key in ("report", "system", "ai", "mft"):
        assert json.loads(json.dumps(before[key])) == after[key], key
    assert [(s["id"], s["status"], s["message"], s["seal"], s["duration"]) for s in before["steps"]] == \
           [(s["id"], s["status"], s["message"], s["seal"], s["duration"]) for s in after["steps"]]
    assert office.settings.case_name == "CASE-A" and origin["host"] == "DESKTOP-R7K2QX1"
    assert office.mft_table.read_bytes() == first.mft_table.read_bytes()
    assert office.settings.timeline_csv.read_bytes() == first.settings.timeline_csv.read_bytes()
    assert any("Read the file table" in e["message"] for e in office.bus.backlog())
    assert "CASE-A" in report.render(office.settings, office)


def test_no_secret_leaves_with_the_case(saved) -> None:
    _, path = saved
    with zipfile.ZipFile(path) as archive:
        content = b"".join(archive.read(n) for n in archive.namelist())
    assert b"SECRET" not in content


def test_steps_cannot_read_the_wrong_computer(saved, tmp_path: Path) -> None:
    _, path = saved
    office = machine(tmp_path / "office")
    office.settings.demo_mode = False
    casefile.load(path, office)
    captured = office.system
    for step in ("system", "mft", "yara", "timeline"):
        asyncio.run(office.run([step]))
        assert "opened from a file" in office.steps[step].message, step
    assert office.system is captured
    asyncio.run(office.run(["analyse", "ai"]))     # these only need the results
    assert office.steps["analyse"].status == office.steps["ai"].status == "done"
    office.settings.demo_mode = True
    asyncio.run(office.run(["collect"]))           # a new case starts clean
    assert office.imported is None and office.report is None and office.mft is None


def test_results_already_there_are_kept(saved, tmp_path: Path) -> None:
    _, path = saved
    office = machine(tmp_path / "office", "CASE-A")
    asyncio.run(office.run(CHAIN))
    before = office.settings.timeline_csv.read_bytes()
    casefile.load(path, office)
    kept = [p for p in office.settings.output_dir.glob("hayabusa-output-*.csv")]
    assert before in [p.read_bytes() for p in kept]
    assert not list(office.settings.output_dir.glob(".opening*"))


@pytest.mark.parametrize("change, words", [
    (lambda r, a: a.update(format=99), "newer version"),
    (lambda r, a: r["report"].update(risk_score="<img src=x onerror=alert(1)>"), "damaged"),
    (lambda r, a: r["report"]["levels"].update(critical="<b>9</b>"), "damaged"),
    (lambda r, a: r["report"].update(findings="nope"), "damaged"),
    (lambda r, a: r.update(system=[1, 2]), "damaged"),
])
def test_altered_files_are_refused_and_change_nothing(saved, tmp_path: Path, change, words) -> None:
    _, path = saved
    office = machine(tmp_path / "office", "MINE")
    asyncio.run(office.run(["workspace", "collect", "timeline", "analyse"]))
    kept = office.report
    with pytest.raises(casefile.CaseFileError, match=words):
        casefile.load(rewrite(path, tmp_path / "bad.kage", change), office)
    assert office.report is kept and office.settings.case_name == "MINE" and office.imported is None


def test_wrong_and_damaged_files(saved, tmp_path: Path) -> None:
    _, path = saved
    office = machine(tmp_path / "office")
    text, cut, other = tmp_path / "a.kage", tmp_path / "b.kage", tmp_path / "c.kage"
    text.write_text("hello")
    cut.write_bytes(path.read_bytes()[:-2000])
    with zipfile.ZipFile(other, "w") as archive:
        archive.writestr("photo.jpg", b"x")
    for bad in (text, cut, other):
        with pytest.raises(casefile.CaseFileError):
            casefile.load(bad, office)


def test_markup_in_a_case_stays_text_in_the_report(saved, tmp_path: Path) -> None:
    _, path = saved

    def change(results, about):
        results["mft"]["findings"][0]["path"] = "<script>alert(1)</script>"
        results["report"]["iocs"][0]["count"] = "<script>alert(2)</script>"
        about["host"] = "<script>alert(3)</script>"
    office = machine(tmp_path / "office")
    casefile.load(rewrite(path, tmp_path / "x.kage", change), office)
    assert "<script>" not in report.render(office.settings, office)


def test_every_run_leaves_a_case_file(tmp_path: Path, monkeypatch) -> None:
    from dfirconsole.demo import build_demo_mft

    build_demo_mft(tmp_path / "$MFT")
    case = Case(Settings(workspace=str(tmp_path / "ws"), demo_mode=False, case_name="AUTO", logs_source="custom",
                         mft_path=str(tmp_path / "$MFT"), ai_provider="none"), EventBus())
    asyncio.run(case.run(["workspace", "mft"]))
    path = tmp_path / "ws" / "output" / "AUTO.kage"
    assert path.exists() and casefile.uid_of(path) == case.uid
    asyncio.run(case.run(["mft"]))                 # same case: same file
    assert len(list(path.parent.glob("AUTO*.kage"))) == 1
    case.reset()                                   # another case of the same name
    asyncio.run(case.run(["mft"]))
    assert len(list(path.parent.glob("AUTO*.kage"))) == 2


def test_over_http(saved, tmp_path: Path) -> None:
    from fastapi.testclient import TestClient

    from dfirconsole import server

    _, path = saved
    server.case.reset()
    server.settings.workspace = str(tmp_path / "http")
    server._attach_logfile()
    with TestClient(server.app) as client:
        assert client.get("/api/case/export").status_code == 404
        # what a page on another site could send without asking the browser
        assert client.post("/api/case/import", content=path.read_bytes()).status_code == 415
        kind = {"content-type": "application/x-kage-case"}
        assert client.post("/api/case/import", content=b"junk", headers=kind).status_code == 400
        opened = client.post("/api/case/import", content=path.read_bytes(), headers=kind)
        assert opened.status_code == 200 and opened.json()["host"] == "DESKTOP-R7K2QX1"
        state = client.get("/api/state").json()
        assert state["imported"]["host"] == "DESKTOP-R7K2QX1" and state["settings"]["case_name"] == "CASE-A"
        assert client.get("/api/mft/search", params={"q": "mimikatz"}).json()["total"] == 1
        assert client.get("/api/mft.csv").status_code == 200
        assert client.get("/api/report.json").json()["file_table"]["records"] > 60
        assert not list((tmp_path / "http" / "output").glob(".received*"))
    server.case.reset()
