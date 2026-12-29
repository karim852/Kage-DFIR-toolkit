"""The $MFT reader, on file tables built byte by byte with real NTFS records.

dissect.ntfs reads the same bytes on its own: when both agree, the parser is
right, not merely consistent with the code that wrote the records.
"""

from __future__ import annotations

import asyncio
import csv
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dfirconsole import image, mft  # noqa: E402
from dfirconsole.bus import EventBus  # noqa: E402
from dfirconsole.config import Settings  # noqa: E402
from dfirconsole.demo import MftBuilder, build_demo_mft, recycle_info  # noqa: E402
from dfirconsole.pipeline import Case  # noqa: E402

NOW = datetime(2026, 12, 20, 14, 30, 5, 123456, tzinfo=timezone.utc)
FIXTURE = ROOT / "tests" / "fixtures" / "kage-fixture.E01"


def read(disk: MftBuilder, tmp_path: Path) -> tuple[dict, dict[str, dict]]:
    result = mft.analyse(disk.save(tmp_path / "$MFT"), tmp_path / "out.csv")
    with open(tmp_path / "out.csv", encoding="utf-8-sig", newline="") as handle:
        return result, {row["Path"]: row for row in csv.DictReader(handle)}


def flagged(result: dict) -> dict[str, dict]:
    return {f["path"]: f for f in result["findings"]}


def group(result: dict, name: str) -> list[dict]:
    return next(g["rows"] for g in result["artefacts"] if g["id"] == name)


def test_agrees_with_an_independent_reader(tmp_path: Path) -> None:
    from dissect.ntfs import NTFS

    path = build_demo_mft(tmp_path / "$MFT")
    mft.analyse(path, tmp_path / "out.csv")
    with open(path, "rb") as handle, open(tmp_path / "out.csv", encoding="utf-8-sig", newline="") as table:
        other = NTFS(mft=handle).mft
        rows = [r for r in csv.DictReader(table) if r["Record"] != "5"]
        assert len(rows) > 60
        for row in rows:
            record = other.get(int(row["Record"]))
            assert row["Path"] == "C:\\" + record.full_paths()[0].lstrip("\\")
            assert (row["State"] == "present") == bool(record.header.Flags & 1)
            if row["Type"] == "file":
                assert int(row["Size"]) == record.size()


def test_faked_date_is_found_and_a_setup_program_is_not(tmp_path: Path) -> None:
    disk = MftBuilder()
    old = datetime(2019, 3, 4, 5, 6, 7, tzinfo=timezone.utc)
    disk.add("Windows\\System32\\wuauclnt.exe", size=9000, born=NOW, shown=old)
    for index in range(12):          # one package: many files, one date
        disk.add(f"Windows\\System32\\vendor{index}.dll", size=9000, born=NOW + timedelta(hours=3),
                 shown=datetime(2020, 1, 1, tzinfo=timezone.utc))
    result, rows = read(disk, tmp_path)
    found = flagged(result)
    assert list(found) == ["C:\\Windows\\System32\\wuauclnt.exe"]
    assert "2019-03-04" in found["C:\\Windows\\System32\\wuauclnt.exe"]["why"][0]
    assert rows["C:\\Windows\\System32\\wuauclnt.exe"]["NameCreated"].startswith("2026-12-20T14:30:05.123")


def test_hidden_stream_download_and_double_extension(tmp_path: Path) -> None:
    disk = MftBuilder()
    disk.add("Users\\bob\\Documents\\plan.txt", content=b"hello", streams={"run.exe": b"MZ\x90\0"})
    disk.add("Users\\bob\\Downloads\\bill.pdf.exe", size=5000, streams={
        "Zone.Identifier": b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://bad.example/bill\r\n"})
    disk.add("Users\\bob\\Downloads\\photo.jpg", size=5000, streams={"SmartScreen": b"x"})
    result, rows = read(disk, tmp_path)
    found = flagged(result)
    assert found["C:\\Users\\bob\\Documents\\plan.txt"]["risk"] == "high"
    bill = found["C:\\Users\\bob\\Downloads\\bill.pdf.exe"]
    assert bill["risk"] == "high" and bill["origin"] == "https://bad.example/bill"
    assert "C:\\Users\\bob\\Downloads\\photo.jpg" not in found
    assert group(result, "downloads")[0]["value"] == "https://bad.example/bill"
    assert rows["C:\\Users\\bob\\Downloads\\bill.pdf.exe"]["DownloadedFrom"] == "https://bad.example/bill"


def test_web_shell_alone_is_flagged_not_a_deployment(tmp_path: Path) -> None:
    disk = MftBuilder()
    for index in range(20):
        disk.add(f"inetpub\\wwwroot\\app\\page{index}.aspx", size=3000, born=NOW - timedelta(days=200))
    disk.add("inetpub\\wwwroot\\app\\uploads\\x.aspx", content=b"<%@ Page %>", born=NOW)
    result, _ = read(disk, tmp_path)
    found = flagged(result)
    assert list(found) == ["C:\\inetpub\\wwwroot\\app\\uploads\\x.aspx"]
    assert found["C:\\inetpub\\wwwroot\\app\\uploads\\x.aspx"]["content"] == "<%@ Page %>"


def test_deleted_script_and_recycle_bin_give_their_content_back(tmp_path: Path) -> None:
    disk = MftBuilder()
    disk.add("Users\\bob\\AppData\\Local\\Temp\\c.bat", deleted=True, content=b"wevtutil cl Security\r\n")
    disk.add("$Recycle.Bin\\S-1-5-21-1-2-3-1001\\$IABCDEF.xlsx", born=NOW,
             content=recycle_info("C:\\Users\\bob\\Desktop\\Clients.xlsx", 4242, NOW))
    result, _ = read(disk, tmp_path)
    assert group(result, "recovered")[0]["value"].startswith("wevtutil cl Security")
    item = group(result, "recycled")[0]
    assert (item["value"], item["size"]) == ("C:\\Users\\bob\\Desktop\\Clients.xlsx", 4242)
    assert item["when"].startswith("2026-12-20T14:30:05")


def test_ransom_note_and_renamed_documents(tmp_path: Path) -> None:
    disk = MftBuilder()
    for index in range(120):
        disk.add(f"Shares\\d{index % 30}\\file{index}.docx.lockd", size=9000, born=NOW)
    for index in range(30):
        disk.add(f"Shares\\d{index}\\README_RESTORE.txt", content=b"pay", born=NOW)
    result, _ = read(disk, tmp_path)
    reasons = [text for f in result["findings"] for text in f["why"]]
    assert any("30 folders" in text for text in reasons)
    assert any("120 documents were renamed with .lockd" in text for text in reasons)


def test_reused_parent_is_not_given_a_wrong_path(tmp_path: Path) -> None:
    disk = MftBuilder()
    disk.add("Old\\secret.txt", size=10, deleted=True)
    number, _ = disk.folders["Old"]
    disk._write(number, 9, "New", (5, 5), folder=True)      # record reused by another folder
    _, rows = read(disk, tmp_path)
    assert f"C:\\{mft.UNKNOWN_FOLDER}\\secret.txt" in rows
    assert "C:\\New\\secret.txt" not in rows


@pytest.mark.parametrize("content", [b"", b"not an mft at all", b"FILE" + b"\0" * 60,
                                     b"FILE0\0\x03\0" + b"\xff" * 1016])
def test_garbage_is_refused_with_a_sentence(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "$MFT"
    path.write_bytes(content)
    with pytest.raises(mft.MftError):
        mft.analyse(path, tmp_path / "out.csv")
    assert not list(tmp_path.glob("out.csv*"))


def test_damaged_records_never_raise(tmp_path: Path) -> None:
    import random

    path = build_demo_mft(tmp_path / "$MFT")
    clean = path.read_bytes()
    rng = random.Random(3)
    for _ in range(60):
        data = bytearray(clean)
        for _ in range(200):
            data[rng.randrange(1024, len(data))] = rng.randrange(256)
        path.write_bytes(data)
        mft.analyse(path, tmp_path / "out.csv")


def test_search_by_words_state_and_date(tmp_path: Path) -> None:
    path = build_demo_mft(tmp_path / "$MFT")
    mft.analyse(path, tmp_path / "out.csv")
    table = tmp_path / "out.csv"
    assert mft.search(table, "SVHOST roaming")["total"] == 1
    gone = mft.search(table, state="deleted")
    assert gone["total"] == 5 and all(r["State"] == "deleted" for r in gone["rows"])
    # a file named "deleted" is not a deleted file
    assert mft.search(table, until="2024-03-11T08:06")["total"] < mft.search(table)["total"]
    newest = [r["NameCreated"] for r in mft.search(table)["rows"]]
    assert newest == sorted(newest, reverse=True)


def test_closest_alert_is_named(tmp_path: Path) -> None:
    disk = MftBuilder()
    disk.add("Windows\\Temp\\a.exe", size=10, born=NOW)
    result, _ = read(disk, tmp_path)
    alerts = [{"timestamp": (NOW + timedelta(minutes=4)).isoformat(), "level": "high", "rule": "Bad"},
              {"timestamp": NOW.isoformat(), "level": "medium", "rule": "Noise"}]
    assert mft.relate_to_alerts(result, alerts) == 1
    assert result["findings"][0]["near"] == "Bad (4 min later)"


def _case(tmp_path: Path, **overrides) -> Case:
    values = {"workspace": str(tmp_path / "ws"), "demo_mode": False, "logs_source": "image",
              "image_path": str(FIXTURE), "ai_provider": "none", "case_name": "MFT", **overrides}
    return Case(Settings(**values), EventBus())


def test_a_disk_image_brings_its_file_table(tmp_path: Path) -> None:
    if not image.available():
        pytest.skip("dissect.target not installed")
    case = _case(tmp_path)
    asyncio.run(case.run(["workspace", "collect", "mft"]))
    assert case.steps["mft"].status == "done", case.steps["mft"].message
    assert case.image["counts"]["mft"] == 1
    paths = {f["path"] for f in case.mft["findings"]}
    assert "C:\\Windows\\Temp\\stage.ps1" in paths
    texts = {r["path"]: r["value"] for g in case.mft["artefacts"] if g["id"] == "recovered" for r in g["rows"]}
    assert "Write-Output 'fixture'" in texts["C:\\Windows\\Temp\\stage.ps1"]


def test_raw_volume_reading_gives_the_same_table(tmp_path: Path) -> None:
    """The code that reads \\\\.\\C: on Windows, on the same volume in a file."""
    if not image.available():
        pytest.skip("dissect.target not installed")
    target = image.open_image(FIXTURE)
    volume = next(v for v in target.volumes if getattr(v, "fs", None) and v.fs.__type__ == "ntfs")
    raw = tmp_path / "volume.raw"
    volume.seek(0)
    raw.write_bytes(volume.read(volume.size))
    copied = mft.read_live(tmp_path / "live", str(raw)).read_bytes()
    image._copy(target.fs.path("sysvol/$MFT"), tmp_path / "from-image")
    assert copied == (tmp_path / "from-image").read_bytes()


def test_chosen_file_and_missing_table(tmp_path: Path) -> None:
    build_demo_mft(tmp_path / "elsewhere" / "MFT")
    case = _case(tmp_path, logs_source="custom", mft_path=str(tmp_path / "elsewhere" / "MFT"))
    asyncio.run(case.run(["workspace", "mft"]))
    assert case.steps["mft"].status == "done"
    empty = _case(tmp_path / "b", logs_source="custom", logs_path=str(tmp_path / "nothing"))
    asyncio.run(empty.run(["workspace", "mft"]))
    assert empty.steps["mft"].status == "skipped" and "No $MFT" in empty.steps["mft"].message


def test_command_line_reads_an_image(tmp_path: Path, monkeypatch, capsys) -> None:
    from dfirconsole import cli

    monkeypatch.chdir(tmp_path)
    with pytest.raises(SystemExit) as stop:
        cli.main(["--mft", str(FIXTURE)])
    assert stop.value.code == 0
    assert "stage.ps1" in capsys.readouterr().out and list(tmp_path.glob("*-mft.csv"))


def test_names_met_on_a_real_server_are_not_alarms(tmp_path: Path) -> None:
    """All of these were flagged on a Windows Server with 1.4 million files."""
    disk = MftBuilder()
    honest = ["Program Files\\VS\\SharpCompress.dll", "Program Files\\VS\\SharpVectors.Core.dll",
              "Modules\\Az\\Invoke-AzCdnCommit.ps1", "npm\\lib\\invoke-nx-generator.js",
              "Windows\\Temp\\Kage-CASE-1\\CyLR.exe"]
    for path in honest:
        disk.add(path, size=9000, born=NOW)
    for index in range(40):
        disk.add(f"Shares\\p{index}\\README.txt", content=b"hello", born=NOW)
    for index in range(150):
        disk.add(f"Program Files\\Edge\\v{index}\\Logo.png.DATA", size=900, born=NOW)
    disk.add("Users\\bob\\Desktop\\SharpHound.exe", size=9000, born=NOW)
    disk.add("Users\\bob\\Desktop\\Invoke-Mimikatz.ps1", size=9000, born=NOW)
    result, _ = read(disk, tmp_path)
    assert sorted(flagged(result)) == ["C:\\Users\\bob\\Desktop\\Invoke-Mimikatz.ps1",
                                       "C:\\Users\\bob\\Desktop\\SharpHound.exe"]
