"""Interface of 2.2: the bugs of 2.1, the Files page, and a case carried from
one computer to another. Run as a script, like the other browser runs."""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
WORK = Path(tempfile.mkdtemp(prefix="kage-ui-case-"))
SHOTS = Path(os.environ.get("KAGE_SHOTS", WORK))
failures: list[str] = []
servers: list[subprocess.Popen] = []


def check(condition: bool, message: str) -> None:
    print(("  ok    " if condition else "  FAIL  ") + message, flush=True)
    if not condition:
        failures.append(message)


def computer(name: str, port: int) -> str:
    folder = WORK / name
    folder.mkdir()
    (folder / "config.json").write_text(json.dumps({
        "workspace": str(folder / "ws"), "demo_mode": True, "case_name": name.upper(), "ai_provider": "none"}))
    servers.append(subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "dfirconsole.server:app", "--port", str(port), "--log-level", "error"],
        cwd=str(ROOT), env={**os.environ, "DFIR_CONFIG": str(folder / "config.json"), "DFIR_KEYS": str(folder / "none")}))
    base = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            httpx.get(f"{base}/api/state")
            return base
        except httpx.HTTPError:
            time.sleep(0.25)
    raise SystemExit("server did not start")


def state(base: str) -> dict:
    return httpx.get(f"{base}/api/state", timeout=30).json()


def finished(base: str) -> None:
    time.sleep(0.4)
    while state(base)["running"]:
        time.sleep(0.1)


try:
    field, office = computer("field", 8821), computer("office", 8822)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        errors: list[str] = []
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(field)
        page.wait_for_timeout(700)

        print("\n— Runs only when asked —")
        page.click("#btnRun")
        finished(field)
        page.wait_for_timeout(1000)
        for target in (".tag__check", ".tag__seal", ".tag__hint"):
            before = state(field)["started_at"]
            page.dblclick(f'li[data-step=analyse] {target}')
            finished(field)
            check(state(field)["started_at"] == before, f"double click on {target} starts nothing")
        before = state(field)["started_at"]
        page.focus('li[data-step=analyse] .tag__check')
        page.keyboard.press("Enter")
        finished(field)
        check(state(field)["started_at"] == before, "Enter on a tick box starts nothing")
        page.focus('li[data-step=analyse] .tag__replay')
        page.keyboard.press("Enter")
        finished(field)
        page.wait_for_timeout(300)
        check(state(field)["started_at"] != before, "the step's own button runs it")

        print("\n— Settings —")
        page.click("#btnSettings")
        page.fill("#setAnalyst", "Sana")
        page.click("#btnRun")
        finished(field)
        check(state(field)["settings"]["analyst"] == "Sana", "Run saves what is typed in the open drawer")
        check(page.is_hidden("#drawer"), "and closes it")
        page.wait_for_timeout(300)
        page.click("#btnSettings")
        page.fill("#setAnalyst", "Other")
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)
        check(page.is_visible("#ask"), "Esc asks about unsaved changes")
        page.click("#ask [data-answer=drop]")
        page.click("#btnSettings")
        check(page.input_value("#setAnalyst") == "Sana", "discarded changes are gone")
        page.keyboard.press("Escape")
        page.wait_for_timeout(150)
        check(page.is_hidden("#drawer") and page.is_hidden("#ask"), "Esc closes the drawer when nothing changed")
        page.click("#btnSettings")
        box = page.evaluate("[document.querySelector('#setDemo'),document.querySelector('#setDemo+span')]"
                            ".map(n=>n.getBoundingClientRect()).map(r=>[r.right,r.top,r.left,r.bottom])")
        check(box[0][0] <= box[1][2] and box[0][1] < box[1][3] and box[1][1] < box[0][3], "demo tick box beside its text")
        page.click("#btnCancelSettings")
        httpx.post(f"{field}/api/settings", json={"virustotal_key": "abcdefghijklmnop"})
        page.wait_for_timeout(300)
        page.click("#btnSettings")
        page.click("#hintVT .keyhint__drop")
        page.wait_for_timeout(300)
        check(not state(field)["settings"]["keys"]["virustotal"], "a saved key can be removed")
        page.fill("#setCase", "FIELD-2")
        page.click("#btnSaveSettings")
        page.wait_for_timeout(150)
        check(page.is_visible("#ask"), "renaming a case that has results asks first")
        page.click("#ask [data-answer=rename]")
        page.wait_for_timeout(300)
        check(state(field)["settings"]["case_name"] == "FIELD-2" and state(field)["report"], "same case, new name")
        page.goto(f"{field}/settings")
        page.wait_for_timeout(700)
        check(page.is_visible("#drawer") and page.url.endswith("8821/"), "/settings opens the settings")
        page.click("#btnCancelSettings")

        print("\n— Pages —")
        page.goto(f"{field}/log")
        page.wait_for_timeout(500)
        page.evaluate("for (let i=0;i<400;i++) appendLog({ts:1,level:'info',message:'line '+i})")
        page.wait_for_timeout(300)
        size = page.evaluate("(c=>[c.scrollHeight,c.clientHeight,c.scrollTop])(document.querySelector('#console2'))")
        check(size[0] > size[1] + 1000 and size[0] - size[1] - size[2] < 5, f"the log scrolls and shows its end {size}")
        page.evaluate("document.querySelector('#console2').scrollTop = 200")
        page.evaluate("appendLog({ts:1,level:'info',message:'one more'})")
        page.wait_for_timeout(300)
        check(page.evaluate("document.querySelector('#console2').scrollTop") == 200, "reading back is not interrupted")
        page.click('[data-route="/"]')
        page.check("#onlyImportant")
        check(page.is_checked("#onlyImportant2"), "hide noise is the same on both pages")
        page.uncheck("#onlyImportant")
        page.click('[data-route="/alerts"]')
        total = page.locator("#alertTable tbody tr").count()
        page.fill("#alertSearch", "4688")
        page.wait_for_timeout(200)
        expected = page.evaluate("state.report.findings.filter(f=>String(f.event_id)==='4688').length")
        check(0 < expected <= page.locator("#alertTable tbody tr").count() < total, "search finds an event ID")
        page.fill("#alertSearch", "")
        page.click("#catChips [data-cat=execution]")
        fills = "[...document.querySelectorAll('#spark rect')].map(r=>r.getAttribute('fill')).join()"
        filtered = page.evaluate(fills)
        page.click('[data-route="/"]')
        check(page.evaluate(fills) != filtered, "the histogram drops the alert filter elsewhere")
        check("Overview" in page.title() and page.locator('[aria-current=page]').inner_text().startswith("OVERVIEW"),
              "the title and the menu name the page")
        page.focus("#overview .tacrow")
        page.keyboard.press("Enter")
        check(page.url.endswith("/alerts"), "alert bars work from the keyboard")
        page.click("#alertTable tbody tr")
        inside = True
        for _ in range(12):
            page.keyboard.press("Tab")
            inside &= page.evaluate("document.activeElement === document.body || !!document.activeElement.closest('#reader')")
        check(inside, "Tab stays in the reading pane")
        page.keyboard.press("Escape")

        print("\n— Files —")
        page.click('[data-route="/files"]')
        rows = page.locator("#fileTable tbody tr").count()
        check(rows >= 8 and page.inner_text("#nFiles") == str(rows), f"{rows} findings listed")
        page.screenshot(path=str(SHOTS / "files.png"), full_page=True)
        page.click('#riskChips [data-level=high]')
        check(0 < page.locator("#fileTable tbody tr").count() < rows, "risk filter")
        page.click('#riskChips [data-level=high]')
        page.fill("#fileSearch", "mimikatz")
        check(page.locator("#fileTable tbody tr").count() == 1, "findings filter")
        page.click("#fileTable tbody tr")
        text = page.inner_text("#readerBody")
        check("attack tool" in text and "Created, recorded by Windows" in text.replace("CREATED, RECORDED BY WINDOWS", "Created, recorded by Windows"),
              "a finding opens in the reading pane")
        page.keyboard.press("Escape")
        page.click("#artefactChips [data-artefact=recovered]")
        check("vssadmin delete shadows" in page.inner_text("#artefactTable"), "text of a deleted script is shown")
        page.click("#artefactChips [data-artefact=recycled]")
        check("Payroll 2026.docx" in page.inner_text("#artefactTable"), "Recycle Bin gives the original path")
        page.fill("#mftWords", "svhost")
        page.click("#mftForm button")
        page.wait_for_timeout(500)
        check(page.locator("#mftTable tbody tr").count() == 3, "search over the whole disk")
        page.select_option("#mftState", "deleted")
        page.fill("#mftWords", "")
        page.click("#mftForm button")
        page.wait_for_timeout(500)
        check(page.locator("#mftTable tbody tr").count() == 5, "deleted files only")

        print("\n— From one computer to the other —")
        with page.expect_download() as download:
            page.click("#btnSaveCase")
        path = WORK / download.value.suggested_filename
        download.value.save_as(path)
        check(path.name == "FIELD-2.kage" and path.stat().st_size > 5000, f"case saved as {path.name}")
        there = browser.new_page(viewport={"width": 1440, "height": 900})
        there.on("pageerror", lambda e: errors.append(str(e)))
        there.goto(office)
        there.wait_for_timeout(700)
        there.set_input_files("#caseFile", str(path))
        there.wait_for_timeout(1800)
        for selector in ("#scoreValue", "#nAlerts", "#nIocs", "#nSystem", "#nFiles", "#caseName", "#verdictLine",
                         "#windowLine", "#hostLabel"):
            check(there.inner_text(selector) == page.inner_text(selector), f"{selector} is the same: {there.inner_text(selector)}")
        check(there.is_visible("#importedBanner") and "DESKTOP-R7K2QX1" in there.inner_text("#importedBanner"),
              "a banner says where the case comes from")
        there.screenshot(path=str(SHOTS / "opened.png"))
        check("Read the file table" in there.inner_text("#console"), "the log of the case came along")
        check(there.locator(".tag__check:checked").count() == 2, "only the enrichment and the summary stay ticked")
        there.click('[data-route="/files"]')
        there.fill("#mftWords", "lsass.dmp")
        there.click("#mftForm button")
        there.wait_for_timeout(500)
        check(there.locator("#mftTable tbody tr").count() == 1, "the whole file table came along")
        there.click('[data-route="/"]')
        there.locator('li[data-step=collect] .tag__check').check()
        there.click("#btnRun")
        there.wait_for_timeout(200)
        check(there.is_visible("#ask"), "collecting over an opened case asks first")
        there.click("#ask [data-answer=false]")
        there.click("#btnRun")
        there.wait_for_timeout(200)
        there.keyboard.press("Escape")
        there.wait_for_timeout(200)
        check(state(office)["report"] is not None and there.is_enabled("#btnRun"), "Esc cancels too")
        bad = WORK / "bad.kage"
        bad.write_text("not a case")
        there.set_input_files("#caseFile", str(bad))
        there.wait_for_timeout(200)
        there.click("#ask [data-answer=true]")
        there.wait_for_timeout(500)
        check("Not opened" in there.inner_text("#toasts") and state(office)["report"] is not None,
              "a wrong file is refused and the case stays")

        print("\n— Kage closed —")
        servers[0].terminate()
        servers[0].wait()
        page.wait_for_timeout(500)
        page.click("#btnRun")
        page.wait_for_timeout(300)
        check("does not answer" in page.inner_text("#toasts"), "Run says that Kage does not answer")
        page.click("#btnSettings")
        page.fill("#setAnalyst", "x")
        page.click("#btnSaveSettings")
        page.wait_for_timeout(300)
        check("does not answer" in page.inner_text("#settingsError"), "so does Save")
        check(not errors, f"no script error {errors[:3]}")
        browser.close()
finally:
    for server in servers:
        server.terminate()

print(f"\n{len(failures)} failure(s)" if failures else "\nEvery check of the 2.2 interface passed.")
sys.exit(1 if failures else 0)
