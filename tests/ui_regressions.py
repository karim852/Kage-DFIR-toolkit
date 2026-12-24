"""Interface bugs of 2.0.1, each checked in a real browser."""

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
PORT = 8811
BASE = f"http://127.0.0.1:{PORT}"
WORK = Path(tempfile.mkdtemp(prefix="kage-ui-reg-"))
(WORK / "config.json").write_text(json.dumps({
    "workspace": str(WORK / "ws"), "demo_mode": True, "case_name": "SECRET-CASE", "ai_provider": "none"}))

failures: list[str] = []


def check(condition: bool, message: str) -> None:
    print(("  ok    " if condition else "  FAIL  ") + message, flush=True)
    if not condition:
        failures.append(message)


def state() -> dict:
    return httpx.get(f"{BASE}/api/state").json()


def run(*steps: str) -> None:
    httpx.post(f"{BASE}/api/run", json={"steps": steps})
    time.sleep(0.3)
    while state()["running"]:
        time.sleep(0.1)


server = subprocess.Popen(
    [sys.executable, "-m", "uvicorn", "dfirconsole.server:app", "--port", str(PORT), "--log-level", "error"],
    cwd=str(ROOT), env={**os.environ, "DFIR_CONFIG": str(WORK / "config.json"), "DFIR_KEYS": str(WORK / "none")})
try:
    for _ in range(60):
        try:
            state()
            break
        except httpx.HTTPError:
            time.sleep(0.25)
    run("workspace", "collect", "system", "timeline", "analyse", "ai")

    with sync_playwright() as p:
        browser = p.chromium.launch()
        errors: list[str] = []
        page = browser.new_page()
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(BASE)
        page.wait_for_timeout(1000)

        page.click("#btnSettings")
        page.fill("#setAnalyst", "typed, not saved")
        run("workspace")
        page.wait_for_timeout(500)
        check(page.input_value("#setAnalyst") == "typed, not saved", "a run ending keeps what is typed in Settings")
        page.select_option("#setLogsSource", "image")
        check(not page.is_checked("#setDemo"), "choosing a real source leaves demo mode")
        page.select_option("#setLogsSource", "collector")
        check(page.is_checked("#setDemo"), "going back restores it")
        page.fill("#setAnalyst", "saved")
        page.click("#btnSaveSettings")
        page.wait_for_timeout(500)
        check(state()["settings"]["analyst"] == "saved", "Settings still save")

        second = browser.new_page()
        second.goto(f"{BASE}/system")
        second.wait_for_timeout(1000)
        check(second.inner_text("#nSystem") != "0", "second tab shows the system findings")
        httpx.post(f"{BASE}/api/reset")
        second.wait_for_timeout(700)
        check(second.inner_text("#nSystem") == "0", "a reset clears the second tab too")

        page.goto(f"{BASE}/summary")
        page.wait_for_timeout(500)
        page.evaluate("""() => { state.ai = { verdict: "v", key_findings: ["LSASS was dumped"],
            iocs_to_block: ["1.2.3.4"], evidence_gaps: ["No Sysmon"] }; renderAi(); }""")
        text = page.inner_text("#aiReport")
        check("LSASS was dumped" in text and "1.2.3.4" in text, "plain-string findings are shown")
        check("No Sysmon" in text, "evidence gaps are shown")

        spent = page.evaluate("""async () => {
            navigate("/yara"); state.yara = [];
            const start = performance.now();
            for (let i = 0; i < 1500; i++) handle({ kind: "yara",
                alert: { level: "informational", message: "m" + i, file: "f" + i, module: "Filescan" } });
            await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
            return performance.now() - start; }""")
        check(spent < 1500, f"1500 verdicts do not freeze the page ({spent:.0f} ms)")
        check(page.locator("#yaraTable tbody tr").count() == 600, "verdicts reach the table")
        check(not errors, f"no page error {errors}")
        browser.close()
finally:
    server.terminate()

print("\n" + (f"{len(failures)} FAILURE(S)" if failures else "Every interface regression check passed."))
sys.exit(1 if failures else 0)
