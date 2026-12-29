## 2.2.0 — the $MFT, and cases you can carry

**Added**
- **Files page.** Kage reads the `$MFT` and shows deleted files, faked dates,
  known attack tools, hidden streams, web shells, programs run, documents
  opened, the Recycle Bin with original paths, downloads with their address,
  scheduled tasks, remote access tools, and the text of small deleted scripts.
  Search every file of the disk, or export the whole table to CSV.
- `$MFT` extraction from CyLR archives, remote hosts, disk images and the live
  disk, plus `kage --mft <file>` for one extracted by another tool.
- **Save case / Open case.** One `.kage` file opens the same dashboard on
  another computer. Every run saves it in `output\` as well.
- Hayabusa updates itself when a newer version is out.
- Alerts show the machine, and the search covers event IDs and machine names.

**Changed**
- THOR Lite runs with `--intense --allfiles` by default.

**Fixed**
- The 291 Hayabusa rules based on file and registry auditing are on again with
  Hayabusa 4.6, the NemesIIS ones included.
- Without Internet, a failed rule update no longer stops the chain when rules
  are already there.
- A folder of logs is read with all its sub-folders.
- Run uses the settings on screen, saved or not.
- A double click or Enter on a tick box no longer starts a step.
- Stop ends the extraction of a disk image at once.
- Ctrl+C closes Kage even with a browser tab open.
- Reset, and renaming a case that has results, ask first.
- The newest Hayabusa in the folder is used, and a file emptied by an antivirus
  is no longer reported as present.
- The full log scrolls and follows, the score moves during the enrichment, and
  every button says so when Kage does not answer.
- A wrong value in `config.json` no longer prevents Kage from starting.
- Saved API keys can be removed from Settings.
- Text is larger and easier to read, and the whole interface works from the
  keyboard.

---

## 2.1.0 — full review

Every step was tested again with the real Hayabusa, over a real WinRM session
and on every disk image format. Upgrading is recommended.

**Check reports made with 2.0.1**
- With Hayabusa 4, a second case in the same workspace could be analysed from
  the first case's timeline: Hayabusa refuses to overwrite its output but exits
  without an error. If you ran several cases in one folder, compare the host
  names in those reports with the real hosts.
- An indicator could be marked "clean" when VirusTotal or AbuseIPDB had refused
  the key, reached its quota or not answered. It is now "unchecked", and it is
  asked again on the next run.

**Collection and tooling**
- A failed collection no longer reuses an old archive, and logs from two hosts
  are no longer mixed. Earlier results are renamed, never deleted.
- A program found in a disk image can no longer be picked up and run as CyLR,
  Hayabusa or THOR.
- With a folder of logs, the accounts and connections of the analyst's own
  workstation no longer count as evidence.
- A THOR scan that did not run (expired licence, for instance) is reported as
  such, not as "0 alerts".

**Disk images**
- E01 and S01 images are checked: missing segments, block checksums, and the
  acquisition MD5 (compared in full up to 4 GB). A damaged or incomplete image
  is shown in the step, the log, the manifest and the report.
- S01 images and zstd-compressed QCOW2 images now open. EnCase 7 `.Ex01` is not
  readable: export it as E01.
- One unreadable file no longer stops the whole extraction.

**Remote hosts**
- Stop now ends CyLR on the target before removing the folder, and the removal
  is checked instead of assumed.
- A dropped connection resumes the transfer where it stopped.

**Also**
- Runs on Python 3.10 and 3.11 again.
- Large timelines are read about ten times faster.
- The activity chart covers the whole period of the logs.
- Audit policy is read correctly on a Windows in any language.
- Text typed in Settings is kept when a run ends.

---

## 2.0.1 — remote triage fixes

Remote triage could read things from your own workstation instead of the
remote host. Fixed:

- **Logs from the right place.** After a CyLR or remote collection, the
  timeline reads only the event logs from the archive fetched in this run.
  The search no longer falls back to the whole workspace, where an older case
  folder or another host's `Logs` could be picked instead.
- **No stale logs.** If you change the evidence source after a collection,
  the timeline refuses the old logs and asks you to collect again.
- **YARA on the remote host.** THOR Lite is pushed to the host, scans its own
  disk (default `C:\Users; C:\ProgramData; C:\Windows\Temp; C:\PerfLogs`),
  its log is fetched and the folder deleted. It used to run here, on the
  fetched files only, and asked for admin rights here.
- **Clear messages.** The workspace step, the Defender step, the step hints
  and `--check` say where each step runs. In remote mode, admin rights are
  only needed on the remote host.

**Tested over real WinRM.** CI now runs the whole remote chain against a
Windows Server runner over a real WinRM session: real CyLR pushed and run,
234 MB fetched and checked by SHA-256, real Hayabusa, evidence read from the
fetched archive and never from the runner's own logs. With an explicit
account and with the current Windows session.

Scores and reports are the same as 2.0.0.

---

## Why 2.0

The risk score was recalibrated: a score from 2.0 does not mean the same as a
score from 1.x, so old and new reports should not be compared. Settings,
folders and `python -m dfirconsole` stay compatible.

## What's new

**Dead-disk triage.** Point Kage at an E01, VMDK, VHD/VHDX, QCOW2, VDI or raw
image (`--image <file>` or Settings → Evidence source). It reads the event
logs, registry hives, accounts, persistence and suspicious executables straight
from the image, read-only, and writes a manifest with the SHA-256 of every file
it extracted. Works from Windows and from Linux.

**Remote triage.** Run the chain on another Windows host you administer, over
WinRM (`--remote <host>` or Settings → Evidence source → Remote host, with a
**Test connection** button). CyLR is pushed, run, fetched in chunks, checked by
SHA-256 against the host's own hash, then removed. The system context comes
from the same commands and parsers as a live capture. Password kept in memory
only. Works from the Linux build too.

**Risk score recalibrated on real attacks.** Severity counts distinct rules
instead of raw repeats, the kill chain uses each rule's own ATT&CK tags, and
only flagged sockets corroborate. On about 1 000 cases built from the public
Hayabusa samples, one technique now scores around 27, three around 49, a full
chain around 65; before, everything bigger than one technique sat on 70.
Hayabusa's UTC and RFC 3339 options were also silently dropped on version 3+
(they changed case): timelines are now really in UTC.

**One executable.** `kage.exe` carries the console, its interface and fonts, and
the disk-image engine. No Python, no install.

**Fixes found by testing every control**
- The live view could freeze on "running" when the browser fell behind a fast
  chain; it now resynchronises on its own.
- Indicators open in the reading pane like every other table.
- Enter on a table row no longer opens and closes the reader in one go.
- Report and JSON buttons stay off until there is a report.
- All times are UTC with the year, in the console, the report and the exports;
  install and boot times of a live or remote host are read as exact UTC instants.
- Live capture: the built-in Administrator (RID 500) was never recognised,
  because PowerShell serialises the SID as an object. Fixed.
- The report and the header say so when the logs name another host than the
  one examined.
- The local summary no longer claims to call an API; key fields are hidden
  when no provider is chosen.
- `--check` and `--version` write nothing; the environment check follows the
  chosen evidence source and summary provider.

## Download

| File | For |
|---|---|
| `kage-windows-x64.exe` | Windows 10 / 11 / Server — live triage and disk images |
| `kage-linux-x64` | Linux — disk images (E01, VMDK, VHD/VHDX, QCOW2, VDI, raw) and remote Windows hosts |
| `SHA256SUMS.txt` | checksums of both, to verify the download |

## First launch

1. Put `kage-windows-x64.exe` in an empty folder — everything Kage creates lands next to it.
2. Right-click → **Run as administrator** for a live triage (a disk image does not need it).
3. The console opens in your browser at `http://127.0.0.1:8787`.

CyLR and Hayabusa download themselves into `tools\` the first time they are needed.
**THOR Lite is not included** — Nextron's licence forbids redistribution. Drop the
whole THOR Lite folder (binary, `.lic` licence, `signatures\`, `config\`) into
`tools\thor\` to enable the YARA scan.

Verify the download: `certutil -hashfile kage-windows-x64.exe SHA256` and compare with `SHA256SUMS.txt`.
