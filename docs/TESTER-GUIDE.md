# Tester guide

Thank you for trying Aegis. It helps review Windows logs using a small set of
documented rules. It reads files only: no monitoring, no blocking, no network.

## Start (about 15 minutes)

1. Unpack the ZIP and run `aegis-studio.exe`. The test build is not signed, so
   Windows may warn you. Compare the ZIP with its `.sha256` file first:
   `Get-FileHash aegis-*.zip`
   If Studio says that WebView2 is missing (possible on Windows 10), install the
   [WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/)
   from Microsoft.
2. Choose **Try a sample case**. It is a made-up break-in on an office PC.
3. Without help, work out what happened. Record a decision for each finding.
4. Open **Report** and save the HTML report.

## Your own logs

Only use logs you are allowed to analyse. They contain names, addresses and
commands, and so do case files and reports.

In Event Viewer, right-click a log and choose **Save All Events As** to get an
`.evtx` file. Security, System and Microsoft Defender logs are the most useful.
Windows records program starts only when process auditing or Sysmon is on.

## Known limits

- 18 built-in rules. No finding does not mean that the computer is safe; look at
  **Coverage** to see what could not be checked.
- Rules can flag harmless activity. That is why each finding needs a decision.
- Masking of passwords and keys can miss some.
- The case history reveals casual or accidental edits. It is not a signature.
- Times are shown in UTC.
- Windows 10 and 11, 64-bit. English interface only.
- Studio needs Microsoft Edge WebView2. Aegis blocks its network access, but
  Windows updates that component separately.
- Large scans keep results in memory until you save the case.

## Feedback

Please do not send logs, case files or reports.

1. What is your job, and how do you check a suspicious PC today?
2. What happened on the sample PC, in one sentence?
3. Where did you get stuck, and which words were unclear?
4. Would you give this report to a client or manager? What is missing?
5. On your own logs: how many findings were useful, and which were noise?
6. Would you use Aegis again? What would you pay for, if anything?
