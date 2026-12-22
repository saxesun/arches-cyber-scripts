# Performance collector v0.1
Opt-in, local-only, foreground collection every 60 seconds; stop with Ctrl+C.
Seven-day rolling retention by UTC day (up to one extra partial day). No remote access, uploads, command lines or file contents. Process names and crash metadata may be sensitive; do not publish collected data.
Windows: native formatted CIM performance counters (CPU, memory, disk, network, processes); Application event IDs 1000, 1001, 1002. Existing BLG files can be inspected separately using Import-Counter; historical BLG import is not implemented.
macOS: top, vm_stat, iostat, netstat, ps; diagnostic report filenames and timestamps. Native outputs are retained as text in per-sample files; normalized reporting is future work.
Missing data is not zero. Sleep, shutdown, permission failures and unavailable counters cause gaps. No automatic startup or elevation. Run on authorized endpoints only.
## Validation
Test on Windows PowerShell 5.1 and current macOS: start, collect two samples, stop, inspect timestamps and values, verify retention with old dated test files, test denied permissions. Compare readings with Resource Monitor / Activity Monitor. Native execution is required before release.
