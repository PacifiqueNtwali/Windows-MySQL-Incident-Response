# VM-A | Windows honeypot forensic analysis

**Microsoft Defender for Endpoint · December 2026 · All times UTC**

[Overview](../README.md) · [Incident report](../Reports/Incident-Report.md)

I collected two Microsoft Defender for Endpoint investigation packages during Josh Madakor’s guided Cyber Range lab. I compared them to answer two questions. What changed on the Windows VM, and which changes could I connect to the December 14 remote session? I use UTC here and Central Standard Time (UTC−6) in the [incident timeline](Incident-Report.md#6-chronological-attack-timeline).

## 1. Executive summary

**The Windows Security logs missed December 14, but two other artifacts preserved evidence of execution.** I matched the desktop path for `dControl.exe` in Prefetch and Background Activity Moderator (BAM) records. Their timestamps align with the process and registry events in my [endpoint investigation](Incident-Report.md#7-windows-endpoint-analysis). I could not identify the person behind the session.

The December 18–19 Security log recorded **16,056 failed network logons** across multiple target names and **nine lockouts** of an existing administrator account. One external address accounted for 97.3% of failures and had eight TCP 445 connections open at collection. I treated this as a separate password-guessing investigation because I found no evidence connecting it to the earlier execution.

## 2. Investigation methodology

I used AI assistance to compare the packages and draft this report. The Python analysis read both ZIPs without running any collected executables, calculated SHA-256 digests, compared CSV and text exports, and grouped Security events by ID, account, source and logon type. It used `evtx` to parse Windows event logs and `dissect.util` to decompress the Prefetch file, then decoded Windows FILETIME values in Prefetch and BAM.

I used the collection labels “before” and “after” to distinguish the snapshots. They do not establish when initial access occurred. I compared service states with running processes and counted distinct task names separately from trigger rows. I use Account A and Sources A/B as aliases within this report and omit full user SIDs, addresses and private account paths.

## 3. Evidence inventory

| Original archive | Collection command timestamp¹ | Files excluding directories | Security records |
|---|---|---:|---:|
| `Pre_breach-MDE_Investigation_Package.zip` | Dec 6 00:07:22 | 348 | 18,296 |
| `post_breach_MDE_Investigation_Package.zip` | Dec 19 20:23:06 | 280 | 26,042 |

¹ First command in each `Forensics Collection Summary.csv`. The counts include empty files. Both `Security.txt` exports were empty. The analysis used `Security Event Log/Security.evtx`.

<details>
<summary>Archive SHA-256 digests for integrity checks</summary>

```text
Before  596ad9245c1019e85c08949d1d108c38f4f68f8c029c2e3952860075a6baa4d7
After   c5280b1c45e92aa379f367e8a7301fc0e9c02bf4663905f03200575ae35033bc
```

</details>

The tables below identify the source files for each comparison. Filenames containing account identifiers use placeholders.

## 4. Before-and-after comparison

| Evidence and source | Before | After | Assessment |
|---|---|---|---|
| Accounts · `LocalGroups.txt`, `QueryUser.txt` | Two administrators, active RDP session | Same membership, no current user reported | Session state changed. No enduring group elevation observed |
| Authentication · `Security.evtx` | 0 events 4625 or 4740 | 16,056 failures, 9 lockouts | High-confidence attack activity within unequal observation windows |
| Processes · `Processes.csv` | 179 rows | 119 rows, no new image names | Fewer desktop processes consistent with session change |
| Tasks · `ScheduledTasks.csv` | 252 distinct names | 258 distinct names | Additional user and Windows tasks warrant context checks |
| Registry · `Autoruns.txt` | No matching desktop BAM entry | Desktop `dControl.exe` recorded under SYSTEM | Execution evidence, no startup trigger established |
| Software · `InstalledPrograms.csv` | 9 entries | Identical CSV | Separate uninstall exports show version changes |
| Network · `ActiveNetConnections.txt` | 0 established connections on local TCP 445 | 8 from Source A | Corroborates SMB targeting |
| Services · `Services.csv` | 276 data rows | 253 data rows | Service counts alone cannot show removal or persistence |
| Antivirus · `Services.csv`, `Processes.csv` | WinDefend, Sense and WdNisSvc running | WinDefend and Sense running, WdNisSvc stopped | Network inspection state requires validation |
| Execution history · `PrefetchFilesList.txt` and archived `.pf` files | 318 Prefetch files | 250, including a new dControl trace | File turnover limits negative conclusions |

## 5. Key forensic findings

### 5.1 Suspicious desktop execution on December 14

**High confidence in execution. Intent and binary identity remain unresolved.**

- `Prefetch Files/Prefetch/DCONTROL.EXE-2C17762F.pf` contains a path ending in `Users\<Account A>\Desktop\dControl.exe`. Its version 31 header and file information show a run count of three and timestamps at 16:46:38.077, 16:46:39.375 and 16:46:39.587. These closely spaced entries need not represent three deliberate user actions.
- `Autoruns/Autoruns.txt` records the same desktop path under `HKLM\System\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-18`. The first eight value bytes decode to 16:46:50.788. The entry is associated with SYSTEM. The desktop path alone cannot identify who launched the file.
- I found no copy of the executable in the packages to verify its signature. The separate Defender file export recorded a SHA-256 value. The Prefetch filename suffix serves a different purpose and cannot identify the binary. The BAM record alone does not establish persistence.

### 5.2 Repeated NTLM failures and administrator lockouts

In the later `Security.evtx`, all 16,056 event 4625 records were NTLM network logons (type 3), spanning December 18 16:10:27 through December 19 20:23:08. Nine source address values and 19 distinct target strings appear. Source A contributed 15,615 failures. Source B contributed 306, including 102 targeting Account A.

Nine event 4740 records name Account A, from record 375176 through 390183. Multiple sources targeted this account, so individual lockouts cannot be attributed from totals alone. The earlier `Security.evtx` already records account creation (4720) and local group additions (4732). Both `LocalGroups.txt` snapshots list Account A as an administrator. I ruled out a new administrator account as an explanation for these lockouts. Account A already held that role in the earlier snapshot.

The only later type 3 success (4624, record 380152, December 19 04:36:28) was **ANONYMOUS LOGON** from Source A. There were no later type 10 successes in the retained log. Anonymous access does not demonstrate valid administrator credentials.

### 5.3 SMB exposure and session evidence

`Network Connections/ActiveNetConnections.txt` shows listeners on TCP 445 and 3389 in both captures. The later eight established local TCP 445 connections all belonged to PID 4 and shared Source A. Both `SMB Session/Summary.txt` files report no SMB sessions. A TCP connection can exist without an authenticated share session. These snapshots establish neither file transfer nor lateral movement.

### 5.4 Defender state after execution

I compared `Services.csv` with `Processes.csv`. The network inspection service (`WdNisSvc`) changed from running to stopped while its startup type remained manual. `NisSrv.exe` appeared only in the earlier process list, and `MsMpEng.exe` appeared in both. These snapshots cannot tell me how long real-time protection was active.

Only the earlier package contains `MPSupportFiles.cab`. The later `MpCmdRunLog.txt` reports a file lookup failure despite a completed WdSupportLogs command in `Forensics Collection Summary.csv`. This limits visibility into protection settings, exclusions and prior state changes. It does not establish deliberate interference.

### 5.5 Persistence review and likely routine changes

- **Tasks.** `ScheduledTasks.csv` shows additional OneDrive and SoftLanding tasks for Account A, BitLocker COM handlers and a OneDrive launcher version change. The later `Security.evtx` events 4700 and 4701 concern Software Protection Platform restart tasks. These fit profile initialization and Windows maintenance. COM handler labels alone cannot verify the backing DLLs.
- **Services and registry.** `Services.csv` lists a later manual, stopped `wuappupsvc` using the Windows System32 service host. `Autoruns.txt` shows Edge Active Setup and versioned elevation-service path changes. No reviewed task, service or startup command established persistence for the desktop executable.
- **Applications.** `hklm_Software_Wow6432Node_Microsoft_Windows_CurrentVersion_Uninstall.txt` shows Copilot paths changing from 158.0.4370.61 to 159.0.4402.55, consistent with servicing. The later `<SID-500>_Software_Microsoft_Windows_CurrentVersion_Uninstall.txt` reports a missing key. Updated OneDrive paths in `ScheduledTasks.csv` caution against inferring removal.
- **Temporary files.** `<Account A>_TempDirFiles.txt` lists a 53-byte `.ses` file and a WinGet directory dated December 14. The listing supplies no contents or command history linking either to dControl. These are low-confidence leads.

## 6. Indicators of compromise

| Hunt observable | Evidence | How to use it |
|---|---|---|
| `*\Desktop\dControl.exe` and `DCONTROL.EXE-2C17762F.pf` | `Autoruns.txt`, `PrefetchFilesList.txt` | Retrieve the file and parent process history. The Prefetch suffix is not a binary digest |
| Source A · 15,615 failures and eight TCP 445 connections | `Security.evtx`, `ActiveNetConnections.txt` | Recover the address privately from event record 368986 and correlate with perimeter logs |
| Source B · 306 failures | `Security.evtx` | Pivot on the second-most frequent 4625 source in the later capture |
| Repeated administrator lockouts | `Security.evtx` | Correlate 4740 with nearby 4625 and named 4624 events before attributing access |

## 7. MITRE ATT&CK mappings

| Technique | Confidence and basis |
|---|---|
| [T1110.001 · Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | High. Repeated network failures and account lockouts in `Security.evtx` support guessing. Password values are unavailable to distinguish spraying |
| [T1685 · Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) | The packages support execution. The [separate Defender registry evidence](Incident-Report.md#7-windows-endpoint-analysis) confirms settings changed. The duration of any protection gap remains unknown. |

## 8. Investigation limitations

The earlier `Security.evtx` spans December 5 17:34:42 to December 6 00:07:29. The later log spans December 18 16:10:24 to December 19 20:23:10. **Neither covers December 14.** Each contains only 11 process creation events (4688). Failure counts are window totals, not comparable rates. I kept the 16,056 failures separate from the 1,030 failures in the Defender summary. The summary lacks individual timestamps, so I could not measure overlap.

The packages are selective snapshots. They lack a full disk image, continuous traffic capture and a complete registry history. Some `Services.csv` rows have inconsistent field counts, so named service findings rely on direct row inspection. The earlier support cabinet was inventoried only. Missing artifacts cannot establish deletion or rule out transient activity.

## 9. Recommendations

1. **Preserve and contain.** Keep the honeypot isolated from trusted networks, restrict outbound access and preserve a disk snapshot and off-host logs before rebuilding. Limit public SMB and RDP to the intended experiment.
2. **Verify the executable.** Compare a preserved copy of `dControl.exe` with the SHA-256 recorded in Defender file events. Check its signature and investigate how it reached the desktop.
3. **Verify protection history.** Obtain Defender Operational events 5001 and 5007, protection status, exclusions and tamper protection settings. Compare with the intended baseline and investigate the failed support collection.
4. **Reconstruct access.** Correlate cloud flow logs, RDP session logs and forwarded authentication records across the gap. Review Account A and rotate any exposed or reused credentials from a trusted host.
5. **Improve retention.** Forward Security and Defender events off-host and size retention for the observed failure volume. Alert on named successes after failure bursts and unexpected security-tool execution.

## 10. Conclusion

I used Prefetch and BAM to fill a gap in the Windows Security logs. The first Prefetch timestamp at 16:46:38 UTC falls about one second after Defender recorded Explorer launching `dControl.exe` at 10:46:37 AM CST. That timing and the matching path support the same execution. The registry events provide the evidence of Defender tampering.

I found no evidence that the later password guessing led to an authenticated administrator session. The packages also leave persistence and the duration of any antivirus interruption unresolved.
