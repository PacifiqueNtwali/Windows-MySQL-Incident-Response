# VM-A | Windows honeypot forensic analysis

**Microsoft Defender for Endpoint · December 2026 · All times UTC**

[Overview](../README.md) · [Incident report](../Reports/Incident-Report.md)

This analysis describes the two host collections alone. The incident report adds process and registry events from December 14. Its times are six hours behind UTC. Account and source aliases here apply only to this report.

## 1. Executive summary

**Suspected compromise.** Two independent Windows artifacts place `dControl.exe` on an administrator profile’s desktop and support execution on December 14. The filename is consistent with a Defender management utility. Establishing whether the lab operator authorized this activity is the highest priority.

On December 18–19, the host recorded **16,056 failed network logons and nine lockouts** of an existing administrator account. One external address generated 97.3% of failures and held eight connections to TCP 445 at collection. This strongly supports automated password guessing. The retained records do not establish how the desktop executable arrived, who ran it, or whether the later network activity was related.

## 2. Investigation methodology

The AI-assisted package analysis used Python to read both ZIPs without launching collected content, compute SHA-256 digests, compare CSV fields and text exports, and group Windows Security events by ID, account, source and logon type. The analysis parsed EVTX records with `evtx`, decompressed the relevant Prefetch file with `dissect.util` and decoded Windows FILETIME values from Prefetch and Background Activity Moderator (BAM) data.

The analysis compared distinct task names separately from trigger rows and checked service changes against process listings. “Before” and “after” follow the supplied package labels. Neither label establishes the time of initial access. Account A and Sources A/B are local report aliases. Usernames, full SIDs, addresses and private paths are withheld.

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
- `Autoruns/Autoruns.txt` records the same desktop path under `HKLM\System\CurrentControlSet\Services\bam\State\UserSettings\S-1-5-18`. The first eight value bytes decode to 16:46:50.788. The SYSTEM association merits investigation. The profile path alone cannot identify the operator.
- The filename resembles Defender Control, which can disable Defender. The executable itself was unavailable for hashing or signature verification. BAM records activity and does not configure automatic execution.

### 5.2 Repeated NTLM failures and administrator lockouts

In the later `Security.evtx`, all 16,056 event 4625 records were NTLM network logons (type 3), spanning December 18 16:10:27 through December 19 20:23:08. Nine source address values and 19 distinct target strings appear. Source A contributed 15,615 failures. Source B contributed 306, including 102 targeting Account A.

Nine event 4740 records name Account A, from record 375176 through 390183. Multiple sources targeted this account, so individual lockouts cannot be attributed from totals alone. The earlier `Security.evtx` already records account creation (4720) and local group additions (4732). Both `LocalGroups.txt` snapshots list Account A as an administrator. Calling it a newly created backdoor would misdate the evidence.

The only later type 3 success (4624, record 380152, December 19 04:36:28) was **ANONYMOUS LOGON** from Source A. There were no later type 10 successes in the retained log. Anonymous access does not demonstrate valid administrator credentials.

### 5.3 SMB exposure and session evidence

`Network Connections/ActiveNetConnections.txt` shows listeners on TCP 445 and 3389 in both captures. The later eight established local TCP 445 connections all belonged to PID 4 and shared Source A. Both `SMB Session/Summary.txt` files report no SMB sessions. A TCP connection can exist without an authenticated share session. These snapshots establish neither file transfer nor lateral movement.

### 5.4 Defender state after the suspected execution

`Services.csv` shows WdNisSvc retained manual startup while changing from running to stopped. `Processes.csv` correspondingly loses `NisSrv.exe` while retaining `MsMpEng.exe`. A stopped manual service is insufficient to establish tampering. Running services also cannot establish continuous real-time protection.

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
| [T1685 · Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) | Hypothesis only. `DCONTROL.EXE-2C17762F.pf` and `Autoruns.txt` support execution of a suggestively named file. No confirmed protection change |

## 8. Investigation limitations

The earlier `Security.evtx` spans December 5 17:34:42 to December 6 00:07:29. The later log spans December 18 16:10:24 to December 19 20:23:10. **Neither covers December 14.** Each contains only 11 process creation events (4688). Failure counts are window totals, not comparable rates.

The packages are selective snapshots. They lack a full disk image, continuous traffic capture and a complete registry history. Some `Services.csv` rows have inconsistent field counts, so named service findings rely on direct row inspection. The earlier support cabinet was inventoried only. Missing artifacts cannot establish deletion or rule out transient activity.

## 9. Recommendations

1. **Preserve and contain.** Keep the honeypot isolated from trusted networks, restrict outbound access and preserve a disk snapshot and off-host logs before rebuilding. Limit public SMB and RDP to the intended experiment.
2. **Resolve the December 14 execution.** Check operator notes and MDE process, file and registry telemetry around 16:46 UTC. Recover the binary safely, calculate its SHA-256, verify its signature and identify its parent, account and download origin.
3. **Verify protection history.** Obtain Defender Operational events 5001 and 5007, protection status, exclusions and tamper protection settings. Compare with the intended baseline and investigate the failed support collection.
4. **Reconstruct access.** Correlate cloud flow logs, RDP session logs and forwarded authentication records across the gap. Review Account A and rotate any exposed or reused credentials from a trusted host.
5. **Improve retention.** Forward Security and Defender events off-host and size retention for the observed failure volume. Alert on named successes after failure bursts and unexpected security-tool execution.

## 10. Conclusion

The strongest host finding is the December 14 desktop execution. The strongest network finding is sustained password guessing several days later. Treat VM-A as potentially compromised pending operator confirmation and recovery of the missing telemetry. The available evidence does not establish a successful credential attack, persistent access or sustained antivirus disablement.
