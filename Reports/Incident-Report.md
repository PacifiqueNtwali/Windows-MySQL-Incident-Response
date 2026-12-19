# Database extortion and Windows security changes in an exposed Azure lab

**Incident review · 5–19 December 2026 · Central Standard Time (UTC−6) · High severity within the lab**

[Evidence inventory](#4-evidence-inventory) · [Timeline](#6-chronological-attack-timeline) · [Indicators](#12-indicators-of-compromise) · [Investigation KQL](../KQL-Queries/README.md) · [Follow-up queries](../KQL-Queries/Follow-Up-Hunts.md) · [Host forensics](../Reports/Forensic-Analysis.md) · [Overview](../README.md)

## 1. Executive summary

On December 6, an external MySQL client using `root` submitted a ransom demand, requested all rows from tables including a credentials table, then attempted to drop four databases. The server sent **4,638,444 bytes** toward that IP in two Azure flow records. Treat the credentials as exposed while investigating. Neither the contents of those bytes nor permanent data loss can be established from the exports. [E18–E22, Dec 6 16:27–16:45]

On December 14, a remote Windows `admin` logon was followed by execution of `dControl.exe` and SYSTEM writes targeting Microsoft Defender. Several settings reverted shortly afterward. The evidence establishes an attempt to weaken protection. It leaves the effective protection state and the identity of the person behind the session unresolved. [E02–E06, Dec 14 10:42–10:49]

I verified the ransom demand in MySQL Workbench. It called for **0.0183 BTC within 48 hours**. The original application databases had disappeared from the schema list. I isolated the VM through Microsoft Defender and locked the remote MySQL root account. [M1–M3, M6]

**Remaining priorities** — verify continued containment, preserve volatile state and disks, and rotate exposed credentials from a trusted system. Investigate the database and Windows activity separately unless stronger evidence connects them.

## 2. Incident overview

I built this Azure honeypot as part of Josh Madakor’s guided Cyber Range lab. I configured a Windows VM running MySQL and deliberately exposed Remote Desktop and MySQL to the internet. I created the `admin` account during setup on December 5. My investigation focused on how that account was later used and whether the database logs supported the ransom note’s claims.

I refer to the VM as **VM-A** and my usual Windows account as **my lab account**. I removed private addresses, machine identifiers, payment details and contact information from the public evidence and defanged external indicators. All findings concern the lab.

## 3. Investigation scope and methodology

I ran KQL queries in Microsoft Defender Advanced Hunting, exported the results and checked the database state in MySQL Workbench. I used AI assistance to analyze the exports, compare the two Defender investigation packages and draft this report. The AI-assisted review used Python to check the structure of 22 CSV files and correlate events. The 3,129 rows include summaries and overlapping views.

The evidence IDs below link findings to source filenames. Dates are in December 2026. The timeline uses Central Standard Time unless otherwise marked.

- **Time alignment.** Embedded MySQL timestamps converted from UTC to CST differ from the displayed times by less than a second in E16 and E18–E21. I used the embedded timestamps to order SQL statements. I treated other exports as CST where offsets were missing. For E15, I used the outer event clock because nested password timestamps differed.
- **Session matching.** The Python check matched E19 queries to E18 connections by username, IP, connection ID and displayed connection time. It required a delay of at least zero and less than 60 seconds. Every exported query in E19 matched one connection, with a maximum delay of 1.410279 seconds. This check cannot identify omitted queries.
- **Counting events.** The inventory counts every exported row. For the RDP estimate, the analysis grouped logon IDs by source and second. For SQL, it compared raw statements across extracts to avoid counting the same evidence twice.
- **Confirmed** means directly recorded behavior. **Likely** indicates converging evidence with a missing link. **Unverified** identifies an outcome or attribution the data cannot resolve. Source labels such as “validated” or “malicious” do not decide these judgments.

## 4. Evidence inventory

Rows exclude headers. Repeat counts are excess exact rows within each export. Equal second-resolution projections may represent separate events. Windows events are filtered projections, MySQL raw lines are embedded in CSV, and Azure flow rows can represent multiple packets or connections.

ID | File | Rows | Repeats | Form and displayed coverage (day and time) | Available columns
---|---|---:|---:|---|---
E01 | `01-Authentication-Activity.csv` | 74 | 0 | Summary undated | AccountName, ActionType, Attempts
E02 | `02-Successful-Remote-Logons.csv` | 27 | 0 | Events 07 00:22:57–14 10:42:26 | TimeGenerated, RemoteIP, AccountName, DeviceName, LogonType, LogonId
E03 | `03-Process-Execution.csv` | 72 | 1 | Events 14 10:42:26–14 10:50:01 | TimeGenerated, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, LogonId
E04 | `04-File-Activity-Analysis.csv` | 458 | 1 | Events 12 05:57:59–14 10:47:57 | TimeGenerated, ActionType, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA256
E05 | `04-Suspicious-File-Artifacts.csv` | 4 | 0 | Events 13 17:50:27–14 10:47:02 | TimeGenerated, ActionType, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessAccountName, SHA256
E06 | `05-Defender-Tampering-Analysis.csv` | 15 | 0 | Events 14 10:45:09–14 10:49:50 | TimeGenerated, ActionType, RegistryValueName, PreviousRegistryValueData, RegistryValueData, InitiatingProcessFileName, InitiatingProcessAccountName
E07 | `05-Registry-Activity.csv` | 468 | 84 | Events 12 05:58:01–14 10:50:00 | TimeGenerated, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessFileName, InitiatingProcessAccountName
E08 | `05-Registry-Persistence-Analysis.csv` | 26 | 0 | Events 05 11:11:22–16 00:19:44 | TimeGenerated, ActionType, RegistryKey, RegistryValueName, RegistryValueData, InitiatingProcessFileName, InitiatingProcessAccountName
E09 | `06-Blocked-Outbound-Traffic.csv` | 36 | 0 | Flow 05 15:43:14–19 02:04:14 | TimeGenerated, DeviceName, FlowType, FlowStatus, SrcIp, SrcPorts, DestIp, DestPort, DeniedOutFlows
E10 | `06-External-Network-Connections.csv` | 181 | 0 | Summary 12 05:58:28–14 10:45:03 | RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, Connections, FirstSeen, LastSeen
E11 | `06-Inbound-IP-Investigation.csv` | 1 | 0 | Events 14 10:49:32–14 10:49:32 | TimeGenerated, ActionType, LocalIP, LocalPort, RemoteIP, RemotePort, Protocol, InitiatingProcessFileName, InitiatingProcessAccountName
E12 | `06-Network-Activity-Overview.csv` | 199 | 0 | Events 12 05:58:28–14 10:45:03 | TimeGenerated, ActionType, LocalIP, LocalPort, RemoteIP, RemotePort, RemoteUrl, Protocol, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
E13 | `06-Outbound-Traffic-Summary.csv` | 35 | 0 | Summary undated | DestPort, FlowType, Allowed, Blocked
E14 | `06-System-Network-Activity.csv` | 6 | 0 | Events 14 10:40:53–14 10:57:19 | TimeGenerated, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
E15 | `07-Account-Manipulation-Analysis.csv` | 12 | 0 | Events 05 17:36:15–05 17:49:58 | TimeGenerated, ActionType, AccountName, AccountSid, InitiatingProcessAccountName, InitiatingProcessFileName, AdditionalFields
E16 | `08-MySQL-Failed-Authentication.csv` | 239 | 0 | Raw lines 05 17:06:00–19 12:59:02 | TimeGenerated, DeviceName, RawData
E17 | `08-MySQL-Top-Failed-Logins.csv` | 63 | 0 | Summary 05 17:06:00–19 12:59:02 | SourceIP, Username, PasswordUsed, Attempts, FirstSeen, LastSeen
E18 | `09-MySQL-Potential-Successful-Logins.csv` | 613 | 0 | Raw lines 05 17:06:00–19 12:59:04 | TimeGenerated, DeviceName, RawData
E19 | `09-MySQL-Validated-Connections.csv` | 515 | 0 | Joined queries 06 16:27:49–19 12:59:04 | ConnectionTime, QueryTime, ConnectionId, SourceIP, Username, RawData
E20 | `10-MySQL-Extortion-Evidence.csv` | 68 | 0 | Raw lines 06 16:28:14–19 12:59:04 | TimeGenerated, DeviceName, RawData
E21 | `11-Database-Destruction-Attempts.csv` | 4 | 0 | Raw lines 06 16:28:47–06 16:28:48 | TimeGenerated, DeviceName, RawData
E22 | `11-MySQL-Data-Exfiltration-Analysis.csv` | 13 | 0 | Flow 06 16:23:10–06 17:54:17 | TimeGenerated, SrcIp, DestIp, DestPort, FlowStatus, FlowType, BytesSrcToDest, BytesDestToSrc

E05 matches E04 on time, action, filename, path, process and hash. E11 repeats the inbound event in E14. All 68 E20 and four E21 raw strings occur in E19. E06 lacks registry paths and E07 lacks the corresponding dControl writes. E01 and E13 lack event times. Coverage ends at different points and does not span every hour of the stated window.

### Manual evidence

I collected these observations during setup, investigation and recovery. The Workbench screenshots support M1–M3, but I could not establish their exact timing relative to the last logged SQL query.

ID | Observation
---|---
M1 | MySQL Workbench displayed a ransom note demanding 0.0183 BTC within 48 hours.
M2 | The original application databases were no longer visible in Workbench.
M3 | I locked `root@%` and verified that `root@localhost` remained unlocked.
M4 | I configured the Windows accounts on December 5 as part of the lab setup.
M5 | The original Workbench view lists four application tables in `it_dept`.
M6 | Defender shows device isolation completed. The submission time is displayed separately from the status.
M7 | The sample-data script returned counts for four tables after reload.

Screenshots below are excerpts. Black boxes conceal identifiers, payment details and contact information. The unredacted images are excluded from this repository.

## 5. Key findings

Finding | Confidence | Decisive evidence
---|---|---
External root access with extortion intent | High | Query-bearing connection at 16:27:49, ransom inserts by 16:28:15 on Dec 6 [E18–E20]
Possible extraction of table contents | High concern, payload unknown | Bulk requests and asymmetric return traffic [E19, E22, Dec 6 16:28–16:45]
Application databases no longer visible | Confirmed in Workbench, deletion unverified [M2] | Four drops followed by log and shutdown commands [E19, E21, Dec 6 16:28:47–52]
Suspicious remote administration | High for activity, authorization pending | Logon ID 11134806 links the remote logon to dControl [E02–E03, Dec 14 10:42–10:46]
Windows file encryption | Unverified | Recent shortcuts and a Notepad argument, without evidence of bulk rewriting [E03–E05, Dec 13–14]

## 6. Chronological attack timeline

Day and CST | Observation | Source
---|---|---
05 17:36:15–17:49:58 | During setup, I created `admin`, added it to Administrators at 17:37:18 and added Guest to Remote Desktop Users at 17:49:58. | E15, M4
06 16:27:49.224–49.848 | ID 19 denied, ID 20 connects from 64[.]89[.]163[.]176 and submits a transaction setting. Earliest query-backed external access in this suspicious sequence. | E16, E18, E19
06 16:28:14–16 | ID 23 enumerates databases, 24 submits ransom schema and message statements, 26 requests global create/drop rights. | E19, E20
06 16:28:17–47 | Table reads begin with credentials and end with countrylanguage. | E18, E19
06 16:28:47–49 | ID 66 submits drops, then 67 attempts to recreate the ransom schema and repeat the demand. | E19–E21
06 16:28:50–52 | Log maintenance, privilege changes, shutdown request and a long JSON validation query. | E19
06 16:33:34 and 16:45:16 | Azure records allowed MySQL flows involving the same external address. | E22
07 00:22:57 and 01:21:05 | First supplied admin network success and first remote interactive cluster, both from 80[.]66[.]83[.]80. | E02
11 20:35:00 → 12 05:57:54 | Network logon followed next morning by remote interactive activity from 176[.]65[.]148[.]153. | E02
13 17:11:34 | Network success from 80[.]94[.]95[.]83 without a matching interactive record. | E02
13 17:49:51–17:50:27 | Remote interactive logon from 192[.]71[.]247[.]247 followed by a decryption-instructions shortcut. | E02, E05
14 10:42:22–59 | Network then remote interactive logon from 170[.]101[.]109[.]141. Notepad launches with the desktop note path. | E02, E03, E05
14 10:45:09–10:47:02 | Defender changes begin before dControl appears, runs and is deleted. | E03–E06
14 10:47:44–10:49:50 | Local user console opens, separate TCP/139 acceptance occurs, several security settings revert. | E03, E06, E11
19 12:59:04 | ID 26 from 185[.]242[.]3[.]79 submits another ransom-schema creation statement. | E18–E20

### Manual investigation and response · times unavailable

- **Workbench review [M1–M2]** — I found the ransom demand in `recover_your_data` and checked the schema list against the original setup. I could not determine when the 48-hour deadline began.
- **Containment [M3]** — I locked the remote MySQL root account. The evidence does not establish whether the December 19 queries occurred before or after the lock.

## 7. Windows endpoint analysis

**Authentication.** E01 (undated) sums to 1,030 failures, 231 successes and 123 events labeled attempted. These are separate action totals. Administrator (276), admin (163) and usuario (80) lead failures. The pattern suggests guessing, but there is no source or timestamp to connect failures to a success. Success counts include desktop and font service accounts. My lab account recorded 63 successes and `admin` recorded 27.

E02 contains 27 admin rows, including 15 Network and 12 RemoteInteractive. The latter reduce to eight IDs in four source/time clusters in the timeline. Blank-IP copies share IDs with populated rows. Paired IDs within each cluster could reflect related logon contexts. Four likely RDP episodes are a working estimate pending Terminal Services logs. The first December 7 logon is suspicious, with no proof of authorization either way. December 14 provides the strongest behavioral evidence.

**Process sequence.** E03 covers only December 14 10:42:26–10:50:01. Explorer launched Notepad under 11134862 at 10:42:59. LaunchTM and Task Manager appear at 10:43:12 across the paired IDs. Explorer launched dControl under 11134806 at 10:46:37. Task Manager started cmd at 10:47:44 and cmd launched MMC with `lusrmgr.msc` at 10:47:52. Parent filenames support this sequence, although process IDs are missing. Opening the console establishes no account change. E15 ends December 5.

![Process events from the two remote logon contexts](../Screenshots/02-Windows-Investigation/execution.png)

**Files.** E04 contains 433 creates, 22 deletes, two modifications and one rename. OneDrive setup accounts for 20 deletes. At 17:50:41 on December 13 cmd deleted the OneDrive installer, consistent with update cleanup. At 17:56:24 cleanmgr modified two diagnostic XML files. The December 12 13:01:01 rename concerns ContentDeliveryManager. E05 shows Explorer creating dControl at 10:46:20 and deleting it at 10:47:02 on December 14. Its delivery mechanism is unknown. Neither shortcut hash identifies the text file. Its author, contents and creation time remain unknown.

![Shortcut creation and the creation and deletion of dControl.exe](../Screenshots/02-Windows-Investigation/files.png)

**Defender.** E06 on December 14 shows MsMpEng setting DisableRealtimeMonitoring to 1 at 10:45:09 and SpyNetReporting from 2 to 0 at 10:45:13. These precede the recorded dControl execution. At 10:46:42 and 10:46:48 dControl as SYSTEM set DisableAntiSpyware and DisableAntiVirus to 1. At 10:46:48 it also created a key and set Debugger to a systray path. The filtered CSV omits the full key path. The wider Defender view showed the Debugger value under a key ending in mpcmdrun.exe. A service Start value changed from 2 to 3 at 10:46:44.

At 10:49:50 E06 records the disable flags returning to 0, Start returning to 2 and both PassiveMode directions. Same-second ordering is uncertain. No restoration of SpyNetReporting or removal of Debugger is shown. Confirm with Defender operational events, effective policy and service state. SYSTEM attribution alone cannot establish how privileges were obtained.

![Defender value changes under SYSTEM followed by several reversals](../Screenshots/02-Windows-Investigation/defender.png)

**Persistence.** E07 contains 202 value sets, 174 key creations, 81 key deletions and 11 value deletions. OneDriveSetup initiated 423 rows. E08 includes Edge startup, OneDrive cleanup and userinit setting RunOnce for ctfmon at 17:49:54 on December 13. These names are consistent with ordinary startup tasks. Verify paths and signatures. No malicious autorun or durable persistence is established.

## 8. Network traffic analysis

E12 (Dec 12 05:58:28–Dec 14 10:45:03) contains 180 successes to port 443, 18 to 80 and one listener. E10 sums to 194 connections. Comparing IP, port, URL and process leaves four additional successes in E12 involving Office, MSN and Store URLs. The filtering reason is unknown. E12 stops before dControl execution. E14 adds SYSTEM context including svchost on 443 around the logon and taskhostw at 10:57:19. No direct tool-to-destination link or reliable beacon pattern establishes command and control.

E11 and E14 show 66[.]132[.]195[.]77 using source port 13322 to reach local TCP/139 at 10:49:32 on December 14. Acceptance does not prove authentication or lateral movement. E13 (undated) totals 53,427 allowed flows, including 50,300 to 443 and 1,016 to 80. Isolated external flows to 61474 and 21691 and repeated equal counts across internal ports warrant destination and process review. E09's 36 records sum to all 44 denied flows on port 123. Missing destination IPs prevent attribution.

No populated E02 remote IP matches an E18 client address. The December 6 SQL sequence predates the first supplied Windows remote success. Shared infrastructure and extortion themes support investigating both, but independent exploitation of exposed services is the stronger working hypothesis. No actor attribution follows from IP addresses alone.

## 9. MySQL database analysis

**Authentication reconciliation.** E16 and E17 (Dec 5 17:06:00–Dec 19 12:59:02) reconcile exactly by source, username and password flag. Of 239 denials, 172 targeted root, 33 admin, 32 sa, one cron and one blank username. There are 57 source labels including localhost. The flag is NO in 236 and YES in three. It does not reveal a successful password. From Dec 6 17:38:40 to Dec 19 01:40:59, 213[.]209[.]159[.]115 accounts for 20 denials each against root, admin and sa.

E18's 613 entries include 68 empty Connect lines and three protocol complaints. Of 542 user/host lines, 239 match denials within two seconds by ID, user and host, 295 match subsequent queries, and eight remain unresolved. The two matched sets are disjoint. E19 contains 515 distinct query lines under root from 33 source IPs. These are query-bearing connections, not 515 logins. ID 66 used for the Dec 6 drops also appears in a Dec 14 20:13:45 denial. Joining on ID alone would conflate them.

**Collection and impact.** E19 records 99 SELECTs across the export. All 31 unrestricted table requests came from 64[.]89[.]163[.]176 on Dec 6 16:28:17–47. E18 supplies the default database for each connection. Four targeted it_dept (credentials, customers, orders and payments), 23 sakila, three world and one recover_your_data. Column metadata requests appear truncated. Connection 29 selected it_dept at 16:28:17.644635 and requested credentials at 16:28:17.928382. No returned rows are supplied.

E19–E20 show two pairs of ransom inserts at 16:28:15 and 16:28:49 claiming a backup and demanding bitcoin. The note visible in Workbench [M1] corroborates delivery of the demand. Its claim of a backup remains unverified.

The 52 database creation requests across the export include repeated conditional statements. They do not represent 52 newly created databases.

At 16:28:16 the client requested CREATE and DROP for the wildcard root account. After the drops it submitted RESET MASTER, SHOW MASTER STATUS, a binary log purge, revocation of privileges, a shutdown grant and SHUTDOWN (16:28:50–52). This sequence suggests interference with recovery and availability. A long JSON_SCHEMA_VALID request followed at 16:28:52.959806. Its effect is unknown. Later queries show continued or resumed activity, without ruling out an interruption.

### Before and after the ransom demand

The original schema [M5] contained the same four table names targeted by the read requests. The later Workbench view [M1–M2] shows the demand and the recovery schema. The screenshots establish a change in visibility.

![Original it_dept tables](../Screenshots/03-MySQL-Investigation/schema.png)

![Workbench showing recover_your_data and the redacted 0.0183 BTC demand](../Screenshots/01-Detection/demand.png)

## 10. Data exfiltration and destruction assessment

**Suspected extraction.** In E22 on Dec 6 the external source initiated traffic to VM-A on 3306. At 16:33:34 and 16:45:16, source-to-server bytes totaled 92,544 + 4,426 = 96,970. Server-to-source bytes totaled 4,489,654 + 148,790 = **4,638,444**. The return traffic was about 48 times the request volume. Combined with 31 full-table requests from the same IP at 16:28:17–47 [E19], this makes extraction plausible.

![Two port 3306 records showing destination-to-source bytes in the last column](../Screenshots/03-MySQL-Investigation/flows.png)

**Successful exfiltration remains unconfirmed.** The byte count measures traffic toward the client. It does not identify application rows or establish how much sensitive data, if any, reached the client. Both flow timestamps follow the reads. Without flow start and end times, source ports or payloads, neither record can be tied to a specific MySQL session. Metadata, protocol overhead and unrelated query results may contribute. The ransom note [M1] provides no independent proof of copying. Correlate session-level audit results and rows sent with a matching decoded capture or recovered client copy to establish what was transferred.

**Scope of the calculation.** Ten rows lack a source and another names a different IP. None are assigned to this client.

**Attempted destruction.** E21 embedded times place it_dept first (16:28:47.694), then recover_your_data (.957), sakila (16:28:48.162) and world (.619) on Dec 6. The missing application databases in Workbench [M2] are consistent with successful deletion. Visibility can also change with permissions, schema filters or connection to a different instance. Verify the instance and effective grants, refresh the unfiltered schema list under a trusted administrator account and compare with independently retained binary logs, audit result codes, schema snapshots and tested backups. The query text and later ransom statements cannot establish success. Windows encryption remains unverified pending disk analysis and comparison with known-good files.

![MySQL general log showing the four DROP DATABASE commands](../Screenshots/03-MySQL-Investigation/drops.png)

## 11. MITRE ATT&CK mapping

Links point to the Enterprise technique definitions. The tactic describes the analytical fit. It does not establish the actor's objective.

Tactic | Technique | Assessment
---|---|---
Initial Access | [T1078.003 Valid Accounts — Local Accounts](https://attack.mitre.org/techniques/T1078/003/) | Local admin use observed, unauthorized use suspected [E02, E15, Dec 7–14]
Lateral Movement | [T1021.001 Remote Services — Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/) | Likely RDP, especially with rdpclip in the Dec 14 process window. No internal pivot established [E02–E03, 10:42–10:50]
Collection | [T1213.006 Data from Information Repositories — Databases](https://attack.mitre.org/techniques/T1213/006/) | Collection requests confirmed, results unknown [E18–E19, Dec 6 16:28:17–47]
Defense Impairment | [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/) | Defender-directed writes confirmed, effectiveness unknown [E06, Dec 14 10:46:42–48]
Impact | [T1485 Data Destruction](https://attack.mitre.org/techniques/T1485/) | Attempted database deletion [E21, Dec 6 16:28:47–48]

The MySQL shutdown statement targets a service. Host shutdown, encryption and a particular exfiltration channel remain unproven.

## 12. Indicators of compromise

Confidence refers to investigative relevance. Validate against the asset and time window before blocking. Hashes identify the recorded files only.

Indicator | Account and significance | Source and CST | Confidence
---|---|---|---
64[.]89[.]163[.]176 | root, ransom and destructive statements | E18–E22 Dec 6 16:27–16:45 | High
185[.]242[.]3[.]79 | root, repeat ransom schema request | E19–E20 Dec 19 12:59:04 | High
213[.]209[.]159[.]115 | root, admin, sa denials and separate root queries | E17, E19 Dec 6–19 | Medium
170[.]101[.]109[.]141 | admin, logon context tied to dControl | E02–E03 Dec 14 10:42–10:46 | High
192[.]71[.]247[.]247 | admin, shortcut follows logon | E02, E05 Dec 13 17:49–17:50 | Medium
80[.]66[.]83[.]80 and 176[.]65[.]148[.]153 | admin, verify remote sessions | E02 Dec 7 01:21 and Dec 12 05:57 | Medium
80[.]94[.]95[.]83 and 66[.]132[.]195[.]77 | Separate leads, admin network logon and SYSTEM inbound acceptance respectively | E02 Dec 13 17:11, E11 Dec 14 10:49 | Low
`C:\Users\admin\Desktop\dControl.exe` | admin, Explorer creation and matching process name | E03–E05 Dec 14 10:46:20–37 | High
`Notepad.exe` with `C:\Users\admin\Desktop\__________decryption-instructions.txt` | admin, note path only | E03 Dec 14 10:42:59 | Medium
`C:\Users\admin\AppData\Roaming\Microsoft\Windows\Recent\__________decryption-instructions.lnk` | admin, recent item | E05 Dec 13 17:50:27 and Dec 14 10:42:59 | Medium
`DisableAntiVirus`, `DisableAntiSpyware`, `Debugger` → `C:\Windows\System32\systray.exe` for Debugger only | SYSTEM, dControl. Exact registry keys unavailable | E06 Dec 14 10:46:42–48 | High
`HKCU\<SID>\Software\Microsoft\Windows\CurrentVersion\RunOnce` | admin, ctfmon startup review only | E08 Dec 13 17:49:54 | Low
`DROP DATABASE`, `RESET MASTER`, `PURGE BINARY LOGS` | root, destructive sequence | E19, E21 Dec 6 16:28:47–51 | High

**SHA-256 from E05** · All three creation records identify Explorer under admin.

- Dec 13, 2026 5:50:27 PM · shortcut, medium · `0a67baf0c7a8480d613fd2ef14e7dd69f796ee7ddec4ead602d8fa333ab8083b`
- Dec 14, 2026 10:42:59 AM · shortcut, medium · `7ddd7bf5c84dc937569e22cd87a4eccc035593066e7282134cdd745c34338a56`
- Dec 14, 2026 10:46:20 AM · dControl, high · `1ef6c1a4dfdc39b63bfe650ca81ab89510de6c0d3d7c608ac5be80033e559326`

## 13. Incident severity and impact assessment

**High for this lab.** External root queries and security-control changes make the host untrustworthy even if recovery checks show intact databases. Confidentiality risk is highest for credentials. Integrity is uncertain because privileges and schemas were targeted. I could no longer see the original application databases in Workbench [M2], consistent with the destructive requests [E21]. Permanent deletion and an application outage remain unverified. The visible demand confirms extortion [M1]. The remote root lock [M3] addresses one access path. Other accounts and active sessions still require review. There is no verified outage duration, affected person count or production loss.

## 14. Containment and recovery

**Isolation [M6].** I verified that Defender marked device isolation as completed. The console shows a submission time of December 19 at 2:55:56 PM without a time zone. The screenshot shows the release prompt, so I could not verify that the device was released.

![Defender records completed device isolation](../Screenshots/04-Containment/isolation.png)

**Remote access [M3].** I locked `root@%` and checked the `account_locked` field in Workbench. It showed `Y` for `root@%` and `N` for `root@localhost`. I could not verify whether existing connections ended.

![Remote root lock verification](../Screenshots/04-Containment/lock.png)

**Lab recovery [M7].** I reloaded the sample dataset and checked the row counts for all four original table names [M5]. Workbench reported 100 customers, 231 orders, 231 payments and 33 credential rows. Without a verified backup, I could not compare the reloaded rows with the original records.

![Rows loaded for the four sample tables](../Screenshots/05-Recovery/reload.png)

**Remaining actions**

Priority | Action | Completion check
---|---|---
Immediate containment | Verify isolation and retain a protected response channel. Remove public access to 3306, 3389 and 139. Revoke remote sessions and rotate root, admin and any reusable table secrets from a clean host. | Test that public paths are closed and old credentials fail.
Immediate preservation | Before reboot or cleanup, capture memory where feasible, active sessions, effective Defender state and grants. Snapshot disks and retain original endpoint, flow, database and cloud audit logs off-host. Record times, collector, SHA-256 and custody. | Verify hashes and retention. Keep originals read-only.
Eradication | Rebuild from a trusted image. Inspect offline copies for Debugger changes, services, autoruns, user/group changes and other payloads. Remove unnecessary Guest access and remote wildcard root grants. | Compare configuration to a clean baseline and review residual access.
Recovery | Restore into an isolated instance from a backup predating suspicious access. Compare schemas, row counts, grants and application tests. Verify Defender health and telemetry before reconnecting. | Document differences, restore point and monitoring coverage.
Hardening | Use private database endpoints, scoped application users, MFA-protected administration and just-in-time access. Keep disposable research labs separate from trusted networks and real secrets. | Test segmentation and backup recovery.
Monitoring | Alert on remote root queries, ransom schema names, bursts of table reads followed by DDL, log maintenance, remote admin followed by Defender changes and unexpected egress. | Replay benign test records and verify alerts reach the analyst.

## 15. Investigation limitations

My exports omit boot boundaries, complete SQL sessions, response codes, packet contents and some device identifiers. Some SQL statements are incomplete. I reconstructed the published KQL from my lab notes because the CSV files do not include the original query definitions. The evidence does not establish initial access, how credentials were obtained, who wrote the Windows note or whether the same person accessed both services. The [follow-up queries and forensic checks](../KQL-Queries/Follow-Up-Hunts.md) describe how I would investigate those gaps.

## 16. Lessons learned

The most useful change I would make is to collect SQL outcomes and rows sent alongside each statement. That would help distinguish requests from completed reads. I would also retain network flow intervals and source ports to match traffic to sessions, plus Windows boot times and full registry paths to distinguish logon contexts and verify configuration changes.

## 17. Conclusion

I confirmed MySQL extortion by matching the December 6 SQL statements to the ransom note I found in Workbench. The evidence supports attempted destruction and possible data theft. It leaves permanent loss and successful extraction unresolved [E19–E22, M1–M3]. I investigated the December 14 Defender changes separately because I found no reliable link between the Windows session and the MySQL client. My recovery checks verified a sample data reload, not restoration of the original records [M7].
