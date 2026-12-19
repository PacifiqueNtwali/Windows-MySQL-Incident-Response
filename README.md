# MySQL extortion and Windows Defender tampering in an Azure honeypot

**Pacifique Ntwali** · SOC investigation · December 5–19, 2026  
Microsoft Defender for Endpoint · Azure Traffic Analytics · MySQL · KQL · Windows event logs

**Did someone steal the database?** A MySQL client requested entire tables, including credentials, and submitted four database deletion commands. A ransom note later appeared in Workbench demanding **0.0183 BTC within 48 hours**. The evidence confirms extortion. The records leave open what data the client received and whether the databases were permanently lost.

## Explore the investigation

| Section | Open |
|---|---|
| Architecture | [Azure diagram](Architecture/azure-architecture.png) |
| Reports | [Incident timeline and response](Reports/Incident-Report.md) · [Before and after comparison](Reports/Forensic-Analysis.md) |
| [All 22 queries](KQL-Queries/README.md) | [Windows](KQL-Queries/Windows-Queries.md) · [MySQL](KQL-Queries/MySQL-Queries.md) · [Network](KQL-Queries/Network-Queries.md) |
| Further investigation | [Follow-up hunts](KQL-Queries/Follow-Up-Hunts.md) |
| Evidence | [Screenshot index](Screenshots/README.md) · [Containment and recovery](Reports/Incident-Report.md#14-containment-and-recovery) |

## Lab architecture

![Internet access through an Azure network security group to MySQL and Remote Desktop on one Windows VM, with logs collected for KQL analysis](Architecture/azure-architecture.png)

## Database activity

![Four DROP DATABASE requests on connection 66](Screenshots/03-MySQL-Investigation/drops.png)

*The same connection submitted all four requests in under one second. The embedded UTC timestamps give the order.*

## What happened on the lab VM?

| Central time (UTC−6) | Evidence | Assessment |
|---|---|---|
| Dec 6, 4:28 PM | MySQL logged 31 full-table read requests across sessions. Connection 66 submitted four DROP DATABASE statements. | The four drops targeted three application databases and the recovery schema. SQL results were unavailable. |
| Dec 6, 4:33 and 4:45 PM | Two Azure flow records showed 4,638,444 bytes sent toward the same client IP. | The volume warrants investigation. Neither record identifies the payload or the exact SQL session. |
| Dec 14, 10:42–10:49 AM | Remote desktop activity preceded execution of `dControl.exe` and changes to Defender settings. Several changes reversed within minutes. | The registry writes are confirmed. The duration of any protection gap is unknown. |
| Dec 18–19 | The later Windows Security log recorded 16,056 failed network logons and nine lockouts. | The pattern supports automated guessing. It does not explain the earlier remote login. |

The December 5 account setup was authorized. I treated the MySQL and Windows activity as separate lines of investigation because the evidence does not identify a common operator.

## How the evidence fits together

**One execution, three traces.** The process export puts `dControl.exe` on the desktop at 10:46:37 AM Central on December 14. In UTC, that is 16:46:37. Prefetch records activity starting at 16:46:38, followed by Defender registry writes at 16:46:42 and 16:46:48 and a Windows Background Activity Moderator record at 16:46:50. The host artifacts corroborate execution. The registry events show what the process changed.

**Two different failure counts.** The Defender summary contains 1,030 failures without individual timestamps. The later Security log contains 16,056 event 4625 records in its retained December 18–19 window. Coverage and filtering differ. I kept these counts separate because overlap cannot be measured. The later log also cannot rule out a December 14 remote session.

## Response and remaining risk

Defender recorded completed device isolation. I locked the remote MySQL root account and verified that local root remained unlocked. After reseeding the lab, Workbench reported 595 rows across four tables. These counts verify a sample data reload. Recovery of the original records and full host integrity remain unverified.

[View the ransom note](Screenshots/01-Detection/demand.png) · [Defender registry changes](Screenshots/02-Windows-Investigation/defender.png) · [Isolation and recovery evidence](Reports/Incident-Report.md#14-containment-and-recovery)

## Evidence handling

I used AI assistance to review exported logs and compare two Defender investigation packages. The linked reports preserve the separate analyses, source references and limitations. The 3,129 CSV rows include overlapping exports and summaries. They cannot be counted as unique events. Raw logs, investigation packages and unredacted screenshots remain private.
