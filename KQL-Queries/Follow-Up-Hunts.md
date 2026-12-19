# Follow-up evidence collection

[Return to report](../Reports/Incident-Report.md) · These read-only KQL templates have not been run. Replace VM-A with the actual device name and confirm table names, field types and retention. UTC boundaries cover December 5–19 CST. Use TimeGenerated in Sentinel or adapt to Timestamp for Defender advanced hunting. Keep raw outputs private.

## Which IPs failed before a successful logon?

```kusto
DeviceLogonEvents
| where TimeGenerated >= datetime(2026-12-05 06:00:00) and TimeGenerated < datetime(2026-12-20 06:00:00)
| where DeviceName =~ "VM-A"
| where ActionType in ("LogonFailed","LogonSuccess")
| project TimeGenerated, DeviceId, AccountName, RemoteIP, LogonType, LogonId, ActionType, FailureReason, ReportId
| order by TimeGenerated asc
```

Compare by IP, account and boot interval. Request Security 4624/4625 and Terminal Services LocalSessionManager 21, 24 and 25 to distinguish logons from reconnects. Confirm source ownership with the operator.

## What did the paired logon contexts start?

```kusto
DeviceProcessEvents
| where TimeGenerated between (datetime(2026-12-14 16:40:00) .. datetime(2026-12-14 17:15:00))
| where DeviceName =~ "VM-A"
| where LogonId in (11134806,11134862) or FileName =~ "dControl.exe" or InitiatingProcessFileName =~ "dControl.exe"
| project TimeGenerated, DeviceId, AccountName, LogonId, FileName, FolderPath, SHA256, ProcessId, ProcessCreationTime, ProcessCommandLine, InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessFileName
| order by TimeGenerated asc
```

Use creation time with PID and device to avoid PID reuse. Check account and group audit events after MMC opened.

## Which registry paths changed and did protection recover?

```kusto
DeviceRegistryEvents
| where TimeGenerated between (datetime(2026-12-14 16:40:00) .. datetime(2026-12-15 06:00:00))
| where DeviceName =~ "VM-A"
| where InitiatingProcessFileName =~ "dControl.exe" or RegistryKey contains "Defender" or RegistryKey contains "Image File Execution Options" or RegistryValueName in~ ("Debugger","SpyNetReporting","PassiveMode","DisableRealtimeMonitoring","DisableAntiVirus","DisableAntiSpyware","Start")
| project TimeGenerated, ActionType, RegistryKey, RegistryValueName, PreviousRegistryValueData, RegistryValueData, InitiatingProcessFileName, InitiatingProcessAccountName
| order by TimeGenerated asc
```

Compare with Defender Operational events 5001, 5007 and 5013, service logs and effective policy. Verify the Debugger target before remediation.

## Was there a broader file change burst?

```kusto
DeviceFileEvents
| where TimeGenerated >= datetime(2026-12-05 06:00:00) and TimeGenerated < datetime(2026-12-20 06:00:00)
| where DeviceName =~ "VM-A"
| summarize Events=count(), Paths=dcount(FolderPath), Notes=countif(FileName contains "decryption-instructions"), Examples=make_set(FileName,5) by bin(TimeGenerated,5m), ActionType, InitiatingProcessFileName, InitiatingProcessAccountName
| order by Events desc
```

Inspect the raw events behind outliers. Recover the note, shortcuts, NTFS journal and original files from an offline image. A burst alone cannot establish encryption.

## What traffic followed dControl execution?

```kusto
DeviceNetworkEvents
| where TimeGenerated between (datetime(2026-12-14 16:40:00) .. datetime(2026-12-14 18:00:00))
| where DeviceName =~ "VM-A"
| project TimeGenerated, ActionType, LocalPort, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessId, InitiatingProcessCreationTime
| order by TimeGenerated asc
```

Retrieve original Azure flow intervals, destination IPs for high ports and denied port 123, and the December 6 port 3306 five-tuples. Reconcile flow start and end times with the raw SQL sequence before assigning bytes to sessions.

## Which SQL events occurred between connection and disconnect?

This lab stores the VM name at the end of _ResourceId. Extend the search across service restart boundaries if necessary.

```kusto
MySQLAudit_CL
| extend DeviceName = tostring(split(_ResourceId, "/")[-1])
| where TimeGenerated between (datetime(2026-12-06 22:20:00) .. datetime(2026-12-06 23:00:00))
| where DeviceName =~ "VM-A"
| extend Line=tostring(RawData)
| extend EventUTC=todatetime(extract(@"^(\S+)",1,Line)), Conn=extract(@"^\S+\s+(\d+)",1,Line)
| project EventUTC, TimeGenerated, Conn, Line
| order by EventUTC asc
```

Keep continuation lines and inspect service start markers. Request outcome-bearing audit logs, error logs, independent binary log archives, grants and backup inventories. General query text cannot recover missing response codes or result sets.
