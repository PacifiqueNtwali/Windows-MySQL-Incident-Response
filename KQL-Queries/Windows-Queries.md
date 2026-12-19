# Windows investigation queries

[All queries](README.md) · [Evidence inventory](../Reports/Incident-Report.md#4-evidence-inventory) · [Screenshots](../Screenshots/README.md)

Reconstructed from lab notes. Replace `VM-A` with the device name. Set the portal range to cover December 5–19, 2026 Central time. Inline datetime values use UTC. The original exports used a rolling 30-day range, so counts can vary. Keep raw results private.

## E01

**Which accounts saw failures and successes?**

The summary contained 1,030 failures. It lacks the timestamps needed to connect a failure to a later success.

```kusto
let hostName = "VM-A";
DeviceLogonEvents
| where DeviceName =~ hostName
| summarize Attempts=count() by AccountName, ActionType
| order by Attempts desc
```

## E02

**Which logons used the admin account?**

The 27 events included 12 RemoteInteractive records. Four likely RDP sessions emerged after grouping by source and time.

```kusto
let hostName = "VM-A";
DeviceLogonEvents
| where DeviceName =~ hostName
| where AccountName =~ "admin" and ActionType == "LogonSuccess"
| project TimeGenerated, RemoteIP, AccountName, DeviceName, LogonType, LogonId
| order by TimeGenerated desc
```

## E03

**What ran in the December 14 session?**

Explorer started dControl.exe. Scope logon IDs to the correct device and boot period when reusing this query.

```kusto
let hostName = "VM-A";
DeviceProcessEvents
| where DeviceName =~ hostName
| where AccountName =~ "admin" and LogonId in (11134862, 11134806)
| project TimeGenerated, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, LogonId
| order by TimeGenerated asc
```

## E04

**Which file operations ran under admin?**

The broad export includes routine OneDrive cleanup. Review the initiating process before classifying deletions.

```kusto
let hostName = "VM-A";
DeviceFileEvents
| where DeviceName =~ hostName
| where InitiatingProcessAccountName =~ "admin"
| project TimeGenerated, ActionType, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessCommandLine, SHA256
| order by TimeGenerated asc
```

## E05

**When did the suspicious files appear?**

The earliest shortcut predates the December 14 session. The executable appeared and disappeared within 42 seconds.

```kusto
let hostName = "VM-A";
DeviceFileEvents
| where DeviceName =~ hostName
| where FileName contains "decryption" or FileName contains "dControl" or FileName contains "ransom"
| project TimeGenerated, ActionType, FileName, FolderPath, InitiatingProcessFileName, InitiatingProcessAccountName, SHA256
| order by TimeGenerated asc
```

## E06

**Which protection settings changed?**

The initiating account was SYSTEM for the dControl writes. This version retains the registry path for context. Several values reverted.

```kusto
let hostName = "VM-A";
DeviceRegistryEvents
| where DeviceName =~ hostName
| where TimeGenerated >= datetime(2026-12-14) and TimeGenerated < datetime(2026-12-15)
| where RegistryValueName in~ ("DisableRealtimeMonitoring","DisableAntiSpyware","DisableAntiVirus","SpyNetReporting","PassiveMode")
    or InitiatingProcessFileName =~ "dControl.exe"
    or RegistryKey endswith @"\Services\WinDefend"
| project TimeGenerated, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessFileName, InitiatingProcessAccountName
| order by TimeGenerated asc
```

## E07

**Which registry changes ran under admin?**

This view excludes SYSTEM activity. Compare it with E06.

```kusto
let hostName = "VM-A";
DeviceRegistryEvents
| where DeviceName =~ hostName
| where InitiatingProcessAccountName =~ "admin"
| project TimeGenerated, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessFileName, InitiatingProcessAccountName
| order by TimeGenerated asc
```

## E08

**Were startup keys modified?**

The 26 events did not establish malicious persistence through these two keys.

```kusto
let hostName = "VM-A";
DeviceRegistryEvents
| where DeviceName =~ hostName
| where RegistryKey endswith @"\CurrentVersion\Run" or RegistryKey endswith @"\CurrentVersion\RunOnce"
| project TimeGenerated, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryValueData, InitiatingProcessFileName, InitiatingProcessAccountName
| order by TimeGenerated asc
```

## E15

**Who configured the local accounts?**

The operator confirmed that the December 5 changes were part of lab setup.

```kusto
let hostName = "VM-A";
DeviceEvents
| where DeviceName =~ hostName
| where ActionType contains "UserAccount" or ActionType contains "LocalGroup"
| project TimeGenerated, ActionType, AccountName, AccountSid, InitiatingProcessAccountName, InitiatingProcessFileName, AdditionalFields
| order by TimeGenerated asc
```
