# Network investigation queries

[All queries](README.md) · [Evidence inventory](../Reports/Incident-Report.md#4-evidence-inventory) · [Screenshots](../Screenshots/README.md)

Reconstructed from lab notes. Replace `VM-A` with the device name. Set the portal range to cover December 5–19, 2026 Central time. Inline datetime values use UTC. The original exports used a rolling 30-day range, so counts can vary. Keep raw results private.

## E09

**Which outbound flows were denied?**

The 36 records contained 44 denied flows. Use E13 for the allowed traffic comparison.

```kusto
let hostName = "VM-A";
NTANetAnalytics
| where isnotempty(SrcVm) and SrcVm endswith hostName
| where DeniedOutFlows >= 1
| project TimeGenerated, SrcVm, FlowType, FlowStatus, SrcIp, SrcPorts, DestIp, DestPort, DeniedOutFlows
| order by TimeGenerated desc
```

## E10

**Which public destinations did admin processes contact?**

The 181 groups represent combinations of fields. A single address can appear in multiple groups.

```kusto
let hostName = "VM-A";
DeviceNetworkEvents
| where DeviceName =~ hostName
| where InitiatingProcessAccountName =~ "admin"
| where RemoteIPType == "Public" and ActionType == "ConnectionSuccess"
| summarize Connections=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName
| order by Connections desc
```

## E11

**Which service accepted the inbound connection?**

Replace REMOTE_IP with the inbound source in E14. The VM accepted a TCP connection on local port 139. Authentication remains unverified.

```kusto
let hostName = "VM-A";
DeviceNetworkEvents
| where DeviceName =~ hostName
| where RemoteIP == "REMOTE_IP"
| project TimeGenerated, ActionType, LocalIP, LocalPort, RemoteIP, RemotePort, Protocol, InitiatingProcessFileName, InitiatingProcessAccountName
| order by TimeGenerated asc
```

## E12

**What network activity ran under admin?**

The export includes 198 connections and one listening event.

```kusto
let hostName = "VM-A";
DeviceNetworkEvents
| where DeviceName =~ hostName
| where InitiatingProcessAccountName =~ "admin"
| project TimeGenerated, ActionType, LocalIP, LocalPort, RemoteIP, Protocol, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by TimeGenerated asc
```

## E13

**How many flows were allowed and denied?**

The outbound totals were 53,427 allowed and 44 denied. Responses to inbound database traffic require a separate check.

```kusto
let hostName = "VM-A";
NTANetAnalytics
| where isnotempty(SrcVm) and SrcVm endswith hostName
| summarize Allowed=sum(AllowedOutFlows), Blocked=sum(DeniedOutFlows) by DestPort, FlowType
| order by Allowed desc
```

## E14

**What did SYSTEM do around the Defender writes?**

One inbound event stood out among six rows. Timing alone does not link it to the registry changes.

```kusto
let hostName = "VM-A";
DeviceNetworkEvents
| where DeviceName =~ hostName
| where InitiatingProcessAccountName =~ "system" and RemoteIPType == "Public"
| where TimeGenerated between (datetime(2026-12-14 16:40:00) .. datetime(2026-12-14 17:00:00))
| project TimeGenerated, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by TimeGenerated asc
```

## E22

**How much traffic returned to MySQL clients?**

Replace VM_PRIVATE_IP with the lab address. Two records for the source of interest returned 4,638,444 bytes. Flow totals cannot identify the payload.

```kusto
let hostName = "VM-A";
NTANetAnalytics
| where TimeGenerated between (datetime(2026-12-06 21:00:00) .. datetime(2026-12-07 00:00:00))
| where DestVm endswith hostName or DestIp == "VM_PRIVATE_IP"
| where DestPort == 3306
| project TimeGenerated, SrcIp, DestIp, DestPort, FlowStatus, FlowType, BytesSrcToDest, BytesDestToSrc
| order by BytesDestToSrc desc
```
