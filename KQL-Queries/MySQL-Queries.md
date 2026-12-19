# MySQL investigation queries

[All queries](README.md) · [Evidence inventory](../Reports/Incident-Report.md#4-evidence-inventory) · [Screenshots](../Screenshots/README.md)

Reconstructed from lab notes. Replace `VM-A` with the device name. Set the portal range to cover December 5–19, 2026 Central time. Inline datetime values use UTC. The original exports used a rolling 30-day range, so counts can vary. Keep raw results private.

## E16

**Which connections were denied?**

The export contains 239 access-denied records, including local attempts.

```kusto
let hostName = "VM-A";
MySQLAudit_CL
| extend DeviceName=tostring(split(_ResourceId, "/")[-1])
| where DeviceName =~ hostName
| where RawData contains "Access denied"
| extend RawData=replace_string(RawData, "\t", " ")
| project TimeGenerated, DeviceName, RawData
| order by TimeGenerated asc
```

## E17

**Which clients repeatedly tried common usernames?**

The most active source tried root, admin and sa 20 times each.

```kusto
let hostName = "VM-A";
MySQLAudit_CL
| extend DeviceName=tostring(split(_ResourceId, "/")[-1])
| where DeviceName =~ hostName
| where RawData contains "Access denied for user"
| extend Username=extract(@"user '([^']*)'",1,RawData),
    SourceIP=extract(@"@'([^']*)'",1,RawData),
    PasswordUsed=extract(@"using password: (\w+)",1,RawData)
| summarize Attempts=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated) by SourceIP, Username, PasswordUsed
| order by Attempts desc
```

## E18

**Which connection records need validation?**

This filter also returns protocol errors and connection requests with separate rejection records.

```kusto
let hostName = "VM-A";
MySQLAudit_CL
| extend DeviceName=tostring(split(_ResourceId, "/")[-1])
| where DeviceName =~ hostName
| where RawData has "Connect" and RawData !contains "Access denied"
| extend RawData=replace_string(RawData, "\t", " ")
| project TimeGenerated, DeviceName, RawData
| order by TimeGenerated asc
```

## E19

**Which connections were followed by SQL requests?**

The join produced 515 candidate rows. Check rejections, disconnects, local aliases and ID reuse before attributing a query to a session.

```kusto
let hostName = "VM-A";
let Logs = MySQLAudit_CL
| extend DeviceName=tostring(split(_ResourceId, "/")[-1])
| where DeviceName =~ hostName
| extend RawData=replace_string(RawData, "\t", " ")
| extend ConnectionId=extract(@"\s+(\d+)\s+(?:Connect|Query)\s+",1,RawData);
let Connections=Logs
| where RawData has "Connect" and RawData contains "@"
| where RawData !contains "Access denied" and RawData !contains "localhost"
| where isnotempty(ConnectionId)
| extend SourceIP=extract(@"@(\S+)",1,RawData), Username=extract(@"Connect\s+([^@]*)@",1,RawData)
| project ConnectionTime=TimeGenerated, ConnectionId, SourceIP, Username;
let Queries=Logs
| where RawData matches regex @"\s+\d+\s+Query\s+"
| project QueryTime=TimeGenerated, ConnectionId, RawData;
Connections
| join kind=inner Queries on ConnectionId
| where QueryTime between (ConnectionTime .. ConnectionTime + 5m)
| project ConnectionTime, QueryTime, ConnectionId, SourceIP, Username, RawData
| order by QueryTime asc
```

## E20

**Which SQL statements referenced extortion or destructive actions?**

The 68 matches include recovery schema references. Workbench separately confirmed the demand.

```kusto
let hostName = "VM-A";
MySQLAudit_CL
| extend DeviceName=tostring(split(_ResourceId, "/")[-1])
| where DeviceName =~ hostName
| where RawData has "Query"
| where RawData contains "DROP DATABASE" or RawData contains "DROP TABLE"
    or RawData contains "RECOVER_YOUR_DATA" or RawData contains "GRANT CREATE"
    or RawData contains "DELETE FROM" or RawData contains "TRUNCATE TABLE"
| extend RawData=replace_string(RawData, "\t", " ")
| project TimeGenerated, DeviceName, RawData
| order by TimeGenerated asc
```

## E21

**Which databases were targeted?**

Connection 66 submitted four deletion statements. The general log does not show their return codes.

```kusto
let hostName = "VM-A";
MySQLAudit_CL
| extend DeviceName=tostring(split(_ResourceId, "/")[-1])
| where DeviceName =~ hostName
| where RawData contains "DROP DATABASE"
| extend RawData=replace_string(RawData, "\t", " ")
| project TimeGenerated, DeviceName, RawData
| order by TimeGenerated asc
```
