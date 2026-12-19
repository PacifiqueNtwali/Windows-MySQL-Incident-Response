# KQL investigation queries

[Overview](../README.md) · [Evidence inventory](../Reports/Incident-Report.md#4-evidence-inventory) · [Screenshots](../Screenshots/README.md)

These 22 queries reconstruct the investigation from the lab notes. The IDs match the CSV inventory. The follow-up hunts are separate proposals.

## [Windows](Windows-Queries.md)

- [E01 · Which accounts saw failures and successes?](Windows-Queries.md#e01)
- [E02 · Which logons used the admin account?](Windows-Queries.md#e02)
- [E03 · What ran in the December 14 session?](Windows-Queries.md#e03)
- [E04 · Which file operations ran under admin?](Windows-Queries.md#e04)
- [E05 · When did the suspicious files appear?](Windows-Queries.md#e05)
- [E06 · Which protection settings changed?](Windows-Queries.md#e06)
- [E07 · Which registry changes ran under admin?](Windows-Queries.md#e07)
- [E08 · Were startup keys modified?](Windows-Queries.md#e08)
- [E15 · Who configured the local accounts?](Windows-Queries.md#e15)

## [MySQL](MySQL-Queries.md)

- [E16 · Which connections were denied?](MySQL-Queries.md#e16)
- [E17 · Which clients repeatedly tried common usernames?](MySQL-Queries.md#e17)
- [E18 · Which connection records need validation?](MySQL-Queries.md#e18)
- [E19 · Which connections were followed by SQL requests?](MySQL-Queries.md#e19)
- [E20 · Which SQL statements referenced extortion or destructive actions?](MySQL-Queries.md#e20)
- [E21 · Which databases were targeted?](MySQL-Queries.md#e21)

## [Network](Network-Queries.md)

- [E09 · Which outbound flows were denied?](Network-Queries.md#e09)
- [E10 · Which public destinations did admin processes contact?](Network-Queries.md#e10)
- [E11 · Which service accepted the inbound connection?](Network-Queries.md#e11)
- [E12 · What network activity ran under admin?](Network-Queries.md#e12)
- [E13 · How many flows were allowed and denied?](Network-Queries.md#e13)
- [E14 · What did SYSTEM do around the Defender writes?](Network-Queries.md#e14)
- [E22 · How much traffic returned to MySQL clients?](Network-Queries.md#e22)

[Follow-up hunts](Follow-Up-Hunts.md)
