# Platform storage and PCAP retention

Stage 9 adds optional retention and quota controls for retained PCAPs. Saved report JSON is not subject to PCAP expiry and remains available after its source capture is removed.

## Configuration

- `ELEVADR_PCAP_RETENTION_DAYS=0` disables automatic PCAP expiry (default). Set a positive number of days to expire captures that have not been used within that interval.
- `ELEVADR_PCAP_STORAGE_LIMIT_GB=0` disables the per-user retained-PCAP quota (default). Set a positive number of GiB to reject retention of a new unique capture when it would exceed the account limit.
- `ELEVADR_STORAGE_ROOT` continues to control the filesystem root for retained reports and captures.

Deduplicated uploads do not consume additional quota. Re-analyzing or rediscovering an already-retained capture refreshes `last_used_at`, which moves its expiry date forward when retention is enabled.

## Cleanup

Expired captures are cleaned at backend startup and when a user's capture library is listed or a new capture is retained. Administrators can also run cleanup from the Storage & Retention dashboard. Orphan cleanup removes files under `storage/users/*/pcaps/` that have no MongoDB capture metadata; it never removes report JSON.

Saving a PCAP (quota check, file write, database record) and orphan cleanup are serialized by one lock inside the backend, so a cleanup can never delete a capture that is still being saved and two simultaneous uploads cannot both pass the same quota check. The lock is per backend process; run a single backend per storage root.

## Saved-item limits

To keep one account from filling the disk or the database, each user can hold a limited number of saved items. A limit applies only to creating a new item; editing or re-saving an existing one is always allowed, and each account has its own allowance.

| Item | Setting | Default |
| --- | --- | --- |
| Saved reports | `ELEVADR_MAX_SAVED_REPORTS` | 1000 |
| Context profiles | `ELEVADR_MAX_CONTEXT_PROFILES` | 100 |
| Topology queries | `ELEVADR_MAX_TOPOLOGY_QUERIES` | 100 |
| Topology comparisons | `ELEVADR_MAX_TOPOLOGY_COMPARISONS` | 100 |

`0` removes a limit. The topology defaults match what the list views display, so nothing saved is ever hidden. One context profile may be at most 8 MB and one report's notes and overrides at most 2 MB.

When a user is at the report limit, a new analysis is refused up front (HTTP 409, `saved_report_limit_reached`) before the PCAP is stored or any work starts, so no finished analysis is lost. If two analyses race to the last slot, the second still returns its report for viewing and export and says it was not saved. Deleting reports makes room again.

## Safety

Deleting or expiring a PCAP does not delete saved reports. Storage paths remain constrained beneath the configured storage root. The admin storage view reports metadata-derived capture usage and filesystem-derived report usage; it does not expose packet contents.
