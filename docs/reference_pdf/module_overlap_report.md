# Duplicate-finding analysis: overlapping module groups

Scope: the five groups flagged for "duplicate workload" in the coworker review (08/10, 14/43, 40/41, 09/42/50, 58/68). Date: 2026-12-04.
Method: (1) all seven repo PCAPs (datasets 15, 16, 17, 19, 21, 22, 23) through real Zeek 9.0.2 and the current detectors, with all 73 default-enabled modules; (2) targeted scenarios built with the dataset-14 profile that put the *same underlying behavior* in front of each module group (`module_overlap_scenarios.py`). No product code was changed.
Caveat: the PCAPs are synthetic and small, and the scenarios are minimal. They show *whether and how* modules overlap, not how often it happens on a real site.

## Result at a glance

| Group | Do they report the same event? | Worst observed ratio (findings : underlying behavior) |
| --- | --- | --- |
| 58 / 68 (DHCP) | **Yes, fully**, whenever an unapproved server answers | 3 : 1 (dataset 15), 2 : 1 (dataset 19) |
| 08 / 10 (zone crossing) | **Yes**, 10 re-reports 08's flows as one aggregate | 4 : 3 pairs (scenario), 10 : 9 pairs (dataset 21) |
| 40 / 41 (NTP) | **Yes**, when trusted NTP is configured | 3 : 1 host using 2 public servers |
| 14 / 43 (DNS) | **Yes**, when trusted DNS is configured and an OT host uses a public resolver | 2 : 1 |
| 09 / 42 / 50 (timing) | **Only 09 + 50**, on irregular timing; 42 is distinct | 2 : 1 (09 + 50); 42 itself gives 2 : 1 (one finding per endpoint) |

## Details

**58 / 68.** Dataset 15 (rogue DHCP offer from 10.150.0.99 at t=4.0): `rogue_dhcp_static_ot` emits two findings ("DHCP server activity from unexpected host" and "DHCP activity observed on static OT segment") and `unexpected_dhcp_server` emits a third. All three describe the same packet. Dataset 19 shows the same pattern (1 + 1). Module 58's "server activity from unexpected host" finding duplicates module 68 outright. Only 58's "DHCP on a static segment" finding adds something 68 cannot see.

**08 / 10.** Module 08 emits one finding per OT/enterprise host pair; module 10 emits one aggregate finding for the same flows, with the ports merged. Scenario: 3 enterprise hosts reaching one control host gives 3 findings from 08 and 1 from 10. Dataset 21 gives 9 and 1. The modules are not identical: dataset 22 (L3 to L1) fires only 10, and dataset 23 (Modbus and HTTP across zones) fires only 08. So the overlap is real but partial.

**40 / 41.** With trusted NTP configured, an OT host using two public servers produces one finding from 40 (host-level) and two from 41 (one per server): 3 findings for 1 behavior. With no trusted NTP configured only 40 fires. With one public server only 41 fires. Module 40 is the only one that detects the "multiple Internet servers" pattern; 41 is the only one that detects a single unapproved server or a change from baseline.

**14 / 43.** An OT host querying 8.8.8.8 with trusted DNS configured gives one finding from each module on the same client and resolver. With no trusted DNS configured only 43 fires. A switch between two internal resolvers after the baseline fires 14 (baseline change), and 43 also fires because the new resolver is outside the OT boundary. Module 14 is not limited to OT clients; module 43 requires an OT source.

**09 / 42 / 50.** Clean cases separate well: a 10 s to 30 s cadence change fires only 50; polling that stops fires only 42; irregular timing on one pair fires **both 09 and 50** with the same pair and window (305 s to 331 s), which is a genuine duplicate. In the silence scenario 42 raises one finding per endpoint of the same pair (both "10.140.0.10 gone silent" and "10.140.0.20 gone silent"), so a single outage is reported twice. In dataset 17, modules 09 and 50 fired on *different* device pairs, so those were not duplicates.

## What this suggests

**Status (2026-12-04): suggestions 1 to 3 are now implemented.** See `backend/integration/finding_correlation.py` (suggestions 1 and 2) and the mirrored-finding merge in `ot_asset_gone_silent.py` (suggestion 3). Results after the change: dataset 15 DHCP 3 findings -> 2 (one a related-not-duplicate static-segment finding, both sharing one `event_group_key`); dataset 19 DHCP 2 -> 1; one silent OT pair 2 findings -> 1; sample 02 zone crossing: 10 findings share one `event_group_key`.

1. **58 / 68:** the cleanest win. Stop 58 from emitting the "server activity from unexpected host" finding when 68 is enabled, or tag the findings as related.
2. **Add a shared "underlying event" key** (for example the source, destination, protocol and time window) to findings, so reports can group related findings across modules. This covers 40/41, 14/43, 09/50 and 08/10 without removing any detector, and it matches the review's "track duplicate findings by underlying event."
3. **08 / 10, 14 / 43, 40 / 41:** keep both modules. Each covers a case the other cannot, so the fix is grouping and wording, not removal.
4. **Module 42:** consider one finding per silent pair, with both endpoints listed, instead of one per endpoint.
5. **Pilot reporting:** when counting findings, count groups, not raw findings; otherwise a rogue DHCP server looks like three incidents.

Reproduce: `PYTHONPATH=. python module_overlap_scenarios.py` from the repo root (needs the repo's Python 3.12 environment).
