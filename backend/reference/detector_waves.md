# Detector waves: 60 to 75 modules

The detector registry grew in three waves of five modules each, from the original 60 to the current **75**. Every wave keeps the core Detection Context rule: observed Zeek traffic is evidence, not authorization. Policy stays authoritative and is compiled only through `backend.adapters.detection_context_adapter`.

| Wave | Registry size | Focused acceptance | Raw-PCAP dataset |
| --- | --- | --- | --- |
| Wave 1 | 60 to 65 | `new_detector_acceptance_runner` | Dataset 15 |
| Wave 2 | 65 to 70 | `wave2_detector_acceptance_runner` | Dataset 16 |
| Wave 3 | 70 to 75 | `wave3_detector_acceptance_runner` | Dataset 17 |

Dataset 07 (registry-wide state isolation), Dataset 10 (scale) and Dataset 14 (mixed-OT acceptance) exercise the full current registry. Datasets 01-03 intentionally remain the original 60-detector live-PCAP baseline so historical finding counts and reference reports stay directly comparable; the standard gate labels that stage the legacy 60-detector baseline.

## Wave 1: identity, role and control-burst detectors

| Module | Primary evidence | Authoritative context / policy | Key behavior |
| --- | --- | --- | --- |
| `arp_ip_mac_identity_change` | `arp.log` | `asset_inventory`, `arp_identity_policy` | Flags authoritative IP/MAC mismatch and rapid multi-MAC identity changes. Zeek-observed assets never become authoritative identity. |
| `unexpected_dhcp_server` | `dhcp.log` | trusted DHCP infrastructure, `unexpected_dhcp_server_policy.expected_servers` | Flags Offer/ACK/NAK server responses outside explicitly trusted DHCP infrastructure. No trusted list means observation only, not an unexpected-server finding. |
| `ot_protocol_role_reversal` | `conn.log` | `ot_role_reversal_policy` | Learns responder/originator direction during a capture baseline and flags a baseline responder that later originates the same OT protocol. |
| `plc_rtu_peer_change` | `conn.log` | authoritative controller assets, `plc_rtu_peer_change_policy` | Flags post-baseline OT peers involving authoritative PLC/RTU/controller/IED assets. Observed communication is baseline evidence only; suppression requires explicit `allowed_pairs`. |
| `engineering_workstation_control_burst` | Modbus/DNP3/S7/CIP protocol logs | authoritative engineering-workstation assets, Control Authorization, `engineering_control_burst_policy` | Flags concentrated write/programming activity even when individual paths are authorized. Authorization is reported as context and does not automatically suppress a behavior burst. |

All five IDs are part of `ALL_DETECTION_MODULES` in the frontend, with advanced policy schemas and readiness guidance. Findings use the existing explainability drawer and include module-specific legitimate-context guidance.

Dataset 15 (`backend/regression/dataset15_runner.py`) validates all five from raw Ethernet packets through the pinned Zeek runtime rather than injecting normalized evidence. It also protects native Zeek Modbus function-name handling (`WRITE_SINGLE_REGISTER`) and the explicit ARP runtime policy used to produce `arp.log`.

## Wave 2: network and OT behavior detectors

- `dns_source_drift`: trusted DNS infrastructure plus post-baseline resolver change detection.
- `ntp_source_drift`: trusted NTP infrastructure plus post-baseline time-source change detection.
- `arp_l2_reconnaissance`: rapid ARP probing across many distinct IPv4 targets.
- `unexpected_multicast_behavior`: OT-originated multicast to groups outside explicit allowed-group policy.
- `tcp_reset_abort_surge`: reset/rejected/aborted TCP-session bursts against a destination.

Observed DNS/NTP servers or multicast groups never become trusted or allowed merely because they were seen. Dataset 16 (`backend.regression.dataset16_runner`) provides packet-level Zeek validation for all five and freezes the `zeek_state` integration contract used by `tcp_reset_abort_surge`.

## Wave 3: behavioral and timing detectors

- `encrypted_session_fingerprint_change`: learns a TLS endpoint-pair fingerprint baseline and flags post-baseline fingerprint changes.
- `remote_access_session_anomaly`: learns remote-access targets and flags post-baseline target fan-out from management sources.
- `service_disappearance_replacement`: flags an OT endpoint whose baseline service disappears while a different service appears.
- `polling_cadence_disruption`: flags material post-baseline shifts in an established polling interval.
- `controller_communication_jitter`: flags materially increased timing variance in controller communications.

Observed traffic does not create trusted fingerprints, remote-access authorization, expected services, or timing policy. Focused coverage lives in `backend/tests/test_wave3_detection_modules.py` and `wave3_detector_acceptance_runner`; Dataset 17 validates all five from raw packets through Zeek.
