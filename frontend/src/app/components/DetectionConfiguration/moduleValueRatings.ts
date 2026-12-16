/**
 * Value ratings for the detection modules (engineering judgment, assessment date 2026-12-02).
 * Source of truth: docs/reference_pdf/module_reference_data.json. These describe the defensible outcome a
 * module's evidence can support; they are not measured field performance or coverage.
 */

export type ModuleValueRating =
  | "High"
  | "Conditional"
  | "Triage"
  | "Unavailable on stock";

export interface ModuleValue {
  rating: ModuleValueRating;
  note: string;
}

export const MODULE_VALUE_RATINGS: Record<string, ModuleValue> = {
  arp_ip_mac_identity_change: {
    rating: "Conditional",
    note: "An observed mapping changed or conflicts with inventory. Needs on-segment ARP, current bindings, and allowance for failover or hardware replacement.",
  },
  arp_l2_reconnaissance: {
    rating: "Triage",
    note: "One device queried many Layer 2 targets. Correlate with inventory tools and normal discovery.",
  },
  bacnet_discovery_anomalies: {
    rating: "Conditional",
    note: "Parsed discovery crossed an unexpected segment or exceeded a site-specific rate. Needs BACnet fields, BAS segmentation, and a commissioning baseline.",
  },
  beaconing_c2_communication: {
    rating: "Triage",
    note: "Repeated connections exhibit regular timing. Heartbeats, polling, and management agents can produce it.",
  },
  brute_force_authentication: {
    rating: "Conditional",
    note: "Repeated protocol-level authentication failures where explicit result fields exist. Connection failures and generic HTTP status codes support weaker claims. Correlate with identity logs.",
  },
  cleartext_credentials: {
    rating: "High",
    note: "Explicit credential fields in visible FTP or HTTP Basic, or enriched SMTP, document exposure. Standard SMTP and encrypted application traffic have narrower visibility.",
  },
  codesys_runtime_exposure: {
    rating: "Conditional",
    note: "An observed path to a known controller and a runtime service label is useful. A default port produces a candidate for verification.",
  },
  control_system_enterprise_non_dmz: {
    rating: "High",
    note: "An observed endpoint pair conflicts with approved zone policy. Confirm actual routing or firewall traversal separately if the decision depends on it.",
  },
  controller_communication_jitter: {
    rating: "Conditional",
    note: "Timing variability increased relative to a representative baseline. Persistent sessions need message timestamps for within-session jitter.",
  },
  cross_purdue_level_traffic: {
    rating: "High",
    note: "Observed communications cross a prohibited relationship given verified level assignments and approved intermediaries.",
  },
  database_service_exposed: {
    rating: "Conditional",
    note: "Observed cross-boundary attempts or sessions to a probable database. Use service evidence and session state before calling it reachable.",
  },
  deprecated_insecure_services_protocols: {
    rating: "Conditional",
    note: "Recognized legacy/plaintext protocol activity supports remediation. Port-only results are candidates, and Telnet credential evidence needs separate telemetry.",
  },
  deprecated_vpn_protocol: {
    rating: "Conditional",
    note: "PPTP is stronger with paired evidence. L2TP without observed IPsec evidence can reflect incomplete visibility or correlation.",
  },
  dns_source_drift: {
    rating: "High",
    note: "A visible query to a resolver outside authoritative policy supports review. Baseline-only changes can be caused by failover or reconfiguration.",
  },
  dns_tunneling_exfiltration: {
    rating: "Triage",
    note: "Unusual DNS naming or query behavior. Vendor telemetry, security products, and misconfiguration can look similar. Confirm intent or data transfer separately.",
  },
  encrypted_session_fingerprint_change: {
    rating: "Triage",
    note: "Visible TLS features changed for a pair. Software updates and TLS termination can cause drift. JA3-specific comparisons need enriched fields.",
  },
  engineering_tools_cleartext: {
    rating: "Conditional",
    note: "FTP/TFTP transfer activity can be shown with protocol evidence. Firmware or configuration identity inferred from name or type remains a lead.",
  },
  engineering_workstation_control_burst: {
    rating: "Conditional",
    note: "A known engineering workstation generated a burst of decoded control operations. Match it to approved work and verify operation-level ENIP fields.",
  },
  enip_cip_write_session_abuses: {
    rating: "Conditional",
    note: "Decoded CIP operations or session-opening patterns are reviewable. Distinguish requests, policy deviations, volume, and confirmed controller outcomes.",
  },
  excessive_broadcast_multicast_ot: {
    rating: "Conditional",
    note: "Measured traffic deviated from site expectations. Packet counts and flow counts answer different questions. Capture placement limits both.",
  },
  file_extraction_sensitive_types: {
    rating: "Triage",
    note: "Observed file metadata indicates a type and possible boundary crossing. MIME type gives a screening clue about sensitivity.",
  },
  high_fan_in_out: {
    rating: "Triage",
    note: "A connection pattern changed. Pollers, scanners, updates, failover, and new shared services can explain the shape.",
  },
  http_user_agent_anomalies: {
    rating: "Triage",
    note: "A visible HTTP client identifier is rare, absent, or script-like. Proxies and automation are common benign explanations.",
  },
  iccp_tase2_detected: {
    rating: "Conditional",
    note: "Useful protocol inventory with an explicit ICCP label or corroborating protocol details. MMS or ISO-on-TCP alone may be another application.",
  },
  icmp_data_channel: {
    rating: "Triage",
    note: "Volume and timing patterns can justify review. Flow aggregates and size proxies reveal neither individual packet size distributions nor transferred content.",
  },
  ics_protocol_error_spike: {
    rating: "Conditional",
    note: "Parsed error responses can support an operations investigation when the required status fields exist. Maintenance, faults, and rejected requests can all raise rates.",
  },
  ics_write_operations: {
    rating: "High",
    note: "A decoded write or control request violated reviewed source/destination or function policy. Confirm execution and state change separately.",
  },
  internet_exposed_ics: {
    rating: "High",
    note: "Strong evidence for a visible successful or responding session involving a confirmed OT asset and public peer. Identify direction and separate attempts, observed reachability, and administrative access.",
  },
  ipv6_traffic_ot: {
    rating: "High",
    note: "Visible IPv6 violates explicit segment policy. Review expected link-local or multicast behavior under that policy.",
  },
  irc_traffic_detected: {
    rating: "Conditional",
    note: "Service identification can document observed IRC. Port alone is suggestive, and IRC use alone establishes no malicious activity.",
  },
  ja3_fingerprint_outliers: {
    rating: "Triage",
    note: "A fingerprint is uncommon for the segment. Needs the extension fields and stable peer groups. Software and proxy changes can explain rarity.",
  },
  kerberos_asrep_roastable_accounts: {
    rating: "Unavailable on stock",
    note: "Needs an explicit pre-authentication field from a verified source. Review directory configuration for account posture. A capture can speak only to exchanges observed.",
  },
  large_outbound_http_uploads: {
    rating: "Conditional",
    note: "A visible request to an unapproved destination had a large body or a large flow-byte proxy. The latter is broader than request-body size. HTTPS payloads generally remain opaque.",
  },
  ldap_cleartext_anonymous_cross_segment: {
    rating: "Conditional",
    note: "Cross-zone LDAP may be actionable from corroborated service evidence. Mechanism and encryption checks need mapped bind and TLS evidence.",
  },
  llmnr_nbtns_mdns_poisoning_signals: {
    rating: "Triage",
    note: "Visible responder or volume anomalies warrant review. Stock Zeek can supply NBT-NS records. The alerts still depend on reliable responder attribution and corroboration.",
  },
  netbios_smbv1_exposure: {
    rating: "Conditional",
    note: "Actual scope is cross-boundary or public NetBIOS-port traffic. The module has no SMBv1 identification.",
  },
  new_ot_conversation_pair: {
    rating: "Conditional",
    note: "A pair first appeared after the sampled baseline. A baseline missing infrequent workflows will flag known relationships.",
  },
  new_service_emergence_ot: {
    rating: "Conditional",
    note: "A service or port newly appeared in the observation window. Confirm service identity and check patch or commissioning records.",
  },
  niagara_fox_detected: {
    rating: "Conditional",
    note: "Useful inventory lead when corroborated by asset or service data. Default ports and generic TLS provide weaker identification.",
  },
  ntp_internet_multi_dest_ot: {
    rating: "High",
    note: "Parsed NTP to multiple public peers supports an architecture review when allowed public servers and pool behavior are documented.",
  },
  ntp_source_drift: {
    rating: "High",
    note: "A visible time source conflicts with explicit trust policy. Baseline drift alone may be failover and overlaps with 40.",
  },
  ot_asset_gone_silent: {
    rating: "Conditional",
    note: "Expected traffic disappeared from a healthy capture. Verify visibility and coverage for a sufficient elapsed interval before attributing it to an asset outage.",
  },
  ot_external_dns_resolver: {
    rating: "High",
    note: "A parsed DNS exchange went to a resolver outside the approved boundary. Encrypted DNS may require separate resolver or endpoint evidence.",
  },
  ot_management_certificate_risk: {
    rating: "Conditional",
    note: "Visible certificate lifetime and issuer can support a policy check. Bind the certificate to the managed endpoint and apply local PKI policy.",
  },
  ot_outbound_internet_any_protocol: {
    rating: "High",
    note: "Observed outbound traffic from an identified OT asset to a public destination. Confirm session state and approved egress purpose.",
  },
  ot_protocol_exposure: {
    rating: "High",
    note: "A decoded or reliably identified industrial protocol crossed the defined boundary. Port-only attribution is weaker and GOOSE/Sampled Values are outside the reviewed pipeline.",
  },
  ot_protocol_role_reversal: {
    rating: "Conditional",
    note: "A stable responder began initiating a recognized protocol. Verify roles and rule out peer redundancy or reconnect behavior.",
  },
  plc_program_logic_firmware_update: {
    rating: "Conditional",
    note: "Specific decoded operations can show programming-related activity. Distinguish downloads, uploads, file operations, restarts, and verified installation. CIP service detail requires cip.log.",
  },
  plc_rtu_peer_change: {
    rating: "Conditional",
    note: "An identified controller acquired a newly observed peer. Needs authoritative equipment roles and a baseline that includes maintenance and failover.",
  },
  polling_cadence_disruption: {
    rating: "Conditional",
    note: "A measured polling interval shifted. Persistent sessions need message-level timestamps. Treat shared evidence with 09 and 42 as one incident lead.",
  },
  port_host_scanning: {
    rating: "Triage",
    note: "Rapid fan-out of attempts supports review of scanner identity and schedule. An approved discovery run can produce the same pattern.",
  },
  protocol_unexpected_high_risk_port: {
    rating: "Triage",
    note: "A recognized protocol on an unexpected port is useful inventory evidence. A port with a historical association is a weaker signal about application or intent.",
  },
  public_to_public_traffic: {
    rating: "Conditional",
    note: "Traffic conflicts with an explicitly internal-only capture expectation. Check legitimate public address space, NAT placement, and mirror scope.",
  },
  quic_ot_segments: {
    rating: "Conditional",
    note: "Parsed QUIC in a classified zone is useful. UDP/443 alone is a lead, and QUIC alone does not establish HTTP/3.",
  },
  rdp_nla_disabled: {
    rating: "High",
    note: "An explicit negotiated security mode can establish that the observed session did not use NLA. A server-wide policy claim requires policy evidence.",
  },
  remote_access_session_anomaly: {
    rating: "Conditional",
    note: "Approved remote-access sources contacted unusual OT targets relative to baseline. Shared gateways need session or identity records for user attribution.",
  },
  remote_access_tool_exposure: {
    rating: "Conditional",
    note: "Parsed VNC or reliable recognition can establish use. Port labels are especially weak for tools sharing encrypted web infrastructure.",
  },
  rogue_dhcp_static_ot: {
    rating: "High",
    note: "Visible DHCP traffic on a DHCP-prohibited segment, or offers from an unapproved server, can establish an actionable policy exception. Account for relays and HA.",
  },
  s7comm_unauthorized_write_stop: {
    rating: "High",
    note: "Applicable parser fields can establish an observed command and whether its path was approved. Controller logs establish completion and effect.",
  },
  service_disappearance_replacement: {
    rating: "Conditional",
    note: "One observed service vanished as another appeared. Confirm capture continuity, service identity, and maintenance or replacement records.",
  },
  smb_admin_share_access: {
    rating: "Conditional",
    note: "An explicit share mapping can establish access activity. Correlate repeated events with host logs to distinguish administration and lateral movement.",
  },
  smb_signing_disabled_ntlmv1: {
    rating: "Unavailable on stock",
    note: "Needs explicit, trustworthy signing or authentication-version evidence. Scope the result separately to observed session behavior and configured policy.",
  },
  snmp_write_ot_devices: {
    rating: "High",
    note: "Explicit SET request evidence is actionable against asset and management policy. A known community match alone establishes neither a SET nor write permission.",
  },
  socks_open_proxy_behavior: {
    rating: "Conditional",
    note: "An explicit exchange shows observed proxy use. Calling it publicly open or unauthenticated requires corroboration.",
  },
  tcp_reset_abort_surge: {
    rating: "Triage",
    note: "Concentrated failures are useful for diagnosing instability. They may come from service restarts, firewall actions, or client behavior.",
  },
  tls_certificate_anomalies: {
    rating: "Conditional",
    note: "Visible certificate fields permit checks such as expiry and key strength. Name and trust judgments depend on the expected name, chain, policy, and observation date.",
  },
  tls_sni_certificate_reuse: {
    rating: "Conditional",
    note: "A mismatch requires a visible name and a reliably linked certificate. Reuse can be ordinary for wildcard certificates, load balancers, and shared hosting.",
  },
  unexpected_dhcp_server: {
    rating: "High",
    note: "An observed server reply conflicts with authoritative DHCP inventory. Reconcile with 58 and account for relay and failover topology.",
  },
  unexpected_multicast_behavior: {
    rating: "High",
    note: "A visible OT multicast flow violated approved group policy. Validate legitimate multicast subscriptions and ensure the relevant segment was captured.",
  },
  unknown_rogue_devices: {
    rating: "High",
    note: "An observed local identifier did not match the supplied inventory. Corroborate DHCP leases, MACs, and ownership before attributing it to an unauthorized device.",
  },
  unusual_outbound_data_volume: {
    rating: "Triage",
    note: "Flow counts establish observed byte volume and direction. Backups, historian replication, and updates can dominate. Payload and intent require other evidence.",
  },
  upnp_ssdp_igd_port_mapping: {
    rating: "Conditional",
    note: "SSDP discovery and an explicit IGD mapping action are different observations. Claim mapping only with fields that describe the operation, and independently verify whether exposure resulted.",
  },
  vlan_tag_mismatch_double_tag: {
    rating: "Conditional",
    note: "Captured VLAN tags can contradict port/segment policy. Q-in-Q can be legitimate and capture gear may strip tags. Double tagging alone gives no evidence of a successful boundary crossing.",
  },
  weak_broken_tls_ssl: {
    rating: "High",
    note: "Observed weak versions, ciphers, or certificate signatures can violate an explicit policy. Each check requires its own field, and a sample establishes only what was negotiated or presented.",
  },
  weird_protocol_violations: {
    rating: "Triage",
    note: "Parser anomalies can point to malformed traffic or collection problems. Check checksum offload, truncation, loss, and known equipment behavior before attributing cause.",
  },
};

export function moduleValue(moduleId: string): ModuleValue | undefined {
  return MODULE_VALUE_RATINGS[moduleId];
}
