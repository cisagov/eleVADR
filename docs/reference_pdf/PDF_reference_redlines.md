# eleVADR detection module reference: suggested redlines

Source: `eleVADR_detection_module_reference_updated.pdf`. The PDF is generated output, so apply these to whatever produces it. Items marked *(code fixed)* have a matching change in `eleVADR_changes.zip`.

## Front matter ("Bottom line" paragraph)

Replace "all 75 modules below are accurate ... 73 of the 75 are possible outright" with:

> The 75 modules below are described against what the detector code reads and what Zeek can produce. "73 of 75" is a feasibility count across possible telemetry configurations, not a measured detection rate or deployment coverage. Effective coverage depends on the site, capture placement, loaded Zeek packages and policies, and the fields actually present. Modules 32 and 62 are disabled by default because stock Zeek provides no evidence for them. A captured control request establishes an attempt; controller records are needed to establish its outcome or physical effect.

## Module 18 (Engineering workstation control burst) and 48 (PLC logic/firmware) *(code fixed)*

Inputs: add `cip.log` (ICSNPP-ENIP) as a source alongside `enip.log`. Add to Limitations:
> CIP service detail comes from cip.log. enip.log alone carries session/registration metadata and usually lacks CIP service fields, so EtherNet/IP coverage is limited without cip.log. Response rows (`is_orig = F`) are ignored.

## Module 24 (ICCP/TASE.2) and 46 (OT protocol outside control segments)

Replace "GOOSE/Sampled Values are L2 multicast, non-IP traffic and are invisible to an IP-oriented Zeek sensor" with:
> eleVADR credits the IP protocols that Zeek captures and decodes, including MMS where configured. GOOSE and Sampled Values are Layer 2 and not covered by eleVADR's parser. A separate Zeek plugin can produce `goose.log`, but eleVADR does not consume it. The listed `iec61850.log` input does not establish GOOSE or Sampled Values coverage. Also change the tier-table row "Not obtainable from Zeek" to "Not consumed by eleVADR's parser".

## Module 34 (LDAP) *(code fixed)*

The PDF already says `ldap_bind.log` doesn't exist. Drop it from Inputs, and add:
> In Zeek 9.0.0 the bind mechanism is in `ldap.log` `opcode` ("bind simple", "bind SASL") and `object` is the bind DN; eleVADR derives simple and anonymous binds from them. Treat port 389 without affirmative TLS evidence as ambiguous, because StartTLS can upgrade that connection. Cross-segment LDAP is assessed separately from bind mechanism and encryption state.

## Module 35 (LLMNR/NBT-NS/mDNS) *(code and metadata text fixed)*

Replace the NBT-NS sentence with:
> LLMNR, mDNS and NBT-NS (UDP/137) are handled by Zeek's DNS analyzer and land in dns.log on stock Zeek. Responder attribution and corroboration still depend on the actual records.

## Module 36 (NetBIOS) *(code fixed: display name)*

Retitle "NetBIOS Exposure" (ID `netbios_smbv1_exposure` unchanged). Keep the existing note that SMBv1 detection was removed.

## Modules 44, 66, 67, 74 (TLS)

Add: "Certificate findings require an attributable certificate joined to a TLS session; the PDF's 'either log' input wording applies to handshake checks only. Cipher and version stay visible when a TLS 1.3 certificate is encrypted. Encrypted Client Hello can hide the intended name. An untrusted-CA verdict needs trust context."

## Modules 25 and 54

- 25: ICMP uses flow-level byte values or a per-flow mean as a size proxy, so uniformity is measured across those values and says nothing about individual packets.
- 54: Zeek's `client_protocol` records an offered ALPN value. QUIC alone does not establish HTTP/3.

## Modules 01, 02, 06, 73 *(73 code fixed)*

- 01/02: the bundled runtime script provides `arp.log`. Externally supplied Zeek logs may lack it.
- 06: regular SMTP logs lack SMTP AUTH credentials. FTP and HTTP password capture options are passed by the runtime. Treat retained PCAPs and raw logs as sensitive.
- 73: the runtime now loads `policy/protocols/conn/vlan-logging`. Capture equipment may still strip tags.

## Modules 05, 55, 59, 70

- 05: Zeek's SSH authentication result is inferred from packet sizes.
- 55: stock RDP reports the server-selected security protocol for the observed session. Server-wide NLA policy needs separate evidence.
- 59: detailed S7 upload/download and S7comm-Plus data are in separate logs that eleVADR doesn't parse. A classic S7 command remains visible in `s7comm.log`.
- 70: `conn.log` MAC fields depend on MAC logging, so inventory reconciliation may be IP-only without ARP or DHCP fields.

## Value ratings (optional new column)

Add a Value column (High / Conditional / Triage / Unavailable on stock) using the coworker's table: 20 High, 38 Conditional, 15 Triage, 2 Unavailable.
