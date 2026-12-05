"""Apply the 2026-12-04 redlines to the extracted module data -> module_reference_data.json"""
import json
mods=json.load(open("/tmp/build/mods.json"))
M={m["num"]:m for m in mods}
def rep(n,where,old,new,idx=None):
    m=M[n]
    lst=m[where]
    hits=[i for i,t in enumerate(lst) if old in t and (idx is None or i==idx)]
    assert len(hits)==1,(n,where,old[:50],hits)
    lst[hits[0]]=lst[hits[0]].replace(old,new)
def add_box(n,text,after=0):   # insert a tan paragraph after the first limitation paragraph
    M[n]["boxes"].insert(after+1,text)
def append(n,text,i=0): M[n]["boxes"][i]=M[n]["boxes"][i].rstrip()+" "+text

GOOSE_NEW="eleVADR credits the IP protocols that Zeek captures and decodes, including MMS where configured. GOOSE and Sampled Values are Layer 2 and are not consumed by eleVADR's parser; a separate Zeek plugin can write goose.log, but eleVADR does not read it. The listed iec61850.log input does not establish GOOSE or Sampled Values coverage."
# --- 1, 2
for n in (1,2):
    append(n,"The bundled eleVADR PCAP runtime ships an ARP logging script; externally supplied Zeek logs may lack arp.log.")
# --- 5
append(5,"Zeek's SSH authentication outcomes are inferred from packet sizes. Repeated connection failures and generic HTTP status codes support weaker claims; correlate with identity logs.")
# --- 6
append(6,"Standard SMTP logs lack SMTP AUTH credential fields (enriched SMTP input is needed). The eleVADR runtime passes FTP and HTTP password-capture options. Treat retained PCAPs and raw credential-bearing logs as sensitive even though findings redact passwords.")
# --- 18, 48 (cip.log)
for n in (18,48):
    M[n]["plain"][0]=M[n]["plain"][0].replace("enip.log","enip.log, cip.log"); assert "cip.log" in M[n]["plain"][0]
    M[n]["boxes"][0]=("CIP service detail (writes, program/firmware services) comes from cip.log (ICSNPP-ENIP). enip.log alone carries session/registration metadata and usually lacks CIP service fields, so EtherNet/IP coverage is limited without cip.log. cip.log response rows (is_orig = F) are ignored. For DNP3, S7comm, and Modbus, verify that the selected log carries the operation fields each check needs. Non-base/extension logs.")
    M[n]["boxes"][1]=M[n]["boxes"][1].rstrip()+" | cip.log — ICSNPP package required: Requires the ICSNPP-ENIP package (zkg install icsnpp-enip), which writes cip.log alongside enip.log. Not present in stock Zeek."
append(59,"The S7comm parser emits detailed upload/download and S7comm-Plus data in separate logs that eleVADR does not consume; a classic S7 command remains observable in s7comm.log. Controller logs establish completion and effect.")
# --- 24
rep(24,"boxes","IEC 61850 GOOSE/Sampled Values are L2 multicast, non-IP traffic and are invisible to an IP-oriented Zeek sensor; only MMS-over-TCP is covered here.",GOOSE_NEW,0)
rep(24,"boxes","Covers MMS-over-TCP only; IEC 61850 GOOSE/Sampled Values are L2 multicast, non-IP traffic and are not obtainable from any Zeek log.","Covers MMS-over-TCP only; GOOSE/Sampled Values are Layer 2 and are not consumed by eleVADR's parser.",1)
# --- 25
append(25,"The module uses flow-level byte values or a per-flow mean as a size proxy, so reported uniformity is measured across those values, not individual packet sizes or transferred content.")
# --- 34
rep(34,"plain","ldap.log, ldap_bind.log, ldap_search.log","ldap.log, ldap_search.log")
M[34]["boxes"][0]=("In Zeek 9.0.0 the bind mechanism is recorded in ldap.log: the opcode field carries \"bind simple\" or \"bind SASL\" and object is the bind DN. eleVADR derives simple and anonymous binds from those fields. Treat port 389 without affirmative TLS evidence as ambiguous, because StartTLS can upgrade the connection. Cross-segment LDAP, bind mechanism, and encryption state are assessed as separate checks.")
rep(34,"boxes","Does not exist as a Zeek log. Bind mechanism/result is carried in ldap.log, not a separate ldap_bind.log.","Does not exist as a Zeek log and is not an input to this module. Bind mechanism/result is carried in ldap.log.",1)
# --- 35
rep(35,"boxes","LLMNR and mDNS land in dns.log on stock Zeek; NBT-NS is not a DNS protocol and stock Zeek's DNS analyzer does not parse it, so NBT-NS detection here depends on a non-stock pipeline writing NBT-NS records into dns.log.","LLMNR, mDNS and NBT-NS (UDP/137) are all handled by Zeek's DNS analyzer and land in dns.log on stock Zeek. Responder attribution and corroboration still depend on the actual records.")
# --- 36
M[36]["title"]="NetBIOS Exposure"
append(36,"The module has no SMBv1 identification; its scope is boundary-crossing or public NetBIOS-port traffic.")
# --- TLS
for n in (44,67):
    rep(n,"plain","Inputs: one of: ssl.log, x509.log.","Inputs: ssl.log and x509.log (both required; certificate findings need ssl.log joined to x509.log).")
append(44,"Certificate findings require an attributable certificate joined to a TLS session; x509.log alone cannot identify the serving host. Cipher and version remain visible when a TLS 1.3 certificate is encrypted. Apply local PKI policy.")
append(67,"A mismatch requires a visible name and a reliably linked certificate. Encrypted Client Hello can limit visibility into the intended name. Reuse can be ordinary for wildcard certificates, load balancers, and shared hosting.")
append(66,"Certificate checks (expiry, key strength, name) need ssl.log joined to x509.log; name and trust judgments depend on the expected name, chain, local policy, and observation date. An untrusted-CA verdict requires trust context.")
append(74,"Each check requires its own field (version and cipher from ssl.log, signature algorithm from x509.log), and a sample establishes only what was negotiated or presented.")
# --- 46
rep(46,"boxes","IEC 61850 GOOSE/Sampled Values are L2 multicast, non-IP traffic and are invisible to an IP-oriented Zeek sensor; only MMS-over-TCP is covered here.",GOOSE_NEW,0)
rep(46,"boxes","Covers MMS-over-TCP only; IEC 61850 GOOSE/Sampled Values are L2 multicast, non-IP traffic and are not obtainable from any Zeek log.","Covers MMS-over-TCP only; GOOSE/Sampled Values are Layer 2 and are not consumed by eleVADR's parser.",1)
rep(46,"boxes","iec61850.log — Not obtainable from Zeek: Not obtainable from any Zeek log. GOOSE/Sampled Values are L2 multicast, non-IP traffic invisible to an IP-oriented Zeek sensor.","iec61850.log — Not consumed by eleVADR: GOOSE/Sampled Values are Layer 2 and are not consumed by eleVADR's parser, so this input does not establish their coverage.",1)
append(46,"Port-only attribution is weaker than decoded protocol evidence.")
# --- 54
append(54,"Zeek's client_protocol records an offered ALPN value; the module applies a combined QUIC/HTTP/3 label to recognized QUIC, so reserve an HTTP/3 application claim for stronger evidence.")
# --- 55
append(55,"Stock RDP can report the server-selected security protocol for the observed session; a server-wide NLA policy claim requires separate policy evidence.")
# --- 70
append(70,"The stock conn.log MAC fields depend on MAC logging; without on-segment ARP or suitable DHCP fields, inventory reconciliation may have only IPs. Corroborate DHCP leases, MACs, and ownership before attributing a device to an unauthorized actor.")
# --- 73
M[73]["boxes"][0]=("The eleVADR PCAP runtime now loads policy/protocols/conn/vlan-logging, which adds vlan and inner_vlan to conn.log; externally supplied Zeek logs must do the same. Verify those fields in actual output. SPAN/tap equipment may strip 802.1Q tags before capture, which makes tag-based detection impossible regardless of the logging policy. Q-in-Q can be legitimate, and double tagging alone is not evidence of a successful boundary crossing.")
rep(73,"boxes","Requires a non-default Zeek policy script to be loaded (e.g. redef'ing vlan-logging.zeek) before the needed fields appear in the log.","Requires the vlan-logging policy script (loaded by the eleVADR PCAP runtime) before the needed fields appear in the log.",1)
append(26,"Stock Zeek dnp3.log records the response's internal indications as a numeric 16-bit bitmask (IIN1 in the high byte, IIN2 in the low byte), and eleVADR decodes it. Only error and trouble bits count (device trouble, local control, configuration corrupt, already executing, event buffer overflow, parameter error, object unknown, function not supported); class-event, need-time, broadcast and restart bits do not. A DNP3 request with no logged response carries no IIN evidence. Maintenance, faults, and rejected requests can all raise error rates.")
append(27,'DNP3 detection reads the stock dnp3.log fc_request name (WRITE, SELECT, OPERATE, DIRECT_OPERATE, DIRECT_OPERATE_NR). A matching request establishes an attempt; the fc_reply and iin fields of the same row, or controller records, are needed to establish its outcome. Stock Zeek writes a DNP3 row when the response arrives, so its timestamp is the response time.')
append(42,'When both endpoints of a pair are OT assets and both went silent, the two mirrored findings describe one outage and are merged into a single finding that lists both hosts.')
append(58,'When unexpected_dhcp_server reports the same server, this module\'s "DHCP server activity from unexpected host" finding is merged into that finding (see its also_reported_by metadata) instead of being reported twice. The static-segment and competing-offer findings remain.')
append(68,'This finding absorbs rogue_dhcp_static_ot\'s duplicate "unexpected server" finding for the same server; the affected clients and the merged evidence are carried in devices and also_reported_by.')
json.dump(mods,open("/tmp/build/out/module_reference_data.json","w"),indent=1,ensure_ascii=False)
print("ok")
