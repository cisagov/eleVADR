#!/usr/bin/env python3
"""Build the eleVADR Detection Module Reference PDF.

Usage:  python build_reference_pdf.py [module_reference_data.json] [output.pdf]
Requires: reportlab.  Module entries live in module_reference_data.json (edit there);
front matter and tier table are below.
"""
import json, sys
from pathlib import Path
from xml.sax.saxutils import escape
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak, KeepTogether

HERE = Path(__file__).resolve().parent
DATA = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "module_reference_data.json"
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else HERE / "eleVADR_detection_module_reference_updated.pdf"

NAVY = colors.Color(0.102, 0.227, 0.361)
TAN_BG = colors.Color(0.992, 0.953, 0.890); TAN_TX = colors.Color(0.420, 0.290, 0.055); TAN_LINE = colors.Color(0.72, 0.52, 0.12)
RED_BG = colors.Color(0.992, 0.910, 0.910); RED_TX = colors.Color(0.55, 0.10, 0.10)
GREY = colors.Color(0.267, 0.267, 0.267); BORDER = colors.Color(0.78, 0.78, 0.78)
ZEBRA = colors.Color(0.925, 0.949, 0.976)

def S(name, **kw):
    d = dict(fontName="Helvetica", fontSize=7.6, leading=10); d.update(kw)
    return ParagraphStyle(name, **d)
body = S("body", spaceAfter=3)
title = ParagraphStyle("title", fontName="Helvetica-Bold", fontSize=9.5, leading=11.5, textColor=NAVY)
mid = ParagraphStyle("mid", fontName="Courier", fontSize=7, leading=9, textColor=GREY, spaceAfter=2)
tan = S("tan", textColor=TAN_TX); red = S("red", textColor=RED_TX)
h1 = ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=18, leading=20, textColor=NAVY)
h2 = ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=12, leading=15, textColor=NAVY, spaceBefore=10, spaceAfter=5)
sub = S("sub", fontSize=9, leading=11, textColor=GREY, spaceAfter=8)
intro = S("intro", fontSize=7.6, leading=10.5, spaceAfter=7)
cell = S("cell", fontSize=7, leading=9); cellh = ParagraphStyle("cellh", fontName="Helvetica-Bold", fontSize=7, leading=9, textColor=colors.white)
foot = ParagraphStyle("foot", fontName="Helvetica", fontSize=7, leading=9, textColor=GREY)

VALUE_COLORS = {"High": "#1e6b3a", "Conditional": "#1a4f8c", "Triage": "#8a5a00", "Unavailable on stock": "#8c1a1a"}
LEGEND = [
 ("High", "Can produce a defensible, actionable finding about an observed event or policy mismatch when the stated evidence and context are present. Some of these checks apply only to particular sites or protocols."),
 ("Conditional", "Useful after a substantial dependency is satisfied, such as a representative baseline, service confirmation, a working analyzer or schema, or reliable observation of the relevant traffic. A fallback may establish a narrower fact."),
 ("Triage", "Can identify a lead worth investigating. The signal alone usually leaves the cause or security interpretation uncertain."),
 ("Unavailable on stock", "Disabled by default in eleVADR. The named claim requires explicit evidence beyond the stock Zeek logs used by the module."),
]

def bold_prefix(text):
    """Bold the leading label ('Inputs:', 'Detection:', 'Non-default Zeek requirement:', 'DISABLED BY DEFAULT in eleVADR:')."""
    for lab in ("Inputs:", "Detection:", "Non-default Zeek requirement:", "DISABLED BY DEFAULT in eleVADR:"):
        if text.startswith(lab):
            return f"<b>{escape(lab)}</b>{escape(text[len(lab):])}"
    return escape(text)

FRONT = [
 ("<b>Important:</b> Zeek is the network telemetry engine; it generally does not issue the eleVADR finding itself. Zeek protocol analyzers turn packets into structured logs. eleVADR normalizes those logs into an AnalysisContext, combines them with the Detection Context (assets, segments, trusted infrastructure, authorization and allowlists), then each detector applies its rule. Observed Zeek traffic is evidence only — it does not create authorization or policy."),
 ("<b>Bottom line:</b> the 75 modules below are described against what the detector code reads and what Zeek can produce. \"73 of 75\" is a <b>feasibility</b> count across possible telemetry configurations (some only with the extra packages, scripts, or Zeek versions called out below), not a measured detection rate or deployment-wide coverage. Effective coverage is site-, capture-, feature-, and configuration-specific: an enabled module can have no applicable traffic, lack its required fields, or evaluate only a narrower fallback. Two modules (<b>kerberos_asrep_roastable_accounts</b>, <b>smb_signing_disabled_ntlmv1</b>) are <font color='#8c1a1a'><b>not possible from any stock Zeek log</b></font> and are therefore <b>disabled by default</b> — flagged in red below — so a run never silently claims coverage it cannot deliver. A captured control request establishes an attempt; controller records are needed to establish its outcome or physical effect. eleVADR is a screening aid: results are indicators for the user to judge against what they expect on their network, not a security score or verdict. Users should enable any module they are even remotely concerned about, and treat activity they did not expect (for example BACnet on a network not believed to use it) as a prompt for additional review."),
 ("<b>What changed in this edition:</b> every module entry below states its actual log dependency as verified against the detector source code (not the originally documented dependency list, which in several cases referenced logs that do not exist in any Zeek distribution, such as smb.log and ldap_bind.log). Each entry also carries a <b>Limitations</b> note (tan) describing what the module cannot prove from its stated evidence, and a <b>Non-default Zeek requirement</b> note naming any log that needs an ICSNPP package, another add-on package, a custom script, or a non-default Zeek version/configuration before the module can produce findings. The 2026-12-04 revision adds a Value rating to every entry and corrects the LDAP bind-field mapping, EtherNet/IP CIP inputs (cip.log), NBT-NS and GOOSE statements, TLS session/certificate joins, and the VLAN logging requirement, and retitles module 36 to NetBIOS Exposure."),
]
TIERS = [
 ("conn.log, dns.log, http.log, ssl.log, x509.log, ftp.log, smtp.log, ssh.log, ntlm.log, kerberos.log, rdp.log, dhcp.log, ntp.log, snmp.log, weird.log, files.log, socks.log, smb_mapping.log, smb_files.log, dce_rpc.log", "Stock Zeek (default)", "Ships enabled by default; no package or script needed."),
 ("ldap.log, ldap_search.log, quic.log", "Stock Zeek (version-gated)", "Requires Zeek 6.1 or newer."),
 ("modbus.log, dnp3.log", "Stock Zeek (limited fields)", "Analyzer ships and is on by default, but only exposes baseline function-code fields; ICSNPP extension scripts add richer profiling."),
 ("smb_cmd.log", "Stock Zeek, disabled by default", "Must be explicitly enabled (SMB::logged_smb_cmds); debug-oriented, drops commands on busy streams."),
 ("enip.log, cip.log, bacnet.log, bacnet_discovery.log, s7comm.log, mms.log", "ICSNPP package required", "CISA/INL packages installed via zkg; absent from stock Zeek. cip.log (written by ICSNPP-ENIP) carries the CIP service detail that enip.log lacks."),
 ("JA3/JA3S fields in ssl.log", "Add-on package required", "Base ssl.log has no JA3 field; a separate JA3 package must be loaded."),
 ("vnc.log, tftp.log, upnp.log, upnp_igd.log, ssdp.log", "Add-on package required", "Separate Zeek packages; not shipped with stock Zeek."),
 ("arp.log, telnet credential capture, legacy login.log", "Custom script required", "No stock log exists; needs a hand-written Zeek script (eleVADR's PCAP runtime bundles one for ARP), and ARP additionally requires on-segment sensor placement."),
 ("smb.log, ldap_bind.log", "Not a real Zeek log", "These names do not exist in any Zeek distribution; do not budget for them."),
 ("IEC 61850 GOOSE / Sampled Values", "Not consumed by eleVADR", "Layer 2 multicast, non-IP traffic. A separate Zeek plugin can write goose.log, but eleVADR's parser does not read it; MMS-over-TCP is the covered IEC 61850 traffic."),
]
READING = ("<b>Reading each entry:</b> Inputs lists the Zeek logs a module hard-requires, any \"one of\" alternative set, and any log that only sharpens confidence/timing/granularity when present. Detection states what eleVADR evaluates using that evidence. A tan box appears under an entry only when the module carries a limitation or needs something beyond a stock Zeek install. A red box appears only on the two modules that are disabled by default because stock Zeek cannot supply their evidence at all. Findings from modules that observe the same underlying event (08/10 zone crossing, 14/43 DNS resolver, 40/41 NTP server, 09/42/50 OT timing, 58/68 DHCP server) carry a shared <b>event_group_key</b> in their metadata, with <b>event_group_modules</b> and <b>event_group_size</b>, so related findings can be counted and reviewed as one incident lead. Each module result in a PCAP report also carries a <b>coverage</b> block (<b>findings</b>, <b>no_findings</b> or <b>insufficient_inputs</b>, with the log row counts it saw), and the report carries a <b>coverage_summary</b>, so a module that found nothing can be told apart from one that saw no relevant traffic. Seeing no relevant traffic is expected when a module was selected for a protocol the network does not use; the user is expected to know which protocols apply and to check the list against that. <b>no_findings</b> means relevant logs were present, not that the behavior was absent.")
FOOTER = ("Source baseline: eleVADR Dataset 18 real-site validation checkpoint; 75 registered modules. This reference summarizes the detector source code and module metadata as of 2026-11-03, cross-checked against the Zeek Log-Source Validation review and a full source-code audit of every module. "
          "Revised 2026-12-04 to incorporate the detection-module value and coverage review; coverage figures are feasibility statements, not measured field performance.")

W = 254  # card width (two cards span the 508 pt frame)

def card(m):
    head = [Paragraph(f"{m['num']:02d}. {escape(m['title'])}", title), Paragraph(escape(m["id"]), mid)]
    head += [Paragraph(bold_prefix(p), body) for p in m["plain"]]
    if m.get("value"):
        col = VALUE_COLORS[m["value"]]
        head.append(Paragraph(f"<b>Value:</b> <font color='{col}'><b>{escape(m['value'])}</b></font> \u2014 {escape(m['value_note'])}", body))
    rows = [[head]]; styles = [("BOX", (0, 0), (-1, -1), 0.5, BORDER), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                               ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
    tan_paras = [b for b in m["boxes"] if not b.startswith("DISABLED BY DEFAULT")]
    red_paras = [b for b in m["boxes"] if b.startswith("DISABLED BY DEFAULT")]
    if tan_paras:
        rows.append([[Paragraph(bold_prefix(b), tan) for b in tan_paras for _ in (0,)]])
        i = len(rows) - 1
        styles += [("BACKGROUND", (0, i), (0, i), TAN_BG), ("LINEABOVE", (0, i), (0, i), 0.7, TAN_LINE)]
    if red_paras:
        rows.append([[Paragraph(bold_prefix(b), red) for b in red_paras]])
        i = len(rows) - 1
        styles += [("BACKGROUND", (0, i), (0, i), RED_BG), ("LINEABOVE", (0, i), (0, i), 0.5, colors.white)]
    # paragraph spacing inside the tan box
    for r in rows[1:]:
        for p in r[0]:
            p.style = ParagraphStyle("sp", parent=p.style, spaceAfter=6)
    t = Table(rows, colWidths=[W]); t.setStyle(TableStyle(styles))
    return t

def build():
    mods = json.load(open(DATA, encoding="utf-8"))
    doc = SimpleDocTemplate(str(OUT), pagesize=letter, leftMargin=52, rightMargin=52, topMargin=42, bottomMargin=36,
                            title="eleVADR Detection Module Reference", author="")
    f = [Paragraph("eleVADR Detection Module Reference", h1),
         Paragraph(f"Compact technical guide to the {len(mods)} detection modules, their inputs, limitations, and non-default Zeek requirements.", sub)]
    f += [Paragraph(t, intro) for t in FRONT]
    f.append(Paragraph("Zeek log-source tiers used in this reference", h2))
    data = [[Paragraph("Log(s)", cellh), Paragraph("Tier", cellh), Paragraph("What it needs", cellh)]]
    data += [[Paragraph(escape(a), cell), Paragraph(escape(b), cell), Paragraph(escape(c), cell)] for a, b, c in TIERS]
    tt = Table(data, colWidths=[200, 100, 208], repeatRows=1)
    st = [("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), 0.4, BORDER), ("VALIGN", (0, 0), (-1, -1), "TOP"),
          ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
    st += [("BACKGROUND", (0, i), (-1, i), ZEBRA) for i in range(2, len(data), 2)]
    tt.setStyle(TableStyle(st)); f += [tt, Spacer(1, 8), Paragraph(READING, intro)]
    from collections import Counter
    cnt = Counter(m.get("value") for m in mods)
    if cnt.get("High"):
        vblock = [Paragraph("Value ratings", h2)]
        vblock.append(Paragraph("Each entry carries a <b>Value</b> rating describing the defensible outcome that module's evidence can support in passive OT network review. The ratings are engineering judgments based on this reference, selected implementation and Zeek schema checks, and public documentation (assessment date 2026-12-02); no captures were replayed and no field performance was measured. The counts below summarize those judgments and are not measured coverage or success rates: " + ", ".join(f"{cnt[k]} {k}" for k in VALUE_COLORS) + ".", intro))
        rows = [[Paragraph(f"<font color='{VALUE_COLORS[k]}'><b>{escape(k)}</b></font>", cell), Paragraph(escape(t), cell)] for k, t in LEGEND]
        lt = Table(rows, colWidths=[90, 418]); lt.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, BORDER), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
        vblock.append(lt)
        f.append(KeepTogether(vblock))
    f.append(Spacer(1, 14))
    for i in range(0, len(mods), 2):
        pair = mods[i:i + 2]
        left = card(pair[0]); right = card(pair[1]) if len(pair) > 1 else ""
        row = Table([[left, right]], colWidths=[W, W]); row.setStyle(TableStyle([
            ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
            ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
        f += [KeepTogether([row]), Spacer(1, 14)]
    f += [Spacer(1, 4), Paragraph(escape(FOOTER), foot)]
    doc.build(f)
    print("wrote", OUT)

if __name__ == "__main__":
    build()
