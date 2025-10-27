=========================================================
Thirdeye Threat Management Model (TTMM) - Beta version
======================================================

Purpose
-------

TTMM is a threat-led, risk-based framework designed to help SOCs, CISOs, and MSPs visualise their current security posture
in a simple, business-friendly way.

It focuses on:

- **Clarity**: Translate technical incidents into clear categories.
- **Consistency**: Use a unified taxonomy across people, process, and technology.
- **Confidence**: Show leadership where risks are high, amber, or green not just numbers.

The current version is a **lightweight app** for local use. It can be run offline and demonstrates how a live CISO dashboard could look.

---

Current Features
----------------

✓ Dashboard view
✓ Threat register with filters and CSV export
✓ Auto-generated Framework ID based on threat category
✓ Severity and RAG indicators (Critical/High/Medium/Low + Red/Amber/Green)
✓ Pop-up details with 5W model (What, Why, Who, etc.)
✓ MSP multi-tenant preview (Clients Overview with pagination)
✓ Light theme and responsive layout

---

Future Enhancements
-------------------

• Integration with full MITRE ATT&CK JSON (Techniques, Groups, Mitigations)
• Local data persistence (SQLite or API backend)
• Automated risk materiality (APRA/SOCI threshold assessment)
• Printable and scheduled reports for 7/30/90 days
• TCI (Threat Confidence Index) calculation
• SOCTane summarisation module (“Why this matters” insights)
• Authentication, role separation (Analyst / CISO / MSP)

Glossary
--------

**Framework ID** -  A unique identifier auto-generated per threat category.
  Example: `TI-VULN-2025-03` = Thirdeye Intel, Vulnerability Exploitation, 3rd record in 2025.

**Threat Category** - The broad class of the threat (e.g. Phishing, BEC, Insider, Vulnerability).
**Failure Type** - Root cause across human, control, process, or governance aspects.
**NIST Function** - Reference to Identify, Protect, Detect, Respond, or Recover.
**Technique** - Specific MITRE or ATT&CK4Fraud technique used.
**Threat Group** - Associated threat actor or campaign name.
**Mitigation** -  Preventive or detective control (from MITRE mitigations).
**Severity** - Operational impact level (Critical, High, Medium, Low).
**RAG** - Risk colour coding (Red, Amber, Green).
**5W Model** -
   • What Happened
   • Why It Happened
   • Why That Way
   • Who Did It
   • What We Did

**MSP View** - Each client shows its active, high/critical, and overall risk at a glance.
**Export CSV** - Saves the filtered dataset for reporting or metrics dashboards.

---

My Vision
---------

TTMM aims to give every SOC leader and service provider a simple way to tell their story:
where they stand, where they’re strong, and what needs attention - without drowning in data.
