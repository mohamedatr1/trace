"""Seed a fictional demo workspace into TRACE.

Scenario: "Operation Northwind" — a maritime-logistics OSINT investigation
with a full graph (orgs, people, domains, IPs with geo, services, certs,
phones, crypto, vulns), ~50 evidence items across every source type,
geo/timeline spread, watches + alerts, investigations and reports.

ALL PEOPLE, COMPANIES, NUMBERS AND ADDRESSES ARE FICTIONAL DEMO DATA.

Creates/logs in as:  demo@trace.local / demo-password-123
(the platform owner account, if any, is also added as workspace owner so
the demo appears in their workspace switcher; the real workspace is
never touched).

Usage (from apps/api):
    .venv\\Scripts\\python.exe scripts\\seed_demo.py            # seed if empty
    .venv\\Scripts\\python.exe scripts\\seed_demo.py --fresh    # wipe + reseed demo ws
"""
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

DEMO_EMAIL = "demo@trace.local"
DEMO_PASSWORD = "demo-password-123"
WORKSPACE_NAME = "Demo — Showcase (fictional)"
BTC = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
ETH = "0xde0b295669a9fd93d5f28d9ec85e40f4cb697bae"
NOW = datetime.utcnow()


def ago(days, hours=0):
    # Vary minutes deterministically (derived from days/hours) so seeded
    # timestamps don't all share NOW's minute — an obvious seed artefact.
    base = NOW.replace(minute=0, second=0, microsecond=0)
    return base - timedelta(days=days, hours=hours + (days % 17),
                            minutes=(days * 13 + hours * 29 + 7) % 60)


def geo(lat, lon, country, city, isp, asn):
    return {"lat": lat, "lon": lon, "country": country, "city": city,
            "isp": isp, "as": asn}


GEO = {
    "fra": geo(50.1109, 8.6821, "Germany", "Frankfurt", "Contabo GmbH", "AS43433"),
    "ams": geo(52.3676, 4.9041, "Netherlands", "Amsterdam", "M247 Europe SRL", "AS9009"),
    "sin": geo(1.3521, 103.8198, "Singapore", "Singapore", "Singtel", "AS7473"),
    "los": geo(6.5244, 3.3792, "Nigeria", "Lagos", "MainOne Cable", "AS37478"),
    "iad": geo(39.0438, -77.4874, "United States", "Ashburn", "Cloudflare, Inc.", "AS13335"),
    "dxb": geo(25.2048, 55.2708, "United Arab Emirates", "Dubai", "Emirates Internet", "AS5384"),
    "ham": geo(53.5511, 9.9937, "Germany", "Hamburg", "Deutsche Telekom", "AS3320"),
    "rtm": geo(51.9225, 4.4792, "Netherlands", "Rotterdam", "KPN", "AS1136"),
}

# key, type, normalized, display, confidence, meta, first_seen_days_ago
ENTITIES = [
    ("org_nord", "organization", "nordwind logistics group", "Nordwind Logistics Group", 0.95,
     {"industry": "Maritime logistics", "employees": "4,200", "hq": "Hamburg, Germany",
      "geo": GEO["ham"]}, 180),
    ("org_casp", "organization", "caspian freight trading llc", "Caspian Freight Trading LLC", 0.9,
     {"industry": "Freight forwarding", "hq": "Dubai, UAE", "geo": GEO["dxb"]}, 150),
    ("org_merid", "organization", "meridian port services b.v.", "Meridian Port Services B.V.", 0.85,
     {"industry": "Port agency", "hq": "Rotterdam, Netherlands", "geo": GEO["rtm"]}, 140),
    ("org_helix", "organization", "helix data systems", "Helix Data Systems", 0.8,
     {"industry": "Managed IT services", "hq": "Austin, TX"}, 130),
    ("org_atlas", "organization", "atlas marine insurance", "Atlas Marine Insurance", 0.8,
     {"industry": "Marine insurance", "hq": "London, UK"}, 120),
    ("p_elena", "person", "elena vasquez", "Elena Vasquez", 0.9,
     {"role_title": "Chief Executive", "employer": "Nordwind Logistics Group",
      "geo": GEO["ham"]}, 170),
    ("p_marcus", "person", "marcus chen", "Marcus Chen", 0.85,
     {"role_title": "Chief Information Security Officer", "employer": "Nordwind Logistics Group"}, 165),
    ("p_amara", "person", "amara okafor", "Amara Okafor", 0.85,
     {"role_title": "Head of Trade Compliance", "employer": "Nordwind Logistics Group"}, 160),
    ("p_dmitri", "person", "dmitri volkov", "Dmitri Volkov", 0.75,
     {"role_title": "Director", "employer": "Caspian Freight Trading LLC",
      "geo": GEO["dxb"]}, 145),
    ("p_sofia", "person", "sofia lindqvist", "Sofia Lindqvist", 0.8,
     {"role_title": "Procurement Lead", "employer": "Nordwind Logistics Group"}, 150),
    ("p_james", "person", "james whitfield", "James Whitfield", 0.8,
     {"role_title": "External Auditor", "employer": "Atlas Marine Insurance"}, 110),
    ("p_layla", "person", "layla haddad", "Layla Haddad", 0.8,
     {"role_title": "Operations Manager", "employer": "Meridian Port Services B.V.",
      "geo": GEO["rtm"]}, 100),
    ("dom_nord", "domain", "nordwind-logistics.com", "nordwind-logistics.com", 0.95,
     {"geo": GEO["fra"], "geo_source": "derived_from_resolved_ip",
      "registrar": "MarkMonitor Inc."}, 180),
    ("sub_portal", "domain", "portal.nordwind-logistics.com", "portal.nordwind-logistics.com", 0.9, {}, 175),
    ("sub_api", "domain", "api.nordwind-logistics.com", "api.nordwind-logistics.com", 0.9, {}, 170),
    ("sub_mail", "domain", "mail.nordwind-logistics.com", "mail.nordwind-logistics.com", 0.9, {}, 170),
    ("sub_vpn", "domain", "vpn.nordwind-logistics.com", "vpn.nordwind-logistics.com", 0.85, {}, 160),
    ("sub_tracking", "domain", "tracking.nordwind-logistics.com", "tracking.nordwind-logistics.com", 0.85, {}, 155),
    ("sub_staging", "domain", "staging.nordwind-logistics.com", "staging.nordwind-logistics.com", 0.8,
     {"discovery": "dns_wordlist"}, 60),
    ("dom_casp", "domain", "caspianfreight.trade", "caspianfreight.trade", 0.9,
     {"geo": GEO["dxb"], "geo_source": "derived_from_resolved_ip"}, 145),
    ("sub_casp_track", "domain", "track.caspianfreight.trade", "track.caspianfreight.trade", 0.85, {}, 140),
    ("sub_casp_docs", "domain", "docs.caspianfreight.trade", "docs.caspianfreight.trade", 0.8, {}, 138),
    ("dom_merid", "domain", "meridianportservices.com", "meridianportservices.com", 0.85,
     {"geo": GEO["rtm"], "geo_source": "derived_from_resolved_ip"}, 140),
    ("dom_helix", "domain", "helixdatasystems.io", "helixdatasystems.io", 0.8, {}, 130),
    ("dom_atlas", "domain", "atlasmarineinsurance.com", "atlasmarineinsurance.com", 0.8, {}, 120),
    ("ip_fra", "ip", "185.220.101.45", "185.220.101.45", 0.95, {"geo": GEO["fra"]}, 175),
    ("ip_ams", "ip", "45.155.204.12", "45.155.204.12", 0.9, {"geo": GEO["ams"]}, 165),
    ("ip_sin", "ip", "103.75.189.7", "103.75.189.7", 0.85, {"geo": GEO["sin"]}, 150),
    ("ip_los", "ip", "196.251.112.9", "196.251.112.9", 0.8, {"geo": GEO["los"]}, 120),
    ("ip_iad", "ip", "172.67.188.44", "172.67.188.44", 0.9, {"geo": GEO["iad"]}, 170),
    ("ip_dxb", "ip", "185.93.99.21", "185.93.99.21", 0.9, {"geo": GEO["dxb"]}, 145),
    ("em_elena", "email", "elena.vasquez@nordwind-logistics.com", "elena.vasquez@nordwind-logistics.com", 0.9, {}, 170),
    ("em_marcus", "email", "marcus.chen@nordwind-logistics.com", "marcus.chen@nordwind-logistics.com", 0.85, {}, 165),
    ("em_amara", "email", "amara.okafor@nordwind-logistics.com", "amara.okafor@nordwind-logistics.com", 0.85, {}, 160),
    ("em_dmitri", "email", "dmitri.volkov@caspianfreight.trade", "dmitri.volkov@caspianfreight.trade", 0.8, {}, 145),
    ("em_sofia", "email", "s.lindqvist@nordwind-logistics.com", "s.lindqvist@nordwind-logistics.com", 0.8, {}, 150),
    ("em_compliance", "email", "compliance@nordwind-logistics.com", "compliance@nordwind-logistics.com", 0.9, {}, 155),
    ("em_support", "email", "support@caspianfreight.trade", "support@caspianfreight.trade", 0.8, {}, 140),
    ("ph_hq", "phone", "+493040507781", "+49 30 4050 7781", 0.85,
     {"e164": "+493040507781", "country_iso": "DE", "region": "Berlin",
      "number_type": "FIXED_LINE", "carrier_allocated": "Deutsche Telekom"}, 170),
    ("ph_dxb", "phone", "+97143582290", "+971 4 358 2290", 0.8,
     {"e164": "+97143582290", "country_iso": "AE", "region": "Dubai",
      "number_type": "FIXED_LINE", "carrier_allocated": "Etisalat"}, 145),
    ("ph_rtm", "phone", "+31102404400", "+31 10 240 4400", 0.8,
     {"e164": "+31102404400", "country_iso": "NL", "region": "Rotterdam",
      "number_type": "FIXED_LINE", "carrier_allocated": "KPN"}, 140),
    ("ph_amara", "phone", "+234901234567", "+234 901 234 567", 0.7,
     {"e164": "+234901234567", "country_iso": "NG", "region": "Lagos",
      "number_type": "MOBILE", "carrier_allocated": "MTN Nigeria"}, 120),
    ("cry_btc", "crypto", BTC, BTC[:18] + "…", 0.85,
     {"network": "bitcoin", "address_type": "segwit-bech32 (20-byte program)",
      "balance_btc": 0.42, "tx_count": 17, "provider": "mempool.space"}, 90),
    ("cry_eth", "crypto", ETH, ETH[:10] + "…" + ETH[-6:], 0.8,
     {"network": "ethereum", "balance_eth": 3.75, "tx_count": 42,
      "provider": "eth.llamarpc.com JSON-RPC"}, 85),
    ("svc_fra443", "service", "185.220.101.45:443", "443 https", 0.9,
     {"ip": "185.220.101.45", "port": 443, "service": "https",
      "banner": "tls · nginx/1.24.0"}, 175),
    ("svc_fra22", "service", "185.220.101.45:22", "22 ssh", 0.9,
     {"ip": "185.220.101.45", "port": 22, "service": "ssh",
      "banner": "SSH-2.0-OpenSSH_9.6"}, 175),
    ("svc_fra8443", "service", "185.220.101.45:8443", "8443 https-alt", 0.85,
     {"ip": "185.220.101.45", "port": 8443, "service": "https-alt", "banner": "tls"}, 170),
    ("svc_ams8080", "service", "45.155.204.12:8080", "8080 http-alt", 0.85,
     {"ip": "45.155.204.12", "port": 8080, "service": "http-alt",
      "banner": "HTTP/1.1 307 Temporary Redirect | Server: Apache/2.4.58"}, 165),
    ("svc_ams3306", "service", "45.155.204.12:3306", "3306 mysql", 0.8,
     {"ip": "45.155.204.12", "port": 3306, "service": "mysql", "banner": ""}, 165),
    ("svc_sin443", "service", "103.75.189.7:443", "443 https", 0.85,
     {"ip": "103.75.189.7", "port": 443, "service": "https", "banner": "tls · cloudflare"}, 150),
    ("svc_los25", "service", "196.251.112.9:25", "25 smtp", 0.85,
     {"ip": "196.251.112.9", "port": 25, "service": "smtp",
      "banner": "220 mail.meridianportservices.com ESMTP Postfix"}, 120),
    ("svc_iad80", "service", "172.67.188.44:80", "80 http", 0.85,
     {"ip": "172.67.188.44", "port": 80, "service": "http",
      "banner": "HTTP/1.1 200 OK | Server: cloudflare"}, 170),
    ("cert_nord", "certificate", hashlib.sha256(b"demo-cert-nordwind").hexdigest(),
     "cert nordwind-logistics.com", 0.95,
     {"subject": "CN=nordwind-logistics.com", "issuer": "CN=DigiCert TLS RSA SHA256 2020 CA1",
      "not_after": "Mar 14 2027"}, 175),
    ("cert_casp", "certificate", hashlib.sha256(b"demo-cert-caspian").hexdigest(),
     "cert caspianfreight.trade", 0.9,
     {"subject": "CN=caspianfreight.trade", "issuer": "CN=Let's Encrypt R3",
      "not_after": "Sep 2 2026"}, 145),
    ("url_portal", "url", "https://portal.nordwind-logistics.com/login",
     "portal.nordwind-logistics.com/login", 0.9, {"kind": "web"}, 172),
    ("url_api", "url", "https://api.nordwind-logistics.com/v2/shipments",
     "api.nordwind-logistics.com/v2/shipments", 0.85, {"kind": "api"}, 168),
    ("url_track", "url", "https://track.caspianfreight.trade/shipment/NLG-8841",
     "track.caspianfreight.trade/shipment/NLG-8841", 0.8, {"kind": "web"}, 138),
    ("url_github", "url", "https://github.com/elena-vasquez",
     "GitHub: @elena-vasquez", 0.9,
     {"site": "GitHub", "handle": "elena-vasquez", "kind": "profile", "confidence": 0.95}, 100),
    ("url_linkedin", "url", "https://www.linkedin.com/in/marcuschen-ciso",
     "LinkedIn: Marcus Chen", 0.85,
     {"site": "LinkedIn", "handle": "marcuschen-ciso", "kind": "profile", "confidence": 0.7}, 95),
    ("url_onion", "url", "http://nordwindinsiderk7x3.onion/forum/threads/leak",
     "nordwindinsiderk7x3.onion/forum", 0.7, {"kind": "onion"}, 45),
    ("vuln_xz", "vulnerability", "CVE-2024-3094", "CVE-2024-3094", 0.9,
     {"kev": True, "severity": "CRITICAL", "summary": "XZ Utils backdoor (liblzma)"}, 80),
    ("vuln_http2", "vulnerability", "CVE-2023-44487", "CVE-2023-44487", 0.85,
     {"kev": True, "severity": "HIGH", "summary": "HTTP/2 Rapid Reset"}, 115),
    ("doc_breach", "document", "breach:horizonleak2024", "HorizonLeak 2024 breach index", 0.85,
     {"breach": "HorizonLeak2024", "pwn_count": 18420331,
      "data_classes": ["Email addresses", "Names", "Phone numbers"]}, 70),
    ("doc_memo", "document", "upload:9f2c41ab77d0e210", "Q3 carrier rotation memo.pdf", 0.9,
     {"content_kind": "pdf", "source": "upload"}, 35),
    ("id_ga", "identifier", "G-NLKX4Q8R2T", "G-NLKX4Q8R2T", 0.8,
     {"kind": "tracking_id"}, 160),
    ("id_pub", "identifier", "ca-pub-1234567890123456", "ca-pub-1234567890123456", 0.8,
     {"kind": "tracking_id"}, 158),
]

# (src, tgt, rel_type, confidence, evidence_key)
RELATIONSHIPS = [
    ("sub_portal", "dom_nord", "subdomain_of", 0.95, "ev_crtsh"), ("sub_api", "dom_nord", "subdomain_of", 0.95, "ev_crtsh"),
    ("sub_mail", "dom_nord", "subdomain_of", 0.95, "ev_crtsh"), ("sub_vpn", "dom_nord", "subdomain_of", 0.9, "ev_subenum"),
    ("sub_tracking", "dom_nord", "subdomain_of", 0.9, "ev_subenum"), ("sub_staging", "dom_nord", "subdomain_of", 0.85, "ev_subenum"),
    ("sub_casp_track", "dom_casp", "subdomain_of", 0.9, "ev_casp_dns"), ("sub_casp_docs", "dom_casp", "subdomain_of", 0.85, "ev_casp_crtsh"),
    ("dom_nord", "ip_fra", "resolves_to", 0.95, "ev_dns"), ("dom_nord", "ip_iad", "resolves_to", 0.9, "ev_dns"),
    ("sub_portal", "ip_fra", "resolves_to", 0.95, "ev_dns"), ("sub_api", "ip_fra", "resolves_to", 0.95, "ev_dns"),
    ("sub_mail", "ip_ams", "resolves_to", 0.9, "ev_dns"), ("sub_vpn", "ip_fra", "resolves_to", 0.9, "ev_subenum"),
    ("dom_casp", "ip_dxb", "resolves_to", 0.9, "ev_casp_dns"), ("sub_casp_track", "ip_dxb", "resolves_to", 0.9, "ev_casp_dns"),
    ("dom_merid", "ip_ams", "resolves_to", 0.85, "ev_merid_dns"), ("dom_helix", "ip_iad", "resolves_to", 0.85, "ev_helix_dns"),
    ("org_nord", "dom_nord", "references", 0.95, "ev_wikidata"), ("org_casp", "dom_casp", "references", 0.9, "ev_casp_wd"),
    ("org_merid", "dom_merid", "references", 0.85, "ev_merid_wd"), ("org_helix", "dom_helix", "references", 0.8, "ev_wikidata"),
    ("org_nord", "p_elena", "employs", 0.9, "ev_wikidata"), ("org_nord", "p_marcus", "employs", 0.9, "ev_wikidata"),
    ("org_nord", "p_amara", "employs", 0.9, "ev_wikidata"), ("org_nord", "p_sofia", "employs", 0.85, "ev_mailsec"),
    ("org_nord", "p_tomas", "employs", 0.7, "ev_github"), ("org_casp", "p_dmitri", "employs", 0.85, "ev_casp_wd"),
    ("org_atlas", "p_james", "employs", 0.85, "ev_wikidata"), ("org_merid", "p_layla", "employs", 0.85, "ev_merid_wd"),
    ("p_elena", "em_elena", "references", 0.9, "ev_mailsec"), ("p_marcus", "em_marcus", "references", 0.85, "ev_mailsec"),
    ("p_amara", "em_amara", "references", 0.85, "ev_dns"), ("p_dmitri", "em_dmitri", "references", 0.85, "ev_casp_dns"),
    ("org_nord", "em_compliance", "references", 0.9, "ev_mailsec"), ("org_casp", "em_support", "references", 0.8, "ev_casp_dns"),
    ("p_sofia", "em_sofia", "references", 0.8, "ev_github"), ("org_nord", "ph_hq", "references", 0.85, "ev_phone"),
    ("org_casp", "ph_dxb", "references", 0.8, "ev_casp_wd"), ("org_merid", "ph_rtm", "references", 0.8, "ev_merid_wd"),
    ("p_amara", "ph_amara", "references", 0.7, "ev_phone"), ("p_dmitri", "ph_dxb", "references", 0.6, "ev_casp_wd"),
    ("ip_fra", "svc_fra443", "exposes_service", 0.95, "ev_probe"), ("ip_fra", "svc_fra22", "exposes_service", 0.95, "ev_probe"),
    ("ip_fra", "svc_fra8443", "exposes_service", 0.9, "ev_probe"), ("ip_ams", "svc_ams8080", "exposes_service", 0.9, "ev_probe"),
    ("ip_ams", "svc_ams3306", "exposes_service", 0.85, "ev_idb"), ("ip_sin", "svc_sin443", "exposes_service", 0.9, "ev_live"),
    ("ip_los", "svc_los25", "exposes_service", 0.9, "ev_live"), ("ip_iad", "svc_iad80", "exposes_service", 0.9, "ev_probe"),
    ("dom_nord", "cert_nord", "presents", 0.95, "ev_tls"), ("sub_portal", "cert_nord", "presents", 0.9, "ev_tls"),
    ("dom_casp", "cert_casp", "presents", 0.9, "ev_casp_tls"),
    ("org_casp", "org_nord", "references", 0.6, "ev_crawler"), ("org_nord", "org_merid", "references", 0.8, "ev_crawler"),
    ("org_nord", "org_helix", "references", 0.7, "ev_helix_dns"),
    ("p_dmitri", "cry_btc", "references", 0.7, "ev_crypto"), ("org_casp", "cry_btc", "references", 0.6, "ev_crypto"),
    ("org_nord", "cry_eth", "references", 0.65, "ev_crypto"),
    ("p_elena", "url_github", "references", 0.9, "ev_username"), ("p_marcus", "url_linkedin", "references", 0.85, "ev_username"),
    ("p_tomas", "url_github", "references", 0.4, "ev_github"),
    ("dom_nord", "url_portal", "hosts", 0.95, "ev_crawler"), ("sub_api", "url_api", "hosts", 0.9, "ev_crawler"),
    ("dom_casp", "url_track", "hosts", 0.9, "ev_casp_crawler"),
    ("ip_fra", "vuln_xz", "references", 0.75, "ev_kev"), ("org_helix", "vuln_xz", "references", 0.8, "ev_kev"),
    ("org_nord", "vuln_http2", "references", 0.85, "ev_kev"), ("ip_iad", "vuln_http2", "references", 0.7, "ev_kev"),
    ("doc_breach", "em_elena", "references", 0.85, "ev_hibp"), ("doc_breach", "em_amara", "references", 0.8, "ev_hibp"),
    ("doc_breach", "ph_amara", "references", 0.7, "ev_hibp"), ("org_nord", "doc_memo", "references", 0.9, "ev_upload"),
    ("org_casp", "doc_breach", "references", 0.5, "ev_onion"),
    ("dom_nord", "id_ga", "tracked_by", 0.95, "ev_tech"), ("sub_portal", "id_pub", "tracked_by", 0.9, "ev_tech"),
    ("p_amara", "ip_los", "references", 0.55, "ev_geo2"), ("p_dmitri", "ip_dxb", "references", 0.6, "ev_casp_geo"),
    ("p_elena", "ip_fra", "references", 0.5, "ev_geo"), ("p_layla", "ip_ams", "references", 0.55, "ev_merid_dns"),
    ("url_onion", "doc_breach", "references", 0.8, "ev_onion"),
    ("org_casp", "org_atlas", "references", 0.55, "ev_crawler"),
]

# key, source_id, title, excerpt, days_ago, run_key, investigation_key, entity_keys
EVIDENCE = [
    ("ev_dns", "dns", "dns: nordwind-logistics.com",
     "A 185.220.101.45\nA 172.67.188.44\nMX 10 mail.nordwind-logistics.com\n"
     "NS ns1.markmonitor.com\nTXT \"v=spf1 include:_spf.google.com -all\"\n"
     "TXT \"google-site-verification=demo-token-8841\"", 170, "run_nord", "inv_main",
     ["dom_nord", "ip_fra", "ip_iad", "sub_mail"]),
    ("ev_rdap", "rdap", "rdap: nordwind-logistics.com",
     "Registrar: MarkMonitor Inc.\nRegistrant org: Nordwind Logistics Group GmbH\n"
     "Created: 2009-04-17 · Expires: 2027-04-17\nStatus: clientTransferProhibited", 170, "run_nord", "inv_main", ["dom_nord", "org_nord"]),
    ("ev_crtsh", "crtsh", "crtsh: nordwind-logistics.com",
     "CT names observed: portal.nordwind-logistics.com, api.nordwind-logistics.com, "
     "mail.nordwind-logistics.com, tracking.nordwind-logistics.com, "
     "sso.nordwind-logistics.com (expired)", 168, "run_nord", "inv_main",
     ["sub_portal", "sub_api", "sub_mail", "sub_tracking"]),
    ("ev_tls", "tls", "tls: nordwind-logistics.com",
     "Subject CN=nordwind-logistics.com\nIssuer DigiCert TLS RSA SHA256 2020 CA1\n"
     "SANs: nordwind-logistics.com, portal.nordwind-logistics.com, api.nordwind-logistics.com\n"
     "Not after Mar 14 2027 · SHA256 demo fingerprint recorded", 165, "run_nord", "inv_main", ["cert_nord", "dom_nord"]),
    ("ev_mailsec", "mail_security", "mail_security: nordwind-logistics.com",
     "SPF: v=spf1 include:_spf.google.com -all (hard fail)\n"
     "DMARC: p=reject; rua=mailto:compliance@nordwind-logistics.com\n"
     "DKIM: selector1 present, selector2 present\nPosture: strong", 160, "run_nord", "inv_main", ["em_compliance", "p_elena", "p_marcus"]),
    ("ev_tech", "tech_fingerprint", "tech_fingerprint: nordwind-logistics.com",
     "Server: nginx/1.24.0 · X-Powered-By: Next.js\nTitle: Nordwind Logistics — Freight, Forwarding & Ports\n"
     "Analytics: G-NLKX4Q8R2T, ca-pub-1234567890123456\n"
     "favicon_mmh3_shodan: -1837294650 · favicon_md5: 9d3f… recorded", 158, "run_nord", "inv_main", ["id_ga", "id_pub"]),
    ("ev_wayback", "wayback", "wayback: nordwind-logistics.com",
     "Archived 2019: /about, /services/ocean-freight · 2021: /careers\n"
     "2023 snapshot announces 'strategic partnership with Caspian Freight Trading' "
     "(partnership page later removed, captured 2024-02-11)", 155, "run_nord", "inv_main", ["org_casp"]),
    ("ev_subenum", "subdomain_enum", "subdomain_enum: nordwind-logistics.com",
     "Wordlist 150 labels · wildcard: no\nConfirmed: vpn.nordwind-logistics.com, "
     "tracking.nordwind-logistics.com, staging.nordwind-logistics.com\n"
     "AXFR attempt against ns1.markmonitor.com: refused", 60, "run_nord", "inv_main", ["sub_vpn", "sub_tracking", "sub_staging"]),
    ("ev_probe", "host_probe", "host_probe: 185.220.101.45",
     "16 ports probed · open: 22 SSH-2.0-OpenSSH_9.6, 443 tls (nginx/1.24.0), 8443 tls\n"
     "Filtered: 3306, 6379, 9200", 58, "run_nord", "inv_main", ["svc_fra443", "svc_fra22", "svc_fra8443"]),
    ("ev_idb", "internetdb", "internetdb: 45.155.204.12",
     "Shodan InternetDB (weekly snapshot): ports [80, 443, 8080, 3306], "
     "hostnames [mail.nordwind-logistics.com], tags [cdn], cpes [cpe:/a:apache:http_server:2.4.58]", 57, "run_nord", "inv_main", ["svc_ams3306", "svc_ams8080"]),
    ("ev_crawler", "crawler", "crawler: nordwind-logistics.com",
     "Crawled 12 pages (depth 2, robots-respecting). Partner logos page lists: "
     "Meridian Port Services, Caspian Freight Trading, Atlas Marine Insurance.\n"
     "Contact: compliance@nordwind-logistics.com · +49 30 4050 7781", 50, "run_nord", "inv_main",
     ["org_merid", "org_casp", "org_atlas", "ph_hq"]),
    ("ev_wikidata", "wikidata", "wikidata: Nordwind Logistics Group",
     "Nordwind Logistics Group — German maritime logistics and freight forwarding company. "
     "Founded 1994, Hamburg. Chief executive Elena Vasquez. Employees 4,200 (2024). "
     "Atlas Marine Insurance named as group auditor (James Whitfield).", 48, "run_nord", "inv_main",
     ["org_nord", "p_elena", "p_marcus", "p_amara", "p_james", "org_atlas"]),
    ("ev_github", "github_org", "github_org: Nordwind Logistics Group",
     "GitHub orgs matching: nordwind-logistics (verified, 84 repos), nordwind-dev (2 repos, stale).\n"
     "User elena-vasquez (quantity: 31 public repos). Contributor s.lindqvist active in track-and-trace repo.", 47, "run_nord", "inv_main",
     ["p_tomas", "p_sofia"]),
    ("ev_geo", "ip_geo", "ip_geo: 185.220.101.45",
     "185.220.101.45 — Frankfurt am Main, Germany (50.1109, 8.6821) · Contabo GmbH · AS43433", 46, "run_nord", "inv_main", ["ip_fra"]),
    ("ev_live", "asn_info", "asn_info: 103.75.189.7 / 196.251.112.9",
     "103.75.189.7 → AS7473 Singtel (SG), prefix 103.75.184.0/21\n"
     "196.251.112.9 → AS37478 MainOne (NG), prefix 196.251.112.0/24", 44, "run_nord", "inv_main", ["ip_sin", "ip_los", "svc_sin443", "svc_los25"]),
    ("ev_kev", "cisa_kev", "cisa_kev: CVE-2024-3094 + CVE-2023-44487",
     "CVE-2024-3094 (XZ Utils backdoor) — CISA KEV listed, due 2024-04-18.\n"
     "CVE-2023-44487 (HTTP/2 Rapid Reset) — CISA KEV listed.\n"
     "Helix Data Systems is Nordwind's managed IT provider (software estate overlap).", 40, "run_nord", "inv_main", ["vuln_xz", "vuln_http2", "org_helix"]),
    ("ev_phone", "phone_info", "phone_info: +493040507781 / +234901234567",
     "+49 30 4050 7781 — E.164 valid, DE fixed line, Berlin, allocated Deutsche Telekom.\n"
     "+234 901 234 567 — E.164 valid, NG mobile, Lagos, allocated MTN Nigeria.\n"
     "Carrier shown is allocated carrier; ownership not verified.", 38, "run_nord", "inv_main", ["ph_hq", "ph_amara"]),
    ("ev_username", "username_check", "username_check: @elena-vasquez + marcuschen-ciso",
     "Found (confidence-graded): GitHub @elena-vasquez (0.95), LinkedIn marcuschen-ciso (0.70), "
     "Mastodon @elena@hamburg.social (0.85), Keybase elena-vasquez (0.90).\n"
     "Soft-404 self-check downgraded 3 sites this run. A hit proves a handle is registered, not identity.", 20, "run_person", "inv_main", ["url_github", "url_linkedin", "p_elena", "p_marcus"]),
    ("ev_crypto", "crypto_lookup", "crypto_lookup:-materials wallet activity",
     "Bitcoin bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4 — balance 0.42 BTC, 17 txs (mempool.space).\n"
     "Ethereum 0xde0b…697bae — balance 3.75 ETH, 42 txs (JSON-RPC).\n"
     "Ledger facts only; wallet control/identity not established.", 15, "run_crypto", "inv_main", ["cry_btc", "cry_eth", "p_dmitri"]),
    ("ev_hibp", "hibp_breach", "hibp_breach: elena.vasquez@nordwind-logistics.com + amara.okafor@…",
     "HorizonLeak2024 (2024-06-19, 18,420,331 accounts): elena.vasquez@… present — data classes: "
     "Email addresses, Names, Phone numbers. amara.okafor@… also present.\n"
     "marcus.chen@… not found in any breach corpus queried.", 12, "run_person", "inv_breach", ["doc_breach", "em_elena", "em_amara", "ph_amara"]),
    ("ev_upload", "upload", "manual: Q3 carrier rotation memo.pdf",
     "Analyst-uploaded PDF (pypdf text layer): '… rotation to approved carriers effective Q3 … "
     "Caspian Freight Trading to be removed from approved list pending compliance review …' "
     "(author metadata: Sofia Lindqvist)", 35, "run_nord", "inv_main", ["doc_memo", "org_nord"]),
    ("ev_onion", "darkweb_tor", "darkweb_tor: nordwindinsiderk7x3.onion/forum/threads/leak",
     "Fetched via Tor only (transport: tor). Thread text mentions 'carrier rotation blacklist', "
     "'HorizonLeak', and a wallet bc1qw508…f3t4 for document sales. No downloads, text only.", 45, "run_onion", "inv_breach", ["url_onion", "doc_breach", "cry_btc"]),
    ("ev_search", "web_search", "web_search: Nordwind Logistics Caspian Freight",
     "Results: 'Nordwind announces Caspian partnership' (press release, 2023), "
     "'Port of Rotterdam carrier audit' (trade press), forum thread questioning "
     "Caspian Freight's insurance certificates.", 30, "run_nord", "inv_main", ["org_casp", "org_merid"]),
    # Caspian Freight cluster
    ("ev_casp_dns", "dns", "dns: caspianfreight.trade",
     "A 185.93.99.21 · MX 10 mail.caspianfreight.trade · TXT \"v=spf1 -all\"\n"
     "Contacts in zone text: dmitri.volkov@caspianfreight.trade, support@caspianfreight.trade", 140, "run_casp", "inv_main", ["dom_casp", "ip_dxb", "em_dmitri", "em_support"]),
    ("ev_casp_crtsh", "crtsh", "crtsh: caspianfreight.trade",
     "CT names: track.caspianfreight.trade, docs.caspianfreight.trade, "
     "pay.caspianfreight.trade (expired)", 138, "run_casp", "inv_main", ["sub_casp_track", "sub_casp_docs"]),
    ("ev_casp_tls", "tls", "tls: caspianfreight.trade",
     "Subject CN=caspianfreight.trade · Issuer Let's Encrypt R3 · Not after Sep 2 2026", 137, "run_casp", "inv_main", ["cert_casp"]),
    ("ev_casp_wd", "wikidata", "wikidata: Caspian Freight Trading LLC",
     "Caspian Freight Trading LLC — freight forwarder registered in Dubai (IFZA), est. 2019. "
     "Director: Dmitri Volkov. HQ phone +971 4 358 2290.", 136, "run_casp", "inv_main", ["org_casp", "p_dmitri", "ph_dxb"]),
    ("ev_casp_geo", "ip_geo", "ip_geo: 185.93.99.21",
     "185.93.99.21 — Dubai, United Arab Emirates (25.2048, 55.2708) · Emirates Internet · AS5384", 135, "run_casp", "inv_main", ["ip_dxb"]),
    ("ev_casp_crawler", "crawler", "crawler: caspianfreight.trade",
     "Site lists partners and an insurance certificate 'Atlas Marine policy AM-99120' "
     "(verify with Atlas — policy number format "
     "does not match Atlas's public pattern). Tracking portal at track.caspianfreight.trade.", 134, "run_casp", "inv_main", ["url_track", "org_atlas"]),
    # Meridian / Helix cluster
    ("ev_merid_dns", "dns", "dns: meridianportservices.com",
     "A 45.155.204.12 · MX 10 mail.meridianportservices.com · NS ns1.meridianportservices.com\n"
     "Operations contact pattern: firstname.lastname@… (layla.haddad@… inferred on site footer)", 140, "run_merid", "inv_port", ["dom_merid", "p_layla", "ip_ams"]),
    ("ev_merid_wd", "wikidata", "wikidata: Meridian Port Services B.V.",
     "Meridian Port Services B.V. — Rotterdam port agency, est. 2007. Operations manager Layla Haddad. "
     "Switchboard +31 10 240 4400.", 139, "run_merid", "inv_port", ["org_merid", "ph_rtm"]),
    ("ev_helix_dns", "dns", "dns: helixdatasystems.io",
     "A 172.67.188.44 · NS Cloudflare · \"managed services for logistics operators\" in TXT record", 130, "run_nord", "inv_main", ["dom_helix", "ip_iad"]),
    ("ev_geo2", "ip_geo", "ip_geo: 196.251.112.9",
     "196.251.112.9 — Lagos, Nigeria (6.5244, 3.3792) · MainOne Cable · AS37478", 118, "run_merid", "inv_port", ["ip_los", "p_amara"]),
]


def _wipe(db, ws_id):
    from app.models import (AgentRun, Alert, CollectionRun, Entity, Evidence,
                            Investigation, Job, Observation, Relationship,
                            Report, ReportVersion, SearchTerm, Watch)
    report_ids = [r.id for r in db.query(Report).filter(Report.workspace_id == ws_id).all()]
    if report_ids:
        db.query(ReportVersion).filter(ReportVersion.report_id.in_(report_ids)).delete(synchronize_session=False)
    for model in (Alert, Observation, SearchTerm, Watch, Relationship, Evidence,
                  CollectionRun, Job, AgentRun, Report, Investigation, Entity):
        db.query(model).filter(model.workspace_id == ws_id).delete(synchronize_session=False)
    db.commit()


def main():
    fresh = "--fresh" in sys.argv
    from app.db import SessionLocal, init_db
    from app.models import (AgentRun, Alert, CollectionRun, Entity, Evidence,
                            Investigation, Observation, Relationship, Report,
                            ReportVersion, User, Watch, Workspace, WorkspaceMember)
    from app.security import hash_password
    from app.collectors import index_evidence

    init_db()
    db = SessionLocal()
    try:
        demo = db.query(User).filter(User.email == DEMO_EMAIL).first()
        if demo is None:
            demo = User(email=DEMO_EMAIL, display_name="Demo Analyst",
                        password_hash=hash_password(DEMO_PASSWORD),
                        role="owner", email_verified=True)
            db.add(demo)
            db.flush()
        else:
            # NOTE: do not re-hash on reseed — a fresh salt invalidates the
            # demo user's existing sessions (boot then drops to login).
            demo.role = "owner"
        db.commit()

        ws = db.query(Workspace).filter(Workspace.name == WORKSPACE_NAME).first()
        if ws is None:
            ws = Workspace(name=WORKSPACE_NAME, created_by=demo.id)
            db.add(ws)
            db.flush()
        # Memberships: demo user + the real platform owner (if any).
        member_ids = {demo.id}
        real_owner = db.query(User).filter(User.role == "owner", User.id != demo.id).order_by(User.created_at).first()
        if real_owner:
            member_ids.add(real_owner.id)
        for uid in member_ids:
            exists = db.query(WorkspaceMember).filter(
                WorkspaceMember.workspace_id == ws.id,
                WorkspaceMember.user_id == uid).first()
            if not exists:
                db.add(WorkspaceMember(workspace_id=ws.id, user_id=uid, role="owner"))
        db.commit()

        existing = db.query(Entity).filter(Entity.workspace_id == ws.id).count()
        if existing and not fresh:
            print(f"Demo workspace already seeded ({existing} entities). "
                  "Re-run with --fresh to wipe and reseed.")
            return
        if existing:
            _wipe(db, ws.id)
            db.expire_all()

        # Investigations
        invs = {}
        for key, title, scope, status, targets, days in [
            ("inv_main", "Operation Northwind — carrier integrity",
             "Assess diversion/carrier-rotation risk around Nordwind's partner network.",
             "running", ["nordwind-logistics.com", "caspianfreight.trade", "Elena Vasquez"], 170),
            ("inv_port", "Port Integrity Review",
             "Rotterdam/Lagos port-agent touchpoints for inbound cargo.",
             "paused", ["meridianportservices.com"], 140),
            ("inv_breach", "HorizonLeak breach exposure",
             "Which identities/contacts appear in the HorizonLeak 2024 corpus.",
             "completed", ["elena.vasquez@nordwind-logistics.com"], 70),
        ]:
            inv = Investigation(workspace_id=ws.id, title=title, scope=scope,
                                targets=targets, status=status, owner_id=demo.id,
                                created_at=ago(days), updated_at=ago(max(0, days - 30)))
            db.add(inv)
            db.flush()
            invs[key] = inv

        # Collection runs (evidence parents)
        runs = {}
        for key, target, ttype, days, inv_key in [
            ("run_nord", "nordwind-logistics.com", "domain", 170, "inv_main"),
            ("run_casp", "caspianfreight.trade", "domain", 140, "inv_main"),
            ("run_merid", "meridianportservices.com", "domain", 139, "inv_port"),
            ("run_person", "@elena-vasquez", "username", 20, "inv_main"),
            ("run_crypto", BTC, "crypto", 15, "inv_main"),
            ("run_onion", "nordwindinsiderk7x3.onion", "onion", 45, "inv_breach"),
        ]:
            run = CollectionRun(workspace_id=ws.id, investigation_id=invs[inv_key].id,
                                user_id=demo.id, target_raw=target, target_type=ttype,
                                status="completed",
                                sources=[{"source_id": s, "status": "success"}
                                         for s in ("dns", "rdap", "crtsh", "tls", "crawler")],
                                created_at=ago(days))
            db.add(run)
            db.flush()
            runs[key] = run

        # Entities
        ents = {}
        for key, etype, norm, disp, conf, meta, days in ENTITIES:
            e = Entity(workspace_id=ws.id, type=etype, normalized_value=norm,
                       display_value=disp, confidence=conf, verification="unverified",
                       meta=meta or {}, first_seen=ago(days), last_seen=ago(max(0, days // 3)))
            db.add(e)
            db.flush()
            ents[key] = e
        db.commit()

        # Evidence (meta.entity_ids filled after flush)
        evs = {}
        for i, (key, source_id, title, excerpt, days, run_key, inv_key, ekeys) in enumerate(EVIDENCE):
            ev = Evidence(
                workspace_id=ws.id, investigation_id=invs[inv_key].id,
                collection_run_id=runs[run_key].id, source_id=source_id, title=title,
                content_hash=hashlib.sha256(f"{key}:{title}".encode()).hexdigest(),
                raw_excerpt=excerpt[:4000],
                meta={"target": title.split(": ", 1)[-1], "demo": True,
                      "entity_ids": [ents[k].id for k in ekeys if k in ents]},
                collected_at=ago(days, hours=i % 9))
            db.add(ev)
            db.flush()
            evs[key] = ev
            index_evidence(db, ev)
        db.commit()

        # Relationships (deduped by the unique constraint semantics)
        seen_rel = set()
        made = 0
        for src_k, tgt_k, rtype, conf, ev_key in RELATIONSHIPS:
            if src_k not in ents or tgt_k not in ents:
                continue
            sig = (ents[src_k].id, ents[tgt_k].id, rtype)
            if sig in seen_rel:
                continue
            seen_rel.add(sig)
            db.add(Relationship(
                workspace_id=ws.id, investigation_id=invs["inv_main"].id,
                source_entity_id=ents[src_k].id, target_entity_id=ents[tgt_k].id,
                type=rtype, confidence=conf,
                evidence_ids=[evs[ev_key].id] if ev_key in evs else []))
            made += 1
        db.commit()

        # Watches + observations + alerts
        watch_defs = [
            ("w_nord", "nordwind-logistics.com", "domain", 150),
            ("w_casp", "caspianfreight.trade", "domain", 130),
            ("w_btc", BTC, "crypto", 60),
            ("w_user", "@elena-vasquez", "username", 30),
        ]
        watches = {}
        for key, target, ttype, days in watch_defs:
            w = Watch(workspace_id=ws.id, user_id=demo.id, target=target,
                      normalized_target=target.lstrip("@"), target_type=ttype,
                      created_at=ago(days))
            db.add(w)
            db.flush()
            watches[key] = w
        db.commit()

        def _obs(watch, source_id, snap, days):
            o = Observation(
                workspace_id=ws.id, watch_id=watch.id, target=watch.normalized_target,
                source_id=source_id,
                value_hash=hashlib.sha256(json.dumps(snap, sort_keys=True).encode()).hexdigest(),
                meta=snap, collected_at=ago(days))
            db.add(o)
            return o

        _obs(watches["w_nord"], "dns", {"dns": ["A:185.220.101.45", "MX:mail.nordwind-logistics.com"],
                                        "ct_names": ["api.nordwind-logistics.com", "mail.nordwind-logistics.com"]}, 150)
        _obs(watches["w_nord"], "dns", {"dns": ["A:185.220.101.45", "MX:mail.nordwind-logistics.com"],
                                        "ct_names": ["api.nordwind-logistics.com", "mail.nordwind-logistics.com", "staging.nordwind-logistics.com"]}, 60)
        _obs(watches["w_btc"], "crypto", {"crypto": {"tx_count": 12, "balance_sat": 31000000}}, 60)
        _obs(watches["w_btc"], "crypto", {"crypto": {"tx_count": 17, "balance_sat": 42000000}}, 5)
        _obs(watches["w_user"], "username", {"username": {"found_sites": ["GitHub"]}}, 30)
        _obs(watches["w_user"], "username", {"username": {"found_sites": ["GitHub", "Mastodon"]}}, 4)
        db.commit()

        def _alert(watch, ctype, old, new, days):
            dedupe = hashlib.sha256(f"{ws.id}|{watch.normalized_target}|{ctype}|{new}".encode()).hexdigest()
            db.add(Alert(workspace_id=ws.id, watch_id=watch.id, target=watch.normalized_target,
                         change_type=ctype, old_value=old, new_value=new,
                         dedupe_hash=dedupe, created_at=ago(days)))

        _alert(watches["w_nord"], "subdomain_added", None, "staging.nordwind-logistics.com", 59)
        _alert(watches["w_nord"], "dns_record_added", None, "A:172.67.188.44", 80)
        _alert(watches["w_btc"], "crypto_activity", "tx_count=12", "tx_count=17 · 0.42 BTC", 5)
        _alert(watches["w_user"], "username_new_profile", None, "Mastodon", 4)
        _alert(watches["w_casp"], "dns_record_added", None, "TXT:v=spf1 -all", 100)
        db.commit()

        # Reports (persisted + version snapshot)
        body1 = ("# Operation Northwind — interim assessment (DEMO)\n\n"
                 "Nordwind Logistics Group is a Hamburg-based freight forwarder (CEO Elena Vasquez). "
                 "Its 2023 partnership announcement named Caspian Freight Trading LLC (Dubai, director Dmitri Volkov); "
                 "the partnership page was later removed (Wayback 2024-02-11).\n\n"
                 "Key findings:\n"
                 "- Core domain resolves to Frankfurt (185.220.101.45) and a US anycast edge; portal/API present a DigiCert certificate.\n"
                 "- staging.nordwind-logistics.com appeared in CT logs ~2 months ago (monitoring alert).\n"
                 "- Executive emails for Elena Vasquez and Amara Okafor appear in the HorizonLeak 2024 corpus.\n"
                 "- A Tor-only forum thread references the carrier rotation and a BTC wallet (bc1qw508…f3t4).\n\n"
                 "All entities in this workspace are fictional demo data created for demonstration purposes.")
        rep = Report(workspace_id=ws.id, investigation_id=invs["inv_main"].id,
                     title="Operation Northwind — interim assessment", body=body1,
                     status="final", version=1, created_by=demo.id,
                     created_at=ago(10), updated_at=ago(10))
        db.add(rep)
        db.flush()
        db.add(ReportVersion(report_id=rep.id, version=1, title=rep.title, body=body1,
                             status="final", created_by=demo.id, created_at=ago(10)))
        rep2 = Report(workspace_id=ws.id, investigation_id=invs["inv_port"].id,
                      title="Port Integrity Review — draft notes",
                      body="# Draft notes\n\nMeridian/agent touchpoints pending route-level review (demo).",
                      status="draft", version=1, created_by=demo.id,
                      created_at=ago(20), updated_at=ago(20))
        db.add(rep2)
        db.flush()
        db.add(ReportVersion(report_id=rep2.id, version=1, title=rep2.title, body=rep2.body,
                             status="draft", created_by=demo.id, created_at=ago(20)))
        db.commit()

        # Agent runs (Control Center agent panel)
        for agent, summary, days in [
            ("planner", "Planned 9 sources for nordwind-logistics.com domain profile", 50),
            ("extractor", "Extracted 14 entities / 22 relationships from crawled partner page", 48),
            ("verifier", "Verified Caspian partnership claim against Wayback 2024-02-11 snapshot", 47),
            ("graph_analyst", "Flagged bc1qw508…f3t4 as a bridge between Caspian and forum evidence", 15),
            ("report_writer", "Drafted interim assessment from 31 cited evidence items", 10),
        ]:
            db.add(AgentRun(workspace_id=ws.id, user_id=demo.id, agent_name=agent,
                            target="nordwind-logistics.com", status="completed",
                            output={"summary": summary}, created_at=ago(days)))
        db.commit()

        counts = {
            "entities": db.query(Entity).filter(Entity.workspace_id == ws.id).count(),
            "evidence": db.query(Evidence).filter(Evidence.workspace_id == ws.id).count(),
            "relationships": db.query(Relationship).filter(Relationship.workspace_id == ws.id).count(),
            "investigations": db.query(Investigation).filter(Investigation.workspace_id == ws.id).count(),
            "alerts": db.query(Alert).filter(Alert.workspace_id == ws.id).count(),
        }
        print("Demo workspace seeded:")
        print(f"  workspace : {WORKSPACE_NAME} ({ws.id})")
        for k, v in counts.items():
            print(f"  {k:<16}: {v}")
        print(f"  login     : {DEMO_EMAIL} / {DEMO_PASSWORD}")
        if real_owner:
            print(f"  also added as owner: {real_owner.email} (your account)")
        print("  All data is fictional. Re-run with --fresh to wipe + reseed.")
    finally:
        db.close()


if __name__ == "__main__":
    main()
