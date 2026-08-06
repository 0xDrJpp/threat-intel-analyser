#!/usr/bin/env python3
"""
Streamlit GUI for the Threat Intelligence Analyzer
Run with: streamlit run streamlit_app.py
"""

import streamlit as st

from threat_intel_analyzer import ThreatIntelAnalyzer
from ti_analyze import load_config

st.set_page_config(page_title="Threat Intel Analyzer", page_icon="🛡️", layout="wide")

if "results" not in st.session_state:
    st.session_state.results = []

st.title("🛡️ Threat Intelligence Analyzer")
st.caption("Look up IPs, domains, and URLs across VirusTotal, AbuseIPDB, and URLscan.io")

with st.sidebar:
    st.header("API Keys")
    defaults = load_config()
    vt_key = st.text_input("VirusTotal API Key", value=defaults.get("vt_key", ""), type="password")
    abuse_key = st.text_input("AbuseIPDB API Key", value=defaults.get("abuse_key", ""), type="password")
    urlscan_key = st.text_input("URLscan.io API Key", value=defaults.get("urlscan_key", ""), type="password")
    st.caption("Pre-filled from ~/.threat_intel.conf or environment variables, if set.")

keys_ready = all([vt_key, abuse_key, urlscan_key])
if not keys_ready:
    st.warning("Enter all three API keys in the sidebar to run an analysis.")

analyzer = ThreatIntelAnalyzer(vt_key, abuse_key, urlscan_key) if keys_ready else None

tab_single, tab_batch = st.tabs(["Single Indicator", "Batch File"])

with tab_single:
    ioc_type = st.radio("Indicator type", ["IP", "Domain", "URL"], horizontal=True)
    placeholder = {"IP": "8.8.8.8", "Domain": "example.com", "URL": "https://example.com/path"}[ioc_type]
    value = st.text_input(f"{ioc_type} to analyze", placeholder=placeholder)

    if st.button("Analyze", disabled=not keys_ready, type="primary"):
        if not value.strip():
            st.error("Enter a value to analyze.")
        else:
            with st.spinner(f"Analyzing {value}..."):
                if ioc_type == "IP":
                    result = analyzer.analyze_ip(value.strip())
                elif ioc_type == "Domain":
                    result = analyzer.analyze_domain(value.strip())
                else:
                    result = analyzer.analyze_url(value.strip())
            st.session_state.results = [result]

with tab_batch:
    st.write("Upload a file with one indicator per line: `type,value` (e.g. `ip,1.2.3.4`)")
    uploaded = st.file_uploader("IoC file", type=["txt", "csv"])

    if st.button("Run Batch Analysis", disabled=not keys_ready or uploaded is None):
        indicators = []
        for line in uploaded.read().decode("utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                parts = line.split(",")
                if len(parts) == 2:
                    indicators.append({"type": parts[0].strip(), "value": parts[1].strip()})

        if not indicators:
            st.error("No valid indicators found in the file.")
        else:
            with st.spinner(f"Analyzing {len(indicators)} indicators..."):
                st.session_state.results = analyzer.batch_analyze(indicators)

if st.session_state.results:
    st.divider()
    st.header("Results")

    for result in st.session_state.results:
        indicator = result.get("indicator")
        ioc_type = result.get("type")

        with st.container(border=True):
            if result.get("status") == "error":
                st.subheader(f"{indicator} ({ioc_type})")
                st.error(result.get("message", "Unknown error"))
                continue

            col1, col2 = st.columns([3, 1])
            col1.subheader(f"{indicator} ({ioc_type})")
            col2.markdown(f"### {analyzer._calculate_threat_level(result)}")

            cols = st.columns(2)

            with cols[0]:
                st.markdown("**VirusTotal**")
                vt = result.get("virustotal", {})
                if vt.get("status") == "success":
                    st.metric("Malicious detections", vt.get("malicious", 0))
                    st.write(f"Suspicious: {vt.get('suspicious', 0)}")
                    if "reputation" in vt:
                        st.write(f"Reputation: {vt.get('reputation', 0)}")
                    if "country" in vt:
                        st.write(f"Country: {vt.get('country', 'Unknown')}")
                else:
                    st.write(vt.get("message", "No data"))

            with cols[1]:
                if ioc_type == "ip":
                    st.markdown("**AbuseIPDB**")
                    abuse = result.get("abuseipdb", {})
                    if abuse.get("status") == "success":
                        st.metric("Abuse confidence", f"{abuse.get('abuse_confidence_score', 0)}%")
                        st.write(f"Total Reports: {abuse.get('total_reports', 0)}")
                        st.write(f"Country: {abuse.get('country_code', 'Unknown')}")
                        st.write(f"Whitelisted: {abuse.get('is_whitelisted', False)}")
                    else:
                        st.write(abuse.get("message", "No data"))
                else:
                    st.markdown("**URLscan.io**")
                    urlscan = result.get("urlscan", {})
                    if urlscan.get("status") == "success":
                        if ioc_type == "domain":
                            st.write(f"Total Scans: {urlscan.get('total_scans', 0)}")
                            latest = urlscan.get("latest_scan")
                            if latest:
                                st.write(f"Latest Malicious: {latest.get('malicious', False)}")
                        else:
                            st.write(f"Result URL: {urlscan.get('result_url', '')}")
                    else:
                        st.write(urlscan.get("message", "No data"))

    st.divider()
    report_source = analyzer or ThreatIntelAnalyzer("", "", "")
    st.download_button(
        "Download Markdown Report",
        data=report_source.generate_markdown_report(st.session_state.results),
        file_name="threat_intel_report.md",
        mime="text/markdown",
    )
