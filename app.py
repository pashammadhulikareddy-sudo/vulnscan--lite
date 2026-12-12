import streamlit as st

st.set_page_config(
    page_title="VulnScan Lite",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ VulnScan Lite")
st.subheader("On-Demand Web Vulnerability Scanner")

st.warning(
    "Only scan websites you own. "
    "This tool performs passive analysis only."
)

st.write("Welcome to VulnScan Lite!")

url = st.text_input(
    "Enter your website URL",
    placeholder="https://example.com"
)

if st.button("Start Security Scan"):
    if url:
        st.info("Scanner setup is ready!")
    else:
        st.error("Please enter a website URL.")
