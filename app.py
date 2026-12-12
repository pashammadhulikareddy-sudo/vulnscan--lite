
import streamlit as st
from ssl_checker import check_security_headers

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

url = st.text_input(
    "Enter website URL",
    placeholder="https://example.com"
)

if st.button("Start Security Scan"):

    if not url.startswith("https://"):
        st.error("Please enter a valid HTTPS URL.")

    else:
        with st.spinner("Scanning website..."):

            results = check_security_headers(url)

        st.subheader("SSL/TLS Certificate Results")

ssl_results = check_ssl_certificate(url)

if "Error" in ssl_results:
    st.error(ssl_results["Error"])
else:
    for detail, value in ssl_results.items():
        st.write(f"**{detail}:** {value}")

        if "Error" in results:
            st.error(results["Error"])

        else:
            for header, status in results.items():

                if status == "Present":
                    st.success(f"{header}: Present")

                else:
                    st.error(f"{header}: Missing")
