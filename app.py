
import streamlit as st
import socket
import ipaddress
from urllib.parse import urlparse

from scanner import check_security_headers
from ssl_checker import check_ssl_certificate

# Page configuration
st.set_page_config(
    page_title="VulnScan Lite",
    page_icon="🛡️",
    layout="wide"
)

# Dashboard
st.title("🛡️ VulnScan Lite")
st.subheader("On-Demand Web Vulnerability Scanner")

st.write(
    "Analyze website security configurations "
    "and identify common security weaknesses."
)

st.warning(
    "Only scan websites you own or have permission to test. "
    "This tool performs passive security analysis only."
)

# URL input
url = st.text_input(
    "Enter Website URL",
    placeholder="https://example.com"
)

# URL validation
def validate_url(target):
    try:
        parsed = urlparse(target.strip())

        if parsed.scheme != "https" or not parsed.hostname:
            return False, "Please enter a valid HTTPS URL."

        hostname = parsed.hostname

        if hostname == "localhost":
            return False, "Local websites are not allowed."

        addresses = socket.getaddrinfo(
            hostname, 443, type=socket.SOCK_STREAM
        )

        if not addresses:
            return False, "Website address could not be resolved."

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False, "Private or local IP addresses are not allowed."

        return True, "Valid URL"

    except Exception:
        return False, "Invalid URL or website could not be reached."


# Start scan
if st.button("🔍 Start Security Scan"):

    if not url.strip():
        st.error("Please enter a website URL.")

    else:
        valid, message = validate_url(url)

        if not valid:
            st.error(message)

        else:
            st.success("Website URL accepted!")

            # HTTP Security Headers
            st.header("1. HTTP Security Header Analysis")

            with st.spinner("Checking security headers..."):
                header_results = check_security_headers(url.strip())

            header_score = 0
            header_passed = 0
            header_failed = 0

            if "Error" in header_results:
                st.error(header_results["Error"])
            else:
                for header, status in header_results.items():

                    if status == "Present":
                        st.success(f"✅ {header}: Present")
                        header_score += 10
                        header_passed += 1

                    else:
                        st.error(f"❌ {header}: Missing")
                        header_failed += 1

                st.write(f"Passed checks: {header_passed}")
                st.write(f"Failed checks: {header_failed}")

            # SSL/TLS Analysis
            st.header("2. SSL/TLS Certificate Analysis")

            with st.spinner("Checking SSL certificate..."):
                ssl_results = check_ssl_certificate(url.strip())

            ssl_score = 0

            if "Error" in ssl_results:
                st.error(ssl_results["Error"])
            else:
                for detail, value in ssl_results.items():
                    st.write(f"**{detail}:** {value}")

                if ssl_results.get("SSL Status") == "Valid":
                    st.success("SSL certificate verification successful!")
                    ssl_score = 70
                else:
                    st.error("SSL certificate is not valid.")

            # Overall Security Score
            st.divider()
            st.header("3. Overall Security Score")

            total_score = header_score + ssl_score

            st.metric(
                label="Security Score",
                value=f"{total_score}/100"
            )

            st.progress(total_score / 100)

            st.write(f"HTTP Header Score: {header_score}/30")
            st.write(f"SSL/TLS Score: {ssl_score}/70")

            # Final result
            st.divider()
            st.subheader("Scan Completed")

            st.info(
                "This scanner performs basic passive security checks. "
                "A high score does not guarantee that a website "
                "is completely vulnerability-free."
            )

else:
    st.info("Enter an HTTPS website URL to begin scanning.")
