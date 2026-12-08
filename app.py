import streamlit as st
import json
from analyzer import analyze_email

st.set_page_config(page_title="Phishing Analyzer", page_icon="🛡️")
st.title("🛡️ Phishing Email Analyzer")
st.write("Upload a suspicious email (.eml file) and I'll check if it's dangerous.")

uploaded_file = st.file_uploader("Choose an .eml file", type=["eml"])

if uploaded_file is not None:
    with st.spinner("Analyzing..."):
        file_bytes = uploaded_file.read()
        try:
            results = analyze_email(file_bytes)
            score = results["score"]
            verdict = results["verdict"]

            col1, col2 = st.columns(2)
            col1.metric("Risk Score", f"{score}/100")
            col2.metric("Verdict", verdict)

            if verdict == "High Risk":
                st.error("🚨 High Risk! Do not click any links.")
            elif verdict == "Medium Risk":
                st.warning("⚠️ Medium Risk. Be careful.")
            else:
                st.success("✅ Low Risk. Looks safe.")

            st.divider()
            st.subheader("Why?")

            for reason in results["reasons"]:
                if reason.startswith("✅"):
                    st.success(reason)
                elif reason.startswith("⚠️"):
                    st.warning(reason)
                elif reason.startswith("🚨"):
                    st.error(reason)
                else:
                    st.info(reason)

            with st.expander("View raw details"):
                st.json(results["headers"])
                for url in results["urls"]:
                    st.code(url)

            report = json.dumps(results, indent=4, default=str)
            st.download_button("📥 Download Report", report, "report.json", "application/json")

        except Exception as e:
            st.error(f"Error: {e}")
