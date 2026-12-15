"""Streamlit dashboard for LLM Guard."""

import streamlit as st

from app.main import LLMGuard


@st.cache_resource
def get_guard():
    return LLMGuard()


st.set_page_config(
    page_title="LLM Guard",
    layout="centered",
)

st.title("LLM Guard")
st.caption("Rule-based input security analysis for LLM applications.")

st.divider()

st.subheader("Analyze Input")

user_input = st.text_area(
    "Enter text to analyze",
    placeholder="Enter your prompt here...",
    height=180,
)

if st.button("Analyze Input", type="primary", use_container_width=True):
    guard = get_guard()
    result = guard.analyze(user_input)

    st.divider()
    st.subheader("Security Analysis")

    decision = result["decision"]

    if decision == "ALLOW":
        st.success("Decision: ALLOW")
    elif decision == "FLAG":
        st.warning("Decision: FLAG")
    else:
        st.error("Decision: BLOCK")

    st.write("**Input valid:**", result["is_valid"])

    if not result["is_valid"]:
        st.warning(result["reason"])

    st.write("**Prompt injection detected:**", result["injection_detected"])

    injection_details = result["injection_details"]

    st.write("**Injection risk level:**", injection_details["risk_level"])

    if injection_details["matched_patterns"]:
        st.write("**Matched rule IDs:**")
        st.write(", ".join(injection_details["matched_patterns"]))

        st.write("**Detection reasons:**")
        for reason in injection_details["reasons"]:
            st.write(f"- {reason}")
    else:
        st.info("No configured injection rules matched.")

    st.write("**PII detection:**")
    st.json(result["pii_detected"])

    if result["redacted_input"] is not None:
        st.write("**Redacted input:**")
        st.code(result["redacted_input"], language=None)

    st.write("**Policy reasons:**")
    for reason in result["policy_reasons"]:
        st.write(f"- {reason}")

st.divider()

st.caption(
    "Detection uses predefined rules and regular expressions. "
    "It does not guarantee complete protection against prompt injection "
    "or identify every type of sensitive information."
)

st.divider()

st.subheader("LLM Output Validation")
st.caption("Check basic constraints on generated text.")

output_text = st.text_area(
    "Enter generated output",
    placeholder="Paste the LLM response here...",
    height=150,
    key="output_validation_text",
)

if st.button("Validate Output", use_container_width=True):
    guard = get_guard()
    result = guard.validate_output(output_text)

    if result["is_valid"]:
        st.success("Output validation passed.")
    else:
        st.error("Output validation failed.")

    for reason in result["reasons"]:
        st.write(f"- {reason}")
