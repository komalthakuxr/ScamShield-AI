
import streamlit as st
import pandas as pd
import joblib
import json
import re
import ipaddress
from urllib.parse import urlparse

st.set_page_config(
    page_title="ScamShield AI",
    page_icon="🛡️",
    layout="centered"
)


# Load trained Random Forest model
@st.cache_resource
def load_model():
    model = joblib.load("scamshield_url_model.pkl")

    with open("url_features.json", "r") as f:
        features = json.load(f)

    return model, features


model, url_features = load_model()


# Extract URL features
def extract_url_features(url):

    url = url.strip()

    if not re.match(r"^https?://", url, re.I):
        url = "http://" + url

    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()

    # 1. IP address
    try:
        ipaddress.ip_address(hostname)
        having_ip = -1
        subdomain = -1
    except ValueError:
        having_ip = 1

        # 2. URL length
        # 3. Shortening service
        shortening_services = [
            "bit.ly", "tinyurl.com", "goo.gl",
            "t.co", "ow.ly", "is.gd",
            "buff.ly", "adf.ly"
        ]

        # 4. Subdomain count
        dots = hostname.count(".")

        if dots <= 1:
            subdomain = -1
        elif dots == 2:
            subdomain = 0
        else:
            subdomain = 1

    length = len(url)

    if length < 54:
        url_length = -1
    elif length <= 75:
        url_length = 0
    else:
        url_length = 1

    short_service = (
        -1 if any(
            service in hostname
            for service in shortening_services
        ) else 1
    )

    # 5. @ symbol
    having_at = -1 if "@" in url else 1

    # 6. Double slash redirecting
    after_scheme = re.sub(
        r"^https?://", "", url, flags=re.I
    )

    double_slash = -1 if "//" in after_scheme else 1

    # 7. Hyphen in hostname
    prefix_suffix = -1 if "-" in hostname else 1

    # 8. HTTPS token in hostname
    https_token = (
        -1 if "https" in hostname else 1
    )

    return {
        "having_ip_address": having_ip,
        "url_length": url_length,
        "shortining_service": short_service,
        "having_at_symbol": having_at,
        "double_slash_redirecting": double_slash,
        "prefix_suffix": prefix_suffix,
        "having_sub_domain": subdomain,
        "https_token": https_token
    }


# Website interface
st.title("🛡️ ScamShield AI")

st.subheader("Detect Scams. Stay Safe.")

st.write(
    "AI-powered phishing URL risk detection system."
)

st.divider()

url = st.text_input(
    "Enter Website URL",
    placeholder="https://example.com"
)


if st.button("Analyze URL", use_container_width=True):

    if not url.strip():

        st.warning("Please enter a URL.")

    else:

        normalized_url = (
            url if "://" in url else "http://" + url
        )

        parsed = urlparse(normalized_url)

        if not parsed.hostname or "." not in parsed.hostname:

            st.error("Please enter a valid website URL.")

        else:

            features = extract_url_features(url)

            input_df = pd.DataFrame(
                [features],
                columns=url_features
            )

            prediction = model.predict(input_df)[0]

            phishing_index = list(
                model.classes_
            ).index(-1)

            probability = model.predict_proba(
                input_df
            )[0][phishing_index]

            st.subheader("Analysis Result")

            st.metric(
                "Estimated Phishing Probability",
                f"{probability * 100:.2f}%"
            )

            st.progress(float(probability))

            if prediction == -1:

                st.error(
                    "⚠️ Potential Phishing Website — Be Careful!"
                )

                st.write(
                    "Avoid entering passwords or payment details."
                )

            else:

                st.success(
                    "Likely Legitimate Website"
                )

            with st.expander("View Extracted URL Features"):

                st.dataframe(input_df)

            st.warning(
                "Experimental educational prototype. "
                "Predictions can be incorrect. "
                "A low phishing score does not guarantee safety."
            )


st.divider()

st.subheader("About ScamShield AI")

st.write(
    "ScamShield AI uses a trained Random Forest "
    "machine learning model to estimate phishing URL risk."
)

st.caption(
    "College Machine Learning Project | ScamShield AI"
)
