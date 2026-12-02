import streamlit as st
from main import podsumowanie
failed_login_count, successful_login_count, alerts = podsumowanie()
st.title("Mini SOC - Security Log Analyzer")
st.subheader("Security Operations Center")
st.write("Monitorowanie i analiza zdarzeń bezpieczeństwa.")
st.write("System wykrywania podejrzanych prób logowania")
col1, col2, col3 = st.columns(3)

col1.metric("Failed logins",failed_login_count)
col2.metric("Successful logins", successful_login_count)
col3.metric("security alert", len(alerts))

st.subheader("Security Events")

events = [
    {"IP": "192.168.1.10", "Event": "Failed login"},
    {"IP": "192.168.1.10", "Event": "Successful login"},
    {"IP": "192.168.1.30", "Event": "Failed login"}
]

st.dataframe(events)