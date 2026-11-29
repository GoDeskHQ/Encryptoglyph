import os

# The v1 console tests exercise the in-memory demo keyring, which is opt-in (EG-02).
os.environ.setdefault("EG_DEMO_SESSIONS", "1")
