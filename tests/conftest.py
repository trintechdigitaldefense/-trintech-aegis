"""Shared test environment must be configured before any AEGIS module is imported."""
import os
os.environ.setdefault("AEGIS_API_KEY","test-key")
