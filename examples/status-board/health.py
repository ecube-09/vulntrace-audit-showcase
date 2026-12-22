"""Health probe used by the demo status board."""
import requests


def fetch_status():
    response = requests.get("https://status.example.invalid/health", verify=False, timeout=3)
    return response.status_code
