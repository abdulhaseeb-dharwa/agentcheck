"""Call a server as the signed demo agent: python call.py [url]

Works against this example (port 8000) and the axum one (port 3000).
"""

import sys

import httpx

from agentvetted.httpx import AgentAuth
from app import DEMO_SIGNER

url = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000/rooms"
res = httpx.get(url, auth=AgentAuth(DEMO_SIGNER))
print(res.status_code)
print(res.text)
