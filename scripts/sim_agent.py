#!/usr/bin/env python3
"""Simulated agent: reproduces the fsociety BEACON/TASK/RESULT protocol over
HTTP to test C2 resilience without a Windows VM.

Same loop as payload_main(): beacon every 5 s, reconnect every 30 s when the
C2 is unreachable. Each beacon is one HTTP request (polling), matching the
real implant. Traffic is XOR-encrypted when FS_TRAFFIC_KEY is set.
"""
import http.client
import os
import time

HOST = "127.0.0.1"
PORT = 8080
BEACON_INTERVAL = 5
RECONNECT_DELAY = 30
AGENT_ID = "agent-test"


def xor_key():
    key = os.environ.get("FS_TRAFFIC_KEY", "")
    return key.encode("utf-8") if key else b""


def xor(data, key):
    if not key:
        return data
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def http_request(method, path, body=""):
    """One HTTP request = one C2 message. Returns the decoded body, or None."""
    key = xor_key()
    conn = http.client.HTTPConnection(HOST, PORT, timeout=10)
    try:
        conn.request(method, path, body=xor(body.encode("utf-8"), key))
        resp = conn.getresponse()
        return xor(resp.read(), key).decode(errors="replace")
    except OSError:
        return None
    finally:
        conn.close()


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def run():
    while True:
        reply = http_request("POST", "/beacon", AGENT_ID)
        if reply is None:
            log("C2 unreachable - retry in 30 s")
            time.sleep(RECONNECT_DELAY)
            continue

        reply = reply.strip()
        if reply == "RECONNECT":
            log("reconnect requested by C2")
            time.sleep(RECONNECT_DELAY)
            continue
        if reply != "NONE":
            log(f"task received: {reply!r}")
            http_request("POST", "/result", f"{AGENT_ID} sim_output:{reply}")
            log("result sent")

        time.sleep(BEACON_INTERVAL)


if __name__ == "__main__":
    run()
