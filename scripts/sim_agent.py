#!/usr/bin/env python3
"""Simulated agent: reproduces the fsociety BEACON/TASK/RESULT protocol to
test C2 resilience without a Windows VM.

Same loop as payload_main(): beacon every 5 s, reconnect every 30 s when the
C2 is unreachable or the session drops.
"""
import socket
import time

HOST = "127.0.0.1"
PORT = 4444
BEACON_INTERVAL = 5
RECONNECT_DELAY = 30
AGENT_ID = "agent-test"


def connect():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.settimeout(10)
        s.connect((HOST, PORT))
        return s
    except OSError:
        s.close()
        return None


def recv_msg(s, timeout=1.0):
    """The server answers with a single send(): treat the message as complete
    as soon as the first chunk arrives."""
    s.settimeout(timeout)
    try:
        data = s.recv(4096)
    except socket.timeout:
        return None
    if not data:
        return None
    return data.decode(errors="replace")


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def run():
    while True:
        s = connect()
        if s is None:
            log("C2 unreachable - retry in 30 s")
            time.sleep(RECONNECT_DELAY)
            continue
        log("session established with C2")
        while True:
            try:
                s.sendall(f"BEACON {AGENT_ID}".encode())
            except OSError:
                break
            reply = recv_msg(s)
            if reply is None:
                log("session lost (C2 stopped?)")
                break
            reply = reply.strip()
            if reply == "RECONNECT":
                log("reconnect requested by C2")
                break
            if reply != "NONE":
                log(f"task received: {reply!r}")
                payload = f"RESULT {AGENT_ID} sim_output:{reply}"
                try:
                    s.sendall(payload.encode())
                except OSError:
                    break
                log("result sent")
            time.sleep(BEACON_INTERVAL)
        try:
            s.close()
        except OSError:
            pass
        log("reconnecting in 30 s")
        time.sleep(RECONNECT_DELAY)


if __name__ == "__main__":
    run()
