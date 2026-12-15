#!/usr/bin/env python3
"""C2 resilience test: the implant (simulated by scripts/sim_agent.py) must
survive a fsociety-server restart and re-register automatically, without
operator intervention.

Scenario:
  1. start the C2 server
  2. start the simulated agent (BEACON loop every 5 s)
  3. TASK + RESULT before the restart
  4. kill -9 the server
  5. restart the server
  6. the agent must re-register and resume TASK/RESULT
"""
import http.client
import os
import subprocess
import sys
import time

SERVER = "./server/fsociety-server"
CTRL_HOST = "127.0.0.1"
CTRL_PORT = 8081


def xor(data, key):
    if not key:
        return data
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def command_to_http(msg):
    """Map a C2 command string onto an HTTP method/path/body."""
    if msg == "LIST":
        return ("GET", "/list", "")
    if msg.startswith("TASK "):
        return ("POST", "/task", msg[5:])
    if msg.startswith("RESULT "):
        return ("GET", f"/result?id={msg[7:]}", "")
    if msg == "RECONNECT_ALL":
        return ("POST", "/reconnect", "")
    return None


def ctrl(msg):
    """One controller command = one HTTP request. Traffic is XOR-encrypted
    with the shared key when FS_TRAFFIC_KEY is set."""
    key = os.environ.get("FS_TRAFFIC_KEY", "").encode("utf-8")
    mapped = command_to_http(msg)
    if mapped is None:
        return "<unknown command>"

    method, path, body = mapped
    conn = http.client.HTTPConnection(CTRL_HOST, CTRL_PORT, timeout=5)
    try:
        conn.request(method, path, body=xor(body.encode("utf-8"), key))
        resp = conn.getresponse()
        return xor(resp.read(), key).decode(errors="replace").strip()
    except OSError as exc:
        return f"<conn failed: {exc}>"
    finally:
        conn.close()


def wait_until(fn, timeout=40, interval=1):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if fn():
            return True
        time.sleep(interval)
    return False


def main():
    results = []

    def check(name, ok, detail=""):
        results.append((name, ok, detail))
        print(f"{'PASS' if ok else 'FAIL'} - {name}" +
              (f" ({detail})" if detail else ""), flush=True)

    print("== 1. Start C2 server ==", flush=True)
    srv = subprocess.Popen([SERVER], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
    time.sleep(1)
    check("server started", srv.poll() is None,
          "server dead" if srv.poll() is not None else "")

    print("== 2. Start simulated agent ==", flush=True)
    ag = subprocess.Popen([sys.executable, "scripts/sim_agent.py"],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True)
    time.sleep(1)

    ok = wait_until(lambda: "agent-test" in ctrl("LIST"), 15)
    check("agent registered with C2", ok)

    print("== 3. TASK/RESULT before restart ==", flush=True)
    check("TASK accepted", ctrl("TASK agent-test whoami") == "OK")

    res = ""
    def got_result():
        nonlocal res
        res = ctrl("RESULT agent-test")
        return res not in ("NONE", "") and not res.startswith("<conn failed")

    ok = wait_until(got_result, 10)
    check("result received before restart", ok, res[:60] if ok else res)

    print("== 4. Hard C2 stop (kill -9) ==", flush=True)
    srv.kill()
    srv.wait()
    time.sleep(8)  # the agent notices the disconnect and retries
    check("C2 stopped", True)

    print("== 5. C2 restart ==", flush=True)
    srv2 = subprocess.Popen([SERVER], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    time.sleep(1)
    check("C2 restarted", srv2.poll() is None)

    ok = wait_until(lambda: "agent-test" in ctrl("LIST"), 60)
    check("agent re-registered after C2 restart", ok)

    if ok:
        check("TASK accepted (post-restart)",
              ctrl("TASK agent-test systeminfo") == "OK")
        res = ""
        ok2 = wait_until(got_result, 10)
        check("result received (post-restart)", ok2,
              res[:60] if ok2 else res)

    print("== 6. Cleanup ==", flush=True)
    ag.kill()
    ag.wait()
    srv2.kill()
    srv2.wait()

    failed = [r for r in results if not r[1]]
    print("\n== SUMMARY ==", flush=True)
    for name, ok_, detail in results:
        print(f"  [{'PASS' if ok_ else 'FAIL'}] {name}", flush=True)
    print(f"{len(results) - len(failed)}/{len(results)} tests OK", flush=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
