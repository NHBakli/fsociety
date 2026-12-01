#!/usr/bin/env python3
"""Test de résilience du C2 : l'implant (simulé par scripts/sim_agent.py)
doit survivre à un redémarrage du serveur fsociety-server et se
réenregistrer automatiquement, sans intervention opérateur.

Scénario :
  1. démarrage du serveur C2
  2. démarrage de l'agent simulé (boucle BEACON toutes les 5 s)
  3. TASK + RESULT avant redémarrage
  4. kill -9 du serveur
  5. redémarrage du serveur
  6. l'agent doit se réenregistrer et reprendre TASK/RESULT
"""
import socket
import subprocess
import sys
import time

SERVER = "./server/fsociety-server"
CTRL_HOST = "127.0.0.1"
CTRL_PORT = 5555


def ctrl(msg):
    """Une commande contrôleur = une connexion (protocole du serveur :
    connect -> envoie -> réponse -> close)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    try:
        s.connect((CTRL_HOST, CTRL_PORT))
        s.sendall(msg.encode())
        data = b""
        while True:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
        return data.decode(errors="replace").strip()
    except OSError as e:
        return f"<conn failed: {e}>"
    finally:
        s.close()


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

    print("== 1. Demarrage du serveur C2 ==", flush=True)
    srv = subprocess.Popen([SERVER], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, text=True)
    time.sleep(1)
    check("serveur demarre", srv.poll() is None,
          "serveur mort" if srv.poll() is not None else "")

    print("== 2. Demarrage de l'agent simule ==", flush=True)
    ag = subprocess.Popen([sys.executable, "scripts/sim_agent.py"],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True)
    time.sleep(1)

    ok = wait_until(lambda: "agent-test" in ctrl("LIST"), 15)
    check("agent enregistre aupres du C2", ok)

    print("== 3. TASK/RESULT avant redemarrage ==", flush=True)
    check("TASK accepte", ctrl("TASK agent-test whoami") == "OK")

    res = ""
    def got_result():
        nonlocal res
        res = ctrl("RESULT agent-test")
        return res not in ("NONE", "") and not res.startswith("<conn failed")

    ok = wait_until(got_result, 10)
    check("resultat recupere avant redemarrage", ok, res[:60] if ok else res)

    print("== 4. Arret brutal du C2 (kill -9) ==", flush=True)
    srv.kill()
    srv.wait()
    time.sleep(8)  # l'agent detecte la coupure et retente sa connexion
    check("C2 arrete", True)

    print("== 5. Redemarrage du C2 ==", flush=True)
    srv2 = subprocess.Popen([SERVER], stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    time.sleep(1)
    check("C2 redemarre", srv2.poll() is None)

    ok = wait_until(lambda: "agent-test" in ctrl("LIST"), 60)
    check("agent reenregistre apres redemarrage du C2", ok)

    if ok:
        check("TASK accepte (post-restart)",
              ctrl("TASK agent-test systeminfo") == "OK")
        res = ""
        ok2 = wait_until(got_result, 10)
        check("resultat recupere (post-restart)", ok2,
              res[:60] if ok2 else res)

    print("== 6. Nettoyage ==", flush=True)
    ag.kill()
    ag.wait()
    srv2.kill()
    srv2.wait()

    failed = [r for r in results if not r[1]]
    print("\n== BILAN ==", flush=True)
    for name, ok_, detail in results:
        print(f"  [{'PASS' if ok_ else 'FAIL'}] {name}", flush=True)
    print(f"{len(results) - len(failed)}/{len(results)} tests OK", flush=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
