#!/usr/bin/env python3
"""Agent simulé : reproduit le protocole BEACON/TASK/RESULT de l'implant
fsociety pour tester la résilience du C2 sans VM Windows.

Boucle identique à payload_main() : beacon toutes les 5 s, reconnexion
toutes les 30 s si le C2 est injoignable ou si la session tombe."""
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
    """Le serveur répond en un seul send() : on considère le message complet
    dès qu'un premier chunk arrive."""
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
            log("C2 injoignable - nouvelle tentative dans 30 s")
            time.sleep(RECONNECT_DELAY)
            continue
        log("session etablie avec le C2")
        while True:
            try:
                s.sendall(f"BEACON {AGENT_ID}".encode())
            except OSError:
                break
            reply = recv_msg(s)
            if reply is None:
                log("session perdue (C2 arrete ?)")
                break
            reply = reply.strip()
            if reply != "NONE":
                log(f"tache recue : {reply!r}")
                payload = f"RESULT {AGENT_ID} sim_output:{reply}"
                try:
                    s.sendall(payload.encode())
                except OSError:
                    break
                log("resultat envoye")
            time.sleep(BEACON_INTERVAL)
        try:
            s.close()
        except OSError:
            pass
        log("reconnexion dans 30 s")
        time.sleep(RECONNECT_DELAY)


if __name__ == "__main__":
    run()
