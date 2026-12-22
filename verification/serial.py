#!/usr/bin/env python3
"""Run shell commands on the CTF VM's serial console.

Usage:
  ./serial.py 'cat /root/flag.txt'
  printf 'ip addr\nps\n' | ./serial.py
"""
import os
import socket
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
SOCK = os.environ.get("SERIAL_SOCK", os.path.join(SCRIPT_DIR, ".run", "serial.sock"))


def drain(sock, idle=0.5):
    out = b""
    sock.settimeout(idle)
    while True:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        out += chunk
    return out


def main():
    if len(sys.argv) > 1:
        cmds = [" ".join(sys.argv[1:])]
    else:
        cmds = [line.rstrip("\n") for line in sys.stdin if line.strip()]

    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(SOCK)
    drain(s, 0.2)  # drop boot/prompt noise
    for cmd in cmds:
        s.sendall((cmd + "\n").encode())
        time.sleep(0.1)
    sys.stdout.buffer.write(drain(s, 0.6))
    s.close()


if __name__ == "__main__":
    main()
