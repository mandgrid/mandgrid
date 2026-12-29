#!/usr/bin/env python3
"""In-sandbox MCP stdio shim (bound in as /mandgrid-mcp-shim.py).

The sanitized .mcp.json points stdio servers at this shim instead
of the real command. It bridges the agent's stdin/stdout to the
host-side MCP proxy over a bind-mounted unix socket, where the
real server runs with its credentials. Bare -S script, no imports
beyond stdlib basics: startup cost is paid per MCP server.
"""

import socket
import sys
import threading


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: mandgrid-mcp-shim <socket-path>", file=sys.stderr)
        return 2
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(sys.argv[1])

    def to_stdout():
        try:
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
        except OSError:
            pass

    t = threading.Thread(target=to_stdout, daemon=True)
    t.start()
    try:
        while True:
            data = sys.stdin.buffer.read1(65536)
            if not data:
                break
            sock.sendall(data)
    except OSError:
        pass
    try:
        sock.shutdown(socket.SHUT_WR)
    except OSError:
        pass
    t.join(timeout=5)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
