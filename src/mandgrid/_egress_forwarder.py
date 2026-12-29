"""In-sandbox forwarder: 127.0.0.1:<port> -> unix socket -> host relay.

Runs as the sandbox payload's parent: starts the TCP listener inside
the (otherwise empty) network namespace, forks, execs the real argv
in the child, forwards connections to the host-side EgressRelay via
the bind-mounted unix socket, and exits with the child's status.

The child inherits the terminal fds untouched, so interactive agents
keep their TTY. HTTPS_PROXY/HTTP_PROXY are set by the runner.
"""

from __future__ import annotations

import os
import signal
import socket
import sys
import threading


def _copy(src: socket.socket, dst: socket.socket):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def _handle(client: socket.socket, sock_path: str):
    try:
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        upstream.connect(sock_path)
    except OSError:
        client.close()
        return
    t = threading.Thread(target=_copy, args=(client, upstream),
                         daemon=True)
    t.start()
    _copy(upstream, client)
    t.join(timeout=5)
    client.close()
    upstream.close()


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    sock_path, port = None, 18080
    while argv and argv[0] in ("--sock", "--port"):
        if argv[0] == "--sock":
            sock_path = argv[1]
        else:
            port = int(argv[1])
        argv = argv[2:]
    if not sock_path or not argv or argv[0] != "--" or len(argv) < 2:
        print("usage: _egress_forwarder --sock P --port N -- argv...",
              file=sys.stderr)
        return 2
    argv = argv[1:]

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(64)

    pid = os.fork()
    if pid == 0:
        # Child: the real payload. Drop our PYTHONPATH so the agent's
        # own python does not import mandgrid by accident.
        listener.close()
        env = dict(os.environ)
        env.pop("PYTHONPATH", None)
        try:
            os.execvpe(argv[0], argv, env)
        except OSError as e:
            print(f"mandgrid: cannot exec {argv[0]}: {e}",
                  file=sys.stderr)
            os._exit(127)

    def accept_loop():
        while True:
            try:
                client, _ = listener.accept()
            except OSError:
                return
            threading.Thread(target=_handle, args=(client, sock_path),
                             daemon=True).start()

    threading.Thread(target=accept_loop, daemon=True).start()

    def forward_signal(signum, _frame):
        try:
            os.kill(pid, signum)
        except OSError:
            pass

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, forward_signal)

    while True:
        try:
            _, status = os.waitpid(pid, 0)
            break
        except InterruptedError:
            continue
    listener.close()
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
