import socket
import subprocess
import sys
import threading

INNER = """
import socket, sys, threading
s = socket.create_connection(("127.0.0.1", PORT))
def up():
    while True:
        b = sys.stdin.buffer.read1(65536)
        if not b:
            break
        s.sendall(b)
    s.shutdown(socket.SHUT_WR)
threading.Thread(target=up, daemon=True).start()
while True:
    b = s.recv(65536)
    if not b:
        break
    sys.stdout.buffer.write(b)
    sys.stdout.buffer.flush()
"""


def pump(read, write, done):
    try:
        while True:
            b = read(65536)
            if not b:
                break
            write(b)
    except OSError:
        pass
    finally:
        done()


def serve(conn, container, port):
    p = subprocess.Popen(
        ["docker", "exec", "-i", container, "python3", "-c", INNER.replace("PORT", str(port))],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )

    def to_container(b):
        p.stdin.write(b)
        p.stdin.flush()

    def close_in():
        try:
            p.stdin.close()
        except OSError:
            pass

    def close_out():
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    a = threading.Thread(target=pump, args=(conn.recv, to_container, close_in), daemon=True)
    a.start()
    pump(p.stdout.read1, conn.sendall, close_out)
    a.join()
    p.wait()
    conn.close()


def main():
    listen, container, port = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
    srv = socket.create_server(("127.0.0.1", listen))
    print(f"relay 127.0.0.1:{listen} -> {container}:{port}", flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=serve, args=(conn, container, port), daemon=True).start()


if __name__ == "__main__":
    main()
