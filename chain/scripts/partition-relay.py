import signal
import socket
import sys
import threading

lock = threading.Lock()
cut = False
live = set()


def pump(src, dst, pair):
    try:
        while True:
            b = src.recv(65536)
            if not b:
                break
            dst.sendall(b)
    except OSError:
        pass
    for s in (src, dst):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    with lock:
        live.discard(pair)
    for s in pair:
        s.close()


def serve(listener, target):
    while True:
        client, _ = listener.accept()
        with lock:
            refused = cut
        if refused:
            client.close()
            continue
        try:
            upstream = socket.create_connection(("127.0.0.1", target), timeout=2)
            upstream.settimeout(None)
        except OSError:
            client.close()
            continue
        pair = (client, upstream)
        with lock:
            live.add(pair)
        threading.Thread(target=pump, args=(client, upstream, pair), daemon=True).start()
        threading.Thread(target=pump, args=(upstream, client, pair), daemon=True).start()


def set_cut(value):
    global cut
    with lock:
        cut = value
        pairs = list(live) if value else []
        if value:
            live.clear()
    for pair in pairs:
        for s in pair:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            s.close()


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: partition-relay.py LISTEN:TARGET ...  (SIGUSR1 cuts, SIGUSR2 heals)")
    signal.signal(signal.SIGUSR1, lambda *_: set_cut(True))
    signal.signal(signal.SIGUSR2, lambda *_: set_cut(False))
    for spec in sys.argv[1:]:
        listen, target = (int(x) for x in spec.split(":"))
        listener = socket.socket()
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", listen))
        listener.listen(64)
        threading.Thread(target=serve, args=(listener, target), daemon=True).start()
    print("ready", flush=True)
    while True:
        signal.pause()


if __name__ == "__main__":
    main()
