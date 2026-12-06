"""Run two synthetic application services on one isolated wired bench host."""

import argparse
import ipaddress
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


MODES = ('normal', 'down', 'lag', 'appfail', 'slow')


class BenchHandler(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, *args):
        pass

    def reply(self, code, body):
        self.send_response(code)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        mode = self.server.mode
        path = self.path.partition('?')[0]
        try:
            if path == '/speed.bin':
                self.download(mode == 'slow')
            elif path in ('/service-1/ready', '/service-1/check', '/service-2/ready', '/service-2/check'):
                self.check_application(path, mode)
            else:
                self.reply(404, b'unknown endpoint\n')
        except OSError:
            # A probe can time out or close its socket before a delayed reply finishes.
            return

    def check_application(self, path, mode):
        service_one = path.startswith('/service-1/')
        if service_one and mode == 'down':
            self.reply(503, b'service unavailable\n')
            return
        if service_one and mode in ('lag', 'slow'):
            time.sleep(0.4)
        if path.endswith('/ready'):
            self.reply(200, b'ok\n')
            return
        if service_one and mode == 'appfail':
            self.reply(500, b'synthetic job failed\n')
            return
        # Exercise one small deterministic job. The second application is the control.
        value = sum(range(1, 7)) * (2 if service_one else 3)
        self.reply(200, f'result={value}\n'.encode('ascii'))

    def download(self, slow):
        if not self.server.transfer_lock.acquire(blocking=False):
            self.reply(429, b'one transfer at a time\n')
            return
        try:
            size = self.server.payload_bytes
            self.send_response(200)
            self.send_header('Content-Type', 'application/octet-stream')
            self.send_header('Content-Length', str(size))
            self.end_headers()
            started = time.monotonic()
            chunk = b'x' * 32768
            for offset in range(0, size, len(chunk)):
                part = chunk[:min(len(chunk), size - offset)]
                if slow:
                    deadline = started + (offset + len(part)) / 500_000  # 4 Mbit/s
                    time.sleep(max(0, deadline - time.monotonic()))
                self.wfile.write(part)
        finally:
            self.server.transfer_lock.release()


class BenchServer(ThreadingHTTPServer):
    request_queue_size = 8

    def __init__(self, address, allowed_ip, payload_bytes):
        self.allowed_ip = allowed_ip
        self.payload_bytes = payload_bytes
        self.mode = 'normal'
        self.transfer_lock = threading.Lock()
        super().__init__(address, BenchHandler)

    def verify_request(self, request, address):
        return address[0] == self.allowed_ip


def bench_ip(value):
    try:
        address = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc
    if address.is_unspecified or address.is_multicast or int(address) == 2**32 - 1:
        raise argparse.ArgumentTypeError('Use a specific IPv4 address')
    return str(address)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bind', required=True, type=bench_ip, help='wired IPv4 address of this host')
    parser.add_argument('--allow', required=True, type=bench_ip, help='Pi Ethernet IPv4 address')
    parser.add_argument('--port', type=int, default=8081)
    parser.add_argument('--bytes', type=int, default=2 * 1024**2, dest='payload_bytes')
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or not 65536 <= args.payload_bytes <= 4 * 1024**2:
        parser.error('port must be 1-65535 and bytes must be 65536-4194304')
    try:
        with BenchServer((args.bind, args.port), args.allow, args.payload_bytes) as server:
            listener = threading.Thread(target=server.serve_forever, daemon=True)
            listener.start()
            print(f'Bench listening on http://{args.bind}:{args.port}; accepts {args.allow} only.')
            print('Modes: normal, down, lag, appfail, slow. Type quit to stop.')
            try:
                while True:
                    command = input(f'{server.mode}> ').strip().lower()
                    if command == 'quit':
                        break
                    if command in MODES:
                        server.mode = command
                    elif command:
                        print('Use normal, down, lag, appfail, slow, or quit.')
            except (KeyboardInterrupt, EOFError):
                pass
            finally:
                server.shutdown()
                listener.join()
    except OSError as exc:
        parser.exit(1, f'Bench host: {exc}\n')


if __name__ == '__main__':
    main()
