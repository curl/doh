import os
import socket
import subprocess
import unittest


class ProxyTest(unittest.TestCase):
    def test_request_uses_proxy_before_and_after_positionals(self):
        for position in ("before", "after", "attached", "environment"):
            with self.subTest(position=position), socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(1)
                listener.settimeout(5)
                proxy = "127.0.0.1:%d" % listener.getsockname()[1]
                args = ["./doh", "-tA"]
                target = ["example.com", "http://example.invalid/dns-query"]
                env = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}
                if position == "environment":
                    env["http_proxy"] = proxy
                    args += target
                elif position == "attached":
                    args += ["-p" + proxy] + target
                elif position == "before":
                    args += ["-p", proxy] + target
                else:
                    args += target + ["-p", proxy]
                proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
                try:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(5)
                        request = conn.recv(4096)
                        conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    _, stderr = proc.communicate(timeout=5)
                    self.assertIn(b"POST http://example.invalid/dns-query ", request)
                    self.assertIn(b"502", stderr)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    proc.communicate()

    def test_missing_proxy_argument(self):
        proc = subprocess.run(["./doh", "example.com", "-p"],
                              capture_output=True, timeout=5)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(b"proxy not specified", proc.stderr)


if __name__ == "__main__":
    unittest.main()
