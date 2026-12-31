#!/usr/bin/env python3
"""Thử install.sh và uninstall.sh trên một máy Ubuntu thật có systemd.

    sudo GOPROXY_TEST_THIS_MACHINE=1 python3 test/install/test_install.py THƯ_MỤC_RELEASE

THƯ_MỤC_RELEASE do scripts/build-release.sh tạo. Không cần Internet: trang Release,
upstream và server đích đều là bản giả chạy trong file này. Script trả lời các câu hỏi
qua một terminal giả, giống người dùng gõ tay.

Bài thử XÓA dịch vụ, cấu hình và CA của goproxy trên máy, nên chỉ chạy trên máy dùng một lần.
"""

import base64
import contextlib
import hashlib
import http.server
import os
import pathlib
import pty
import pwd
import re
import select
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings

ROOT = pathlib.Path(__file__).resolve().parents[2]
ETC = pathlib.Path("/etc/goproxy")
VAR = pathlib.Path("/var/lib/goproxy")
BIN = pathlib.Path("/usr/local/bin/goproxy-mitm")
# Có tên module như bản thật, nhưng hệ điều hành không chạy được.
BROKEN = b"\x7fELF github.com/rimtau/goproxy-mitm"
UNITS = pathlib.Path("/etc/systemd/system")
CA = VAR / ".config/goproxy-mitm/ca"
FLOWS = VAR / "flows.jsonl"
USER = "khach-hang"
# Đủ các ký tự mà shell và systemd hiểu theo nghĩa riêng.
PASSWORD = r""" p$HOME`id`"q'\\n%s\\\"%%h#;&\ é=* """
ARCH = {"x86_64": "amd64", "aarch64": "arm64"}[os.uname().machine]
ASSET = "goproxy-mitm-linux-" + ARCH


def run(*args, check=True, **kw):
    p = subprocess.run([str(a) for a in args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, **kw)
    if check and p.returncode != 0:
        raise AssertionError(f"{args} exited {p.returncode}:\n{p.stdout}")
    return p.stdout


def sha(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def snapshot(*roots):
    """Nội dung, quyền và chủ của mọi file trong roots."""
    result = {}
    for root in roots:
        for p in [root, *root.rglob("*")]:
            st = p.lstat()
            result[str(p)] = (oct(st.st_mode), st.st_uid, st.st_gid, sha(p) if p.is_file() else None)
    return result


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body=b"", **headers):
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k.replace("_", "-"), v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


def serve(handler, tls=None):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    s.daemon_threads = True
    if tls:
        s.socket = tls.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


class Releases:
    """Trang Release giả, có cùng đường dẫn như GitHub."""

    def __init__(self):
        self.latest, self.files = None, {}
        outer = self

        class H(Handler):
            def do_GET(self):
                if self.path == "/releases/latest" and outer.latest:
                    return self.reply(302, Location=f"/releases/tag/{outer.latest}")
                if self.path.startswith("/releases/tag/"):
                    return self.reply(200, b"page")
                body = outer.files.get(self.path.removeprefix("/releases/download/"))
                return self.reply(404) if body is None else self.reply(200, body)

            do_HEAD = do_GET

        self.url = f"http://127.0.0.1:{serve(H).server_port}/releases"

    def publish(self, tag, binary, listed=None):
        """listed là nội dung dùng để tính SHA256SUMS, mặc định là chính binary."""
        digest = hashlib.sha256(binary if listed is None else listed).hexdigest()
        self.files[f"{tag}/{ASSET}"] = binary
        self.files[f"{tag}/SHA256SUMS"] = f"{digest}  {ASSET}\n{'0' * 64}  goproxy-mitm-linux-other\n".encode()
        self.latest = tag


class Upstream:
    """Upstream giả đòi user và mật khẩu; mọi CONNECT đều được nối tới origin."""

    def __init__(self, origin_port):
        self.accepted, self.refused = 0, 0
        want = "Basic " + base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()
        outer = self

        class H(Handler):
            def ok(self):
                if self.headers.get("Proxy-Authorization") == want:
                    outer.accepted += 1
                    return True
                outer.refused += 1
                self.reply(407, Proxy_Authenticate='Basic realm="x"')
                return False

            def do_GET(self):
                if self.ok():
                    self.reply(200, b"hello over http")

            def do_CONNECT(self):
                if not self.ok():
                    return
                with socket.create_connection(("127.0.0.1", origin_port)) as origin:
                    self.send_response(200)
                    self.end_headers()
                    pair = [self.connection, origin]
                    while True:
                        for s in select.select(pair, [], [], 30)[0] or [None]:
                            data = s.recv(65536) if s else b""
                            if not data:
                                self.close_connection = True
                                return
                            pair[s is pair[0]].sendall(data)

        self.port = serve(H).server_port


class Origin(Handler):
    def do_GET(self):
        self.reply(200, b"hello over https")


def talk(script, answers=(), env=None, timeout=60):
    """Chạy script trong một terminal giả. answers là các cặp (câu hỏi, trả lời) theo thứ tự.

    Trả về (mã thoát, mọi thứ hiện trên màn hình).
    """
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.update(env or {})
        os.chdir("/")
        os.execvp("bash", ["bash", str(script)])
    out, seen, answers, deadline = "", 0, list(answers), time.time() + timeout
    raw = b""
    while True:
        if time.time() > deadline:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            raise AssertionError(f"timed out waiting for {answers[:1] or 'exit'}; screen:\n{out}")
        if select.select([fd], [], [], 0.2)[0]:
            try:
                data = os.read(fd, 65536)
            except OSError:
                data = b""
            if not data:
                break
            raw += data
            out = raw.decode(errors="replace")
        if answers and (at := out.find(answers[0][0], seen)) >= 0:
            seen = at + len(answers[0][0])
            time.sleep(0.1)  # để read tắt echo xong
            os.write(fd, answers.pop(0)[1].encode() + b"\n")
    os.close(fd)
    code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    if answers:
        raise AssertionError(f"exit {code} without asking {answers[0][0]!r}; screen:\n{out}")
    return code, out


def show(unit, prop):
    return run("systemctl", "show", "-P", prop, unit).strip()


def wipe():
    """Đưa máy về trạng thái chưa cài gì."""
    for unit in ("goproxy", "debug-proxy"):
        run("systemctl", "disable", "--now", unit, check=False)
        (UNITS / f"{unit}.service").unlink(missing_ok=True)
        run("systemctl", "reset-failed", unit, check=False)
    run("systemctl", "daemon-reload")
    for d in (ETC, VAR):
        shutil.rmtree(d, ignore_errors=True)
    for f in (BIN, pathlib.Path("/usr/local/bin/my-proxy")):
        f.unlink(missing_ok=True)
    run("userdel", "goproxy", check=False)


class InstallTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v1 = (RELEASE / ASSET).read_bytes()
        cls.v2 = cls.v1 + b"\nv2"  # vẫn chạy được, nhưng SHA-256 khác
        cls.releases = Releases()
        cls.env = {"GOPROXY_RELEASES_URL": cls.releases.url}
        cls.tmp = pathlib.Path(tempfile.mkdtemp())
        # Server đích có chứng chỉ mà hệ thống tin, vì proxy luôn kiểm tra chứng chỉ thật.
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
            "-subj", "/CN=target.test", "-addext", "subjectAltName=DNS:target.test",
            "-keyout", cls.tmp / "key.pem", "-out", cls.tmp / "cert.pem")
        cls.trusted = pathlib.Path("/usr/local/share/ca-certificates/goproxy-test-origin.crt")
        shutil.copy(cls.tmp / "cert.pem", cls.trusted)
        run("update-ca-certificates")
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cls.tmp / "cert.pem", cls.tmp / "key.pem")
        cls.upstream = Upstream(serve(Origin, tls).server_port)

    @classmethod
    def tearDownClass(cls):
        wipe()
        cls.trusted.unlink()
        run("update-ca-certificates", "--fresh")
        shutil.rmtree(cls.tmp)

    def setUp(self):
        wipe()
        self.releases.publish("v0.0.1", self.v1)
        self.since = f"@{int(time.time())}"

    # Các bước dùng chung

    def questions(self):
        return [("Upstream: ", f"http://127.0.0.1:{self.upstream.port}"), ("User: ", USER), ("Mật khẩu: ", PASSWORD)]

    def install(self, answers=(), ok=True, **env):
        code, out = talk(ROOT / "install.sh", answers, {**self.env, **env})
        print(f"\n--- install.sh, exit {code}\n{out}", flush=True)
        self.assertEqual(code == 0, ok, out)
        self.assertNotIn(PASSWORD.strip(), out)
        return out

    def uninstall(self, *answers, ok=True):
        code, out = talk(ROOT / "uninstall.sh", answers)
        print(f"\n--- uninstall.sh, exit {code}\n{out}", flush=True)
        self.assertEqual(code == 0, ok, out)
        return out

    def curl(self, url, *args, port=8080):
        return run("curl", "-sS", "--noproxy", "", "--max-time", "20", "-x", f"http://127.0.0.1:{port}", *args, url)

    def check_traffic(self, *ca_command, port=8080):
        """HTTP và HTTPS đã giải mã đều đi qua upstream với đúng user và mật khẩu."""
        accepted, refused = self.upstream.accepted, self.upstream.refused
        self.assertEqual(self.curl("http://target.test/", port=port), "hello over http")
        pem = self.tmp / "ca.pem"
        pem.write_text(run(*(ca_command or ("sudo", "-u", "goproxy", "env", f"XDG_CONFIG_HOME={VAR}/.config", BIN)), "ca", "export"))
        self.assertEqual(self.curl("https://target.test/", "--cacert", pem, port=port), "hello over https")
        self.assertEqual((self.upstream.accepted - accepted, self.upstream.refused - refused), (2, 0))

    def check_running(self, unit, binary, digest):
        self.assertEqual(show(unit, "ActiveState"), "active")
        pid = show(unit, "MainPID")
        self.assertEqual(os.readlink(f"/proc/{pid}/exe"), str(binary))
        self.assertEqual(sha(f"/proc/{pid}/exe"), digest)
        return pid

    def v1_sha(self):
        return hashlib.sha256(self.v1).hexdigest()

    def v2_sha(self):
        return hashlib.sha256(self.v2).hexdigest()

    # Cài mới

    def test_fresh_install(self):
        self.install(self.questions())
        pid = self.check_running("goproxy", BIN, self.v1_sha())
        self.assertEqual(os.stat(f"/proc/{pid}").st_uid, pwd.getpwnam("goproxy").pw_uid)
        self.assertLess(pwd.getpwnam("goproxy").pw_uid, 1000)
        self.assertEqual(show("goproxy", "UnitFileState"), "enabled")
        self.check_traffic()

        env = ETC / "goproxy.env"
        st = env.stat()
        self.assertEqual((stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid), (0o600, 0, 0))
        self.assertNotEqual(subprocess.run(["sudo", "-u", "goproxy", "cat", env], capture_output=True).returncode, 0)
        self.assertEqual((ETC / "proxy.yaml").stat().st_uid, 0)
        self.assertNotEqual(subprocess.run(["sudo", "-u", "goproxy", "test", "-w", ETC / "proxy.yaml"]).returncode, 0)
        # Mật khẩu chỉ nằm trong goproxy.env.
        for p in [*ETC.rglob("*"), *VAR.rglob("*"), UNITS / "goproxy.service"]:
            if p.is_file() and p != env:
                self.assertNotIn(b"p$HOME", p.read_bytes(), p)
        self.assertNotIn("p$HOME", run("systemctl", "show", "goproxy"))
        self.assertNotIn("p$HOME", run("journalctl", "-u", "goproxy", "--since", self.since))
        self.assertEqual(stat.S_IMODE(VAR.stat().st_mode), 0o700)

    def test_bad_answers_are_asked_again(self):
        url = f"http://127.0.0.1:{self.upstream.port}"
        out = self.install([
            ("Upstream: ", ""), ("Upstream: ", "proxy.example:3128"), ("Upstream: ", "http://proxy.example"),
            ("Upstream: ", "http://proxy.example:99999"), ("Upstream: ", "ftp://proxy.example:21"),
            ("Upstream: ", url), ("User: ", "a:b"), ("User: ", USER), ("Mật khẩu: ", ""), ("Mật khẩu: ", PASSWORD)])
        self.assertIn("v0.0.1", out)
        self.check_traffic()

    def test_password_in_the_url_is_refused(self):
        # Người dùng tự gõ mật khẩu lên màn hình, nhưng nó không được lặp lại hay lưu lại.
        out = self.install([("Upstream: ", "http://ai:Bi-Mat-99@proxy.example:3128"), *self.questions()])
        self.assertEqual(out.count("Bi-Mat-99"), 1)
        self.assertNotIn("Bi-Mat-99", (ETC / "proxy.yaml").read_text())

    def test_direct_and_no_login(self):
        self.install([("Upstream: ", "direct")])
        self.assertRegex((ETC / "proxy.yaml").read_text(), r"(?m)^default: direct$")
        wipe()
        self.install([("Upstream: ", "socks5h://[::1]:1080"), ("User: ", "")])
        self.assertIn("socks5h://[::1]:1080", (ETC / "proxy.yaml").read_text())
        self.assertFalse(re.search(r"(?m)^\s*(username|password)_env:", (ETC / "proxy.yaml").read_text()))

    def test_busy_port(self):
        with contextlib.closing(socket.create_server(("127.0.0.1", 8080))):
            self.install([("Cổng", "18080"), *self.questions()])
            self.check_traffic(port=18080)

    def test_wrong_checksum_installs_nothing(self):
        self.releases.publish("v0.0.1", self.v2, listed=self.v1)
        out = self.install(ok=False)
        self.assertIn("SHA-256", out)
        for p in (BIN, ETC, VAR, UNITS / "goproxy.service"):
            self.assertFalse(p.exists(), p)
        self.assertNotEqual(subprocess.run(["id", "goproxy"], capture_output=True).returncode, 0)

    def test_failed_install_leaves_nothing(self):
        self.releases.publish("v0.0.1", BROKEN)
        self.install(self.questions(), ok=False)
        for p in (BIN, ETC, VAR, UNITS / "goproxy.service"):
            self.assertFalse(p.exists(), p)
        self.assertNotEqual(subprocess.run(["id", "goproxy"], capture_output=True).returncode, 0)
        # Chạy lại thì được hỏi lại từ đầu.
        self.releases.publish("v0.0.2", self.v1)
        self.install(self.questions())
        self.check_traffic()

    def test_no_terminal_is_refused(self):
        p = subprocess.run(["setsid", "-w", "bash", ROOT / "install.sh"], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, env={**os.environ, **self.env})
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("terminal", p.stderr)
        self.assertFalse(ETC.exists())

    def test_piped_script_still_asks(self):
        wrapper = self.tmp / "pipe.sh"
        wrapper.write_text(f"cat '{ROOT}/install.sh' | sudo GOPROXY_RELEASES_URL={self.releases.url} bash\n")
        code, out = talk(wrapper, self.questions(), self.env)
        self.assertEqual(code, 0, out)
        self.check_traffic()

    # Cập nhật

    def test_update_keeps_everything(self):
        self.install(self.questions())
        config = ETC / "proxy.yaml"
        config.write_text(config.read_text() + f"\n# của tôi\ncapture:\n  file: {FLOWS}\n")
        run("systemctl", "restart", "goproxy")
        time.sleep(1)
        self.check_traffic()
        before = snapshot(ETC, CA)
        self.releases.publish("v0.0.2", self.v2)
        out = self.install()  # không có câu trả lời nào: hỏi gì là treo và fail
        self.assertIn("v0.0.2", out)
        self.check_running("goproxy", BIN, self.v2_sha())
        self.assertEqual(snapshot(ETC, CA), before)
        self.check_traffic()
        self.assertGreaterEqual(run("sudo", "-u", "goproxy", BIN, "flows", "list", "-file", FLOWS).count("target.test"), 4)
        # Chạy lại lần nữa khi không có gì mới.
        self.install()
        self.assertEqual(snapshot(ETC, CA), before)
        self.check_running("goproxy", BIN, self.v2_sha())

    def test_failed_update_goes_back(self):
        self.install(self.questions())
        before = snapshot(ETC, CA)
        # File tải bị sửa: không được động tới bản đang chạy.
        pid = show("goproxy", "MainPID")
        self.releases.publish("v0.0.2", self.v2, listed=self.v1 + b"x")
        self.assertIn("SHA-256", self.install(ok=False))
        self.assertEqual(show("goproxy", "MainPID"), pid)
        # SHA-256 đúng nhưng chương trình không chạy được: quay lại bản cũ.
        self.releases.publish("v0.0.3", BROKEN)
        self.install(ok=False)
        self.check_running("goproxy", BIN, self.v1_sha())
        self.assertEqual(snapshot(ETC, CA), before)
        self.check_traffic()

    # Bản đã cài thủ công

    def manual_files(self, config="config.yaml", env="secrets.env", home=VAR):
        run("useradd", "--system", "--user-group", "--home-dir", VAR, "--shell", "/usr/sbin/nologin", "goproxy")
        ETC.mkdir()
        VAR.mkdir()
        shutil.chown(VAR, "goproxy", "goproxy")
        (ETC / config).write_text(
            f"# viết tay\nlisten: 127.0.0.1:8080\nupstreams:\n  brd:\n    url: http://127.0.0.1:{self.upstream.port}\n"
            "    username_env: BRD_USER\n    password_env: BRD_PASS\n    reuse_connections: false\ndefault: brd\n")
        escaped = re.sub(r'(["\\`$])', r"\\\1", PASSWORD)
        (ETC / env).write_text(f'BRD_USER={USER}\nBRD_PASS="{escaped}"\n')
        (ETC / env).chmod(0o600)

    def manual_unit(self, name, binary, exec_start, extra=""):
        binary.write_bytes(self.v1)
        binary.chmod(0o755)
        (UNITS / f"{name}.service").write_text(
            f"[Service]\nUser=goproxy\nEnvironmentFile=/etc/goproxy/secrets.env\n{extra}ExecStart={exec_start}\n"
            "[Install]\nWantedBy=multi-user.target\n")
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", name)
        time.sleep(1)

    def test_update_manual_service(self):
        self.manual_files()
        binary = pathlib.Path("/usr/local/bin/my-proxy")
        self.manual_unit("debug-proxy", binary, f"{binary} -config /etc/goproxy/config.yaml",
                         "Environment=XDG_CONFIG_HOME=/var/lib/goproxy\n")
        ca = VAR / "goproxy-mitm/ca"
        self.assertTrue(ca.is_dir())
        before = snapshot(ETC, ca, UNITS / "debug-proxy.service")
        self.releases.publish("v0.0.2", self.v2)
        self.install()
        self.check_running("debug-proxy", binary, self.v2_sha())
        self.assertEqual(snapshot(ETC, ca, UNITS / "debug-proxy.service"), before)
        self.assertFalse((UNITS / "goproxy.service").exists())
        self.assertFalse(BIN.exists())
        self.check_traffic("sudo", "-u", "goproxy", "env", "XDG_CONFIG_HOME=/var/lib/goproxy", binary)

        # Bản mới không chạy được thì bản thủ công cũng phải được trả lại.
        self.releases.publish("v0.0.3", BROKEN)
        self.install(ok=False)
        self.check_running("debug-proxy", binary, self.v2_sha())

    def test_manual_password_file_is_locked_down(self):
        self.manual_files()
        (ETC / "secrets.env").chmod(0o644)
        digest = sha(ETC / "secrets.env")
        binary = pathlib.Path("/usr/local/bin/my-proxy")
        self.manual_unit("goproxy", binary, f"{binary} -config /etc/goproxy/config.yaml")
        self.releases.publish("v0.0.2", self.v2)
        self.install()
        st = (ETC / "secrets.env").stat()
        self.assertEqual((stat.S_IMODE(st.st_mode), st.st_uid), (0o600, 0))
        self.assertEqual(sha(ETC / "secrets.env"), digest)
        self.check_running("goproxy", binary, self.v2_sha())

    def test_manual_files_without_a_service(self):
        self.manual_files()
        binary = self.tmp / "proxy"
        binary.write_bytes(self.v1)
        binary.chmod(0o755)
        self.tmp.chmod(0o755)
        # Chạy tay một lần để có CA ở chỗ khác mặc định, thuộc root như khi chạy bằng sudo.
        p = subprocess.Popen([binary], env={"XDG_CONFIG_HOME": str(VAR), "PATH": os.environ["PATH"]},
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        p.terminate()
        p.wait()
        ca, digest = VAR / "goproxy-mitm/ca", sha(VAR / "goproxy-mitm/ca/ca-key.pem")
        before = snapshot(ETC)
        # Cài lỗi thì không được mất thứ gì đã có.
        self.releases.publish("v0.0.1", BROKEN)
        self.install(ok=False)
        self.assertEqual(snapshot(ETC), before)
        self.assertEqual(sha(ca / "ca-key.pem"), digest)
        self.assertFalse(BIN.exists() or (UNITS / "goproxy.service").exists())
        self.releases.publish("v0.0.2", self.v1)
        self.install()
        self.check_running("goproxy", BIN, self.v1_sha())
        after = snapshot(ETC)
        for path, (mode, uid, gid, content) in before.items():
            self.assertEqual(after[path][3], content, path)
        self.assertEqual(sha(ca / "ca-key.pem"), digest)
        self.assertFalse(CA.exists())
        self.check_traffic("sudo", "-u", "goproxy", "env", f"XDG_CONFIG_HOME={VAR}", BIN)

    def test_password_kept_elsewhere_is_asked(self):
        # Cấu hình có sẵn, nhưng mật khẩu vốn nằm trong shell của người dùng.
        self.manual_files()
        (ETC / "secrets.env").unlink()
        config = sha(ETC / "config.yaml")
        self.install([("User, biến BRD_USER: ", USER), ("Mật khẩu, biến BRD_PASS: ", PASSWORD)])
        self.assertEqual(sha(ETC / "config.yaml"), config)
        self.check_traffic()

    def test_other_program_named_goproxy_is_left_alone(self):
        (UNITS / "goproxy.service").write_text("[Service]\nExecStart=/bin/sleep 1000\n[Install]\nWantedBy=multi-user.target\n")
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", "goproxy")
        digest, unit = sha("/bin/sleep"), snapshot(UNITS / "goproxy.service")
        self.assertIn("/bin/sleep", self.install(ok=False))
        self.assertEqual((sha("/bin/sleep"), snapshot(UNITS / "goproxy.service")), (digest, unit))
        self.assertEqual(show("goproxy", "ActiveState"), "active")
        self.assertIn("/bin/sleep", self.uninstall(ok=False))
        self.assertEqual(show("goproxy", "ActiveState"), "active")

    # Gỡ

    def installed_with_flows(self):
        self.install(self.questions())
        config = ETC / "proxy.yaml"
        config.write_text(config.read_text() + f"\ncapture:\n  file: {FLOWS}\n")
        run("systemctl", "restart", "goproxy")
        time.sleep(1)
        self.check_traffic()
        self.assertTrue(FLOWS.is_file())

    def test_uninstall_keeps_data_when_told_no(self):
        self.installed_with_flows()
        run("systemctl", "stop", "goproxy")  # để flow được ghi hết
        before = snapshot(ETC, VAR)
        # Enter nghĩa là không.
        self.uninstall(("Xóa CA", ""), ("Xóa flow", "n"), ("Xóa cấu hình và mật khẩu", ""))
        self.assertFalse(BIN.exists())
        self.assertFalse((UNITS / "goproxy.service").exists())
        self.assertNotEqual(subprocess.run(["systemctl", "cat", "goproxy"], capture_output=True).returncode, 0)
        self.assertEqual(snapshot(ETC, VAR), before)
        # Cài lại dùng tiếp mọi thứ, không hỏi gì.
        ca = snapshot(CA)
        self.install()
        self.assertEqual(snapshot(CA), ca)
        self.check_traffic()

    def test_uninstall_answers_are_separate(self):
        self.installed_with_flows()
        ca = snapshot(CA)
        self.uninstall(("Xóa CA", "n"), ("Xóa flow", "y"), ("Xóa cấu hình và mật khẩu", "n"))
        self.assertEqual(snapshot(CA), ca)
        self.assertEqual(list(VAR.glob("flows*")), [])
        self.assertTrue((ETC / "goproxy.env").exists())

    def test_uninstall_everything(self):
        self.installed_with_flows()
        self.uninstall(("Xóa CA", "y"), ("Xóa flow", "y"), ("Xóa cấu hình và mật khẩu", "y"))
        for p in (BIN, ETC, VAR, UNITS / "goproxy.service"):
            self.assertFalse(p.exists(), p)
        self.assertNotEqual(subprocess.run(["id", "goproxy"], capture_output=True).returncode, 0)

    def test_uninstall_manual_service(self):
        self.manual_files()
        binary = pathlib.Path("/usr/local/bin/my-proxy")
        self.manual_unit("debug-proxy", binary, f"{binary} -config /etc/goproxy/config.yaml")
        self.uninstall(("cài thủ công", ""), ok=False)
        self.assertEqual(show("debug-proxy", "ActiveState"), "active")
        self.uninstall(("cài thủ công", "y"), ("Xóa CA", "y"), ("Xóa cấu hình và mật khẩu", "y"))
        for p in (binary, ETC, VAR, UNITS / "debug-proxy.service"):
            self.assertFalse(p.exists(), p)

    def test_uninstall_needs_a_terminal(self):
        self.install(self.questions())
        p = subprocess.run(["setsid", "-w", "bash", ROOT / "uninstall.sh"], stdin=subprocess.DEVNULL,
                           capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0)
        self.assertEqual(show("goproxy", "ActiveState"), "active")
        self.assertTrue(CA.is_dir())


if __name__ == "__main__":
    if os.geteuid() != 0 or os.environ.get("GOPROXY_TEST_THIS_MACHINE") != "1" or len(sys.argv) < 2:
        sys.exit(__doc__)
    warnings.filterwarnings("ignore", "This process .* is multi-threaded")
    RELEASE = pathlib.Path(sys.argv.pop(1)).resolve()
    unittest.main(verbosity=2, warnings="ignore")
