"""
test_lab10.py - Bộ kiểm thử tự động cho Lab 10.

    python test_lab10.py

Bao gồm:
  * Vector AES-256-GCM chuẩn NIST
  * Cấu trúc LKH: số khóa mỗi thành viên = h+1, rekey join/leave đúng O(log N)
  * Forward Secrecy / Backward Secrecy ở mức khóa
  * ABAC: ALLOW đúng role+giờ, DENY ngoài giờ, DENY Guest, default deny
  * Tích hợp socket: Key Server + 2 client node thật
"""

from __future__ import annotations

import contextlib
import io
import secrets
import socket
import threading
import time
import unittest

import aes_core
from abac import PolicyEngine
from client_node import GroupClient
from key_server import KeyServer
from lkh_tree import LKHKeyTree, key_fingerprint, try_open_block
from wire import make_listener, recv_msg, send_msg


class TestAESGCM(unittest.TestCase):
    def test_nist_empty_plaintext(self):
        ct, tag = aes_core.gcm_encrypt(b"\x00" * 16, b"\x00" * 12, b"")
        self.assertEqual(ct, b"")
        self.assertEqual(tag.hex(), "58e2fccefa7e3061367f1d57a4e7455a")

    def test_nist_one_block_aes128(self):
        ct, tag = aes_core.gcm_encrypt(b"\x00" * 16, b"\x00" * 12, b"\x00" * 16)
        self.assertEqual(ct.hex(), "0388dace60b6a392f328c2b971b2fe78")
        self.assertEqual(tag.hex(), "ab6e47d42cec13bdf53a67b21257bddf")

    def test_nist_aes256_one_block(self):
        ct, tag = aes_core.gcm_encrypt(b"\x00" * 32, b"\x00" * 12, b"\x00" * 16)
        self.assertEqual(ct.hex(), "cea7403d4d606b6e074ec5d3baf39d18")
        self.assertEqual(tag.hex(), "d0d1c8a799996bf0265b98b5d48ab919")

    def test_roundtrip_and_tamper(self):
        key, iv = secrets.token_bytes(32), secrets.token_bytes(12)
        pt = "Market data Q3".encode()
        ct, tag = aes_core.gcm_encrypt(key, iv, pt, aad=b"topic|1")
        self.assertEqual(aes_core.gcm_decrypt(key, iv, ct, tag, aad=b"topic|1"), pt)
        with self.assertRaises(ValueError):
            aes_core.gcm_decrypt(key, iv, ct, tag, aad=b"topic|2")
        with self.assertRaises(ValueError):
            aes_core.gcm_decrypt(secrets.token_bytes(32), iv, ct, tag, aad=b"topic|1")


class TestLKHTree(unittest.TestCase):
    def setUp(self):
        self.tree = LKHKeyTree(capacity=8)
        self.leaf_keys = {}

    def join(self, member):
        key = secrets.token_bytes(32)
        self.leaf_keys[member] = key
        blocks, unicast, path_pkg = self.tree.join(member, key)
        return blocks, path_pkg

    def test_height_and_keys_per_member(self):
        self.assertEqual(self.tree.height, 3)
        for i in range(8):
            self.join(f"C{i}")
        for member in self.tree.members:
            held = self.tree.member_keys(member)
            self.assertEqual(len(held), 4)  # leaf + 3 KEK/root
            self.assertIn("", held)
            self.assertEqual(held[""], self.tree.root_key())

    def test_join_rekey_is_logarithmic(self):
        blocks, _ = self.join("C0")
        self.assertLessEqual(len(blocks), self.tree.height)
        for i in range(1, 8):
            blocks, _ = self.join(f"C{i}")
            self.assertLessEqual(len(blocks), self.tree.height)

    def test_leave_rekey_bound_and_key_update(self):
        for i in range(8):
            self.join(f"C{i}")
        root_before = self.tree.root_key()
        blocks = self.tree.leave("C6")
        self.assertLessEqual(len(blocks), 2 * self.tree.height)      # d*h
        self.assertEqual(len(blocks), 2 * self.tree.height - 1)      # 2h-1 với cây đầy
        self.assertNotEqual(self.tree.root_key(), root_before)
        self.assertEqual(len(self.tree.members), 7)

    def test_remaining_member_can_reach_new_root(self):
        for i in range(8):
            self.join(f"C{i}")
        held_before = dict(self.tree.member_keys("C0"))
        blocks = self.tree.leave("C6")

        pending = list(blocks)
        changed = True
        while changed and pending:
            changed = False
            for block in list(pending):
                opened = try_open_block(held_before, block)
                if opened:
                    path, new_key = opened
                    held_before[path] = new_key
                    pending.remove(block)
                    changed = True
        self.assertEqual(held_before[""], self.tree.root_key())
        self.assertLessEqual(len(held_before), 4)

    def test_forward_and_backward_secrecy_keys(self):
        for i in range(6):
            self.join(f"C{i}")
        old_root = self.tree.root_key()
        old_packet = aes_core.gcm_encrypt(old_root, b"\x00" * 12, b"old", aad=b"t|1")

        blocks_new_member, path_pkg = self.join("C7")
        new_member_keys = {p: bytes.fromhex(k) for p, k in path_pkg.items()}
        # Forward secrecy: thành viên mới không mở được gói cũ
        with self.assertRaises(ValueError):
            aes_core.gcm_decrypt(new_member_keys[""], b"\x00" * 12,
                                 old_packet[0], old_packet[1], aad=b"t|1")

        # Backward secrecy: thành viên rời nhóm giữ khóa cũ, không mở được gói mới
        departed_keys = dict(self.tree.member_keys("C0"))
        self.tree.leave("C0")
        new_packet = aes_core.gcm_encrypt(self.tree.root_key(), b"\x00" * 12,
                                          b"new", aad=b"t|2")
        with self.assertRaises(ValueError):
            aes_core.gcm_decrypt(departed_keys[""], b"\x00" * 12,
                                 new_packet[0], new_packet[1], aad=b"t|2")


class TestABAC(unittest.TestCase):
    def setUp(self):
        self.engine = PolicyEngine()

    def ctx(self, role, time_str, mfa=False):
        return {"subject": {"name": "Client_X", "role": role, "mfa": mfa},
                "resource": {"topic": "Market"},
                "action": "PUBLISH",
                "env": {"time": time_str}}

    def evaluate(self, role, time_str, mfa=False):
        with contextlib.redirect_stdout(io.StringIO()):
            return self.engine.evaluate(self.ctx(role, time_str, mfa), "PUBLISH")

    def test_publisher_in_hours_allowed(self):
        self.assertEqual(self.evaluate("Publisher", "10:30")["decision"], "ALLOW")

    def test_publisher_boundaries_allowed(self):
        self.assertEqual(self.evaluate("Publisher", "08:00")["decision"], "ALLOW")
        self.assertEqual(self.evaluate("Publisher", "18:00")["decision"], "ALLOW")

    def test_publisher_after_hours_denied(self):
        result = self.evaluate("Publisher", "20:30")
        self.assertEqual(result["decision"], "DENY")
        self.assertIn("default deny", result["reason"])

    def test_guest_denied_by_deny_override(self):
        result = self.evaluate("Guest", "10:30")
        self.assertEqual(result["decision"], "DENY")
        self.assertEqual(result["rule"], "DENY-GUEST-PUBLISH")

    def test_subscriber_denied(self):
        self.assertEqual(self.evaluate("Subscriber", "10:30")["decision"], "DENY")

    def test_auditor_requires_mfa(self):
        self.assertEqual(self.evaluate("Auditor", "09:00", mfa=False)["decision"], "DENY")
        self.assertEqual(self.evaluate("Auditor", "09:00", mfa=True)["decision"], "ALLOW")


class TestIntegration(unittest.TestCase):
    """Key Server thật trên socket + 3 client node thật (join/publish/leave)."""

    def setUp(self):
        self.listener = make_listener("127.0.0.1", 0)
        self.port = self.listener.getsockname()[1]
        self.server = KeyServer(capacity=8)
        threading.Thread(target=self._serve, daemon=True).start()
        self.clients: list[GroupClient] = []

    def _serve(self):
        import key_server
        key_server.serve(self.listener, self.server)

    def tearDown(self):
        for client in self.clients:
            with contextlib.redirect_stdout(io.StringIO()):
                client.close()
        self.listener.close()

    def make_client(self, member, role="Subscriber"):
        client = GroupClient("127.0.0.1", self.port, member, role)
        with contextlib.redirect_stdout(io.StringIO()):
            client.connect_and_join()
        self.clients.append(client)
        return client

    def wait_until(self, predicate, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.02)
        return False

    def test_multicast_allow_and_deny(self):
        pub = self.make_client("Client_P", "Publisher")
        sub = self.make_client("Client_S", "Subscriber")
        guest = self.make_client("Client_G", "Guest")

        with contextlib.redirect_stdout(io.StringIO()):
            pub.publish("Market", "Q3 revenue +12%", "10:30")
        self.assertTrue(self.wait_until(lambda: 1 in sub.cache))

        with contextlib.redirect_stdout(io.StringIO()):
            pub.publish("Market", "after hours", "20:30")
            guest.publish("Market", "guest", "10:30")
        self.assertEqual(len(self.server.history), 1)  # hai lệnh sau bị ABAC chặn

        # Subscriber giải mã được bằng khóa nhóm hiện tại
        packet = self.server.history[0]
        aad = f"{packet['topic']}|{packet['seq']}".encode()
        plain = aes_core.gcm_decrypt(sub.keys[""], bytes.fromhex(packet["nonce"]),
                                     bytes.fromhex(packet["ct"]),
                                     bytes.fromhex(packet["tag"]), aad=aad)
        self.assertEqual(plain, b"Q3 revenue +12%")

    def test_leave_triggers_rekey_and_blocks_departed(self):
        a = self.make_client("Client_A")
        b = self.make_client("Client_B", "Publisher")
        old_b_root = b.keys[""]
        old_a_keys = dict(a.keys)

        with contextlib.redirect_stdout(io.StringIO()):
            a.leave()
        self.assertTrue(self.wait_until(lambda: b.keys[""] != old_b_root))
        self.assertEqual(b.keys[""], self.server.tree.root_key())

        # Client_A (đã rời) không thể giải mã gói phát sau đó
        with contextlib.redirect_stdout(io.StringIO()):
            b.publish("Market", "secret-after-leave", "10:30")
        packet = self.server.history[-1]
        aad = f"{packet['topic']}|{packet['seq']}".encode()
        with self.assertRaises(ValueError):
            aes_core.gcm_decrypt(old_a_keys[""], bytes.fromhex(packet["nonce"]),
                                 bytes.fromhex(packet["ct"]),
                                 bytes.fromhex(packet["tag"]), aad=aad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
