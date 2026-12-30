"""
client_node.py - Group Client Node

Một tiến trình client:
  * JOIN nhóm qua TCP, sinh khóa lá riêng và nhận bộ khóa đường đi (leaf -> root).
  * Lắng nghe REKEY để cập nhật KEK/khóa gốc, lắng nghe MULTICAST để giải mã.
  * Đọc lệnh từ stdin để demo tương tác:

        PUBLISH|topic|payload|HH:MM     phát tin (bị ABAC kiểm tra)
        LEAVE                           rời nhóm (giữ lại khóa cũ để minh họa)
        TRY_OLD|seq                     thử giải mã bản tin cũ bằng khóa hiện có
        KEYS                            in các khóa đang giữ
        QUIT

Chạy độc lập:
    python client_node.py --port 9310 --member Client_1 --role Publisher
"""

from __future__ import annotations

import argparse
import json
import secrets
import socket
import sys
import threading
import time

from aes_core import gcm_decrypt
from lkh_tree import key_fingerprint, try_open_block
from wire import log, recv_msg, send_msg


class GroupClient:
    def __init__(self, host: str, port: int, member: str,
                 role: str = "Subscriber", mfa: bool = False, now: str | None = None):
        self.host = host
        self.port = port
        self.member = member
        self.role = role
        self.mfa = mfa
        self.now = now
        self.leaf_key = secrets.token_bytes(32)
        self.keys: dict[str, bytes] = {}
        self.cache: dict[int, dict] = {}
        self.left = False
        self.sock: socket.socket | None = None
        self.height = 0
        self._receiver: threading.Thread | None = None
        # Đồng bộ request/response: luồng receiver là bên duy nhất đọc socket.
        self._cond = threading.Condition()
        self._last_resp: dict | None = None

    # ------------------------------------------------------------------ #
    #  Kết nối + JOIN
    # ------------------------------------------------------------------ #
    def connect_and_join(self) -> None:
        self.sock = socket.create_connection((self.host, self.port), timeout=5.0)
        send_msg(self.sock, {
            "cmd": "JOIN", "member": self.member, "role": self.role,
            "mfa": self.mfa, "leaf_key": self.leaf_key.hex(),
        })
        resp = recv_msg(self.sock)
        if not resp or not resp.get("ok"):
            raise RuntimeError(f"JOIN thất bại: {(resp or {}).get('reason')}")

        pkg = resp["path_keys"]
        plaintext = gcm_decrypt(
            self.leaf_key, bytes.fromhex(pkg["nonce"]), bytes.fromhex(pkg["ct"]),
            bytes.fromhex(pkg["tag"]), aad=self.member.encode(),
        )
        self.keys = {path: bytes.fromhex(k) for path, k in json.loads(plaintext).items()}
        self.height = resp["height"]

        log(self.member, f"JOINED | role={self.role} | leaf={resp['leaf']} | "
                         f"h={self.height} | keys held={len(self.keys)} "
                         f"(leaf + {self.height} KEKs/root)")
        log(self.member, f"  Server rekeyed {resp['blocks']} blocks "
                         f"(≤ h), root fp={resp['root_fp']}")

        self._receiver = threading.Thread(target=self._receive_loop, daemon=True)
        self._receiver.start()

    # ------------------------------------------------------------------ #
    #  Nhận bản tin từ server
    # ------------------------------------------------------------------ #
    def _receive_loop(self) -> None:
        while True:
            try:
                msg = recv_msg(self.sock)
            except (OSError, ValueError):
                break
            if msg is None:
                break
            self._handle(msg)

    def _handle(self, msg: dict) -> None:
        mtype = msg.get("type")
        if mtype == "REKEY":
            self._apply_rekey(msg)
        elif mtype == "MULTICAST":
            self.cache[msg["seq"]] = msg
            self._try_decrypt(msg)
        elif mtype is None:
            # Phản hồi cho lệnh PUBLISH/LEAVE (server trả dict không có "type").
            with self._cond:
                self._last_resp = msg
                self._cond.notify_all()

    def _request(self, req: dict, timeout: float = 15.0) -> dict:
        """Gửi lệnh và chờ phản hồi do luồng receiver chuyển tới."""
        with self._cond:
            self._last_resp = None
        send_msg(self.sock, req)
        deadline = time.monotonic() + timeout
        with self._cond:
            while self._last_resp is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return {"ok": False, "reason": "TIMEOUT"}
                self._cond.wait(remaining)
            resp, self._last_resp = self._last_resp, None
            return resp

    def _apply_rekey(self, msg: dict) -> None:
        pending = list(msg.get("blocks", []))
        applied = 0
        changed = True
        while changed and pending:
            changed = False
            for block in list(pending):
                opened = try_open_block(self.keys, block)
                if opened is None:
                    continue
                path, new_key = opened
                self.keys[path] = new_key
                pending.remove(block)
                applied += 1
                changed = True
        skipped = (f" | bỏ qua {len(pending)} block ngoài nhánh của mình"
                   if pending else "")
        log(self.member, f"REKEY APPLIED ({msg['reason']} {msg['member']}) | "
                         f"updated {applied} keys | root fp={key_fingerprint(self.keys[''])}"
                         + skipped)
        print(f"{self.member}_REKEY_DONE", flush=True)

    def _try_decrypt(self, packet: dict) -> None:
        aad = f"{packet['topic']}|{packet['seq']}".encode()
        try:
            plaintext = gcm_decrypt(
                self.keys[""], bytes.fromhex(packet["nonce"]),
                bytes.fromhex(packet["ct"]), bytes.fromhex(packet["tag"]), aad=aad,
            )
        except (ValueError, KeyError):
            log(self.member, f"MULTICAST seq={packet['seq']} DECRYPT FAILED "
                             f"(AES-256-GCM tag mismatch)")
            return
        log(self.member, f"MULTICAST seq={packet['seq']} DECRYPT OK | "
                         f"topic={packet['topic']} | '{plaintext.decode()}'")

    # ------------------------------------------------------------------ #
    #  Lệnh từ stdin
    # ------------------------------------------------------------------ #
    def publish(self, topic: str, payload: str, when: str | None = None) -> None:
        req = {"cmd": "PUBLISH", "member": self.member, "topic": topic,
               "payload": payload, "time": when or self.now}
        resp = self._request(req)
        if resp and resp.get("ok"):
            log(self.member, f"PUBLISH ACK seq={resp['seq']} | decision=ALLOW "
                             f"| rule={resp['rule']} | delivered={resp['delivered']}")
        else:
            resp = resp or {}
            log(self.member, f"PUBLISH ACK | decision={resp.get('decision', 'DENY')} "
                             f"| rule={resp.get('rule')} | reason={resp.get('reason')}")

    def leave(self) -> None:
        resp = self._request({"cmd": "LEAVE", "member": self.member})
        self.left = True
        if resp and resp.get("ok"):
            log(self.member, f"LEAVE ACK | {resp['blocks']} rekey blocks "
                             f"(≤ d*h={resp['upper_bound']}) | "
                             f"flat key would need {resp['flat_unicasts']} unicasts")
        log(self.member, "  (giữ lại khóa cũ trong bộ nhớ để thử giải mã - mô phỏng kẻ nghe lén)")

    def try_old(self, seq: int) -> None:
        packet = self.cache.get(seq) or self._fetch_history(seq)
        if packet is None:
            log(self.member, f"TRY_OLD seq={seq} -> không tìm thấy bản tin")
            return
        if "root_fp" in packet and key_fingerprint(self.keys.get("", b"")) != packet["root_fp"]:
            held_fp = key_fingerprint(self.keys.get("", b""))
            log(self.member, f"TRY_OLD seq={seq} | held root fp={held_fp} "
                             f"!= packet fp={packet['root_fp']} -> thử giải mã...")
        aad = f"{packet['topic']}|{packet['seq']}".encode()
        try:
            plaintext = gcm_decrypt(
                self.keys[""], bytes.fromhex(packet["nonce"]),
                bytes.fromhex(packet["ct"]), bytes.fromhex(packet["tag"]), aad=aad,
            )
            log(self.member, f"TRY_OLD seq={seq} -> DECRYPT OK '{plaintext.decode()}'")
        except (ValueError, KeyError):
            window = "bản tin cũ trước khi join" if not self.left else "bản tin sau khi rời nhóm"
            log(self.member, f"TRY_OLD seq={seq} -> DECRYPT FAILED (AES-256-GCM tag mismatch) "
                             f"| {window}: khóa hiện tại không mở được")

    def _fetch_history(self, seq: int):
        """Mở kết nối phụ để lấy lịch sử multicast (mô phỏng kẻ nghe lén ghi lại traffic)."""
        try:
            with socket.create_connection((self.host, self.port), timeout=5.0) as aux:
                send_msg(aux, {"cmd": "HISTORY"})
                resp = recv_msg(aux)
        except OSError:
            return None
        if not resp or not resp.get("ok"):
            return None
        for packet in resp["packets"]:
            if packet["seq"] == seq:
                return packet
        return None

    def show_keys(self) -> None:
        log(self.member, f"Keys held ({len(self.keys)}):")
        for path in sorted(self.keys, key=lambda p: (len(p), p)):
            label = "root group key" if path == "" else ("leaf" if len(path) == self.height else "KEK")
            log(self.member, f"  {path or 'root':>4} | {label:<15} fp={key_fingerprint(self.keys[path])}")

    def close(self) -> None:
        if self.sock:
            try:
                send_msg(self.sock, {"cmd": "QUIT"})
            except OSError:
                pass
            self.sock.close()
            self.sock = None


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(description="LKH Group Client Node")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--member", required=True)
    parser.add_argument("--role", default="Subscriber")
    parser.add_argument("--mfa", action="store_true")
    parser.add_argument("--now", default=None, help="Thời gian mô phỏng HH:MM cho ABAC")
    args = parser.parse_args(argv)

    client = GroupClient(args.host, args.port, args.member, args.role,
                         args.mfa, args.now)
    try:
        client.connect_and_join()
    except (RuntimeError, OSError) as exc:
        log(args.member, f"!! {exc}")
        return 1

    log(args.member, "READY (nhập lệnh: PUBLISH|topic|payload|HH:MM, LEAVE, "
                     "TRY_OLD|seq, KEYS, QUIT)")
    for line in sys.stdin:
        command = line.strip()
        if not command:
            continue
        parts = command.split("|")
        verb = parts[0].strip().upper()
        try:
            if verb == "PUBLISH" and len(parts) >= 3:
                when = parts[3].strip() if len(parts) > 3 and parts[3].strip() else None
                client.publish(parts[1].strip(), parts[2].strip(), when)
            elif verb == "LEAVE":
                client.leave()
            elif verb == "TRY_OLD" and len(parts) >= 2:
                client.try_old(int(parts[1]))
            elif verb == "KEYS":
                client.show_keys()
            elif verb == "QUIT":
                break
            else:
                log(args.member, f"!! lệnh không hợp lệ: {command}")
        except (OSError, ValueError) as exc:
            log(args.member, f"!! {exc}")
            break

    client.close()
    log(args.member, "Disconnected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
