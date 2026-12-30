"""
key_server.py - Key Server (LKH Controller + ABAC + Secure Multicast Source)

Chức năng:
  * Giữ cây khóa LKH nhị phân trong bộ nhớ (không lưu đĩa).
  * Cấp khóa khi thành viên JOIN, thu hồi + rekey khi LEAVE.
  * Kiểm tra chính sách ABAC trước khi phát tin multicast.
  * Mã hóa payload multicast bằng AES-256-GCM với khóa nhóm gốc K_root.

Giao thức (JSON trên TCP, xem wire.py):
  JOIN    {cmd, member, role, mfa, leaf_key}
  LEAVE   {cmd, member}
  PUBLISH {cmd, member, topic, payload, time?}
  HISTORY {}                       -> toàn bộ bản tin multicast đã phát
  STATUS  {}                       -> thông tin cây + thống kê O(log N)
"""

from __future__ import annotations

import argparse
import json
import secrets
import socket
import sys
import threading
import time

from abac import PolicyEngine
from aes_core import gcm_encrypt
from lkh_tree import LKHKeyTree, key_fingerprint
from wire import log, make_listener, recv_msg, send_msg


def current_hhmm() -> str:
    return time.strftime("%H:%M")


class KeyServer:
    def __init__(self, capacity: int = 8):
        self.tree = LKHKeyTree(capacity=capacity)
        self.policy = PolicyEngine()
        self.members: dict[str, dict] = {}
        self.conns: dict[str, socket.socket] = {}
        self.history: list[dict] = []
        self.seq = 0
        self.lock = threading.RLock()

    # ------------------------------------------------------------------ #
    #  Broadcast
    # ------------------------------------------------------------------ #
    def broadcast(self, msg: dict, exclude: str | None = None) -> int:
        with self.lock:
            targets = [(m, c) for m, c in self.conns.items() if m != exclude]
        delivered, dead = 0, []
        for member, conn in targets:
            try:
                send_msg(conn, msg)
                delivered += 1
            except OSError:
                dead.append(member)
        with self.lock:
            for member in dead:
                self.conns.pop(member, None)
        return delivered

    # ------------------------------------------------------------------ #
    #  JOIN
    # ------------------------------------------------------------------ #
    def do_join(self, conn: socket.socket, req: dict) -> dict:
        member = str(req.get("member", "")).strip()
        role = req.get("role", "Subscriber")
        mfa = bool(req.get("mfa", False))
        try:
            leaf_key = bytes.fromhex(req["leaf_key"])
        except (KeyError, ValueError):
            return {"ok": False, "reason": "BAD_LEAF_KEY"}
        if len(leaf_key) != 32:
            return {"ok": False, "reason": "LEAF_KEY_MUST_BE_256_BIT"}

        # Toàn bộ join + broadcast nằm trong cùng một lock để các REKEY không
        # thể phát ra sai thứ tự khi nhiều thành viên join đồng thời.
        with self.lock:
            try:
                blocks, unicast, path_pkg = self.tree.join(member, leaf_key)
            except (ValueError, RuntimeError) as exc:
                return {"ok": False, "reason": str(exc)}
            self.members[member] = {"role": role, "mfa": mfa}
            self.conns[member] = conn
            h = self.tree.height
            leaf = self.tree.members[member]
            others = len(self.members) - 1

            log("KEY_SERVER", f"JOIN {member} | role={role} mfa={mfa} | leaf={leaf} | "
                              f"h=log2({self.tree.capacity})={h}")
            log("KEY_SERVER", f"  Sinh khóa mới cho {len(blocks)} node trên đường lá->root, "
                              f"mỗi block mã hóa bằng KEK cũ  (O(log N), ≤ h={h})")
            log("KEY_SERVER", f"  Rekey multicast blocks = {len(blocks)} | "
                              f"khóa nhóm phẳng sẽ cần {others} unicast (O(N))")
            log("KEY_SERVER", f"  Khóa nhóm mới K_root fp={key_fingerprint(self.tree.root_key())} "
                              f"| mỗi thành viên giữ {h + 1} khóa")

            delivered = self.broadcast({"type": "REKEY", "reason": "JOIN",
                                        "member": member, "blocks": blocks,
                                        "height": h}, exclude=member)
            log("KEY_SERVER", f"  -> REKEY broadcast tới {delivered} thành viên còn lại")

            return {"ok": True, "member": member, "leaf": leaf, "height": h,
                    "capacity": self.tree.capacity, "blocks": len(blocks),
                    "keys_held": h + 1, "path_keys": unicast,
                    "root_fp": key_fingerprint(self.tree.root_key())}

    # ------------------------------------------------------------------ #
    #  LEAVE
    # ------------------------------------------------------------------ #
    def do_leave(self, conn: socket.socket, req: dict) -> dict:
        member = str(req.get("member", "")).strip()
        with self.lock:
            if member not in self.members:
                return {"ok": False, "reason": "NOT_A_MEMBER"}
            leaf = self.tree.members[member]
            blocks = self.tree.leave(member)
            del self.members[member]
            self.conns.pop(member, None)
            h = self.tree.height
            remaining = len(self.members)

            log("KEY_SERVER", f"LEAVE {member} | leaf={leaf} | executing Backward Secrecy rekey")
            log("KEY_SERVER", f"  Generated {len(blocks)} rekey blocks "
                              f"(≤ 2h-1 = {2 * h - 1} với cây đầy; upper bound d*h = {2 * h}) "
                              f"| flat group key would need {remaining} unicasts (O(N))")
            log("KEY_SERVER", f"  Thành viên {member} bị thu hồi khóa lá; "
                              f"K_root mới fp={key_fingerprint(self.tree.root_key())}")

            delivered = self.broadcast({"type": "REKEY", "reason": "LEAVE",
                                        "member": member, "blocks": blocks,
                                        "height": h})
            log("KEY_SERVER", f"  -> REKEY broadcast tới {delivered} thành viên còn lại")

            return {"ok": True, "member": member, "blocks": len(blocks),
                    "upper_bound": 2 * h, "flat_unicasts": remaining,
                    "remaining_members": remaining}

    # ------------------------------------------------------------------ #
    #  PUBLISH (ABAC gate + AES-256-GCM multicast)
    # ------------------------------------------------------------------ #
    def do_publish(self, conn: socket.socket, req: dict) -> dict:
        member = str(req.get("member", "")).strip()
        topic = str(req.get("topic", "general"))
        payload = str(req.get("payload", ""))
        now = req.get("time") or current_hhmm()

        with self.lock:
            meta = self.members.get(member)
        if meta is None:
            return {"ok": False, "decision": "DENY", "reason": "NOT_A_MEMBER"}

        context = {
            "subject": {"name": member, "role": meta["role"], "mfa": meta["mfa"]},
            "resource": {"topic": topic, "channel": "multicast"},
            "action": "PUBLISH",
            "env": {"time": now, "ip": "10.10.0.0/16"},
        }
        decision = self.policy.evaluate(context, "PUBLISH")

        if decision["decision"] != "ALLOW":
            log("KEY_SERVER", f"PUBLISH bị từ chối cho {member} "
                              f"(rule={decision['rule']}) -> không phát multicast")
            return {"ok": False, "decision": decision["decision"],
                    "rule": decision["rule"], "reason": decision["reason"]}

        with self.lock:
            self.seq += 1
            seq = self.seq
            root_key = self.tree.root_key()
            nonce = secrets.token_bytes(12)
            aad = f"{topic}|{seq}".encode()
            ct, tag = gcm_encrypt(root_key, nonce, payload.encode(), aad=aad)
            packet = {"type": "MULTICAST", "seq": seq, "topic": topic,
                      "source": member, "time": now,
                      "nonce": nonce.hex(), "ct": ct.hex(), "tag": tag.hex(),
                      "root_fp": key_fingerprint(root_key)}
            self.history.append(packet)
            n_members = len(self.members)

        log("KEY_SERVER", f"Multicast Dispatch seq={seq} | AES-256-GCM under Root Key K_0 "
                          f"fp={key_fingerprint(root_key)}")
        log("KEY_SERVER", f"  plaintext='{payload}' | ct={ct.hex()[:24]}… "
                          f"tag={tag.hex()[:16]}… (1 lần mã hóa cho {n_members} thành viên)")
        delivered = self.broadcast(packet)
        log("KEY_SERVER", f"  -> multicast tới {delivered} thành viên")

        return {"ok": True, "decision": "ALLOW", "rule": decision["rule"],
                "seq": seq, "delivered": delivered, "root_fp": key_fingerprint(root_key)}

    def do_status(self) -> dict:
        with self.lock:
            info = self.tree.describe()
            info["members_meta"] = {m: dict(v) for m, v in self.members.items()}
            info["complexity"] = self.tree.complexity_report()
            info["history_len"] = len(self.history)
            return {"ok": True, **info}

    # ------------------------------------------------------------------ #
    #  Dispatch
    # ------------------------------------------------------------------ #
    def handle(self, conn: socket.socket, req: dict) -> dict:
        cmd = str(req.get("cmd", "")).upper()
        if cmd == "JOIN":
            return self.do_join(conn, req)
        if cmd == "LEAVE":
            return self.do_leave(conn, req)
        if cmd == "PUBLISH":
            return self.do_publish(conn, req)
        if cmd == "HISTORY":
            with self.lock:
                return {"ok": True, "packets": list(self.history)}
        if cmd == "STATUS":
            return self.do_status()
        if cmd == "QUIT":
            return {"ok": True, "bye": True}
        return {"ok": False, "reason": f"UNKNOWN_COMMAND {cmd}"}


def _handle_connection(conn: socket.socket, server: KeyServer) -> None:
    try:
        while True:
            req = recv_msg(conn)
            if req is None:
                break
            resp = server.handle(conn, req)
            send_msg(conn, resp)
            if resp.get("bye"):
                break
    except (ConnectionError, OSError):
        pass
    finally:
        with server.lock:
            for member, sock in list(server.conns.items()):
                if sock is conn:
                    del server.conns[member]
        conn.close()


def serve(listener: socket.socket, server: KeyServer) -> None:
    while True:
        try:
            conn, _addr = listener.accept()
        except OSError:
            return
        threading.Thread(target=_handle_connection, args=(conn, server),
                         daemon=True).start()


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    parser = argparse.ArgumentParser(description="LKH Key Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9310)
    parser.add_argument("--capacity", type=int, default=8,
                        help="Số lá của cây nhị phân (lũy thừa 2)")
    args = parser.parse_args(argv)

    server = KeyServer(capacity=args.capacity)
    listener = make_listener(args.host, args.port)
    port = listener.getsockname()[1]
    log("KEY_SERVER", f"LKH Binary Tree Initialized (capacity={args.capacity}, "
                      f"Height h={server.tree.height})")
    log("KEY_SERVER", f"Root Group Key K_0 fp={key_fingerprint(server.tree.root_key())} "
                      f"| listening {args.host}:{port}")
    print(f"KEY_SERVER_READY {port}", flush=True)
    try:
        serve(listener, server)
    except KeyboardInterrupt:
        log("KEY_SERVER", "Shutdown.")
    finally:
        listener.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
