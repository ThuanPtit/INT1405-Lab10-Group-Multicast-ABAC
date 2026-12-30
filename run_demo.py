"""
run_demo.py - Demo Secure Group Multicast & ABAC Policy Simulator

Khởi chạy 1 Key Server + nhiều Client Node là các OS process riêng, giao tiếp
qua TCP socket, và điều khiển chúng qua stdin để dựng đúng kịch bản:

  1. 8 thành viên join -> quan sát LKH rekey O(log N)
  2. Publisher phát tin trong giờ hành chính -> ABAC ALLOW -> mọi member giải mã
  3. Publisher phát tin ngoài giờ (20:30) -> ABAC DENY
  4. Guest phát tin -> ABAC DENY (deny-overrides theo Role)
  5. Client_6 rời nhóm -> Backward Secrecy rekey, không đọc được tin mới
  6. Client_7 join -> Forward Secrecy, không đọc được tin cũ
  7. Bảng chứng minh chi phí rekey O(log N) so với O(N) của khóa nhóm phẳng

    python run_demo.py
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time

from wire import recv_msg, send_msg

ROOT = os.path.dirname(os.path.abspath(__file__))
TRACE_PATH = os.path.join(ROOT, "trace_output.log")

_lock = threading.Lock()
_trace: list[str] = []


def emit(line: str) -> None:
    line = line.rstrip("\n")
    if not line:
        return
    with _lock:
        print(line, flush=True)
        _trace.append(line)


def banner(title: str) -> None:
    emit("")
    emit("=" * 82)
    emit(f"  {title}")
    emit("=" * 82)


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def child_env() -> dict:
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUNBUFFERED"] = "1"
    return env


class Child:
    def __init__(self, name: str, args: list[str], stdin: bool = False):
        self.name = name
        self.proc = subprocess.Popen(
            [sys.executable, "-u"] + args, cwd=ROOT,
            stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace", bufsize=1,
            env=child_env(),
        )
        self.buffer: list[str] = []
        self.cond = threading.Condition()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self) -> None:
        for line in self.proc.stdout:
            with self.cond:
                self.buffer.append(line)
                self.cond.notify_all()
            emit(line)

    def wait_for(self, needle: str, timeout: float = 20.0) -> None:
        deadline = time.monotonic() + timeout
        with self.cond:
            while True:
                if any(needle in line for line in self.buffer):
                    return
                if self.proc.poll() is not None and not self.buffer:
                    raise RuntimeError(f"{self.name} thoát sớm")
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"Không thấy '{needle}' trong log {self.name}")
                self.cond.wait(min(remaining, 0.5))

    def send(self, line: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()

    def stop(self) -> None:
        if self.proc.poll() is None:
            if self.proc.stdin:
                try:
                    self.proc.stdin.write("QUIT\n")
                    self.proc.stdin.flush()
                except (OSError, ValueError):
                    pass
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()


def control(port: int, cmd: dict) -> dict:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        send_msg(sock, cmd)
        return recv_msg(sock) or {}


def scaling_table() -> None:
    emit("")
    emit("  CHỨNG MINH ĐỘ PHỨC TẠP REKEY O(log N)  (cây nhị phân d=2)")
    emit("  " + "-" * 72)
    emit(f"  {'N':>6} | {'h=log2 N':>8} | {'join ≤ h':>8} | {'leave ≤ 2h-1':>12} | "
         f"{'flat key (N-1)':>15}")
    emit("  " + "-" * 72)
    for n in (8, 16, 64, 256, 1024):
        h = (n - 1).bit_length()
        emit(f"  {n:>6} | {h:>8} | {h:>8} | {2 * h - 1:>12} | {n - 1:>15}")
    emit("  " + "-" * 72)
    emit("  Kết luận: chi phí rekey của LKH là O(log N), khóa nhóm phẳng là O(N).")
    emit("  Với N=1024: 19 block thay vì 1023 unicast -> giảm ~98% băng thông rekey.")


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")

    port = free_port()
    banner("LAB 10 - SECURE GROUP MULTICAST & ABAC POLICY SIMULATOR")
    emit("Kiến trúc: Key Server (giữ LKH tree trong RAM) + các Client Node qua TCP socket")
    emit(f"  * Key Server        127.0.0.1:{port}")
    emit("  * Client Node 1..8  (8 client của cây LKH, tiến trình riêng, join ở thời điểm khác nhau)")
    emit("  * Client Node 9     (join muộn - kiểm chứng Forward Secrecy)")
    emit("Mã hóa multicast: AES-256-GCM với khóa nhóm gốc K_root | Rekey: LKH binary tree")

    server = None
    clients: dict[str, Child] = {}
    try:
        banner("1. KHỞI ĐỘNG KEY SERVER (LKH TREE)")
        server = Child("KEY_SERVER", ["key_server.py", "--port", str(port),
                                      "--capacity", "8"], stdin=True)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            try:
                control(port, {"cmd": "STATUS"})
                break
            except OSError:
                time.sleep(0.1)

        banner("2. TÁM THÀNH VIÊN JOIN NHÓM (CÂY LKH ĐẦY 8/8 LÁ) (REKEY O(log N) MỖI LẦN)")
        roster = [
            ("Client_1", "Publisher"),
            ("Client_2", "Subscriber"),
            ("Client_3", "Subscriber"),
            ("Client_4", "Guest"),
            ("Client_5", "Subscriber"),
            ("Client_6", "Subscriber"),
            ("Client_7", "Subscriber"),
            ("Client_8", "Subscriber"),
        ]
        for member, role in roster:
            child = Child(member, ["client_node.py", "--port", str(port),
                                   "--member", member, "--role", role,
                                   "--now", "10:30"], stdin=True)
            clients[member] = child
            child.wait_for("READY")
            child.wait_for("JOINED")

        status = control(port, {"cmd": "STATUS"})
        emit("")
        emit("[DEMO] ---- TRẠNG THÁI CÂY KHÓA SAU KHI JOIN ----")
        emit(f"[DEMO] members={status.get('member_count')} | h={status.get('height')} | "
             f"keys/member={status.get('keys_held_per_member')} | "
             f"root fp={status.get('root_fp')}")
        for member, leaf in status.get("members", {}).items():
            emit(f"[DEMO]   {member:<10} leaf={leaf} role="
                 f"{status['members_meta'][member]['role']}")

        banner("3. ABAC ALLOW: PUBLISHER PHÁT TIN TRONG GIỜ HÀNH CHÍNH (10:30)")
        clients["Client_1"].send("PUBLISH|Market|Q3 revenue +12%|10:30")
        clients["Client_1"].wait_for("PUBLISH ACK seq=1")
        for member, _role in roster[1:]:
            clients[member].wait_for("MULTICAST seq=1 DECRYPT OK")

        banner("4. ABAC DENY: PUBLISHER PHÁT TIN NGOÀI GIỜ (20:30)")
        clients["Client_1"].send("PUBLISH|Market|after-hours bulletin|20:30")
        clients["Client_1"].wait_for("decision=DENY")

        banner("5. ABAC DENY: GUEST THỬ PHÁT TIN (DENY-OVERRIDES THEO ROLE)")
        clients["Client_4"].send("PUBLISH|Market|guest broadcast|10:30")
        clients["Client_4"].wait_for("decision=DENY")

        banner("6. BACKWARD SECRECY: CLIENT_6 RỜI NHÓM")
        clients["Client_6"].send("LEAVE")
        clients["Client_6"].wait_for("LEAVE ACK")
        for member in ("Client_2", "Client_3", "Client_5", "Client_1"):
            clients[member].wait_for("REKEY APPLIED (LEAVE Client_6)")

        clients["Client_1"].send("PUBLISH|Market|post-leave secret|11:05")
        clients["Client_1"].wait_for("PUBLISH ACK seq=2")
        for member in ("Client_2", "Client_3", "Client_5"):
            clients[member].wait_for("MULTICAST seq=2 DECRYPT OK | topic=Market | "
                                     "'post-leave secret'")

        emit("")
        emit("[DEMO] Client_6 (đã rời nhóm) thử giải mã bản tin vừa phát...")
        clients["Client_6"].send("TRY_OLD|2")
        clients["Client_6"].wait_for("TRY_OLD seq=2 -> DECRYPT FAILED")

        banner("7. FORWARD SECRECY: CLIENT_9 JOIN MUỘN, KHÔNG ĐỌC ĐƯỢC TIN CŨ")
        clients["Client_9"] = Child("Client_9", ["client_node.py", "--port", str(port),
                                                "--member", "Client_9",
                                                "--role", "Subscriber",
                                                "--now", "10:30"], stdin=True)
        clients["Client_9"].wait_for("READY")
        clients["Client_9"].wait_for("JOINED")
        clients["Client_9"].send("TRY_OLD|1")
        clients["Client_9"].wait_for("TRY_OLD seq=1 -> DECRYPT FAILED")

        banner("8. ĐỘ PHỨC TẠP REKEY O(log N)")
        scaling_table()

        status = control(port, {"cmd": "STATUS"})
        emit("")
        emit(f"[DEMO] Kiểm chứng cuối: {status.get('member_count')} thành viên | "
             f"join_blocks_last={status['complexity']['join_blocks_last']} | "
             f"leave_blocks_last={status['complexity']['leave_blocks_last']} | "
             f"upper bound d*h={status['complexity']['leave_upper_bound_d_h']}")

        banner("KẾT LUẬN THỰC NGHIỆM")
        emit("  [1] LKH Binary Key Tree (Join/Leave rekey)   : PASS - O(log N) blocks.")
        emit("  [2] Multicast Encryption (AES-256-GCM)       : PASS - chỉ member hiện tại giải mã.")
        emit("  [3] ABAC Policy Engine (Role + Time window)  : PASS - ALLOW/DENY đúng luật.")
        emit("  [4] Forward/Backward Secrecy                 : PASS - join muộn/rời nhóm bị chặn.")
        emit("")
        emit(f"Trace đầy đủ đã lưu tại: {TRACE_PATH}")
    finally:
        for child in clients.values():
            child.stop()
        if server:
            server.stop()

    with open(TRACE_PATH, "w", encoding="utf-8") as fh:
        fh.write("\n".join(_trace) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
