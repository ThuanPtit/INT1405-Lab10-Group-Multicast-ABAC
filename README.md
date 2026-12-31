# LAB 10 — Secure Group Multicast & ABAC Policy Simulator

## 1. Thông tin trường, khoa và sinh viên

- **Khoa:** Công nghệ Thông tin 2
- **Trường:** Học viện Công nghệ Bưu chính Viễn thông – Phân hiệu Thành phố Hồ Chí Minh
- **Mã sinh viên:** N23DCCN059
- **Họ và tên:** Lê Bá Thuần
- **Email:** n23dccn059@student.ptithcm.edu.vn

## 2. Thông tin học phần

- **Mã học phần:** INT1405
- **Tên học phần:** Hệ thống Phân tán (Distributed Systems)

## 3. Bài giảng

Lecture 10 – Security Mechanisms, Management, and Practice.

## 4. Chương sách và phần/slide liên quan

- **Sách:** Tanenbaum & van Steen – **Chương 9** (Security) & mở rộng **Chương 12**.
- **Phần / Slide liên quan:** Module 2 (Slide 09+: Secure Group Communication & LKH), Module 3 (Access Control) và Module 5 (Slide 40: Lab Rubric).

## 5. Chủ đề kiến thức

Cây khóa LKH (Logical Key Hierarchy) cho multicast nhóm, rekey O(log N), mã hóa nhóm AES-256-GCM, Forward Secrecy (join muộn) và Backward Secrecy (rời nhóm), ABAC policy engine (Subject, Action, Time).

## 6. Mô tả bài tập được giao

**Đề bài:** Key Controller managing LKH binary tree across 8 multicast clients (O(log N) Join/Leave), AES-256-GCM, and ABAC engine.

Yêu cầu:

- Key Server (Key Controller) quản lý cây khóa nhị phân LKH cho **8 client multicast**, join/leave chỉ tốn O(log N) block rekey.
- Mã hóa mỗi bản tin multicast bằng **AES-256-GCM** với khóa nhóm gốc `K_root` đang hoạt động.
- ABAC policy engine kiểm tra thuộc tính **Subject** (vai trò), **Action** (PUBLISH), **Time** (khung giờ 08:00–18:00) trước khi phát tin.
- Chứng minh Forward Secrecy & Backward Secrecy qua trace.
- Có báo cáo thiết kế bảo mật.

**Sản phẩm cần nộp:** mã nguồn Key Server & client, trace kiểm chứng forward/backward secrecy, báo cáo thiết kế.

**Rubric:**

- LKH Binary Tree & Rekeying Logic (35%): Join (Forward Secrecy) và Leave (Backward Secrecy) rekey O(log N).
- Documentation & Code Structure (10%): code mã hóa tách module rõ ràng + báo cáo thiết kế bảo mật.
- AES Multicast Encryption & Decryption (30%): mã hóa/giải mã payload multicast bằng AES-256-GCM với `K_root`.
- ABAC Policy Engine Evaluation (25%): kiểm tra Subject, Action, Time trước khi phát.

## 7. Mục tiêu bài tập

- Dựng cây LKH 8 lá (h = 3), mỗi thành viên giữ 4 khóa (khóa lá + 3 KEK/K_root).
- Chứng minh chi phí rekey O(log N): join ≤ h block, leave ≤ 2h−1 block (≤ d·h = 6) thay vì O(N) unicast.
- Chứng minh chỉ thành viên hiện tại giải mã được multicast AES-256-GCM; người đã rời (Client_6) không đọc được bản tin phát sau đó; người vào muộn (Client_9) không đọc được bản tin cũ.
- ABAC chặn tin ngoài giờ (20:30) và chặn Guest phát tin.

## 8. Công nghệ sử dụng

| Thành phần     | Công nghệ                                                                                 |
| -------------- | ----------------------------------------------------------------------------------------- | ------ |
| Ngôn ngữ       | Python 3 (thư viện chuẩn + AES-256-GCM tự cài trong `aes_core.py`, kiểm theo vector NIST) |
| Giao tiếp      | TCP socket: 1 Key Server + các Client Node là tiến trình riêng                            |
| Mã hóa         | AES-256-GCM (nonce 12 byte, tag 16 byte, `AAD = "topic                                    | seq"`) |
| Rekey          | LKH binary tree, block rekey mã hóa bằng khóa cũ của node cha / khóa lá                   |
| Thư viện ngoài | **Không có**                                                                              |

| File               | Vai trò                                                                                    |
| ------------------ | ------------------------------------------------------------------------------------------ |
| `lkh_tree.py`      | Cây LKH: join/leave, sinh block rekey, thống kê độ phức tạp                                |
| `abac.py`          | Policy engine (role, time, MFA, deny-overrides, default deny)                              |
| `aes_core.py`      | AES-256-GCM thuần Python (đã kiểm vector NIST trong test)                                  |
| `key_server.py`    | Tiến trình Key Server: LKH trong RAM, ABAC gate, multicast AES-256-GCM                     |
| `client_node.py`   | Tiến trình Client: join, cập nhật khóa, giải mã multicast, lệnh stdin                      |
| `wire.py`          | Khung gửi/nhận message JSON theo dòng                                                      |
| `run_demo.py`      | Điều khiển 1 server + 9 client (8 thành viên + Client_9 join muộn), lưu `trace_output.log` |
| `test_lab10.py`    | 17 test: GCM NIST, LKH, secrecy, ABAC, tích hợp socket                                     |
| `DESIGN_REPORT.md` | Báo cáo thiết kế bảo mật                                                                   |
| `trace_output.log` | Log console của lần chạy demo                                                              |
| `run_demo.bat`     | Chạy nhanh trên Windows                                                                    |

## 9. Hướng dẫn cài đặt môi trường

1. Cài Python 3.10+ và mở PowerShell mới:

   ```powershell
   python --version
   ```

2. Không cần cài thư viện ngoài.

## 10. Hướng dẫn thực thi chương trình

Chạy từ thư mục `lab10_group_multicast_lkh` (PowerShell):

```powershell
cd D:\HocPhan_2026-2027\CacHeThongPhanTan\giuaKy\lab10_group_multicast_lkh

python run_demo.py      # demo đầy đủ (~20-40 giây, tự chọn port rảnh)
python test_lab10.py    # 17 test tự động
```

Chạy thủ công (mở terminal riêng cho server và từng client):

```powershell
python key_server.py --port 9310 --capacity 8

python client_node.py --port 9310 --member Client_1 --role Publisher --now 10:30
python client_node.py --port 9310 --member Client_2 --role Subscriber --now 10:30
```

Lệnh của client (gõ vào stdin):

```plaintext
PUBLISH|Market|Q3 revenue +12%|10:30
PUBLISH|Market|after-hours bulletin|20:30   # bị ABAC chặn
LEAVE
TRY_OLD|1                                    # thử giải mã bản tin cũ
KEYS
QUIT
```

**Kết quả mong đợi khi thành công:**

- Demo in trạng thái cây sau khi join: `members=8 | h=3 | keys/member=4 | root fp=...`.
- ABAC: `PUBLISH ... 10:30` → `ALLOW` (7 subscriber nhận `MULTICAST seq=1 DECRYPT OK`); `20:30` → `DENY`; `Guest` → `DENY`.
- Client_6 `LEAVE` → rekey, `Client_6` không giải mã được `seq=2`; `Client_9` join muộn không giải mã được `seq=1`.
- Cuối cùng `Kiểm chứng cuối: 8 thành viên | join_blocks_last=3 | leave_blocks_last=5 | upper bound d*h=6` và bảng scaling O(log N) vs O(N).
- `python test_lab10.py` in `Ran 17 tests ... OK`.

**Lỗi thường gặp:**

| Triệu chứng                            | Cách xử lý                                              |
| -------------------------------------- | ------------------------------------------------------- |
| `TimeoutError: Không thấy 'JOINED'...` | Chạy lại; port bận hoặc tiến trình cũ chưa thoát        |
| Console lỗi font tiếng Việt            | `chcp 65001`                                            |
| Chạy tay: server chưa sẵn sàng         | Đợi dòng `KEY_SERVER ... listening` rồi mới chạy client |

## 11. Kết quả thực thi và ảnh chụp màn hình

Chương trình đã chạy thật trên máy (Python 3.11, Windows 11), ảnh chụp nằm trong `screenshots/`:

| Ảnh | Chạy lệnh gì | Kết quả thấy trong ảnh | File sinh ra |
| --- | --- | --- | --- |
| `screenshots/chaydemolab10.png` | `python run_demo.py` (terminal trong VS Code) | Cuối bước 6: `[Client_6] TRY_OLD seq=2 -> DECRYPT FAILED (AES-256-GCM tag mismatch)`; **7. FORWARD SECRECY: CLIENT_9 JOIN MUỘN, KHÔNG ĐỌC ĐƯỢC TIN CŨ** — `[KEY_SERVER] JOIN Client_9 | role=Subscriber ... | leaf=111 | h=log2(8)=3`, `Rekey multicast blocks = 3`, các dòng `[Client_x] REKEY APPLIED ...`, `[Client_8] JOINED ...`, `[Client_7] JOINED ...`, `[Client_9] TRY_OLD seq=1 -> DECRYPT FAILED (AES-256-GCM tag mismatch)`; bắt đầu **8. ĐỘ PHỨC TẠP REKEY O(log N)** | `trace_output.log` (tự ghi ở cuối `run_demo.py`) |

- `run_demo.py` spawn 1 Key Server + 9 client process qua TCP, tự chọn port rảnh, tự lưu `trace_output.log`.

## 12. Dữ liệu mẫu, file sinh ra và kết quả kiểm tra

Đã chạy lại khi hoàn thiện: `python test_lab10.py` → **Ran 17 tests — OK**.

| File | Dữ liệu mẫu | Sinh ra khi chạy | Có trên GitHub |
| --- | --- | --- | --- |
| `run_demo.py` | 8 client mẫu ban đầu + `Client_9` join muộn, với role cố định: `Client_1` Publisher, `Client_2`–`Client_3` Subscriber, `Client_4` Guest (bị ABAC chặn khi Subscribe), `Client_5`–`Client_8` Subscriber; khóa LKH sinh từ seed cố định trong demo; bản tin mẫu `seq=1,2` | Key Server + 9 client chạy như tiến trình riêng qua TCP, tự chọn port rảnh; tự ghi `trace_output.log` | Có |
| `test_lab10.py` | 17 test cho `lkh_tree.py`, `abac.py`, `aes_core.py`, `key_server.py` | In console | Có |
| `lkh_tree.py`, `abac.py`, `key_server.py`, `client_node.py`, `wire.py`, `aes_core.py` | — | — | Có |
| `trace_output.log`, `DESIGN_REPORT.md` | — | `trace_output.log`: log lần chạy demo thật | Có |
