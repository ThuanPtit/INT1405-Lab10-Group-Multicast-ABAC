# Ảnh minh chứng — LAB 10 — Secure Group Multicast & ABAC Policy Simulator

Thư mục này đang **trống** (chưa có ảnh thực tế). Chụp trên máy của bạn rồi lưu đúng tên dưới đây.

| Tệp | Cách chụp | Phải thấy gì |
|---|---|---|
| `lkh-tree.png` | Trong `lab10_group_multicast_lkh` chạy `python run_demo.py`; chụp phần join 8 client | Thấy các dòng `JOIN Client_x`, `REKEY APPLIED (JOIN ...)` và `members=8 | h=3 | keys/member=4` |
| `abac-deny.png` | Chụp phần ABAC | `=> ALLOW` (10:30), `=> DENY` (20:30), `=> DENY | rule=DENY-GUEST-PUBLISH` |
| `secrecy.png` | Chụp phần rời nhóm / join muộn | `[Client_6] TRY_OLD seq=2 -> DECRYPT FAILED` và `[Client_9] TRY_OLD seq=1 -> DECRYPT FAILED` |
| `tests.png` | Chạy `python test_lab10.py`; chụp cửa sổ terminal | Dòng `Ran 17 tests ... OK` |

## Cách chụp nhanh trên Windows

1. `Win + Shift + S` → chọn vùng → lưu vào thư mục này với tên đúng bảng trên.
2. Hoặc `Win + PrtSc` (chụp toàn màn hình, ảnh vào `Pictures\Screenshots`), rồi copy sang đây và đổi tên.
3. Sau khi có ảnh: mở `../README.md`, mục 11, thay ghi chú bằng `![mô tả](screenshots/<tên>.png)` v.v.

Không dùng ảnh từ Internet hoặc ảnh dựng lại từ kết quả không chạy.
