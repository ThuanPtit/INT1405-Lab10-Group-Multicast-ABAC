# Báo cáo thiết kế — Lab 10: Secure Group Multicast & ABAC Policy Simulator

## 1. Mục tiêu
Xây dựng Key Server quản lý **cây khóa LKH nhị phân** (Logical Key Hierarchy), phát
multicast mã hóa **AES-256-GCM** bằng khóa nhóm gốc, kiểm tra **chính sách ABAC**
trước khi phát tin và chứng minh rekey chỉ tốn **O(log N)** khối thay vì O(N).
Các client node là tiến trình riêng giao tiếp với server qua TCP socket.

## 2. Kiến trúc
```
Key Server (key_server.py, TCP)
  ├── LKH binary tree (capacity=8, h=3): lá = khóa cá nhân, node trong = KEK, gốc = K_root
  ├── ABAC Policy Engine (abac.py): subject/resource/action/environment, deny-overrides
  └── Multicast: AES-256-GCM dưới K_root, AAD = "topic|seq"
        ▲ JOIN / LEAVE / PUBLISH (TCP)          ▼ REKEY block + MULTICAST
   Client_1..Client_8 (8 client của cây LKH) + Client_9 join muộn (client_node.py, tiến trình riêng)
```
| File | Vai trò |
|---|---|
| `lkh_tree.py` | Cây LKH: join/leave, sinh block rekey, thống kê độ phức tạp |
| `abac.py` | Bộ máy chính sách ABAC (role, thời gian, MFA, deny-overrides, default deny) |
| `aes_core.py` | AES-256-GCM thuần Python (kiểm chứng vector NIST) |
| `key_server.py` | Tiến trình server: LKH trong RAM, ABAC gate, phát multicast |
| `client_node.py` | Tiến trình client: join, cập nhật khóa, giải mã multicast, lệnh |
| `run_demo.py` / `test_lab10.py` | Demo 1 server + 9 client / 17 test tự động |

## 3. Cây khóa LKH & rekeying O(log N)
- Cây nhị phân hoàn chỉnh `capacity = 2^h` lá; mỗi thành viên giữ `h + 1` khóa
  (khóa lá + các KEK trên đường tới gốc).
- **JOIN**: sinh mới toàn bộ khóa trên đường từ lá mới tới gốc; mỗi khóa mới được
  mã hóa bằng khóa **cũ** của chính node đó (≤ `h` block broadcast); thành viên mới
  nhận bộ khóa đường đi qua unicast mã hóa bằng khóa lá.
- **LEAVE**: sinh mới mọi khóa tổ tiên; mỗi khóa mới mã hóa bằng khóa của các cây
  con còn lại → tối đa `2h − 1` block (≤ `d·h = 2h`), khóa lá của thành viên rời
  bị thu hồi.
- Client thử mở mỗi block bằng các khóa đang giữ; AES-GCM tag xác nhận đúng khóa,
  sau đó áp dụng block theo vòng lặp điểm bất động để xử lý thứ tự lồng nhau.
- Demo in bảng scaling N = 8,16,64,256,1024: join 3,4,6,8,10 block; leave
  5,7,11,15,19 block — tăng theo `log N`, so với `N − 1` unicast của khóa phẳng.

## 4. Multicast AES-256-GCM
- Payload được mã hóa **một lần** bằng `K_root` (nonce 12 byte ngẫu nhiên, tag 16 byte).
- `AAD = "topic|seq"` ràng buộc ciphertext với đúng chủ đề và số thứ tự bản tin.
- Thành viên không còn `K_root` đúng sẽ thất bại ngay ở bước kiểm tra tag
  (`TRY_OLD` → `AES-256-GCM tag mismatch`).

## 5. ABAC Policy Engine
Luật bắt buộc:
```
ALLOW IF subject.role == 'Publisher' AND env.time >= '08:00' AND env.time <= '18:00'
```
Bộ máy theo mô hình XACML rút gọn: mỗi luật có `effect` (ALLOW/DENY) + danh sách
điều kiện `(attr, op, value)`; kết hợp **DENY-overrides** và **default DENY**.
Luật minh họa thêm: `Guest` bị DENY tuyệt đối; `Auditor` cần MFA. Mỗi điều kiện in
kèm giá trị thực tế `(actual=...)` làm bằng chứng trace.

## 6. Forward / Backward Secrecy (trace_output.log)
| Tính chất | Kiểm chứng |
|---|---|
| Forward Secrecy | `Client_9` join muộn, `TRY_OLD seq=1` với `K_root` mới → GCM tag sai, không đọc được bản tin cũ |
| Backward Secrecy | `Client_6` rời nhóm nhưng giữ khóa cũ, `TRY_OLD seq=2` → không giải mã được bản tin sau khi rời |
| Cập nhật khóa | Các thành viên còn lại in `REKEY APPLIED ... root fp=...` trùng `K_root` server |
Ngoài ra demo cho thấy ABAC ALLOW (Publisher 10:30, 7 client nhận multicast),
ABAC DENY ngoài giờ (20:30) và DENY Guest.

## 7. Kiểm thử & giới hạn
- `test_lab10.py`: 17 test (GCM NIST, LKH join/leave, secrecy, ABAC, tích hợp socket).
- Giới hạn: cây giữ trong RAM; broadcast dùng TCP unicast tới từng socket để mô phỏng
  multicast; client thử mở block bằng mọi khóa đang giữ (O(log N) lần/block);
  chưa có TESLA/source authentication.
