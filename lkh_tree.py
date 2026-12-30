"""
lkh_tree.py - Logical Key Hierarchy (LKH) Binary Key Tree

Mô hình:
  * Cây nhị phân hoàn chỉnh, độ sâu h = log2(capacity), lá = thành viên.
  * Mỗi node giữ một khóa 256-bit:
        - lá   : khóa cá nhân (individual key) của thành viên
        - trong: KEK (Key Encrypting Key)
        - gốc  : khóa nhóm K_group dùng để mã hóa multicast
  * Thành viên giữ (h + 1) khóa: khóa lá + toàn bộ KEK trên đường đi tới gốc.

Rekey:
  * JOIN : sinh mới toàn bộ khóa trên đường đi của lá mới; mỗi khóa mới được
           gửi multicast dưới khóa CŨ của chính node đó (h block), riêng thành
           viên mới nhận bộ khóa đường đi qua kênh unicast mã hóa bằng khóa lá.
  * LEAVE: sinh mới khóa của mọi tổ tiên; mỗi khóa mới được mã hóa bằng khóa
           của từng cây con còn lại -> (2h - 1) block với cây nhị phân (xấp xỉ
           d*h = 2h theo công thức trong bài giảng, nhưng chặt hơn).
           Thay vì O(N) unicast như khóa nhóm phẳng.

Block rekey: {"node": <path>, "nonce": hex, "ct": hex, "tag": hex}
  -> ct = AES-256-GCM(key_encrypting, nonce, new_key)
Client thử giải mã block bằng từng khóa mình đang giữ; GCM tag xác nhận đúng khóa.
"""

from __future__ import annotations

import hashlib
import json
import secrets

from aes_core import gcm_decrypt, gcm_encrypt

KEY_BYTES = 32


def node_name(path: str) -> str:
    return "root" if path == "" else path


def key_fingerprint(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:16]


def depth_of(path: str) -> int:
    return len(path)


class RekeyBlock(dict):
    """dict {"node","nonce","ct","tag"} - chỉ để đọc code rõ nghĩa."""


def seal_key(encrypting_key: bytes, path: str, new_key: bytes) -> RekeyBlock:
    nonce = secrets.token_bytes(12)
    ct, tag = gcm_encrypt(encrypting_key, nonce, new_key, aad=path.encode())
    return RekeyBlock(node=path, nonce=nonce.hex(), ct=ct.hex(), tag=tag.hex())


def try_open_block(held_keys: dict[str, bytes], block: dict):
    """
    Thử mở một block bằng các khóa đang giữ.
    Trả về (path, new_key) nếu thành công, ngược lại None.
    """
    path = block["node"]
    nonce = bytes.fromhex(block["nonce"])
    ct = bytes.fromhex(block["ct"])
    tag = bytes.fromhex(block["tag"])
    for _held_path, key in held_keys.items():
        try:
            return path, gcm_decrypt(key, nonce, ct, tag, aad=path.encode())
        except ValueError:
            continue
    return None


class LKHKeyTree:
    def __init__(self, capacity: int = 8):
        if capacity < 2 or capacity & (capacity - 1):
            raise ValueError("capacity phải là lũy thừa của 2 (>= 2)")
        self.capacity = capacity
        self.height = capacity.bit_length() - 1

        self.members: dict[str, str] = {}      # member_id -> leaf path
        self.keys: dict[str, bytes] = {}       # path -> key (leaf/KEK/root)
        self.keys[""] = secrets.token_bytes(KEY_BYTES)   # root group key
        self.join_blocks: list[int] = []
        self.leave_blocks: list[int] = []

    # ------------------------------------------------------------------ #
    #  Truy vấn
    # ------------------------------------------------------------------ #
    def free_leaf(self) -> str:
        used = set(self.members.values())
        for idx in range(self.capacity):
            path = format(idx, f"0{self.height}b")
            if path not in used:
                return path
        raise RuntimeError("Nhóm đã đầy")

    def member_keys(self, member_id: str) -> dict[str, bytes]:
        """Khóa mà thành viên thực sự đang giữ: lá + KEK + root."""
        leaf = self.members[member_id]
        held = {}
        for depth in range(self.height, -1, -1):
            path = leaf[:depth]
            if path in self.keys:
                held[path] = self.keys[path]
        return held

    def sibling(self, path: str) -> str:
        if path == "":
            raise ValueError("root không có sibling")
        return path[:-1] + ("1" if path[-1] == "0" else "0")

    def path_to_root(self, leaf: str) -> list[str]:
        """[leaf, parent, ..., root]"""
        return [leaf[:d] for d in range(self.height, -1, -1)]

    def root_key(self) -> bytes:
        return self.keys[""]

    def describe(self) -> dict:
        keys_per_member = self.height + 1
        return {
            "capacity": self.capacity,
            "height": self.height,
            "member_count": len(self.members),
            "members": dict(sorted(self.members.items())),
            "keys_held_per_member": keys_per_member,
            "root_fp": key_fingerprint(self.keys[""]),
        }

    # ------------------------------------------------------------------ #
    #  JOIN
    # ------------------------------------------------------------------ #
    def join(self, member_id: str, leaf_key: bytes):
        """
        Thêm thành viên. Trả về (blocks, unicast_path_keys):
          blocks             : danh sách block broadcast cho thành viên cũ
          unicast_path_keys  : dict path->hex khóa mới, mã hóa bằng leaf_key
        """
        if member_id in self.members:
            raise ValueError(f"{member_id} đã ở trong nhóm")
        if len(member_id) == 0:
            raise ValueError("member_id rỗng")
        leaf = self.free_leaf()
        self.members[member_id] = leaf
        self.keys[leaf] = leaf_key

        blocks: list[RekeyBlock] = []
        # Sinh khóa mới cho mọi node trên đường đi từ cha của lá tới gốc.
        for depth in range(self.height - 1, -1, -1):
            path = leaf[:depth]
            old = self.keys.get(path)
            new = secrets.token_bytes(KEY_BYTES)
            if old is not None:
                # Thành viên cũ giải mã được bằng KEK cũ của chính node này.
                blocks.append(seal_key(old, path, new))
            self.keys[path] = new

        # Gói khóa đường đi cho thành viên mới (chỉ nó có leaf_key).
        path_pkg = {path: self.keys[path].hex()
                    for path in self.path_to_root(leaf)}
        nonce = secrets.token_bytes(12)
        ct, tag = gcm_encrypt(leaf_key, nonce, json.dumps(path_pkg).encode(),
                              aad=member_id.encode())
        unicast = {"nonce": nonce.hex(), "ct": ct.hex(), "tag": tag.hex()}
        self.join_blocks.append(len(blocks))
        return blocks, unicast, path_pkg

    # ------------------------------------------------------------------ #
    #  LEAVE
    # ------------------------------------------------------------------ #
    def leave(self, member_id: str) -> list[RekeyBlock]:
        if member_id not in self.members:
            raise ValueError(f"{member_id} không ở trong nhóm")
        leaf = self.members.pop(member_id)

        ancestors = [leaf[:d] for d in range(self.height - 1, -1, -1)]
        new_keys: dict[str, bytes] = {}
        blocks: list[RekeyBlock] = []

        # Duyệt từ dưới lên để khóa mới của node con có sẵn khi mã hóa node cha.
        for path in ancestors:
            new_key = secrets.token_bytes(KEY_BYTES)
            new_keys[path] = new_key
            for child_index in ("0", "1"):
                child = path + child_index
                if child == leaf:
                    continue                      # lá của thành viên rời nhóm
                enc_key = new_keys.get(child, self.keys.get(child))
                if enc_key is None:
                    continue                      # cây con rỗng
                blocks.append(seal_key(enc_key, path, new_key))
            self.keys[path] = new_key

        # Xóa khóa cá nhân của thành viên đã rời nhóm (thu hồi).
        self.keys.pop(leaf, None)
        self.revoked = getattr(self, "revoked", set())
        self.revoked.add(member_id)
        self.leave_blocks.append(len(blocks))
        return blocks

    # ------------------------------------------------------------------ #
    #  Thống kê độ phức tạp
    # ------------------------------------------------------------------ #
    def complexity_report(self) -> dict:
        h, d = self.height, 2
        return {
            "N_current": len(self.members),
            "height_h": h,
            "keys_per_member": h + 1,
            "join_blocks_last": self.join_blocks[-1] if self.join_blocks else 0,
            "join_upper_bound": h,
            "leave_blocks_last": self.leave_blocks[-1] if self.leave_blocks else 0,
            "leave_upper_bound_d_h": d * h,
            "flat_group_unicasts": max(len(self.members) - 1, 0),
        }

