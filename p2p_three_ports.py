# -*- coding: utf-8 -*-
"""
Created on Tue Aug 26 11:45:46 2025

@author: ricky
"""

"""
p2p_three_ports.py — P2P 三埠範例（含私鑰永續化、CLI/serve/push/pull 與 GUI 模式）
- 50001: 公開公鑰 (PEM)
- 50002: 接收檔案 (push 接收)
- 50003: 傳送檔案 (pull 提供)

Features:
- CLI interactive (serve)
- CLI single-run push/pull (for exe usage)
- GUI mode (Tkinter) with ToggleSwitch to start/stop servers and GUI passphrase prompt
- Keys persisted as keys/private_key.pem (PKCS8 encrypted) and keys/public_key.pem
- Uses RSA-OAEP + AES-GCM for data transfer
- Optional UI theming via ttkbootstrap (if installed)
"""
import argparse
import socket
import threading
import struct
import os
import sys
import getpass
import shutil
import queue
import time

# GUI
try:
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox, simpledialog
    HAVE_TK = True
except Exception:
    HAVE_TK = False

# optional ttkbootstrap for nicer themes
try:
    import ttkbootstrap as tb
    from ttkbootstrap import Style as TBStyle
    HAVE_BOOTSTRAP = True
except Exception:
    tb = None
    TBStyle = None
    HAVE_BOOTSTRAP = False

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# optional config_manager (user provided)
try:
    from config_manager import ConfigManager
    HAVE_CONFIG_MANAGER = True
except Exception:
    HAVE_CONFIG_MANAGER = False

# ---------------------
# Configuration
# ---------------------
CONFIG_PATH = "p2p.ini"
if HAVE_CONFIG_MANAGER:
    cfg = ConfigManager(CONFIG_PATH)

    def ensure_default_config(path):
        if not os.path.exists(path):
            cm = ConfigManager(path)
            cm.set_option("network", "PORT_PUBKEY", "50001")
            cm.set_option("network", "PORT_RECEIVE", "50002")
            cm.set_option("network", "PORT_SEND", "50003")
            cm.set_option("network", "HOST", "0.0.0.0")
            cm.set_option("paths", "DOWNLOAD_DIR", "downloads")
            cm.set_option("paths", "SHARE_DIR", "shared")
            cm.set_option("paths", "KEY_DIR", "keys")
            cm.set_option("paths", "PRIVATE_KEY_FILE", "{KEY_DIR}/private_key.pem")
            cm.set_option("paths", "PUBLIC_KEY_FILE", "{KEY_DIR}/public_key.pem")
            print("[CONFIG] 已建立預設 p2p.ini")
    ensure_default_config(CONFIG_PATH)
    cfg = ConfigManager(CONFIG_PATH)
    def cfg_get(section, key, default=None):
        v = cfg.get_option(section, key, default)
        return v if v is not None else default
    PORT_PUBKEY = int(cfg_get("network", "PORT_PUBKEY", "50001"))
    PORT_RECEIVE = int(cfg_get("network", "PORT_RECEIVE", "50002"))
    PORT_SEND = int(cfg_get("network", "PORT_SEND", "50003"))
    HOST = cfg_get("network", "HOST", "0.0.0.0")
    DOWNLOAD_DIR = cfg_get("paths", "DOWNLOAD_DIR", "downloads")
    SHARE_DIR = cfg_get("paths", "SHARE_DIR", "shared")
    KEY_DIR = cfg_get("paths", "KEY_DIR", "keys")
    priv_template = cfg_get("paths", "PRIVATE_KEY_FILE", "{KEY_DIR}/private_key.pem")
    pub_template  = cfg_get("paths", "PUBLIC_KEY_FILE", "{KEY_DIR}/public_key.pem")
    PRIVATE_KEY_FILE = priv_template.replace("{KEY_DIR}", KEY_DIR)
    PUBLIC_KEY_FILE  = pub_template.replace("{KEY_DIR}", KEY_DIR)
else:
    PORT_PUBKEY = 50001
    PORT_RECEIVE = 50002
    PORT_SEND = 50003
    HOST = '0.0.0.0'
    DOWNLOAD_DIR = "downloads"
    SHARE_DIR = "shared"
    KEY_DIR = "keys"
    PRIVATE_KEY_FILE = os.path.join(KEY_DIR, "private_key.pem")
    PUBLIC_KEY_FILE  = os.path.join(KEY_DIR, "public_key.pem")

os.makedirs(DOWNLOAD_DIR, exist_ok=True)
os.makedirs(SHARE_DIR, exist_ok=True)
os.makedirs(KEY_DIR, exist_ok=True)

# ---------------------
# Logging / thread-safe printing (also feeds GUI queue)
# ---------------------
PROMPT = "p2p> "
_print_lock = threading.Lock()
CLI_STARTED = False
log_queue = queue.Queue()

def thread_safe_print(*args, **kwargs):
    with _print_lock:
        msg = " ".join(str(a) for a in args)
        sys.stdout.write("\n")
        sys.stdout.flush()
        print(*args, **kwargs)
        try:
            log_queue.put_nowait(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}")
        except Exception:
            pass
        if CLI_STARTED:
            sys.stdout.write(PROMPT)
            sys.stdout.flush()

# ---------------------
# Key management helpers (deferred loading)
# ---------------------
PRIVATE_KEY = None
PUBLIC_KEY = None
PUBLIC_PEM = None

def save_keys_to_files(private_key, public_key, passphrase: bytes):
    enc = serialization.BestAvailableEncryption(passphrase) if passphrase else serialization.NoEncryption()
    priv_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=enc
    )
    with open(PRIVATE_KEY_FILE, "wb") as f:
        f.write(priv_bytes)
    try:
        os.chmod(PRIVATE_KEY_FILE, 0o600)
    except Exception:
        pass
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(PUBLIC_KEY_FILE, "wb") as f:
        f.write(pub_bytes)

def load_private_key_from_file(passphrase: bytes):
    with open(PRIVATE_KEY_FILE, "rb") as f:
        data = f.read()
    return serialization.load_pem_private_key(data, password=passphrase)

def generate_and_persist_keys(passphrase: bytes):
    thread_safe_print("[KEY] 產生新的 RSA 2048 金鑰對...")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    save_keys_to_files(private_key, public_key, passphrase)
    thread_safe_print(f"[KEY] 已將私鑰與公鑰存到 {KEY_DIR}/ (private_key.pem 受密碼保護)")
    return private_key, public_key

def prompt_new_passphrase_console():
    while True:
        p1 = getpass.getpass("請輸入要用來保護私鑰的 passphrase（至少 6 字元）: ")
        if len(p1) < 6:
            print("請至少輸入 6 字元。")
            continue
        p2 = getpass.getpass("請再次輸入以確認: ")
        if p1 != p2:
            print("兩次輸入不相同，請重試。")
            continue
        return p1.encode('utf-8')

def ensure_keys_loaded_interactive(gui: bool = False, root=None):
    """
    Ensure PRIVATE_KEY, PUBLIC_KEY, PUBLIC_PEM are loaded.
    - If gui=True, use tkinter dialog boxes for passphrase input / creation.
    - If gui=False, use environment variable P2P_KEY_PASS or console getpass.
    """
    global PRIVATE_KEY, PUBLIC_KEY, PUBLIC_PEM
    if PRIVATE_KEY is not None and PUBLIC_KEY is not None:
        return

    # If files exist -> try loading (with up to 3 attempts)
    if os.path.exists(PRIVATE_KEY_FILE) and os.path.exists(PUBLIC_KEY_FILE):
        max_attempts = 3
        for attempt in range(max_attempts):
            env_pass = os.environ.get("P2P_KEY_PASS")
            if env_pass is not None:
                passphrase = env_pass.encode('utf-8')
            else:
                if gui:
                    # ask via dialog (allow empty for unencrypted)
                    s = simpledialog.askstring("Passphrase", "請輸入私鑰 passphrase（若私鑰為未加密請留空）:", parent=root, show='*')
                    if s is None:
                        messagebox.showinfo("Cancelled", "未輸入 passphrase，程式結束。", parent=root)
                        sys.exit(1)
                    passphrase = s.encode('utf-8') if s != "" else b""
                else:
                    try:
                        s = getpass.getpass("請輸入私鑰 passphrase（若私鑰為未加密請直接按 Enter）: ")
                    except (KeyboardInterrupt, EOFError):
                        print("\n[KEY] 中止。無法取得 passphrase。")
                        sys.exit(1)
                    passphrase = s.encode('utf-8') if s != "" else b""

            try:
                priv = load_private_key_from_file(passphrase if passphrase != b"" else None)
                pub = priv.public_key()
                # ensure public file exists
                if not os.path.exists(PUBLIC_KEY_FILE):
                    pub_pem = pub.public_bytes(encoding=serialization.Encoding.PEM,
                                               format=serialization.PublicFormat.SubjectPublicKeyInfo)
                    with open(PUBLIC_KEY_FILE, "wb") as f:
                        f.write(pub_pem)
                PRIVATE_KEY = priv
                PUBLIC_KEY = pub
                PUBLIC_PEM = PUBLIC_KEY.public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )
                thread_safe_print("[KEY] 私鑰已成功解鎖並載入。")
                return
            except ValueError:
                thread_safe_print(f"[KEY] passphrase 錯誤或無法解密私鑰（嘗試 {attempt+1}/{max_attempts}）")
                if os.environ.get("P2P_KEY_PASS"):
                    # clear env attempt so next loop prompts interactively
                    os.environ.pop("P2P_KEY_PASS", None)
                if attempt == max_attempts - 1:
                    thread_safe_print("[KEY] 多次嘗試失敗，程式停止。")
                    sys.exit(1)
                continue
            except Exception as e:
                thread_safe_print("[KEY] 讀取私鑰發生錯誤：", e)
                sys.exit(1)
    else:
        # create new keys
        thread_safe_print("[KEY] 找不到現有金鑰，將建立新的金鑰對。")
        if gui:
            # gui dialog to create new passphrase (confirm)
            while True:
                p1 = simpledialog.askstring("New passphrase", "請輸入要用來保護私鑰的 passphrase（至少 6 字元）:", parent=root, show='*')
                if p1 is None:
                    messagebox.showinfo("Cancelled", "未建立金鑰，程式結束。", parent=root)
                    sys.exit(1)
                if len(p1) < 6:
                    messagebox.showwarning("Too short", "請至少輸入 6 字元。", parent=root)
                    continue
                p2 = simpledialog.askstring("Confirm passphrase", "請再次輸入以確認:", parent=root, show='*')
                if p2 is None:
                    messagebox.showinfo("Cancelled", "未建立金鑰，程式結束。", parent=root)
                    sys.exit(1)
                if p1 != p2:
                    messagebox.showwarning("Mismatch", "兩次輸入不相同，請重試。", parent=root)
                    continue
                passphrase = p1.encode('utf-8')
                break
        else:
            env_pass = os.environ.get("P2P_KEY_PASS")
            if env_pass is not None:
                passphrase = env_pass.encode('utf-8')
                if len(passphrase) < 6:
                    thread_safe_print("[KEY] 環境變數 P2P_KEY_PASS 長度小於 6，請互動式輸入強密碼。")
                    passphrase = prompt_new_passphrase_console()
            else:
                passphrase = prompt_new_passphrase_console()
        priv, pub = generate_and_persist_keys(passphrase)
        PRIVATE_KEY = priv
        PUBLIC_KEY = pub
        PUBLIC_PEM = PUBLIC_KEY.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return

# ---------------------
# Server management: start / stop helpers + UI hook
# ---------------------
SERVER_THREADS = []
SERVER_STOP_EVENT = threading.Event()
SERVER_SOCKETS = {}

# UI setter hook (GUI registers a setter to update UI from server events)
UI_TOGGLE_SETTER = None
def register_ui_toggle_setter(fn):
    global UI_TOGGLE_SETTER
    UI_TOGGLE_SETTER = fn

def _make_listener_socket(bind_host, bind_port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind_host, bind_port))
    s.listen(5)
    s.settimeout(1.0)
    return s

def start_servers():
    global SERVER_THREADS, SERVER_STOP_EVENT, SERVER_SOCKETS
    if SERVER_THREADS and any(t.is_alive() for t in SERVER_THREADS):
        thread_safe_print("[SERVERS] servers already running.")
        # notify UI anyway
        if UI_TOGGLE_SETTER:
            try: UI_TOGGLE_SETTER(True)
            except Exception: pass
        return SERVER_THREADS

    # ensure keys loaded if not (CLI mode: no GUI root)
    try:
        ensure_keys_loaded_interactive(gui=False)
    except SystemExit:
        # user aborted key input
        return

    SERVER_STOP_EVENT.clear()
    SERVER_SOCKETS = {}
    SERVER_THREADS = []
    t_pk = threading.Thread(target=pk_server, daemon=True)
    t_recv = threading.Thread(target=receive_server, daemon=True)
    t_send = threading.Thread(target=send_server, daemon=True)
    t_pk.start(); t_recv.start(); t_send.start()
    SERVER_THREADS = [t_pk, t_recv, t_send]
    time.sleep(0.15)
    thread_safe_print("[SERVERS] started.")
    # notify UI if present
    if UI_TOGGLE_SETTER:
        try: UI_TOGGLE_SETTER(True)
        except Exception: pass
    return SERVER_THREADS

def stop_servers(timeout=3.0):
    global SERVER_THREADS, SERVER_STOP_EVENT, SERVER_SOCKETS
    if not SERVER_THREADS:
        thread_safe_print("[SERVERS] no server threads found.")
        # notify UI anyway
        if UI_TOGGLE_SETTER:
            try: UI_TOGGLE_SETTER(False)
            except Exception: pass
        return
    thread_safe_print("[SERVERS] stopping servers...")
    SERVER_STOP_EVENT.set()
    for name, s in list(SERVER_SOCKETS.items()):
        try:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            s.close()
            thread_safe_print(f"[SERVERS] closed socket {name}")
        except Exception as e:
            thread_safe_print(f"[SERVERS] error closing {name} socket: {e}")
    deadline = time.time() + timeout
    for t in SERVER_THREADS:
        remaining = max(0.0, deadline - time.time())
        t.join(remaining)
    SERVER_THREADS = []
    SERVER_SOCKETS = {}
    SERVER_STOP_EVENT.clear()
    thread_safe_print("[SERVERS] stopped.")
    # notify UI
    if UI_TOGGLE_SETTER:
        try: UI_TOGGLE_SETTER(False)
        except Exception: pass

# ---------------------
# Network helpers & servers
# ---------------------
def recv_exact(sock, n):
    data = b''
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise ConnectionError("socket closed during recv")
        data += part
    return data

def pk_server():
    global SERVER_SOCKETS
    try:
        s = _make_listener_socket(HOST, PORT_PUBKEY)
        SERVER_SOCKETS['pk'] = s
    except Exception as e:
        thread_safe_print("[PK] 無法建立 listener:", e)
        return
    thread_safe_print(f"[PK] 公鑰服務在 {HOST}:{PORT_PUBKEY} 等待連線...")
    try:
        while not SERVER_STOP_EVENT.is_set():
            try:
                conn, addr = s.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_pk_conn, args=(conn, addr), daemon=True).start()
    finally:
        try:
            s.close()
        except Exception:
            pass
        SERVER_SOCKETS.pop('pk', None)
        thread_safe_print("[PK] server exiting.")

def handle_pk_conn(conn, addr):
    try:
        pem = PUBLIC_PEM
        conn.sendall(struct.pack('!I', len(pem)))
        conn.sendall(pem)
        thread_safe_print(f"[PK] 已對 {addr} 傳送公鑰 ({len(pem)} bytes)")
    except Exception as e:
        thread_safe_print("[PK] 錯誤:", e)
    finally:
        try:
            conn.close()
        except Exception:
            pass

def receive_server():
    global SERVER_SOCKETS
    try:
        s = _make_listener_socket(HOST, PORT_RECEIVE)
        SERVER_SOCKETS['recv'] = s
    except Exception as e:
        thread_safe_print("[RECV] 無法建立 listener:", e)
        return
    thread_safe_print(f"[RECV] 接收服務在 {HOST}:{PORT_RECEIVE} 等待推送...")
    try:
        while not SERVER_STOP_EVENT.is_set():
            try:
                conn, addr = s.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_receive_conn, args=(conn, addr), daemon=True).start()
    finally:
        try:
            s.close()
        except Exception:
            pass
        SERVER_SOCKETS.pop('recv', None)
        thread_safe_print("[RECV] server exiting.")

def handle_receive_conn(conn, addr):
    try:
        raw = recv_exact(conn, 4)
        enc_key_len = struct.unpack('!I', raw)[0]
        enc_key = recv_exact(conn, enc_key_len)
        raw = recv_exact(conn, 1)
        nonce_len = struct.unpack('!B', raw)[0]
        nonce = recv_exact(conn, nonce_len)
        raw = recv_exact(conn, 2)
        fn_len = struct.unpack('!H', raw)[0]
        filename = recv_exact(conn, fn_len).decode('utf-8', errors='replace')
        raw = recv_exact(conn, 8)
        enc_data_len = struct.unpack('!Q', raw)[0]
        enc_data = recv_exact(conn, enc_data_len)
        aes_key = PRIVATE_KEY.decrypt(
            enc_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        aesgcm = AESGCM(aes_key)
        try:
            data = aesgcm.decrypt(nonce, enc_data, None)
        except Exception as e:
            thread_safe_print(f"[RECV] 解密失敗：{e}")
            conn.close()
            return
        safe_name = os.path.basename(filename)
        path = os.path.join(DOWNLOAD_DIR, safe_name)
        i = 1
        base, ext = os.path.splitext(path)
        while os.path.exists(path):
            path = f"{base}({i}){ext}"
            i += 1
        with open(path, 'wb') as f:
            f.write(data)
        thread_safe_print(f"[RECV] 從 {addr} 接收並保存檔案 -> {path} ({len(data)} bytes)")
        shared_dest = os.path.join(SHARE_DIR, os.path.basename(path))
        if not os.path.exists(shared_dest):
            try:
                shutil.copy2(path, shared_dest)
                thread_safe_print(f"[RECV] 已將接收檔案加入到 shared -> {shared_dest}")
            except Exception as e:
                thread_safe_print("[RECV] 無法複製到 shared:", e)
        else:
            thread_safe_print("[RECV] shared 已有相同檔名，未覆蓋")
    except Exception as e:
        thread_safe_print("[RECV] 錯誤:", e)
    finally:
        try:
            conn.close()
        except Exception:
            pass

def send_server():
    global SERVER_SOCKETS
    try:
        s = _make_listener_socket(HOST, PORT_SEND)
        SERVER_SOCKETS['send'] = s
    except Exception as e:
        thread_safe_print("[SEND] 無法建立 listener:", e)
        return
    thread_safe_print(f"[SEND] 傳送服務在 {HOST}:{PORT_SEND} 等待 pull 請求...")
    try:
        while not SERVER_STOP_EVENT.is_set():
            try:
                conn, addr = s.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_send_conn, args=(conn, addr), daemon=True).start()
    finally:
        try:
            s.close()
        except Exception:
            pass
        SERVER_SOCKETS.pop('send', None)
        thread_safe_print("[SEND] server exiting.")

def handle_send_conn(conn, addr):
    try:
        raw = recv_exact(conn, 4)
        pub_len = struct.unpack('!I', raw)[0]
        pub_pem = recv_exact(conn, pub_len)
        client_pub = serialization.load_pem_public_key(pub_pem)
        raw = recv_exact(conn, 2)
        fn_len = struct.unpack('!H', raw)[0]
        filename = recv_exact(conn, fn_len).decode('utf-8', errors='replace')
        safe_name = os.path.basename(filename)
        file_path = os.path.join(SHARE_DIR, safe_name)
        if not os.path.exists(file_path):
            thread_safe_print(f"[SEND] {addr} 要求的檔案不存在: {file_path}")
            conn.sendall(struct.pack('!I', 0))
            conn.close()
            return
        with open(file_path, 'rb') as f:
            data = f.read()
        aes_key = AESGCM.generate_key(bit_length=256)
        aesgcm = AESGCM(aes_key)
        nonce = os.urandom(12)
        enc_data = aesgcm.encrypt(nonce, data, None)
        enc_key = client_pub.encrypt(
            aes_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        conn.sendall(struct.pack('!I', len(enc_key)))
        conn.sendall(enc_key)
        conn.sendall(struct.pack('!B', len(nonce)))
        conn.sendall(nonce)
        conn.sendall(struct.pack('!Q', len(enc_data)))
        conn.sendall(enc_data)
        thread_safe_print(f"[SEND] 已對 {addr} 傳送 {file_path} ({len(data)} bytes) 加密後 {len(enc_data)} bytes")
    except Exception as e:
        thread_safe_print("[SEND] 錯誤:", e)
    finally:
        try:
            conn.close()
        except Exception:
            pass

# --- client helpers (synchronous) ---
def fetch_remote_pubkey(peer_ip, timeout=5.0):
    with socket.create_connection((peer_ip, PORT_PUBKEY), timeout=timeout) as s:
        raw = recv_exact(s, 4)
        l = struct.unpack('!I', raw)[0]
        pem = recv_exact(s, l)
        return pem

def push_file(peer_ip, filepath):
    if not os.path.exists(filepath):
        thread_safe_print("[push] 本地檔案不存在:", filepath)
        return False
    filename = os.path.basename(filepath)
    try:
        pem = fetch_remote_pubkey(peer_ip)
        peer_pub = serialization.load_pem_public_key(pem)
    except Exception as e:
        thread_safe_print("[push] 取得對方公鑰失敗:", e)
        return False
    with open(filepath, 'rb') as f:
        data = f.read()
    aes_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    enc_data = aesgcm.encrypt(nonce, data, None)
    enc_key = peer_pub.encrypt(
        aes_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    try:
        with socket.create_connection((peer_ip, PORT_RECEIVE), timeout=10) as s:
            s.sendall(struct.pack('!I', len(enc_key)))
            s.sendall(enc_key)
            s.sendall(struct.pack('!B', len(nonce)))
            s.sendall(nonce)
            fn_bytes = filename.encode('utf-8')
            s.sendall(struct.pack('!H', len(fn_bytes)))
            s.sendall(fn_bytes)
            s.sendall(struct.pack('!Q', len(enc_data)))
            s.sendall(enc_data)
        thread_safe_print(f"[push] 已將 {filepath} 推送到 {peer_ip}:{PORT_RECEIVE} ({len(data)} bytes -> enc {len(enc_data)} bytes)")
        return True
    except Exception as e:
        thread_safe_print("[push] 傳送失敗:", e)
        return False

def pull_file(peer_ip, filename):
    try:
        with socket.create_connection((peer_ip, PORT_SEND), timeout=10) as s:
            s.sendall(struct.pack('!I', len(PUBLIC_PEM)))
            s.sendall(PUBLIC_PEM)
            fn_bytes = filename.encode('utf-8')
            s.sendall(struct.pack('!H', len(fn_bytes)))
            s.sendall(fn_bytes)
            raw = recv_exact(s, 4)
            enc_key_len = struct.unpack('!I', raw)[0]
            if enc_key_len == 0:
                thread_safe_print("[pull] 對方回報檔案不存在或拒絕提供")
                return False
            enc_key = recv_exact(s, enc_key_len)
            raw = recv_exact(s, 1)
            nonce_len = struct.unpack('!B', raw)[0]
            nonce = recv_exact(s, nonce_len)
            raw = recv_exact(s, 8)
            enc_data_len = struct.unpack('!Q', raw)[0]
            enc_data = recv_exact(s, enc_data_len)
        aes_key = PRIVATE_KEY.decrypt(
            enc_key,
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
        )
        aesgcm = AESGCM(aes_key)
        data = aesgcm.decrypt(nonce, enc_data, None)
        safe_name = os.path.basename(filename)
        path = os.path.join(DOWNLOAD_DIR, safe_name)
        i = 1
        base, ext = os.path.splitext(path)
        while os.path.exists(path):
            path = f"{base}({i}){ext}"
            i += 1
        with open(path, 'wb') as f:
            f.write(data)
        thread_safe_print(f"[pull] 從 {peer_ip}:{PORT_SEND} 下載並保存 -> {path} ({len(data)} bytes)")
        return True
    except Exception as e:
        thread_safe_print("[pull] 錯誤:", e)
        return False

# --- interactive CLI (single prompt source) ---
def cli_loop():
    global CLI_STARTED
    help_text = """
Commands:
  help
  push <peer_ip> <filepath>
  pull <peer_ip> <filename>
  ls_shared
  ls_downloads
  pub
  exit
"""
    CLI_STARTED = True
    thread_safe_print(help_text)
    try:
        while True:
            try:
                line = input().strip()
            except (EOFError, KeyboardInterrupt):
                print("exit")
                break
            if not line:
                continue
            parts = line.split()
            cmd = parts[0].lower()
            if cmd in ('exit', 'quit'):
                break
            elif cmd == 'help':
                thread_safe_print(help_text)
            elif cmd == 'push':
                if len(parts) < 3:
                    thread_safe_print("Usage: push <peer_ip> <filepath>")
                    continue
                peer_ip = parts[1]
                filepath = " ".join(parts[2:])
                threading.Thread(target=push_file, args=(peer_ip, filepath), daemon=True).start()
            elif cmd == 'pull':
                if len(parts) < 3:
                    thread_safe_print("Usage: pull <peer_ip> <filename>")
                    continue
                peer_ip = parts[1]
                filename = " ".join(parts[2:])
                threading.Thread(target=pull_file, args=(peer_ip, filename), daemon=True).start()
            elif cmd == 'ls_shared':
                for f in os.listdir(SHARE_DIR):
                    thread_safe_print(" - " + f)
            elif cmd == 'ls_downloads':
                for f in os.listdir(DOWNLOAD_DIR):
                    thread_safe_print(" - " + f)
            elif cmd == 'pub':
                thread_safe_print(PUBLIC_PEM.decode('utf-8'))
            else:
                thread_safe_print("未知指令，輸入 help 查看說明")
    finally:
        CLI_STARTED = False

# --- single-run helpers for CLI args ---
def run_push_once(peer_ip, filepath):
    # ensure keys loaded (non-gui)
    ensure_keys_loaded_interactive(gui=False)
    filepath = os.path.abspath(filepath)
    if not os.path.exists(filepath):
        print(f"[push] 本地檔案不存在: {filepath}")
        return False
    return push_file(peer_ip, filepath)

def run_pull_once(peer_ip, filename):
    # ensure keys loaded (non-gui)
    ensure_keys_loaded_interactive(gui=False)
    return pull_file(peer_ip, filename)

# ---------------------
# ToggleSwitch widget for Tkinter
# ---------------------
if HAVE_TK:
    class ToggleSwitch(tk.Canvas):
        def __init__(self, master, width=80, height=44,
                     on_color="#4C9AFF", off_color="#2D74D6",
                     knob_color="#70B8FF", initial=False, command=None, **kwargs):
            # try to determine a sensible background color from master
            bgcolor = None
            for name in ("background", "bg", "highlightbackground"):
                try:
                    bgcolor = master.cget(name)
                    if bgcolor:
                        break
                except Exception:
                    bgcolor = None
            if not bgcolor:
                try:
                    bgcolor = master.winfo_toplevel().cget("background")
                except Exception:
                    bgcolor = None
            canvas_kwargs = dict(width=width, height=height, highlightthickness=0, **kwargs)
            if bgcolor:
                canvas_kwargs["bg"] = bgcolor
            super().__init__(master, **canvas_kwargs)
            self.width = width
            self.height = height
            self.radius = int(height * 0.45)
            self.knob_r = self.radius - 2
            self.on_color = on_color
            self.off_color = off_color
            self.knob_color = knob_color
            self.command = command
            self.state = bool(initial)
            self.left_x = self.radius + 2
            self.right_x = self.width - self.radius - 2
            self._bg_items = []
            self._knob = None
            self._animating = False
            self._draw_static()
            self.bind("<Button-1>", lambda e: self.toggle())
            self.bind("<space>", lambda e: self.toggle())
            self.configure(cursor="hand2")
        def _draw_static(self):
            self.delete("all")
            self._bg_items = []
            self._bg_items.append(self.create_oval(2, 2, 2*self.radius, 2*self.radius, outline="", tags="bg"))
            self._bg_items.append(self.create_rectangle(self.radius, 2, self.width-self.radius, 2*self.radius, outline="", tags="bg"))
            self._bg_items.append(self.create_oval(self.width-2*self.radius, 2, self.width-2, 2*self.radius, outline="", tags="bg"))
            cx = self.right_x if self.state else self.left_x
            self._knob = self.create_oval(cx-self.knob_r, (self.height/2)-self.knob_r,
                                          cx+self.knob_r, (self.height/2)+self.knob_r,
                                          fill=self.knob_color, outline="")
            self._update_colors(instant=True)
        def _update_colors(self, instant=False):
            color = self.on_color if self.state else self.off_color
            for item in self._bg_items:
                try:
                    self.itemconfig(item, fill=color)
                except Exception:
                    pass
            if instant:
                cx = self.right_x if self.state else self.left_x
                try:
                    self.coords(self._knob, cx-self.knob_r, (self.height/2)-self.knob_r, cx+self.knob_r, (self.height/2)+self.knob_r)
                except Exception:
                    pass
        def toggle(self):
            if self._animating:
                return
            self.state = not self.state
            start = self.left_x if not self.state else self.right_x
            end = self.right_x if self.state else self.left_x
            steps = 10
            dx = (end - start) / steps
            self._animating = True
            def step(i=0, pos=start):
                if i >= steps:
                    self._animating = False
                    self._update_colors(instant=True)
                    if callable(self.command):
                        try:
                            self.command(self.state)
                        except Exception:
                            pass
                    return
                pos = pos + dx
                cx = pos
                try:
                    self.coords(self._knob, cx-self.knob_r, (self.height/2)-self.knob_r, cx+self.knob_r, (self.height/2)+self.knob_r)
                except Exception:
                    pass
                self.after(12, lambda: step(i+1, pos))
            step(0, start)
        def set(self, value: bool):
            self.state = bool(value)
            self._update_colors(instant=True)

# ---------------------
# GUI: tkinter (with toggle switch and GUI passphrase dialog)
# ---------------------
def make_button(parent, text, command=None, bootstyle="primary", **kwargs):
    """
    Create a button. If ttkbootstrap is available, create tb.Button with bootstyle;
    otherwise fallback to ttk.Button.
    """
    if HAVE_BOOTSTRAP and tb is not None:
        return tb.Button(parent, text=text, command=command, bootstyle=bootstyle, **kwargs)
    else:
        return ttk.Button(parent, text=text, command=command, **kwargs)

def start_gui(auto_start_servers=True):
    if not HAVE_TK:
        print("Tkinter not available on this system.")
        return

    # create root via ttkbootstrap Style if available to apply theme
    if HAVE_BOOTSTRAP and TBStyle is not None:
        try:
            # create a real Tk root first, then create TBStyle with that master
            root = tk.Tk()
            style = TBStyle(master=root, theme='flatly')  # <--- prefer explicit master
        except Exception:
            # fallback to plain Tk if anything goes wrong
            try:
                root.destroy()
            except Exception:
                pass
            root = tk.Tk()
    else:
        root = tk.Tk()

    root.title("p2p_three_ports — GUI")
    root.geometry("900x600")

    # prompt for / create passphrase before building the full UI (use root as parent)
    try:
        ensure_keys_loaded_interactive(gui=True, root=root)
    except SystemExit:
        try:
            root.destroy()
        except Exception:
            pass
        return

    # Top frame: server controls (toggle)
    topf = ttk.Frame(root, padding=6)
    topf.pack(side="top", fill="x")

    server_status_var = tk.StringVar(value="Servers: stopped")
    lbl_status = ttk.Label(topf, textvariable=server_status_var)
    lbl_status.pack(side="left")

    # toggle callback
    def toggle_callback(state: bool):
        if state:
            start_servers()
            # UI will be notified by register UI setter, but update label immediately for responsiveness
            server_status_var.set(f"Servers: running on {HOST}:{PORT_PUBKEY}/{PORT_RECEIVE}/{PORT_SEND}")
            thread_safe_print("[UI] Servers started (from toggle).")
        else:
            stop_servers()
            server_status_var.set("Servers: stopped")
            thread_safe_print("[UI] Servers stopped (from toggle).")

    # create toggle switch
    if HAVE_TK:
        toggle = ToggleSwitch(topf, width=86, height=44, on_color="#4C9AFF", off_color="#2D74D6", knob_color="#70B8FF", initial=False, command=toggle_callback)
        toggle.pack(side="right", padx=12, pady=4)
        toggle.focus_set()
    else:
        btn_start = make_button(topf, text="Start Servers", command=lambda: toggle_callback(True))
        btn_start.pack(side="right", padx=4)
        btn_stop = make_button(topf, text="Stop Servers", command=lambda: toggle_callback(False))
        btn_stop.pack(side="right", padx=4)

    # register UI setter to be called by start/stop (from server threads)
    def _ui_setter(running: bool):
        def _apply():
            try:
                if HAVE_TK and 'toggle' in locals():
                    toggle.set(bool(running))
                if running:
                    server_status_var.set(f"Servers: running on {HOST}:{PORT_PUBKEY}/{PORT_RECEIVE}/{PORT_SEND}")
                else:
                    server_status_var.set("Servers: stopped")
            except Exception:
                pass
        root.after(0, _apply)
    register_ui_toggle_setter(_ui_setter)

    # Middle frame: push/pull controls
    midf = ttk.Frame(root, padding=6)
    midf.pack(side="top", fill="x")

    # Push frame
    push_frame = ttk.LabelFrame(midf, text="Push (send file to peer:50002)", padding=6)
    push_frame.pack(side="left", padx=6, pady=6, fill="y")
    ttk.Label(push_frame, text="Peer:").grid(row=0, column=0, sticky="w")
    push_peer = ttk.Entry(push_frame, width=20); push_peer.grid(row=0, column=1, padx=4, pady=2)
    ttk.Label(push_frame, text="File:").grid(row=1, column=0, sticky="w")
    push_file_entry = ttk.Entry(push_frame, width=60); push_file_entry.grid(row=1, column=1, padx=4, pady=2, columnspan=2)
    def choose_push_file():
        p = filedialog.askopenfilename(parent=root)
        if p:
            push_file_entry.delete(0, tk.END); push_file_entry.insert(0, p)
    btn_browse = make_button(push_frame, text="Browse...", command=choose_push_file, bootstyle="primary")
    btn_browse.grid(row=1, column=3, padx=4)
    def on_push():
        peer = push_peer.get().strip(); fpath = push_file_entry.get().strip()
        if not peer or not fpath:
            messagebox.showwarning("Missing", "Please fill peer and file path.", parent=root); return
        threading.Thread(target=lambda: push_file(peer, fpath), daemon=True).start()
    btn_push = make_button(push_frame, text="Push", command=on_push, bootstyle="primary")
    btn_push.grid(row=2, column=1, pady=6)

    # Pull frame
    pull_frame = ttk.LabelFrame(midf, text="Pull (request file from peer:50003)", padding=6)
    pull_frame.pack(side="left", padx=6, pady=6, fill="y")
    ttk.Label(pull_frame, text="Peer:").grid(row=0, column=0, sticky="w")
    pull_peer = ttk.Entry(pull_frame, width=20); pull_peer.grid(row=0, column=1, padx=4, pady=2)
    ttk.Label(pull_frame, text="Filename:").grid(row=1, column=0, sticky="w")
    pull_filename = ttk.Entry(pull_frame, width=60); pull_filename.grid(row=1, column=1, padx=4, pady=2, columnspan=2)
    def on_pull():
        peer = pull_peer.get().strip(); fn = pull_filename.get().strip()
        if not peer or not fn:
            messagebox.showwarning("Missing", "Please fill peer and filename.", parent=root); return
        threading.Thread(target=lambda: pull_file(peer, fn), daemon=True).start()
    btn_pull = make_button(pull_frame, text="Pull", command=on_pull, bootstyle="primary")
    btn_pull.grid(row=2, column=1, pady=6)

    # Right controls
    right_frame = ttk.Frame(midf, padding=6); right_frame.pack(side="left", padx=6, pady=6, fill="y")
    def list_shared():
        files = os.listdir(SHARE_DIR)
        thread_safe_print("[UI] shared/ contents:"); 
        for f in files: thread_safe_print("  " + f)
    def list_downloads():
        files = os.listdir(DOWNLOAD_DIR)
        thread_safe_print("[UI] downloads/ contents:"); 
        for f in files: thread_safe_print("  " + f)
    def show_pubkey():
        pk_window = tk.Toplevel(root); pk_window.title("Public Key PEM")
        txt = tk.Text(pk_window, wrap="none", width=80, height=20); txt.pack(fill="both", expand=True)
        txt.insert("1.0", PUBLIC_PEM.decode('utf-8')); txt.config(state="disabled")
    btn_ls_shared = make_button(right_frame, text="List shared", command=list_shared, bootstyle="primary")
    btn_ls_shared.pack(fill="x", pady=2)
    btn_ls_dl = make_button(right_frame, text="List downloads", command=list_downloads, bootstyle="primary")
    btn_ls_dl.pack(fill="x", pady=2)
    btn_show_pk = make_button(right_frame, text="Show public key", command=show_pubkey, bootstyle="primary")
    btn_show_pk.pack(fill="x", pady=2)

    # Log area
    log_frame = ttk.Frame(root, padding=6); log_frame.pack(side="top", fill="both", expand=True)
    txt_log = tk.Text(log_frame, wrap="none"); txt_log.pack(side="left", fill="both", expand=True)
    scrollbar = ttk.Scrollbar(log_frame, orient="vertical", command=txt_log.yview); scrollbar.pack(side="right", fill="y")
    txt_log.configure(yscrollcommand=scrollbar.set)
    def poll_log_queue():
        while True:
            try:
                item = log_queue.get_nowait()
            except queue.Empty:
                break
            txt_log.insert(tk.END, item + "\n"); txt_log.see(tk.END)
        root.after(200, poll_log_queue)
    poll_log_queue()

    bottomf = ttk.Frame(root, padding=6); bottomf.pack(side="bottom", fill="x")
    btn_clear = make_button(bottomf, text="Clear Logs", command=lambda: txt_log.delete("1.0", tk.END), bootstyle="primary")
    btn_clear.pack(side="left", padx=6)
    def open_shared():
        if os.name == 'nt': os.startfile(SHARE_DIR)
        else: thread_safe_print(f"Open {SHARE_DIR} manually")
    def open_downloads():
        if os.name == 'nt': os.startfile(DOWNLOAD_DIR)
        else: thread_safe_print(f"Open {DOWNLOAD_DIR} manually")
    btn_open_shared = make_button(bottomf, text="Open shared folder", command=open_shared, bootstyle="primary")
    btn_open_shared.pack(side="left")
    btn_open_dl = make_button(bottomf, text="Open downloads folder", command=open_downloads, bootstyle="primary")
    btn_open_dl.pack(side="left")

    def on_close():
        if messagebox.askokcancel("Quit", "Stop and exit?", parent=root):
            try:
                stop_servers()
            except Exception:
                pass
            root.destroy()
    root.protocol("WM_DELETE_WINDOW", on_close)

    # auto-start servers if requested (sync toggle visual & start)
    if auto_start_servers:
        try:
            if HAVE_TK and 'toggle' in locals():
                toggle.set(True)
            toggle_callback(True)
        except Exception:
            pass

    root.mainloop()

# ---------------------
# Main / CLI parsing
# ---------------------
def main():
    parser = argparse.ArgumentParser(prog="p2p_three_ports", description="P2P tool — serve/push/pull/ui")
    sub = parser.add_subparsers(dest="command", help="sub-commands")
    sub.add_parser("serve", help="啟動服務並進入互動式 CLI (預設)")
    sub.add_parser("ui", help="啟動 GUI（Tkinter）")
    p_push = sub.add_parser("push", help="將本地檔案推送到 peer 的 50002")
    p_push.add_argument("peer", help="peer IP or hostname")
    p_push.add_argument("filepath", help="local file path to push")
    p_pull = sub.add_parser("pull", help="從 peer 的 50003 請求檔案並下載到 downloads/")
    p_pull.add_argument("peer", help="peer IP or hostname")
    p_pull.add_argument("filename", help="filename to request (must exist in peer's SHARE_DIR)")
    args = parser.parse_args()

    if args.command is None or args.command == "serve":
        # ensure keys loaded (console)
        ensure_keys_loaded_interactive(gui=False)
        start_servers()
        print("三個服務已啟動：{}(pubkey)、{}(receive)、{}(send)".format(PORT_PUBKEY, PORT_RECEIVE, PORT_SEND))
        print("請將欲分享檔案放到 {} 目錄。下載檔案會放到 {}。".format(SHARE_DIR, DOWNLOAD_DIR))
        try:
            cli_loop()
        finally:
            stop_servers()
        return

    if args.command == "ui":
        start_gui(auto_start_servers=True)
        return

    if args.command == "push":
        ok = run_push_once(args.peer, args.filepath)
        sys.exit(0 if ok else 2)
    elif args.command == "pull":
        ok = run_pull_once(args.peer, args.filename)
        sys.exit(0 if ok else 3)
    else:
        parser.print_help()
        sys.exit(1)

if __name__ == "__main__":
    main()
