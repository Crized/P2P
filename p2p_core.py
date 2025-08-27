# -*- coding: utf-8 -*-
"""
p2p_core.py
核心模組：伺服器 / 金鑰 / push/pull 邏輯 / thread 管理 / logging queue / UI setter

Features:
- Service port (PORT_PUBKEY) 提供 JSON service (get_pubkey, list_shared)
  framing: 4-byte big-endian length + JSON UTF-8 bytes
- send_server (PORT_SEND) / receive_server (PORT_RECEIVE) 用於實際檔案傳輸
- RSA-OAEP + AES-GCM
- Keys persisted in files (PRIVATE_KEY_FILE, PUBLIC_KEY_FILE)
- thread-safe logging into log_queue 可被 GUI poll
"""
import os
import sys
import socket
import struct
import threading
import time
import shutil
import getpass
import queue
import json

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --- Configuration (可由外部替換或調整) ---
PORT_PUBKEY = 50001   # service port (JSON)
PORT_RECEIVE = 50002
PORT_SEND = 50003
HOST = "0.0.0.0"
DOWNLOAD_DIR = "downloads"
SHARE_DIR = "shared"
KEY_DIR = "keys"
PRIVATE_KEY_FILE = os.path.join(KEY_DIR, "private_key.pem")
PUBLIC_KEY_FILE  = os.path.join(KEY_DIR, "public_key.pem")

os.makedirs(DOWNLOAD_DIR, exist_ok=True)
os.makedirs(SHARE_DIR, exist_ok=True)
os.makedirs(KEY_DIR, exist_ok=True)

# --- Logging / thread-safe printing (also GUI log queue) ---
_print_lock = threading.Lock()
log_queue = queue.Queue()

def _safe_stdout_write(s):
    """Robust write newline helper that won't fail when stdout is None (frozen exe)."""
    try:
        out = sys.stdout if getattr(sys, "stdout", None) else None
        if out is None or not hasattr(out, "write"):
            out = sys.__stdout__ if getattr(sys, "__stdout__", None) else None
        if out is not None and hasattr(out, "write"):
            out.write(s)
            out.flush()
            return True
    except Exception:
        pass
    # fallback to built-in print (best-effort)
    try:
        print(s, end="", flush=True)
        return True
    except Exception:
        return False

def thread_safe_print(*args, **kwargs):
    """Safe printing from background threads; also push a timestamped line into log_queue for GUI."""
    with _print_lock:
        try:
            msg = " ".join(str(a) for a in args)
        except Exception:
            msg = repr(args)
        # newline then print
        try:
            _safe_stdout_write("\n")
        except Exception:
            pass
        try:
            print(*args, **kwargs)
        except Exception:
            # best-effort fallback
            try:
                _safe_stdout_write(msg + "\n")
            except Exception:
                pass
        # push to log queue for GUI
        try:
            log_queue.put_nowait(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}")
        except Exception:
            pass

# --- Key management ---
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

def load_public_pem():
    with open(PUBLIC_KEY_FILE, "rb") as f:
        return f.read()

def generate_and_persist_keys(passphrase: bytes):
    thread_safe_print("[KEY] 產生新的 RSA 2048 金鑰對...")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    save_keys_to_files(private_key, public_key, passphrase)
    thread_safe_print(f"[KEY] 已將私鑰與公鑰存到 {KEY_DIR}/ (private_key.pem 受密碼保護)")
    return private_key, public_key

def prompt_new_passphrase_cli():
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

def ensure_keys_loaded_interactive(gui=False, gui_input_fn=None):
    """
    如果 PRIVATE_KEY_FILE/PUBLIC_KEY_FILE 存在，嘗試解鎖（若 gui=True，會呼叫 gui_input_fn(prompt, confirm=False)）
    如果不存在，建立新 key（互動輸入 passphrase 或由 gui_input_fn 提供 confirm=True）
    若失敗則 SystemExit。
    """
    global PRIVATE_KEY, PUBLIC_KEY, PUBLIC_PEM
    if os.path.exists(PRIVATE_KEY_FILE) and os.path.exists(PUBLIC_KEY_FILE):
        max_attempts = 3
        for attempt in range(max_attempts):
            env_pass = os.environ.get("P2P_KEY_PASS")
            if env_pass is not None:
                passphrase = env_pass.encode('utf-8')
            else:
                if gui and callable(gui_input_fn):
                    p = gui_input_fn("請輸入私鑰 passphrase（若私鑰為未加密請直接按 Enter）", confirm=False)
                    if p is None:
                        thread_safe_print("\n[KEY] 中止。無法取得 passphrase。")
                        raise SystemExit(1)
                    passphrase = p.encode('utf-8')
                else:
                    try:
                        passphrase = getpass.getpass("請輸入私鑰 passphrase（若私鑰為未加密請直接按 Enter）: ").encode('utf-8')
                    except (KeyboardInterrupt, EOFError):
                        thread_safe_print("\n[KEY] 中止。無法取得 passphrase。")
                        raise SystemExit(1)
            try:
                priv = load_private_key_from_file(passphrase if passphrase != b"" else None)
                pub = priv.public_key()
                # ensure public pem exists
                if not os.path.exists(PUBLIC_KEY_FILE):
                    pub_pem = pub.public_bytes(encoding=serialization.Encoding.PEM,
                                               format=serialization.PublicFormat.SubjectPublicKeyInfo)
                    with open(PUBLIC_KEY_FILE, "wb") as f:
                        f.write(pub_pem)
                thread_safe_print("[KEY] 私鑰已成功解鎖並載入。")
                PRIVATE_KEY, PUBLIC_KEY = priv, pub
                PUBLIC_PEM = PUBLIC_KEY.public_bytes(encoding=serialization.Encoding.PEM,
                                                    format=serialization.PublicFormat.SubjectPublicKeyInfo)
                return
            except ValueError:
                thread_safe_print("[KEY] passphrase 錯誤或無法解密私鑰（嘗試", attempt+1, "/", max_attempts, ")")
                if os.environ.get("P2P_KEY_PASS"):
                    os.environ.pop("P2P_KEY_PASS", None)
                if attempt == max_attempts - 1:
                    thread_safe_print("[KEY] 多次嘗試失敗，程式停止。")
                    raise SystemExit(1)
                continue
            except Exception as e:
                thread_safe_print("[KEY] 讀取私鑰發生錯誤：", e)
                raise SystemExit(1)
    else:
        thread_safe_print("[KEY] 找不到現有金鑰，將建立新的金鑰對。")
        env_pass = os.environ.get("P2P_KEY_PASS")
        if env_pass is not None:
            passphrase = env_pass.encode('utf-8')
            if len(passphrase) < 6:
                thread_safe_print("[KEY] 環境變數 P2P_KEY_PASS 長度小於 6，請互動式輸入強密碼。")
                if gui and callable(gui_input_fn):
                    p = gui_input_fn("請輸入要用來保護私鑰的 passphrase（至少 6 字元）", confirm=True)
                    if p is None:
                        thread_safe_print("[KEY] 中止。")
                        raise SystemExit(1)
                    passphrase = p.encode('utf-8')
                else:
                    passphrase = prompt_new_passphrase_cli()
        else:
            if gui and callable(gui_input_fn):
                p = gui_input_fn("請輸入要用來保護私鑰的 passphrase（至少 6 字元）", confirm=True)
                if p is None:
                    thread_safe_print("[KEY] 中止。")
                    raise SystemExit(1)
                passphrase = p.encode('utf-8')
            else:
                passphrase = prompt_new_passphrase_cli()
        priv, pub = generate_and_persist_keys(passphrase)
        PRIVATE_KEY, PUBLIC_KEY = priv, pub
        PUBLIC_PEM = PUBLIC_KEY.public_bytes(encoding=serialization.Encoding.PEM,
                                            format=serialization.PublicFormat.SubjectPublicKeyInfo)
        return

# ensure keys on module import (try quick load without passphrase)
try:
    if os.path.exists(PRIVATE_KEY_FILE) and os.path.exists(PUBLIC_KEY_FILE):
        try:
            PRIVATE_KEY = load_private_key_from_file(None)
            PUBLIC_KEY = PRIVATE_KEY.public_key()
            PUBLIC_PEM = PUBLIC_KEY.public_bytes(encoding=serialization.Encoding.PEM,
                                                format=serialization.PublicFormat.SubjectPublicKeyInfo)
        except Exception:
            PRIVATE_KEY = None
            PUBLIC_KEY = None
            PUBLIC_PEM = None
    else:
        PRIVATE_KEY = None; PUBLIC_KEY = None; PUBLIC_PEM = None
except Exception:
    PRIVATE_KEY = None; PUBLIC_KEY = None; PUBLIC_PEM = None

def get_public_pem():
    return PUBLIC_PEM

# --- Network helpers ---
def recv_exact(sock, n):
    data = b''
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise ConnectionError("socket closed during recv")
        data += part
    return data

# --- Server management ---
SERVER_THREADS = []
SERVER_STOP_EVENT = threading.Event()
SERVER_SOCKETS = {}
SERVER_LOCK = threading.Lock()

# UI setter (GUI can register a callable(state: bool) to be invoked when servers start/stop)
_UI_SETTER = None
_UI_SETTER_LOCK = threading.Lock()

def register_ui_toggle_setter(fn):
    """Register a callable(fn: bool) or None. Core will call it when server state changes."""
    global _UI_SETTER
    with _UI_SETTER_LOCK:
        _UI_SETTER = fn

def _call_ui_setter(state: bool):
    with _UI_SETTER_LOCK:
        fn = _UI_SETTER
    if not fn:
        return
    try:
        fn(state)
    except Exception:
        try:
            thread_safe_print("[CORE] UI setter raised exception (ignored).")
        except Exception:
            pass

def _make_listener_socket(bind_host, bind_port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((bind_host, bind_port))
    s.listen(5)
    s.settimeout(1.0)
    return s

# ---------------------
# Service server (JSON on PORT_PUBKEY)
# ---------------------
def _send_json_response(conn, resp_obj):
    try:
        data = json.dumps(resp_obj, ensure_ascii=False).encode('utf-8')
    except Exception:
        data = json.dumps({"status":"error","message":"serialization failed"}).encode('utf-8')
    try:
        conn.sendall(struct.pack('!I', len(data)))
        conn.sendall(data)
    except Exception as e:
        thread_safe_print("[SERVICE] send response failed:", e)

def _recv_json_request(conn):
    raw = recv_exact(conn, 4)
    req_len = struct.unpack('!I', raw)[0]
    payload = recv_exact(conn, req_len)
    try:
        obj = json.loads(payload.decode('utf-8'))
        return obj
    except Exception as e:
        raise ValueError(f"invalid json request: {e}")

def handle_service_conn(conn, addr):
    try:
        req = _recv_json_request(conn)
    except Exception as e:
        thread_safe_print("[SERVICE] recv request failed from", addr, ":", e)
        try:
            _send_json_response(conn, {"status":"error", "message": "invalid request"})
        except Exception:
            pass
        try: conn.close()
        except Exception: pass
        return

    resp = {"status": "error", "message": "unknown action"}
    try:
        action = (req.get("action") if isinstance(req, dict) else None) or ""
        action = action.lower()
        if action == "get_pubkey":
            pem = get_public_pem()
            if pem:
                resp = {"status": "ok", "pub_pem": pem.decode('utf-8')}
                thread_safe_print(f"[SERVICE] {addr} requested pubkey -> served")
            else:
                resp = {"status": "error", "message": "public key not available"}
        elif action == "list_shared":
            try:
                files = os.listdir(SHARE_DIR)
            except Exception as e:
                files = []
                thread_safe_print("[SERVICE] list_shared os.listdir error:", e)
            resp = {"status": "ok", "files": files}
            thread_safe_print(f"[SERVICE] {addr} requested shared list -> {len(files)} items")
        else:
            resp = {"status":"error", "message": f"unknown action: {action}"}
    except Exception as e:
        thread_safe_print("[SERVICE] handling request error:", e)
        resp = {"status":"error", "message": str(e)}

    try:
        _send_json_response(conn, resp)
    except Exception:
        pass
    try:
        conn.close()
    except Exception:
        pass

def service_server():
    """Service server listening on PORT_PUBKEY for JSON requests."""
    global SERVER_SOCKETS
    try:
        s = _make_listener_socket(HOST, PORT_PUBKEY)
        SERVER_SOCKETS['service'] = s
    except Exception as e:
        thread_safe_print("[SERVICE] 無法建立 listener:", e)
        return
    thread_safe_print(f"[SERVICE] service 在 {HOST}:{PORT_PUBKEY} 等待 JSON requests...")
    try:
        while not SERVER_STOP_EVENT.is_set():
            try:
                conn, addr = s.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle_service_conn, args=(conn, addr), daemon=True).start()
    finally:
        try: s.close()
        except Exception: pass
        SERVER_SOCKETS.pop('service', None)
        thread_safe_print("[SERVICE] server exiting.")

# ---------------------
# Receive / Send servers for file transfer (AES+RSA)
# ---------------------
def pk_compat_response(conn, addr):
    """Backward compat helper: send public pem framed as 4-byte length + bytes."""
    try:
        pem = get_public_pem()
        if pem:
            conn.sendall(struct.pack('!I', len(pem)))
            conn.sendall(pem)
            thread_safe_print(f"[PK-COMPAT] Sent pubkey to {addr}")
        else:
            conn.sendall(struct.pack('!I', 0))
    except Exception as e:
        thread_safe_print("[PK-COMPAT] error:", e)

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
        try: s.close()
        except Exception: pass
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
            try: conn.close()
            except Exception: pass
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
        try: conn.close()
        except Exception: pass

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
        try: s.close()
        except Exception: pass
        SERVER_SOCKETS.pop('send', None)
        thread_safe_print("[SEND] server exiting.")

def handle_send_conn(conn, addr):
    """
    Protocol (client->50003):
      1) 4-byte pubkey_len, pubkey pem (PEM bytes)
      2) 2-byte filename_len (H), filename bytes
    Response (server -> client):
      1) 4-byte encrypted_key_len, encrypted_key
      2) 1-byte nonce_len (B), nonce
      3) 8-byte encrypted_data_len (Q), encrypted_data
    """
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

        # backward compat: if filename == "__LIST__" we return JSON list encrypted (older clients)
        if filename == "__LIST__":
            try:
                files = os.listdir(SHARE_DIR)
            except Exception:
                files = []
            payload = json.dumps(files, ensure_ascii=False).encode('utf-8')
            aes_key = AESGCM.generate_key(bit_length=256)
            aesgcm = AESGCM(aes_key)
            nonce = os.urandom(12)
            enc_data = aesgcm.encrypt(nonce, payload, None)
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
            thread_safe_print(f"[SEND] 已回傳 {addr} 的 shared 檔名清單 ({len(files)} items) [compat]")
            return

        if not os.path.exists(file_path):
            thread_safe_print(f"[SEND] {addr} 要求的檔案不存在: {file_path}")
            conn.sendall(struct.pack('!I', 0))
            try: conn.close()
            except Exception: pass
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
        try: conn.close()
        except Exception: pass

# --- client helpers (service JSON usage) ---
def _service_request(peer_ip, request_obj, timeout=5.0):
    """
    Send a JSON request_obj to peer_ip:PORT_PUBKEY and return response dict or None on error.
    Framing: 4-byte length + JSON bytes (utf-8).
    """
    try:
        with socket.create_connection((peer_ip, PORT_PUBKEY), timeout=timeout) as s:
            req = json.dumps(request_obj, ensure_ascii=False).encode('utf-8')
            s.sendall(struct.pack('!I', len(req)))
            s.sendall(req)
            # read response
            raw = recv_exact(s, 4)
            resp_len = struct.unpack('!I', raw)[0]
            resp_bytes = recv_exact(s, resp_len)
            try:
                return json.loads(resp_bytes.decode('utf-8'))
            except Exception as e:
                thread_safe_print("[SERVICE-CLIENT] invalid json response:", e)
                return None
    except Exception as e:
        thread_safe_print("[SERVICE-CLIENT] request failed:", e)
        return None

def fetch_remote_pubkey(peer_ip, timeout=5.0):
    """
    Request remote public PEM from peer via service port (action=get_pubkey).
    Returns PEM bytes or raises on failure.
    """
    resp = _service_request(peer_ip, {"action":"get_pubkey"}, timeout=timeout)
    if not resp:
        raise ConnectionError("no response")
    if resp.get("status") != "ok":
        raise ConnectionError(resp.get("message", "error"))
    pem_text = resp.get("pub_pem")
    if pem_text is None:
        raise ConnectionError("no pub_pem in response")
    return pem_text.encode('utf-8')

def list_shared_remote(peer_ip, timeout=5.0):
    """
    Query peer's shared directory via service port (action=list_shared).
    Returns list of filenames (may be empty), or None on error.
    """
    resp = _service_request(peer_ip, {"action":"list_shared"}, timeout=timeout)
    if not resp:
        return None
    if resp.get("status") != "ok":
        thread_safe_print("[list] peer error:", resp.get("message"))
        return None
    files = resp.get("files", [])
    if not isinstance(files, list):
        return None
    return files

# --- push/pull (file transfer) using fetch_remote_pubkey for peer public key ---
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

# --- Transfer threads 管理 ---
ACTIVE_TRANSFERS = set()
_ACTIVE_LOCK = threading.Lock()

def _transfer_wrapper(func, args):
    try:
        func(*args)
    finally:
        with _ACTIVE_LOCK:
            ACTIVE_TRANSFERS.discard(threading.current_thread())

def start_transfer_thread(target, args=(), name=None):
    """
    Start a non-daemon transfer thread and register it so shutdown can wait for it.
    Returns the thread object.
    """
    t = threading.Thread(target=_transfer_wrapper, args=(target, args), name=name, daemon=False)
    with _ACTIVE_LOCK:
        ACTIVE_TRANSFERS.add(t)
    t.start()
    return t

def get_active_transfer_threads():
    with _ACTIVE_LOCK:
        return list(ACTIVE_TRANSFERS)

def wait_for_transfers(timeout=5.0):
    """Wait for active transfer threads to finish. Return True if all finished within timeout."""
    deadline = time.time() + (timeout or 0)
    while True:
        with _ACTIVE_LOCK:
            threads = list(ACTIVE_TRANSFERS)
        if not threads:
            return True
        for t in threads:
            remaining = deadline - time.time()
            if remaining <= 0:
                return False
            try:
                t.join(remaining)
            except Exception:
                pass
        # loop again to check if any remain
    return True

def wait_for_shutdown(timeout=10.0):
    """
    Wait for server threads and transfer threads to finish.
    Return True if all finished within timeout, False if timeout.
    """
    deadline = time.time() + (timeout or 0)
    # wait for server threads
    with SERVER_LOCK:
        threads = list(SERVER_THREADS)
    for t in threads:
        remaining = deadline - time.time()
        if remaining <= 0:
            return False
        try:
            t.join(remaining)
        except Exception:
            pass
    # wait for transfers (use remaining time)
    remaining = max(0.0, deadline - time.time())
    return wait_for_transfers(timeout=remaining)

# Expose convenience: stop + wait
def shutdown_and_wait(timeout=10.0):
    stop_servers()
    return wait_for_shutdown(timeout=timeout)

# --- Start / Stop servers (high level) ---
def start_servers():
    """Start the three listener servers (service, receive, send)."""
    global SERVER_THREADS, SERVER_STOP_EVENT, SERVER_SOCKETS
    with SERVER_LOCK:
        if SERVER_THREADS and any(t.is_alive() for t in SERVER_THREADS):
            thread_safe_print("[SERVERS] servers already running.")
            return SERVER_THREADS
        SERVER_STOP_EVENT.clear()
        SERVER_SOCKETS = {}
        SERVER_THREADS = []
        # create non-daemon threads so we can join them on shutdown
        t_service = threading.Thread(target=service_server, name="service_server", daemon=False)
        t_recv = threading.Thread(target=receive_server, name="receive_server", daemon=False)
        t_send = threading.Thread(target=send_server, name="send_server", daemon=False)
        t_service.start(); t_recv.start(); t_send.start()
        SERVER_THREADS = [t_service, t_recv, t_send]
    # notify GUI
    try:
        _call_ui_setter(True)
    except Exception:
        pass
    thread_safe_print("[SERVERS] started.")
    return SERVER_THREADS

def stop_servers():
    """Stop listeners (set stop event and close sockets)."""
    global SERVER_THREADS, SERVER_SOCKETS
    thread_safe_print("[SERVERS] stopping servers...")
    SERVER_STOP_EVENT.set()
    # close sockets to unblock accept()
    with SERVER_LOCK:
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
        SERVER_SOCKETS = {}
    # notify GUI immediately
    try:
        _call_ui_setter(False)
    except Exception:
        pass
