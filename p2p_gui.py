# -*- coding: utf-8 -*-
"""
p2p_gui.py — PyQt5 前端（整合 actionServer_Set 設定對話）
Features:
 - 載入 main.ui, passphrase.ui, actionServer_Set.ui (若存在)
 - log area 支援 scrollArea / plainTextEdit_log / textEdit_log
 - Push: Browse = 本機檔案選擇
 - Pull: Browse = 向 peer 查詢遠端 shared（呼叫 core.list_shared_remote）
 - actionServer_Set: 讀 p2p.ini 帶入欄位、apply -> 寫回 p2p.ini 並套用到 core
 - 使用 core.ensure_keys_loaded_interactive(gui=True, gui_input_fn=...) 取得/建立金鑰（以 GUI dialog）
"""

import sys
import os
import json
import queue
import configparser
import threading
import traceback
from PyQt5 import QtWidgets, QtCore, QtGui, uic

# import core module (your existing core)
import p2p_core as core

# UI file paths (assume they live next to this script)
THIS_DIR = os.path.dirname(__file__)
MAIN_UI = os.path.join(THIS_DIR, "main.ui")
PASSPHRASE_UI = os.path.join(THIS_DIR, "passphrase.ui")
ACTION_SERVER_UI = os.path.join(THIS_DIR, "actionServer_Set.ui")
CONFIG_FILE = os.path.join(THIS_DIR, "p2p.ini")


# -------------------------
# Passphrase dialog (reuse uic if present)
# -------------------------
class PassphraseDialog(QtWidgets.QDialog):
    def __init__(self, parent=None, ui_path=PASSPHRASE_UI, prompt="Passphrase", confirm=False):
        super().__init__(parent)
        self.confirm = confirm
        self._loaded = False
        self._prompt = prompt

        if os.path.exists(ui_path):
            try:
                uic.loadUi(ui_path, self)
                self._loaded = True
            except Exception:
                self._loaded = False

        if not self._loaded:
            self.setWindowTitle("Passphrase")
            layout = QtWidgets.QVBoxLayout(self)
            lbl = QtWidgets.QLabel(prompt)
            self.le1 = QtWidgets.QLineEdit(); self.le1.setEchoMode(QtWidgets.QLineEdit.Password)
            layout.addWidget(lbl); layout.addWidget(self.le1)
            if confirm:
                self.le2 = QtWidgets.QLineEdit(); self.le2.setEchoMode(QtWidgets.QLineEdit.Password)
                layout.addWidget(QtWidgets.QLabel("Confirm:")); layout.addWidget(self.le2)
            btns = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.Ok | QtWidgets.QDialogButtonBox.Cancel)
            btns.accepted.connect(self.accept); btns.rejected.connect(self.reject)
            layout.addWidget(btns)
        else:
            # try to map ui fields
            edits = self.findChildren(QtWidgets.QLineEdit)
            if edits:
                self.le1 = edits[0]
                try:
                    self.le1.setEchoMode(QtWidgets.QLineEdit.Password)
                except Exception:
                    pass
            else:
                self.le1 = QtWidgets.QLineEdit(self); self.le1.setEchoMode(QtWidgets.QLineEdit.Password)
            if confirm:
                if len(edits) > 1:
                    self.le2 = edits[1]
                    try:
                        self.le2.setEchoMode(QtWidgets.QLineEdit.Password)
                    except Exception:
                        pass
                else:
                    self.le2 = None
            labels = self.findChildren(QtWidgets.QLabel)
            if labels:
                try:
                    labels[0].setText(prompt)
                except Exception:
                    pass

        self.setModal(True)
        self.adjustSize()

    def get_passphrase(self):
        ok = self.exec_()
        if ok != QtWidgets.QDialog.Accepted:
            return None
        try:
            p1 = self.le1.text() if hasattr(self, "le1") else ""
            if self.confirm:
                if hasattr(self, "le2") and self.le2 is not None:
                    p2 = self.le2.text()
                    if p1 != p2:
                        QtWidgets.QMessageBox.warning(self, "Mismatch", "兩次輸入不相同，請重試。")
                        return None
                else:
                    text2, ok2 = QtWidgets.QInputDialog.getText(self, "Confirm passphrase", "請再次輸入以確認:", QtWidgets.QLineEdit.Password)
                    if not ok2 or text2 != p1:
                        QtWidgets.QMessageBox.warning(self, "Mismatch", "兩次輸入不相同，請重試。")
                        return None
            return p1
        except Exception:
            return None


# -------------------------
# Main window
# -------------------------
class MainWindow(QtWidgets.QMainWindow):
    POLL_MS = 200

    def __init__(self, ui_path=MAIN_UI, auto_start_servers=True):
        super().__init__()

        if not os.path.exists(ui_path):
            QtWidgets.QMessageBox.critical(None, "UI not found", f"main.ui not found at: {ui_path}")
            raise SystemExit(1)

        # load UI
        uic.loadUi(ui_path, self)

        # --- log widget binding ---
        self.log_widget = getattr(self, "plainTextEdit_log", None)
        if self.log_widget is None:
            sa = getattr(self, "scrollArea", None)
            if sa is None:
                sas = self.findChildren(QtWidgets.QScrollArea)
                sa = sas[0] if sas else None
            if sa is not None:
                content = sa.widget()
                if content is None:
                    content = QtWidgets.QWidget()
                    content.setLayout(QtWidgets.QVBoxLayout())
                    sa.setWidget(content)
                    sa.setWidgetResizable(True)
                pte = content.findChild(QtWidgets.QPlainTextEdit, "plainTextEdit_log")
                rte = content.findChild(QtWidgets.QTextEdit, "textEdit_log")
                if pte is not None:
                    self.log_widget = pte
                elif rte is not None:
                    self.log_widget = rte
                else:
                    existing_plain = content.findChild(QtWidgets.QPlainTextEdit)
                    existing_rich = content.findChild(QtWidgets.QTextEdit)
                    if existing_plain is not None:
                        self.log_widget = existing_plain
                    elif existing_rich is not None:
                        self.log_widget = existing_rich
                    else:
                        pte = QtWidgets.QPlainTextEdit(content)
                        pte.setObjectName("plainTextEdit_log")
                        pte.setReadOnly(True)
                        pte.setLineWrapMode(QtWidgets.QPlainTextEdit.NoWrap)
                        lay = content.layout()
                        if lay is None:
                            lay = QtWidgets.QVBoxLayout(content)
                            content.setLayout(lay)
                        lay.addWidget(pte)
                        sa.setWidgetResizable(True)
                        self.log_widget = pte
            else:
                central = self.centralWidget()
                if central is None:
                    central = QtWidgets.QWidget()
                    self.setCentralWidget(central)
                pte = QtWidgets.QPlainTextEdit(central)
                pte.setObjectName("plainTextEdit_log")
                pte.setReadOnly(True)
                pte.setLineWrapMode(QtWidgets.QPlainTextEdit.NoWrap)
                lay = central.layout()
                if lay is None:
                    lay = QtWidgets.QVBoxLayout(central)
                    central.setLayout(lay)
                lay.addWidget(pte)
                self.log_widget = pte

        # poll timer for log queue
        self._timer = QtCore.QTimer(self)
        self._timer.setInterval(self.POLL_MS)
        self._timer.timeout.connect(self._poll_queues)

        self._servers_running = False

        # register UI setter
        try:
            core.register_ui_toggle_setter(self._local_ui_setter)
        except Exception:
            pass

        # ensure keys loaded via GUI (may prompt)
        try:
            core.ensure_keys_loaded_interactive(gui=True, gui_input_fn=self._gui_passphrase_fn)
        except SystemExit:
            QtWidgets.QMessageBox.warning(self, "Key", "金鑰未能載入或建立，程式結束。")
            QtCore.QTimer.singleShot(10, QtWidgets.qApp.quit)
            return

        # wire controls
        self._wire_controls()

        # wire menu action for opening actionServer_Set
        self.action_server_set = getattr(self, "actionServer_Set", None)
        if self.action_server_set is not None:
            try:
                self.action_server_set.triggered.connect(self._open_server_settings_dialog)
            except Exception:
                pass
        else:
            for a in self.findChildren(QtWidgets.QAction):
                if "server" in (a.objectName() or "").lower() or "server" in (a.text() or "").lower():
                    a.triggered.connect(self._open_server_settings_dialog)
                    break

        # auto-start servers
        if auto_start_servers:
            try:
                core.start_servers()
                self._servers_running = True
            except Exception as e:
                core.thread_safe_print("[UI] start_servers error:", e)

    def showEvent(self, ev):
        super().showEvent(ev)
        try:
            if not self._timer.isActive():
                self._timer.start()
            try:
                core.thread_safe_print("[UI] GUI ready")
            except Exception:
                pass
        except Exception:
            pass

    # passphrase adapter
    def _gui_passphrase_fn(self, prompt, confirm=False):
        try:
            dlg = PassphraseDialog(parent=self, prompt=prompt, confirm=confirm)
            return dlg.get_passphrase()
        except Exception:
            text, ok = QtWidgets.QInputDialog.getText(self, "Passphrase", prompt, QtWidgets.QLineEdit.Password)
            if not ok:
                return None
            if confirm:
                text2, ok2 = QtWidgets.QInputDialog.getText(self, "Confirm passphrase", "請再次輸入以確認:", QtWidgets.QLineEdit.Password)
                if not ok2 or text != text2:
                    QtWidgets.QMessageBox.warning(self, "Mismatch", "兩次輸入不相同，請重試。")
                    return self._gui_passphrase_fn(prompt, confirm=confirm)
            return text

    # ui setter called by core (from background) -> ensure runs on UI thread
    def _local_ui_setter(self, running: bool):
        try:
            QtCore.QTimer.singleShot(0, lambda: self._apply_ui_setter(running))
        except Exception:
            try:
                self._apply_ui_setter(running)
            except Exception:
                pass

    def _apply_ui_setter(self, running: bool):
        self._servers_running = bool(running)
        lbl = getattr(self, "lbl_status", None)
        if lbl is not None and hasattr(lbl, "setText"):
            if self._servers_running:
                lbl.setText(f"Servers: running on {core.HOST}:{core.PORT_PUBKEY}/{core.PORT_RECEIVE}/{core.PORT_SEND}")
            else:
                lbl.setText("Servers: stopped")
        toggle = getattr(self, "btn_toggle", None)
        if toggle is not None:
            try:
                # if it's checkable update checked state, else change text as fallback
                if hasattr(toggle, "setChecked"):
                    toggle.setChecked(self._servers_running)
                if hasattr(toggle, "setText"):
                    toggle.setText("Stop Servers" if self._servers_running else "Start Servers")
                # optionally color change if QWidget supports styleSheet
                try:
                    if self._servers_running:
                        toggle.setStyleSheet("background-color: #2ecc71;")  # green
                    else:
                        toggle.setStyleSheet("background-color: #e74c3c;")  # red
                except Exception:
                    pass
            except Exception:
                pass

    # -------------------------
    # Wire controls (browse robustness included)
    # -------------------------
    def _wire_controls(self):
        # push controls
        self.push_peer_widget = getattr(self, "lineEdit_push_peer", None)
        self.push_file_widget = getattr(self, "lineEdit_push_file", None)
        self.btn_browse_push = getattr(self, "btn_browse_push", None)
        self.btn_push = getattr(self, "btn_push", None)

        # pull controls
        self.pull_peer_widget = getattr(self, "lineEdit_pull_peer", None)
        self.pull_file_widget = getattr(self, "lineEdit_pull_file", None)
        self.btn_browse_pull = getattr(self, "btn_browse_pull", None)
        self.btn_pull = getattr(self, "btn_pull", None)

        # other controls
        self.btn_clear_logs = getattr(self, "btn_clear_logs", None)
        self.btn_open_shared = getattr(self, "btn_open_shared", None)
        self.btn_open_downloads = getattr(self, "btn_open_downloads", None)
        self.btn_list_shared = getattr(self, "btn_list_shared", None)
        self.btn_list_downloads = getattr(self, "btn_list_downloads", None)
        self.btn_show_pub = getattr(self, "btn_show_pub", None)
        self.btn_toggle = getattr(self, "btn_toggle", None)

        # fallback browse button finder
        def find_browse_button(candidates_texts=("browse", "choose", "選擇", "瀏覽", "...", "檔案")):
            for typ in (QtWidgets.QPushButton, QtWidgets.QToolButton):
                try:
                    for btn in self.findChildren(typ):
                        try:
                            txt = (btn.text() or "").lower() if hasattr(btn, "text") else ""
                            tt = (btn.toolTip() or "").lower() if hasattr(btn, "toolTip") else ""
                            for key in candidates_texts:
                                if key in txt or key in tt:
                                    return btn
                        except Exception:
                            continue
                except Exception:
                    continue
            return None

        if self.btn_browse_push is None:
            fb = find_browse_button(("browse", "choose", "選擇", "瀏覽", "檔案"))
            if fb is not None:
                self.btn_browse_push = fb
                core.thread_safe_print("[UI] Auto-bound btn_browse_push ->", fb.objectName())

        if self.btn_browse_pull is None:
            fb2 = find_browse_button(("browse", "choose", "選擇", "瀏覽", "檔案"))
            if fb2 is not None and fb2 is not self.btn_browse_push:
                self.btn_browse_pull = fb2
                core.thread_safe_print("[UI] Auto-bound btn_browse_pull ->", fb2.objectName())

        # safe connect helper
        def safe_connect(btn, handler, name):
            if btn is None:
                core.thread_safe_print(f"[UI] {name} not found (cannot bind).")
                return False
            try:
                try:
                    btn.clicked.disconnect()
                except Exception:
                    pass
                btn.clicked.connect(lambda _=None: (core.thread_safe_print(f"[UI] {name} clicked"), handler()))
                core.thread_safe_print(f"[UI] bound {name} -> {btn.objectName()}")
                return True
            except Exception as e:
                try:
                    core.thread_safe_print(f"[UI] failed to bind {name} -> {getattr(btn,'objectName',lambda:'?')()} : {e}")
                except Exception:
                    pass
                return False

        safe_connect(self.btn_browse_push, self._on_browse_push, "btn_browse_push")
        safe_connect(self.btn_browse_pull, self._on_browse_pull, "btn_browse_pull")

        # other binds
        try:
            if self.btn_push:
                try: self.btn_push.clicked.disconnect()
                except Exception: pass
                self.btn_push.clicked.connect(lambda _=None: self._on_push())
        except Exception: pass
        try:
            if self.btn_pull:
                try: self.btn_pull.clicked.disconnect()
                except Exception: pass
                self.btn_pull.clicked.connect(lambda _=None: self._on_pull())
        except Exception: pass
        try:
            if self.btn_clear_logs:
                self.btn_clear_logs.clicked.connect(self._on_clear_logs)
        except Exception: pass
        try:
            if self.btn_open_shared:
                self.btn_open_shared.clicked.connect(self._on_open_shared)
        except Exception: pass
        try:
            if self.btn_open_downloads:
                self.btn_open_downloads.clicked.connect(self._on_open_downloads)
        except Exception: pass
        try:
            if self.btn_list_shared:
                self.btn_list_shared.clicked.connect(self._on_list_shared)
        except Exception: pass
        try:
            if self.btn_list_downloads:
                self.btn_list_downloads.clicked.connect(self._on_list_downloads)
        except Exception: pass
        try:
            if self.btn_show_pub:
                self.btn_show_pub.clicked.connect(self._on_show_public_key)
        except Exception: pass
        try:
            if self.btn_toggle:
                if getattr(self.btn_toggle, "isCheckable", lambda: False)():
                    self.btn_toggle.toggled.connect(self._on_toggle_servers)
                else:
                    self.btn_toggle.clicked.connect(self._on_toggle_servers)
        except Exception: pass

    # helper to get text
    def _get_widget_text(self, w):
        if w is None:
            return ""
        try:
            if isinstance(w, QtWidgets.QLineEdit):
                return w.text().strip()
            if isinstance(w, (QtWidgets.QTextEdit, QtWidgets.QPlainTextEdit)):
                return w.toPlainText().strip()
            if hasattr(w, "text"):
                return str(w.text()).strip()
        except Exception:
            pass
        return ""

    # -------- browse / push / pull / misc handlers ----------
    def _on_browse_push(self):
        core.thread_safe_print("[UI] _on_browse_push handler invoked")
        p, _ = QtWidgets.QFileDialog.getOpenFileName(self, "Choose file to push")
        if p:
            if self.push_file_widget is not None:
                try:
                    if isinstance(self.push_file_widget, QtWidgets.QLineEdit):
                        self.push_file_widget.setText(p)
                    elif isinstance(self.push_file_widget, (QtWidgets.QTextEdit, QtWidgets.QPlainTextEdit)):
                        self.push_file_widget.setPlainText(p)
                except Exception as e:
                    core.thread_safe_print("[UI] set push_file_widget failed:", e)

    def _on_browse_pull(self):
        """
        切換為向 peer 查詢 shared 目錄（透過 service port / JSON）並顯示選擇視窗
        """
        core.thread_safe_print("[UI] _on_browse_pull handler invoked")

        peer = self._get_widget_text(self.pull_peer_widget)
        if not peer:
            peer, ok = QtWidgets.QInputDialog.getText(self, "Peer", "請輸入 peer IP 或 hostname (用於查詢其 shared):")
            if not ok or not peer:
                core.thread_safe_print("[UI] _on_browse_pull: no peer provided, abort")
                return
            peer = peer.strip()

        if getattr(self, "btn_browse_pull", None) is not None:
            try:
                self.btn_browse_pull.setEnabled(False)
            except Exception:
                pass

        result_holder = {"files": None, "raw": None, "exc": None}

        def _worker():
            try:
                core.thread_safe_print(f"[UI] fetching shared list from {peer} ...")
                files = core.list_shared_remote(peer, timeout=6.0)
                result_holder["files"] = files
                result_holder["raw"] = files
                core.thread_safe_print(f"[UI] fetched (parsed) -> {repr(files)}")
            except Exception as e:
                tb = traceback.format_exc()
                result_holder["exc"] = tb
                core.thread_safe_print(f"[UI] list_shared_remote raised exception: {e}")
                core.thread_safe_print(tb)

            def _finish():
                try:
                    if getattr(self, "btn_browse_pull", None) is not None:
                        try:
                            self.btn_browse_pull.setEnabled(True)
                        except Exception:
                            pass

                    files = result_holder.get("files")
                    exc = result_holder.get("exc")
                    raw = result_holder.get("raw")

                    if exc:
                        msg = f"查詢 {peer} 時發生例外，請查看 log 或按下 OK 顯示詳細訊息。"
                        core.thread_safe_print("[UI] list_shared_remote exception (see details)...")
                        QtWidgets.QMessageBox.warning(self, "Query exception", msg)
                        dlg = QtWidgets.QDialog(self)
                        dlg.setWindowTitle("Error details")
                        v = QtWidgets.QVBoxLayout(dlg)
                        te = QtWidgets.QPlainTextEdit()
                        te.setPlainText(exc)
                        te.setReadOnly(True)
                        v.addWidget(te)
                        btns = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.Close)
                        btns.rejected.connect(dlg.reject)
                        v.addWidget(btns)
                        dlg.resize(800, 400)
                        dlg.exec_()
                        return

                    if files is None:
                        core.thread_safe_print(f"[UI] no list returned from {peer} (None). raw={repr(raw)}")
                        QtWidgets.QMessageBox.information(self, "No response", f"無法從 {peer} 取得 shared 清單（可能連線失敗或 peer 不支援 service）。")
                        return

                    if not isinstance(files, list):
                        core.thread_safe_print(f"[UI] unexpected response type from {peer}: {type(files)} -> {repr(files)}")
                        dlg = QtWidgets.QDialog(self)
                        dlg.setWindowTitle("Remote response (raw)")
                        v = QtWidgets.QVBoxLayout(dlg)
                        te = QtWidgets.QPlainTextEdit()
                        try:
                            te.setPlainText(json.dumps(files, ensure_ascii=False, indent=2))
                        except Exception:
                            te.setPlainText(repr(files))
                        te.setReadOnly(True)
                        v.addWidget(te)
                        btns = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.Close)
                        btns.rejected.connect(dlg.reject)
                        v.addWidget(btns)
                        dlg.resize(800, 400)
                        dlg.exec_()
                        return

                    if not files:
                        core.thread_safe_print(f"[UI] {peer} shared/ 目錄為空")
                        QtWidgets.QMessageBox.information(self, "No files", f"{peer} 的 shared/ 目錄沒有檔案可供下載。")
                        return

                    # show selection dialog
                    self._show_shared_choice(peer, files)
                except Exception as ex:
                    core.thread_safe_print("[UI] finish handler error:", ex)

            QtCore.QTimer.singleShot(0, _finish)

        threading.Thread(target=_worker, daemon=True).start()

    def _show_shared_choice(self, peer, files):
        """
        在主執行緒顯示一個 modal dialog，列出 files 供使用者選取。
        選擇之後會把檔名填入 pull_file_widget (若是 QLineEdit/PlainTextEdit)。
        """
        try:
            dlg = QtWidgets.QDialog(self)
            dlg.setWindowTitle(f"Select file from {peer}")
            v = QtWidgets.QVBoxLayout(dlg)

            lbl = QtWidgets.QLabel(f"來自 {peer} 的 shared/ 檔案，請選擇：")
            v.addWidget(lbl)

            listw = QtWidgets.QListWidget()
            listw.addItems([str(x) for x in files])
            listw.setSelectionMode(QtWidgets.QAbstractItemView.SingleSelection)
            listw.setMinimumSize(500, 320)
            v.addWidget(listw)

            def _on_double(item=None):
                dlg.accept()
            listw.itemDoubleClicked.connect(_on_double)

            btns = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.Ok | QtWidgets.QDialogButtonBox.Cancel)
            v.addWidget(btns)
            btns.accepted.connect(dlg.accept)
            btns.rejected.connect(dlg.reject)

            if dlg.exec_() != QtWidgets.QDialog.Accepted:
                core.thread_safe_print("[UI] user cancelled remote-file selection")
                return

            sel = listw.currentItem()
            if sel is None:
                core.thread_safe_print("[UI] no file selected")
                return
            filename = sel.text().strip()
            # set to pull_file_widget
            try:
                w = self.pull_file_widget
                if w is not None:
                    if isinstance(w, QtWidgets.QLineEdit):
                        w.setText(filename)
                    elif isinstance(w, (QtWidgets.QPlainTextEdit, QtWidgets.QTextEdit)):
                        w.setPlainText(filename)
                    elif hasattr(w, "setText"):
                        w.setText(filename)
                core.thread_safe_print(f"[UI] selected remote file from {peer} -> {filename}")
            except Exception as e:
                core.thread_safe_print("[UI] failed to write selected filename to widget:", e)

        except Exception as exc:
            core.thread_safe_print("[UI] _show_shared_choice error:", exc)
            try:
                QtWidgets.QMessageBox.warning(self, "Error", f"顯示遠端檔案清單出現錯誤：{exc}")
            except Exception:
                pass

    def _on_push(self):
        peer = self._get_widget_text(self.push_peer_widget)
        filepath = self._get_widget_text(self.push_file_widget)
        if not peer or not filepath:
            QtWidgets.QMessageBox.warning(self, "Missing", "Please fill peer and file path.")
            return
        if not os.path.exists(filepath):
            QtWidgets.QMessageBox.warning(self, "Missing", f"File not found: {filepath}")
            return
        try:
            core.start_transfer_thread(core.push_file, args=(peer, filepath), name=f"push-{os.path.basename(filepath)}")
        except Exception:
            import threading as _th
            _th.Thread(target=core.push_file, args=(peer, filepath), daemon=True).start()
        core.thread_safe_print(f"[UI] push started -> {peer} : {filepath}")

    def _on_pull(self):
        peer = self._get_widget_text(self.pull_peer_widget)
        filename = self._get_widget_text(self.pull_file_widget)
        if not peer or not filename:
            QtWidgets.QMessageBox.warning(self, "Missing", "Please fill peer and filename.")
            return
        try:
            core.start_transfer_thread(core.pull_file, args=(peer, filename), name=f"pull-{filename}")
        except Exception:
            import threading as _th
            _th.Thread(target=core.pull_file, args=(peer, filename), daemon=True).start()
        core.thread_safe_print(f"[UI] pull started -> {peer} : {filename}")

    def _on_clear_logs(self):
        if self.log_widget is None:
            return
        try:
            if isinstance(self.log_widget, QtWidgets.QPlainTextEdit):
                self.log_widget.clear()
            elif isinstance(self.log_widget, QtWidgets.QTextEdit):
                self.log_widget.clear()
        except Exception:
            pass

    def _on_open_shared(self):
        p = getattr(core, "SHARE_DIR", "shared")
        try:
            if os.name == "nt":
                os.startfile(p)
            else:
                QtGui.QDesktopServices.openUrl(QtCore.QUrl.fromLocalFile(os.path.abspath(p)))
        except Exception as e:
            core.thread_safe_print("[UI] open shared failed:", e)

    def _on_open_downloads(self):
        p = getattr(core, "DOWNLOAD_DIR", "downloads")
        try:
            if os.name == "nt":
                os.startfile(p)
            else:
                QtGui.QDesktopServices.openUrl(QtCore.QUrl.fromLocalFile(os.path.abspath(p)))
        except Exception as e:
            core.thread_safe_print("[UI] open downloads failed:", e)

    def _on_list_shared(self):
        try:
            files = os.listdir(getattr(core, "SHARE_DIR", "shared"))
        except Exception as e:
            core.thread_safe_print("[UI] list_shared error:", e)
            return
        core.thread_safe_print("[UI] shared/ contents:")
        for f in files:
            core.thread_safe_print("  " + f)

    def _on_list_downloads(self):
        try:
            files = os.listdir(getattr(core, "DOWNLOAD_DIR", "downloads"))
        except Exception as e:
            core.thread_safe_print("[UI] list_downloads error:", e)
            return
        core.thread_safe_print("[UI] downloads/ contents:")
        for f in files:
            core.thread_safe_print("  " + f)

    def _on_show_public_key(self):
        pem = getattr(core, "get_public_pem", lambda: None)()
        if not pem:
            QtWidgets.QMessageBox.information(self, "Public Key", "Public key not available.")
            return
        dlg = QtWidgets.QDialog(self)
        dlg.setWindowTitle("Public Key PEM")
        v = QtWidgets.QVBoxLayout(dlg)
        te = QtWidgets.QPlainTextEdit()
        te.setPlainText(pem.decode("utf-8"))
        te.setReadOnly(True)
        v.addWidget(te)
        btns = QtWidgets.QDialogButtonBox(QtWidgets.QDialogButtonBox.Close)
        btns.rejected.connect(dlg.reject)
        v.addWidget(btns)
        dlg.resize(700, 400)
        dlg.exec_()

    def _on_toggle_servers(self, *args):
        if self._servers_running:
            try:
                core.stop_servers()
            except Exception:
                pass
            self._servers_running = False
            core.thread_safe_print("[UI] stop_servers called")
        else:
            try:
                core.start_servers()
            except Exception as e:
                core.thread_safe_print("[UI] start_servers error:", e)
            self._servers_running = True
            core.thread_safe_print("[UI] start_servers called")
        self._apply_ui_setter(self._servers_running)

    # -----------------------------
    # Server settings dialog handling
    # -----------------------------
    def _open_server_settings_dialog(self):
        """
        Load actionServer_Set.ui into a QDialog, fuzzy-match controls and populate
        with values from p2p.ini (lowercase keys) or core fallback values.
        Allows saving (apply) which writes p2p.ini and applies the new config to core.
        """
        if not os.path.exists(ACTION_SERVER_UI):
            QtWidgets.QMessageBox.warning(self, "Missing UI", f"actionServer_Set.ui not found at {ACTION_SERVER_UI}")
            return

        cfg = configparser.ConfigParser()
        try:
            if os.path.exists(CONFIG_FILE):
                cfg.read(CONFIG_FILE, encoding="utf-8")
        except Exception:
            cfg = configparser.ConfigParser()

        def cfg_get(section, key, default):
            try:
                if cfg and cfg.has_section(section) and cfg.has_option(section, key):
                    return cfg.get(section, key)
            except Exception:
                pass
            try:
                return str(getattr(core, key.upper(), default))
            except Exception:
                return default

        dlg = QtWidgets.QDialog(self)
        try:
            uic.loadUi(ACTION_SERVER_UI, dlg)
        except Exception as e:
            QtWidgets.QMessageBox.critical(self, "UI load failed", f"無法載入 actionServer_Set.ui: {e}")
            return

        # collect candidate input widgets (multiple types)
        candidate_types = (QtWidgets.QLineEdit, QtWidgets.QSpinBox, QtWidgets.QComboBox,
                           QtWidgets.QPlainTextEdit, QtWidgets.QTextEdit)
        candidates = []
        for t in candidate_types:
            try:
                found = dlg.findChildren(t)
                for w in found:
                    try:
                        obj = w.objectName() or ""
                    except Exception:
                        obj = ""
                    try:
                        cls = type(w).__name__
                    except Exception:
                        cls = "?"
                    try:
                        placeholder = w.placeholderText() if isinstance(w, QtWidgets.QLineEdit) else ""
                    except Exception:
                        placeholder = ""
                    try:
                        tooltip = w.toolTip() or ""
                    except Exception:
                        tooltip = ""
                    try:
                        acc = w.accessibleName() or ""
                    except Exception:
                        acc = ""
                    try:
                        whats = w.whatsThis() or ""
                    except Exception:
                        whats = ""
                    cur = ""
                    try:
                        if isinstance(w, QtWidgets.QLineEdit):
                            cur = w.text()
                        elif isinstance(w, QtWidgets.QSpinBox):
                            cur = str(w.value())
                        elif isinstance(w, QtWidgets.QComboBox):
                            cur = w.currentText()
                        elif isinstance(w, QtWidgets.QPlainTextEdit):
                            cur = w.toPlainText()
                        elif isinstance(w, QtWidgets.QTextEdit):
                            cur = w.toPlainText()
                    except Exception:
                        cur = ""
                    candidates.append({
                        "widget": w,
                        "objectName": obj,
                        "class": cls,
                        "placeholder": placeholder,
                        "tooltip": tooltip,
                        "accessibleName": acc,
                        "whatsThis": whats,
                        "current": cur
                    })
            except Exception:
                pass

        # Inspect QFormLayout label->field relations
        form_pairs = []
        def collect_form_layouts(widget):
            pairs = []
            try:
                layouts = widget.findChildren(QtWidgets.QFormLayout)
                for fl in layouts:
                    rows = fl.rowCount()
                    for r in range(rows):
                        lab_item = fl.itemAt(r, QtWidgets.QFormLayout.LabelRole)
                        fld_item = fl.itemAt(r, QtWidgets.QFormLayout.FieldRole)
                        if lab_item and fld_item:
                            lab_w = lab_item.widget()
                            fld_w = fld_item.widget()
                            if lab_w and fld_w:
                                pairs.append((lab_w, fld_w))
            except Exception:
                pass
            return pairs
        form_pairs = collect_form_layouts(dlg)

        core.thread_safe_print("[UI] candidate input widgets in dialog:")
        for c in candidates:
            core.thread_safe_print("  -", c["objectName"], c["class"], "ph:", repr(c["placeholder"]), "tip:", repr(c["tooltip"]), "acc:", repr(c["accessibleName"]), "cur:", repr(c["current"]))

        KEYWORDS = {
            "port_pubkey": ["pub", "pubkey", "portpub", "port_pub", "port pub", "portpubkey"],
            "port_receive": ["recv", "receive", "receive_port", "portreceive", "port_receive", "receiveport"],
            "port_send": ["send", "portsend", "port_send", "port send"],
            "host": ["host", "hostname", "host name"],
            "download_dir": ["download", "download_dir", "downloads"],
            "share_dir": ["share", "share_dir", "shared"],
            "key_dir": ["key_dir", "keydir", "key dir", "key"],
            "private_key_file": ["private", "private_key", "private_key_file", "private key", "priv"],
            "public_key_file": ["public", "public_key", "public_key_file", "public key", "pub"]
        }

        def score_candidate(cand, keywords):
            score = 0
            attrs = (cand["objectName"], cand["class"], cand["placeholder"], cand["tooltip"], cand["accessibleName"], cand["whatsThis"], cand["current"])
            for a in attrs:
                if not a:
                    continue
                aa = a.lower()
                for kw in keywords:
                    if kw in aa:
                        score += 10 + len(kw)
            try:
                for lbl, fld in form_pairs:
                    try:
                        if fld is cand["widget"]:
                            txt = (lbl.text() or "").lower()
                            for kw in keywords:
                                if kw in txt:
                                    score += 50
                    except Exception:
                        pass
            except Exception:
                pass
            return score

        chosen = {}
        for field, kws in KEYWORDS.items():
            best = None
            best_score = 0
            for c in candidates:
                s = score_candidate(c, kws)
                if s > best_score:
                    best_score = s
                    best = c
            chosen[field] = best
            if best is None:
                core.thread_safe_print(f"[UI] WARNING: no candidate matched for {field}")
            else:
                core.thread_safe_print(f"[UI] matched {field} -> {best['objectName']} ({best['class']}) score={best_score}")

        def set_widget_value(cand, value):
            if cand is None:
                return False
            w = cand["widget"]
            try:
                if isinstance(w, QtWidgets.QLineEdit):
                    w.setText(str(value))
                elif isinstance(w, QtWidgets.QSpinBox):
                    try:
                        w.setValue(int(value))
                    except Exception:
                        try:
                            w.setValue(int(float(value)))
                        except Exception:
                            pass
                elif isinstance(w, QtWidgets.QComboBox):
                    idx = w.findText(str(value))
                    if idx >= 0:
                        w.setCurrentIndex(idx)
                    else:
                        w.addItem(str(value))
                        w.setCurrentIndex(w.count()-1)
                elif isinstance(w, (QtWidgets.QPlainTextEdit, QtWidgets.QTextEdit)):
                    w.setPlainText(str(value))
                else:
                    try:
                        if hasattr(w, "setText"):
                            w.setText(str(value))
                        elif hasattr(w, "setPlainText"):
                            w.setPlainText(str(value))
                        else:
                            return False
                    except Exception:
                        return False
                return True
            except Exception as e:
                core.thread_safe_print("[UI] set_widget_value failed:", e)
                return False

        # populate values
        try:
            val = cfg_get("network", "port_pubkey", getattr(core, "PORT_PUBKEY", 50001))
            set_widget_value(chosen.get("port_pubkey"), val)
            val = cfg_get("network", "port_receive", getattr(core, "PORT_RECEIVE", 50002))
            set_widget_value(chosen.get("port_receive"), val)
            val = cfg_get("network", "port_send", getattr(core, "PORT_SEND", 50003))
            set_widget_value(chosen.get("port_send"), val)
            val = cfg_get("network", "host", getattr(core, "HOST", "0.0.0.0"))
            set_widget_value(chosen.get("host"), val)

            val = cfg_get("paths", "download_dir", getattr(core, "DOWNLOAD_DIR", "downloads"))
            set_widget_value(chosen.get("download_dir"), val)
            val = cfg_get("paths", "share_dir", getattr(core, "SHARE_DIR", "shared"))
            set_widget_value(chosen.get("share_dir"), val)
            val = cfg_get("paths", "key_dir", getattr(core, "KEY_DIR", "keys"))
            set_widget_value(chosen.get("key_dir"), val)

            try:
                pref_priv = None
                if cfg and cfg.has_section("paths") and cfg.has_option("paths", "private_key_file"):
                    pref_priv = cfg.get("paths", "private_key_file")
            except Exception:
                pref_priv = None
            val = pref_priv if pref_priv else getattr(core, "PRIVATE_KEY_FILE", os.path.join(getattr(core,"KEY_DIR","keys"), "private_key.pem"))
            set_widget_value(chosen.get("private_key_file"), val)

            try:
                pref_pub = None
                if cfg and cfg.has_section("paths") and cfg.has_option("paths", "public_key_file"):
                    pref_pub = cfg.get("paths", "public_key_file")
            except Exception:
                pref_pub = None
            val = pref_pub if pref_pub else getattr(core, "PUBLIC_KEY_FILE", os.path.join(getattr(core,"KEY_DIR","keys"), "public_key.pem"))
            set_widget_value(chosen.get("public_key_file"), val)
        except Exception as e:
            core.thread_safe_print("[UI] error populating dialog fields:", e)

        # find apply/cancel buttons
        apply_btn = dlg.findChild(QtWidgets.QPushButton, "apply_btn") or dlg.findChild(QtWidgets.QPushButton, "btn_apply") or dlg.findChild(QtWidgets.QPushButton, "button_apply")
        cancel_btn = dlg.findChild(QtWidgets.QPushButton, "cancel_btn") or dlg.findChild(QtWidgets.QPushButton, "btn_cancel") or dlg.findChild(QtWidgets.QPushButton, "button_cancel")
        if cancel_btn:
            cancel_btn.clicked.connect(dlg.reject)

        def on_apply():
            # read values
            def read_val(key, core_attr, default=None):
                w = chosen.get(key)
                try:
                    if w is None:
                        return getattr(core, core_attr, default)
                    widget = w["widget"]
                    if isinstance(widget, QtWidgets.QLineEdit):
                        return widget.text().strip() or getattr(core, core_attr, default)
                    if isinstance(widget, QtWidgets.QSpinBox):
                        return int(widget.value())
                    if isinstance(widget, QtWidgets.QComboBox):
                        return widget.currentText().strip() or getattr(core, core_attr, default)
                    if isinstance(widget, (QtWidgets.QPlainTextEdit, QtWidgets.QTextEdit)):
                        return widget.toPlainText().strip() or getattr(core, core_attr, default)
                    if hasattr(widget, "text"):
                        return str(widget.text()).strip() or getattr(core, core_attr, default)
                except Exception:
                    return getattr(core, core_attr, default)

            try:
                port_pub = int(read_val("port_pubkey", "PORT_PUBKEY", core.PORT_PUBKEY))
                port_recv = int(read_val("port_receive", "PORT_RECEIVE", core.PORT_RECEIVE))
                port_send = int(read_val("port_send", "PORT_SEND", core.PORT_SEND))
            except Exception:
                QtWidgets.QMessageBox.warning(dlg, "Invalid", "請確認 Port 為數字。"); return

            host = read_val("host", "HOST", core.HOST)
            download_dir = read_val("download_dir", "DOWNLOAD_DIR", core.DOWNLOAD_DIR)
            share_dir = read_val("share_dir", "SHARE_DIR", core.SHARE_DIR)
            key_dir = read_val("key_dir", "KEY_DIR", core.KEY_DIR)
            priv_file = read_val("private_key_file", "PRIVATE_KEY_FILE", core.PRIVATE_KEY_FILE)
            pub_file = read_val("public_key_file", "PUBLIC_KEY_FILE", core.PUBLIC_KEY_FILE)

            if not download_dir or not share_dir or not key_dir:
                QtWidgets.QMessageBox.warning(dlg, "Invalid", "下載/分享/金鑰 目錄不可為空。"); return

            # write p2p.ini
            cfg_write = configparser.ConfigParser()
            try:
                if os.path.exists(CONFIG_FILE):
                    cfg_write.read(CONFIG_FILE, encoding="utf-8")
                if "network" not in cfg_write:
                    cfg_write["network"] = {}
                if "paths" not in cfg_write:
                    cfg_write["paths"] = {}
                cfg_write["network"]["port_pubkey"] = str(port_pub)
                cfg_write["network"]["port_receive"] = str(port_recv)
                cfg_write["network"]["port_send"] = str(port_send)
                cfg_write["network"]["host"] = str(host)
                cfg_write["paths"]["download_dir"] = str(download_dir)
                cfg_write["paths"]["share_dir"] = str(share_dir)
                cfg_write["paths"]["key_dir"] = str(key_dir)
                cfg_write["paths"]["private_key_file"] = str(priv_file)
                cfg_write["paths"]["public_key_file"] = str(pub_file)
                with open(CONFIG_FILE, "w", encoding="utf-8") as f:
                    cfg_write.write(f)
            except Exception as e:
                QtWidgets.QMessageBox.critical(dlg, "Save failed", f"儲存設定到 {CONFIG_FILE} 失敗：{e}")
                return

            core.thread_safe_print("[UI] 設定已儲存到", CONFIG_FILE)
            was_running = bool(self._servers_running)
            try:
                if was_running:
                    core.thread_safe_print("[UI] 停止 servers 以套用新設定...")
                    core.stop_servers()
                core.PORT_PUBKEY = port_pub
                core.PORT_RECEIVE = port_recv
                core.PORT_SEND = port_send
                core.HOST = host
                core.DOWNLOAD_DIR = download_dir
                core.SHARE_DIR = share_dir
                core.KEY_DIR = key_dir
                core.PRIVATE_KEY_FILE = priv_file
                core.PUBLIC_KEY_FILE = pub_file
                try:
                    os.makedirs(core.DOWNLOAD_DIR, exist_ok=True)
                    os.makedirs(core.SHARE_DIR, exist_ok=True)
                    os.makedirs(core.KEY_DIR, exist_ok=True)
                except Exception as e:
                    core.thread_safe_print("[UI] 建立目錄失敗:", e)
                try:
                    core.thread_safe_print("[UI] 嘗試載入/建立金鑰 (若需要會跳出密碼視窗)...")
                    core.ensure_keys_loaded_interactive(gui=True, gui_input_fn=self._gui_passphrase_fn)
                except SystemExit:
                    core.thread_safe_print("[UI] 載入金鑰流程被使用者取消或失敗。")
                except Exception as e:
                    core.thread_safe_print("[UI] 載入金鑰時發生錯誤:", e)
                if was_running:
                    core.thread_safe_print("[UI] 重新啟動 servers ...")
                    core.start_servers()
                    self._servers_running = True
                self._apply_ui_setter(self._servers_running)
            except Exception as e:
                core.thread_safe_print("[UI] 套用設定時發生錯誤:", e)
                QtWidgets.QMessageBox.critical(dlg, "Apply failed", f"套用設定時發生錯誤：{e}")
                return

            dlg.accept()

        if apply_btn:
            apply_btn.clicked.connect(on_apply)
        else:
            try:
                dlg.accepted.connect(on_apply)
            except Exception:
                pass

        dlg.setModal(True)
        dlg.exec_()

    # -------------------------
    # Poll queues
    # -------------------------
    def _poll_queues(self):
        try:
            logq = getattr(core, "log_queue", None)
            if logq is not None:
                while True:
                    item = logq.get_nowait()
                    try:
                        line = str(item)
                    except Exception:
                        line = repr(item)
                    self._append_log(line)
        except queue.Empty:
            pass
        except Exception:
            pass

    def _append_log(self, line):
        if self.log_widget is None:
            try:
                print(line)
            except Exception:
                pass
            return
        try:
            if isinstance(self.log_widget, QtWidgets.QPlainTextEdit):
                self.log_widget.appendPlainText(line)
                sb = self.log_widget.verticalScrollBar()
                sb.setValue(sb.maximum())
            elif isinstance(self.log_widget, QtWidgets.QTextEdit):
                self.log_widget.append(line)
                sb = self.log_widget.verticalScrollBar()
                sb.setValue(sb.maximum())
            else:
                try:
                    self.log_widget.appendPlainText(line)
                except Exception:
                    try:
                        self.log_widget.append(line)
                    except Exception:
                        print(line)
        except Exception:
            try:
                print(line)
            except Exception:
                pass

    def closeEvent(self, ev):
        res = QtWidgets.QMessageBox.question(self, "Quit", "Stop servers and exit?", QtWidgets.QMessageBox.Yes | QtWidgets.QMessageBox.No)
        if res != QtWidgets.QMessageBox.Yes:
            ev.ignore()
            return

        try:
            self._timer.stop()
        except Exception:
            pass

        try:
            core.register_ui_toggle_setter(None)
        except Exception:
            try:
                core.register_ui_toggle_setter(lambda running: None)
            except Exception:
                pass

        try:
            core.stop_servers()
        except Exception:
            pass

        try:
            wait_fn = getattr(core, "wait_for_shutdown", None) or getattr(core, "shutdown_and_wait", None)
            if callable(wait_fn):
                ok = wait_fn(timeout=8.0)
                if not ok:
                    QtWidgets.QMessageBox.warning(self, "Timeout", "Background tasks did not finish in time; forcing exit.")
                    core.thread_safe_print("[UI] wait_for_shutdown timed out; forcing exit.")
        except Exception as e:
            core.thread_safe_print("[UI] wait_for_shutdown error:", e)

        QtWidgets.QApplication.processEvents()
        ev.accept()


# -------------------------
# Entrypoint
# -------------------------
def main():
    app = QtWidgets.QApplication(sys.argv)
    win = MainWindow(auto_start_servers=True)
    win.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
