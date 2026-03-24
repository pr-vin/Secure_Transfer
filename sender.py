import os
import pickle
import random
import socket
import threading
import time
import uuid
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from config import FAKE_PACKET_RATIO, PORT, SHARED_SECRET_KEY
from crypto_utils import generate_hmac
from file_handler import read_file_as_bytes
from obfuscator import fragment_data, generate_fake_packets, shuffle_packets
from packet import Packet


ACCENT = "#00BCD4"
FONT_TITLE = ("Helvetica", 14, "bold")
FONT_LOG = ("Courier New", 12)
LOG_REAL = "#7CFC90"
LOG_FAKE = "#8A8A8A"
LOG_ERR = "#FF6B6B"


def _send_with_length(sock: socket.socket, payload: bytes):
    sock.sendall(len(payload).to_bytes(4, "big") + payload)


class SenderApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Secure File Sender")
        self.geometry("900x650")
        self.minsize(820, 580)

        self.selected_file: str | None = None
        self._row_index = 0

        self._build_ui()

    def _build_ui(self):
        root = ctk.CTkFrame(self, fg_color="transparent")
        root.pack(fill="both", expand=True, padx=16, pady=16)
        root.grid_columnconfigure(0, weight=1)
        root.grid_rowconfigure(2, weight=1)

        title = ctk.CTkLabel(root, text="🔐 Secure File Sender", font=FONT_TITLE, text_color=ACCENT)
        title.grid(row=0, column=0, sticky="w", pady=(0, 12))

        controls = ctk.CTkFrame(root)
        controls.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        controls.grid_columnconfigure(1, weight=1)

        self.browse_btn = ctk.CTkButton(
            controls,
            text="Browse File",
            command=self._browse_file,
            fg_color=ACCENT,
            hover_color="#009AAF",
            text_color="black",
        )
        self.browse_btn.grid(row=0, column=0, padx=10, pady=10)

        self.file_label = ctk.CTkLabel(controls, text="No file selected")
        self.file_label.grid(row=0, column=1, padx=8, sticky="w")

        ctk.CTkLabel(controls, text="Receiver IP:").grid(row=1, column=0, padx=10, pady=(0, 10), sticky="w")
        self.ip_entry = ctk.CTkEntry(controls)
        self.ip_entry.insert(0, "127.0.0.1")
        self.ip_entry.grid(row=1, column=1, padx=8, pady=(0, 10), sticky="ew")
        ctk.CTkLabel(
            controls,
            text="For Wi-Fi transfer, enter receiver's LAN IP (e.g., 192.168.x.x)",
            text_color="#9AC7CF",
        ).grid(row=1, column=2, padx=10, pady=(0, 10), sticky="e")

        self.tamper_var = ctk.BooleanVar(value=False)
        self.tamper_checkbox = ctk.CTkCheckBox(controls, text="☠️ Simulate Tampering", variable=self.tamper_var)
        self.tamper_checkbox.grid(row=2, column=0, padx=10, pady=(0, 10), sticky="w")

        self.send_btn = ctk.CTkButton(
            controls,
            text="Send File",
            command=self._start_send,
            fg_color=ACCENT,
            hover_color="#009AAF",
            text_color="black",
        )
        self.send_btn.grid(row=2, column=1, padx=8, pady=(0, 10), sticky="e")

        separator = ctk.CTkFrame(root, height=2, fg_color="#2A2A2A")
        separator.grid(row=2, column=0, sticky="ew", pady=(8, 10))

        log_panel = ctk.CTkFrame(root)
        log_panel.grid(row=3, column=0, sticky="nsew")
        log_panel.grid_rowconfigure(1, weight=1)
        log_panel.grid_columnconfigure(0, weight=1)

        self.status_label = ctk.CTkLabel(log_panel, text="Ready", anchor="w")
        self.status_label.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 6))

        self.progress = ctk.CTkProgressBar(log_panel)
        self.progress.set(0.0)
        self.progress.grid(row=0, column=1, sticky="e", padx=10, pady=(10, 6))

        self.log_scroll = ctk.CTkScrollableFrame(log_panel)
        self.log_scroll.grid(row=1, column=0, columnspan=2, sticky="nsew", padx=10, pady=(0, 10))
        self.log_scroll.grid_columnconfigure(0, weight=1)

    def _browse_file(self):
        filepath = filedialog.askopenfilename(filetypes=[("Supported Files", "*.txt *.docx")])
        if not filepath:
            return

        self.selected_file = filepath
        size_bytes = os.path.getsize(filepath)
        self.file_label.configure(text=f"{Path(filepath).name} ({size_bytes} bytes)")

    def _append_log(self, text: str, color: str):
        label = ctk.CTkLabel(self.log_scroll, text=text, text_color=color, font=FONT_LOG, anchor="w", justify="left")
        label.grid(row=self._row_index, column=0, sticky="w", padx=4, pady=1)
        self._row_index += 1

    def _set_status(self, text: str):
        self.status_label.configure(text=text)

    def _set_progress(self, value: float):
        self.progress.set(max(0.0, min(1.0, value)))

    def _set_controls_enabled(self, enabled: bool):
        state = "normal" if enabled else "disabled"
        self.browse_btn.configure(state=state)
        self.send_btn.configure(state=state)
        self.ip_entry.configure(state=state)
        self.tamper_checkbox.configure(state=state)

    def _start_send(self):
        if not self.selected_file:
            messagebox.showerror("Missing File", "Select a .txt or .docx file first.")
            return

        receiver_ip = self.ip_entry.get().strip() or "127.0.0.1"
        self._set_controls_enabled(False)
        self._set_status("Preparing packets...")
        self._set_progress(0.0)

        thread = threading.Thread(target=self._send_file_worker, args=(receiver_ip,), daemon=True)
        thread.start()

    def _send_file_worker(self, receiver_ip: str):
        try:
            data = read_file_as_bytes(self.selected_file or "")
            chunks = fragment_data(data)

            real_packets: list[Packet] = []
            for sequence_number, chunk in enumerate(chunks):
                packet = Packet(
                    packet_id=str(uuid.uuid4()),
                    sequence_number=sequence_number,
                    packet_type="real",
                    payload=chunk,
                    hmac_digest="",
                )
                packet.hmac_digest = generate_hmac(packet, SHARED_SECRET_KEY)
                real_packets.append(packet)

            if self.tamper_var.get() and real_packets:
                tamper_count = min(len(real_packets), random.randint(1, 2))
                for packet in random.sample(real_packets, k=tamper_count):
                    mutable = bytearray(packet.payload)
                    if mutable:
                        mutable[0] ^= 0xFF
                    packet.payload = bytes(mutable)

            fake_count = max(1, int(len(real_packets) * FAKE_PACKET_RATIO)) if real_packets else 0
            fake_packets = generate_fake_packets(fake_count)

            all_packets = shuffle_packets(real_packets + fake_packets)
            total_packets = len(all_packets)

            self.after(0, lambda: self._set_status(f"Connecting to {receiver_ip}:{PORT}..."))

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.connect((receiver_ip, PORT))
                sock.sendall(total_packets.to_bytes(4, "big"))

                for index, packet in enumerate(all_packets, start=1):
                    payload = pickle.dumps(packet, protocol=pickle.HIGHEST_PROTOCOL)
                    _send_with_length(sock, payload)

                    is_real = packet.packet_type == "real"
                    line = (
                        f"[PKT #{index:02d}] Type: {packet.packet_type.upper()} | "
                        f"ID: {packet.packet_id[:8]}... | HMAC: ✅ | Size: {len(packet.payload)}B"
                    )
                    color = LOG_REAL if is_real else LOG_FAKE

                    self.after(0, lambda t=line, c=color: self._append_log(t, c))
                    self.after(0, lambda i=index, n=total_packets: self._set_status(f"Transmitting... {i}/{n} packets sent"))
                    self.after(0, lambda i=index, n=total_packets: self._set_progress(i / n if n else 1.0))

                    time.sleep(random.uniform(0.05, 0.15))

            self.after(0, lambda: self._set_status("✅ Transfer complete."))

        except Exception as exc:
            self.after(0, lambda: self._append_log(f"Error: {exc}", LOG_ERR))
            self.after(0, lambda: self._set_status("❌ Transfer failed."))
            self.after(0, lambda: messagebox.showerror("Sender Error", str(exc)))
        finally:
            self.after(0, lambda: self._set_controls_enabled(True))


def launch_sender():
    app = SenderApp()
    app.mainloop()


if __name__ == "__main__":
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("dark-blue")
    launch_sender()
