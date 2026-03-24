import os
import pickle
import socket
import subprocess
import threading
from pathlib import Path
from tkinter import messagebox

import customtkinter as ctk

from config import PORT, SHARED_SECRET_KEY
from crypto_utils import verify_hmac
from file_handler import write_bytes_to_file
from packet import Packet


ACCENT = "#00BCD4"
FONT_TITLE = ("Helvetica", 14, "bold")
FONT_LOG = ("Courier New", 12)
LOG_OK = "#7CFC90"
LOG_FAKE = "#8A8A8A"
LOG_BAD = "#FF6B6B"


def _get_lan_ips() -> list[str]:
    ips: set[str] = set()
    try:
        hostname = socket.gethostname()
        for ip in socket.gethostbyname_ex(hostname)[2]:
            if ip and not ip.startswith("127."):
                ips.add(ip)
    except Exception:
        pass

    # Reliable way to discover the active outbound interface IP.
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("8.8.8.8", 80))
            probe_ip = probe.getsockname()[0]
            if probe_ip and not probe_ip.startswith("127."):
                ips.add(probe_ip)
    except Exception:
        pass

    return sorted(ips)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Socket closed while receiving data.")
        data.extend(chunk)
    return bytes(data)


def _recv_framed(sock: socket.socket) -> bytes:
    frame_len = int.from_bytes(_recv_exact(sock, 4), "big")
    return _recv_exact(sock, frame_len)


class ReceiverApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Secure File Receiver")
        self.geometry("950x700")
        self.minsize(860, 620)

        self.is_listening = False
        self.reconstructed_path: str | None = None
        self._row_index = 0
        self.lan_ips = _get_lan_ips()

        self._build_ui()

    def _build_ui(self):
        root = ctk.CTkFrame(self, fg_color="transparent")
        root.pack(fill="both", expand=True, padx=16, pady=16)
        root.grid_columnconfigure(0, weight=1)
        root.grid_rowconfigure(2, weight=1)

        title = ctk.CTkLabel(root, text="📥 Secure File Receiver", font=FONT_TITLE, text_color=ACCENT)
        title.grid(row=0, column=0, sticky="w", pady=(0, 12))

        controls = ctk.CTkFrame(root)
        controls.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        controls.grid_columnconfigure(1, weight=1)

        self.listen_btn = ctk.CTkButton(
            controls,
            text="Start Listening",
            command=self._start_listening,
            fg_color=ACCENT,
            hover_color="#009AAF",
            text_color="black",
        )
        self.listen_btn.grid(row=0, column=0, padx=10, pady=10)

        self.listen_label = ctk.CTkLabel(controls, text=f"Idle. Port {PORT}")
        self.listen_label.grid(row=0, column=1, padx=8, sticky="w")

        ip_text = ", ".join(self.lan_ips) if self.lan_ips else "Could not auto-detect"
        self.ip_label = ctk.CTkLabel(controls, text=f"Wi-Fi/LAN IP: {ip_text}", text_color="#9AC7CF")
        self.ip_label.grid(row=0, column=2, padx=10, sticky="e")

        ctk.CTkLabel(controls, text="Save As:").grid(row=1, column=0, padx=10, pady=(0, 10), sticky="w")
        self.save_entry = ctk.CTkEntry(controls)
        self.save_entry.insert(0, "output.txt")
        self.save_entry.grid(row=1, column=1, padx=8, pady=(0, 10), sticky="ew")

        self.view_btn = ctk.CTkButton(
            controls,
            text="View File",
            command=self._view_file,
            state="disabled",
            fg_color=ACCENT,
            hover_color="#009AAF",
            text_color="black",
        )
        self.view_btn.grid(row=1, column=2, padx=10, pady=(0, 10))

        separator = ctk.CTkFrame(root, height=2, fg_color="#2A2A2A")
        separator.grid(row=2, column=0, sticky="ew", pady=(8, 10))

        log_panel = ctk.CTkFrame(root)
        log_panel.grid(row=3, column=0, sticky="nsew")
        log_panel.grid_rowconfigure(1, weight=1)
        log_panel.grid_columnconfigure(0, weight=1)

        self.status_label = ctk.CTkLabel(log_panel, text="Waiting to listen...", anchor="w")
        self.status_label.grid(row=0, column=0, sticky="ew", padx=10, pady=(10, 6))

        self.progress = ctk.CTkProgressBar(log_panel)
        self.progress.set(0.0)
        self.progress.grid(row=0, column=1, sticky="e", padx=10, pady=(10, 6))

        self.log_scroll = ctk.CTkScrollableFrame(log_panel)
        self.log_scroll.grid(row=1, column=0, columnspan=2, sticky="nsew", padx=10, pady=(0, 10))
        self.log_scroll.grid_columnconfigure(0, weight=1)

    def _append_log(self, text: str, color: str):
        label = ctk.CTkLabel(self.log_scroll, text=text, text_color=color, font=FONT_LOG, anchor="w", justify="left")
        label.grid(row=self._row_index, column=0, sticky="w", padx=4, pady=1)
        self._row_index += 1

    def _set_status(self, text: str):
        self.status_label.configure(text=text)

    def _set_progress(self, value: float):
        self.progress.set(max(0.0, min(1.0, value)))

    def _start_listening(self):
        if self.is_listening:
            return

        self.is_listening = True
        self.view_btn.configure(state="disabled")
        self._set_status(f"Listening on port {PORT}...")
        self.listen_label.configure(text=f"Listening on port {PORT}...")
        self.listen_btn.configure(state="disabled")
        self.progress.set(0.0)

        thread = threading.Thread(target=self._listen_worker, daemon=True)
        thread.start()

    def _listen_worker(self):
        output_path = self.save_entry.get().strip() or "output.txt"

        received_real: dict[int, bytes] = {}
        total_packets = 0
        processed = 0

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_sock:
                server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                server_sock.bind(("", PORT))
                server_sock.listen(1)

                conn, addr = server_sock.accept()
                with conn:
                    self.after(0, lambda: self._set_status(f"Connected from {addr[0]}:{addr[1]}"))
                    total_packets = int.from_bytes(_recv_exact(conn, 4), "big")

                    for idx in range(1, total_packets + 1):
                        raw = _recv_framed(conn)
                        packet: Packet = pickle.loads(raw)
                        processed += 1

                        if packet.packet_type == "fake":
                            line = f"[PKT #{idx:02d}] FAKE | ❌ DISCARDED"
                            self.after(0, lambda t=line: self._append_log(t, LOG_FAKE))
                        else:
                            verified = verify_hmac(packet, SHARED_SECRET_KEY)
                            if not verified:
                                line = f"[PKT #{idx:02d}] REAL | HMAC: ❌ TAMPERED — REJECTED | SeqNo: {packet.sequence_number}"
                                self.after(0, lambda t=line: self._append_log(t, LOG_BAD))
                            else:
                                received_real[packet.sequence_number] = packet.payload
                                line = f"[PKT #{idx:02d}] REAL | HMAC: ✅ VERIFIED | SeqNo: {packet.sequence_number}"
                                self.after(0, lambda t=line: self._append_log(t, LOG_OK))

                        self.after(0, lambda i=processed, n=total_packets: self._set_status(f"Receiving... {i}/{n} packets"))
                        self.after(0, lambda i=processed, n=total_packets: self._set_progress(i / n if n else 1.0))

            ordered_sequences = sorted(received_real.keys())
            reconstructed = b"".join(received_real[seq] for seq in ordered_sequences)
            write_bytes_to_file(reconstructed, output_path)

            self.reconstructed_path = str(Path(output_path).resolve())
            done_text = f"✅ File reconstructed successfully! Saved as {output_path}"
            self.after(0, lambda: self._set_status(done_text))
            self.after(0, lambda: self._append_log(done_text, LOG_OK))
            self.after(0, lambda: self.view_btn.configure(state="normal"))

        except Exception as exc:
            self.after(0, lambda: self._append_log(f"Error: {exc}", LOG_BAD))
            self.after(0, lambda: self._set_status("❌ Receive failed."))
            self.after(0, lambda: messagebox.showerror("Receiver Error", str(exc)))
        finally:
            self.is_listening = False
            self.after(0, lambda: self.listen_btn.configure(state="normal"))
            self.after(0, lambda: self.listen_label.configure(text=f"Idle. Port {PORT}"))

    def _view_file(self):
        if not self.reconstructed_path or not Path(self.reconstructed_path).exists():
            messagebox.showinfo("No File", "No reconstructed file is available yet.")
            return

        try:
            if os.name == "nt":
                os.startfile(self.reconstructed_path)  # type: ignore[attr-defined]
            elif os.name == "posix":
                subprocess.Popen(["xdg-open", self.reconstructed_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                messagebox.showinfo("Path", self.reconstructed_path)
        except Exception as exc:
            messagebox.showerror("Open File Error", str(exc))


def launch_receiver():
    app = ReceiverApp()
    app.mainloop()


if __name__ == "__main__":
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("dark-blue")
    launch_receiver()
