import subprocess
import sys
from pathlib import Path

import customtkinter as ctk


ACCENT = "#00BCD4"


class LauncherApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("Secure File Transfer Launcher")
        self.geometry("520x300")
        self.minsize(460, 260)
        self.base_dir = Path(__file__).resolve().parent

        self._build_ui()

    def _launch_mode(self, script_name: str):
        script_path = self.base_dir / script_name
        subprocess.Popen([sys.executable, str(script_path)], cwd=str(self.base_dir))

    def _build_ui(self):
        container = ctk.CTkFrame(self)
        container.pack(fill="both", expand=True, padx=20, pady=20)
        container.grid_columnconfigure(0, weight=1)

        title = ctk.CTkLabel(
            container,
            text="Secure File Transfer",
            font=("Helvetica", 18, "bold"),
            text_color=ACCENT,
        )
        title.grid(row=0, column=0, pady=(20, 22))

        sender_btn = ctk.CTkButton(
            container,
            text="🚀 Open as Sender",
            height=44,
            fg_color=ACCENT,
            hover_color="#009AAF",
            text_color="black",
            command=lambda: self._launch_mode("sender.py"),
        )
        sender_btn.grid(row=1, column=0, sticky="ew", padx=26, pady=8)

        receiver_btn = ctk.CTkButton(
            container,
            text="📥 Open as Receiver",
            height=44,
            fg_color=ACCENT,
            hover_color="#009AAF",
            text_color="black",
            command=lambda: self._launch_mode("receiver.py"),
        )
        receiver_btn.grid(row=2, column=0, sticky="ew", padx=26, pady=8)

        hint = ctk.CTkLabel(
            container,
            text="Open both windows for localhost demo.",
            text_color="#A8A8A8",
        )
        hint.grid(row=3, column=0, pady=(12, 8))


if __name__ == "__main__":
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("dark-blue")
    app = LauncherApp()
    app.mainloop()
