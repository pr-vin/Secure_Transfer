import io
import os
import pickle
import random
import socket
import threading
import time
import uuid
from pathlib import Path

from flask import Flask, jsonify, render_template_string, request, send_file

from config import FAKE_PACKET_RATIO, PORT, SHARED_SECRET_KEY
from crypto_utils import generate_hmac, verify_hmac
from obfuscator import fragment_data, generate_fake_packets, shuffle_packets
from packet import Packet


app = Flask(__name__)


PAGE_HTML = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Secure Transfer (Phone Test)</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 16px; background: #0f1115; color: #e5e7eb; }
    .card { background: #171a21; border: 1px solid #2a2f3a; border-radius: 10px; padding: 14px; margin-bottom: 14px; }
    input, button { padding: 8px; border-radius: 8px; border: 1px solid #3a4352; background: #11141b; color: #e5e7eb; }
    button { background: #00bcd4; color: black; border: none; cursor: pointer; font-weight: bold; }
    .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    #logs { white-space: pre-wrap; font-family: Consolas, monospace; max-height: 320px; overflow: auto; background: #0e131d; padding: 10px; border-radius: 8px; border: 1px solid #253047; }
    small { color: #9ca3af; }
  </style>
</head>
<body>
  <h2>Secure File Transfer (Phone Test)</h2>
  <small>Open this page on both devices using the same LAN URL.</small>

  <div class="card">
    <h3>Receiver</h3>
    <div class="row">
      <input id="outputName" value="output.txt" />
      <button onclick="startReceiver()">Start Listening</button>
      <button onclick="downloadFile()">Download Last File</button>
    </div>
    <p id="receiverStatus">Idle</p>
  </div>

  <div class="card">
    <h3>Sender</h3>
    <div class="row">
      <input id="receiverIp" placeholder="Receiver IP (e.g. 192.168.1.10)" style="min-width:220px" />
      <label><input id="tamper" type="checkbox" /> Simulate tamper</label>
    </div>
    <div class="row" style="margin-top:8px">
      <input id="fileInput" type="file" />
      <button onclick="sendFile()">Send</button>
    </div>
  </div>

  <div class="card">
    <h3>Logs</h3>
    <div id="logs"></div>
  </div>

  <script>
    async function startReceiver() {
      const outputName = document.getElementById("outputName").value || "output.txt";
      const res = await fetch("/api/receiver/start", {
        method: "POST",
        headers: {"Content-Type":"application/json"},
        body: JSON.stringify({output_name: outputName})
      });
      const data = await res.json();
      alert(data.message || data.error);
    }

    async function sendFile() {
      const file = document.getElementById("fileInput").files[0];
      if (!file) { alert("Select a file first"); return; }
      const ip = document.getElementById("receiverIp").value.trim();
      if (!ip) { alert("Enter receiver IP"); return; }

      const form = new FormData();
      form.append("file", file);
      form.append("receiver_ip", ip);
      form.append("tamper", document.getElementById("tamper").checked ? "1" : "0");

      const res = await fetch("/api/sender/send", { method: "POST", body: form });
      const data = await res.json();
      alert(data.message || data.error);
    }

    async function downloadFile() {
      window.open("/api/receiver/download", "_blank");
    }

    async function refreshStatus() {
      const res = await fetch("/api/status");
      const data = await res.json();
      document.getElementById("receiverStatus").textContent = data.receiver_status;
      document.getElementById("logs").textContent = data.logs.join("\\n");
    }
    setInterval(refreshStatus, 1000);
    refreshStatus();
  </script>
</body>
</html>
"""


class TransferState:
    def __init__(self):
        self.lock = threading.Lock()
        self.logs: list[str] = []
        self.receiver_running = False
        self.receiver_status = "Idle"
        self.last_file_path: str | None = None

    def add_log(self, line: str):
        with self.lock:
            self.logs.append(line)
            if len(self.logs) > 300:
                self.logs = self.logs[-300:]

    def set_receiver_status(self, status: str):
        with self.lock:
            self.receiver_status = status

    def snapshot(self):
        with self.lock:
            return {
                "logs": self.logs[:],
                "receiver_running": self.receiver_running,
                "receiver_status": self.receiver_status,
                "last_file_path": self.last_file_path,
            }


state = TransferState()


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("Socket closed while receiving data")
        data.extend(chunk)
    return bytes(data)


def _recv_framed(sock: socket.socket) -> bytes:
    frame_len = int.from_bytes(_recv_exact(sock, 4), "big")
    return _recv_exact(sock, frame_len)


def _send_with_length(sock: socket.socket, payload: bytes):
    sock.sendall(len(payload).to_bytes(4, "big") + payload)


def _guess_extension(data: bytes) -> str:
    if data.startswith(b"%PDF-"):
        return ".pdf"
    # DOCX files are ZIP containers and usually include "word/" entries.
    if data.startswith(b"PK") and b"word/" in data:
        return ".docx"
    try:
        data.decode("utf-8")
        return ".txt"
    except UnicodeDecodeError:
        return ".bin"


def _receiver_worker(output_name: str):
    output_path = str((Path.cwd() / output_name).resolve())
    received_real: dict[int, bytes] = {}

    try:
        state.set_receiver_status(f"Listening on {PORT}...")
        state.add_log(f"[Receiver] Listening on port {PORT}")

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_sock:
            server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server_sock.bind(("", PORT))
            server_sock.listen(1)
            conn, addr = server_sock.accept()
            with conn:
                state.add_log(f"[Receiver] Connected from {addr[0]}:{addr[1]}")
                total_packets = int.from_bytes(_recv_exact(conn, 4), "big")

                for i in range(1, total_packets + 1):
                    raw = _recv_framed(conn)
                    packet: Packet = pickle.loads(raw)
                    if packet.packet_type == "fake":
                        state.add_log(f"[PKT {i}] FAKE discarded")
                        continue

                    if not verify_hmac(packet, SHARED_SECRET_KEY):
                        state.add_log(f"[PKT {i}] REAL tampered rejected seq={packet.sequence_number}")
                        continue

                    received_real[packet.sequence_number] = packet.payload
                    state.add_log(f"[PKT {i}] REAL accepted seq={packet.sequence_number}")

        reconstructed = b"".join(received_real[seq] for seq in sorted(received_real.keys()))
        requested_path = Path(output_path)
        guessed_ext = _guess_extension(reconstructed)
        final_path = requested_path
        if requested_path.suffix.lower() != guessed_ext:
            final_path = requested_path.with_suffix(guessed_ext)
            state.add_log(
                f"[Receiver] Output extension changed to {guessed_ext} based on file content"
            )
        final_path.write_bytes(reconstructed)

        with state.lock:
            state.last_file_path = str(final_path.resolve())
        state.set_receiver_status(f"Done. Saved to {final_path.name}")
        state.add_log(f"[Receiver] File saved: {final_path.name}")
    except Exception as exc:
        state.set_receiver_status("Receiver failed")
        state.add_log(f"[Receiver] Error: {exc}")
    finally:
        with state.lock:
            state.receiver_running = False


@app.get("/")
def home():
    return render_template_string(PAGE_HTML)


@app.get("/api/status")
def api_status():
    snap = state.snapshot()
    return jsonify(
        {
            "logs": snap["logs"],
            "receiver_running": snap["receiver_running"],
            "receiver_status": snap["receiver_status"],
            "has_file": bool(snap["last_file_path"]),
        }
    )


@app.post("/api/receiver/start")
def api_receiver_start():
    payload = request.get_json(silent=True) or {}
    output_name = str(payload.get("output_name", "output.txt")).strip() or "output.txt"
    if not output_name.lower().endswith((".txt", ".bin", ".docx", ".pdf")):
        return jsonify({"error": "Use an output name ending with .txt, .bin, .docx, or .pdf"}), 400

    with state.lock:
        if state.receiver_running:
            return jsonify({"error": "Receiver already running"}), 400
        state.receiver_running = True
        state.receiver_status = "Starting receiver..."

    thread = threading.Thread(target=_receiver_worker, args=(output_name,), daemon=True)
    thread.start()
    return jsonify({"message": f"Receiver started on port {PORT}"})


@app.post("/api/sender/send")
def api_sender_send():
    file = request.files.get("file")
    receiver_ip = (request.form.get("receiver_ip") or "").strip()
    tamper = request.form.get("tamper") == "1"

    if not file:
        return jsonify({"error": "Missing file"}), 400
    if not receiver_ip:
        return jsonify({"error": "Missing receiver_ip"}), 400

    data = file.read()
    if not data:
        return jsonify({"error": "File is empty"}), 400

    try:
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

        if tamper and real_packets:
            mutable = bytearray(real_packets[0].payload)
            if mutable:
                mutable[0] ^= 0xFF
                real_packets[0].payload = bytes(mutable)
                state.add_log("[Sender] Tampering simulated on first packet")

        fake_count = max(1, int(len(real_packets) * FAKE_PACKET_RATIO)) if real_packets else 0
        fake_packets = generate_fake_packets(fake_count)
        all_packets = shuffle_packets(real_packets + fake_packets)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.connect((receiver_ip, PORT))
            sock.sendall(len(all_packets).to_bytes(4, "big"))
            for i, packet in enumerate(all_packets, start=1):
                payload = pickle.dumps(packet, protocol=pickle.HIGHEST_PROTOCOL)
                _send_with_length(sock, payload)
                state.add_log(f"[Sender] Sent packet {i}/{len(all_packets)} ({packet.packet_type})")
                time.sleep(random.uniform(0.03, 0.09))

        return jsonify({"message": "File sent successfully"})
    except Exception as exc:
        state.add_log(f"[Sender] Error: {exc}")
        return jsonify({"error": str(exc)}), 500


@app.get("/api/receiver/download")
def api_receiver_download():
    snap = state.snapshot()
    file_path = snap["last_file_path"]
    if not file_path or not Path(file_path).exists():
        return jsonify({"error": "No reconstructed file yet"}), 404

    return send_file(file_path, as_attachment=True)


def _get_local_ips() -> list[str]:
    ips: set[str] = set()
    try:
        hostname = socket.gethostname()
        for ip in socket.gethostbyname_ex(hostname)[2]:
            if ip and not ip.startswith("127."):
                ips.add(ip)
    except Exception:
        pass
    return sorted(ips)


if __name__ == "__main__":
    local_ips = _get_local_ips()
    print("Secure Transfer Web UI")
    print("Open one of these URLs from your phone on same Wi-Fi:")
    for ip in local_ips:
        print(f"  http://{ip}:5000")
    print("  http://127.0.0.1:5000")
    app.run(host="0.0.0.0", port=5000, debug=False)
