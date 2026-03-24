\# Secure Transfer Web App (Phone Test)



This project includes a web UI so you can test secure file transfer from your phone browser.



\## Files



\- `start\_web\_server.bat` -> starts the web app server

\- `stop\_web\_server.bat` -> stops the web app server

\- `run\_web.bat` -> core startup script (venv + install + run)

\- `stop\_web.bat` -> core stop script (PID-based stop)

\- `web\_app.py` -> Flask web app

\- `requirements.txt` -> Python dependencies



\## Prerequisites



\- Windows with Python installed and available in PATH

\- Phone and PC connected to the same Wi-Fi network



\## Start the server



1\. Open project folder: `e:\\crypt prjt\\secure\_transfer`

2\. Double-click `start\_web\_server.bat`

3\. Wait until it shows that the server started

4\. Open the URL in browser:

&#x20;  - PC: `http://127.0.0.1:5000`

&#x20;  - Phone: use your LAN IP shown in terminal/log (example: `http://192.168.1.190:5000`)



\## Use the app



1\. On receiver side, click \*\*Start Listening\*\*

2\. On sender side, select a file and enter receiver IP

3\. Click \*\*Send\*\*

4\. Click \*\*Download Last File\*\* after receive completes



\## File types you can transfer



\- Sender upload: any file type can be selected in the web app.

\- For text files, use names like `.txt`.

\- For document-like output, you can use `.docx`.

\- For PDF files, use `.pdf`.

\- For non-text or mixed binary content, use `.bin` to avoid format issues.

\- Receiver output name should end with `.txt`, `.docx`, `.pdf`, or `.bin`.



\## Stop the server



1\. Double-click `stop\_web\_server.bat`

2\. It will stop the process using the saved PID file



\## Troubleshooting



\- If phone cannot connect:

&#x20; - Verify both devices are on same Wi-Fi

&#x20; - Allow Python through Windows Firewall

&#x20; - Check port `5000` is not blocked

\- If stop script says PID not found:

&#x20; - Server may already be stopped

&#x20; - Start again with `start\_web\_server.bat` and then stop with `stop\_web\_server.bat`



