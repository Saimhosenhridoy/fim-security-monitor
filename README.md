# File Integrity Monitor & Encryption Simulator

A beginner-friendly, CMD-based Python security project that demonstrates:
- Real-time folder monitoring (`watchdog`)
- Rapid mass-modification detection & logging
- Suspect process identification & auto-termination (`psutil`)
- Symmetric file encryption & recovery (`cryptography.fernet`: AES-128-CBC + HMAC-SHA256)

## Project Structure

- `test_folder/` — Safe folder containing dummy `.txt` files only (`note1.txt` to `note5.txt`)
- `monitor.py` — Watches `test_folder/`, triggers `[HIGH ALERT]` on rapid changes, identifies the offending process, terminates it (unless trusted), and logs events to `security_log.txt`
- `encryptor.py` — Simulates staged file encryption inside `test_folder/` (1s delay per file so the monitor can stop it mid-run)
- `decryptor.py` — Restores encrypted files using `secret.key` (allowlisted in `monitor.py` so recovery is not blocked)

## Setup

```bash
pip install cryptography watchdog psutil
```

## How to Run (2 Terminals)

1. **Terminal 1** — Start the monitor:
   ```bash
   python monitor.py
   ```
2. **Terminal 2** — Run the encryption simulation:
   ```bash
   python encryptor.py
   ```
   After 3 files are modified, Terminal 1 logs `[HIGH ALERT]`, identifies `encryptor.py`, and terminates it — leaving `note4.txt` and `note5.txt` untouched.
3. **Terminal 2** — Restore the encrypted files:
   ```bash
   python decryptor.py
   ```

## Configuration

In `monitor.py`:
- `TIME_WINDOW = 5` — Rolling time window in seconds
- `THRESHOLD = 3` — Number of unique modified files required to trigger an alert
- `AUTO_TERMINATE = True` — Set to `False` for alert-only mode
- `TRUSTED_SCRIPTS` — Scripts excluded from auto-termination (`monitor.py`, `decryptor.py`)

## Safety Note

Only run `encryptor.py` and `decryptor.py` on the dummy files inside `test_folder/`.
