import time
from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken

BASE_DIR = Path(__file__).resolve().parent
TARGET_FOLDER = BASE_DIR / "test_folder"
KEY_FILE = BASE_DIR / "secret.key"

# Delay between files so the monitor can catch and stop the process mid-run
DELAY_SECONDS = 1.0


def load_or_create_key():
    """Reuse existing secret.key if present, otherwise generate a new one."""
    if KEY_FILE.exists():
        print(f"Using existing key: {KEY_FILE.name}", flush=True)
        return KEY_FILE.read_bytes()

    key = Fernet.generate_key()
    KEY_FILE.write_bytes(key)
    print(f"Generated new key: {KEY_FILE.name}", flush=True)
    return key


def is_already_encrypted(cipher, data):
    """Prevent double-encrypting files that are already encrypted with this key."""
    try:
        cipher.decrypt(data)
        return True
    except InvalidToken:
        return False


def main():
    if not TARGET_FOLDER.exists():
        print(f"Error: '{TARGET_FOLDER}' folder not found.", flush=True)
        return

    key = load_or_create_key()
    cipher = Fernet(key)

    encrypted_count = 0
    for file_path in sorted(TARGET_FOLDER.iterdir()):
        if not file_path.is_file():
            continue

        data = file_path.read_bytes()
        if is_already_encrypted(cipher, data):
            print(f"Skipped (already encrypted): {file_path.name}", flush=True)
            continue

        encrypted_data = cipher.encrypt(data)
        file_path.write_bytes(encrypted_data)
        encrypted_count += 1
        print(f"Encrypted: {file_path.name}", flush=True)

        time.sleep(DELAY_SECONDS)

    print(f"\nSimulation complete! Encrypted {encrypted_count} file(s).", flush=True)
    print("Check test_folder files and your monitor terminal.", flush=True)


if __name__ == "__main__":
    main()
