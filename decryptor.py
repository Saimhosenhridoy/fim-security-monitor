from pathlib import Path
from cryptography.fernet import Fernet, InvalidToken

BASE_DIR = Path(__file__).resolve().parent
TARGET_FOLDER = BASE_DIR / "test_folder"
KEY_FILE = BASE_DIR / "secret.key"


def main():
    if not KEY_FILE.exists():
        print(f"Error: '{KEY_FILE.name}' not found. Cannot decrypt without the key.")
        return

    if not TARGET_FOLDER.exists():
        print(f"Error: '{TARGET_FOLDER}' folder not found.")
        return

    key = KEY_FILE.read_bytes()
    cipher = Fernet(key)

    decrypted_count = 0
    for file_path in sorted(TARGET_FOLDER.iterdir()):
        if not file_path.is_file():
            continue

        data = file_path.read_bytes()
        try:
            decrypted_data = cipher.decrypt(data)
        except InvalidToken:
            print(f"Skipped (not encrypted with this key or corrupted): {file_path.name}")
            continue

        file_path.write_bytes(decrypted_data)
        decrypted_count += 1
        print(f"Decrypted: {file_path.name}")

    print(f"\nRestore complete! Decrypted {decrypted_count} file(s).")


if __name__ == "__main__":
    main()
