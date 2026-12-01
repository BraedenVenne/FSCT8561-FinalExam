import hashlib
import os
from cryptography.fernet import Fernet


# Function to load the Fernet key
def load_key():
    try:
        with open("secret.key", "rb") as key_file:
            return key_file.read()
    except FileNotFoundError:
        print("secret.key not found. Start the server first.")
        return None


# Function to send the recovered evidence to the server
def send_evidence(client_socket):
    # The evidence must be extracted first, with menu option 2
    if not os.path.exists("architect_manifesto.txt"):
        print("No evidence found. Run Extract Evidence first.")
        return False

    # Load the key and encrypt the message
    key = load_key()
    if key is None:
        return False
    cipher = Fernet(key)
    # Read the file as bytes, so the hash is of exactly what is encrypted
    with open("architect_manifesto.txt", "rb") as file:
        data = file.read()
    encrypted = cipher.encrypt(data)
    file_hash = hashlib.sha256(data).hexdigest()

    # Tell the server how many bytes are coming, and the hash to check
    header = f"EVIDENCE|{len(encrypted)}|{file_hash}"
    client_socket.send(header.encode())
    response = client_socket.recv(1024).decode()
    print("Server:", response)
    if "READY" not in response:
        return False

    # Send the encrypted bytes
    client_socket.sendall(encrypted)
    response = client_socket.recv(1024).decode()
    print("Server:", response)
    if "OK|" in response:
        return True
    else:
        return False
