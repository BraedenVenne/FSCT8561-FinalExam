import hashlib
import logging
import ssl
import sys
import socket
from cryptography.fernet import Fernet, InvalidToken
from modules.auth import users, verify_password, verify_otp, get_provisioning_uri, is_locked_out, lockout_minutes_left, failed_login_count, record_failed_login, reset_failed_logins, MAX_FAILED_ATTEMPTS
from modules import auth
from modules.make_cert import make_cert

# Configure security event logging to write to both file and console
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler("security_events.log"),
        logging.StreamHandler(sys.stdout),
    ],
)
# Function to receive exactly n bytes from the socket
def recv_exact(sock, n):
  data = b""
  while len(data) < n:
    chunk = sock.recv(n - len(data))
    if not chunk:
      break
    data = data + chunk
  return data


# Load the Fernet key, or make a new one if there is no key yet
try:
  with open("secret.key", "rb") as key_file:
    fernet_key = key_file.read()
except FileNotFoundError:
  fernet_key = Fernet.generate_key()
  with open("secret.key", "wb") as key_file:
    key_file.write(fernet_key)
cipher = Fernet(fernet_key)

HOST = "127.0.0.1"
PORT = 12345

# Make the TLS certificate if there is no certificate yet, then load it
make_cert()
tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls_context.load_cert_chain("server.crt", "server.key")
print("TLS enabled (server.crt)")

server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
# Allow the server to restart quickly for testing
server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

server_socket.bind((HOST, PORT))
server_socket.listen(1)

print("Server is waiting for a connection...")

# Wait for clients, one at a time, so a discovery probe does not close the server
shutdown = False
try:
  while True:
    client_socket, client_address = server_socket.accept()
    # Wrap the connection with TLS, so the password and OTP are encrypted
    try:
      client_socket = tls_context.wrap_socket(client_socket, server_side=True)
    except (ssl.SSLError, OSError):
      client_socket.close()
      continue

    # Variable declarations for connection state, user data, and failure counter
    authenticated = False
    password_verified = False
    username = None
    password = None
    connected = True
    got_message = False

    # Main server connection loop
    while connected:
      try:
        data = client_socket.recv(1024)

        if not data:
          # A check that sent nothing, just close it quietly
          if got_message:
            print("Client disconnected unexpectedly")
          break

        # Ignore bytes that are not text, nmap sends binary probes too
        message = data.decode(errors="ignore")
        if not got_message:
          print("Connected by:", client_address)
          got_message = True

        # Safely print received messages, redacting passwords if it's an AUTH command
        if message.startswith("AUTH|"):
          try:
            parts = message.split("|")
            if len(parts) >= 3:
              print(f"Received: AUTH|{parts[1]}|[REDACTED]")
            else:
              print("Received: AUTH|[REDACTED]")
          except Exception:
            print("Received: AUTH|[REDACTED]")
        else:
          print("Received:", message)

        # Enforce command structure - COMMAND|CONTENT
        if "|" not in message:
          client_socket.send("ERROR|Invalid command format".encode())
          continue

        command, content = message.split("|", 1)

        # Handle the AUTH command
        if command == "AUTH":
          username, password = content.split("|", 1)

          # Check if username is empty
          if username == "":
            client_socket.send("ERROR|Username required".encode())
          # Check if password is encrypted/empty
          elif password == "":
            client_socket.send("ERROR|Password required".encode())
          # If not empty proceed to collecting the username and password
          else:
            # Check if the user is locked out before checking the password
            if is_locked_out(username):
              minutes = lockout_minutes_left(username)
              logging.warning(
                  f"Locked out user {username} tried to log in from {client_address}"
              )
              client_socket.send(
                  f"ACCESS_DENIED|Account locked. Try again in {minutes} minutes.".encode()
              )
              connected = False
            else:
              # Check the password, if the username exists
              if username in users:
                password_verification = verify_password(
                    password, users[username]["password_hash"]
                )
              else:
                password_verification = False

              # Handles the password verification steps
              if password_verification == True:
                password_verified = True
                reset_failed_logins(username)
                logging.info(f"Password verified successfully for username: {username}")
                client_socket.send("OTP_REQUIRED".encode())
                # Only print the setup link once, when the secret was just made
                # After that the user already has it in their authenticator
                if auth.totp_secret_new:
                  print(get_provisioning_uri(username, users[username]["totp_secret"]))
                  auth.totp_secret_new = False

              # Track failed attempts and lock the user for 5 minutes at the limit
              else:
                just_locked = record_failed_login(username)
                count = failed_login_count(username)
                if just_locked:
                  logging.error(
                      f"Client {client_address} locked out user {username} after"
                      f" {count} failed attempts."
                  )
                  client_socket.send(
                      "ACCESS_DENIED|Too many failed attempts. Account locked"
                      " for 5 minutes.".encode()
                  )
                  connected = False
                else:
                  logging.warning(
                      f"Failed password attempt for username: {username} (Attempt"
                      f" {count}/{MAX_FAILED_ATTEMPTS})"
                  )
                  client_socket.send("ACCESS_DENIED".encode())

        # Handle the OTP command
        elif command == "OTP":
          # OTP is only accepted after the password has passed
          if not password_verified:
            logging.warning(
                f"OTP attempt before password verification from {client_address}"
            )
            client_socket.send("ERROR|Password verification required first".encode())
          # Check if OTP is empty
          elif content == "":
            client_socket.send("ERROR|OTP is required.".encode())
          # If OTP is not empty proceed to verification steps
          else:
            otp_verification = verify_otp(users[username]["totp_secret"], content)
            if otp_verification == True:
              authenticated = True
              reset_failed_logins(username)
              logging.info(
                  f"User {username} successfully authenticated with MFA and granted"
                  " access."
              )
              client_socket.send("ACCESS_GRANTED".encode())
            # Track failed attempts and lock the user for 5 minutes at the limit
            else:
              just_locked = record_failed_login(username)
              count = failed_login_count(username)
              if just_locked:
                logging.error(
                    f"Client {client_address} locked out user {username} after"
                    f" {count} failed attempts."
                )
                client_socket.send(
                    "ACCESS_DENIED|Too many failed attempts. Account locked"
                    " for 5 minutes.".encode()
                )
                connected = False
              else:
                logging.warning(
                    f"Failed OTP attempt for user: {username} (Attempt"
                    f" {count}/{MAX_FAILED_ATTEMPTS})"
                )
                client_socket.send("ACCESS_DENIED".encode())

        # Handle the EVIDENCE command
        elif command == "EVIDENCE":
          if not authenticated:
            client_socket.send("ERROR|Authentication required first".encode())
          elif "|" not in content:
            client_socket.send("ERROR|Invalid EVIDENCE format".encode())
          else:
            length_text, file_hash = content.split("|", 1)
            try:
              length = int(length_text)
            except ValueError:
              length = 0
            if length <= 0:
              client_socket.send("ERROR|Invalid EVIDENCE format".encode())
            else:
              client_socket.send("READY".encode())
              # Receive exactly length bytes, even if they arrive in pieces
              encrypted = recv_exact(client_socket, length)
              if len(encrypted) < length:
                logging.warning(
                    f"Incomplete evidence transmission from {username}: "
                    f"received {len(encrypted)} of {length} bytes"
                )
                client_socket.send("ERROR|Incomplete transmission".encode())
              else:
                try:
                  decrypted = cipher.decrypt(encrypted)
                  message = decrypted.decode()
                  # Check the hash matches the original evidence
                  new_hash = hashlib.sha256(decrypted).hexdigest()
                  if new_hash != file_hash:
                    logging.warning(
                        f"Integrity check failed for evidence from {username}: "
                        f"expected SHA-256 {file_hash}, got {new_hash}"
                    )
                    client_socket.send("ERROR|Integrity check failed".encode())
                  else:
                    with open("received_manifesto.txt", "w", encoding="utf-8", newline="") as file:
                      file.write(message)
                    logging.info(
                        f"Evidence received and verified from {username}: "
                        f"{len(encrypted)} encrypted bytes, {len(decrypted)} bytes decrypted, "
                        f"saved to received_manifesto.txt, SHA-256 {new_hash}"
                    )
                    client_socket.send(
                        ("OK|Evidence received and verified " + new_hash).encode()
                    )
                except InvalidToken:
                  logging.warning(
                      f"Tampered evidence rejected from {username}: "
                      f"{len(encrypted)} bytes received, decryption failed"
                  )
                  client_socket.send("ERROR|Tampered evidence rejected".encode())

        # End the connection if the EXIT command is received
        elif command == "EXIT":
          client_socket.send("OK|Goodbye".encode())

          connected = False
          shutdown = True

        # Handle unknown commands
        else:
          client_socket.send("ERROR|Unknown command".encode())

      except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, UnicodeDecodeError, ssl.SSLError):
        print("Connection reset by client")
        break

    client_socket.close()
    if shutdown:
      break
except KeyboardInterrupt:
  print("Server stopped")

# Close the server
server_socket.close()

print("Server closed")
