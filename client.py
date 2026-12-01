import socket
import ssl
import sys
from getpass import getpass
from textwrap import dedent

from modules.network_discovery import discover_service, run_network_discovery
from modules.extract_evidence import extract_evidence
from modules.send_evidence import send_evidence

HOST = "127.0.0.1"
PORT = 12345

# Check the evidence server is up before connecting
if not discover_service(HOST, PORT):
    print("Evidence server is unavailable. See discovery.log and try again.")
    sys.exit(1)

client_socket = socket.socket(
    socket.AF_INET,
    socket.SOCK_STREAM
)

# Wrap the socket with TLS, so the password and OTP are encrypted in transit
try:
    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls_context.load_verify_locations("server.crt")
except FileNotFoundError:
    print("Server certificate not found. Start the server first, it makes the certificate.")
    sys.exit(1)

try:
    client_socket = tls_context.wrap_socket(client_socket, server_hostname=HOST)
    client_socket.connect((HOST, PORT))
    print("Connected with TLS:", client_socket.version(), client_socket.cipher()[0])
except ssl.SSLCertVerificationError:
    print("Server certificate not trusted. Start the server first, it makes the certificate.")
    sys.exit(1)
except ssl.SSLError as error:
    print(f"TLS handshake failed: {error}")
    sys.exit(1)
except (ConnectionRefusedError, OSError) as error:
    print(f"Could not connect to {HOST}:{PORT}: {error}")
    print("Evidence server is unavailable. See discovery.log and try again.")
    sys.exit(1)

authenticated = False

try:
    # Username and password authentication loop
    while not authenticated:
        username = input("Enter your username: ")
        password = getpass("Enter your password: ")

        # Format and send AUTH command to server
        auth_message = f"AUTH|{username}|{password}"
        client_socket.send(
            auth_message.encode()
        )

        # Receive server response
        response = client_socket.recv(1024).decode()
        print("Server:", response)

        # If the account is locked, the server closes the connection
        if "Account locked" in response:
            print("Connection closed by server.")
            client_socket.close()
            exit()

        # TOTP authentication loop
        if "OTP_REQUIRED" in response:
            while True:
                client_otp = input("Enter your OTP: ")

                # Format and send OTP command  to server
                otp_message = f"OTP|{client_otp}"
                client_socket.send(
                    otp_message.encode()
                )

                # Receive server response
                response = client_socket.recv(1024).decode()
                print("Server:", response)

                # If the account is locked, the server closes the connection
                if "Account locked" in response:
                    print("Connection closed by server.")
                    client_socket.close()
                    exit()

                # If TOTP is authenticated proceed to next stage
                if "ACCESS_GRANTED" in response:
                    authenticated = True
                    break

    # User interactive menu loop
    while authenticated:
        user_menu = dedent(
            f"""
            =======================================================================
            |                  Security Assessment Tools                          |
            |=====================================================================|
            |                                                                     |
            |                  [1] Network Discovery                              |
            |                  [2] Extract Evidence                               |
            |                  [3] Send Evidence                                  |
            |                  [4] Exit Application                               |
            |                                                                     |
            =======================================================================
            """
        )

        print(user_menu)
        user_selection = input("Select an option (1 - 4): ")

        # Routes menu selections to corresponding modules or commands
        if user_selection == "1":
            run_network_discovery()
        elif user_selection == "2":
            extract_evidence()
        elif user_selection == "3":
            send_evidence(client_socket)
        elif user_selection == "4":
            client_socket.send("EXIT|".encode())
            response = client_socket.recv(1024).decode()
            print("Server:", response)
            break
        else:
            print("Invalid option. Select an option (1 - 4).")
except KeyboardInterrupt:
    print("\nStopped.")


# End the connection
client_socket.close()

print("Disconnected")
