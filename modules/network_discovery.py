import socket
import ssl
import nmap
import time

# function to prompt and validate port numbers between 1 and 65536
def get_valid_port(prompt):
    while True:
        try:
            port = int(input(prompt))
            if 1 <= port <= 65535:
                return port
            print("Invalid value: port out of range (1 - 65535)")
        except ValueError:
            print("Invalid - input a valid number")

# Write one line to discovery.log, with a timestamp
def log_finding(line):
    stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
    with open("discovery.log", "a") as log_file:
        log_file.write(f"{stamp} - {line}\n")

# Main network discovery execution function
def run_network_discovery():
    # Target host input validation loop
    while True:
        target = input("Enter target host: ")
        try:
            target_ip = socket.gethostbyname(target)
            break
        except socket.gaierror:
            print("Invalid hostname or IP address")

    # Get start port
    start_port = get_valid_port("Enter start port: ")

    # Get end port
    while True:
        end_port = get_valid_port("Enter end port: ")
        if end_port > start_port:
            break
        print("Invalid entry, end port cannot be less than or equal to start port")

    # Record that a scan ran, and what it covered
    log_finding(f"Scan of {target_ip} ports {start_port}-{end_port}, nmap -sV")

    # Run Nmap scan on target host and port range, with version detection
    print(f"Scanning {target_ip}...\n")
    try:
        scanner = nmap.PortScanner()
        scanner.scan(
            target_ip,
            f"{start_port}-{end_port}",
            arguments="-sV"
            )
    except Exception as error:
        print(f"nmap scan failed: {error}")
        print("nmap is not installed, or the scan could not run.")
        log_finding(f"Scan of {target_ip} ports {start_port}-{end_port} failed: {str(error)[:100]}")
        print("\nScan complete. Returning to menu...")
        return

    # Table header
    print("PORT\t\tSTATE\t\tSERVICE\t\tVERSION")

    # Access the port data in the dictionary and print results
    found = False
    if target_ip in scanner.all_hosts() and scanner[target_ip].get("tcp"):
        for port, data in scanner[target_ip]["tcp"].items():
            found = True
            # Label service as unknown if data is empty
            if data["name"] == '':
                service = "unknown"
            else:
                service = data["name"]

            # Get version info if nmap found it
            version = data.get("product", "") + " " + data.get("version", "")
            version = version.strip()
            # Show N/A when nmap could not tell us a version
            if version == "":
                version = "N/A"

            print(f"{port}\t\t{data["state"]}\t\t{service}\t\t{version}")

            # Save the result to discovery.log
            log_finding(f"{target_ip}:{port} {data["state"]} {service} {version}")

    if not found:
        print("No open ports found in this range.")
        log_finding(f"{target_ip} ports {start_port}-{end_port}: no open ports found")

    print("\nScan complete. Returning to menu...")


# Function to check if the evidence server is up, no user input
def discover_service(host="127.0.0.1", port=12345):
    # Resolve the host first
    try:
        target_ip = socket.gethostbyname(host)
    except socket.gaierror:
        print("Invalid hostname or IP address")
        return False

    # Try a TLS handshake first, so the log records the service and version
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations("server.crt")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(2)
        ss = ctx.wrap_socket(s, server_hostname=target_ip)
        ss.connect((target_ip, port))
        version = ss.version()
        ss.close()
        print(f"{port}\t\topen\t\ttls\t\t{version}")
        log_finding(f"{target_ip}:{port} open tls {version}")
        return True
    except (ssl.SSLError, FileNotFoundError, OSError):
        pass

    # Plain socket check as a fallback, when TLS is not available
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        if s.connect_ex((target_ip, port)) == 0:
            print(f"{port}\t\topen\t\tunknown")
            log_finding(f"{target_ip}:{port} open unknown (socket check only)")
            return True
        else:
            print(f"{port}\t\tclosed\t\tunknown")
            log_finding(f"{target_ip}:{port} closed unknown (socket check only)")
            return False
    finally:
        s.close()
