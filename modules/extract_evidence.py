import hashlib
import os
import time
import stepic
from PIL import Image


# Function to calculate the SHA-256 hash of a file
def sha256_file(path):
    with open(path, "rb") as file:
        return hashlib.sha256(file.read()).hexdigest()


# Function to extract the hidden message from evidence.png
def extract_evidence(image_path="evidence.png", output_path="architect_manifesto.txt"):
    # Remove any old output first, so a failed extraction does not leave
    if os.path.exists(output_path):
        os.remove(output_path)

    print(f"Extracting evidence from {image_path}...")
    time.sleep(0.5)

    # Hash the image before extraction, to prove it was not changed
    try:
        before_hash = sha256_file(image_path)
    except FileNotFoundError:
        print(f"Evidence file not found: {image_path}")
        return False

    # Show the image details
    file_size = os.path.getsize(image_path)
    with Image.open(image_path) as img:
        width, height = img.size
        mode = img.mode
    print(f"Image size: {file_size} bytes, {width}x{height} {mode}")
    print(f"Image SHA-256: {before_hash}")
    time.sleep(0.5)

    # Decode the hidden message with Stepic, as in Lab 7 Part 4
    print("Decoding hidden message with Stepic...")
    time.sleep(0.5)
    try:
        with Image.open(image_path) as img:
            recovered = stepic.decode(img)
            if isinstance(recovered, bytes):
                message = recovered.decode("utf-8")
            else:
                message = recovered
    except Exception:
        print("No valid evidence found in this image.")
        return False

    # Check the message is complete, using the signature from the exam
    if not message or "The Architect" not in message:
        print("No valid evidence found in this image.")
        return False

    print(f"Recovered message ({len(message)} characters):")
    print(message)
    time.sleep(0.5)

    # Save the recovered message, exactly as decoded
    with open(output_path, "w", encoding="utf-8", newline="") as file:
        file.write(message)

    # Hash the image again, to prove extraction did not change it
    after_hash = sha256_file(image_path)
    if before_hash != after_hash:
        print("Warning: evidence image changed during extraction.")
        return False
    print(f"Image SHA-256 after extraction: {after_hash} (unchanged)")
    print(f"Saved to {output_path} ({len(message)} bytes)")
    return True
