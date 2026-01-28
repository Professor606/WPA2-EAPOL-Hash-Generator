#!/usr/bin/env python3
"""
WPA2 EAPOL Hash Generator (Synthetic)
Creates valid hc22000 Type 02 (EAPOL) hash for Hashcat testing.
"""

import hashlib
import hmac
import os
import struct
from binascii import hexlify, unhexlify

def pbkdf2_sha1(password, ssid, iterations=4096, dklen=32):
    """Generate PMK using PBKDF2-SHA1"""
    return hashlib.pbkdf2_hmac('sha1', password.encode(), ssid.encode(), iterations, dklen)

def custom_prf_512(key, label, data):
    """
    Pseudo-Random Function (PRF-512) for WPA2
    Used to generate PTK from PMK
    """
    R = b''
    # WPA2 uses "Pairwise key expansion" (22 bytes) + null (1) + data + counter (1)
    prefix = label + b'\x00' + data

    # Loop to generate enough bytes (usually 64 or 48)
    # We need at least 16 bytes for KCK, but standard generates 64
    for i in range(4):
        R += hmac.new(key, prefix + bytes([i]), hashlib.sha1).digest()
    return R

def calculate_ptk(pmk, ap_mac, cli_mac, anonce, snonce):
    """
    Derive PTK (Pairwise Transient Key)
    PTK = PRF-512(PMK, "Pairwise key expansion", MinMax(MACs) || MinMax(Nonces))
    """
    # Sort MACs and Nonces (Lexicographically)
    macs = sorted([ap_mac, cli_mac])
    nonces = sorted([anonce, snonce])

    data = b''.join(macs) + b''.join(nonces)

    # Generate PTK
    ptk = custom_prf_512(pmk, b"Pairwise key expansion", data)

    # Extract KCK (Key Confirmation Key) - First 16 bytes
    kck = ptk[0:16]
    return kck

def create_eapol_frame(snonce):
    """
    Construct a valid raw EAPOL frame (Message 2 of 4)
    Structure:
      Header (4) | Type (1) | Info (2) | Key Len (2) | Replay (8) |
      Nonce (32) | IV (16) | RSC (8) | ID (8) | MIC (16) | Data Len (2) | Data (0)
    """
    # EAPOL Header: Version 1, Type 3 (Key), Length 95 (0x5f)
    # 95 bytes = Body length (Calculated below)
    header = unhexlify("0103005f")

    # Key Descriptor Body
    desc_type = b'\x02'          # WPA2
    key_info  = unhexlify("010a") # HMAC-SHA1 (Bit 3 set, Bit 0-2=2)
    key_len   = b'\x00\x00'      # TKIP/CCMP key length (0 for Msg2 usually)
    replay    = b'\x00'*7 + b'\x01' # Replay Counter 1
    key_nonce = snonce           # The Client Nonce (SNonce)
    key_iv    = b'\x00'*16
    key_rsc   = b'\x00'*8
    key_id    = b'\x00'*8
    mic       = b'\x00'*16       # Zeroed for calculation
    data_len  = b'\x00\x00'      # No extra key data

    # Construct body
    body = desc_type + key_info + key_len + replay + key_nonce + \
           key_iv + key_rsc + key_id + mic + data_len

    return header + body

def generate_hc22000_02(ssid, password, ap_mac_hex, cli_mac_hex):
    """
    Main logic to generate WPA*02 hash
    """
    print(f"\n[*] Configuration:")
    print(f"    SSID: {ssid}")
    print(f"    Pass: {password}")

    # 1. Convert Inputs
    ap_mac = unhexlify(ap_mac_hex)
    cli_mac = unhexlify(cli_mac_hex)

    # 2. Generate Random Nonces (32 bytes each)
    # Using fixed bytes here for reproducibility, in real life use os.urandom(32)
    # anonce = os.urandom(32)
    # snonce = os.urandom(32)
    anonce = unhexlify("561815e0306c26c6460ab0e2d45b4d64bfbaeedadf3bf0a3998c34d3e7399eeb")
    snonce = unhexlify("3c17105e3168ca45f2ff68f20000000000000000000000000000000000000000")

    print(f"\n[1] Calculating PMK...")
    pmk = pbkdf2_sha1(password, ssid)
    print(f"    PMK: {hexlify(pmk).decode()}")

    print(f"\n[2] Deriving PTK and KCK...")
    kck = calculate_ptk(pmk, ap_mac, cli_mac, anonce, snonce)
    print(f"    KCK: {hexlify(kck).decode()}")

    print(f"\n[3] Constructing EAPOL Frame...")
    eapol_frame = create_eapol_frame(snonce)

    # 3. Calculate MIC
    # HMAC-SHA1 over the EAPOL frame (with MIC field zeroed) using KCK
    print(f"\n[4] Calculating MIC (HMAC-SHA1)...")
    mic = hmac.new(kck, eapol_frame, hashlib.sha1).digest()[:16]
    mic_hex = hexlify(mic).decode()
    print(f"    MIC: {mic_hex}")

    # 4. Format Output Line
    # WPA*02*MIC*AP_MAC*CLIENT_MAC*ESSID*ANONCE*EAPOL*MESSAGE_PAIR
    essid_hex = hexlify(ssid.encode()).decode()
    anonce_hex = hexlify(anonce).decode()
    eapol_hex = hexlify(eapol_frame).decode()

    # MESSAGE_PAIR '02' indicates AP (0) -> Client (2) direction / EAPOL M2
    hash_line = f"WPA*02*{mic_hex}*{ap_mac_hex}*{cli_mac_hex}*{essid_hex}*{anonce_hex}*{eapol_hex}*02"

    return hash_line

import sys
import re

def get_valid_mac(prompt, default_mac):
    """Get valid MAC address from user input"""
    while True:
        mac_input = input(f"{prompt} (Default: {default_mac}): ").strip()
        if not mac_input:
            return default_mac
        
        # Remove colons/dashes/dots to clean input
        clean_mac = re.sub(r'[:-]', '', mac_input)
        
        # Validate hex and length
        if len(clean_mac) == 12:
            try:
                # Check if it's valid hex
                int(clean_mac, 16)
                return clean_mac
            except ValueError:
                pass
        
        print("[-] Invalid MAC address format. Please enter 12 hex characters (e.g., AABBCCDDEEFF).")

def main():
    print("=" * 80)
    print("WPA2 EAPOL Hash Generator (hc22000 Type 02)")
    print("=" * 80)

    # -- CONFIGURATION --
    print("\n[?] Configuration Input (Press Enter to use defaults):")
    
    ssid_input = input("    SSID (Default: WiFi): ").strip()
    SSID = ssid_input if ssid_input else "WiFi"
    
    PASSWORD = input("    Password (required): ").strip()
    while not PASSWORD:
         print("[-] Password is required.")
         PASSWORD = input("    Password (required): ").strip()

    AP_MAC = get_valid_mac("    AP MAC", "3c17105e3168")
    CLIENT_MAC = get_valid_mac("    Client MAC", "ca45f2ff68f2")

    # Generate
    try:
        hash_line = generate_hc22000_02(SSID, PASSWORD, AP_MAC, CLIENT_MAC)
    except Exception as e:
        print(f"\n[!] Error generating hash: {e}")
        return

    print(f"\n[5] Generated Hash Line:")
    print(hash_line)

    # Write Hash File
    filename = "wifi.hc22000"
    try:
        with open(filename, "w") as f:
            f.write(hash_line)
        print(f"\n[+] Saved to: {filename}")
    except IOError as e:
        print(f"[!] Error writing hash file: {e}")

    # Write Password File
    try:
        with open("pass.txt", "w") as f:
            f.write(f"{PASSWORD}\n")
        print(f"[+] Saved to: pass.txt")
    except IOError as e:
         print(f"[!] Error writing password file: {e}")

    print("\n" + "=" * 80)
    print("TEST COMMAND:")
    print(f"hashcat -m 22000 -a 0 {filename} pass.txt")
    print("=" * 80)

if __name__ == "__main__":
    main()
