#!/usr/bin/env python3
"""
inferno_recon.py — Automated reconnaissance for Inferno Drainer infrastructure

Given a drainer JS file or a domain, this script:
1. Extracts the proxy PHP endpoint and campaign ID from CORS/script patterns
2. Attempts to fetch the PHP source (checks for misconfiguration)
3. Decodes PHP hex/octal strings if source is recovered
4. Extracts contract addresses, RSA keys, RPC URLs
5. Queries Base chain contracts and decrypts C2 domains
6. Performs WHOIS/DNS on all discovered domains
7. Outputs a structured JSON report

Usage:
    python3 inferno_recon.py --domain connectmodal-web3.org
    python3 inferno_recon.py --php-source c2_config.js
    python3 inferno_recon.py --contract 0x244C9881eA58DdaC4092e79e1723A0d090C9fB32 --key evm_key.pem

Dependencies: requests (pip install requests)
"""

import argparse
import json
import re
import subprocess
import sys
import tempfile
import os
import hashlib
from datetime import datetime, timezone

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False


def decode_php_strings(raw):
    """Decode PHP octal/hex escape sequences in string literals."""
    def decode_one(s):
        result = []
        i = 0
        while i < len(s):
            if s[i] == '\\' and i + 1 < len(s):
                if s[i+1] == 'x' and i + 3 < len(s):
                    try:
                        result.append(chr(int(s[i+2:i+4], 16)))
                        i += 4; continue
                    except ValueError: pass
                elif s[i+1].isdigit():
                    end = i + 2
                    while end < len(s) and end < i + 4 and s[end].isdigit():
                        end += 1
                    try:
                        result.append(chr(int(s[i+1:end], 8)))
                        i = end; continue
                    except ValueError: pass
                elif s[i+1] == 'n': result.append('\n'); i += 2; continue
                elif s[i+1] == 'r': result.append('\r'); i += 2; continue
                elif s[i+1] == 't': result.append('\t'); i += 2; continue
                elif s[i+1] == '\\': result.append('\\'); i += 2; continue
            result.append(s[i])
            i += 1
        return ''.join(result)

    return re.sub(r'"((?:[^"\\]|\\.)*)"',
                  lambda m: '"' + decode_one(m.group(1)) + '"', raw)


def extract_php_iocs(decoded_php):
    """Extract all IOCs from decoded PHP source."""
    iocs = {
        'contracts': {},
        'rpc_urls': [],
        'rsa_keys': [],
        'custom_headers': [],
        'endpoints': [],
        'function_selectors': []
    }

    # Contract addresses
    for m in re.finditer(r'contractAddress(Evm|Sol).*?(0x[0-9a-fA-F]{40})', decoded_php):
        iocs['contracts'][m.group(1)] = m.group(2)

    # RPC URLs
    for m in re.finditer(r'https?://[a-zA-Z0-9._/-]+', decoded_php):
        url = m.group()
        if url not in iocs['rpc_urls']:
            iocs['rpc_urls'].append(url)

    # RSA keys
    keys = re.findall(
        r'-----BEGIN PRIVATE KEY-----(.*?)-----END PRIVATE KEY-----',
        decoded_php, re.DOTALL)
    seen = set()
    for k in keys:
        clean = k.replace('\\xa', '').replace('\n', '').replace('\r', '').replace(' ', '').strip()
        if clean not in seen:
            seen.add(clean)
            full_key = "-----BEGIN PRIVATE KEY-----\n"
            # Reformat to 64-char lines
            for j in range(0, len(clean), 64):
                full_key += clean[j:j+64] + "\n"
            full_key += "-----END PRIVATE KEY-----"
            iocs['rsa_keys'].append(full_key)

    # Function selector
    if 'c2fb26a6' in decoded_php:
        iocs['function_selectors'].append('0xc2fb26a6')

    # Custom headers
    for m in re.finditer(r'x-[a-z]{5,}', decoded_php):
        h = m.group()
        if h not in iocs['custom_headers']:
            iocs['custom_headers'].append(h)

    # Methods
    methods = re.findall(r'(?:public|private)\s+function\s+(\w+)', decoded_php)
    iocs['php_methods'] = methods

    return iocs


def query_contract(contract_addr, rpc_url, selector="0xc2fb26a6", ua=None):
    """Query a Base chain contract via eth_call."""
    if not ua:
        ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"

    payload = {
        "jsonrpc": "2.0",
        "method": "eth_call",
        "params": [{"to": contract_addr, "data": selector}, "latest"],
        "id": 1
    }

    if HAS_REQUESTS:
        r = requests.post(rpc_url, json=payload,
                         headers={"User-Agent": ua}, timeout=15)
        return r.json()
    else:
        cmd = [
            'curl', '-s', '-X', 'POST', rpc_url,
            '-H', 'Content-Type: application/json',
            '-H', f'User-Agent: {ua}',
            '-d', json.dumps(payload)
        ]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return json.loads(result.stdout)


def decrypt_contract_response(hex_result, key_pem):
    """ABI-decode and RSA-decrypt a contract response."""
    # Strip 0x prefix
    hex_data = hex_result
    if hex_data.startswith('0x'):
        hex_data = hex_data[2:]

    # ABI decode: skip first 128 hex chars (64 bytes overhead)
    # Take next 512 hex chars (256 bytes RSA ciphertext)
    if len(hex_data) < 640:
        return None, f"Response too short: {len(hex_data)} hex chars"

    ciphertext_hex = hex_data[128:128+512]
    ciphertext = bytes.fromhex(ciphertext_hex)

    # Write key and ciphertext to temp files
    with tempfile.NamedTemporaryFile(mode='w', suffix='.pem', delete=False) as kf:
        kf.write(key_pem)
        key_file = kf.name

    with tempfile.NamedTemporaryFile(mode='wb', suffix='.bin', delete=False) as ef:
        ef.write(ciphertext)
        enc_file = ef.name

    try:
        # Try PKCS1 padding first (default)
        result = subprocess.run(
            ['openssl', 'pkeyutl', '-decrypt', '-inkey', key_file, '-in', enc_file],
            capture_output=True, timeout=5)

        if result.returncode == 0:
            return result.stdout.decode('utf-8', errors='replace'), None

        # Try OAEP
        result = subprocess.run(
            ['openssl', 'pkeyutl', '-decrypt', '-inkey', key_file, '-in', enc_file, '-pkeyopt', 'rsa_padding_mode:oaep'],
            capture_output=True, timeout=5)

        if result.returncode == 0:
            return result.stdout.decode('utf-8', errors='replace'), None

        return None, f"Decryption failed: {result.stderr.decode()[:200]}"

    finally:
        os.unlink(key_file)
        os.unlink(enc_file)


def fetch_php_source(domain):
    """Attempt to fetch the PHP proxy source via misconfiguration."""
    # Try common Inferno proxy patterns
    paths = [
        "/-yVoxT3H.php?e=ping_proxy",  # health check first
        "/-yVoxT3H.php?s=%2F%40v1%2Fcdn%2Fjs%2Floading.pro.umd.js",
    ]

    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

    results = {}
    for path in paths:
        url = f"https://{domain}{path}"
        try:
            if HAS_REQUESTS:
                r = requests.get(url, headers={"User-Agent": ua,
                    "Referer": f"https://{domain}/"},
                    timeout=15, allow_redirects=False)
                results[path] = {
                    'status': r.status_code,
                    'size': len(r.content),
                    'content_type': r.headers.get('Content-Type', ''),
                    'is_php_source': r.text.startswith('<?php'),
                    'body_preview': r.text[:200]
                }
            else:
                cmd = ['curl', '-s', '-w', '%{http_code}', '-o', '/tmp/fetch_test.bin',
                       '-H', f'User-Agent: {ua}',
                       '-H', f'Referer: https://{domain}/',
                       url]
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
                status = int(result.stdout.strip())
                with open('/tmp/fetch_test.bin', 'rb') as f:
                    body = f.read()
                results[path] = {
                    'status': status,
                    'size': len(body),
                    'is_php_source': body[:5] == b'<?php',
                    'body_preview': body[:200].decode('utf-8', errors='replace')
                }
        except Exception as e:
            results[path] = {'error': str(e)}

    return results


def run_dns_recon(domain):
    """Basic DNS/WHOIS recon on a domain."""
    recon = {}

    # DNS A record
    try:
        result = subprocess.run(['dig', '+short', 'A', domain],
                               capture_output=True, text=True, timeout=10)
        recon['a_records'] = result.stdout.strip().split('\n')
    except: pass

    # DNS NS
    try:
        result = subprocess.run(['dig', '+short', 'NS', domain],
                               capture_output=True, text=True, timeout=10)
        recon['ns_records'] = result.stdout.strip().split('\n')
    except: pass

    # WHOIS (first 20 lines)
    try:
        result = subprocess.run(['whois', domain],
                               capture_output=True, text=True, timeout=15)
        lines = result.stdout.strip().split('\n')[:30]
        recon['whois_summary'] = '\n'.join(lines)
    except: pass

    return recon


def main():
    parser = argparse.ArgumentParser(description='Inferno Drainer Infrastructure Recon')
    parser.add_argument('--domain', help='Phishing domain to investigate')
    parser.add_argument('--php-source', help='Path to recovered PHP source file')
    parser.add_argument('--contract', help='Base chain contract address to query')
    parser.add_argument('--key', help='PEM file with RSA private key for decryption')
    parser.add_argument('--rpc', default='https://base-rpc.publicnode.com',
                       help='RPC endpoint (default: base-rpc.publicnode.com)')
    parser.add_argument('--output', '-o', help='Output JSON report file')
    args = parser.parse_args()

    report = {
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'tool': 'inferno_recon.py',
        'findings': {}
    }

    # Mode 1: Analyze PHP source
    if args.php_source:
        print(f"[*] Analyzing PHP source: {args.php_source}")
        with open(args.php_source, 'r', errors='replace') as f:
            raw = f.read()

        report['findings']['php_hash'] = hashlib.sha256(raw.encode()).hexdigest()
        report['findings']['php_size'] = len(raw)

        decoded = decode_php_strings(raw)
        iocs = extract_php_iocs(decoded)
        report['findings']['iocs'] = iocs

        print(f"[+] Contracts: {json.dumps(iocs['contracts'], indent=2)}")
        print(f"[+] RPC URLs: {iocs['rpc_urls']}")
        print(f"[+] RSA keys found: {len(iocs['rsa_keys'])}")
        print(f"[+] Function selectors: {iocs['function_selectors']}")
        print(f"[+] PHP methods: {iocs['php_methods']}")

        # Auto-query contracts if keys were found
        if iocs['contracts'] and iocs['rsa_keys']:
            print(f"\n[*] Querying contracts on Base chain...")
            c2_domains = {}

            for chain_type, contract in iocs['contracts'].items():
                # Use first key for EVM, second for SOL (if available)
                key_idx = 0 if chain_type == 'Evm' else min(1, len(iocs['rsa_keys'])-1)
                key = iocs['rsa_keys'][key_idx]

                try:
                    resp = query_contract(contract, args.rpc)
                    result_hex = resp.get('result', '')
                    domain, err = decrypt_contract_response(result_hex, key)
                    if domain:
                        c2_domains[chain_type] = domain
                        print(f"[+] {chain_type} C2: {domain}")
                    else:
                        print(f"[-] {chain_type} decryption failed: {err}")
                except Exception as e:
                    print(f"[-] {chain_type} query failed: {e}")

            report['findings']['c2_domains'] = c2_domains

            # DNS recon on discovered C2 domains
            for chain_type, domain in c2_domains.items():
                # Strip https:// and trailing /
                clean = domain.replace('https://', '').replace('http://', '').rstrip('/')
                print(f"\n[*] DNS recon on {clean}...")
                recon = run_dns_recon(clean)
                report['findings'][f'recon_{chain_type}'] = recon
                if recon.get('a_records'):
                    print(f"[+] A records: {recon['a_records']}")

    # Mode 2: Direct contract query
    elif args.contract and args.key:
        print(f"[*] Querying contract: {args.contract}")
        with open(args.key) as f:
            key_pem = f.read()

        resp = query_contract(args.contract, args.rpc)
        result_hex = resp.get('result', '')
        domain, err = decrypt_contract_response(result_hex, key_pem)

        if domain:
            print(f"[+] Decrypted C2: {domain}")
            report['findings']['c2_domain'] = domain

            clean = domain.replace('https://', '').replace('http://', '').rstrip('/')
            print(f"[*] DNS recon on {clean}...")
            recon = run_dns_recon(clean)
            report['findings']['recon'] = recon
            if recon.get('a_records'):
                print(f"[+] A records: {recon['a_records']}")
        else:
            print(f"[-] Decryption failed: {err}")
            report['findings']['error'] = err

    # Mode 3: Domain investigation
    elif args.domain:
        print(f"[*] Investigating domain: {args.domain}")
        print(f"[*] DNS recon...")
        recon = run_dns_recon(args.domain)
        report['findings']['recon'] = recon
        if recon.get('a_records'):
            print(f"[+] A records: {recon['a_records']}")

        print(f"[*] Checking for PHP source leak...")
        fetch_results = fetch_php_source(args.domain)
        report['findings']['fetch_results'] = fetch_results
        for path, result in fetch_results.items():
            if result.get('is_php_source'):
                print(f"[!!!] PHP SOURCE LEAKED at {path} ({result['size']} bytes)")
            elif result.get('status') == 200:
                print(f"[+] {path}: HTTP {result['status']} ({result['size']} bytes)")
            else:
                print(f"[-] {path}: {result.get('status', result.get('error', 'unknown'))}")
    else:
        parser.print_help()
        sys.exit(1)

    # Output
    if args.output:
        with open(args.output, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        print(f"\n[+] Report saved to {args.output}")
    else:
        print(f"\n{json.dumps(report, indent=2, default=str)}")


if __name__ == '__main__':
    main()
