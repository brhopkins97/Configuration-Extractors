import sys

# Tested Alphabet = "pB1Q5ZyneCb6sR03u2OxfK8vVMkEaow-ciSDYIUmlF4hq9XLPJNzThGGr.WtdA7j"
# Tested Sample = "c39ecc7d9f1e225a37304345731fffe72cdb95b21aeb06aa6022f6d338777012"
CUSTOM_ALPHABET = "ALPHABET GOES HERE"
MODULUS = 64
INITIAL_ROLLING_KEY = 0x0B

class ANSI:
    BOLD = '\033[1m'
    RESET = '\033[0m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'

class ANSI:
    BOLD = '\033[1m'
    RESET = '\033[0m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'

def print_banner():
    print(
        f"{ANSI.YELLOW}{ANSI.BOLD}"
        r"""
  _________                  .__                  _____          __  .__  ___________            
 /   _____/ ____  ___________|__| ____    ____   /     \ _____ _/  |_|  |_\__    ___/___ _____   
 \_____  \_/ ___\/  _ \_  __ \  |/    \  / ___\ /  \ /  \\__  \\   __\  |  \|    |_/ __ \\__  \  
 /        \  \__(  <_> )  | \/  |   |  \/ /_/  >    Y    \/ __ \|  | |   Y  \    |\  ___/ / __ \_
/_______  /\___  >____/|__|  |__|___|  /\___  /\____|__  (____  /__| |___|  /____| \___  >____  /
        \/     \/                    \//_____/         \/     \/          \/           \/     \/ |
"""
        f"{ANSI.RESET}{ANSI.CYAN}" 
        "            Lazarus ScoringMathTea decryptor for custom rolling substitution cipher (v1)\n"
        "                                     Author: "
        f"{ANSI.RED}{ANSI.BOLD}Ben Hopkins{ANSI.RESET}{ANSI.CYAN}\n"
        "\n"
        f"{ANSI.BOLD}{ANSI.WHITE}============================================================================================================={ANSI.RESET}\n"
               
        f"{ANSI.CYAN}{ANSI.BOLD}Note:{ANSI.RESET}{ANSI.CYAN} Extract the "
        "strings from the binary using "
	f"{ANSI.RED}{ANSI.BOLD}strings.exe{ANSI.RESET}{ANSI.CYAN} or "
        f"{ANSI.RED}{ANSI.BOLD}floss.exe{ANSI.RESET}{ANSI.CYAN} and input them in "
	f"{ANSI.YELLOW}{ANSI.BOLD}encrypted_strings{ANSI.RESET}{ANSI.CYAN}. \n"
        
        "v2 of the script will automate this.\n"
        f"{ANSI.BOLD}{ANSI.WHITE}============================================================================================================={ANSI.RESET}"
  
  )

def decode_lazarus_string_final(encrypted_string_raw: str) -> str:

    encrypted_string = "".join(c for c in encrypted_string_raw.strip() if c in CUSTOM_ALPHABET)

    rolling_key = INITIAL_ROLLING_KEY
    decrypted_chars = []

    for encrypted_char in encrypted_string:

        try:
            encrypted_index = CUSTOM_ALPHABET.index(encrypted_char)
        except ValueError:
            return f"[DECRYPTION FAILED: Character '{encrypted_char}' not in alphabet.]"

        decrypted_index = (encrypted_index - rolling_key) % MODULUS

        decrypted_char = CUSTOM_ALPHABET[decrypted_index]
        decrypted_chars.append(decrypted_char)

        decrypted_char_ascii = ord(decrypted_char)
        rolling_key = (rolling_key + decrypted_char_ascii) % MODULUS

    return "".join(decrypted_chars)


def main():

    encrypted_strings = [
        "FIRST-STRING",
        "LAST-STRING"
    ]

    print_banner()

    max_len = max(len(s) for s in encrypted_strings) if encrypted_strings else 0
    padding_width = max(max_len + 5, 20)

    for enc_str in encrypted_strings:
        dec_str = decode_lazarus_string_final(enc_str)
        print(f"ENCRYPTED: {enc_str: <{padding_width}} -> DECRYPTED: {dec_str}")

    print(f"\n[{ANSI.GREEN}✓{ANSI.RESET}] Finished decoding strings.")
    sys.exit(0)

if __name__ == "__main__":
    main()
