
# Universal Bitcoin Wallet Reader (Forensic Tool)

A powerful, standalone C++ tool designed to parse, analyze, and decrypt Bitcoin Core `wallet.dat` files (Berkeley DB format).

This tool performs a forensic analysis of the wallet file, extracting metadata, timestamps, derivation paths, and keys. It supports both unencrypted and encrypted wallets (if the password is provided) and generates Hashcat-compatible hashes for password recovery.
Support https://bitcointalk.org/index.php?topic=5571721.msg66302317#msg66302317
## 🚀 Features

* **Berkeley DB Parsing:** Native reading of `wallet.dat` structures (BTree).
* **Decryption:**
* Detects and decrypts the **Master Key** (`mkey`) using AES-256-CBC.
* Decrypts individual **Private Keys** (`ckey`) to WIF (Wallet Import Format).


* **Metadata Extraction:**
* **Creation Dates:** Extracts creation timestamps from both `keymeta` and `pool` entries to accurately date keys (resolves "Unknown" dates).
* **HD Paths:** Extracts Hierarchical Deterministic derivation paths (e.g., `m/0'/0'/1`).
* **Versions:** Decodes Bitcoin Core client versions (e.g., `60000` -> `v0.6.0`).


* **Key Pool Analysis:** Analyzes the look-ahead key pool (`pool` entries) to recover pre-generated addresses and their timestamps.
* **Purpose Extraction:** Identifies key purposes (BIP43/BIP44 metadata).
* **Password Recovery Aid:** Automatically extracts the Master Key hash in a format compatible with **Hashcat** (`$bitcoin$...`) for brute-force attacks.

## 🛠️ Prerequisites

To build this project, you need the following dependencies:

1. **C++ Compiler:** MSVC (Visual Studio) recommended for Windows.
2. **OpenSSL:** Headers and Libraries (`libcrypto`).
3. **Berkeley DB 4.8:** The standard version used by Bitcoin Core (`libdb48.lib`).

## 📦 Installation & Build

### Windows (Visual Studio)

1. Clone this repository.
2. Open the solution in Visual Studio.
3. Ensure you have **OpenSSL** and **Berkeley DB** installed (e.g., via `vcpkg`):
```powershell
vcpkg install openssl:x64-windows
vcpkg install berkeleydb:x64-windows

```


4. Link the libraries in your project settings:
* `libcrypto.lib`
* `libdb48.lib`


5. Add `_CRT_SECURE_NO_WARNINGS` to Preprocessor Definitions to avoid C4996 errors.
6. Build the solution (Release/x64).

## 💻 Usage

Run the executable from the command line. You can pass the wallet file path as an argument, or it defaults to `wallet.dat`.

```bash
WalletReader.exe <path_to_wallet.dat>

```

### Example

```bash
C:\Recovery> WalletReader.exe wallet.dat
--- UNIVERSAL FORENSIC READER (V29.0) ---
Target: wallet.dat
Enter Wallet Password: mysecretpassword
...
you must have wallet.dat on folder Recovery not mywallet.dat must be wallet.dat!!!
```

## 📄 Output

The tool generates two files:

1. **`wallet.dat_dump.txt`**: The full forensic report.
2. **`wallet.dat_hashcat.txt`**: The extraction string for Hashcat (if the wallet is encrypted).

### Dump Output Sample

```text
ENTRY #94 | Type: ckey
  [ENCRYPTED KEY]
  -> Address: 1PWLMxKaMXp8bXEtKgkFprKjahseemAJ75
  -> Created: 2013-04-25 00:22:25
  -> Path:    m/0'/0'/5
  -> PubKey:  02da5783b724e68c82c6779c7716a8685d7913a19c4b8df4e6a4bd6b466b830a9b
  -> EncPriv: 3b8cca935b...
  -> [WIF]:   KxZd... (Only if password is correct)

ENTRY #210 | Type: pool
  [KEY POOL]
  -> Index:   1
  -> Date:    2013-04-25 00:22:25
  -> Address: 1PWLMxKaMXp8bXEtKgkFprKjahseemAJ75

```

## 🔧 Technical Details

* **Two-Pass System:**
* **Pass 1:** Scans the entire database to gather metadata (`keymeta`), pool dates (`pool`), and the Master Key (`mkey`). It synchronizes timestamps and paths in memory.
* **Pass 2:** Iterates through the database again to decrypt keys (`ckey`) and output the full synchronized report.


* **Version Decoding:** Converts Little Endian integers to Bitcoin Core version strings.

## ⚠️ Disclaimer

This tool is intended for **educational purposes, forensic analysis, and legitimate data recovery** (e.g., recovering your own old wallets).

* Do not use this tool on wallets you do not own.
* The author is not responsible for any lost funds or data corruption. Always work on a **copy** of your wallet file.

## 📜 License

MIT License. Feel free to modify and distribute.
