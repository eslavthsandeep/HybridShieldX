# 🔐 Hybrid Cryptosystem (AES + ChaCha20 + Twofish)
A secure multi-layer hybrid encryption system implemented in **C++**, using the **Crypto++** library under **MSYS2 / MinGW64** on Windows.

This project encrypts and decrypts files using a **3-stage cryptographic pipeline**:

1. **AES-128 (CBC Mode)**
2. **ChaCha20 (Stream Cipher XOR)**
3. **Twofish-128 (CBC Mode)**

The encryption output is stored as a **JSON** file encoded using **Base64**, containing:
- Ciphertext  
- AES IV  
- ChaCha20 Nonce  
- Twofish IV  

---

# 📌 **Features**
✔ Multi-layer hybrid encryption  
✔ Secure random key generation  
✔ Uses AES, ChaCha20, Twofish  
✔ JSON + Base64 encoding  
✔ Full file encryption/decryption  
✔ Cross-platform (Windows / Linux)  
✔ Uses Crypto++ (header-only + static library)  

---

# 📁 **Project Structure**
Hybrid-Crypto/
│
├── cryptopp/ # Crypto++ library (built locally)
├── project/
│ ├── hybrid_crypto.cpp # Main hybrid crypto code
│ ├── key.json # Generated keys
│ ├── message.txt # Input file
│ ├── package.json # Encrypted output
│ ├── output.txt # Decrypted file
│
├── README.md # You are reading this file
└── LICENSE



---

# ⚙️ **Prerequisites**
To run this project **you MUST install**:

### ✅ 1. MSYS2 for Windows  
Download and install from:  
👉 https://www.msys2.org/

### After installation, open **MSYS2 MINGW64** and run:
```bash
pacman -Syu
pacman -S mingw-w64-x86_64-toolchain make git

=>🔐 Installing Crypto++ (VERY IMPORTANT)
Step 1 — Download Crypto++ (8.9+ recommended)

Inside MSYS2 terminal:
-------------------------
git clone https://github.com/weidai11/cryptopp.git
cd cryptopp
------------------------
==>Step 2 — Build Crypto++
--------------------
mingw32-make -f GNUmakefile
--------------------
==>Open MSYS2 MINGW64 terminal:
------------------------
cd /c/Users/LENOVO/Desktop/IS-lab/project
--------------------------
g++ hybrid_crypto.cpp -I../cryptopp -L../cryptopp -lcryptopp -o hybrid.exe
--------------------------


===>▶️ How to Run the Program<===
----------
▶ 1. Generate Keys
---------------
./hybrid.exe genkeys key.json
---------
2. Encrypt a File
------------
Make a message file: message.txt
-------------
./hybrid.exe encrypt key.json message.txt package.json
------------
▶ 3. Decrypt the File
------------
./hybrid.exe decrypt key.json package.json output.txt
---------------


then ==>output.txt == message.txt


🧪 Testing
--------------
g++ test_rng.cpp -I../cryptopp -L../cryptopp -lcryptopp -o test_rng.exe
./test_rng.exe
---------------------