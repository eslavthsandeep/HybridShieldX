
#include <iostream>
#include <fstream>
#include <string>
#include <sstream>
#include <iterator>

#include "osrng.h"
#include "hex.h"
#include "base64.h"

#include "aes.h"
#include "filters.h"
#include "modes.h"

#include "chacha.h"
#include "twofish.h"
#include "hmac.h"
#include "sha.h"

#include "secblock.h"

using namespace std;
using namespace CryptoPP; // we'll still qualify byte below when needed

// -----------------------------
// Base64 helpers (binary-safe)
// -----------------------------
static string toBase64FromBytes(const CryptoPP::byte* data, size_t len)
{
    string out;
    Base64Encoder encoder(new StringSink(out), false /*no line breaks*/);
    encoder.Put(data, len);
    encoder.MessageEnd();
    return out;
}

static string toBase64(const string &bin) // binary string
{
    return toBase64FromBytes(reinterpret_cast<const CryptoPP::byte*>(bin.data()), bin.size());
}

static string toBase64(const SecByteBlock &buf)
{
    return toBase64FromBytes(buf.BytePtr(), buf.SizeInBytes());
}

static string fromBase64ToString(const string &b64)
{
    string decoded;
    Base64Decoder decoder(new StringSink(decoded));
    decoder.Put(reinterpret_cast<const CryptoPP::byte*>(b64.data()), b64.size());
    decoder.MessageEnd();
    return decoded;
}

static SecByteBlock fromBase64ToSec(const string &b64)
{
    string decoded = fromBase64ToString(b64);
    if (decoded.empty()) return SecByteBlock();
    return SecByteBlock(reinterpret_cast<const CryptoPP::byte*>(decoded.data()), decoded.size());
}

// -----------------------------
// Tiny JSON extractor (very small, robust enough for our generated JSON)
// -----------------------------
static bool extract_json_field(const string &json, const string &field, string &out)
{
    // look for "field" : "value"
    string needle = "\"" + field + "\"";
    size_t p = json.find(needle);
    if (p == string::npos) return false;

    // find first '"' after the field name (start of value)
    size_t q1 = json.find('"', p + needle.size());
    if (q1 == string::npos) return false;

    // next '"' marks start of value, then end
    size_t q2 = json.find('"', q1 + 1);
    if (q2 == string::npos) return false;

    out = json.substr(q1 + 1, q2 - (q1 + 1));
    return true;
}

// -----------------------------
// Generate keys file
// -----------------------------
void generate_keys(const string &path)
{
    AutoSeededRandomPool rng;

    // k1: 16 bytes (AES-128), k2: 32 (ChaCha key), k3: 16 (Twofish 128), k4: 32 (unused but preserved)
    SecByteBlock k1(16), k2(32), k3(16), k4(32);
    rng.GenerateBlock(k1, k1.size());
    rng.GenerateBlock(k2, k2.size());
    rng.GenerateBlock(k3, k3.size());
    rng.GenerateBlock(k4, k4.size());

    ofstream ofs(path, ios::binary);
    if (!ofs) {
        cerr << "Error: Cannot open '" << path << "' for writing keys.\n";
        return;
    }

    ofs << "{\n";
    ofs << "  \"k1\": \"" << toBase64(k1) << "\",\n";
    ofs << "  \"k2\": \"" << toBase64(k2) << "\",\n";
    ofs << "  \"k3\": \"" << toBase64(k3) << "\",\n";
    ofs << "  \"k4\": \"" << toBase64(k4) << "\"\n";
    ofs << "}\n";
    ofs.close();

    cout << "[+] Wrote keys to: " << path << "\n";
}

// -----------------------------
// AES-CBC helpers (binary-safe)
// -----------------------------
static string aes_cbc_encrypt(const SecByteBlock &key, const SecByteBlock &iv, const string &plain)
{
    string out;
    CBC_Mode<AES>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv); // key.size() in bytes

    StringSource ss(reinterpret_cast<const unsigned char*>(plain.data()), plain.size(), true,
                    new StreamTransformationFilter(enc, new StringSink(out)));
    return out;
}

static string aes_cbc_decrypt(const SecByteBlock &key, const SecByteBlock &iv, const string &cipher)
{
    string out;
    CBC_Mode<AES>::Decryption dec;
    dec.SetKeyWithIV(key, key.size(), iv);

    StringSource ss(reinterpret_cast<const unsigned char*>(cipher.data()), cipher.size(), true,
                    new StreamTransformationFilter(dec, new StringSink(out)));
    return out;
}

// -----------------------------
// ChaCha stream (binary-safe)
// -----------------------------
static string chacha_stream_xor(const SecByteBlock &key, const SecByteBlock &nonce, const string &input)
{
    string out;
    ChaCha::Encryption ch;
    // Validate sizes: ChaCha expects 8 or 12 byte IV depending on version; Crypto++ ChaCha uses 8 bytes (legacy)
    if (nonce.size() != 8 && nonce.size() != 12) {
        throw runtime_error("ChaCha nonce length must be 8 or 12 bytes");
    }
    ch.SetKeyWithIV(key, key.size(), nonce, nonce.size());

    StringSource ss(reinterpret_cast<const unsigned char*>(input.data()), input.size(), true,
                    new StreamTransformationFilter(ch, new StringSink(out)));
    return out;
}

// -----------------------------
// Twofish-CBC helpers
// -----------------------------
static string twofish_cbc_encrypt(const SecByteBlock &key, const SecByteBlock &iv, const string &plain)
{
    string out;
    CBC_Mode<Twofish>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv);

    StringSource ss(reinterpret_cast<const unsigned char*>(plain.data()), plain.size(), true,
                    new StreamTransformationFilter(enc, new StringSink(out)));
    return out;
}

static string twofish_cbc_decrypt(const SecByteBlock &key, const SecByteBlock &iv, const string &cipher)
{
    string out;
    CBC_Mode<Twofish>::Decryption dec;
    dec.SetKeyWithIV(key, key.size(), iv);

    StringSource ss(reinterpret_cast<const unsigned char*>(cipher.data()), cipher.size(), true,
                    new StreamTransformationFilter(dec, new StringSink(out)));
    return out;
}

// -----------------------------
// Hybrid encrypt: AES -> ChaCha -> Twofish
// -----------------------------
void hybrid_encrypt(const string &keys_file, const string &input_file, const string &output_pkg)
{
    // read keys JSON
    ifstream kifs(keys_file, ios::binary);
    if (!kifs) { cerr << "Error: cannot open keys file: " << keys_file << "\n"; return; }
    string keys_json((istreambuf_iterator<char>(kifs)), istreambuf_iterator<char>());
    kifs.close();

    string k1_b64, k2_b64, k3_b64, k4_b64;
    if (!extract_json_field(keys_json, "k1", k1_b64) ||
        !extract_json_field(keys_json, "k2", k2_b64) ||
        !extract_json_field(keys_json, "k3", k3_b64) ||
        !extract_json_field(keys_json, "k4", k4_b64))
    {
        cerr << "Error: keys JSON missing fields.\n";
        return;
    }

    SecByteBlock k1 = fromBase64ToSec(k1_b64);
    SecByteBlock k2 = fromBase64ToSec(k2_b64);
    SecByteBlock k3 = fromBase64ToSec(k3_b64);
    // k4 left unused but loaded for completeness:
    SecByteBlock k4 = fromBase64ToSec(k4_b64);

    if (k1.size() == 0 || k2.size() == 0 || k3.size() == 0) {
        cerr << "Error: one or more keys decode to zero length.\n";
        return;
    }

    // read input file (binary)
    ifstream ifs(input_file, ios::binary);
    if (!ifs) { cerr << "Error: cannot open input file: " << input_file << "\n"; return; }
    string plain((istreambuf_iterator<char>(ifs)), istreambuf_iterator<char>());
    ifs.close();

    AutoSeededRandomPool rng;
    SecByteBlock iv1(16), nonce(8), iv2(16); // standard sizes
    rng.GenerateBlock(iv1, iv1.size());
    rng.GenerateBlock(nonce, nonce.size());
    rng.GenerateBlock(iv2, iv2.size());

    // pipeline
    string s1 = aes_cbc_encrypt(k1, iv1, plain);            // AES-CBC
    string s2 = chacha_stream_xor(k2, nonce, s1);           // ChaCha stream
    string s3 = twofish_cbc_encrypt(k3, iv2, s2);           // Twofish-CBC

    // write package (JSON with Base64)
    ofstream ofs(output_pkg, ios::binary);
    if (!ofs) { cerr << "Error: cannot open output package path: " << output_pkg << "\n"; return; }

    ofs << "{\n";
    ofs << "  \"cipher\": \"" << toBase64(s3) << "\",\n";
    ofs << "  \"iv_aes\": \"" << toBase64(iv1) << "\",\n";
    ofs << "  \"nonce\": \"" << toBase64(nonce) << "\",\n";
    ofs << "  \"iv_twofish\": \"" << toBase64(iv2) << "\"\n";
    ofs << "}\n";
    ofs.close();

    cout << "[+] Encryption pipeline finished; package written: " << output_pkg << "\n";
}

// -----------------------------
// Hybrid decrypt: reverse pipeline
// -----------------------------
void hybrid_decrypt(const string &keys_file, const string &package_file, const string &output_file)
{
    // read keys JSON
    ifstream kifs(keys_file, ios::binary);
    if (!kifs) { cerr << "Error: cannot open keys file: " << keys_file << "\n"; return; }
    string keys_json((istreambuf_iterator<char>(kifs)), istreambuf_iterator<char>());
    kifs.close();

    string k1_b64, k2_b64, k3_b64, k4_b64;
    if (!extract_json_field(keys_json, "k1", k1_b64) ||
        !extract_json_field(keys_json, "k2", k2_b64) ||
        !extract_json_field(keys_json, "k3", k3_b64) ||
        !extract_json_field(keys_json, "k4", k4_b64))
    {
        cerr << "Error: keys JSON missing fields.\n";
        return;
    }

    SecByteBlock k1 = fromBase64ToSec(k1_b64);
    SecByteBlock k2 = fromBase64ToSec(k2_b64);
    SecByteBlock k3 = fromBase64ToSec(k3_b64);

    if (k1.size() == 0 || k2.size() == 0 || k3.size() == 0) {
        cerr << "Error: one or more keys decode to zero length.\n";
        return;
    }

    // read package
    ifstream pifs(package_file, ios::binary);
    if (!pifs) { cerr << "Error: cannot open package file: " << package_file << "\n"; return; }
    string pkg_json((istreambuf_iterator<char>(pifs)), istreambuf_iterator<char>());
    pifs.close();

    string cipher_b64, iv1_b64, nonce_b64, iv2_b64;
    if (!extract_json_field(pkg_json, "cipher", cipher_b64) ||
        !extract_json_field(pkg_json, "iv_aes", iv1_b64) ||
        !extract_json_field(pkg_json, "nonce", nonce_b64) ||
        !extract_json_field(pkg_json, "iv_twofish", iv2_b64))
    {
        cerr << "Error: package JSON missing fields.\n";
        return;
    }

    string cipher = fromBase64ToString(cipher_b64);
    SecByteBlock iv1 = fromBase64ToSec(iv1_b64);
    SecByteBlock nonce = fromBase64ToSec(nonce_b64);
    SecByteBlock iv2 = fromBase64ToSec(iv2_b64);

    if (iv1.size() == 0 || nonce.size() == 0 || iv2.size() == 0) {
        cerr << "Error: one or more IV/nonce decode to zero length.\n";
        return;
    }

    // reverse pipeline
    string s2 = twofish_cbc_decrypt(k3, iv2, cipher);
    string s1 = chacha_stream_xor(k2, nonce, s2); // same function (symmetric)
    string plain = aes_cbc_decrypt(k1, iv1, s1);

    ofstream ofs(output_file, ios::binary);
    if (!ofs) { cerr << "Error: cannot open output path: " << output_file << "\n"; return; }
    ofs.write(plain.data(), plain.size());
    ofs.close();

    cout << "[+] Decryption finished; output written: " << output_file << "\n";
}

// -----------------------------
// main - CLI
// -----------------------------
int main(int argc, char** argv)
{
    if (argc < 2) {
        cout << "Usage:\n"
             << "  " << argv[0] << " genkeys keys.json\n"
             << "  " << argv[0] << " encrypt keys.json input.bin package.json\n"
             << "  " << argv[0] << " decrypt keys.json package.json output.bin\n";
        return 1;
    }

    string cmd = argv[1];

    try {
        if (cmd == "genkeys") {
            if (argc != 3) { cerr << "Usage: genkeys keys.json\n"; return 1; }
            generate_keys(argv[2]);
        }
        else if (cmd == "encrypt") {
            if (argc != 5) { cerr << "Usage: encrypt keys.json input.bin package.json\n"; return 1; }
            hybrid_encrypt(argv[2], argv[3], argv[4]);
        }
        else if (cmd == "decrypt") {
            if (argc != 5) { cerr << "Usage: decrypt keys.json package.json output.bin\n"; return 1; }
            hybrid_decrypt(argv[2], argv[3], argv[4]);
        }
        else {
            cerr << "Unknown command: " << cmd << "\n";
            return 1;
        }
    } catch (const exception &ex) {
        cerr << "Exception: " << ex.what() << "\n";
        return 1;
    }

    return 0;
}
