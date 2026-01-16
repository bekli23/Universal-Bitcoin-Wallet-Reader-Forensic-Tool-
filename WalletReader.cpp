#define _CRT_SECURE_NO_WARNINGS

#include <iostream>
#include <fstream>
#include <vector>
#include <iomanip>
#include <sstream>
#include <string>
#include <cstring>
#include <algorithm>
#include <cmath>
#include <map> 
#include <ctime>
#include <cstdint>
#include <db_cxx.h>

// --- OPENSSL INCLUDES ---
#include <openssl/evp.h>
#include <openssl/aes.h>
#include <openssl/sha.h>
#include <openssl/ripemd.h>
#include <openssl/hmac.h>
#include <openssl/err.h>

#pragma comment(lib, "libcrypto.lib")
#pragma comment(lib, "libdb48.lib")

typedef unsigned char byte;
typedef unsigned int  uint32;
typedef int           int32;
typedef long long     int64;
typedef unsigned long long uint64;

// =============================================================
// GLOBAL VARIABLES
// =============================================================
std::vector<byte> GLOBAL_MASTER_KEY; 
std::string GLOBAL_PASSWORD = "";    
bool MKEY_FOUND_IN_PASS1 = false;

struct KeyMetadata {
    std::string path;
    std::string creationDate;
    int64 rawTime;
};
std::map<std::string, KeyMetadata> GLOBAL_META;

// =============================================================
// HELPERS
// =============================================================

std::string toHex(const std::vector<byte>& data) {
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    for (byte c : data) ss << std::setw(2) << (int)c;
    return ss.str();
}

std::string UnixTimeToStr(int64_t timestamp) {
    if (timestamp <= 0) return "Unknown";
    if (timestamp < 1230768000) return "Legacy/Pre-2009"; 
    
    time_t rawtime = (time_t)timestamp;
    struct tm* timeinfo;
    char buffer[80];
    timeinfo = localtime(&rawtime); 
    if (timeinfo != nullptr) {
        strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", timeinfo);
        return std::string(buffer);
    }
    return "Invalid Time";
}

std::string VersionToString(uint32 v) {
    std::stringstream ss;
    int major, minor, patch;
    
    if (v >= 1000000) {
        major = v / 1000000;
        minor = (v / 10000) % 100;
        patch = (v / 100) % 100;
        ss << " (Core v" << major << "." << minor << "." << patch << ")";
    }
    else if (v >= 10000) {
        major = v / 10000; 
        minor = (v / 100) % 100; 
        patch = v % 100;
        ss << " (Legacy v0." << major << "." << minor << "." << patch << ")";
    }
    return ss.str();
}

std::vector<byte> ComputeHash(const std::vector<byte>& data, const EVP_MD* md) {
    std::vector<byte> hash(EVP_MD_size(md));
    unsigned int size = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx) {
        EVP_DigestInit_ex(ctx, md, NULL);
        EVP_DigestUpdate(ctx, data.data(), data.size());
        EVP_DigestFinal_ex(ctx, hash.data(), &size);
        EVP_MD_CTX_free(ctx);
    }
    return hash;
}

std::vector<byte> DoSHA256(const std::vector<byte>& data) { return ComputeHash(data, EVP_sha256()); }
std::vector<byte> DoRIPEMD160(const std::vector<byte>& data) { return ComputeHash(data, EVP_ripemd160()); }
std::vector<byte> Hash160(const std::vector<byte>& data) { return DoRIPEMD160(DoSHA256(data)); }

// =============================================================
// BASE58
// =============================================================
static const char* pszBase58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

std::string EncodeBase58Check(const std::vector<byte>& vchIn) {
    std::vector<byte> vch(vchIn);
    std::vector<byte> hash1 = DoSHA256(vch);
    std::vector<byte> hash2 = DoSHA256(hash1);
    vch.insert(vch.end(), hash2.begin(), hash2.begin() + 4);
    
    std::vector<int> digits(1, 0);
    for (byte b : vch) {
        int carry = b;
        for (size_t i = 0; i < digits.size(); ++i) {
            carry += digits[i] << 8; digits[i] = carry % 58; carry /= 58;
        }
        while (carry > 0) { digits.push_back(carry % 58); carry /= 58; }
    }
    std::string res = "";
    for (byte b : vch) { if (b != 0) break; res += '1'; }
    for (auto it = digits.rbegin(); it != digits.rend(); ++it) res += pszBase58[*it];
    return res;
}

std::string PubKeyToAddress(const std::vector<byte>& pubKey) {
    if (pubKey.empty()) return "";
    std::vector<byte> id = Hash160(pubKey);
    std::vector<byte> data; data.push_back(0x00); 
    data.insert(data.end(), id.begin(), id.end());
    return EncodeBase58Check(data);
}

std::string PrivateKeyToWIF(const std::vector<byte>& privKey, bool compressed) {
    std::vector<byte> data; data.push_back(0x80); 
    data.insert(data.end(), privKey.begin(), privKey.end());
    if (compressed) data.push_back(0x01);
    return EncodeBase58Check(data);
}

// =============================================================
// DECRYPTION
// =============================================================
std::vector<byte> DecryptAES_256_CBC(const std::vector<byte>& ciphertext, const std::vector<byte>& key, const std::vector<byte>& iv, bool debugLastByte = false) {
    if (key.size() != 32 || iv.size() != 16) return {};
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return {};
    
    if (debugLastByte) EVP_CIPHER_CTX_set_padding(ctx, 0); 
    else EVP_CIPHER_CTX_set_padding(ctx, 1);

    std::vector<byte> plaintext(ciphertext.size() + AES_BLOCK_SIZE);
    int len = 0; int plaintext_len = 0;
    
    if (1 != EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key.data(), iv.data())) { EVP_CIPHER_CTX_free(ctx); return {}; }
    if (1 != EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), (int)ciphertext.size())) { EVP_CIPHER_CTX_free(ctx); return {}; }
    plaintext_len = len;
    
    if (1 != EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &len)) { 
        if (!debugLastByte) { EVP_CIPHER_CTX_free(ctx); return {}; } 
    }
    plaintext_len += len;
    EVP_CIPHER_CTX_free(ctx);
    plaintext.resize(plaintext_len);
    return plaintext;
}

bool DeriveKeyAndIV(const std::string& password, const std::vector<byte>& salt, unsigned int rounds, std::vector<byte>& outKey, std::vector<byte>& outIV) {
    if (salt.empty() || rounds == 0) return false;
    unsigned char buf[SHA512_DIGEST_LENGTH]; 
    std::vector<byte> data(password.begin(), password.end());
    data.insert(data.end(), salt.begin(), salt.end());
    SHA512(data.data(), data.size(), buf);
    for (unsigned int i = 0; i < rounds - 1; i++) { SHA512(buf, SHA512_DIGEST_LENGTH, buf); }
    outKey.assign(buf, buf + 32);
    outIV.assign(buf + 32, buf + 32 + 16);
    return true;
}

// =============================================================
// STREAM READER
// =============================================================
class BitcoinStream {
    const byte* p; size_t size; size_t pos;
public:
    BitcoinStream(const void* data, size_t dataSize) { p = (const byte*)data; size = dataSize; pos = 0; }
    bool eof() const { return pos >= size; }
    size_t remaining() const { return (pos >= size) ? 0 : size - pos; }
    byte readByte() { return (pos >= size) ? 0 : p[pos++]; }
    
    std::vector<byte> readBytes(size_t n) {
        std::vector<byte> ret; if (pos + n > size) n = remaining();
        if (n > 0) { ret.assign(p + pos, p + pos + n); pos += n; }
        return ret;
    }
    uint64_t readCompactSize() {
        if (remaining() < 1) return 0;
        byte ch = readByte();
        if (ch < 253) return ch;
        if (ch == 253) { if (remaining() < 2) return 0; uint64_t n = readByte(); n |= ((uint64_t)readByte() << 8); return n; }
        if (ch == 254) { if (remaining() < 4) return 0; uint64_t n = readByte(); n |= ((uint64_t)readByte() << 8); n |= ((uint64_t)readByte() << 16); n |= ((uint64_t)readByte() << 24); return n; }
        if (remaining() < 8) return 0; uint64_t n = readByte(); n |= ((uint64_t)readByte() << 8); pos += 6; return 0; 
    }
    std::string readString() {
        uint64_t len = readCompactSize(); if (pos + len > size) return "";
        std::string s((const char*)(p + pos), (size_t)len); pos += len; return s;
    }
    uint32_t readUInt32() {
        if (remaining() < 4) return 0;
        uint32_t v = p[pos] | (p[pos+1] << 8) | (p[pos+2] << 16) | (p[pos+3] << 24); pos += 4; return v;
    }
    int32_t readInt32() { return (int32_t)readUInt32(); }
    int64_t readInt64() {
        if (remaining() < 8) return 0;
        uint64_t v = (uint64_t)p[pos] | ((uint64_t)p[pos+1] << 8) | ((uint64_t)p[pos+2] << 16) | ((uint64_t)p[pos+3] << 24) |
                     ((uint64_t)p[pos+4] << 32) | ((uint64_t)p[pos+5] << 40) | ((uint64_t)p[pos+6] << 48) | ((uint64_t)p[pos+7] << 56);
        pos += 8; return (int64_t)v;
    }
    void rewind(size_t n) { if (pos >= n) pos -= n; else pos = 0; }
    size_t getPos() { return pos; }
};

// =============================================================
// PARSERS
// =============================================================

void ProcessPool_Gather(BitcoinStream& ks, BitcoinStream& vs) {
    try {
        ks.readInt64(); 
        vs.readInt32(); 
        int64 nTime = vs.readInt64();
        std::vector<byte> pubKey = vs.readBytes(vs.readCompactSize());
        std::string pubKeyHex = toHex(pubKey);
        GLOBAL_META[pubKeyHex].creationDate = UnixTimeToStr(nTime);
        GLOBAL_META[pubKeyHex].rawTime = nTime;
        if (GLOBAL_META[pubKeyHex].path.empty()) GLOBAL_META[pubKeyHex].path = "N/A";
    } catch(...) {}
}

void ProcessKeyMeta_Gather(BitcoinStream& ks, BitcoinStream& vs) {
    std::vector<byte> pubKey = ks.readBytes(ks.remaining());
    std::string pubKeyHex = toHex(pubKey);
    int64_t nCreateTime = 0;
    std::string hdPath = "N/A";
    size_t startPos = vs.getPos(); 
    try {
        uint64_t nVersion = vs.readCompactSize();
        nCreateTime = vs.readInt64();
        if (nCreateTime < 1230768000) throw std::exception(); 
    } 
    catch (...) {
        vs.rewind(vs.getPos() - startPos); 
        try { nCreateTime = vs.readInt64(); } catch(...) { nCreateTime = 0; }
    }
    try {
        if (!vs.eof()) {
            std::string possiblePath = vs.readString();
            if (possiblePath.length() > 0 && possiblePath.length() < 100) hdPath = possiblePath;
        }
    } catch(...) {}
    if (nCreateTime > 0) GLOBAL_META[pubKeyHex].creationDate = UnixTimeToStr(nCreateTime);
    if (hdPath != "N/A") GLOBAL_META[pubKeyHex].path = hdPath;
}

void ProcessMKey_Pass1(BitcoinStream& ks, BitcoinStream& vs, std::ofstream& hashOut, std::ofstream& out) {
    if (MKEY_FOUND_IN_PASS1) return;
    ks.readBytes(4); 
    std::vector<byte> vchCryptedKey = vs.readBytes(vs.readCompactSize());
    std::vector<byte> vchSalt = vs.readBytes(vs.readCompactSize());
    unsigned int nMethod = vs.readUInt32(); 
    unsigned int nRounds = vs.readUInt32();
    std::string saltHex = toHex(vchSalt);
    std::string keyHex = toHex(vchCryptedKey);
    std::stringstream hcat;
    hcat << "$bitcoin$" << keyHex.length() << "$" << keyHex << "$" << saltHex.length() << "$" << saltHex << "$" << nRounds << "$" << nMethod << "$0$0";
    hashOut << hcat.str() << "\n"; hashOut.flush();
    std::cout << "[HASHCAT]: " << hcat.str() << "\n";
    if (!GLOBAL_PASSWORD.empty() && GLOBAL_MASTER_KEY.empty()) {
        std::cout << "[INFO] Deriving Key (Pass + Salt, Rounds=" << nRounds << ")...\n";
        std::vector<byte> derivedKey, derivedIV;
        if (DeriveKeyAndIV(GLOBAL_PASSWORD, vchSalt, nRounds, derivedKey, derivedIV)) {
            std::vector<byte> rawDecrypted = DecryptAES_256_CBC(vchCryptedKey, derivedKey, derivedIV, true);
            if (!rawDecrypted.empty()) {
                int lastByte = rawDecrypted.back();
                if (lastByte > 0 && lastByte <= 16 && rawDecrypted.size() > lastByte) {
                    GLOBAL_MASTER_KEY.assign(rawDecrypted.begin(), rawDecrypted.end() - lastByte);
                    std::cout << "[SUCCESS] Master Key Decrypted!\n";
                }
            }
        }
    }
    MKEY_FOUND_IN_PASS1 = true;
}

void ProcessMKey_Pass2(BitcoinStream& ks, BitcoinStream& vs, std::ofstream& out) {
    ks.readBytes(4); 
    std::vector<byte> vchCryptedKey = vs.readBytes(vs.readCompactSize());
    std::vector<byte> vchSalt = vs.readBytes(vs.readCompactSize());
    unsigned int nMethod = vs.readUInt32();
    unsigned int nRounds = vs.readUInt32();
    out << "  [MASTER KEY]\n";
    out << "  -> Method: " << nMethod << "\n";
    out << "  -> Rounds: " << nRounds << "\n"; 
    out << "  -> Salt:   " << toHex(vchSalt) << "\n";
    out << "  -> EncKey: " << toHex(vchCryptedKey) << "\n";
    if (!GLOBAL_MASTER_KEY.empty()) out << "  -> [DECRYPTED MASTER KEY]: " << toHex(GLOBAL_MASTER_KEY) << "\n";
}

void ProcessCKey(BitcoinStream& ks, BitcoinStream& vs, std::ofstream& out) {
    std::vector<byte> pubKey = ks.readBytes(ks.readCompactSize());
    std::vector<byte> privBlob = vs.readBytes(vs.readCompactSize());
    std::string pubKeyHex = toHex(pubKey);
    std::string address = PubKeyToAddress(pubKey);
    bool isCompressed = (pubKey.size() == 33 && (pubKey[0] == 0x02 || pubKey[0] == 0x03));
    out << "  [ENCRYPTED KEY]\n";
    out << "  -> Address: " << address << "\n";
    std::string pathInfo = "N/A";
    std::string timeStr = "Unknown"; 
    if (GLOBAL_META.count(pubKeyHex)) {
        if (!GLOBAL_META[pubKeyHex].path.empty()) pathInfo = GLOBAL_META[pubKeyHex].path;
        if (!GLOBAL_META[pubKeyHex].creationDate.empty()) timeStr = GLOBAL_META[pubKeyHex].creationDate;
    }
    out << "  -> Created: " << timeStr << "\n"; 
    out << "  -> Path:    " << pathInfo << "\n";
    out << "  -> PubKey:  " << pubKeyHex << "\n";
    out << "  -> EncPriv: " << toHex(privBlob) << "\n"; 
    if (!GLOBAL_MASTER_KEY.empty()) {
        std::vector<byte> hash1 = DoSHA256(pubKey);
        std::vector<byte> iv = DoSHA256(hash1); iv.resize(16);
        std::vector<byte> decrypted = DecryptAES_256_CBC(privBlob, GLOBAL_MASTER_KEY, iv); 
        if (!decrypted.empty() && decrypted.size() >= 32) {
            std::vector<byte> secret(decrypted.begin(), decrypted.begin() + 32);
            std::string wif = PrivateKeyToWIF(secret, isCompressed);
            out << "  -> [WIF]: " << wif << "\n";
        } else {
            out << "  -> [DECRYPT FAIL]\n";
        }
    } else {
        out << "  -> [LOCKED]\n";
    }
}

void ProcessPool(BitcoinStream& ks, BitcoinStream& vs, std::ofstream& out) {
    try {
        int64 nIndex = ks.readInt64();
        int32 nVersion = vs.readInt32();
        int64 nTime = vs.readInt64();
        std::vector<byte> pubKey = vs.readBytes(vs.readCompactSize());
        std::string address = PubKeyToAddress(pubKey);
        std::string timeStr = UnixTimeToStr(nTime);
        out << "  [KEY POOL]\n";
        out << "  -> Index:   " << nIndex << "\n";
        out << "  -> Date:    " << timeStr << "\n";
        out << "  -> Address: " << address << "\n";
        out << "  -> PubKey:  " << toHex(pubKey) << "\n";
    } catch (...) {
        out << "  [KEY POOL] Error parsing\n";
    }
}

// --- NEW PARSER FOR PURPOSE ---
void ProcessPurpose(BitcoinStream& ks, BitcoinStream& vs, std::ofstream& out) {
    try {
        // Cheia este "purpose" (deja citita partial sau total, dar stim tipul)
        std::string subKey = ks.readString(); // De obicei "purpose" din nou sau specificator
        std::string value = vs.readString(); // Valoarea scopului
        
        out << "  [PURPOSE]\n";
        out << "  -> Key: " << subKey << "\n";
        out << "  -> Val: " << value << "\n";
        // Hex dump pt diagnostic daca sunt caractere ciudate
        out << "  -> ValHex: " << toHex(std::vector<byte>(value.begin(), value.end())) << "\n"; 
    } catch (...) {
        out << "  [PURPOSE] Error parsing\n";
    }
}

void ProcessVersion(BitcoinStream& ks, BitcoinStream& vs, std::ofstream& out) {
    try {
        uint32 v = vs.readUInt32();
        out << "  [VERSION]\n";
        out << "  -> Val: " << v << VersionToString(v) << "\n";
    } catch (...) {}
}

void ProcessMinVersion(BitcoinStream& ks, BitcoinStream& vs, std::ofstream& out) {
    try {
        uint32 v = vs.readUInt32();
        out << "  [MIN VERSION]\n";
        out << "  -> Val: " << v << VersionToString(v) << "\n";
    } catch (...) {}
}

void ProcessDefaultKey(BitcoinStream& ks, BitcoinStream& vs, std::ofstream& out) {
    try {
        std::vector<byte> pubKey = vs.readBytes(vs.readCompactSize());
        std::string address = PubKeyToAddress(pubKey);
        out << "  [DEFAULT KEY]\n";
        out << "  -> PubKey: " << toHex(pubKey) << "\n";
        out << "  -> Address: " << address << "\n";
        std::cout << "[DEFAULT KEY] Found: " << address << "\n";
    } catch (...) {
        out << "  [DEFAULT KEY] Error parsing\n";
    }
}

void ProcessGeneric(BitcoinStream& ks, BitcoinStream& vs, std::ofstream& out) {
    std::vector<byte> kData = ks.readBytes(ks.remaining());
    std::vector<byte> vData = vs.readBytes(vs.remaining());
    out << "  [GENERIC DATA]\n";
    out << "  -> KeyRaw: " << toHex(kData) << "\n";
    out << "  -> ValRaw: " << toHex(vData) << "\n";
}

// =============================================================
// MAIN
// =============================================================

int main(int argc, char* argv[]) {
    std::string dbFile = (argc == 2) ? argv[1] : "wallet.dat";
    std::string outFile = dbFile + "_dump.txt";
    std::string hashFile = dbFile + "_hashcat.txt";

    std::cout << "--- UNIVERSAL FORENSIC READER (V29.0 - Purpose Added) ---" << std::endl;
    std::cout << "Target: " << dbFile << std::endl;
    std::cout << "Enter Wallet Password: ";
    std::getline(std::cin, GLOBAL_PASSWORD);
    if (!GLOBAL_PASSWORD.empty() && GLOBAL_PASSWORD.back() == '\r') GLOBAL_PASSWORD.pop_back();

    try {
        Db db(NULL, 0);
        db.open(NULL, dbFile.c_str(), "main", DB_BTREE, DB_RDONLY, 0);
        std::ofstream out(outFile);
        std::ofstream hashOut(hashFile);

        if(!out.is_open() || !hashOut.is_open()) return 1;

        Dbc* cursorp;
        Dbt key, data;

        // --- PASS 1 ---
        std::cout << "Pass 1: Gather Info..." << std::endl;
        db.cursor(NULL, &cursorp, 0);
        while (cursorp->get(&key, &data, DB_NEXT) == 0) {
            BitcoinStream ks(key.get_data(), key.get_size());
            std::string type = ks.readString();
            
            if (type == "mkey") {
                BitcoinStream vs(data.get_data(), data.get_size());
                ProcessMKey_Pass1(ks, vs, hashOut, out);
            }
            else if (type == "keymeta") {
                BitcoinStream vs(data.get_data(), data.get_size());
                ProcessKeyMeta_Gather(ks, vs);
            }
            else if (type == "pool") {
                BitcoinStream vs(data.get_data(), data.get_size());
                ProcessPool_Gather(ks, vs);
            }
        }
        cursorp->close();
        
        std::cout << "[INFO] Found Metadata/Pool Dates for " << GLOBAL_META.size() << " keys.\n";

        // --- PASS 2 ---
        std::cout << "Pass 2: Full Dump..." << std::endl;
        out << "\n=== PASS 2: FULL WALLET DUMP ===\n";
        
        db.cursor(NULL, &cursorp, 0);
        long long count = 0;
        while (cursorp->get(&key, &data, DB_NEXT) == 0) {
            count++;
            if (count % 1000 == 0) std::cout << "\rEntries: " << count << std::flush;

            BitcoinStream ks(key.get_data(), key.get_size());
            BitcoinStream vs(data.get_data(), data.get_size());
            std::string type = ks.readString();

            out << "ENTRY #" << count << " | Type: " << type << "\n";

            if (type == "ckey")         ProcessCKey(ks, vs, out);
            else if (type == "mkey")    { BitcoinStream vs2(data.get_data(), data.get_size()); ProcessMKey_Pass2(ks, vs2, out); }
            else if (type == "pool")    ProcessPool(ks, vs, out);
            else if (type == "purpose") ProcessPurpose(ks, vs, out); // <--- AICI E APELUL NOU
            else if (type == "defaultkey") ProcessDefaultKey(ks, vs, out);
            else if (type == "version")    ProcessVersion(ks, vs, out);    
            else if (type == "minversion") ProcessMinVersion(ks, vs, out); 
            else if (type == "name") {
                std::string addr = ks.readString();
                std::string label = vs.readString();
                out << "  [ADDRESS BOOK]\n  -> " << addr << ": " << label << "\n";
            }
            else {
                ProcessGeneric(ks, vs, out);
            }
            out << "--------------------------------------------------\n";
        }

        cursorp->close();
        db.close(0);
        out.close();
        hashOut.close();
        std::cout << "\nDONE! Check " << outFile << std::endl;

    } catch (std::exception& e) {
        std::cerr << "\nERROR: " << e.what() << std::endl;
    }
    std::cin.get();
    return 0;
}