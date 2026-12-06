#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <string>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

static const std::string kBase64Alphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const std::size_t kNonceLength = 8;
static const std::size_t kTagLength = 8;

uint32_t mixKey(const std::string& key) {
    uint32_t state = 2166136261u;
    for (unsigned char c : key) {
        state ^= c;
        state *= 16777619u;
    }
    return state;
}

uint8_t nextKeystreamByte(uint32_t& state) {
    state = state * 1664525u + 1013904223u;
    return static_cast<uint8_t>((state >> 24) & 0xFFu);
}

std::string xorKeystream(const std::string& text, const std::string& key) {
    std::string out;
    out.reserve(text.size());

    uint32_t state = mixKey(key);
    for (unsigned char c : text) {
        out.push_back(static_cast<char>(c ^ nextKeystreamByte(state)));
    }

    return out;
}

std::string xorKeystreamWithNonce(const std::string& text, const std::string& key, const std::string& nonce) {
    std::string out;
    out.reserve(text.size());

    std::string mixed = key + nonce;
    uint32_t state = mixKey(mixed);
    for (unsigned char c : text) {
        out.push_back(static_cast<char>(c ^ nextKeystreamByte(state)));
    }

    return out;
}

std::string makeNonce(const std::string& key) {
    const uint64_t tick = static_cast<uint64_t>(GetTickCount64());
    std::string seed = key + std::to_string(tick);
    uint32_t state = mixKey(seed);

    std::string nonce;
    nonce.reserve(kNonceLength);
    for (std::size_t i = 0; i < kNonceLength; ++i) {
        nonce.push_back(static_cast<char>(nextKeystreamByte(state)));
    }

    return nonce;
}

uint64_t computeTag(const std::string& key, const std::string& nonce, const std::string& ciphertext) {
    uint64_t hash = 14695981039346656037ull;
    auto addBytes = [&](const std::string& bytes) {
        for (unsigned char c : bytes) {
            hash ^= static_cast<uint64_t>(c);
            hash *= 1099511628211ull;
        }
    };

    addBytes(key);
    addBytes(nonce);
    addBytes(ciphertext);
    return hash;
}

std::string tagToBytes(uint64_t tag) {
    std::string bytes;
    bytes.reserve(kTagLength);
    for (std::size_t i = 0; i < kTagLength; ++i) {
        bytes.push_back(static_cast<char>((tag >> (8 * i)) & 0xFFu));
    }
    return bytes;
}

uint64_t bytesToTag(const std::string& bytes) {
    uint64_t tag = 0;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        tag |= static_cast<uint64_t>(static_cast<unsigned char>(bytes[i])) << (8 * i);
    }
    return tag;
}

std::string base64Encode(const std::string& bytes) {
    std::string out;
    out.reserve(((bytes.size() + 2) / 3) * 4);

    for (std::size_t i = 0; i < bytes.size(); i += 3) {
        uint32_t chunk = 0;
        chunk |= static_cast<unsigned char>(bytes[i]);
        chunk <<= 8;
        if (i + 1 < bytes.size()) chunk |= static_cast<unsigned char>(bytes[i + 1]);
        chunk <<= 8;
        if (i + 2 < bytes.size()) chunk |= static_cast<unsigned char>(bytes[i + 2]);

        out.push_back(kBase64Alphabet[(chunk >> 18) & 0x3Fu]);
        out.push_back(kBase64Alphabet[(chunk >> 12) & 0x3Fu]);

        if (i + 1 < bytes.size()) out.push_back(kBase64Alphabet[(chunk >> 6) & 0x3Fu]);
        else out.push_back('=');

        if (i + 2 < bytes.size()) out.push_back(kBase64Alphabet[chunk & 0x3Fu]);
        else out.push_back('=');
    }

    return out;
}

std::string base64Decode(const std::string& text) {
    std::string cleaned;
    cleaned.reserve(text.size());
    for (char ch : text) {
        if (ch == '\r' || ch == '\n' || ch == ' ' || ch == '\t') continue;
        cleaned.push_back(ch);
    }

    std::string out;
    out.reserve((cleaned.size() / 4) * 3);

    uint32_t bits = 0;
    int bitCount = 0;
    for (char ch : cleaned) {
        if (ch == '=') break;

        int value = 0;
        if (ch >= 'A' && ch <= 'Z') value = ch - 'A';
        else if (ch >= 'a' && ch <= 'z') value = ch - 'a' + 26;
        else if (ch >= '0' && ch <= '9') value = ch - '0' + 52;
        else if (ch == '+') value = 62;
        else if (ch == '/') value = 63;
        else continue;

        bits = (bits << 6) | static_cast<uint32_t>(value);
        bitCount += 6;
        while (bitCount >= 8) {
            bitCount -= 8;
            out.push_back(static_cast<char>((bits >> bitCount) & 0xFFu));
        }
    }

    return out;
}

bool copyToClipboard(const std::string& text) {
    if (!OpenClipboard(nullptr)) return false;
    EmptyClipboard();

    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, text.size() + 1);
    if (!hMem) {
        CloseClipboard();
        return false;
    }

    char* pMem = static_cast<char*>(GlobalLock(hMem));
    if (!pMem) {
        GlobalFree(hMem);
        CloseClipboard();
        return false;
    }

    std::memcpy(pMem, text.c_str(), text.size() + 1);
    GlobalUnlock(hMem);

    if (!SetClipboardData(CF_TEXT, hMem)) {
        GlobalFree(hMem);
        CloseClipboard();
        return false;
    }

    CloseClipboard();
    return true;
}

int main() {
    std::cout << "mode (e/d): ";
    char mode = 0;
    if (!(std::cin >> mode)) return 0;
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

    std::cout << "key: ";
    std::string key;
    std::getline(std::cin, key);
    if (key.empty()) {
        std::cout << "key is empty\n";
        std::cout << "Press Enter to exit..." << std::endl;
        std::cin.get();
        return 1;
    }

    std::cout << "text: ";
    std::string text;
    std::getline(std::cin, text);

    if (mode == 'e' || mode == 'E') {
        std::string nonce = makeNonce(key);
        std::string cipher = xorKeystreamWithNonce(text, key, nonce);
        uint64_t tag = computeTag(key, nonce, cipher);
        std::string raw = nonce + cipher + tagToBytes(tag);
        std::string encoded = base64Encode(raw);
        std::cout << "encrypted: " << encoded << '\n';

        if (copyToClipboard(encoded)) {
            std::cout << "copied to clipboard\n";
        } else {
            std::cout << "clipboard copy failed\n";
        }

        std::cout << "Press Enter to exit..." << std::endl;
        std::cin.get();
        return 0;
    }

    if (mode == 'd' || mode == 'D') {
        std::string decoded = base64Decode(text);
        if (decoded.size() < kNonceLength + kTagLength) {
            std::cout << "invalid payload: too short\n";
            std::cout << "Press Enter to exit..." << std::endl;
            std::cin.get();
            return 1;
        }

        std::string nonce = decoded.substr(0, kNonceLength);
        std::string cipher = decoded.substr(kNonceLength, decoded.size() - kNonceLength - kTagLength);
        std::string tagBytes = decoded.substr(decoded.size() - kTagLength);
        uint64_t expected = bytesToTag(tagBytes);
        uint64_t actual = computeTag(key, nonce, cipher);

        if (actual != expected) {
            std::cout << "tamper detected\n";
            std::cout << "Press Enter to exit..." << std::endl;
            std::cin.get();
            return 1;
        }

        std::string recovered = xorKeystreamWithNonce(cipher, key, nonce);
        std::cout << "decrypted: " << recovered << '\n';
        std::cout << "Press Enter to exit..." << std::endl;
        std::cin.get();
        return 0;
    }

    std::cerr << "unknown mode\n";
    std::cout << "Press Enter to exit..." << std::endl;
    std::cin.get();
    return 1;
}