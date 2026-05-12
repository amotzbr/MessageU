#include "client.h"
#include <limits>
#include <string>
#include "AESWrapper.h"
#include "crypto.h"
#include <iostream>

void save_public_key(const Client_ID &client_id,
                     const std::vector<std::uint8_t> &public_key)
{
    g_clients_public_keys[client_id] = public_key;
}
// Look for a public key with client id as a key
const std::vector<std::uint8_t> *find_public_key(const Client_ID &client_id)
{
    auto it = g_clients_public_keys.find(client_id);
    if (it == g_clients_public_keys.end())
        return nullptr;
    return &it->second;
}
// AES Encrypte by destanation
// plaintext = bytes before encrypt
// ciphertext = result encrypted
bool aes_encrypt_for(const Client_ID &target_cid,
                     const std::vector<std::uint8_t> &plaintext,
                     std::vector<std::uint8_t> &ciphertext)
{
    auto it = g_sym_keys.find(target_cid);
    if (it == g_sym_keys.end())
        return false;
    if (plaintext.size() > std::numeric_limits<unsigned>::max())
    {
        std::cerr << "payload too large for AESWrapper/uint32\n";
        return false;
    }
    unsigned len = static_cast<unsigned>(plaintext.size());
    AESWrapper aes(it->second.data(), AESWrapper::DEFAULT_KEYLENGTH);
    std::string aes_cipher = aes.encrypt(reinterpret_cast<const char *>(plaintext.data()), len);
    ciphertext.assign(aes_cipher.begin(), aes_cipher.end());
    return true;
}
