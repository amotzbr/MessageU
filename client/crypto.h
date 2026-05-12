#ifndef CRYPTO_H
#define CRYPTO_H

#include <vector>
#include <cstdint>
#include <array>
#include "protocol.h"
/**
 * @file
 * @brief Crypto helpers for the client
 * This header declares small helpers around the in memory crypto state:
 * Ram cache for peers RSA public keys and a utility to AES encrypt a buffer
 * for a specific peer using a previously agreed asymmetric key.
 */
/**
 * @brief Store (or replace) a peers RSA public key in the memory cache.
 * Assoociates @p client_id with the raw der bytes of his RSA public key.
 * @param client_id the peer identifier used as a map key.
 * @param public_key raw DER bytes of the RSA public key (expected length PUBKEY_DER_LEN).
 * @warning This is a ram only cache
 *
 * */
void save_public_key(const Client_ID &client_id,
                     const std::vector<std::uint8_t> &public_key);

/**
 * @brief Look u cached RSA public key for a peer.
 *
 * @param client_id the peer identifer to search.
 * @return Pointer to the store DER bytes if present, or @c nullptr if missing
 */
const std::vector<std::uint8_t> *find_public_key(const Client_ID &client_id);

/**
 *@brief AES encrypt  a buffer for a target [eer usuing the shared symmetric key.
 * Uses the symmetric key associated with @p target_cid(from @c g_sym_keys) to
 * encrypt @p plaintext  via @c AESWrapper:encrypt and writes the result into @p ciphertext
 * @param target_cid Peer to encrypt for (used to fetch the symmetric key).
 * @param plain_text Bytes to encrypt.
 * @param [out] ciphertext Replaced with the encrypted bytes on success.
 * @return @c true on success, @c false if no key for @p target_cid exists or the input is too large.
 */

bool aes_encrypt_for(const Client_ID &target_cid,
                     const std::vector<std::uint8_t> &plaintext,
                     std::vector<std::uint8_t> &ciphertext);

#endif // CRYPTO_H