#ifndef ME_INFO_H
#define ME_INFO_H
#include <memory>
#include <cstdint>
#include <string>
#include <array>
#include "protocol.h"
#include "RSAWrapper.h"
/**
 * @file me_info.h
 * @brief Persistence helpers for the client identity file("me.info").
 *
 * @details File format
 * Line 1: User name(ASCII up to 254 characters)
 * Line 2: Client ID as 32 hexadecimal characters (represents 16 bytes)
 * Line 3+: Base 64 of RSA private key in DER format
 *  ## Security- the private key is not encrypted!
 *
 */

/**
 * @brief Write the client identity and private key to "me.info"
 * In this project the caller ensures the file does not already exists.
 * @param name user name as typed.
 * @param id 16 byte Client ID.
 * @param private_key_der DER bytes of the RSA private key ;will be base 64 encoded into the file.
 * @return true on success, false on I/O errors.
 */
bool save_me_info(const std::string &name, const Client_ID &id, const std::string &private_key_der_b64);
/**
 * @brief Load user name and Client ID from "me.info"
 * Expects line1=name, line2=32 hex chars of the 16 byte ID
 * @param[out] name Filled with user name.
 * @param[out] cid Filled with 16 byte Client ID.
 * @return true on success, false if file is missing or the format is inalid.
 */
bool load_me_info(std::string &name, Client_ID &cid);
/**
 * @brief Load RSA name and Client ID from "me.info"
 * Reads the Base64 encoded DER from line 3 and constructs the RSAPrivate Wrapper
 * @param[out] outPriv Receives a constructed RSAPrivate Wrapper
 * @return true on success, false if file is missing or the DER content is inalid.
 */
// Load private key from me.info
bool load_private_key_from_meinfo(std::unique_ptr<RSAPrivateWrapper> &outPriv);

#endif // ME_INFO_H