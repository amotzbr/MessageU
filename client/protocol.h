#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <cstdint>
#include <vector>
#include <array>
#include <string>
/**
 *@file protocol.h
 *@brief Wire protocol constants, POD types, and helper routines for MessageU.
 *
 *The protocol uses **little endian (LE)** encoding for all multi byte integers.
 *Header layout (23 byte total):
 *[ ClientID (16B, LE) ][ Version (1B) ][ Opcode (2B, LE) ][ Length (4B, LE) ]
 * @note Callers must validate buffer sizes beforehand.
 */
// ================================ Protocol constants ==========================
/** @brief Client protocol version byte written to headers. */
static constexpr std::uint8_t CLIENT_PROTO_VER = 2;
/** @name Request opcodes (client -> server)
 * @{
 */
static const std::uint16_t OP_REGISTER = 600;    ///< Register a new client.
static const std::uint16_t OP_CLIENT_LIST = 601; ///< Request a list of clients.
static const std::uint16_t OP_GET_PUBKEY = 602;  ///< Request of clients public key.
static const std::uint16_t OP_SEND_MSG = 603;    ///< Send a message to a peer.
static const std::uint16_t OP_PULL_MSG = 604;    ///< Pull waiting messages.
/** @} */

/**  @name Response codes (server -> client)
 *  @{
 */
constexpr std::uint16_t RESP_REGISTER = 2100;    ///< Response to register.
constexpr std::uint16_t RESP_CLIENT_LIST = 2101; ///< Response with client list.
constexpr std::uint16_t RESP_GET_PUBKEY = 2102;  ///< Response with public key.
constexpr std::uint16_t RESP_SEND_MSG = 2103;    ///< Ack for sent message.
constexpr std::uint16_t RESP_PULL_MSG = 2104;    ///< Response with pending messages.
constexpr std::uint16_t RESP_ERROR = 9000;       ///< Generic error response.
/** @} */

/** @name Fixed field sizes (bytes)
 * @{
 */
constexpr std::size_t PUBKEY_DER_LEN = 160;  ///< RSA public key DER size.
constexpr std::size_t NAME_FIELD_SIZE = 255; ///< Fixed ASCII name field in client list records.
constexpr std::size_t CLIENT_ID_LEN = 16;    ///< UUID size in bytes.
constexpr std::size_t CLIENT_LIST_REC_SIZE = CLIENT_ID_LEN + NAME_FIELD_SIZE;
constexpr std::size_t REC_SIZE = CLIENT_LIST_REC_SIZE;
/** @} */
/** @brief Pull entry fixed part: from(16) + mag_id(4) + type(1) + len(4) */
constexpr std::size_t PULL_ENTRY_FIXED = CLIENT_ID_LEN + 4 + 1 + 4;
/** @name Application message types (conent @c type field)
 * @{
 */
constexpr std::uint8_t TYPE_KEY_REQ = 1;
constexpr std::uint8_t TYPE_KEY_SEND = 2;
constexpr std::uint8_t TYPE_TEXT = 3;
constexpr std::uint8_t TYPE_FILE = 4;
/** @} */
// ================================ POD types ================================
/**
 * @brief 16 byte client identifier (UUID as raw bytes).
 *
 * Provides comparisons so it can be used as a @c std::map key.
 * Ordering is a lexicographic by underlying byte array.
 */
struct Client_ID
{
    std::array<std::uint8_t, 16> client_id;
    bool operator==(const Client_ID &other) const
    {
        return client_id == other.client_id;
    }
    bool operator!=(const Client_ID &other) const
    {
        return client_id != other.client_id;
    }
    bool operator<(const Client_ID &other) const
    {
        return client_id < other.client_id;
    }
};
/** @brief Client record used in the UI/cache.
 *
 */
struct ClientInfo
{
    Client_ID id;
    std::string name;
};
/** @brief Acknowledgment for a sent message (RESP_SEND_MSG). */
struct SendAck
{
    Client_ID to;
    std::uint32_t msg_id{};
};
/** @brief One pulled message entry returned by RESP_PULL_MSG. */
struct PullMessage
{
    Client_ID from;
    std::uint32_t message_id{};
    std::uint8_t type{};
    std::vector<std::uint8_t> content;
};
/** @brief Raw server response container filled by networking code. */
struct ServerResp
{
    std::uint8_t ver{};
    std::uint16_t code{};
    std::vector<std::uint8_t> payload;
};
// =============================== Little endian helpers =========================

/**
 * @brief Read a 16 bit little endian unsigned integer from @p p .
 * @pre @p p points to at least 2 readble bytes.
 */
std::uint16_t get_le16(const std::uint8_t *p);
/**
 * @brief Read a 32 bit little endian unsgined integer from @p p .
 * @pre @p p points to at least 4 readble bytes.
 */
std::uint32_t get_le32(const std::uint8_t *p);
/**
 * @brief Append a 16 bit value in little endian order to @p buf .
 */
void put_le16(std::vector<std::uint8_t> &buf, std::uint16_t v);
/**
 * @brief Append a 32 bit value in little endian order to @p buf .
 */
void put_le32(std::vector<std::uint8_t> &buf, std::uint32_t v);

// ========================= Client ID (UUID) helpers  ===========================
/**
 * @brief Append @p id as 16 bytes in little endian representation to @p buf .
 *
 * The implementation writes the bytes in reverse index order (15..0) to achieve LE on the wire.
 */
void put_le_uuid(std::vector<std::uint8_t> &buf, const Client_ID &id);

/**
 * @brief Read 16 bytes from  @p p as a little endian UUID into @p out .
 * @pre @p p points to at least 16 readble bytes.
 */
void read_le_uuid(const std::uint8_t *p, Client_ID &out);
/**
 * @brief Convenience: constructs a @c Client_ID by reading 16 bytes LE from @p p .
 */
Client_ID cid_from_le(const std::uint8_t *p);
/**
 * @brief return lowercase hex string of 16 byte client ID .
 * @return
 */
std::string cid_hex(const Client_ID &id);

// =========================== HEX/TEXT helpers =================================

/**
 * @brief convert @p data[0..len) to a lowercase hex string.
 */
std::string to_hex(const std::uint8_t *data, std::size_t len);
/**
 * @brief Convert a single hex character to it numeric value.
 * @return 0..15 on success, or -1 fo non hex character.
 */
int hexval(char c);

// ============================== Header (23 bytes) =============================

/**
 * @brief Build a 23 byte header vector :ClientID(16, LE) + Version (1) + Opcode (2, LE) + Length(4, LE).
 *
 * @param opcode Request opcode (OP_*).
 * @param payload_len Payload size in bytes (will be encoded as uint32 LE).
 * @param version Protocol version byte (defaults to CLIENT_PROTO_VER)
 * @param client_id Client ID to place in the header(defaults all zero bytes).
 * @return A vector containing excatly 23 bytes
 *
 * @warning @p payload_len must fit in 32 bits; callers should ensure this before.
 */
std::vector<std::uint8_t> make_header(std::uint16_t opcode,
                                      std::size_t payload_len,
                                      std::uint8_t version = CLIENT_PROTO_VER,
                                      const Client_ID &client_id = {});

// ============================ High level send helper ============================
/**
 * @brief Build a SEND_MSG payload and perform the request/ACK round trip.
 *
 * payload layout:
 * [ ToClient (16B, LE)][Type (1B)] [ Size (4B, LE)] [Content(Size bytes) ]
 *
 * Networking (open, write, read) is preformed by the client networking layer.
 *
 * @param mycid Sender client ID (placed in the request header)
 * @param target_cid Destination client id (placed in the payload).
 * @param type Application message type.
 * @param content message body to send (already encrypted if required).
 * @param host Server hostname/IP.
 * @param port Server port.
 * @param [out] out_msg_id Filled with server assigned message ID on success.
 * @return @c true on success ( valid RESP_SEND_MSG and matching @p target_cid), otherwise @c false .
 *
 * @pre @p content.size() must fit in 32 bits.
 */

bool send_msg_and_get_ack(const Client_ID &mycid,
                          const Client_ID target_cid,
                          std::uint8_t type,
                          const std::vector<std::uint8_t> &content,
                          const std::string &host, std::uint16_t port,
                          std::uint32_t &out_msg_id);

#endif // PROTOCOL_H