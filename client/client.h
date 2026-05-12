#ifndef CLIENT_H
#define CLIENT_H

#include <vector>
#include <cstdint>
#include <string>
#include <filesystem>
#include <map>
#include <array>

#include <boost/asio.hpp>
#include "protocol.h"
/**
 *@file client.h
 *@brief Public API of the client: UI helpers, networking helpers, user actions, and in-memory caches.
 *This header includes:
 * - **Global in memory caches** for names, public keys,and symmetric keys(declared here as @c extern).
 * - **User interface helpers** for console I/O.
 * - **Networking helpers** based on boost.Asio(blocking, per request connections).
 * - **High level actions** implement the protocol opcodes.
 * @note Thread safety: the globals and most functions are designed for a single
 * console workflow and are not intrnisically thread safe.
 */

// ========== Global cache ==========
/**
 *@brief Map from Client_ID user name (as received from the server).
 *@details Acts as read through cache populated by 601 (client list) and used by UI/printing.
 *@warning Not thread safe;
 */

extern std::map<Client_ID, std::string> g_cid_to_name;
/**
 *@brief Reverse map from user name  to Client_ID .
 *@details Filled alongside @ref g_cid_to_name. Lookups are exact(case sensitive).
 *@warning Not thread safe;
 */

extern std::map<std::string, Client_ID> g_name_to_cid;
/**
 *@brief Symmetric AES keys per peer.
 *@details Each value is 16 byte. key (AES 128). Keys arrive via message type 2 (RSA encrypted),
 *          or are generated locally before being sent to the peer (152).
 *@warning Not thread safe;
 */
extern std::map<Client_ID, std::array<uint8_t, 16>> g_sym_keys; // AES::Wrapper::DEFULT_KEYLENGTH = 16
/**
 *@brief Public RSA keys per peer (DER bytes).
 *@details Populated by 602 responses and consulted before sending encrypted material.
 *@warning No validatioon of key format occurs here. Ensure length/format at call sites.(did it!)
 */
extern std::map<Client_ID, std::vector<std::uint8_t>> g_clients_public_keys;

// ========== User Interface ==========

/**
 * @brief Print the main menu to @c stdout.
 */
void print_menu();
/**
 * @brief Ask the user for a target user name and resolve it to a @ref Client_ID.
 * @param host Server host(used if a refresh of the client list is required).
 * @param port Server port.
 * @return A valid @ref Client_ID on success, or zeros on error/invalid unput.
 * @details The function reads a line from stdin, preforms basic validation,
 *          tries to resolve from the local cache, and may call @ref do_request_client_list
 *          to refresh the cache if needed.
 */
Client_ID ask_user_for_target_input(const std::string &host, std::uint16_t port);

// ========== Network ==========

/**
 *@brief Read server host/port from @c server.info in the format <host>:<port>
 *@param[out] host Output host string.
 *@param[out] port Output port(validating (1024, 65535]).
 *@return @c true on success, @c false on malformed/absent file or invalid port.
 */
bool read_server_info(std::string &host, std::uint16_t &port);
/**
 * @brief Open a one shot TCP connection to the server and return the connected socket by value.
 * @param io_context A Boost.Asio @c io_context to use for the connection.
 * @param host Server host.
 * @param port Server port.
 * @return A connected @c boost::asio::ip::tcp::socket .
 * @throws boost::system::system_error on resolve/connect errors.
 * @note Used as a building block for higer level request functions; each request uses a fresh connection.
 *
 */
boost::asio::ip::tcp::socket open_one_time_connection(boost::asio::io_context &io_context, const std::string &host, std::uint16_t port);
/**
 * @brief Send a protocol request (header + optional payload) and read the entire response.
 * @param opcode protocol opcode (600-604).
 * @param mycid Client identifier to place in the header.
 * @param payload Optional payload bytes.
 * @param host Server host.
 * @param port Server port.
 * @param[out] out filled with response version, code, and payload.
 * @return  @c true on successful round trip, @c false on I/O or protocol errors.
 * @details Internally opens a one shot connection, writes 23B header (see @ref make_header),
 *          writes the payload if present, and reads the 7B response header plus payload.
 */
bool send_request(std::uint16_t opcode,
                  const Client_ID &mycid,
                  const std::vector<std::uint8_t> &payload,
                  const std::string &host,
                  std::uint16_t port,
                  ServerResp &out);
/**
 * @brief Read and parse a 7 byte response header from the socket into structured fields.
 * @param socket connected socket to read from
 * @param [out] resp The raw 7 bytes.
 * @param [out] ver Protocol version.
 * @param [out] code Response code (2100 - 2104, 9000).
 * @param [out] size Payload size in bytes.
 * @throws boost::system::system_error on read errors.
 */
void read_response_header(boost::asio::ip::tcp::socket &socket,
                          std::array<std::uint8_t, 7> &resp,
                          std::uint8_t &ver,
                          std::uint16_t &code,
                          std::uint32_t &size);
// ========== Actions ==========

/**
 * @brief 110 - Register: generate RSA keypair, send name+pubkey (600), save @c me.info .
 * @param host Server host.
 * @param port Server port.
 * @details  Writes a new @c me.info on success. Refuses to overwrite if the file already exists.
 */
void do_register(const std::string &host, std::uint16_t port);
/**
 * @brief 120 - Request client list (601) and refresh local caches.
 * @param host Server host.
 * @param port Server port.
 * @param silent If @c true., suppress printing the list to stdout.(true when we want to covert
 *                             between Client_ID to user name without printing the client list )
 */
void do_request_client_list(const std::string &host, std::uint16_t port, bool silent /*false*/);
/**
 * @brief 130 - Request a peer public key (602), unless already cached.
 * @param host Server host.
 * @param port Server port.
 */
void do_request_public_key(const std::string &host, std::uint16_t port);
/**
 * @brief 140 - Pull waiting messages (604) and process them (key request/key send/txt/file).
 * @param host Server host.
 * @param port Server port.
 */
void do_pull_messages(const std::string &host, std::uint16_t port);
/**
 * @brief 150 - send a text messages (603), AES encrypted for the target(requires a symmetric key).
 * @param host Server host.
 * @param port Server port.
 */
void handle_send_text_message(const std::string &host, std::uint16_t port);
/**
 * @brief 151 - Send a key request messages (type=1) to a peer.
 * @param host Server host.
 * @param port Server port.
 */
void handle_request_for_symmetric_key(const std::string &host, std::uint16_t port);
/**
 * @brief 152 - Send your symmetric key (type=2) to a peer (RSA encrypted with the peers public key).
 * @param host Server host.
 * @param port Server port.
 * @param forced_target Optional peer ID; if @c nullptr, the function will ask the user.
 */
void handle_send_symmetric_key(const std::string &host, std::uint16_t port, const Client_ID *forced_target = nullptr);
/**
 * @brief 153 - Send a file (603, type=4) encrypted with an existing symmetric key.
 * @param host Server host.
 * @param port Server port.
 */
void handle_send_file(const std::string &host, std::uint16_t port);

// ========== Temporary files ==========

/**
 * @brief Save bytes to a temporary file named @c msgu_<from>_<msgid>.bin .
 * @param sender_cid Message sender ID(used in the file name).
 * @param msg_id Message ID (used in the file name).
 * @param bytes Raw plaintext bytes to write.
 * @return The filesystem path of the created file(int the system temp directory).
 * @throws std::ios_base::failure on write errors.
 */
std::filesystem::path save_tmp_file(const Client_ID &sender_cid,
                                    std::uint32_t msg_id,
                                    const std::string &bytes);

// ========== Validation ==========

/**
 * @brief Check that a user name is ASCII and at most 254 bytes,and not empty.
 * @param name Input string.
 * @return @c true if valid, @c false otherwise.
 * @note This function does not strip whitspace; callers my trim as needed
 */
bool valid_name_ascii_254(const std::string &name);
/**
 * @brief Return @c true if all characters are 7 bit Ascii.
 * @param s Input string.
 */
bool is_ascii(const std::string &s);
/**
 * @brief Return the cached user name for an ID, or the hex form of the ID if not cached.
 * @param id Client ID to present.
 */
std::string name_or_hex(const Client_ID &id);
#endif // CLIENT_H