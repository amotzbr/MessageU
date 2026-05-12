#include "client.h"
#include "crypto.h"
#include "me_info.h"
#include <fstream>
#include "RSAWrapper.h"
#include "AESWrapper.h"
#include <boost/asio.hpp>
#include <boost/numeric/conversion/cast.hpp>
#include <iostream>
#include <string>
#include <vector>
#include <filesystem>
#include <limits>

constexpr std::uintmax_t MAX_WIRE_SIZE = (std::numeric_limits<std::uint32_t>::max()); // 0xFFFFFFFF (4GB)
constexpr std::uintmax_t MAX_APP_SIZE = 128ull * 1024ull * 1024ull;                   // 128 MB

// ========== Global cache ==========

std::map<Client_ID, std::string> g_cid_to_name;
std::map<std::string, Client_ID> g_name_to_cid;
std::map<Client_ID, std::array<uint8_t, 16>> g_sym_keys; // AES::Wrapper::DEFULT_KEYLENGTH = 16
std::map<Client_ID, std::vector<std::uint8_t>> g_clients_public_keys;
//==========================================================
//======        REGISTER (OPCODE 600)
//==========================================================
void do_register(const std::string &host, std::uint16_t port)
{
    if (std::filesystem::exists("me.info"))
    {
        std::cerr << "Error: me.info already exists - registration not allowed\n";
        return;
    }
    // Read name from user
    std::string name;
    std::cout << "Enter your User Name: " << "\n";
    std::getline(std::cin, name);
    // carriage return (ASCII 13)
    if (!name.empty() && name.back() == '\r')
        name.pop_back();
    if (!valid_name_ascii_254(name))
    {
        std::cerr << "Error: name must be nonempty, ASCII ,and up to 254 chars\n";
        return;
    }
    //=== Keys creation using wrapper(Private key, Publiv key)
    RSAPrivateWrapper rsa;                      // Create new 1024_bit keypair
    std::string pub_der = rsa.getPublicKey();   // 160B DER public key
    std::string priv_der = rsa.getPrivateKey(); // DER private key
    if (pub_der.size() != 160)
    {
        std::cerr << "Error: public key DER is not 160 bytes (got " << pub_der.size() << ")\n";
        return;
    }
    //   === open one time connection to server ===
    try
    {
        boost::asio::io_context io_context; // Create io_context
        boost::asio::ip::tcp::socket socket = open_one_time_connection(io_context, host, port);

        // Payload creation: Name(255) + PubKey(160)
        std::vector<std::uint8_t> payload(NAME_FIELD_SIZE + PUBKEY_DER_LEN, 0);
        std::size_t name_bytes = std::min<std::size_t>(name.size(), NAME_FIELD_SIZE - 1);
        // Copy name to begining of payload
        std::copy_n(name.begin(), name_bytes, payload.begin());
        payload[name_bytes] = 0; // NULL
        std::copy_n(reinterpret_cast<const uint8_t *>(pub_der.data()), PUBKEY_DER_LEN, payload.begin() + NAME_FIELD_SIZE);

        //  Send REGISTER Header && payload (opcode 600)
        auto header = make_header(600, payload.size());
        boost::asio::write(socket, boost::asio::buffer(header));
        boost::asio::write(socket, boost::asio::buffer(payload));

        // Read  header response from server 7 Bytes (Version, Code LE, Size LE)
        std::array<std::uint8_t, 7> resp{};
        std::uint8_t ver;
        std::uint16_t code;
        std::uint32_t size;
        read_response_header(socket, resp, ver, code, size);

        if (code != RESP_REGISTER || size != CLIENT_ID_LEN)
        {
            if (code == RESP_ERROR)
            {
                std::cerr << "Registration failed. user name already exists.\n";
            }
            else
            {
                std::cerr << "Registration failed. code =" << code << " size=" << size << "\n";
            }
            return;
        }
        // Read ClientID (16B)
        std::vector<std::uint8_t> cid_le(size);
        boost::asio::read(socket, boost::asio::buffer(cid_le));
        Client_ID cid = cid_from_le(cid_le.data());

        // Write to me.info : name = first line, client id = second line
        if (!save_me_info(name, cid, priv_der))
        {
            std::cerr << "Error: failed saving me.info\n";
            return;
        }
        std::cout << "Registration successful\n";
        // Close connection
        socket.close();
    }
    catch (const std::exception &)
    {
        std::cout << "server responded with an error\n";
        return;
    }
}
//==========================================================
//======        REQUEST CLIENT LIST (OPCODE 601)
//==========================================================
void do_request_client_list(const std::string &host, std::uint16_t port, bool silent /*false*/)
{
    // Load Client ID from me.info
    std::string name;
    Client_ID my_cid{};
    if (!load_me_info(name, my_cid))
    {
        std::cerr << "Error: me.info not found or invalid - please register first.\n";
        return;
    }
    ServerResp respond;
    if (!send_request(OP_CLIENT_LIST, my_cid, /*payload*/ {}, host, port, respond))
    {
        std::cout << "server responded with an error\n";
        return;
    }
    if (respond.code != RESP_CLIENT_LIST)
    {
        std::cout << "server responded with an error\n";
        return;
    }
    if (respond.payload.size() % REC_SIZE != 0)
    {
        std::cerr << "Bad payload size.\n";
        return;
    }
    std::uint32_t number_of_clients = respond.payload.size() / REC_SIZE;
    if (number_of_clients > 0)
    {
        std::cout << "\nClients List:\n";
    }
    std::size_t offset = 0;
    // Clear catch
    g_name_to_cid.clear();
    g_cid_to_name.clear();
    std::vector<ClientInfo> clients;
    for (std::uint32_t i = 0; i < number_of_clients; ++i)
    {
        // Read ClientID (16B)
        Client_ID peer_cid{};
        read_le_uuid(respond.payload.data() + offset, peer_cid);
        offset += 16;
        // Name (255B)
        const char *raw_name_field = reinterpret_cast<const char *>(respond.payload.data() + offset);
        std::size_t actual_name_length = 0;
        // Count how many real char there is in name
        while (actual_name_length < NAME_FIELD_SIZE && raw_name_field[actual_name_length] != '\0')
            ++actual_name_length;

        std::string client_name(raw_name_field, actual_name_length);
        g_cid_to_name[peer_cid] = client_name; // Save to Map
        g_name_to_cid[client_name] = peer_cid; // Save to Map
        offset += NAME_FIELD_SIZE;
        clients.push_back(ClientInfo{peer_cid, client_name});
        if (!silent)
        {
            std::cout << client_name << "\n";
        }
    }
}
//==========================================================
//======        REQUEST PUBLIC KEY (OPCODE 602)
//==========================================================
void do_request_public_key(const std::string &host, std::uint16_t port)
{
    std::string myname;
    Client_ID mycid{};
    if (!load_me_info(myname, mycid))
    {
        std::cerr << "Error: me.info not found or invalid - register first.\n";
        return;
    }

    Client_ID target = ask_user_for_target_input(host, port);
    if (target == Client_ID{})
    {
        return; // Invalid input, stop
    }

    // Check if key is in cache, if its is we dont need the server
    const auto *cached = find_public_key(target);
    if (cached)
    {
        // Using cached public key
        return;
    }
    std::vector<std::uint8_t> payload;
    payload.reserve(CLIENT_ID_LEN);
    put_le_uuid(payload, target);
    ServerResp respond;
    if (!send_request(OP_GET_PUBKEY, mycid, payload, host, port, respond))
    {
        std::cout << "server responded with an error\n";
        return;
    }

    if (respond.code != RESP_GET_PUBKEY)
    {
        std::cout << "server responded with an error\n";
        return;
    }

    if (respond.payload.size() != CLIENT_ID_LEN + PUBKEY_DER_LEN)
    {
        std::cerr << "Bad payload size. Expected 176, got " << respond.payload.size() << "\n";
        return;
    }

    // ClientID(16B) read
    Client_ID cid_from_server{};
    read_le_uuid(respond.payload.data(), cid_from_server);
    if (cid_from_server != target) // Validate cid
    {
        std::cerr << "Mismatched ClientID in 2102 response\n";
        return;
    }

    // Public Key (160B, DER) read
    std::vector<std::uint8_t> pub(160);
    std::copy_n(respond.payload.begin() + 16, 160, pub.begin());
    // Save to RAM
    save_public_key(target, pub);
    std::cout << "Saved " << g_cid_to_name[target] << " public key in RAM cache\n";
}
//==========================================================
//======            PULL WAITING MESSAGES (OPCODE 604)
//==========================================================
void do_pull_messages(const std::string &host, std::uint16_t port)
{
    std::string myname;
    Client_ID mycid{};
    if (!load_me_info(myname, mycid))
    {
        std::cerr << "Error: me.info not found or invalid, please register first.\n";
        return;
    }
    ServerResp respond;
    if (!send_request(OP_PULL_MSG, mycid, /*payload*/ {}, host, port, respond))
    {
        std::cout << "server responded with an error\n";
        return;
    }
    if (respond.code != RESP_PULL_MSG)
    {
        std::cout << "server responded with an error\n";
        return;
    }
    const auto &buf = respond.payload;
    std::size_t offset = 0;
    std::size_t count = 0;
    while (offset + PULL_ENTRY_FIXED <= buf.size())
    {
        const std::uint8_t *p = buf.data() + offset;
        PullMessage msg{};
        msg.from = cid_from_le(p);
        msg.message_id = get_le32(p + CLIENT_ID_LEN);
        msg.type = *(p + CLIENT_ID_LEN + 4);
        std::uint32_t msg_len = get_le32(p + CLIENT_ID_LEN + 5);
        if (offset + PULL_ENTRY_FIXED + msg_len > buf.size())
        {
            std::cerr << "Truncated message entry in 2104 payload\n";
            break;
        }
        msg.content.assign(p + PULL_ENTRY_FIXED, p + PULL_ENTRY_FIXED + msg_len);
        if (!g_cid_to_name.count(msg.from))
        {
            do_request_client_list(host, port, /* silent= */ true);
        }
        std::cout << "From: " << name_or_hex(msg.from) << "\n";
        std::cout << "Content:\n";

        //============= MESSAGE HANDLING SWITCH ===============

        switch (msg.type)
        {
        case TYPE_KEY_REQ:
        {
            // Ask for symmetric key
            std::cout << "Request for symmetric key\n";
            break;
        }
        case TYPE_KEY_SEND:
        {
            // Receieve symmetric key (RSA encrypted)
            std::cout << "symmetric key received.\n";
            try
            {
                std::unique_ptr<RSAPrivateWrapper> priv;
                if (!load_private_key_from_meinfo(priv))
                {
                    // Error: cannot load private key from me.info;
                    break;
                }
                std::string enc(reinterpret_cast<const char *>(msg.content.data()),
                                reinterpret_cast<const char *>(msg.content.data() + msg.content.size()));
                std::string decrypt_key = priv->decrypt(enc);
                if (decrypt_key.size() != AESWrapper::DEFAULT_KEYLENGTH)
                {
                    // "Bad symmetric key size after RSA decrypt
                    break;
                }
                std::array<unsigned char, AESWrapper::DEFAULT_KEYLENGTH> key{};
                std::copy_n(reinterpret_cast<const unsigned char *>(decrypt_key.data()),
                            AESWrapper::DEFAULT_KEYLENGTH, key.begin());
                g_sym_keys[msg.from] = key;
            }
            catch (const std::exception &e)
            {
                // RSA decrypt failed
            }
            break;
        }
        case TYPE_TEXT:
        {
            // Simple text message
            auto it = g_sym_keys.find(msg.from);
            if (it != g_sym_keys.end())
            {
                // Found symmetric key can decrypt
                try
                {
                    AESWrapper aes(it->second.data(), AESWrapper::DEFAULT_KEYLENGTH);
                    std::string cipher(reinterpret_cast<const char *>(msg.content.data()),
                                       reinterpret_cast<const char *>(msg.content.data() + msg.content.size()));
                    std::string decrypted_message = aes.decrypt(cipher.data(), boost::numeric_cast<unsigned int>(cipher.size()));
                    std::cout << decrypted_message << "\n";
                    break;
                }
                catch (const std::exception &e)
                {
                    std::cout << "can't decrypt message\n";
                    break;
                }
            }
            else
            {
                std::cout << "can't decrypt message\n";
                break;
            }
            break;
        }
        case TYPE_FILE:
        {
            auto it = g_sym_keys.find(msg.from);
            if (it == g_sym_keys.end())
            {
                std::cout << "can't decrypt message\n";
                break;
            }
            try
            {
                AESWrapper aes(it->second.data(), AESWrapper::DEFAULT_KEYLENGTH);
                std::string cipher(reinterpret_cast<const char *>(msg.content.data()),
                                   reinterpret_cast<const char *>(msg.content.data() + msg.content.size()));
                std::string decrypted_message = aes.decrypt(cipher.data(), boost::numeric_cast<unsigned int>(cipher.size()));
                auto out = save_tmp_file(msg.from, msg.message_id, decrypted_message);
                std::cout << out.string() << "\n";
            }
            catch (const std::exception &e)
            {
                std::cout << "can't decrypt message\n";
            }
            break;
        }
        default:
        {

            std::cerr << "message type does not exist\n";
            break;
        }
        }
        std::cout << "-----<EOM>-----\n";
        offset += PULL_ENTRY_FIXED + msg_len;
        ++count;
    }
    if (count == 0)
    {
        std::cout << "no pending messages.\n";
    }
    else
    {
        std::cout << "Pulled " << count << " message(s).\n";
    }
}
//==========================================================
//======            SEND TEXT MESSAGE (OPCODE 603)
//==========================================================
void handle_send_text_message(const std::string &host, std::uint16_t port)
{
    // Load me.info
    std::string myname;
    Client_ID mycid{};
    if (!load_me_info(myname, mycid))
    {
        std::cerr << "Error: me.info not found or invalid, please register first.\n";
        return;
    }
    // Client id destenation input
    Client_ID target_cid = ask_user_for_target_input(host, port);
    if (target_cid == Client_ID{})
    {
        return;
    }
    // Message content input
    std::cout << "Enter message text: ";
    std::string text;
    if (!std::getline(std::cin, text))
        return;
    // carriage return (ASCII 13)
    if (!text.empty() && text.back() == '\r')
        text.pop_back();
    // Eyncrypt content
    std::vector<std::uint8_t> content(text.begin(), text.end()), cipher;

    if (!aes_encrypt_for(target_cid, content, cipher))
    {
        std::cout << "no symmetric key with target\n";
        return;
    }
    std::uint32_t msg_id = 0;
    if (!send_msg_and_get_ack(mycid, target_cid, TYPE_TEXT, cipher, host, port, msg_id))
    {
        std::cout << "server responded with an error\n";
    }
    std::cout << "Message sent\n";
}
//==========================================================
//====== SEND REQUEST FOR A SYMMETRIC KEY
//==========================================================
void handle_request_for_symmetric_key(const std::string &host, std::uint16_t port)
{
    // Load me.info
    std::string myname;
    Client_ID mycid{};
    if (!load_me_info(myname, mycid))
    {
        std::cerr << "Error: me.info not found or invalid, please register first.\n";
        return;
    }
    // Dest
    Client_ID target = ask_user_for_target_input(host, port);
    if (target == Client_ID{})
        return;

    std::vector<std::uint8_t> no_content;
    std::uint32_t msg_id = 0;
    if (!send_msg_and_get_ack(mycid, target, TYPE_KEY_REQ, no_content, host, port, msg_id))
    {
        std::cout << "server responded with an error\n";
    }
    std::cout << "Request for symmetric key sent to " << g_cid_to_name[target] << "\n";
}

//==========================================================
//======            SEND SYMMETRIC KEY (152)
//==========================================================
void handle_send_symmetric_key(const std::string &host, std::uint16_t port, const Client_ID *forced_target)
{
    // Load me.info
    std::string myname;
    Client_ID mycid{};
    if (!load_me_info(myname, mycid))
    {
        std::cerr << "Error: me.info not found or invalid, please register first.\n";
        return;
    }
    // Dest
    Client_ID target_cid{};
    if (forced_target) // If we responded to a client that asked for symmetric key and cid already known
    {
        target_cid = *forced_target;
    }
    else
    {
        target_cid = ask_user_for_target_input(host, port);
        if (target_cid == Client_ID{})
            return;
    }
    // Ensure AES key exists with target
    auto it = g_sym_keys.find(target_cid);
    if (it == g_sym_keys.end())
    {
        // Create syemetric key if not
        std::array<unsigned char, AESWrapper::DEFAULT_KEYLENGTH> key{};
        AESWrapper::GenerateKey(key.data(), AESWrapper::DEFAULT_KEYLENGTH);
        it = g_sym_keys.emplace(target_cid, key).first; // returns std::pair<iterator, bool>
    }

    const auto *cached_pub = find_public_key(target_cid);
    if (!cached_pub)
    {
        std::cerr << "[ERROR] No cached public key for peer. Run 130 first (per protocol).\n";
        return;
    }
    // RSA - encrypt the 16B AES key
    std::string pub_str(reinterpret_cast<const char *>(cached_pub->data()), cached_pub->size());
    RSAPublicWrapper pub(pub_str);
    const auto &aes_key = it->second;
    std::string encry = pub.encrypt(reinterpret_cast<const char *>(aes_key.data()),
                                    AESWrapper::DEFAULT_KEYLENGTH);
    std::vector<uint8_t> content(encry.begin(), encry.end());

    std::uint32_t msg_id = 0;
    if (!send_msg_and_get_ack(mycid, target_cid, TYPE_KEY_SEND, content, host, port, msg_id))
    {
        std::cout << "server responded with an error\n";
    }
    std::cout << "Symmetric key sent to " << g_cid_to_name[target_cid] << "\n";
}
void handle_send_file(const std::string &host, std::uint16_t port)
{
    // Load me.info
    std::string myname;
    Client_ID mycid{};
    if (!load_me_info(myname, mycid))
    {
        std::cerr << "Error: me.info not found or invalid, please register first.\n";
        return;
    }
    // Dest
    auto target = ask_user_for_target_input(host, port);
    if (target == Client_ID{})
        return;

    // Validate symmetric key exists
    auto itkey = g_sym_keys.find(target);
    if (itkey == g_sym_keys.end())
    {
        std::cout << "no symmetric key with target\n";
        return;
    }
    // Input file path
    std::cout << "Enter file path to send: ";
    std::string pathStr;
    if (!std::getline(std::cin, pathStr))
        return;
    // carriage return (ASCII 13)
    if (!pathStr.empty() && pathStr.back() == '\r')
        pathStr.pop_back();
    // No unicode
    if (pathStr.empty() || !is_ascii(pathStr))
    {
        std::cerr << "file not found\n";
        return;
    }
    std::filesystem::path p(pathStr);
    if (!std::filesystem::exists(p) || !std::filesystem::is_regular_file(p))
    {
        std::cerr << "file not found\n";
        return;
    }
    // Read  file to buffer
    std::uintmax_t f_size = std::filesystem::file_size(p);
    if (f_size > MAX_WIRE_SIZE)
    {
        std::cerr << "Error: file too large for protocol (max 4GB).\n";
        return;
    }
    // For safty  no more then 128 MB
    if (f_size > MAX_APP_SIZE)
    {
        std::cerr << "Error: file too large (max 128 MB) .\n";
        return;
    }

    std::uint32_t fsz = boost::numeric_cast<std::uint32_t>(f_size);
    std::vector<std::uint8_t> filebuf(fsz);
    std::ifstream in(p, std::ios::binary);
    if (!in || (fsz && !in.read(reinterpret_cast<char *>(filebuf.data()), fsz)))
    {
        std::cerr << "file not found\n";
        return;
    }
    // Symmetric encryption of file content
    std::vector<std::uint8_t> cipher;
    if (!aes_encrypt_for(target, filebuf, cipher))
    {
        std::cout << "no symmetric key with target\n";
        return;
    }
    std::uint32_t msg_id = 0;
    if (!send_msg_and_get_ack(mycid, target, TYPE_FILE, cipher, host, port, msg_id))
    {
        std::cout << "server responded with an error\n";
    }
}
