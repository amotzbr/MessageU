#include <sstream>
#include <iomanip>
#include <algorithm>
#include "protocol.h"
#include <cstring>

#include <boost/numeric/conversion/cast.hpp>
#include "client.h"
///==========================================================
//====== LITTLE ENDIAN HELPERS
//==========================================================
// The function get_le16 reads a 2 byte value encoded in Little Endian
// order and reconstructs it into uint16_t integer
std::uint16_t get_le16(const std::uint8_t *p)
{
    return static_cast<std::uint16_t>(p[0]) | (static_cast<std::uint16_t>(p[1]) << 8);
}

// The function get_le32 reads a 4 byte value encoded in Little Endian
// order and reconstructs it into uint32_t integer
std::uint32_t get_le32(const std::uint8_t *p)
{
    return (std::uint32_t)p[0] | ((std::uint32_t)p[1] << 8) | ((std::uint32_t)p[2] << 16) | ((std::uint32_t)p[3] << 24);
}

void put_le16(std::vector<std::uint8_t> &buf, std::uint16_t opcode)
{
    std::uint8_t b0 = opcode & 0xFFu;
    std::uint8_t b1 = (opcode >> 8) & 0xFFu;
    buf.push_back(b0);
    buf.push_back(b1);
}
// The function put_le32 takes a uint32_t value and writs it as a 4 bytes
// encoded in Little Endian into the given byte buffer
void put_le32(std::vector<std::uint8_t> &buf, std::uint32_t code)
{

    buf.push_back(static_cast<std::uint8_t>(code & 0xFFu));
    buf.push_back(static_cast<std::uint8_t>((code >> 8) & 0xFFu));
    buf.push_back(static_cast<std::uint8_t>((code >> 16) & 0xFFu));
    buf.push_back(static_cast<std::uint8_t>((code >> 24) & 0xFFu));
}
// Write UUID LE
void put_le_uuid(std::vector<std::uint8_t> &buf, const Client_ID &id)
{
    for (int i = boost::numeric_cast<int>(CLIENT_ID_LEN) - 1; i >= 0; --i)
        buf.push_back(id.client_id[static_cast<std::size_t>(i)]);
}
// Read UUID LE 16
void read_le_uuid(const std::uint8_t *p,
                  Client_ID &out)
{
    for (int i = 0; i < static_cast<int>(CLIENT_ID_LEN); ++i)
        out.client_id[static_cast<std::size_t>(i)] = p[static_cast<std::size_t>(15 - i)];
}
Client_ID cid_from_le(const std::uint8_t *p)
{
    Client_ID out{};
    read_le_uuid(p, out);
    return out;
}
//==========================================================
//====== TEXT/HEX HELPERS
//==========================================================
std::string to_hex(const std::uint8_t *data, std::size_t len)
{
    std::ostringstream os;
    os << std::hex << std::setfill('0');
    for (std::size_t i = 0; i < len; i++)
    {
        os << std::setw(2) << static_cast<unsigned>(data[i]);
    }
    return os.str();
}

// convert one hexa value (c) to anumeric value (int)
int hexval(char c)
{
    if ('0' <= c && c <= '9')
        return c - '0';
    if ('a' <= c && c <= 'f')
        return 10 + (c - 'a');
    if ('A' <= c && c <= 'F')
        return 10 + (c - 'A');
    return -1;
}
std::string cid_hex(const Client_ID &id)
{
    return to_hex(id.client_id.data(), id.client_id.size());
}
//==========================================================
//====== PACK HEADER (23B)
//==========================================================

std::vector<std::uint8_t> make_header(std::uint16_t opcode,
                                      std::size_t payload_len,
                                      std::uint8_t version,
                                      const Client_ID &client_id)
{

    std::vector<std::uint8_t> header;
    header.reserve(23);
    // ClientID (16B)
    put_le_uuid(header, client_id);
    // Version (1B)
    header.push_back(version);
    // Code (2B LE)
    put_le16(header, opcode);
    // Length (4B LE)
    std::uint32_t len32 = boost::numeric_cast<std::uint32_t>(payload_len);
    put_le32(header, len32);

    return header; // Exctaly 23 bytes
}
bool send_msg_and_get_ack(const Client_ID &mycid,
                          const Client_ID target_cid,
                          std::uint8_t type,
                          const std::vector<std::uint8_t> &content,
                          const std::string &host, std::uint16_t port,
                          std::uint32_t &out_msg_id)
{
    // Build payload: [ToClient(16B)][Type(1B)] [Size(4 LE)][Content]
    std::vector<std::uint8_t> payload;
    payload.reserve(CLIENT_ID_LEN + 1 + 4 + content.size());
    put_le_uuid(payload, target_cid);                                      // ToClient
    payload.push_back(type);                                               // Type(1) text
    put_le32(payload, boost::numeric_cast<std::uint32_t>(content.size())); // Size
    payload.insert(payload.end(), content.begin(), content.end());         // Content

    ServerResp respond;
    if (!send_request(OP_SEND_MSG, mycid, payload, host, port, respond))
        return false;
    // 2103: [To(16)] + [MsgID(4LE)]
    if (respond.code != RESP_SEND_MSG || respond.payload.size() != 20)
        return false;
    SendAck ack{};
    ack.to = cid_from_le(respond.payload.data()); // 16B
    ack.msg_id = get_le32(respond.payload.data() + 16);
    if (ack.to != target_cid)
        return false;
    out_msg_id = ack.msg_id;
    return true;
}