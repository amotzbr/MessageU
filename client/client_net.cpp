#include "client.h"
#include "crypto.h"
#include "me_info.h"
#include <boost/asio.hpp>
#include <boost/numeric/conversion/cast.hpp>

#include <fstream>

#include <string>
#include <iostream>

#include "protocol.h"

//==========================================================
//====== SERVER INFO
//==========================================================
bool read_server_info(std::string &host, std::uint16_t &port)
{

    // ===== Read server.info =====
    std::ifstream file("server.info");
    if (!file.is_open())
    {
        std::cerr << "Error: server.info not found\n";
        return false;
    }
    std::string line;
    if (!std::getline(file, line))
    {
        std::cerr << "Error: empty server.info\n";
        return false;
    }
    // carriage return (ASCII 13)
    if (!line.empty() && line.back() == '\r')
        line.pop_back();
    file.close();
    std::size_t pos = line.find(':');
    if (pos == std::string::npos)
    {
        std::cerr << "Error : invalid server.info format\n";
        return false;
    }

    host = line.substr(0, pos);
    std::string port_str = line.substr(pos + 1);
    try
    {
        int p = std::stoi(port_str);
        if (p < 1024 || p > 49151)
        {
            std::cerr << "Error port number is out of range (1024 - 65535)";
            return false;
        }
        // Safe cast to uint16_t (will throw bad numeric if didnt work)
        port = boost::numeric_cast<std::uint16_t>(p);
    }
    catch (const std::invalid_argument &)
    {
        std::cerr << "Error : port is not a number\n";
        return false;
    }
    catch (const std::out_of_range &)
    {
        std::cerr << "Error : port number too large\n";
        return false;
    }
    catch (const boost::bad_numeric_cast &)
    {
        std::cerr << "Error : port does not fit in uint16_t\n";
        return false;
    }
    return true;
}
//==========================================================
//======        CONNECT TO SERVER
//==========================================================
boost::asio::ip::tcp::socket open_one_time_connection(boost::asio::io_context &io_context, const std::string &host, std::uint16_t port)
{

    // Connection
    boost::asio::ip::tcp::resolver resolver(io_context);
    boost::asio::ip::tcp::resolver::results_type endpoints =
        resolver.resolve(host, std::to_string(port));
    boost::asio::ip::tcp::socket socket(io_context);
    boost::asio::connect(socket, endpoints);
    return socket;
}
bool send_request(std::uint16_t opcode,
                  const Client_ID &mycid,
                  const std::vector<std::uint8_t> &payload,
                  const std::string &host,
                  std::uint16_t port,
                  ServerResp &out)
{
    try
    {
        boost::asio::io_context io;
        auto socket = open_one_time_connection(io, host, port);
        auto header = make_header(opcode, payload.size(), CLIENT_PROTO_VER, mycid);
        boost::asio::write(socket, boost::asio::buffer(header));
        if (!payload.empty())
            boost::asio::write(socket, boost::asio::buffer(payload));
        std::array<std::uint8_t, 7> resp{};
        std::uint8_t ver;
        std::uint16_t code;
        std::uint32_t size;
        read_response_header(socket, resp, ver, code, size);
        out.ver = ver;
        out.code = code;
        out.payload.resize(size);
        if (size)
            boost::asio::read(socket, boost::asio::buffer(out.payload));
        socket.close();
        return true;
    }
    catch (const std::exception &e)
    {
        out = {};
        return false;
    }
}

// ========== Local helper ==========
void read_response_header(boost::asio::ip::tcp::socket &socket,
                          std::array<std::uint8_t, 7> &resp,
                          std::uint8_t &ver,
                          std::uint16_t &code,
                          std::uint32_t &size)
{

    boost::asio::read(socket, boost::asio::buffer(resp));
    ver = resp[0];
    code = get_le16(resp.data() + 1);
    size = get_le32(resp.data() + 3);
}
