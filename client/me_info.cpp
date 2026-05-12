#include "me_info.h"
#include "Base64Wrapper.h"
#include "RSAWrapper.h"
#include <fstream>
#include <sstream>
#include <vector>

#include <iostream>

#include <boost/numeric/conversion/cast.hpp>

bool save_me_info(const std::string &name, const Client_ID &id, const std::string &private_key_der)
{
    std::ofstream me("me.info");
    if (!me)
    {
        std::cerr << "Error cannot write  me.info\n";
        return false;
    }
    // First line
    me << name << "\n";
    // Second line ClinetID as HEX 16 bytes -> 32 hexa chars
    me << cid_hex(id) << "\n";
    // Third line Private Key coded in BASE64 (DER that return from Wrapper)
    me << Base64Wrapper::encode(private_key_der) << "\n";
    return true;
}

bool load_me_info(std::string &name, Client_ID &cid)
{
    // Check if "me.info" exists
    std::ifstream in("me.info");
    if (!in)
        return false;

    std::string hex;
    // Name
    if (!std::getline(in, name))
        return false;
    if (!name.empty() && name.back() == 'r')
        name.pop_back();
    // CID (32 hex)
    if (!std::getline(in, hex))
        return false;
    if (!hex.empty() && hex.back() == 'r')
        hex.pop_back();
    if (hex.size() != 2 * CLIENT_ID_LEN)
        return false;

    for (std::size_t i = 0; i < 16; i++)
    {
        int hi = hexval(hex[2 * i]);
        int lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return false;
        unsigned v = static_cast<unsigned>((hi << 4) | lo);
        try
        {
            cid.client_id[i] = boost::numeric_cast<std::uint8_t>(v);
        }
        catch (const boost::bad_numeric_cast &)
        {
            return false;
        }
    }
    return true;
}
bool load_private_key_from_meinfo(std::unique_ptr<RSAPrivateWrapper> &outPriv)
{
    std::ifstream in("me.info");
    if (!in)
        return false;
    std::string name, cid_hex;
    if (!std::getline(in, name))
        return false;
    if (!std::getline(in, cid_hex))
        return false;
    std::string priv_b64, line;
    priv_b64.reserve(2048);
    while (std::getline(in, line))
    {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        priv_b64 += line;
    }
    if (priv_b64.empty())
        return false;
    try
    {
        // decode private key from Base 64 to DER
        std::string priv_der = Base64Wrapper::decode(priv_b64);
        // Bulid Key (create a new object dynamically)
        outPriv = std::make_unique<RSAPrivateWrapper>(priv_der);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
