#include "client.h"
#include "crypto.h"
#include "me_info.h"

#include <fstream>
#include <algorithm>
#include <cctype>
#include <string>
#include <iostream>
#include <sstream>
#include "protocol.h"
// ========== User Interface ==========
void print_menu()
{
    std::cout << "\nMessageU client at your service.\n\n"

                 "110) Register\n"
                 "120) Request for clients list\n"
                 "130) Request for public key\n"
                 "140) Request for waiting messages\n"
                 "150) Send a text message\n"
                 "151) Send a request for symmetric key\n"
                 "152) Send your symmetric key\n"
                 "153) Send a file\n"
                 "0) Exit client\n? ";
}
//==========================================================
//====== VALIDATION
//==========================================================

bool valid_name_ascii_254(const std::string &name)
{
    if (name.size() > 254)
        return false;
    for (unsigned char ch : name)
        if (ch > 0x7F)
            return false;
    return !name.empty();
}
bool is_ascii(const std::string &s)
{
    return std::all_of(s.begin(), s.end(), [](unsigned char c)
                       { return c < 0x80; });
}
std::string name_or_hex(const Client_ID &id)
{
    auto it = g_cid_to_name.find(id);
    if (it != g_cid_to_name.end())
        return it->second;
    return to_hex(id.client_id.data(), id.client_id.size());
}
Client_ID ask_user_for_target_input(const std::string &host, std::uint16_t port)
{
    // Ask from user the target ClientID
    std::cout << "Enter target User Name: ";
    std::string user_name;
    if (!std::getline(std::cin, user_name))
    {
        return {};
    }
    // carriage return (ASCII 13)
    if (!user_name.empty() && user_name.back() == '\r')
        user_name.pop_back();

    // Remove whitespace

    user_name.erase(user_name.begin(), std::find_if(user_name.begin(), user_name.end(), [](unsigned char ch)
                                                    { return !std::isspace(ch); }));
    user_name.erase(std::find_if(user_name.rbegin(), user_name.rend(), [](unsigned char ch)
                                 { return !std::isspace(ch); })
                        .base(),
                    user_name.end());

    if (!valid_name_ascii_254(user_name))
    {
        std::cerr << "Bad username format.\n";
        return {};
    }
    // Checks if have the cid of the target client
    auto it = g_name_to_cid.find(user_name);
    // If cid exists return it
    if (it != g_name_to_cid.end())
        return it->second;
    // If target cid doesnt exists on RAM
    // Ask it from server database
    do_request_client_list(host, port, /* silent= */ true);
    it = g_name_to_cid.find(user_name);
    if (it == g_name_to_cid.end())
    {
        std::cerr << "User Name not found: " << user_name << "\n";
        return {};
    }
    return it->second;
}
//==========================================================
//====== SAVE FILE
//==========================================================
// Save temporary file with valid name
std::filesystem::path save_tmp_file(const Client_ID &sender_cid,
                                    std::uint32_t msg_id,
                                    const std::string &bytes)
{
    auto tmp = std::filesystem::temp_directory_path();
    std::ostringstream file_name;
    file_name << "msgu_" << to_hex(sender_cid.client_id.data(), sender_cid.client_id.size()) << "_" << msg_id << ".bin";
    std::filesystem::path out = tmp / file_name.str();
    std::ofstream outFile(out, std::ios::binary);
    outFile.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    return out;
}